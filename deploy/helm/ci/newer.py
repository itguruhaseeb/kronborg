#!/usr/bin/env python3
"""Rows that only this version knows, for the way back to the released one.

The end-to-end test makes only what the released version also knows, so a rollback after it is
never tried with anything newer in the database. `make` runs against this version and leaves a
service whose callers reach the API as themselves (token exchange), approved and on a server.
`check` runs after the rollback, against the released version: it must still list and show that
service and its server, and find every signature in the audit log good, with the records of the
newer kind among them.

`make` also leaves a second service, where each person connects their own account, with a change
of its sign-in setting that waits for a second person. `again` runs after the way forward again,
against this version: the change must still wait, the person who stored it must still be refused,
a second person puts it in effect, and the audit log must verify across the whole trip.

What the released version does with such a service is in docs/deployment.md: it does not know the
setting and calls the API without a credential. This script does not call a tool on it.

`make` needs two-person review on, since a change waits only then, and writes what `again` needs
(the second person's token and the mark of the waiting change) to the file named by --state.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

p = argparse.ArgumentParser()
p.add_argument("what", choices=["make", "check", "again"])
p.add_argument("--url", default="http://127.0.0.1:8080", help="the gateway")
p.add_argument("--token", required=True, help="an operator token with the admin role")
p.add_argument("--api", default="http://127.0.0.1:9100", help="the sample API as the gateway reaches it")
p.add_argument("--token-url", default="http://127.0.0.2:9/token", help="a token address on another host than the API; nothing is sent there")
p.add_argument("--sign-in", default="http://127.0.0.2:9", help="where people would sign in for the second service; nothing is sent there")
p.add_argument("--state", default="newer-state.json", help="a file that `make` writes for `again`; it holds a token")
args = p.parse_args()

SLUG = "newer-than-the-release"
OWN = "newer-each-their-own-account"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # these are local addresses
failed = []


def api(method, path, body=None, expect=(200, 201, 202, 204), token=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {token or args.token}", "Accept": "application/json", "Content-Type": "application/json"}
    try:
        r = opener.open(urllib.request.Request(f"{args.url.rstrip('/')}/api{path}", data, headers, method=method), timeout=30)
    except urllib.error.HTTPError as e:
        r = e
    text = r.read().decode()
    try:
        value = json.loads(text) if text else None
    except ValueError:
        value = text
    if expect and r.status not in expect:
        raise SystemExit(f"{method} /api{path} answered {r.status}: {str(value)[:400]}")
    return value if expect else (r.status, value)


def check(name, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n       {detail}"))
    if not ok:
        failed.append(name)


def sign_in(scope):
    return {"mode": "user_connection", "authorization_url": f"{args.sign_in}/authorize", "token_url": f"{args.sign_in}/token",
            "client_id": "kronborg", "scope": scope}


def make():
    # With two-person review on, whoever made a revision cannot approve it. So a second person approves here.
    second = api("POST", "/operators", {"name": "CI: the second person", "roles": ["reviewer"]})["token"]
    # A replica learns of a new operator from the database within about a second. Until both have, the one that
    # has not answers 401 to the new token, so wait until several requests in a row, spread over the replicas, know it.
    known = 0
    for _ in range(100):
        known = known + 1 if api("GET", "/me", expect=None, token=second)[0] == 200 else 0
        if known == 8:
            break
        time.sleep(0.1)
    check("the second person's token is known to every replica within ten seconds", known == 8)
    service = api("POST", "/services", {"slug": SLUG, "name": "Orders, each caller as themselves", "owner": "CI",
                                        "source_url": f"{args.api}/openapi.json", "auth": {"type": "header", "name": "X-Api-Key"}, "secret": "demo-key"})
    identity = {"mode": "token_exchange", "token_url": args.token_url, "client_id": "kronborg-gateway", "audience": "orders-api", "scope": "orders"}
    api("PUT", f"/services/{service['id']}/credential", {"identity": identity, "secret": "only-for-this-check"})
    now = api("GET", f"/services/{service['id']}")
    revision = api("GET", f"/revisions/{now.get('revision') or service['revision']}")
    api("POST", f"/revisions/{revision['id']}/approve", {"content_hash": revision["content_hash"], "note": "CI: for the way back"}, token=second)
    api("POST", "/servers", {"slug": SLUG, "name": "Orders, each caller as themselves", "members": [{"service_id": service["id"]}]})
    shown = api("GET", f"/services/{service['id']}")
    check("this version stores that the callers of a service reach its API as themselves",
          (shown.get("identity") or {}).get("mode") == "token_exchange", str(shown)[:400])
    status = api("GET", f"/revisions/{revision['id']}").get("status")
    check("its revision is approved and live", status == "live", str(status))

    # The second service: each person connects their own account. Live, and then a change of where people sign in.
    own = api("POST", "/services", {"slug": OWN, "name": "Orders, each with their own account", "owner": "CI", "source_url": f"{args.api}/openapi.json"})
    api("PUT", f"/services/{own['id']}/credential", {"identity": sign_in("orders.read"), "secret": "only-for-this-check"})
    now = api("GET", f"/services/{own['id']}")
    revision = api("GET", f"/revisions/{now.get('revision') or own['revision']}")
    api("POST", f"/revisions/{revision['id']}/approve", {"content_hash": revision["content_hash"], "note": "CI: for the way back"}, token=second)
    status, answer = api("PUT", f"/services/{own['id']}/credential", {"identity": sign_in("orders.read orders.write"), "secret": "only-for-this-check"}, expect=None)
    check("a change of the sign-in setting on the live service waits for a second person", status == 202 and answer.get("waits") is True, f"{status} {str(answer)[:400]}")
    shown = api("GET", f"/services/{own['id']}")
    change = shown.get("sign_in_change") or {}
    check("the service keeps the setting it has, and shows the one that waits",
          (shown.get("identity") or {}).get("scope") == "orders.read" and (change.get("identity") or {}).get("scope") == "orders.read orders.write" and change.get("mark"),
          str(shown)[:600])
    with open(os.open(args.state, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump({"second": second, "service": own["id"], "mark": change.get("mark")}, f)


def after():
    status, services = api("GET", "/services", expect=None)
    mine = [s for s in services if s.get("slug") == SLUG] if status == 200 and isinstance(services, list) else []
    check("the released version lists the service that only the newer version could make", len(mine) == 1, f"{status} {str(services)[:400]}")
    if mine:
        status, one = api("GET", f"/services/{mine[0]['id']}", expect=None)
        check("and shows it", status == 200 and one.get("slug") == SLUG, f"{status} {str(one)[:400]}")
    status, servers = api("GET", "/servers", expect=None)
    check("it lists the server with that service on it",
          status == 200 and any(s.get("slug") == SLUG for s in servers), f"{status} {str(servers)[:400]}")
    check("it lists the service whose sign-in setting has a change waiting", any(s.get("slug") == OWN for s in services) if status == 200 and isinstance(services, list) else False,
          f"{str(services)[:400]}")
    status, verify = api("GET", "/audit/verify", expect=None)
    check("it finds every signature in the audit log good, the newer version's records among them",
          status == 200 and verify.get("ok") is True, f"{status} {str(verify)[:400]}")
    status, records = api("GET", f"/audit?q={SLUG}&limit=500", expect=None)
    about = [r for r in records if r.get("target") == SLUG] if status == 200 and isinstance(records, list) else []
    check("and it reads the records the newer version wrote about that service, the making of its server among them",
          any(r.get("action") == "server.create" and r.get("outcome") == "ok" for r in about),
          f"{status} {len(about)} about it, {str(records)[:300]}")


def again():
    with open(args.state) as f:
        state = json.load(f)
    second, service, mark = state["second"], state["service"], state["mark"]
    shown = api("GET", f"/services/{service}")
    change = shown.get("sign_in_change") or {}
    check("after the way back and forward again, the change of the sign-in setting still waits, as it was stored",
          change.get("mark") == mark and (change.get("identity") or {}).get("scope") == "orders.read orders.write" and (shown.get("identity") or {}).get("scope") == "orders.read",
          str(shown)[:600])
    status, answer = api("POST", f"/services/{service}/approve-sign-in", {"mark": mark, "note": "CI: by the one who stored it"}, expect=None)
    check("the person who stored it is still refused when they approve it", status == 403, f"{status} {str(answer)[:300]}")
    status, answer = api("POST", f"/services/{service}/approve-sign-in", {"mark": mark, "note": "CI: after the way forward again"}, expect=None, token=second)
    check("the second person, whose token was made before the way back, puts it in effect", status in (200, 204), f"{status} {str(answer)[:300]}")
    shown = api("GET", f"/services/{service}")
    check("the service now holds the setting that waited, and nothing waits",
          (shown.get("identity") or {}).get("scope") == "orders.read orders.write" and not shown.get("sign_in_change"), str(shown)[:600])
    one = api("GET", "/services")
    check("the service whose callers reach the API as themselves is still there, with its setting",
          any(s.get("slug") == SLUG and (api("GET", f"/services/{s['id']}").get("identity") or {}).get("mode") == "token_exchange" for s in one), str(one)[:300])
    verify = api("GET", "/audit/verify")
    check("the audit log verifies across the whole trip: what the release wrote, what this version wrote before the way back, and what both wrote since",
          verify.get("ok") is True, str(verify)[:600])
    records = api("GET", f"/audit?q={OWN}&limit=500")
    actions = {r.get("action") for r in records if r.get("outcome") == "ok"}
    check("it holds the storing of the change from before the way back and its approval from after",
          {"sign_in.proposed", "sign_in.approved"} <= actions, str(sorted(a for a in actions if a)))


print({"make": "Rows that only this version knows", "check": "The released version, with rows that only the newer one knows",
       "again": "This version again, after the way back"}[args.what])
{"make": make, "check": after, "again": again}[args.what]()
if failed:
    sys.exit(f"{len(failed)} failed")
