#!/usr/bin/env python3
"""Rows that only this version knows, for the way back to the released one.

The end-to-end test makes only what the released version also knows, so a rollback after it is
never tried with anything newer in the database. `make` runs against this version and leaves a
service whose callers reach the API as themselves (token exchange), approved and on a server.
`check` runs after the rollback, against the released version: it must still list and show that
service and its server, and find every signature in the audit log good, with the records of the
newer kind among them.

`make` also leaves a second service, where each person connects their own account. A person signs
in at Keycloak, connects the account they have at the API's own sign-in (another Keycloak realm)
and calls a tool with it. Then a change of the service's sign-in setting is stored, which waits for
a second person. `again` runs after the way forward again, against this version: the person's
account must still be connected and a tool call must work with it, although the token from before
the way back has run out; the change must still wait, the person who stored it must still be
refused, a second person puts it in effect, which ends the connection; and the audit log must
verify across the whole trip.

What the released version does with such a service is in docs/deployment.md: it does not know the
setting and calls the API without a credential. This script does not call a tool on it.

`make` leaves a third service like the second, also with a change of its sign-in setting waiting.
`check` changes that service's owner through the released version, as an operator might during the
days of a way back. The released version does not know the sign-in setting and writes the service
without it. So after the way forward again the change waits for a setting that is no longer there:
`again` expects it to say so, to be refused with 409 when the second person approves it, to be
taken away with one record, and to stay away.

`make` needs two-person review on, since a change waits only then, and writes what `again` needs
(the second person's token and the mark of the waiting change) to the file named by --state.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from person import Person

p = argparse.ArgumentParser()
p.add_argument("what", choices=["make", "check", "again"])
p.add_argument("--url", default="http://127.0.0.1:8080", help="the gateway")
p.add_argument("--token", required=True, help="an operator token with the admin role")
p.add_argument("--api", default="http://127.0.0.1:9100", help="the sample API as the gateway reaches it")
p.add_argument("--token-url", default="http://127.0.0.2:9/token", help="a token address on another host than the API; nothing is sent there")
p.add_argument("--keycloak", default="http://127.0.0.1:18081", help="Keycloak with the realms acme (the company) and ledger (the API's own sign-in)")
p.add_argument("--state", default="newer-state.json", help="a file that `make` writes for `again`; it holds a token")
args = p.parse_args()

SLUG = "newer-than-the-release"
OWN = "newer-each-their-own-account"
LAPSED = "newer-whose-setting-the-release-drops"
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
    at = f"{args.keycloak}/realms/ledger"
    return {"mode": "user_connection", "authorization_url": f"{at}/protocol/openid-connect/auth", "token_url": f"{at}/protocol/openid-connect/token",
            "issuer": at, "client_id": "kronborg", "scope": scope}


def own_token(user):
    """The person's own access token for the gateway, as an MCP client holds it after a sign-in."""
    form = {"grant_type": "password", "client_id": "kronborg-cli", "username": user, "password": f"{user}-password", "scope": "openid mcp:tools"}
    r = opener.open(urllib.request.Request(f"{args.keycloak}/realms/acme/protocol/openid-connect/token", urllib.parse.urlencode(form).encode()), timeout=30)
    return json.loads(r.read())["access_token"]


def call(user, account="erin.ledger"):
    """The person asks the API of the second service who she is there. Returns whether it named her account, and what came back."""
    version = "2026-07-28"
    meta = {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "newer", "version": "1"}}

    def rpc(method, params, name=None):
        headers = {"Authorization": f"Bearer {own_token(user)}", "MCP-Protocol-Version": version, "Mcp-Method": method,
                   "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        if name:
            headers["Mcp-Name"] = name
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {**params, "_meta": meta}}
        try:
            r = opener.open(urllib.request.Request(f"{args.url.rstrip('/')}/mcp/{OWN}", json.dumps(body).encode(), headers), timeout=30)
        except urllib.error.HTTPError as e:
            r = e
        text = r.read().decode(errors="replace")
        try:
            return json.loads(text)
        except ValueError:
            return {"error": f"{r.status} {text[:300]}"}

    listed = rpc("tools/list", {})
    names = [t.get("name", "") for t in (listed.get("result") or {}).get("tools", [])]
    tool = next((n for n in names if n.lower().endswith("whoami")), None)
    if not tool:
        return False, f"no such tool among {names or listed}"
    result = rpc("tools/call", {"name": tool, "arguments": {}}, tool).get("result") or {}
    ran = result.get("isError") is False and (result.get("structuredContent") or {}).get("preferred_username") == account
    return ran, json.dumps(result)[:400]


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
    # The API behind it is the sign-in server's own "who am I", which answers only to a token of an account there.
    spec = {"openapi": "3.0.3", "info": {"title": "Ledger", "version": "1.0.0"}, "servers": [{"url": f"{args.keycloak}/realms/ledger/protocol/openid-connect"}],
            "paths": {"/userinfo": {"get": {"operationId": "whoami", "summary": "Who am I", "description": "The account behind this call."}}}}
    own = api("POST", "/services", {"slug": OWN, "name": "Ledger, each with their own account", "owner": "CI", "spec": json.dumps(spec)})
    api("PUT", f"/services/{own['id']}/credential", {"identity": sign_in("openid profile"), "secret": "only-for-this-example-connect"})
    now = api("GET", f"/services/{own['id']}")
    revision = api("GET", f"/revisions/{now.get('revision') or own['revision']}")
    api("POST", f"/revisions/{revision['id']}/approve", {"content_hash": revision["content_hash"], "note": "CI: for the way back"}, token=second)
    api("POST", "/servers", {"slug": OWN, "name": "Ledger, each with their own account", "members": [{"service_id": own["id"]}],
                             "access": [{"subject": "authenticated", "max_risk": "read"}]})

    # A person who has no role in the console signs in there at the company's Keycloak and connects the account they have at the API.
    erin = Person(args.url)
    me = erin.sign_in("erin")
    check("a person signs in to the console at Keycloak, and has no role there", me.get("member") is True and me.get("roles") == [], str(me)[:300])
    ended = erin.connect(OWN, "erin.ledger")
    connection = erin.mine(OWN)
    check("she connects the account she has at the API's own sign-in", connection.get("connected") is True and connection.get("account_name") == "erin.ledger",
          f"{ended} {str(connection)[:300]}")
    ran, said = call("erin")
    check("a tool call with her own token reaches the API as that account", ran, said)

    status, answer = api("PUT", f"/services/{own['id']}/credential", {"identity": sign_in("openid profile email"), "secret": "only-for-this-example-connect"}, expect=None)
    check("a change of the sign-in setting on the live service waits for a second person", status == 202 and answer.get("waits") is True, f"{status} {str(answer)[:400]}")
    shown = api("GET", f"/services/{own['id']}")
    change = shown.get("credential_change") or {}
    check("the service keeps the setting it has, and shows the one that waits",
          (shown.get("identity") or {}).get("scope") == "openid profile" and (change.get("identity") or {}).get("scope") == "openid profile email" and change.get("mark"),
          str(shown)[:600])
    ran, said = call("erin")
    check("while the change waits, her calls go on reaching the API as that account", ran, said)
    # The third service: the same kind, with a change waiting, for the released version to write during the way back.
    third = api("POST", "/services", {"slug": LAPSED, "name": "Ledger, written by the release on the way back", "owner": "CI", "spec": json.dumps(spec)})
    api("PUT", f"/services/{third['id']}/credential", {"identity": sign_in("openid profile"), "secret": "only-for-this-example-connect"})
    now = api("GET", f"/services/{third['id']}")
    revision = api("GET", f"/revisions/{now.get('revision') or third['revision']}")
    api("POST", f"/revisions/{revision['id']}/approve", {"content_hash": revision["content_hash"], "note": "CI: for the way back"}, token=second)
    status, answer = api("PUT", f"/services/{third['id']}/credential", {"identity": sign_in("openid profile email"), "secret": "only-for-this-example-connect"}, expect=None)
    waits = (api("GET", f"/services/{third['id']}").get("credential_change") or {})
    check("a change waits on a third service too, and does not say that its setting is gone",
          status == 202 and waits.get("mark") and not waits.get("lapsed"), f"{status} {str(answer)[:300]} {str(waits)[:300]}")
    with open(os.open(args.state, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump({"second": second, "service": own["id"], "mark": change.get("mark"), "connection": connection.get("id"), "called": time.time(),
                   "lapsed": {"service": third["id"], "mark": waits.get("mark")}}, f)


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
    # An operator changes a service through the released version while it serves. It writes the service as it
    # knows it, without the sign-in setting of the newer version.
    third = [s for s in services if s.get("slug") == LAPSED] if isinstance(services, list) else []
    check("it lists the third service, whose sign-in setting has a change waiting", len(third) == 1, str(services)[:300])
    if third:
        status, answer = api("PATCH", f"/services/{third[0]['id']}", {"owner": "CI, through the release"}, expect=None)
        check("the released version changes that service's owner", status == 200 and answer.get("owner") == "CI, through the release", f"{status} {str(answer)[:300]}")


def again():
    with open(args.state) as f:
        state = json.load(f)
    second, service, mark = state["second"], state["service"], state["mark"]
    # Her token for the API from before the way back lasts 30 seconds in the example realm. The way back takes
    # minutes, but this waits until that time has passed for certain, so that the call below has to renew it:
    # the gateway opens what it kept encrypted before the way back, and Keycloak takes it.
    time.sleep(max(0.0, state["called"] + 40 - time.time()))
    age = time.time() - state["called"]
    check("more time has passed since her last call than her token for the API lasts", age > 35, f"{age:.0f} seconds")
    ran, said = call("erin")
    check("after the way back and forward again, a tool call by the person reaches the API as the account she connected before", ran, said)
    erin = Person(args.url)
    erin.sign_in("erin")
    connection = erin.mine(OWN)
    check("her page shows the same connection as before the way back", connection.get("connected") is True and connection.get("id") == state["connection"], str(connection)[:300])
    shown = api("GET", f"/services/{service}")
    change = shown.get("credential_change") or {}
    check("after the way back and forward again, the change of the sign-in setting still waits, as it was stored",
          change.get("mark") == mark and (change.get("identity") or {}).get("scope") == "openid profile email" and (shown.get("identity") or {}).get("scope") == "openid profile",
          str(shown)[:600])
    status, answer = api("POST", f"/services/{service}/approve-credential-change", {"mark": mark, "note": "CI: by the one who stored it"}, expect=None)
    check("the person who stored it is still refused when they approve it", status == 403, f"{status} {str(answer)[:300]}")
    status, answer = api("POST", f"/services/{service}/approve-credential-change", {"mark": mark, "note": "CI: after the way forward again"}, expect=None, token=second)
    check("the second person, whose token was made before the way back, puts it in effect", status in (200, 204), f"{status} {str(answer)[:300]}")
    shown = api("GET", f"/services/{service}")
    check("the service now holds the setting that waited, and nothing waits",
          (shown.get("identity") or {}).get("scope") == "openid profile email" and not shown.get("credential_change"), str(shown)[:600])
    connection = erin.mine(OWN)
    check("the new setting ended her connection, as it ends every connection", connection.get("connected") is False, str(connection)[:300])
    ended = erin.connect(OWN, "erin.ledger")
    ran, said = call("erin")
    check("she connects again under the new setting, and a call reaches the API as her account", erin.mine(OWN).get("connected") is True and ran, f"{ended} {said}")
    # The third service was written by the released version in between, which dropped the setting the change was stored beside.
    lapsed = state["lapsed"]
    shown = api("GET", f"/services/{lapsed['service']}")
    change = shown.get("credential_change") or {}
    check("the released version's write is there, and the service has lost the sign-in setting that only this version knows",
          shown.get("owner") == "CI, through the release" and not shown.get("identity"), str(shown)[:600])
    check("the change that waited says that the setting it was stored beside is gone", change.get("lapsed") is True and change.get("mark") == lapsed["mark"], str(change)[:400])
    approve = f"/services/{lapsed['service']}/approve-credential-change"
    status, answer = api("POST", approve, {"mark": lapsed["mark"], "note": "CI: after the release wrote the service"}, expect=None, token=second)
    check("the second person is refused with 409 when they approve it, and told why",
          status == 409 and "a setting that the service no longer has" in str(answer), f"{status} {str(answer)[:400]}")
    shown = api("GET", f"/services/{lapsed['service']}")
    check("the change is taken away, and the service has no sign-in setting", not shown.get("credential_change") and not shown.get("identity"), str(shown)[:600])
    status, answer = api("POST", approve, {"mark": lapsed["mark"], "note": "CI: once more"}, expect=None, token=second)
    ended = [r for r in api("GET", f"/audit?q={LAPSED}&limit=500") if r.get("action") == "service.credential.ended"]
    check("a second attempt is refused as well, and the end of the change is on record once, with the reason",
          status == 409 and len(ended) == 1 and "no longer has the setting" in str(ended[0].get("detail")), f"{status} {str(ended)[:500]}")
    one = api("GET", "/services")
    check("the service whose callers reach the API as themselves is still there, with its setting",
          any(s.get("slug") == SLUG and (api("GET", f"/services/{s['id']}").get("identity") or {}).get("mode") == "token_exchange" for s in one), str(one)[:300])
    verify = api("GET", "/audit/verify")
    check("the audit log verifies across the whole trip: what the release wrote, what this version wrote before the way back, and what both wrote since",
          verify.get("ok") is True, str(verify)[:600])
    records = api("GET", f"/audit?q={OWN}&limit=500")
    actions = {r.get("action") for r in records if r.get("outcome") == "ok"}
    check("it holds the storing of the change from before the way back and its approval from after",
          {"service.credential.proposed", "service.credential.approved"} <= actions, str(sorted(a for a in actions if a)))


print({"make": "Rows that only this version knows", "check": "The released version, with rows that only the newer one knows",
       "again": "This version again, after the way back"}[args.what])
{"make": make, "check": after, "again": again}[args.what]()
if failed:
    sys.exit(f"{len(failed)} failed")
