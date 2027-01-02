#!/usr/bin/env python3
"""Rows that only this version knows, for the way back to the released one.

The end-to-end test makes only what the released version also knows, so a rollback after it is
never tried with anything newer in the database. `make` runs against this version and leaves a
service whose callers reach the API as themselves (token exchange), approved and on a server.
`check` runs after the rollback, against the released version: it must still list and show that
service and its server, and find every signature in the audit log good, with the records of the
newer kind among them.

What the released version does with such a service is in docs/deployment.md: it does not know the
setting and calls the API without a credential. This script does not call a tool on it.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

p = argparse.ArgumentParser()
p.add_argument("what", choices=["make", "check"])
p.add_argument("--url", default="http://127.0.0.1:8080", help="the gateway")
p.add_argument("--token", required=True, help="an operator token with the admin role")
p.add_argument("--api", default="http://127.0.0.1:9100", help="the sample API as the gateway reaches it")
p.add_argument("--token-url", default="http://127.0.0.2:9/token", help="a token address on another host than the API; nothing is sent there")
args = p.parse_args()

SLUG = "newer-than-the-release"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # these are local addresses
failed = []


def api(method, path, body=None, expect=(200, 201, 202, 204)):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {args.token}", "Accept": "application/json", "Content-Type": "application/json"}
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


def make():
    service = api("POST", "/services", {"slug": SLUG, "name": "Orders, each caller as themselves", "owner": "CI",
                                        "source_url": f"{args.api}/openapi.json", "auth": {"type": "header", "name": "X-Api-Key"}, "secret": "demo-key"})
    identity = {"mode": "token_exchange", "token_url": args.token_url, "client_id": "kronborg-gateway", "audience": "orders-api", "scope": "orders"}
    api("PUT", f"/services/{service['id']}/credential", {"identity": identity, "secret": "only-for-this-check"})
    now = api("GET", f"/services/{service['id']}")
    revision = api("GET", f"/revisions/{now.get('revision') or service['revision']}")
    api("POST", f"/revisions/{revision['id']}/approve", {"content_hash": revision["content_hash"], "note": "CI: for the way back"})
    api("POST", "/servers", {"slug": SLUG, "name": "Orders, each caller as themselves", "members": [{"service_id": service["id"]}]})
    shown = api("GET", f"/services/{service['id']}")
    check("this version stores that the callers of a service reach its API as themselves",
          (shown.get("identity") or {}).get("mode") == "token_exchange", str(shown)[:400])
    status = api("GET", f"/revisions/{revision['id']}").get("status")
    check("its revision is approved and live", status == "live", str(status))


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
    status, verify = api("GET", "/audit/verify", expect=None)
    check("it finds every signature in the audit log good, the newer version's records among them",
          status == 200 and verify.get("ok") is True, f"{status} {str(verify)[:400]}")
    status, records = api("GET", f"/audit?q={SLUG}&limit=500", expect=None)
    about = [r for r in records if r.get("target") == SLUG] if status == 200 and isinstance(records, list) else []
    check("and it reads the records the newer version wrote about that service, the making of its server among them",
          any(r.get("action") == "server.create" and r.get("outcome") == "ok" for r in about),
          f"{status} {len(about)} about it, {str(records)[:300]}")


print("Rows that only this version knows" if args.what == "make" else "The released version, with rows that only the newer one knows")
make() if args.what == "make" else after()
if failed:
    sys.exit(f"{len(failed)} failed")
