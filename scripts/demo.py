#!/usr/bin/env python3
"""Fills a gateway with sample data: two services, a published server, two agents and some traffic.

    kronborg demo-api &
    KRONBORG_EGRESS_ALLOW=127.0.0.0/8 kronborg serve &
    scripts/demo.py --token kbo_... [--url http://127.0.0.1:8080] [--api http://127.0.0.1:9100]

When the gateway runs in Docker, it reaches the sample API at an address inside Docker's network, which this
script cannot reach on macOS or Windows. Give that address as --api and the published port as --api-direct.

Uses only the standard library. Prints the agent key it creates.
"""

import argparse
import json
import random
import urllib.error
import urllib.request

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--token", required=True, help="operator token with the admin role")
p.add_argument("--url", default="http://127.0.0.1:8080", help="gateway")
p.add_argument("--api", default="http://127.0.0.1:9100", help="sample API as the gateway reaches it")
p.add_argument("--api-direct", help="sample API as this script reaches it (default: the same)")
p.add_argument("--calls", type=int, default=120, help="tool calls to make")
args = p.parse_args()


def request(url, body=None, token=args.token, method=None, headers=()):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(url, data, {"Content-Type": "application/json", "Authorization": f"Bearer {token}", **dict(headers)}, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as f:
            text = f.read()
            return json.loads(text) if text else None
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method or 'POST'} {url}: {e.code} {e.read().decode()}") from None
    except OSError as e:
        reason = getattr(e, "reason", e)
        raise SystemExit(f"{url} cannot be reached from this machine: {reason}. If the gateway runs in Docker, see --api-direct.") from None


def api(method, path, body=None):
    return request(f"{args.url}/api{path}", body, method=method)


def approve(revision, note="", accept=()):
    """Publishes a revision as a reviewer would, who first accepts what the API declares about the operations in `accept`."""
    r = api("GET", f"/revisions/{revision}")
    if accept:
        r = api("PATCH", f"/revisions/{revision}", {"overrides": {name: {"accept_effect": True} for name in accept}})
    api("POST", f"/revisions/{revision}/approve", {"content_hash": r["content_hash"], "note": note})


STATUS = {
    "openapi": "3.0.3",
    "info": {"title": "Status page", "version": "1.2.0"},
    "servers": [{"url": args.api}],
    "paths": {
        "/slow": {"get": {"operationId": "checkRegion", "summary": "Check a region", "description": "Runs a live health check and returns how long it took.",
                          "parameters": [{"name": "ms", "in": "query", "description": "How long the check may take, in milliseconds.", "schema": {"type": "integer", "minimum": 1, "maximum": 200}}]}},
        "/status/{code}": {"get": {"operationId": "getIncident", "summary": "Get an incident", "description": "Returns the current state of one incident by its code.",
                                   "parameters": [{"name": "code", "in": "path", "required": True, "description": "Incident code.", "schema": {"type": "integer"}}]}},
    },
}

shop = api("POST", "/services", {"slug": "orders", "name": "Northwind Orders", "owner": "Commerce team", "source_url": f"{args.api}/openapi.json",
                                 "auth": {"type": "header", "name": "X-Api-Key"}, "secret": "demo-key"})
# The API says that a search only reads and that cancelling can be undone by reopening. The reviewer accepts that,
# so cancelling is a write that can be taken back, and creating an order can be made good by cancelling it.
approve(shop["revision"], "Checked with the commerce team.", accept=("searchOrders", "cancelOrder", "reopenOrder"))
status = api("POST", "/services", {"slug": "status", "name": "Status Page", "owner": "Platform team", "spec": json.dumps(STATUS),
                                   "auth": {"type": "header", "name": "X-Api-Key"}, "secret": "demo-key"})
approve(status["revision"])

keys = {}
AGENTS = (("support-copilot", "Support copilot", "Customer operations", "Answers customers about their orders and starts refunds.", 5000),
          ("nightly-reports", "Nightly reports", "Finance systems", "Reads the day's orders for the sales report.", 0))
for slug, name, owner, purpose, quota in AGENTS:
    c = api("POST", "/agents", {"slug": slug, "name": name, "owner": owner, "purpose": purpose, "daily_quota": quota})
    keys[slug] = (c["id"], api("POST", f"/agents/{c['id']}/keys", {"name": "production", "expires_days": 90})["token"])

SUPPORT = {
    "slug": "support", "name": "Support desk", "instructions": "Look up the order before changing it.",
    "members": [{"service_id": shop["id"]}, {"service_id": status["id"]}],
    "access": [{"subject": f"agent:{keys['support-copilot'][0]}", "max_risk": "destructive"},
               {"subject": f"agent:{keys['nightly-reports'][0]}", "max_risk": "read", "tools": ["orders_*"]},
               {"subject": "group:support", "max_risk": "write"}],
    # Calls that cannot be undone wait for an approver in the console, under Approvals.
    "confirm_by": "inbox",
    "redact": ["credential", "financial", "personal"], "rate_per_minute": 600}
# While this script makes its traffic, a call that waits is answered at once. At the end the server gets the
# usual setting, which holds such a call open for 20 seconds in case an approver decides in that time.
api("POST", "/servers", {**SUPPORT, "approval_wait_seconds": 0})
api("POST", "/servers", {"slug": "everything", "name": "Everything", "mode": "search", "members": [{"service_id": shop["id"]}, {"service_id": status["id"]}],
                         "access": [{"subject": "authenticated", "max_risk": "read"}]})


def call(who, name, arguments):
    version = "2026-07-28"
    meta = {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}}}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments, "_meta": meta}}
    headers = {"MCP-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": name, "Accept": "application/json, text/event-stream"}
    r = urllib.request.Request(f"{args.url}/mcp/support", json.dumps(body).encode(), {"Content-Type": "application/json", "Authorization": f"Bearer {keys[who][1]}", **headers})
    try:
        with urllib.request.urlopen(r) as f:
            return json.load(f)
    except urllib.error.HTTPError as e:
        return json.load(e)


random.seed(7)
menu = [
    (30, "support-copilot", "orders_getOrder", lambda: {"id": random.randint(1001, 1004)}),
    (22, "support-copilot", "orders_listOrders", lambda: {"status": random.choice(["pending", "shipped"])}),
    (14, "nightly-reports", "orders_listOrders", lambda: {"limit": 100}),
    (10, "support-copilot", "orders_getCustomer", lambda: {"id": random.randint(1, 3)}),
    (8, "support-copilot", "status_checkRegion", lambda: {"ms": random.randint(5, 60)}),
    (4, "support-copilot", "orders_refundOrder", lambda: {"id": 1002, "body": {"reason": "Damaged on arrival"}}),
    (4, "nightly-reports", "orders_deleteOrder", lambda: {"id": 1001}),
    (4, "support-copilot", "orders_listOrders", lambda: {"status": "lost"}),
    (3, "support-copilot", "status_getIncident", lambda: {"code": 404}),
]
for _ in range(args.calls):
    _, who, tool, make = random.choices(menu, [m[0] for m in menu])[0]
    call(who, tool, make())

# Four calls that wait for an approver, whatever the traffic above was. The same call twice is one request.
for tool, arguments in (
    ("orders_refundOrder", {"id": 1002, "body": {"reason": "Damaged on arrival"}}),
    ("orders_refundOrder", {"id": 1003, "body": {"reason": "Charged twice"}}),
    ("orders_deleteOrder", {"id": 1001}),
    ("orders_notifyCustomer", {"id": 2, "body": {"subject": "Your refund", "body": "We have refunded the card ending 4242. Write to help@northwind.example with questions."}}),
):
    call("support-copilot", tool, arguments)

api("PUT", "/servers/support", {**SUPPORT, "approval_wait_seconds": 20})

# The sample API changes, and its new definition hides instructions for the model.
request(f"{(args.api_direct or args.api).rstrip('/')}/demo/spec-version/2", {})
api("POST", f"/services/{shop['id']}/check", {})
print(keys["support-copilot"][1])
