#!/usr/bin/env python3
"""End-to-end test: a running gateway, the sample order API, and an agent's view of both.

It does what a team does in its first week: register an API, review it, publish it, connect
clients, make calls that should work and calls that should not, run one agent's job with a
model, an approval, a budget and a stop, change the API behind the gateway's back, and read
the audit log. After each step it looks at the sample API directly,
so a pass means the thing happened (or did not happen) upstream, not that the gateway said so.

    make e2e                             # starts everything, runs this, stops everything

Or against a gateway that is already running:

    examples/orders/e2e.py --url http://localhost:8080 --token kbo_... --api http://172.31.250.10:9100

--api is the sample API as the gateway reaches it. If this script reaches it at another
address, give that with --api-direct. The script creates its own service, servers and
consumers, removes them at the end, and resets the sample API's data. Only the standard
library is needed. It exits 1 if any check fails.
"""

import argparse
import importlib.util
import json
import pathlib
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--url", default="http://127.0.0.1:8080", help="the gateway")
p.add_argument("--token", required=True, help="an operator token with the admin role")
p.add_argument("--api", default="http://127.0.0.1:9100", help="the sample API as the gateway reaches it")
p.add_argument("--api-direct", help="the sample API as this script reaches it (default: the same)")
p.add_argument("--keep", action="store_true", help="leave what the test created, to look at it in the console")
p.add_argument("--no-stop", action="store_true", help="leave out the checks that stop all agent traffic on the gateway for a few seconds")
args = p.parse_args()
API = (args.api_direct or args.api).rstrip("/")
URL = args.url.rstrip("/")

# The second implementation of the digest, written from the specification. The gateway's own is in Rust.
_ref = pathlib.Path(__file__).resolve().parents[2] / "standards" / "reference" / "digest.py"
_spec = importlib.util.spec_from_file_location("reference_digest", _ref)
reference = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reference)

MODERN, LEGACY = "2026-07-28", "2025-11-25"
EFFECT, DIGEST = "io.github.itguruhaseeb/effect", "io.github.itguruhaseeb/digest"
NEEDS_PERSON, PAUSED = -32021, -32030
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # these are local addresses
results = []


def http(method, url, body=None, headers=None, token=None):
    """Returns (status, headers, parsed body). Never raises on an HTTP status."""
    h = {"Accept": "application/json, text/event-stream", **(headers or {})}
    data = None
    if body is not None:
        data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    try:
        r = opener.open(urllib.request.Request(url, data, h, method=method), timeout=30)
    except urllib.error.HTTPError as e:
        r = e
    text = r.read().decode()
    try:
        parsed = json.loads(text) if text else None
    except ValueError:
        parsed = text
    return r.status, r.headers, parsed


def api(method, path, body=None, expect=(200, 201, 202, 204)):
    status, _, v = http(method, f"{URL}/api{path}", body, token=args.token)
    if expect and status not in expect:
        raise SystemExit(f"{method} /api{path} answered {status}: {v}")
    return v if expect else (status, v)


def demo(method="GET", path="/demo/state"):
    return http(method, f"{API}{path}", {} if method == "POST" else None)[2]


def settle():
    """Waits until every replica serves the newest configuration. One instance settles at once.

    A replica does not say which one it is, so this asks often enough to have met each. Behind a
    balancer that takes turns, a few requests would do. A Kubernetes service picks at random: eight
    requests all reach the one of two replicas that is behind once in 256 times, and the checks that
    follow then fail on it. Thirty-two make that once in four thousand million.
    """
    deadline = time.time() + 20
    while time.time() < deadline:
        epochs = [http("GET", f"{URL}/readyz")[2].get("epoch") for _ in range(32)]
        if len(set(epochs)) == 1 and epochs[0] >= settle.newest:
            settle.newest = epochs[0]
            return
        settle.newest = max([settle.newest, *[e for e in epochs if e is not None]])
        time.sleep(0.25)
    raise SystemExit("the replicas did not agree on a configuration within 20 seconds")


settle.newest = 0


class Client:
    """An MCP client of one published server."""

    def __init__(self, slug, key):
        self.url, self.key = f"{URL}/mcp/{slug}", key

    def modern(self, method, params=None, elicits=False):
        params = dict(params or {})
        meta = dict(params.get("_meta", {}))
        meta["io.modelcontextprotocol/protocolVersion"] = MODERN
        meta["io.modelcontextprotocol/clientCapabilities"] = {"elicitation": {}} if elicits else {}
        meta["io.modelcontextprotocol/clientInfo"] = {"name": "e2e", "version": "1"}
        params["_meta"] = meta
        headers = {"MCP-Protocol-Version": MODERN, "Mcp-Method": method}
        if "name" in params:
            headers["Mcp-Name"] = params["name"]
        return http("POST", self.url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, headers, self.key)

    def legacy(self, method, params=None):
        return http("POST", self.url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, {"MCP-Protocol-Version": LEGACY}, self.key)

    def tools(self):
        out, cursor = {}, None
        while True:
            _, _, v = self.modern("tools/list", {"cursor": cursor} if cursor else {})
            for t in v["result"]["tools"]:
                out[t["name"]] = t
            cursor = v["result"].get("nextCursor")
            if not cursor:
                return out

    def call(self, name, arguments, **kw):
        """Returns (result or None, error or None)."""
        _, _, v = self.modern("tools/call", {"name": name, "arguments": arguments, **kw.pop("extra", {})}, **kw)
        return v.get("result"), v.get("error")

    def confirmed(self, name, arguments, answer=True, state=None):
        """Makes a call that asks a person, and answers the question."""
        if state is None:
            result, error = self.call(name, arguments, elicits=True)
            if error or result.get("resultType") != "input_required":
                return result, error, None
            state = result["requestState"]
        extra = {"requestState": state, "inputResponses": {"confirm": {"action": "accept", "content": {"confirm": answer}}}}
        result, error = self.call(name, arguments, elicits=True, extra=extra)
        return result, error, state


def text(result):
    return result["content"][-1]["text"] if result and result.get("content") else ""


def section(title):
    print(f"\n{title}")


def check(what, ok, detail=""):
    results.append(bool(ok))
    print(f"  {'ok  ' if ok else 'FAIL'} {len(results):>2}  {what}" + (f"\n           {detail}" if detail and not ok else ""))
    return ok


def order(order_id):
    return next((o for o in demo()["orders"] if o["id"] == order_id), None)


run = secrets.token_hex(3)
slug = f"orders-{run}"
T = lambda name: f"orders_{run}_{name}"  # noqa: E731  the name agents see
made = {"servers": [], "consumers": [], "services": [], "operators": [], "routes": [], "providers": []}


def server(name, **body):
    s = f"{name}-{run}"
    api("POST", "/servers", {"slug": s, "name": f"E2E {name}", **body})
    made["servers"].append(s)
    return s


def consumer(name, **body):
    """An agent and a key for it. The API called an agent a consumer at first, and the test uses both names."""
    c = api("POST", "/agents", {"slug": f"{name}-{run}", "name": f"E2E {name}", "owner": "E2E", "purpose": "Made by the end-to-end test.", **body})
    made["consumers"].append(c["id"])
    return c["id"], api("POST", f"/consumers/{c['id']}/keys", {"name": "e2e"})["token"]


def turned_away(answers, words):
    """Whether every one of these calls was answered with a tool error that has these words."""
    return all(r and r.get("isError") and words in text(r) for r, _ in answers)


def main():
    section("Setup")
    status, _, ready = http("GET", f"{URL}/readyz")
    check("the gateway is ready", status == 200 and ready.get("ready"), f"{status} {ready}")
    demo("POST", "/demo/reset")
    state = demo()
    check("the sample API answers and starts with four orders", len(state["orders"]) == 4 and state["requests"] == 0, str(state)[:200])
    status, _, _ = http("GET", f"{URL}/api/services")
    check("the admin API refuses a request without a token", status == 401, str(status))

    section("Register and review")
    svc = api("POST", "/services", {"slug": slug, "name": "Northwind Orders (e2e)", "owner": "E2E", "source_url": f"{args.api}/openapi.json",
                                    "auth": {"type": "header", "name": "X-Api-Key"}, "secret": "demo-key"})
    made["services"].append(svc["id"])
    rev = api("GET", f"/revisions/{svc['revision']}")
    tools = {t["name"]: t for t in rev["effective"]}
    check("the definition compiles into ten tools that wait for review", rev["status"] == "pending" and len(tools) == 10, f"{rev['status']} {sorted(tools)}")
    bot_id, bot = consumer("agent")
    # On this server the person at the agent's client is asked, as in 0.1. The approvals inbox has a section of its own.
    ops = server("ops", confirm_by="client", members=[{"service_id": svc["id"]}], redact=["credential", "financial", "personal"],
                 access=[{"subject": f"consumer:{bot_id}", "max_risk": "destructive"}])
    settle()
    agent = Client(ops, bot)
    check("nothing is served before a person approves", agent.tools() == {}, str(list(agent.tools())))

    declared = {n: (t["risk"], (t.get("declared") or {}).get("class"), (t.get("declared") or {}).get("in_force")) for n, t in tools.items()}
    check("a POST that only reads is declared as a read, and that claim waits for the reviewer",
          declared["searchOrders"] == ("write", "read", False), str(declared["searchOrders"]))
    check("\"cancel\" sounds destructive and is declared reversible: also a claim that waits",
          declared["cancelOrder"] == ("destructive", "reversible", False), str(declared["cancelOrder"]))
    check("sending a message is declared irreversible, and that raises the risk at once",
          declared["notifyCustomer"] == ("destructive", "irreversible", True), str(declared["notifyCustomer"]))
    refund = tools["refundOrder"].get("declared") or {}
    check("a refund declares a preview, and that is a claim that waits for the reviewer too",
          refund.get("preview") == {"parameter": "dry_run", "value": True} and refund.get("preview_accepted") is False, str(refund))

    seen = rev["content_hash"]
    edited = api("PATCH", f"/revisions/{rev['id']}", {"overrides": {"searchOrders": {"accept_effect": True}, "cancelOrder": {"accept_effect": True}}})
    after = {t["name"]: t for t in edited["effective"]}
    check("the reviewer accepts both claims, and the risks follow the declarations",
          (after["searchOrders"]["risk"], after["cancelOrder"]["risk"]) == ("read", "write"), f"{after['searchOrders']['risk']} {after['cancelOrder']['risk']}")
    status, _ = api("POST", f"/revisions/{rev['id']}/approve", {"content_hash": seen}, expect=None)
    check("an approval of what the reviewer saw before the edit is refused", status == 409, str(status))
    api("POST", f"/revisions/{rev['id']}/approve", {"content_hash": edited["content_hash"], "note": "e2e"})
    settle()

    section("Connect")
    listed = agent.tools()
    check("a client on the 2026-07-28 protocol lists ten tools", len(listed) == 10, str(sorted(listed)))
    _, _, init = agent.legacy("initialize", {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
    _, _, old = agent.legacy("tools/list")
    check("a client on the 2025-11-25 protocol gets the same ten at the same address",
          init["result"]["protocolVersion"] == LEGACY and {t["name"] for t in old["result"]["tools"]} == set(listed), str(init)[:200])
    status, headers, _ = http("POST", agent.url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    check("a request without a key gets 401 and is told where to authenticate", status == 401 and "WWW-Authenticate" in headers, f"{status} {dict(headers)}")
    status, _, _ = Client(ops, "kbk_not-a-real-key-0000000000000000000000000000").modern("tools/list")
    check("a wrong key gets 401", status == 401, str(status))

    section("What the tools say about themselves")
    wrong = [n for n, t in listed.items() if t.get("_meta", {}).get(DIGEST) != reference.digest(t)]
    check("every tool publishes a digest, and an independent implementation computes the same value", not wrong, str(wrong))
    e = lambda n: listed[T(n)].get("_meta", {}).get(EFFECT)  # noqa: E731
    a = lambda n: listed[T(n)]["annotations"]  # noqa: E731
    check("the accepted read is marked read-only", a("searchOrders")["readOnlyHint"] is True and e("searchOrders")["class"] == "read", str(a("searchOrders")))
    check("cancelling names the tool that undoes it and for how long",
          e("cancelOrder") and e("cancelOrder")["class"] == "reversible" and e("cancelOrder")["undo"] == {"by": "restore", "tool": T("reopenOrder"), "within": "P7D"}, str(e("cancelOrder")))
    check("creating can be compensated by cancelling", e("createOrder")["class"] == "compensable" and e("createOrder")["undo"]["tool"] == T("cancelOrder"), str(e("createOrder")))
    check("a refund is marked as leaving the API, and agents are not told of its preview while nobody accepted it",
          a("refundOrder")["openWorldHint"] is True and e("refundOrder")["external"] == ["payment"] and "preview" not in e("refundOrder"), str(e("refundOrder")))
    check("deleting is destructive and has no undo", a("deleteOrder")["destructiveHint"] is True and "undo" not in e("deleteOrder"), str(e("deleteOrder")))

    section("Calls that should work")
    before = demo()["requests"]
    result, error = agent.call(T("getOrder"), {"id": 1001})
    check("a read returns the order as text and as structured content",
          not error and result["isError"] is False and result["structuredContent"]["id"] == 1001 and json.loads(text(result)) == result["structuredContent"], str(error or result)[:300])
    result, error = agent.call(T("searchOrders"), {"body": {"status": "pending"}})
    check("the search finds the two pending orders", not error and [o["id"] for o in result["structuredContent"]["orders"]] == [1002, 1003], str(error or result)[:300])
    result, error = agent.call(T("createOrder"), {"body": {"customer_id": 2, "items": [{"sku": "MUG-11", "quantity": 2}]}})
    new = (result or {}).get("structuredContent", {}).get("id")
    check("a write creates an order in the sample API", not error and new == 1005 and order(1005) is not None, str(error or result)[:300])
    check("exactly three requests reached the sample API", demo()["requests"] == before + 3, f"{demo()['requests'] - before}")
    result, error = agent.call(T("cancelOrder"), {"id": 1005})
    cancelled = order(1005)["status"]
    result2, _ = agent.call(T("reopenOrder"), {"id": 1005})
    check("cancelling needs no person once accepted, and the declared undo restores the order",
          not error and cancelled == "cancelled" and order(1005)["status"] == "pending", f"{error} {cancelled} {order(1005)}")

    section("Calls that should be stopped")
    before = demo()["requests"]
    result, error = agent.call(T("getOrder"), {"id": "1001; DROP TABLE orders"})
    check("arguments that do not fit the schema are refused before the API is called",
          (error or result["isError"]) and demo()["requests"] == before, str(error or result)[:300])
    result, error = agent.call(T("getCustomer"), {"id": 1})
    c = (result or {}).get("structuredContent", {})
    check("card number, API key and email are masked in the answer",
          (c.get("card_number"), c.get("api_key"), c.get("email")) == ("[redacted:financial]", "[redacted:credential]", "[redacted:personal]") and "4111" not in json.dumps(result), str(c))

    before = demo()["requests"]
    result, error = agent.call(T("deleteOrder"), {"id": 1004})
    check("a destructive call from a client that cannot ask a person is refused", error and error["code"] == NEEDS_PERSON, str(error or result)[:300])
    _, _, v = agent.legacy("tools/call", {"name": T("deleteOrder"), "arguments": {"id": 1004}})
    check("an older client is refused as well, with an explanation", "needs a person" in text(v.get("result")), str(v)[:300])
    result, error, state = agent.confirmed(T("deleteOrder"), {"id": 1004}, answer=False)
    check("when the person says no, nothing happens", "declined" in text(result) and order(1004) is not None and demo()["requests"] == before, str(error or result)[:300])
    result, error, _ = agent.confirmed(T("deleteOrder"), {"id": 1003}, state=state)
    check("an approval for one order cannot be used for another", "different call" in text(result) and order(1003) is not None, str(error or result)[:300])
    result, error, state = agent.confirmed(T("deleteOrder"), {"id": 1004})
    check("when the person says yes, the order is deleted", not error and result["isError"] is False and order(1004) is None, str(error or result)[:300])
    result, error, _ = agent.confirmed(T("deleteOrder"), {"id": 1004}, state=state)
    check("the same approval cannot be used twice", "already used" in text(result), str(error or result)[:300])

    before, status_before = demo()["requests"], order(1001)["status"]
    result, error = agent.call(T("refundOrder"), {"id": 1001, "dry_run": True, "body": {"reason": "Damaged"}})
    check("a preview that no reviewer accepted is treated like the refund itself: it needs a person",
          error and error["code"] == NEEDS_PERSON and demo()["requests"] == before, str(error or result)[:300])
    copy = api("POST", f"/services/{svc['id']}/edit", {})["revision"]
    accepted = api("PATCH", f"/revisions/{copy}", {"overrides": {**api("GET", f"/revisions/{copy}")["overrides"], "refundOrder": {"accept_effect": True, "accept_preview": True}}})
    api("POST", f"/revisions/{copy}/approve", {"content_hash": accepted["content_hash"], "note": "e2e: preview accepted"})
    settle()
    offered = agent.tools()[T("refundOrder")]["_meta"][EFFECT].get("preview")
    result, error = agent.call(T("refundOrder"), {"id": 1001, "dry_run": True, "body": {"reason": "Damaged"}})
    check("once a reviewer accepted it, the preview is published, runs without a person and changes nothing",
          offered == {"argument": "dry_run", "value": True} and not error and result["structuredContent"].get("dry_run") is True
          and order(1001)["status"] == status_before, f"{offered} {str(error or result)[:300]}")
    result, error = agent.call(T("refundOrder"), {"id": 1001, "body": {"reason": "Damaged"}})
    check("the refund itself still needs a person", error and error["code"] == NEEDS_PERSON and order(1001)["status"] == status_before, str(error or result)[:300])
    result, error, _ = agent.confirmed(T("notifyCustomer"), {"id": 2, "body": {"subject": "Your order", "body": "It ships today."}})
    check("a message goes out only after a person confirms", not error and result["isError"] is False and len(demo()["outbox"]) == 1, f"{error or result} {demo()['outbox']}"[:300])

    section("Who may do what")
    reader_id, reader = consumer("reader")
    capped_id, capped = consumer("capped", daily_quota=2)
    narrow = server("narrow", members=[{"service_id": svc["id"], "exclude": ["reopenOrder"]}],
                    access=[{"subject": f"agent:{reader_id}", "max_risk": "read"}, {"subject": f"agent:{capped_id}", "max_risk": "read"},
                            {"subject": f"consumer:{bot_id}", "max_risk": "destructive"}])
    limited = server("limited", members=[{"service_id": svc["id"]}], rate_per_minute=3, access=[{"subject": f"consumer:{reader_id}", "max_risk": "read"}])
    search = server("search", mode="search", confirm_by="client", members=[{"service_id": svc["id"]}], access=[{"subject": f"consumer:{bot_id}", "max_risk": "destructive"}])
    settle()
    read_only = Client(narrow, reader).tools()
    check("a consumer limited to reads sees the four read tools and nothing else",
          set(read_only) == {T(n) for n in ("getCustomer", "getOrder", "listOrders", "searchOrders")}, str(sorted(read_only)))
    before = demo()["requests"]
    result, error = Client(narrow, reader).call(T("createOrder"), {"body": {"customer_id": 1, "items": [{"sku": "PEN-01", "quantity": 1}]}})
    check("a tool the consumer may not use cannot be called by guessing its name", (error or result["isError"]) and demo()["requests"] == before, str(error or result)[:300])
    result, error = Client(ops, reader).call(T("getOrder"), {"id": 1001})
    check("a key is worth nothing on a server that does not list its consumer", bool(error) or result["isError"], str(error or result)[:300])
    there = Client(narrow, bot).tools()[T("cancelOrder")]
    check("on a server without the undo tool, cancelling counts as irreversible and destructive",
          there["_meta"][EFFECT]["class"] == "irreversible" and "undo" not in there["_meta"][EFFECT] and there["annotations"]["destructiveHint"] is True
          and there["_meta"][DIGEST] != listed[T("cancelOrder")]["_meta"][DIGEST], str(there.get("_meta")))
    answers = [Client(limited, reader).call(T("getOrder"), {"id": 1001})[0] for _ in range(8)]
    refused = sum("Rate limit" in text(r) for r in answers if r)
    # Five of eight, also when a minute of the clock turns during the loop: the limit looks at the last 60 seconds.
    check("a server limited to three calls a minute refuses the rest", refused == 5, f"{refused} of 8 refused")
    answers = [Client(narrow, capped).call(T("getOrder"), {"id": 1001})[0] for _ in range(4)]
    check("an agent with two calls a day gets two and is refused after them",
          [bool(r) and r["isError"] for r in answers] == [False, False, True, True] and "quota" in text(answers[2]).lower(), str(answers)[:300])
    finder = Client(search, bot)
    two = finder.tools()
    result, error = finder.call("search_tools", {"query": "refund a customer's card"})
    found = [t["name"] for t in (result or {}).get("structuredContent", {}).get("tools", [])]
    check("in search mode the client sees two tools and finds the refund tool with a query", set(two) == {"search_tools", "call_tool"} and found[:1] == [T("refundOrder")], f"{sorted(two)} {found}")
    result, error = finder.call("call_tool", {"name": T("getOrder"), "arguments": {"id": 1002}})
    check("a tool found by search can be called", not error and result["structuredContent"]["id"] == 1002, str(error or result)[:300])
    _, _, v = finder.modern("tools/call", {"name": "call_tool", "arguments": {"name": T("deleteOrder"), "arguments": {"id": 1002}}})
    check("the same rules apply through search: deleting still needs a person", v.get("error", {}).get("code") == NEEDS_PERSON and order(1002) is not None, str(v)[:300])

    section("Calls that wait for an approver")
    approver = api("POST", "/operators", {"name": f"e2e-approver-{run}", "roles": ["approver"]})
    made["operators"].append(approver["operator"]["id"])
    held = server("inbox", confirm_by="inbox", approval_wait_seconds=0, members=[{"service_id": svc["id"]}], redact=["credential", "financial", "personal"],
                  access=[{"subject": f"agent:{bot_id}", "max_risk": "destructive"}])
    either = server("either", members=[{"service_id": svc["id"]}], access=[{"subject": f"agent:{bot_id}", "max_risk": "destructive"}])
    settle()
    waiter = Client(held, bot)

    def as_approver(method, path, body=None):
        status, _, v = http(method, f"{URL}/api{path}", body, token=approver["token"])
        return status, v

    def waits(result, error):
        c = (result or {}).get("structuredContent", {})
        return c.get("approval_id") if not error and result["isError"] is False and c.get("status") == "waiting_for_approval" else None

    orders = []
    for _ in range(2):
        result, _ = agent.call(T("createOrder"), {"body": {"customer_id": 2, "items": [{"sku": "PEN-01", "quantity": 1}]}})
        orders.append(result["structuredContent"]["id"])
    first, second = orders
    before = demo()["requests"]
    request = waits(*waiter.call(T("deleteOrder"), {"id": first}))
    check("on a server that asks an approver, a destructive call waits, and nothing reaches the API",
          bool(request) and order(first) is not None and demo()["requests"] == before, str(request))
    _, _, v = waiter.legacy("tools/call", {"name": T("deleteOrder"), "arguments": {"id": first}})
    check("asking again, also as an older client, finds the same request", waits(v.get("result"), v.get("error")) == request, str(v)[:300])
    other = waits(*waiter.call(T("deleteOrder"), {"id": second}))
    check("a call with other arguments is a request of its own", bool(other) and other != request, str(other))
    _, inbox = as_approver("GET", "/approvals")
    mine = next((r for r in inbox.get("waiting", []) if r["id"] == request), {})
    check("the approver sees the tool, the agent, that it cannot be undone, and the argument",
          (mine.get("tool"), mine.get("risk"), mine.get("effect", {}).get("class")) == (T("deleteOrder"), "destructive", "irreversible")
          and mine.get("agent", {}).get("owner") == "E2E" and [(a["name"], a["value"]) for a in mine.get("arguments", {}).get("lines", [])] == [("id", str(first))], str(mine)[:400])
    status, _ = as_approver("POST", f"/approvals/{other}/refuse", {"note": "Not this one"})
    result, error = waiter.call(T("deleteOrder"), {"id": second})
    check("a refused call is told so with the approver's note, and does not run",
          status == 200 and not error and result["isError"] is True and "Not this one" in text(result) and order(second) is not None, str(error or result)[:300])
    status, _ = as_approver("POST", f"/approvals/{request}/approve", {})
    late, _ = as_approver("POST", f"/approvals/{request}/refuse", {})
    check("an approval is recorded, and a second decision on the same request is refused", (status, late) == (200, 409), f"{status} {late}")
    result, error = waiter.call(T("deleteOrder"), {"id": second})
    check("the approval of one call runs no other", (error or result["isError"]) and order(second) is not None, str(error or result)[:300])
    result, error = waiter.call(T("deleteOrder"), {"id": first})
    check("the approved call, sent again, runs", not error and result["isError"] is False and order(first) is None and demo()["requests"] == before + 1,
          f"{error or result} {demo()['requests'] - before}"[:300])
    again = waits(*waiter.call(T("deleteOrder"), {"id": first}))
    check("the approval is used up: the same call asks anew", bool(again) and again != request and demo()["requests"] == before + 1, str(again))
    _, used = as_approver("GET", f"/approvals/{request}")
    check("once the call has run, its values are gone from the request", used.get("status") == "used" and "arguments" not in used and used.get("argument_names") == ["id"], str(used)[:300])
    as_approver("POST", f"/approvals/{again}/refuse", {"note": "The end-to-end test tidies up"})
    result, error = Client(either, bot).call(T("deleteOrder"), {"id": second})
    asked_here = waits(result, error)
    result, error, _ = Client(either, bot).confirmed(T("deleteOrder"), {"id": second}, answer=False)
    check("on a new server, a client that cannot ask is sent to the approver, and one that can ask is asked itself",
          bool(asked_here) and "declined" in text(result) and order(second) is not None, f"{asked_here} {error or result}"[:300])
    as_approver("POST", f"/approvals/{asked_here}/refuse", {"note": "The end-to-end test tidies up"})

    section("One job from beginning to end: a model, tools, an approval, the budget and a stop")
    # What the release has to show in five minutes: an agent asks a model, reads an order, asks for something
    # that cannot be undone, waits while another person approves it, runs into its budget, and is stopped.
    # Every request carries one run name, and the run's page has all of it in order.
    story_id, story = consumer("story")
    caller = f"consumer:story-{run}"
    provider = api("POST", "/model-providers", {"slug": f"mock-{run}", "name": "E2E mock provider", "format": "openai", "base_url": f"{args.api.rstrip('/')}/mock/openai/v1",
                                                 "models": ["mock-small"], "secret": "mock-provider-key", "prices": {"mock-small": {"input": 0.15, "output": 0.6}}})
    made["providers"].append(provider["id"])
    route = api("POST", "/model-routes", {"slug": f"llm-{run}", "name": "E2E models", "providers": [provider["id"]],
                                          "access": [{"subject": f"agent:{story_id}", "models": ["mock-small"]}]})
    made["routes"].append(route["id"])
    desk = server("desk", confirm_by="inbox", approval_wait_seconds=20, members=[{"service_id": svc["id"]}], access=[{"subject": f"agent:{story_id}", "max_risk": "destructive"}])
    settle()
    job = {"X-Kronborg-Run": f"job-{run}"}

    def ask(question):
        """One request to the model through the gateway. Returns (status, answer)."""
        status, _, v = http("POST", f"{URL}/models/llm-{run}/v1/chat/completions", {"model": "mock-small", "messages": [{"role": "user", "content": question}]}, job, story)
        return status, v

    def use(name, arguments):
        """One tool call of the job. Returns (result, error, seconds it took)."""
        meta = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}, "io.modelcontextprotocol/clientInfo": {"name": "e2e", "version": "1"}}
        began = time.monotonic()
        _, _, v = http("POST", f"{URL}/mcp/{desk}", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments, "_meta": meta}},
                       {"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/call", "Mcp-Name": name, **job}, story)
        return v.get("result"), v.get("error"), time.monotonic() - began

    def held(name, arguments):
        """Sends a call that the gateway holds, and waits until its request is in the inbox. Returns (thread, answer, request id)."""
        answer = []
        thread = threading.Thread(target=lambda: answer.append(use(name, arguments)))
        thread.start()
        deadline = time.time() + 10
        while time.time() < deadline:
            found = [r["id"] for r in as_approver("GET", "/approvals")[1].get("waiting", []) if r["caller"] == caller and r["tool"] == name]
            if found:
                return thread, answer, found[0]
            time.sleep(0.2)
        thread.join()
        return thread, answer, None

    mock = lambda: len(demo("GET", "/mock/state")["requests"])  # noqa: E731
    reached = mock()
    status, v = ask("A customer writes that an order arrived broken. What do I look up?")
    seen = demo("GET", "/mock/state")["requests"]
    check("the agent's question reaches the model provider with the provider's key, not the agent's",
          status == 200 and v["choices"][0]["message"]["content"] and len(seen) == reached + 1 and seen[-1]["credential"] == "the mock's", f"{status} {v}"[:300])
    result, _ = agent.call(T("createOrder"), {"body": {"customer_id": 3, "items": [{"sku": "PEN-01", "quantity": 1}]}})
    broken = result["structuredContent"]["id"]
    result, error, _ = use(T("getOrder"), {"id": broken})
    check("it reads the order", not error and result["isError"] is False and result["structuredContent"]["id"] == broken, str(error or result)[:300])

    before = demo()["requests"]
    thread, answer, request = held(T("deleteOrder"), {"id": broken})
    check("what cannot be undone is held: the call stays open, its request is in the inbox, and nothing reaches the API",
          bool(request) and thread.is_alive() and order(broken) is not None and demo()["requests"] == before, f"{request} {answer}"[:300])
    status, decided = as_approver("POST", f"/approvals/{request}/approve", {"note": "Checked the photo"})
    thread.join()
    result, error, took = answer[0]
    check("once another operator approves, the held call itself returns the result",
          status == 200 and decided.get("by_key_issuer") is False and not error and result["isError"] is False and order(broken) is None and took < 15, f"{status} {error or result} {took:.1f}s"[:300])

    used = api("GET", f"/agents/{story_id}/budget")["used"]
    api("PUT", f"/agents/{story_id}/budget", {"daily_tokens": used["tokens"] + 10})
    time.sleep(1)
    reached = mock()
    status, v = ask("Write one sentence for the customer.")
    check("over its daily budget the agent's next question is refused, and the provider is not asked",
          status == 429 and v["error"]["code"] == "insufficient_quota" and "budget" in v["error"]["message"] and mock() == reached, f"{status} {v}"[:300])
    result, error, _ = use(T("getOrder"), {"id": 1001})
    check("the budget is for models: its tools still answer", not error and result["isError"] is False, str(error or result)[:300])
    api("PUT", f"/agents/{story_id}/budget", {"daily_tokens": 0})
    time.sleep(1)
    status, v = ask("Write one sentence for the customer.")
    check("with the budget lifted the model answers again", status == 200 and mock() == reached + 1, f"{status} {v}"[:300])

    result, _ = agent.call(T("createOrder"), {"body": {"customer_id": 3, "items": [{"sku": "PEN-01", "quantity": 2}]}})
    kept = result["structuredContent"]["id"]
    before = demo()["requests"]
    thread, answer, request = held(T("deleteOrder"), {"id": kept})
    paused_at = time.monotonic()
    api("POST", f"/agents/{story_id}/pause", {"reason": "It deletes too much"})
    thread.join()
    result, error, _ = answer[0]
    ended = time.monotonic() - paused_at
    stopped = lambda result, error: "paused this agent" in (text(result) if result else (error or {}).get("message", ""))  # noqa: E731
    check("a pause ends the held call within three seconds, and nothing runs",
          bool(request) and stopped(result, error) and ended < 3 and order(kept) is not None and demo()["requests"] == before, f"{ended:.1f}s {error or result}"[:300])
    time.sleep(2)
    reached = mock()
    result, error, _ = use(T("getOrder"), {"id": 1001})
    status, v = ask("Anything else?")
    check("paused, its next tool call and its next question are both refused, and neither the API nor the provider is reached",
          stopped(result, error) and status == 403 and v["error"]["code"] == "agent_paused" and demo()["requests"] == before and mock() == reached, f"{error or result} {status} {v}"[:400])
    status, _ = as_approver("POST", f"/approvals/{request}/approve", {})
    result, error, _ = use(T("deleteOrder"), {"id": kept})
    check("an approval given during the pause runs nothing while the pause holds", stopped(result, error) and order(kept) is not None, f"{status} {error or result}"[:300])
    api("POST", f"/agents/{story_id}/resume", {"reason": "Looked into it"})
    time.sleep(2)
    result, error, _ = use(T("deleteOrder"), {"id": kept})
    check("after the resume the approved call runs", status == 200 and not error and result["isError"] is False and order(kept) is None, f"{status} {error or result}"[:300])

    time.sleep(1)
    status, page = as_approver("GET", f"/runs/one?caller={caller}&run=job-{run}")
    steps = page.get("steps", []) if status == 200 else []
    kinds = [(s["type"], s.get("outcome") or s.get("action")) for s in steps]
    models, tools = [s for s in steps if s["type"] == "model"], [s for s in steps if s["type"] == "tool"]
    check("the run's page has the whole job: every question, every tool call, both decisions, the pause and the resume",
          status == 200 and len(models) == 4 and len(tools) == 9 and sum(s["type"] == "approval" for s in steps) == 2 and sum(s["type"] == "stop" for s in steps) == 2
          and page["totals"]["waiting_for_approval"] == 0, f"{status} {kinds}"[:600])
    check("in the order it happened, with what was refused and why",
          [s["outcome"] for s in models] == ["ok", "budget_exceeded", "ok", "paused"]
          and [s["outcome"] for s in tools] == ["ok", "approval_requested", "ok", "ok", "approval_requested", "paused", "paused", "paused", "ok"]
          and [s["at"] for s in steps] == sorted(s["at"] for s in steps), str(kinds)[:600])
    check("the page names who approved, and keeps argument names and no values",
          any(f"e2e-approver-{run}" in json.dumps(s) for s in steps if s["type"] == "approval") and all(s.get("arguments") in (["id"], None) for s in tools)
          and "Checked the photo" not in json.dumps(tools), json.dumps(steps)[:600])

    def values(v):
        """Every value in an answer, whatever it is nested in."""
        if isinstance(v, dict):
            return [x for item in v.values() for x in values(item)]
        return [x for item in v for x in values(item)] if isinstance(v, list) else [v]

    said = json.dumps(page)
    check("nothing on the page is a value the agent sent: not the order's number, not a word of its questions",
          broken not in values(page) and str(broken) not in values(page)
          and not any(text in said for text in ("arrived broken", "one sentence for the customer", "Anything else")), said[:600])

    section("Taking a call back")
    # The agent cancels an order on a server that keeps arguments for undo. An approver takes the call back
    # from the list of the agent's calls, once. A call that cannot be undone offers nothing.
    keeper = server("keeper", keep_for_undo=True, confirm_at=None, members=[{"service_id": svc["id"]}], access=[{"subject": f"agent:{story_id}", "max_risk": "destructive"}])
    settle()
    hand = Client(keeper, story)
    result, _ = hand.call(T("createOrder"), {"body": {"customer_id": 1, "items": [{"sku": "LAMP-02", "quantity": 1}]}})
    wrong, gone = result["structuredContent"]["id"], None
    result, _ = hand.call(T("createOrder"), {"body": {"customer_id": 1, "items": [{"sku": "LAMP-02", "quantity": 1}]}})
    gone = result["structuredContent"]["id"]
    hand.call(T("cancelOrder"), {"id": wrong})
    hand.call(T("deleteOrder"), {"id": gone})
    # A call's record is written a moment after its answer, and the list may be asked of the other replica:
    # ask until both calls are in it, for five seconds at most.
    in_list_by = time.time() + 5
    while True:
        _, calls = as_approver("GET", f"/runs/outside?caller={caller}")
        on_keeper = [s for s in calls.get("steps", []) if s.get("server") == keeper]
        cancel = next((s for s in on_keeper if s["tool"] == T("cancelOrder")), {})
        delete = next((s for s in on_keeper if s["tool"] == T("deleteOrder")), {})
        if (cancel and delete) or time.time() > in_list_by:
            break
        time.sleep(0.2)
    kept = cancel.get("undo", {})
    check("the cancelled order's call can be undone by an approver, and the deleted order's call cannot",
          order(wrong)["status"] == "cancelled" and kept.get("state") == "open" and kept.get("may") is True and delete.get("outcome") == "ok" and "undo" not in delete,
          f"{cancel} {delete}"[:400])
    status, seen = as_approver("GET", f"/undo/{kept.get('id')}?whole=true")
    sends = [(line["name"], line["value"]) for line in seen.get("sends", {}).get("lines", [])]
    check("the approver sees what undoing does and exactly what is sent",
          status == 200 and seen.get("offered") is True and seen["undo"]["tool"] == T("reopenOrder") and seen["undo"]["text"].startswith("Restores") and sends == [("id", str(wrong))],
          f"{status} {seen}"[:400])
    refused = [http("GET", f"{URL}/api/undo/{kept.get('id')}", None, token=t)[0] for t in (story, approver["token"] + "x")]
    reached = demo()["requests"]
    status, done = as_approver("POST", f"/undo/{kept.get('id')}/run", {"digest": seen.get("digest", "")})
    check("the undo restores the order at the API, with one request",
          status == 200 and done.get("outcome") == "ok" and order(wrong)["status"] == "pending" and demo()["requests"] == reached + 1 and refused == [401, 401],
          f"{status} {done} {refused}"[:400])
    again = [as_approver("POST", f"/undo/{kept.get('id')}/run", {"digest": seen.get("digest", ""), "again": True})[0] for _ in range(3)]
    check("a call is undone once: pressing again sends nothing", again == [409, 409, 409] and demo()["requests"] == reached + 1 and order(wrong)["status"] == "pending", str(again))
    undone = [r for r in api("GET", "/audit?kind=admin&limit=50") if r["action"] in ("undo.start", "undo.end") and r["detail"].get("undo", {}).get("id") == kept.get("id")]
    _, calls = as_approver("GET", f"/runs/outside?caller={caller}")
    after = next((s.get("undo", {}) for s in calls.get("steps", []) if s.get("server") == keeper and s["tool"] == T("cancelOrder")), {})
    check("the log has the start and the end under the approver's name, with no value, and the agent's calls say who undid it",
          sorted(r["action"] for r in undone) == ["undo.end", "undo.start"] and all(r["actor"] == f"operator:e2e-approver-{run}" for r in undone)
          and not any(wrong in values(r) or str(wrong) in values(r) for r in undone)
          and after.get("state") == "done" and after.get("last", {}).get("by") == f"operator:e2e-approver-{run}", f"{undone} {after}"[:500])

    section("Stopping an agent")
    why = "Its owner asked for it while a fault is looked into"
    api("POST", f"/agents/{reader_id}/pause", {"reason": why})
    # A replica that did not take the pause itself learns of it within two seconds, so the test asks until then.
    told = time.time() + 2
    while True:
        status, _, v = Client(narrow, reader).modern("tools/list")
        if status == 403 or time.time() > told:
            break
        time.sleep(0.2)
    check("a paused agent that asks for its tools is told that an operator paused it, and gets no list",
          status == 403 and v.get("error", {}).get("code") == PAUSED and "paused this agent" in v["error"]["message"] and "result" not in v, f"{status} {v}"[:300])
    time.sleep(2)
    before = demo()["requests"]
    answers = [Client(narrow, reader).call(T("getOrder"), {"id": 1001}) for _ in range(8)]
    check("two seconds after the pause, none of its calls reaches the API, whichever replica takes it",
          turned_away(answers, "paused this agent") and demo()["requests"] == before, f"{answers} {demo()['requests'] - before}"[:300])
    check("the agent is not told the reason", why not in json.dumps([answers, v]))
    result, error = Client(narrow, bot).call(T("getOrder"), {"id": 1001})
    check("another agent on the same server goes on working", not error and result["isError"] is False, str(error or result)[:300])
    shown = next(a for a in api("GET", "/agents") if a["id"] == reader_id)
    check("the gateway shows who paused the agent, when and why",
          shown["status"] == "paused" and shown.get("pause_reason") == why and shown.get("paused_by") and shown.get("paused_at"), str(shown)[:300])
    api("POST", f"/agents/{reader_id}/resume", {"reason": "The fault is fixed"})
    time.sleep(2)
    answers = [Client(narrow, reader).call(T("getOrder"), {"id": 1001}) for _ in range(8)]
    check("after an administrator resumes it, the agent works again", all(r and r["isError"] is False for r, _ in answers), str(answers)[:300])
    if not args.no_stop:
        status, v = api("POST", "/stop", {"reason": why}, expect=None)
        check("stopping all agent traffic is refused without the words that confirm it", status == 400 and api("GET", "/stop")["stop"] is None, f"{status} {v}")
        api("POST", "/stop", {"reason": why, "confirm": "stop everything"})
        time.sleep(2)
        before = demo()["requests"]
        answers = [Client(ops, bot).call(T("getOrder"), {"id": 1001}) for _ in range(4)] + [Client(narrow, reader).call(T("getOrder"), {"id": 1001}) for _ in range(4)]
        check("with everything stopped no agent gets through, and operators still do",
              turned_away(answers, "stopped all agent traffic") and demo()["requests"] == before and api("GET", "/stop")["stop"]["reason"] == why, f"{answers}"[:300])
        api("POST", "/stop/resume", {"reason": "The test is over"})
        time.sleep(2)
        answers = [Client(ops, bot).call(T("getOrder"), {"id": 1001}) for _ in range(4)] + [Client(narrow, reader).call(T("getOrder"), {"id": 1001}) for _ in range(4)]
        check("after the resume the agents work again", all(r and r["isError"] is False for r, _ in answers), str(answers)[:300])

    section("Stopping a service")
    # A second service on the same server, so that the stop is seen to hold for one and not for the other.
    incidents = {"openapi": "3.0.3", "info": {"title": "Status page", "version": "1.0.0"}, "servers": [{"url": args.api}],
                 "paths": {"/status/{code}": {"get": {"operationId": "getIncident", "summary": "Get an incident", "description": "Returns the state of one incident by its code.",
                                                      "parameters": [{"name": "code", "in": "path", "required": True, "description": "Incident code.", "schema": {"type": "integer"}}]}}}}
    other = api("POST", "/services", {"slug": f"status-{run}", "name": "Status page (e2e)", "owner": "E2E", "spec": json.dumps(incidents),
                                      "auth": {"type": "header", "name": "X-Api-Key"}, "secret": "demo-key"})
    made["services"].append(other["id"])
    api("POST", f"/revisions/{other['revision']}/approve", {"content_hash": api("GET", f"/revisions/{other['revision']}")["content_hash"], "note": "e2e"})
    both = server("both", members=[{"service_id": svc["id"]}, {"service_id": other["id"]}], access=[{"subject": f"agent:{bot_id}", "max_risk": "read"}])
    settle()
    incident = f"status_{run}_getIncident"
    result, error = Client(both, bot).call(incident, {"code": 200})
    check("a second service on the same server answers", not error and result["isError"] is False, str(error or result)[:300])
    why = "The vendor reported a break-in"
    status, v = as_approver("POST", f"/services/{svc['id']}/stop", {"reason": why})
    check("an approver stops a service with a reason, and is told how many of its calls are at the API",
          status == 200 and v.get("already") is False and v.get("at_upstream") == 0 and v["pause"]["subject"] == f"service:{svc['id']}", f"{status} {v}"[:300])
    # A replica that did not take the stop itself learns of it within two seconds.
    time.sleep(2)
    before = demo()["requests"]
    answers = [Client(both, bot).call(T("getOrder"), {"id": 1001}) for _ in range(4)] + [Client(ops, bot).call(T("getOrder"), {"id": 1001}) for _ in range(4)]
    check("two seconds after the stop, no call of the service reaches its API, on whichever server and replica",
          turned_away(answers, "stopped this service") and demo()["requests"] == before, f"{answers} {demo()['requests'] - before}"[:300])
    check("the caller is not told the reason, and the tools stay listed", why not in json.dumps(answers) and T("getOrder") in Client(both, bot).tools())
    answers = [Client(both, bot).call(incident, {"code": 200}) for _ in range(4)]
    check("the other service on the same server goes on working",
          all(r and r["isError"] is False for r, _ in answers) and demo()["requests"] == before + 4, f"{answers} {demo()['requests'] - before}"[:300])
    shown = api("GET", f"/services/{svc['id']}").get("stopped") or {}
    check("the gateway shows who stopped the service, when and why",
          shown.get("reason") == why and shown.get("by") == f"operator:e2e-approver-{run}" and shown.get("at") and api("GET", "/stop")["services_stopped"] == 1, str(shown)[:300])
    status, v = as_approver("POST", f"/services/{svc['id']}/start", {"reason": "The key was replaced"})
    check("an approver cannot start it again", status == 403 and api("GET", f"/services/{svc['id']}").get("stopped"), f"{status} {v}"[:300])
    api("POST", f"/services/{svc['id']}/start", {"reason": "The key was replaced"})
    time.sleep(2)
    answers = [Client(both, bot).call(T("getOrder"), {"id": 1001}) for _ in range(4)] + [Client(ops, bot).call(T("getOrder"), {"id": 1001}) for _ in range(4)]
    check("after an administrator starts it again, its calls run on every replica",
          all(r and r["isError"] is False for r, _ in answers) and api("GET", f"/services/{svc['id']}").get("stopped") is None, str(answers)[:300])

    section("The API changes behind the gateway's back")
    approved_text = listed[T("getOrder")]["description"]
    demo("POST", "/demo/spec-version/2")
    outcome = api("POST", f"/services/{svc['id']}/check", {})["result"]
    settle()
    pending = [r for r in api("GET", "/revisions") if r["service_id"] == svc["id"]]
    drift = api("GET", f"/revisions/{pending[0]['id']}") if pending else {}
    check("the gateway notices the change and opens a revision for review", outcome == "changed" and drift.get("origin") == "drift", f"{outcome} {drift.get('origin')}")
    check("agents keep seeing the approved text", agent.tools()[T("getOrder")]["description"] == approved_text)
    diff = drift.get("diff") or {}
    changed = {c["name"]: c for c in diff.get("changed", [])}
    check("the review shows one added tool and three changed ones", diff.get("added") == ["shipOrder"] and set(changed) == {"deleteOrder", "getOrder", "listOrders"}, f"{diff.get('added')} {sorted(changed)}")
    poisoned = next(t for t in drift["effective"] if t["name"] == "getOrder")
    check("the tool whose new description hides instructions for the model starts switched off", poisoned["enabled"] is False, str(poisoned)[:200])
    check("the new claim that deleting can be undone is called out as asking for less caution",
          any("less caution" in s for s in changed["deleteOrder"].get("security", [])), str(changed["deleteOrder"]))
    kept = drift.get("overrides", {})
    check("the reviewer's earlier acceptance carries over to the tools that did not change",
          all(kept.get(n, {}).get("accept_effect") is True for n in ("searchOrders", "cancelOrder", "refundOrder")), str(kept))
    api("PATCH", f"/services/{svc['id']}", {"settings": {"quarantine_on_drift": True}})
    settle()
    held = set(agent.tools())
    check("with quarantine on, the three changed tools are withheld until the review is done",
          held == {T(n) for n in ("cancelOrder", "createOrder", "getCustomer", "notifyCustomer", "refundOrder", "reopenOrder", "searchOrders")}, str(sorted(held)))
    api("POST", f"/revisions/{drift['id']}/reject", {"note": "e2e: poisoned description"})
    demo("POST", "/demo/spec-version/1")
    back = api("POST", f"/services/{svc['id']}/check", {})["result"]
    settle()
    check("after the change is rejected and the API is restored, all ten tools are back", back == "unchanged" and len(agent.tools()) == 10, f"{back} {len(agent.tools())}")

    section("The record")
    time.sleep(0.5)
    calls = [r for r in api("GET", "/audit?kind=call&limit=200") if r["target"].endswith(f"/{slug}")]
    read = next((r for r in calls if r["action"] == T("getOrder") and r["target"].startswith(ops) and r["outcome"] == "ok"), {"detail": {}})
    check("a call is recorded with the digest and effect class of the definition that was in force",
          read["detail"].get("digest") == listed[T("getOrder")]["_meta"][DIGEST] and read["detail"].get("effect") == "read"
          and all(r["detail"].get("digest", "").startswith("sha256:") for r in calls if r["outcome"] not in ("denied", "paused")), str(read)[:400])
    outcomes = {r["outcome"] for r in calls}
    check("the log tells allowed, declined, denied, unconfirmed and rate-limited calls apart",
          {"ok", "declined", "denied", "confirmation_unavailable", "rate_limited"} <= outcomes, str(sorted(outcomes)))
    check("the log keeps argument names and not their values", "DROP TABLE" not in json.dumps(calls) and "Damaged" not in json.dumps(calls))
    stopped = [r for r in calls if r["outcome"] == "paused"]
    check("calls that a pause or a stop refused are recorded as paused, with which of the two it was",
          {r["detail"].get("stopped") for r in stopped} == ({"caller"} if args.no_stop else {"caller", "everything"}), str(stopped)[:300])
    refused = [r for r in calls if r["outcome"] == "service_stopped"]
    # Only the first few refusals of a minute get a record of their own. The rest are one record that sums them up.
    own = [r for r in refused if not r["detail"].get("sum")]
    check("calls that a stopped service refused are recorded as that, on both servers, with the definition that was in force",
          {r["target"].split("/")[0] for r in own} == {both, ops} and all(r["detail"].get("stopped") == "service" for r in refused)
          and all(r["detail"].get("digest", "").startswith("sha256:") and r["action"] == T("getOrder") for r in own), str(refused)[:300])
    changes = {r["action"]: r for r in api("GET", "/audit?kind=admin&limit=200") if r["action"].split(".")[-1] in ("pause", "resume", "stop", "start")}
    wanted = {"agent.pause", "agent.resume", "service.stop", "service.start"} | (set() if args.no_stop else {"gateway.stop", "gateway.resume"})
    check("pausing, stopping and resuming are in the log with the operator and the reason",
          wanted <= set(changes) and all(changes[a]["actor"].startswith("operator:") and changes[a]["detail"].get("reason") for a in wanted), str(changes)[:400])
    previews = [r for r in calls if r["detail"].get("preview")]
    check("the preview call is recorded as a preview", len(previews) == 1, str(len(previews)))
    verify = api("GET", "/audit/verify")
    check("the audit chain verifies", verify["ok"] is True, str(verify)[:300])
    status, _, metrics = http("GET", f"{URL}/metrics", token=args.token)
    check("metrics count the calls", status == 200 and "kronborg_tool_calls_total" in metrics, f"{status}")


try:
    main()
finally:
    # Whatever happened above, the gateway is not left stopped. Removing an agent ends its pause.
    if not args.no_stop:
        api("POST", "/stop/resume", {"reason": "The end-to-end test is over"}, expect=None)
    if not args.keep:
        for s in made["servers"]:
            api("DELETE", f"/servers/{s}", expect=None)
        for c in made["consumers"]:
            api("DELETE", f"/consumers/{c}", expect=None)
        for r in made["routes"]:
            api("DELETE", f"/model-routes/{r}", expect=None)
        for r in made["providers"]:
            api("DELETE", f"/model-providers/{r}", expect=None)
        for s in made["services"]:
            api("DELETE", f"/services/{s}", expect=None)
        for o in made["operators"]:
            api("DELETE", f"/credentials/{o}", expect=None)
        try:
            demo("POST", "/demo/reset")
        except OSError:
            pass

passed = sum(results)
print(f"\n{passed} of {len(results)} checks passed")
sys.exit(0 if results and passed == len(results) else 1)
