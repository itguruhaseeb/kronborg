#!/usr/bin/env python3
"""Plays the demo as a first visitor would, and checks that the story is all there.

    scripts/local.sh story        # starts a gateway with sample data, runs this, stops both

It starts scripts/demo_agent.py with the agent key of the sample data, waits until the refund stands under
Approvals, approves it as the operator who is signed in, lets the agent finish and check a few orders, pauses
the agent, and then reads the run from the gateway: the requests to the model, the tool calls, the approval
with the approver's name and the pause, in that order. It also says how long it took from the start of the
gateway to the waiting request, which has to be well under five minutes.

Uses only the standard library.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--url", required=True, help="gateway")
p.add_argument("--token", required=True, help="operator token with the admin role")
p.add_argument("--key", required=True, help="the agent key that scripts/demo.py printed")
p.add_argument("--since", type=int, default=0, help="when the gateway was started, in seconds since 1970")
p.add_argument("--within", type=int, default=300, help="seconds the waiting request may take from --since")
args = p.parse_args()
gateway = args.url.rstrip("/")
RUN = "refund-1004"
failures = []


def check(name, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + name + (f": {detail}" if detail and not ok else ""), flush=True)
    if not ok:
        failures.append(name)


def api(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(f"{gateway}/api{path}", data, {"Content-Type": "application/json", "Authorization": f"Bearer {args.token}"}, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as f:
            return f.status, json.load(f)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def order_1004():
    """The state of the order at the sample API itself, which the gateway's sample service names as its source."""
    orders = next(s for s in api("GET", "/services")[1] if s["slug"] == "orders")
    with urllib.request.urlopen(f"{orders['source_url'].rsplit('/', 1)[0]}/demo/state", timeout=10) as f:
        return next(o["status"] for o in json.load(f)["orders"] if o["id"] == 1004)


def until(what, seconds, step=0.25):
    """The first value of `what()` that is not empty, or None when the time is up."""
    end = time.time() + seconds
    while time.time() < end:
        found = what()
        if found:
            return found
        time.sleep(step)
    return None


agent = subprocess.Popen([sys.executable, str(pathlib.Path(__file__).with_name("demo_agent.py")), "--url", gateway, "--key", args.key, "--run", RUN, "--pace", "0.5"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
lines = []
threading.Thread(target=lambda: lines.extend(iter(agent.stdout.readline, "")), daemon=True).start()
try:
    def waiting():
        return [r for r in api("GET", "/approvals")[1].get("waiting", [])
                if r["tool"] == "orders_refundOrder" and any(line["name"] == "id" and line["value"] == "1004" for line in r["arguments"]["lines"])]

    request = until(waiting, 60)
    check("the agent's refund waits under Approvals", bool(request), "no request for order 1004 within a minute")
    if not request:
        raise SystemExit
    took = time.time() - args.since if args.since else 0
    check(f"from the start of the gateway to the waiting request: {took:.0f} s, at most {args.within} s", took <= args.within)
    request = request[0]
    check("the request names the agent and says that the call cannot be undone",
          request["agent"]["name"] == "Support copilot" and request["effect"]["class"] == "irreversible", json.dumps(request)[:300])
    check("nothing was refunded while it waits", order_1004() != "refunded", order_1004())

    me = api("GET", "/me")[1]["label"]
    # A person needs longer than this to read the call. The agent takes an answer within a second to mean that nobody was asked.
    time.sleep(1.5)
    status, answer = api("POST", f"/approvals/{request['id']}/approve", {})
    check("the operator who is signed in approves it", status == 200, f"{status} {answer}")

    def checking():
        # The agent's own words are the only sign that its job is done and that it has gone on to its checks.
        return "check 2" in "".join(lines)

    check("the agent finishes its job and goes on checking orders", bool(until(checking, 60)), "".join(lines)[-600:])
    said = "".join(lines)
    check("the agent says first that it is a script with canned model answers", said.startswith("This is a script with canned model answers"), said[:120])
    check("the refund ran once the approval was there", "approved, and the refund ran" in said, said[-600:])

    support = next(a for a in api("GET", "/agents")[1] if a["slug"] == "support-copilot")
    status, answer = api("POST", f"/agents/{support['id']}/pause", {"reason": "The story check pauses the agent"})
    check("an operator pauses the agent", status == 200, f"{status} {answer}")
    ended = until(lambda: agent.poll() is not None, 15)
    time.sleep(0.3)
    said = "".join(lines)
    check("the agent stops within its next check and says why", bool(ended) and agent.returncode == 0 and "Stopped by an operator" in said, said[-400:])

    # The record takes a moment to be written.
    def run():
        status, found = api("GET", f"/runs/one?caller={urllib.parse.quote('consumer:support-copilot')}&run={RUN}")
        return found if status == 200 and any(s["type"] == "stop" for s in found["steps"]) else None

    found = until(run, 15) or {"steps": []}
    steps = found["steps"]
    kinds = [s["type"] for s in steps]
    check("the whole job is one run", bool(steps), "the gateway has no such run, or the pause is not in it")

    def first(test):
        return next((i for i, s in enumerate(steps) if test(s)), -1)

    asked = first(lambda s: s["type"] == "tool" and s.get("outcome") == "approval_requested")
    approved = first(lambda s: s["type"] == "approval")
    ran = first(lambda s: s["type"] == "tool" and s.get("tool") == "orders_refundOrder" and s.get("outcome") == "ok")
    stopped = first(lambda s: s["type"] == "stop")
    order = [first(lambda s: s["type"] == "model"), first(lambda s: s["type"] == "tool"), asked, approved, ran, stopped]
    check("it has the model, the tools, the waiting refund, the approval, the refund and the pause, in that order",
          -1 not in order and order == sorted(order), f"{order} of {kinds}")
    check("the approval names the approver", approved >= 0 and me in json.dumps(steps[approved]), json.dumps(steps[approved])[:300] if approved >= 0 else "")
    check("the run shows names of arguments and no values", "Arrived broken" not in json.dumps(found), "the reason of the refund is in the run")
    refunds = [s for s in steps if s["type"] == "tool" and s.get("tool") == "orders_refundOrder" and s.get("outcome") == "ok"]
    check("the sample API has order 1004 as refunded, by one call", order_1004() == "refunded" and len(refunds) == 1, f"{order_1004()}, {len(refunds)} calls")
    status, answer = api("POST", f"/agents/{support['id']}/resume", {"reason": "The story check is done"})
    check("the agent is resumed", status == 200, f"{status} {answer}")
except SystemExit:
    pass
finally:
    if agent.poll() is None:
        agent.kill()

print(f"\n{len(failures)} failed" if failures else "\nThe story is all there.")
sys.exit(1 if failures else 0)
