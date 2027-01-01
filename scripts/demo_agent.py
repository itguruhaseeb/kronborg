#!/usr/bin/env python3
"""Plays one job of an agent through the gateway, so that you can watch it in the console.

    make demo                                   # prints the agent key
    scripts/demo_agent.py --key kbk_...         # in a second terminal

The job: a customer writes that order 1004 arrived broken. The agent asks a model, reads the order and the
customer, and asks for a refund. The refund cannot be undone, so the gateway holds it until an approver says
yes or no in the console under Approvals. Then the agent finishes, and goes on checking orders until you pause
it or stop all agents.

This is a script, not an agent that decides: the steps are fixed, and the model is the sample API's stand-in,
which gives canned answers. Everything the gateway does with the requests is real: the access rules, the
budget, the approval, the stop and the record. Every request carries one run name, so the whole job is on one
page under Runs.

Uses only the standard library.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--key", required=True, help="the agent's key, as `make demo` prints it")
p.add_argument("--url", default="http://127.0.0.1:8080", help="gateway")
p.add_argument("--server", default="support", help="MCP server to call tools on")
p.add_argument("--route", default="assistants", help="model route to ask")
p.add_argument("--model", default="mock-small", help="model to ask for")
p.add_argument("--order", type=int, default=1004, help="the order the customer writes about")
p.add_argument("--run", help="run name, 1 to 64 letters, digits and dashes (default: refund-<order>-<time>)")
p.add_argument("--wait", type=int, default=900, help="seconds to wait for an approver before giving up")
p.add_argument("--rounds", type=int, default=-1, help="checks to make after the job before ending (default: until stopped)")
p.add_argument("--pace", type=float, default=3.0, help="seconds between those checks")
args = p.parse_args()
gateway = args.url.rstrip("/")
run = args.run or f"refund-{args.order}-{time.strftime('%H%M%S')}"
VERSION = "2026-07-28"


class Stopped(Exception):
    """An operator paused this agent or stopped all agents."""


def say(text=""):
    print(text, flush=True)


def post(path, body, headers):
    """The answer's status and JSON. A tool's answer may come as one event of a stream."""
    head = {"Content-Type": "application/json", "Authorization": f"Bearer {args.key}", "X-Kronborg-Run": run, **headers}
    request = urllib.request.Request(gateway + path, json.dumps(body).encode(), head)
    try:
        with urllib.request.urlopen(request, timeout=90) as f:
            status, kind, text = f.status, f.headers.get("Content-Type", ""), f.read().decode()
    except urllib.error.HTTPError as e:
        status, kind, text = e.code, e.headers.get("Content-Type", ""), e.read().decode()
    except (urllib.error.URLError, OSError) as e:
        sys.exit(f"The gateway at {gateway} does not answer: {e}. Is `make demo` running, and is --url right?")
    if "text/event-stream" in kind:
        data = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        text = data[-1] if data else ""
    try:
        return status, json.loads(text)
    except ValueError:
        return status, {"text": text.strip()}


def ask_model(question):
    """One question to the model. Returns its answer as text."""
    say(f"  model  {question}")
    body = {"model": args.model, "messages": [{"role": "user", "content": question}]}
    status, answer = post(f"/models/{args.route}/v1/chat/completions", body, {})
    error = answer.get("error") if isinstance(answer.get("error"), dict) else {}
    if error.get("code") == "agent_paused":
        raise Stopped(error.get("message", ""))
    if status == 401:
        sys.exit("The gateway does not know this key. Copy the agent key that `make demo` printed.")
    if status == 404:
        sys.exit(f"There is no model route `{args.route}` for this agent. The sample data of `make demo` has one; with your own "
                 "gateway, add a provider and a route under Models and name them with --route and --model.")
    if status != 200:
        sys.exit(f"The model request was refused ({status}): {error.get('message') or answer}")
    text = answer["choices"][0]["message"].get("content") or ""
    used = answer.get("usage", {})
    say(f"         answered in {used.get('total_tokens', '?')} tokens: {text.strip()[:70]}")
    return text


def call_tool(name, arguments):
    """One tool call. Returns (what happened, the answer): `ok`, `waiting`, `refused` or `failed`."""
    meta = {"io.modelcontextprotocol/protocolVersion": VERSION, "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "demo-agent", "version": "1"}}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments, "_meta": meta}}
    headers = {"MCP-Protocol-Version": VERSION, "Mcp-Method": "tools/call", "Mcp-Name": name, "Accept": "application/json, text/event-stream"}
    status, answer = post(f"/mcp/{args.server}", body, headers)
    if status == 401:
        sys.exit("The gateway does not know this key. Copy the agent key that `make demo` printed.")
    if "error" in answer:
        error = answer["error"] if isinstance(answer["error"], dict) else {"message": str(answer["error"])}
        if error.get("code") == -32030:
            raise Stopped(error.get("message", ""))
        return "failed", error.get("message", str(error))
    result = answer.get("result", {})
    text = " ".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict)).strip()
    structured = result.get("structuredContent") or {}
    if text.startswith("An operator paused this agent") or text.startswith("An operator stopped all agent traffic"):
        raise Stopped(text)
    if structured.get("status") == "waiting_for_approval":
        return "waiting", structured
    if result.get("isError"):
        return ("refused" if "refused" in text else "failed"), text
    return "ok", structured or text


def tool(name, arguments):
    """A tool call that is expected to run at once."""
    say(f"  tool   {name} {json.dumps(arguments)}")
    what, answer = call_tool(name, arguments)
    if what != "ok":
        sys.exit(f"         {what}: {answer}")
    return answer


def with_approval(name, arguments):
    """A tool call that a person may have to approve. Sends the same call again until it is decided.

    Returns `ok` when it ran after a wait, `unasked` when it ran at once, `refused` or `failed`."""
    say(f"  tool   {name} {json.dumps(arguments)}")
    say("         This cannot be undone. Where the server asks an approver first, the gateway holds the call until one decides.")
    say(f"         Approve or refuse it in the console:  {gateway}/#/approvals")
    began, until, told = time.time(), time.time() + args.wait, False
    while True:
        what, answer = call_tool(name, arguments)
        if what != "waiting":
            # An answer at once means that nobody was asked: this server does not hold this call.
            return ("unasked" if what == "ok" and not told and time.time() - began < 1 else what), answer
        if not told:
            told = True
            say("         Nobody has decided yet, and nothing has run. The agent sends the same call again until somebody does.")
            say(f"         The request:  {gateway}/#/approvals/{answer.get('approval_id', '')}  (open until {answer.get('expires_at', '?')})")
        if time.time() > until:
            return "failed", f"nobody decided in {args.wait} seconds"
        time.sleep(2)


def job():
    say(f"A customer writes: order {args.order} arrived broken, please refund it.")
    ask_model(f"A customer writes that order {args.order} arrived broken and asks for a refund. What do I look up first?")
    order = tool("orders_getOrder", {"id": args.order})
    order = order if isinstance(order, dict) else {}
    say(f"         order {args.order}: {order.get('status', '?')}, {order.get('total', '?')} {order.get('currency', '')}".rstrip())
    customer = order.get("customer_id")
    if customer is not None:
        tool("orders_getCustomer", {"id": customer})
    ask_model(f"Order {args.order} is {order.get('status', 'known')} and paid. The customer says it arrived broken. Refund it?")
    what, answer = with_approval("orders_refundOrder", {"id": args.order, "body": {"reason": "Arrived broken"}})
    if what == "ok":
        say(f"         approved, and the refund ran: {json.dumps(answer)[:90]}")
        ask_model(f"The refund of order {args.order} went through. Write one sentence for the customer.")
    elif what == "refused":
        say(f"         {answer}")
        ask_model(f"The refund of order {args.order} was refused by a person. Write one sentence for the customer.")
    elif what == "unasked":
        say(f"         the refund ran at once: {json.dumps(answer)[:90]}")
        say(f"         Nobody was asked. On the server `{args.server}`, set Ask a person before and Who is asked to see a call wait.")
    else:
        say(f"         the refund did not run: {answer}")
    say()
    say(f"The job is done. All of it is on one page under Runs: run {run}.")


def keep_checking():
    if args.rounds == 0:
        return
    say()
    say("The agent now checks the pending orders every few seconds. To end it, press Pause... on its page under")
    say("Agents, or Stop all agents... on the Overview. Ctrl-C ends this script.")
    done = 0
    while args.rounds < 0 or done < args.rounds:
        time.sleep(args.pace)
        what, answer = call_tool("orders_listOrders", {"status": "pending"})
        done += 1
        if what != "ok":
            sys.exit(f"  tool   orders_listOrders {what}: {answer}")
        say(f"  tool   orders_listOrders, check {done}")


say("This is a script with canned model answers, not an agent that decides. What the gateway does with it is real.")
say(f"Watch it under Runs in the console:  {gateway}/#/runs  (run {run})")
say()
try:
    job()
    keep_checking()
except Stopped as stop:
    say()
    say(f"Stopped by an operator. The gateway answered: {stop}")
    say("The key is still valid, and the agent can go on once an operator resumes it.")
except KeyboardInterrupt:
    say()
