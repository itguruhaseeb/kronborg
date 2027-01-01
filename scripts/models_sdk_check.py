#!/usr/bin/env python3
"""Calls a model route with the official OpenAI and Anthropic Python SDKs, against the mock provider.

    pip install openai anthropic
    scripts/models_sdk_check.py [--bin target/debug/kronborg]

Starts the sample API (which also serves the mock provider) and a gateway on free ports with a throwaway
database, stores two providers and a route, and then uses each SDK the way its own documentation does, with
only the base URL and the key changed. No real provider is called and no real key is needed.
"""

import argparse
import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--bin", default="target/debug/kronborg", help="the kronborg program")
args = p.parse_args()

# The SDKs read proxy settings from the environment. Everything here is on this machine.
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

try:
    import anthropic
    import openai
except ImportError as e:
    raise SystemExit(f"{e}. Install the SDKs first: pip install openai anthropic") from None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


work = tempfile.mkdtemp()
api, gateway = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
token = "kbo_" + secrets.token_hex(24)
env = {
    **os.environ,
    "KRONBORG_LISTEN": gateway,
    "KRONBORG_PUBLIC_URL": f"http://{gateway}",
    "KRONBORG_DATA_DIR": os.path.join(work, "data"),
    "KRONBORG_MASTER_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
    "KRONBORG_BOOTSTRAP_TOKEN": token,
    "KRONBORG_EGRESS_ALLOW": "127.0.0.0/8",
    "KRONBORG_DRIFT_INTERVAL": "0",
    "KRONBORG_MOCK_DELAY_MS": "40",
}
logs = [open(os.path.join(work, n), "w") for n in ("api.log", "gateway.log")]
procs = [
    subprocess.Popen([args.bin, "demo-api", "--listen", api], env=env, stdout=logs[0], stderr=subprocess.STDOUT),
    subprocess.Popen([args.bin, "serve"], env=env, stdout=logs[1], stderr=subprocess.STDOUT),
]


def request(url, body=None, method=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(url, data, {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}, method=method)
    with urllib.request.urlopen(r, timeout=30) as f:
        text = f.read()
        return json.loads(text) if text else None


def admin(path, body=None, method=None):
    try:
        return request(f"http://{gateway}/api{path}", body, method)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method or 'POST'} {path}: {e.code} {e.read().decode()}") from None


passed = 0


def check(what, ok, detail=""):
    global passed
    if not ok:
        raise SystemExit(f"FAILED: {what} {detail}")
    passed += 1
    print(f"ok   {what}")


def refused(call, kind):
    try:
        call()
    except kind as e:
        return e
    return None


try:
    for _ in range(120):
        try:
            request(f"http://{gateway}/readyz")
            request(f"http://{api}/mock/state")
            break
        except OSError:
            time.sleep(0.25)
    else:
        raise SystemExit("The gateway or the sample API did not start. Logs are in " + work)

    mock = "mock-provider-key"
    admin("/model-providers", {"slug": "mock-openai", "name": "Mock OpenAI", "format": "openai", "base_url": f"http://{api}/mock/openai/v1",
                               "models": ["mock-small", "mock-large"], "secret": mock})
    admin("/model-providers", {"slug": "mock-anthropic", "name": "Mock Anthropic", "format": "anthropic", "base_url": f"http://{api}/mock/anthropic",
                               "models": ["mock-claude"], "secret": mock})
    agent = admin("/agents", {"slug": "sdk-check", "name": "SDK check"})
    key = admin(f"/agents/{agent['id']}/keys", {"name": "sdk"})["token"]
    admin("/model-routes", {"slug": "llm", "name": "Models", "providers": ["mock-openai", "mock-anthropic"],
                            "access": [{"subject": f"agent:{agent['id']}", "models": ["mock-small", "mock-claude"]}]})
    base = f"http://{gateway}/models/llm"
    tool = {"name": "find_order", "description": "Finds an order by its number.", "schema": {"type": "object", "properties": {"number": {"type": "string"}}, "required": ["number"]}}

    # The OpenAI SDK, as its README uses it. Only base_url and api_key differ.
    oa = openai.OpenAI(base_url=f"{base}/v1", api_key=key)
    r = oa.chat.completions.create(model="mock-small", messages=[{"role": "user", "content": "Say hello"}])
    check("OpenAI SDK: a plain call", r.choices[0].message.content and r.usage.prompt_tokens > 0 and r.usage.completion_tokens > 0)
    plain = r.usage

    start, first, chunks = time.monotonic(), None, []
    for chunk in oa.chat.completions.create(model="mock-small", messages=[{"role": "user", "content": "Say hello"}], stream=True):
        first = first or time.monotonic()
        chunks.append(chunk)
    total = time.monotonic() - start
    text = "".join(c.choices[0].delta.content or "" for c in chunks if c.choices)
    check("OpenAI SDK: a streamed call gives the same text", text == r.choices[0].message.content, text)
    check("OpenAI SDK: the first event came well before the last", first - start < total / 2, f"first after {first - start:.3f}s of {total:.3f}s")
    check("OpenAI SDK: no usage event that the client did not ask for", all(c.choices for c in chunks) and all(c.usage is None for c in chunks))

    chunks = list(oa.chat.completions.create(model="mock-small", messages=[{"role": "user", "content": "Say hello"}], stream=True, stream_options={"include_usage": True}))
    check("OpenAI SDK: the usage event when the client asks for it", chunks[-1].usage is not None and chunks[-1].usage.completion_tokens == plain.completion_tokens and not chunks[-1].choices)

    r = oa.chat.completions.create(model="mock-small", messages=[{"role": "user", "content": "Find order 7"}],
                                   tools=[{"type": "function", "function": {"name": tool["name"], "description": tool["description"], "parameters": tool["schema"]}}])
    call = r.choices[0].message.tool_calls[0]
    check("OpenAI SDK: a call with a tool definition", r.choices[0].finish_reason == "tool_calls" and call.function.name == "find_order")

    check("OpenAI SDK: lists only the models this agent may use", [m.id for m in oa.models.list().data] == ["mock-small"])
    e = refused(lambda: oa.chat.completions.create(model="mock-large", messages=[{"role": "user", "content": "Hello"}]), openai.NotFoundError)
    e2 = refused(lambda: oa.chat.completions.create(model="no-such-model", messages=[{"role": "user", "content": "Hello"}]), openai.NotFoundError)
    check("OpenAI SDK: a model that is not allowed reads like one that does not exist",
          e is not None and e2 is not None and e.code == e2.code == "model_not_found" and e.message.replace("mock-large", "X") == e2.message.replace("no-such-model", "X"))
    check("OpenAI SDK: a wrong key is an authentication error", refused(lambda: openai.OpenAI(base_url=f"{base}/v1", api_key="kbk_wrong").models.list(), openai.AuthenticationError) is not None)

    # The Anthropic SDK, as its README uses it. Only base_url and api_key differ.
    an = anthropic.Anthropic(base_url=base, api_key=key)
    r = an.messages.create(model="mock-claude", max_tokens=256, messages=[{"role": "user", "content": "Say hello"}])
    check("Anthropic SDK: a plain call", r.content[0].text and r.usage.input_tokens > 0 and r.usage.output_tokens > 0)
    said = r.content[0].text

    start, first, last = time.monotonic(), None, None
    with an.messages.stream(model="mock-claude", max_tokens=256, messages=[{"role": "user", "content": "Say hello"}]) as stream:
        parts = []
        for piece in stream.text_stream:
            first = first or time.monotonic()
            parts.append(piece)
        final = stream.get_final_message()
    total = time.monotonic() - start
    check("Anthropic SDK: a streamed call gives the same text", "".join(parts) == said and final.content[0].text == said)
    check("Anthropic SDK: the first event came well before the last", first - start < total / 2, f"first after {first - start:.3f}s of {total:.3f}s")
    check("Anthropic SDK: the stream carries the usage", final.usage.output_tokens == r.usage.output_tokens)

    r = an.messages.create(model="mock-claude", max_tokens=256, messages=[{"role": "user", "content": "Find order 7"}],
                           tools=[{"name": tool["name"], "description": tool["description"], "input_schema": tool["schema"]}])
    uses = [b for b in r.content if b.type == "tool_use"]
    check("Anthropic SDK: a call with a tool definition", r.stop_reason == "tool_use" and uses and uses[0].name == "find_order")

    check("Anthropic SDK: lists only the models this agent may use", [m.id for m in an.models.list().data] == ["mock-claude"])
    e = refused(lambda: an.messages.create(model="mock-small-2", max_tokens=16, messages=[{"role": "user", "content": "Hello"}]), anthropic.NotFoundError)
    check("Anthropic SDK: a model that is not there is a not-found error", e is not None and e.body["error"]["type"] == "not_found_error", e and e.body)
    check("Anthropic SDK: a wrong key is an authentication error",
          refused(lambda: anthropic.Anthropic(base_url=base, api_key="kbk_wrong").messages.create(model="mock-claude", max_tokens=16, messages=[{"role": "user", "content": "Hello"}]),
                  anthropic.AuthenticationError) is not None)

    # A budget that is used up: both SDKs get their rate limit error at once, without trying again.
    used = admin(f"/agents/{agent['id']}/budget")["used"]
    admin(f"/agents/{agent['id']}/budget", {"daily_tokens": used["tokens"] + 10}, "PUT")
    state = request(f"http://{api}/mock/state")
    began = time.monotonic()
    e = refused(lambda: oa.chat.completions.create(model="mock-small", messages=[{"role": "user", "content": "Say hello"}]), openai.RateLimitError)
    e2 = refused(lambda: an.messages.create(model="mock-claude", max_tokens=256, messages=[{"role": "user", "content": "Say hello"}]), anthropic.RateLimitError)
    check("Both SDKs: over the budget is a rate limit error, at once", e is not None and e2 is not None and time.monotonic() - began < 2 and e.code == "insufficient_quota")
    after = request(f"http://{api}/mock/state")
    check("Over the budget, the provider is not called", len(after["requests"]) == len(state["requests"]))

    # What the gateway wrote down and what the provider saw.
    check("The provider saw its own credential on every request and never the agent's key", all(q["credential"] == "the mock's" for q in after["requests"]))
    records = admin("/audit?kind=model&limit=200")
    ok = [x for x in records if x["outcome"] == "ok"]
    check("Every call is in the audit log with its tokens", len(ok) == 7 and all(x["detail"]["input_tokens"] > 0 and x["detail"]["output_tokens"] > 0 and not x["detail"]["estimated"] for x in ok), len(ok))
    check("The agent's usage is the sum of what the provider reported", used["tokens"] == sum(x["detail"]["input_tokens"] + x["detail"]["output_tokens"] for x in ok))
    written = json.dumps(records) + open(os.path.join(work, "gateway.log")).read()
    check("Nothing that was said is in the audit log or the gateway's log", "Say hello" not in written and "Find order 7" not in written and said not in written)
    check("No key is in the audit log or the gateway's log", key not in written and mock not in written)
    print(f"\n{passed} checks passed with openai {openai.__version__} and anthropic {anthropic.__version__}, against the mock provider.")
finally:
    for proc in procs:
        proc.terminate()
    for proc in procs:
        proc.wait(timeout=10)
