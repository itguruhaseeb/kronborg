#!/usr/bin/env python3
"""Checks token exchange against a real identity provider. Run by scripts/exchange_check.sh, which starts
Keycloak with the example realm and a gateway that trusts it.

Two people sign in at Keycloak and call one tool through the gateway. The API behind it is a stand-in that
lives in this script: it takes only tokens that Keycloak issued for it, asks Keycloak whose each one is, and
writes down everything it was sent. The checks then read what it wrote down.

    exchange_check.py GATEWAY_URL OPERATOR_TOKEN KEYCLOAK_URL
"""

import base64
import http.server
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

GATEWAY, OPERATOR, KEYCLOAK = sys.argv[1:4]
ISSUER = f"{KEYCLOAK}/realms/acme"
TOKEN_URL = f"{ISSUER}/protocol/openid-connect/token"
# These three are the clients of examples/keycloak/realm.json. The secrets are in that file, for this example only.
CLI = "kronborg-cli"
GATEWAY_CLIENT = ("kronborg-gateway", "only-for-this-example-exchange")
API_CLIENT = ("orders-api", "only-for-this-example-api")

# Nothing here goes through a proxy: every address is on this machine.
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
failed = []
count = 0


def check(what, ok, seen=""):
    global count
    count += 1
    print(("ok    " if ok else "FAIL  ") + what + ("" if ok or seen == "" else f"\n      saw: {seen}"))
    if not ok:
        failed.append(what)


def send(url, body=None, headers=None, method=None, form=None):
    data = None
    headers = dict(headers or {})
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    try:
        with opener.open(urllib.request.Request(url, data, headers, method=method), timeout=30) as f:
            text = f.read()
            return f.status, (json.loads(text) if text else None)
    except urllib.error.HTTPError as e:
        text = e.read()
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, text.decode(errors="replace")


def basic(client):
    return {"Authorization": "Basic " + base64.b64encode(":".join(client).encode()).decode()}


def api(method, path, body=None):
    status, answer = send(f"{GATEWAY}/api{path}", body, {"Authorization": f"Bearer {OPERATOR}"}, method)
    if status >= 400:
        raise SystemExit(f"{method} {path}: {status} {answer}")
    return answer


def claims(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def sign_in(user):
    """A person's own token, as an MCP client would hold it after signing in."""
    status, answer = send(TOKEN_URL, form={"grant_type": "password", "client_id": CLI, "username": user, "password": f"{user}-password", "scope": "mcp:tools"})
    if status != 200:
        raise SystemExit(f"Keycloak did not sign {user} in: {status} {answer}")
    return answer["access_token"]


# The stand-in API. `seen` holds the Authorization header of every request for /whoami, in order.
seen = []


class Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/openapi.json":
            return self.answer(200, SPEC)
        if self.path != "/whoami":
            return self.answer(404, {"error": "no such path"})
        sent = self.headers.get("Authorization", "")
        seen.append(sent)
        if not sent.startswith("Bearer "):
            return self.answer(401, {"error": "no token"})
        # The API asks the identity provider whose token this is, as an API of yours would, or checks the signature itself.
        status, who = send(f"{TOKEN_URL}/introspect", form={"token": sent[7:]}, headers=basic(API_CLIENT))
        audience = who.get("aud") if isinstance(who, dict) else None
        audience = audience if isinstance(audience, list) else [audience]
        if status != 200 or not who.get("active") or API_CLIENT[0] not in audience:
            return self.answer(401, {"error": "this token is not for the orders API"})
        self.answer(200, {"you": who.get("username"), "subject": who.get("sub"), "asked_by": who.get("azp")})


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
BASE = f"http://127.0.0.1:{server.server_address[1]}"
SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Orders, per person", "version": "1.0.0"},
    "servers": [{"url": BASE}],
    "paths": {"/whoami": {"get": {"operationId": "whoami", "summary": "Who am I", "description": "Returns the person the API sees behind this call."}}},
}
threading.Thread(target=server.serve_forever, daemon=True).start()


def call(token, name="mine_whoami"):
    version = "2026-07-28"
    meta = {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "exchange-check", "version": "1"}}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}, "_meta": meta}}
    headers = {"Authorization": f"Bearer {token}", "MCP-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": name,
               "Accept": "application/json, text/event-stream"}
    status, answer = send(f"{GATEWAY}/mcp/people", body, headers)
    result = answer.get("result", answer) if isinstance(answer, dict) else {"isError": True, "content": [{"text": str(answer)}]}
    text = " ".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict)) or json.dumps(answer)
    return status, bool(result.get("isError")) or "error" in (answer if isinstance(answer, dict) else {}), text


def exchange(**more):
    """Sets the service to token exchange as an admin would in the console, with one setting changed."""
    identity = {"mode": "token_exchange", "token_url": TOKEN_URL, "client_id": GATEWAY_CLIENT[0], "audience": API_CLIENT[0], "scope": "orders"}
    secret = more.pop("secret", GATEWAY_CLIENT[1])
    return api("PUT", f"/services/{service['id']}/credential", {"identity": {**identity, **more}, "secret": secret})


# Set up: the service with token exchange, reviewed, on a server that the two people may call and an agent too.
service = api("POST", "/services", {"slug": "mine", "name": "Orders, per person", "owner": "Commerce team", "spec": json.dumps(SPEC)})
exchange()
revision = api("GET", f"/revisions/{service['revision']}")
shown = revision.get("credential", {}).get("identity", {})
check("the review page names the mode, the token endpoint, the client, the audience, the scope and the issuer",
      (shown.get("mode"), shown.get("token_url"), shown.get("client_id"), shown.get("audience"), shown.get("scope"), shown.get("issuer"))
      == ("token_exchange", TOKEN_URL, GATEWAY_CLIENT[0], API_CLIENT[0], "orders", ISSUER), shown)
goes = revision.get("credential", {}).get("tokens_sent_to", {})
check("the review page says where every caller's token is sent, that an operator wrote that address, and that the way there is not encrypted",
      (goes.get("address"), goes.get("published"), goes.get("encrypted")) == (TOKEN_URL, False, False), goes)
api("POST", f"/revisions/{service['revision']}/approve", {"content_hash": revision["content_hash"], "note": "exchange check"})
agent = api("POST", "/agents", {"slug": "nightly", "name": "Nightly job", "owner": "Finance systems", "purpose": "Has a key and no person."})
key = api("POST", f"/agents/{agent['id']}/keys", {"name": "check", "expires_days": 1})["token"]
api("POST", "/servers", {"slug": "people", "name": "People", "members": [{"service_id": service["id"]}],
                         "access": [{"subject": "group:support", "max_risk": "read"}, {"subject": f"agent:{agent['id']}", "max_risk": "read"}]})

# 1. Two people, one tool, two identities at the API.
own = {user: sign_in(user) for user in ("dana", "erin")}
for user in ("dana", "erin"):
    status, error, text = call(own[user])
    said = json.loads(text) if not error and text.startswith("{") else {}
    check(f"{user} calls the tool and the API answers that it sees {user}", said.get("you") == user and said.get("asked_by") == GATEWAY_CLIENT[0], text[:300])
    check(f"the API names {user} by the subject Keycloak gave them", said.get("subject") == claims(own[user])["sub"], text[:300])
bearers = [s[7:] for s in seen if s.startswith("Bearer ")]
check("the API was sent two requests, each with a bearer token", len(seen) == 2 and len(bearers) == 2, seen)
check("the two tokens it was sent differ from each other", len(set(bearers)) == 2)
check("neither is a caller's own token", not set(bearers) & set(own.values()))
for user, bearer in zip(("dana", "erin"), bearers):
    c = claims(bearer)
    check(f"the token sent for {user} is for the API only, not for the gateway", c.get("aud") == API_CLIENT[0], c.get("aud"))
    check(f"the token sent for {user} says the gateway's client asked for it", c.get("azp") == GATEWAY_CLIENT[0], c.get("azp"))
    check(f"the token sent for {user} carries the scope that was asked for", "orders" in str(c.get("scope", "")).split(), c.get("scope"))
check("a caller's own token is not for the API, so the API alone would refuse it", API_CLIENT[0] not in claims(own["dana"])["aud"], claims(own["dana"])["aud"])

# 2. The record names who the API saw, and holds no token.
records = api("GET", "/audit?kind=call&limit=10")
records = records.get("records", records.get("items", records)) if isinstance(records, dict) else records
mine = [r for r in records if (r.get("detail") or {}).get("identity")]
check("each of the two calls has a record with the identity", len(mine) == 2, json.dumps(records)[:400])
for r in mine:
    i = r["detail"]["identity"]
    who = next((u for u in own if claims(own[u])["sub"] == i.get("subject")), None)
    check(f"a record names the mode, the issuer, the caller and the subject at the API ({who})",
          who is not None and i.get("mode") == "token_exchange" and i.get("issuer") == ISSUER and i.get("upstream_subject") == i.get("subject"), i)
everything = json.dumps(records) + json.dumps(api("GET", f"/services/{service['id']}")) + json.dumps(revision)
check("no record and no answer of the management API holds a token or the client secret",
      not any(t in everything for t in [*own.values(), *bearers, GATEWAY_CLIENT[1]]))

# 3. An agent's key has no person behind it.
before = len(seen)
status, error, text = call(key)
check("a call with an agent's key is refused, and says that there is no person to call as", error and "person" in text, text[:300])
check("nothing was sent to the API for it", len(seen) == before)

# 4. What Keycloak refuses is not sent, and the message says what Keycloak said.
for what, change, says in (
    ("an audience the gateway's client may not ask for", {"audience": "kronborg-console"}, "Requested audience not available"),
    ("an audience Keycloak does not know", {"audience": "nobody-at-all"}, "Audience not found"),
    ("a wrong client secret", {"secret": "not-the-secret"}, "refused the gateway as a client"),
    ("a scope the gateway's client does not have", {"scope": "no-such-scope"}, "scope"),
):
    exchange(**change)
    before = len(seen)
    status, error, text = call(sign_in("dana"))
    check(f"with {what}, the call is refused in Keycloak's words", error and says in text, text[:300])
    check(f"with {what}, nothing is sent to the API", len(seen) == before, seen[before:])

# 5. Set right again, it works again, for a token issued a moment ago.
exchange()
status, error, text = call(sign_in("erin"))
check("with the settings right again, erin is erin at the API again", not error and '"you": "erin"' in text.replace('":"', '": "'), text[:300])

# 6. With no token address set, the one that Keycloak publishes is taken, and the review page says so.
exchange(token_url="")
goes = api("GET", f"/revisions/{service['revision']}").get("credential", {}).get("tokens_sent_to", {})
check("with no token address set, the review page shows the one Keycloak publishes and says that it is published",
      (goes.get("address"), goes.get("published")) == (TOKEN_URL, True), goes)
status, error, text = call(sign_in("dana"))
check("and dana is dana at the API", not error and '"you": "dana"' in text.replace('":"', '": "'), text[:300])

# 7. A caller's token is never sent to the API's own address.
before = len(seen)
for what, address in (("the API's own address", f"{BASE}/token"), ("the same address spelled another way", f"{BASE.replace('127.0.0.1', '127.0.0.1.')}/token")):
    status, answer = send(f"{GATEWAY}/api/services/{service['id']}/credential",
                          {"identity": {"mode": "token_exchange", "token_url": address, "client_id": GATEWAY_CLIENT[0], "audience": API_CLIENT[0], "scope": "orders"},
                           "secret": GATEWAY_CLIENT[1]}, {"Authorization": f"Bearer {OPERATOR}"}, "PUT")
    check(f"{what} is refused as the token address", status == 400 and "own API" in json.dumps(answer), f"{status} {answer}")
status, error, text = call(sign_in("erin"))
check("the setting from before still holds, and erin is erin at the API", not error and '"you": "erin"' in text.replace('":"', '": "'), text[:300])
check("the API was sent that one call and nothing else", len(seen) == before + 1, seen[before:])

print(f"\n{count - len(failed)} of {count} checks passed")
sys.exit(1 if failed else 0)
