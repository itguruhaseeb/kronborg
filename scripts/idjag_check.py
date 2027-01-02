#!/usr/bin/env python3
"""Checks Enterprise-Managed Authorization against a real authorization server. Run by scripts/idjag_check.sh,
which starts Keycloak 26.7 with its experimental feature for identity assertions and a gateway that trusts it.

Nobody signs in here. An issuer that lives in this script stands for a company's identity provider: it signs
an identity assertion (an ID-JAG) for a person. Keycloak, which trusts that issuer, gives an access token for
the assertion through the JWT bearer grant. The gateway is given that token as it is and knows nothing of how
it was obtained.

    idjag_check.py GATEWAY_URL OPERATOR_TOKEN KEYCLOAK_URL

Needs Python 3 and the openssl command, nothing else.
"""

import base64
import hashlib
import hmac
import http.server
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

GATEWAY, OPERATOR, KEYCLOAK = sys.argv[1:4]
ISSUER = f"{KEYCLOAK}/realms/acme"
TOKEN_URL = f"{ISSUER}/protocol/openid-connect/token"
ADMIN = f"{KEYCLOAK}/admin/realms/acme"
BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
# The client that asks on a person's behalf, as Claude or another MCP client would. Made for this run only.
CLIENT = ("assistant", secrets.token_hex(16))
ALIAS = "workforce"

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


def api(method, path, body=None):
    status, answer = send(f"{GATEWAY}/api{path}", body, {"Authorization": f"Bearer {OPERATOR}"}, method)
    if status >= 400:
        raise SystemExit(f"{method} {path}: {status} {answer}")
    return answer


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def claims(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


# The stand-in identity provider: a signing key, the two documents a receiver reads, and assertions.
class Provider:
    def __init__(self, path=""):
        self.dir = tempfile.mkdtemp()
        self.key = os.path.join(self.dir, "key.pem")
        subprocess.run(["openssl", "genrsa", "-out", self.key, "2048"], check=True, capture_output=True)
        modulus = subprocess.run(["openssl", "rsa", "-in", self.key, "-noout", "-modulus"], check=True, capture_output=True, text=True).stdout
        n = bytes.fromhex(modulus.strip().split("=")[1])
        self.kid = secrets.token_hex(8)
        self.read = set()
        self.jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid, "n": b64(n), "e": "AQAB"}]}
        provider = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                provider.read.add(self.path[len(path):])
                if self.path == f"{path}/.well-known/openid-configuration":
                    body = {"issuer": provider.issuer, "jwks_uri": f"{provider.issuer}/jwks"}
                elif self.path == f"{path}/jwks":
                    body = provider.jwks
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}{path}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def assertion(self, sub, header=None, **change):
        now = int(time.time())
        head = {"alg": "RS256", "typ": "oauth-id-jag+jwt", "kid": self.kid, **(header or {})}
        body = {"iss": self.issuer, "sub": sub, "aud": ISSUER, "client_id": CLIENT[0], "jti": secrets.token_hex(16),
                "iat": now, "exp": now + 60, "resource": RESOURCE, "scope": "mcp:tools", **change}
        body = {k: v for k, v in body.items() if v is not None}
        signed = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(body).encode())}"
        if head["alg"] == "none":
            return signed + "."
        if head["alg"] == "HS256":
            # The known trick: the issuer's public key, which anyone can read, used as a shared secret.
            public = subprocess.run(["openssl", "rsa", "-in", self.key, "-pubout"], check=True, capture_output=True).stdout
            return f"{signed}.{b64(hmac.new(public, signed.encode(), hashlib.sha256).digest())}"
        mark = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key], input=signed.encode(), check=True, capture_output=True).stdout
        return f"{signed}.{b64(mark)}"


def grant(assertion, scope="mcp:tools", client=CLIENT):
    """What the client sends to Keycloak's token endpoint: the assertion, and itself as the client."""
    form = {"grant_type": BEARER, "assertion": assertion, "client_id": client[0], "client_secret": client[1]}
    if scope:
        form["scope"] = scope
    return send(TOKEN_URL, form=form)


# The stand-in API behind the gateway: one operation, no sign-in of its own.
class Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        body = SPEC if self.path == "/openapi.json" else {"open": 3} if self.path == "/tickets" else None
        data = json.dumps(body if body is not None else {"error": "no such path"}).encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


backend = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Tickets", "version": "1.0.0"},
    "servers": [{"url": f"http://127.0.0.1:{backend.server_address[1]}"}],
    "paths": {"/tickets": {"get": {"operationId": "count", "summary": "Open tickets", "description": "How many tickets are open."}}},
}
threading.Thread(target=backend.serve_forever, daemon=True).start()
RESOURCE = f"{GATEWAY}/mcp/desk"
TOOL = "tickets_count"


def call(token, name=TOOL):
    version = "2026-07-28"
    meta = {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "idjag-check", "version": "1"}}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}, "_meta": meta}}
    headers = {"MCP-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": name, "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with opener.open(urllib.request.Request(RESOURCE, json.dumps(body).encode(), {**headers, "Content-Type": "application/json"}), timeout=30) as f:
            status, text, asked = f.status, f.read().decode(), f.headers.get("WWW-Authenticate", "")
    except urllib.error.HTTPError as e:
        status, text, asked = e.code, e.read().decode(errors="replace"), e.headers.get("WWW-Authenticate", "")
    return status, text, asked


# Set up at Keycloak, as its administrator would: the issuer to trust, the client that may use the grant, and who is who.
status, answer = send(f"{KEYCLOAK}/realms/master/protocol/openid-connect/token",
                      form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin-password"})
if status != 200:
    raise SystemExit(f"Keycloak did not sign its administrator in: {status} {answer}")
admin = {"Authorization": f"Bearer {answer['access_token']}"}


def keycloak(method, path, body=None):
    status, answer = send(f"{ADMIN}{path}", body, admin, method)
    if status >= 400:
        raise SystemExit(f"Keycloak, {method} {path}: {status} {answer}")
    return answer


def trust(alias, provider):
    keycloak("POST", "/identity-provider/instances", {
        "alias": alias, "providerId": "oidc", "enabled": True, "hideOnLogin": True,
        "config": {"issuer": provider.issuer, "jwksUrl": f"{provider.issuer}/jwks", "useJwksUrl": "true", "validateSignature": "true",
                   "clientId": "not-used", "clientSecret": "not-used", "authorizationUrl": f"{provider.issuer}/not-used", "tokenUrl": f"{provider.issuer}/not-used",
                   "jwtAuthorizationGrantEnabled": "true", "jwtAuthorizationGrantAssertionReuseAllowed": "false",
                   "jwtAuthorizationGrantMaxAllowedAssertionExpiration": "300"}})


def client(name, secret, alias):
    keycloak("POST", "/clients", {
        "clientId": name, "secret": secret, "publicClient": False, "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False, "defaultClientScopes": ["basic", "profile", "groups"], "optionalClientScopes": ["mcp:tools", "orders"],
        "attributes": {"oauth2.jwt.authorization.grant.enabled": "true", "oauth2.jwt.authorization.grant.idp": alias}})


def link(user, alias, sub):
    found = keycloak("GET", f"/users?username={user}&exact=true")
    keycloak("POST", f"/users/{found[0]['id']}/federated-identity/{alias}", {"userId": sub, "userName": user})
    return found[0]["id"]


company = Provider()
trust(ALIAS, company)
client(*CLIENT, ALIAS)
# At the company's provider dana is "emp-1001" and erin "emp-1002"; Keycloak knows which of its users each is.
at_keycloak = {user: link(user, ALIAS, sub) for user, sub in (("dana", "emp-1001"), ("erin", "emp-1002"))}

# Set up at the gateway, as in the other checks: a reviewed service on a server that the support group may call.
service = api("POST", "/services", {"slug": "tickets", "name": "Tickets", "owner": "Support team", "spec": json.dumps(SPEC)})
revision = api("GET", f"/revisions/{service['revision']}")
api("POST", f"/revisions/{service['revision']}/approve", {"content_hash": revision["content_hash"], "note": "ID-JAG check"})
api("POST", "/servers", {"slug": "desk", "name": "Desk", "members": [{"service_id": service["id"]}],
                         "access": [{"subject": "group:support", "max_risk": "read"}]})


def refused(status, answer, error="invalid_grant"):
    return status in (400, 401) and isinstance(answer, dict) and answer.get("error") == error and "access_token" not in answer


def said(answer):
    return json.dumps({k: v for k, v in answer.items() if k != "access_token"}) if isinstance(answer, dict) else str(answer)[:200]


# 1. What a client reads before it asks for a token: the gateway says where, and Keycloak says it takes the grant.
status, text, asked = call(None)
pointer = asked.split('resource_metadata="')[1].split('"')[0] if 'resource_metadata="' in asked else ""
check("with no token the gateway answers 401 and points at its resource metadata", status == 401 and pointer.startswith(GATEWAY), f"{status} {asked}")
status, about = send(pointer) if pointer else (0, {})
check("that document names the MCP endpoint exactly as the client called it", status == 200 and about.get("resource") == RESOURCE, about)
check("it is at the address a client tries when it is given no pointer", pointer == f"{GATEWAY}/.well-known/oauth-protected-resource/mcp/desk", pointer)
status, whole = send(f"{GATEWAY}/.well-known/oauth-protected-resource")
check(
    "the address without a path answers too, names the gateway and the same issuer",
    status == 200 and whole.get("resource") == GATEWAY and whole.get("authorization_servers") == about.get("authorization_servers"),
    whole,
)
check("the 401 names the scope to ask for", 'scope="mcp:tools"' in asked, asked)
check("and the document names Keycloak's issuer first", (about.get("authorization_servers") or [""])[0] == ISSUER, about)
status, published = send(f"{ISSUER}/.well-known/openid-configuration")
check("Keycloak's metadata carries that issuer and lists the JWT bearer grant",
      status == 200 and published.get("issuer") == ISSUER and BEARER in published.get("grant_types_supported", []), published.get("grant_types_supported"))
check("Keycloak's token endpoint is at the issuer's address", str(published.get("token_endpoint", "")).startswith(ISSUER + "/"), published.get("token_endpoint"))

# 2. An assertion for a person becomes an access token, and the gateway runs a tool as that person.
tokens = {}
for user, sub in (("dana", "emp-1001"), ("erin", "emp-1002")):
    status, answer = grant(company.assertion(sub))
    check(f"Keycloak gives an access token for {user}'s assertion", status == 200 and answer.get("token_type") == "Bearer" and "access_token" in answer, said(answer))
    if status != 200:
        continue
    tokens[user] = answer["access_token"]
    c = claims(tokens[user])
    check(f"it says how long it lasts and comes with no refresh token ({user})", answer.get("expires_in", 0) > 0 and "refresh_token" not in answer, said(answer))
    check(f"it names {user} as Keycloak knows them, not by the provider's subject", c.get("sub") == at_keycloak[user] and c.get("preferred_username") == user, c)
    check(f"it is issued by Keycloak for the gateway, and says which client asked ({user})",
          c.get("iss") == ISSUER and GATEWAY in (c.get("aud") if isinstance(c.get("aud"), list) else [c.get("aud")]) and c.get("azp") == CLIENT[0], c)
    status, text, _ = call(tokens[user])
    check(f"the gateway takes that token as it is and runs the tool for {user}", status == 200 and '\\"open\\":3' in text and '"isError":false' in text, f"{status} {text[:300]}")
records = api("GET", "/audit?kind=call&limit=10")
called = {r.get("actor") for r in records if r.get("outcome") == "ok" and TOOL in json.dumps(r)}
check("the audit log has a record of each call that names the person by Keycloak's subject",
      called == {f"user:{at_keycloak[u]}" for u in tokens} and len(tokens) == 2, json.dumps(records)[:600])

# 3. The gateway's own part: only a token for this gateway gets in, however it was obtained.
status, answer = grant(company.assertion("emp-1001", scope="orders"), scope="orders")
elsewhere = answer.get("access_token", "") if isinstance(answer, dict) else ""
audience = claims(elsewhere).get("aud") if elsewhere else None
check("the same grant gives dana a token for another resource, the orders API", status == 200 and audience == "orders-api", said(answer) + f" {audience}")
before = len(api("GET", "/audit?kind=call&limit=50"))
status, text, asked = call(elsewhere)
check("the gateway refuses that token, as one for a different audience", status == 401 and "different audience" in text and 'error="invalid_token"' in asked, f"{status} {text[:200]} {asked}")
status, text, asked = call(company.assertion("emp-1001"))
check("the gateway refuses the assertion itself: it is not an access token", status == 401 and 'error="invalid_token"' in asked, f"{status} {text[:200]}")
check("neither ran a tool", len(api("GET", "/audit?kind=call&limit=50")) == before)

# 4. What Keycloak refuses. Each assertion below is right in everything but the one thing named.
now = int(time.time())
stranger = Provider()
second = Provider("/issuers/two")
trust("second", second)
forger = Provider()
forger.kid, forger.issuer = company.kid, company.issuer
again = company.assertion("emp-1002")
grant(again)
for what, assertion, as_client, error in (
    ("an assertion presented a second time", again, CLIENT, "invalid_grant"),
    ("an audience that is another authorization server", company.assertion("emp-1001", aud=f"{KEYCLOAK}/realms/master"), CLIENT, "invalid_grant"),
    ("two audiences", company.assertion("emp-1001", aud=[ISSUER, "https://other.example"]), CLIENT, "invalid_grant"),
    ("an issuer that nobody registered", stranger.assertion("emp-1001"), CLIENT, "invalid_grant"),
    ("an issuer that differs from a registered one only in its path", company.assertion("emp-1001", iss=f"{company.issuer}/issuers/two"), CLIENT, "invalid_grant"),
    ("an issuer that is registered, but not for this client", second.assertion("emp-1001"), CLIENT, "invalid_grant"),
    ("a signature by a key the issuer does not publish", forger.assertion("emp-1001"), CLIENT, "invalid_grant"),
    ("an unsigned assertion", company.assertion("emp-1001", header={"alg": "none"}), CLIENT, "invalid_grant"),
    ("an assertion signed with the issuer's public key as a shared secret", company.assertion("emp-1001", header={"alg": "HS256"}), CLIENT, "invalid_grant"),
    ("an assertion that has expired", company.assertion("emp-1001", iat=now - 600, exp=now - 300), CLIENT, "invalid_grant"),
    ("an assertion issued in the future", company.assertion("emp-1001", iat=now + 600, exp=now + 660), CLIENT, "invalid_grant"),
    ("an assertion that does not say when it ends", company.assertion("emp-1001", exp=None), CLIENT, "invalid_grant"),
    ("an assertion with no jti", company.assertion("emp-1001", jti=None), CLIENT, "invalid_grant"),
    ("an assertion with no subject", company.assertion(None), CLIENT, "invalid_grant"),
    ("a subject that Keycloak has no user for", company.assertion("emp-9999"), CLIENT, "invalid_grant"),
    ("an assertion made out to another client", company.assertion("emp-1001", client_id="kronborg-cli"), CLIENT, "invalid_grant"),
    ("an assertion that names no client", company.assertion("emp-1001", client_id=None), CLIENT, "invalid_grant"),
    ("a client that was not allowed the grant", company.assertion("emp-1001", client_id="kronborg-gateway"), ("kronborg-gateway", "only-for-this-example-exchange"), "invalid_grant"),
    ("a wrong client secret", company.assertion("emp-1001"), (CLIENT[0], "not-the-secret"), "unauthorized_client"),
):
    status, answer = grant(assertion, client=as_client)
    check(f"Keycloak refuses {what}", refused(status, answer, error), f"{status} {said(answer)}")
keycloak("DELETE", f"/identity-provider/instances/{ALIAS}")
status, answer = grant(company.assertion("emp-1001"))
check("Keycloak refuses an issuer that its administrator removed", refused(status, answer), f"{status} {said(answer)}")
trust(ALIAS, company)
for user, sub in (("dana", "emp-1001"), ("erin", "emp-1002")):
    link(user, ALIAS, sub)

# 5. What this Keycloak does not check. These lines are not checks: they say what was seen, so that the table in
#    docs/claude-connector.md can be compared with a later Keycloak. None of them gets a token past the gateway
#    that is not for the gateway.
version = send(f"{KEYCLOAK}/admin/serverinfo", headers=admin)[1].get("systemInfo", {}).get("version", "unknown")
print(f"\nSeen with Keycloak {version}, where the feature is experimental:")
for what, assertion, more in (
    ("a typ header other than oauth-id-jag+jwt", company.assertion("emp-1001", header={"typ": "JWT"}), {}),
    ("its token endpoint as the audience, in place of its issuer", company.assertion("emp-1001", aud=TOKEN_URL), {}),
    ("a resource claim that names another server", company.assertion("emp-1001", resource="https://elsewhere.example/mcp"), {}),
    ("a resource parameter that names another server", company.assertion("emp-1001"), {"resource": "https://elsewhere.example/mcp"}),
    ("a scope in the request that the assertion does not carry", company.assertion("emp-1001", scope="mcp:tools"), {"scope": "orders"}),
):
    form = {"grant_type": BEARER, "assertion": assertion, "client_id": CLIENT[0], "client_secret": CLIENT[1], "scope": "mcp:tools", **more}
    status, answer = send(TOKEN_URL, form=form)
    print(f"seen  {what}: {'accepted' if status == 200 else 'refused, ' + said(answer)}")
print(f"seen  read from the issuer for its keys: {', '.join(sorted(company.read)) or 'nothing'}")
methods = published.get("token_endpoint_auth_methods_supported", [])
for what, value in (
    ("client_id_metadata_document_supported", published.get("client_id_metadata_document_supported")),
    ("token_endpoint_auth_methods_supported has none", "none" in methods),
    ("token_endpoint_auth_methods_supported has client_secret_post", "client_secret_post" in methods),
    ("token_endpoint_auth_methods_supported has private_key_jwt", "private_key_jwt" in methods),
    ("registration_endpoint", bool(published.get("registration_endpoint"))),
    ("code_challenge_methods_supported has S256", "S256" in published.get("code_challenge_methods_supported", [])),
    ("authorization_response_iss_parameter_supported", published.get("authorization_response_iss_parameter_supported")),
    ("scopes_supported has ema_issuer:manage", "ema_issuer:manage" in published.get("scopes_supported", [])),
    ("scopes_supported has offline_access", "offline_access" in published.get("scopes_supported", [])),
):
    print(f"seen  metadata, {what}: {'not there' if value is None else str(value).lower()}")

# 6. Nothing that was sent is in what the gateway keeps.
everything = json.dumps(api("GET", "/audit?limit=200"))
check("no record holds a token, an assertion or the client's secret", not any(t in everything for t in [*tokens.values(), elsewhere, again, CLIENT[1]]) and "eyJ" not in everything)

print(f"\n{count - len(failed)} of {count} checks passed")
sys.exit(1 if failed else 0)
