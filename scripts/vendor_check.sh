#!/usr/bin/env bash
# Each person signs in at an MCP server that Kronborg did not write, against a real identity provider: starts
# Keycloak with two realms (the company, and an MCP server that has accounts of its own), an MCP server built
# with the official MCP Python SDK that takes that realm's tokens, and a gateway with two-person review that
# signs people in at the company's realm. Then it runs scripts/vendor_check.mjs in a browser and stops all of it.
#
#   scripts/vendor_check.sh
#
# Needs Docker, Python 3.10 or later and Node.js with Playwright. Set BIN=/path/to/kronborg to use a binary you
# already have, and REFERENCE_PYTHON to a Python that has the package `mcp`: without it the script installs
# mcp 2.4.1 into an environment of its own. Set SHOTS=/a/directory for pictures of the pages on the way.
# The ports are fixed, because the realms in examples/keycloak name the addresses: the gateway on 18080,
# Keycloak on 18081, the MCP server on 18082. The walk waits out one token lifetime and takes about a minute.
set -euo pipefail
cd "$(dirname "$0")/.."

bin="${BIN:-}"
if [ -z "$bin" ]; then
  cargo build --locked
  bin=target/debug/kronborg
fi

gateway=127.0.0.1:18080
keycloak=http://127.0.0.1:18081
issuer="$keycloak/realms/acme"
desk="$keycloak/realms/desk"
mcp=http://127.0.0.1:18082/mcp
image="${KEYCLOAK_IMAGE:-keycloak/keycloak:26.4}"
container="kronborg-vendor-check-$$"
work=$(mktemp -d)
pids=()
stop() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  # The walk stops the MCP server and starts it again once. The one that runs now is named here.
  [ -f "$work/mcp.pid" ] && kill "$(cat "$work/mcp.pid")" 2>/dev/null || true
  wait 2>/dev/null || true
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap stop EXIT
trap 'exit 130' INT TERM

python="${REFERENCE_PYTHON:-}"
if [ -z "$python" ]; then
  python3 -m venv "$work/sdk"
  "$work/sdk/bin/pip" install --quiet mcp==2.4.1 "PyJWT[crypto]==2.15.1"
  python="$work/sdk/bin/python"
fi

docker run -d --name "$container" --network host -e KC_HTTP_PORT=18081 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin-password \
  -v "$PWD/examples/keycloak/realm.json:/opt/keycloak/data/import/realm.json:ro" \
  -v "$PWD/examples/keycloak/desk-realm.json:/opt/keycloak/data/import/desk-realm.json:ro" \
  "$image" start-dev --import-realm >/dev/null

token="kbo_$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

ready=
for _ in $(seq 120); do
  if curl -fsS --noproxy 127.0.0.1 "$issuer/.well-known/openid-configuration" >/dev/null 2>&1 &&
    curl -fsS --noproxy 127.0.0.1 "$desk/.well-known/openid-configuration" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ -z "$ready" ]; then
  echo "Keycloak did not start:" >&2
  docker logs "$container" 2>&1 | tail -n 30 >&2
  exit 1
fi

# The MCP server asks for a scope of its own, and a token with that scope names the server as its audience.
# Keycloak 26.4 does not read the `resource` that a client asks a token for (RFC 8707), so the audience
# is set here, on the scope, as Keycloak's own guide for MCP servers has it. A realm file that lists scopes
# would lose Keycloak's built-in ones, so this one is added after the import.
kc() { docker exec -i "$container" /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server "$keycloak" --realm master --user admin --password admin-password </dev/null >/dev/null 2>&1
scope=$(
  kc create client-scopes -r desk -i -f - <<JSON
{ "name": "desk.tools", "description": "Use the tools of the Desk MCP server.", "protocol": "openid-connect",
  "attributes": { "include.in.token.scope": "true", "display.on.consent.screen": "true" },
  "protocolMappers": [ { "name": "the Desk MCP server is the audience", "protocol": "openid-connect",
    "protocolMapper": "oidc-audience-mapper",
    "config": { "included.custom.audience": "$mcp", "access.token.claim": "true", "id.token.claim": "false",
                "introspection.token.claim": "true" } } ] }
JSON
)
client=$(kc get clients -r desk -q clientId=kronborg --fields id --format csv --noquotes </dev/null)
kc update "clients/$client/optional-client-scopes/$scope" -r desk </dev/null

# The MCP server reads Keycloak's signing keys at this machine, whatever proxy is set for everything else.
NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}" no_proxy="127.0.0.1,localhost${no_proxy:+,$no_proxy}" \
  "$python" examples/vendor-mcp/reference_server.py --issuer "$desk" --port 18082 --calls "$work/calls.jsonl" \
  >"$work/mcp.log" 2>&1 &
echo $! >"$work/mcp.pid"
: >"$work/calls.jsonl"

KRONBORG_LISTEN="$gateway" KRONBORG_PUBLIC_URL="http://$gateway" KRONBORG_DATA_DIR="$work/data" \
  KRONBORG_MASTER_KEY="$(python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')" \
  KRONBORG_BOOTSTRAP_TOKEN="$token" KRONBORG_EGRESS_ALLOW=127.0.0.0/8 KRONBORG_DRIFT_INTERVAL=0 \
  KRONBORG_TWO_PERSON_REVIEW=true \
  KRONBORG_OIDC_ISSUERS="$issuer" KRONBORG_OIDC_CLIENT_ID=kronborg-console KRONBORG_OIDC_CLIENT_SECRET=only-for-this-example \
  "$bin" serve >"$work/gateway.log" 2>&1 &
pids+=($!)

ready=
for _ in $(seq 60); do
  # The MCP server answers a request without a token with a refusal, which is an answer.
  if curl -fsS --noproxy 127.0.0.1 "http://$gateway/readyz" >/dev/null 2>&1 &&
    [ "$(curl -s -o /dev/null -w '%{http_code}' --noproxy 127.0.0.1 -X POST "$mcp")" = 401 ]; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ -z "$ready" ]; then
  echo "The gateway or the MCP server did not start:" >&2
  tail -n 20 "$work/gateway.log" "$work/mcp.log" >&2
  exit 1
fi

status=0
MCP_PYTHON="$python" MCP_PID="$work/mcp.pid" MCP_LOG="$work/mcp.log" GATEWAY_DB="$work/data/kronborg.db" \
  node scripts/vendor_check.mjs "http://$gateway" "$keycloak" "$token" "$mcp" "$work/calls.jsonl" "$work/gateway.log" || status=$?
if [ "$status" -ne 0 ]; then
  echo "Last lines of the gateway log:" >&2
  tail -n 30 "$work/gateway.log" >&2
  echo "Last lines of the MCP server's log:" >&2
  tail -n 15 "$work/mcp.log" >&2
fi
exit "$status"
