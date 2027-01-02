#!/usr/bin/env bash
# A person connects their own account at an API, against a real identity provider: starts Keycloak with
# two realms (the company, and an API that has accounts of its own) and a gateway that signs people in at
# the company's realm, then runs scripts/connect_check.mjs in a browser and stops all of it.
#
#   scripts/connect_check.sh
#
# Needs Docker, Python 3 and Node.js with Playwright. Set BIN=/path/to/kronborg to use a binary you already have.
# Set SHOTS=/a/directory for pictures of the pages on the way.
# The ports are fixed, because the realms in examples/keycloak name the gateway's address:
# the gateway on 18080, Keycloak on 18081. The walk waits out one token lifetime and takes about a minute.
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
image="${KEYCLOAK_IMAGE:-keycloak/keycloak:26.4}"
container="kronborg-connect-check-$$"
work=$(mktemp -d)
pids=()
stop() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap stop EXIT
trap 'exit 130' INT TERM

docker run -d --name "$container" --network host -e KC_HTTP_PORT=18081 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin-password \
  -v "$PWD/examples/keycloak/realm.json:/opt/keycloak/data/import/realm.json:ro" \
  -v "$PWD/examples/keycloak/ledger-realm.json:/opt/keycloak/data/import/ledger-realm.json:ro" \
  "$image" start-dev --import-realm >/dev/null

token="kbo_$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

ready=
for _ in $(seq 120); do
  if curl -fsS --noproxy 127.0.0.1 "$issuer/.well-known/openid-configuration" >/dev/null 2>&1 &&
    curl -fsS --noproxy 127.0.0.1 "$keycloak/realms/ledger/.well-known/openid-configuration" >/dev/null 2>&1; then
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

KRONBORG_LISTEN="$gateway" KRONBORG_PUBLIC_URL="http://$gateway" KRONBORG_DATA_DIR="$work/data" \
  KRONBORG_MASTER_KEY="$(python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')" \
  KRONBORG_BOOTSTRAP_TOKEN="$token" KRONBORG_EGRESS_ALLOW=127.0.0.0/8 KRONBORG_DRIFT_INTERVAL=0 \
  KRONBORG_OIDC_ISSUERS="$issuer" KRONBORG_OIDC_CLIENT_ID=kronborg-console KRONBORG_OIDC_CLIENT_SECRET=only-for-this-example \
  "$bin" serve >"$work/gateway.log" 2>&1 &
pids+=($!)

ready=
for _ in $(seq 60); do
  if curl -fsS --noproxy 127.0.0.1 "http://$gateway/readyz" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ -z "$ready" ]; then
  echo "The gateway did not start:" >&2
  tail -n 20 "$work/gateway.log" >&2
  exit 1
fi

status=0
node scripts/connect_check.mjs "http://$gateway" "$keycloak" "$token" "$work/gateway.log" || status=$?
if [ "$status" -ne 0 ]; then
  echo "Last lines of the gateway log:" >&2
  tail -n 30 "$work/gateway.log" >&2
fi
exit "$status"
