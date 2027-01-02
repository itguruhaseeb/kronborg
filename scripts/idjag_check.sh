#!/usr/bin/env bash
# Checks Enterprise-Managed Authorization against a real authorization server: starts Keycloak 26.7 with its
# experimental feature for identity assertions (ID-JAG) and the example realm, and a gateway that trusts it,
# then runs scripts/idjag_check.py and stops both. The gateway gets no setting for this: it is given the
# access token that Keycloak issued and nothing else.
#
#   scripts/idjag_check.sh
#
# Needs Docker, Python 3 and openssl. Set BIN=/path/to/kronborg to use a binary you already have.
# The ports are fixed, because the realm in examples/keycloak/realm.json names the gateway's address:
# the gateway on 18080, Keycloak on 18081.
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
# The other checks run on 26.4. This one needs 26.7, the first version that takes the grant.
image="${KEYCLOAK_ID_JAG_IMAGE:-keycloak/keycloak:26.7}"
realm="${REALM:-$PWD/examples/keycloak/realm.json}"
container="kronborg-idjag-check-$$"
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
  -v "$realm:/opt/keycloak/data/import/realm.json:ro" "$image" start-dev --import-realm --features=identity-assertion-jwt >/dev/null

token="kbo_$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

ready=
for _ in $(seq 120); do
  if curl -fsS --noproxy 127.0.0.1 "$issuer/.well-known/openid-configuration" >/dev/null 2>&1; then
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
  KRONBORG_OIDC_ISSUERS="$issuer" \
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
python3 scripts/idjag_check.py "http://$gateway" "$token" "$keycloak" || status=$?
# No token and no assertion of this run may be in the gateway's log.
if grep -q "eyJhbGciOi" "$work/gateway.log"; then
  echo "FAIL  the gateway's log holds a token or an assertion" >&2
  status=1
else
  echo "ok    the gateway's log holds no token and no assertion"
fi
if [ "$status" -ne 0 ]; then
  echo "Last lines of the gateway log:" >&2
  tail -n 30 "$work/gateway.log" >&2
fi
exit "$status"
