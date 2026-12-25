#!/usr/bin/env bash
# Runs the official MCP conformance suite against a gateway with a fixture server behind it.
# Usage: tests/conformance/run.sh [path to the toolgantry binary]
# Exits with an error when a scenario outside expected-failures.yaml fails, or when a listed one starts to pass.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=${1:-$here/../../target/debug/toolgantry}
out=${OUT:-$(mktemp -d)}
mkdir -p "$out"
suite=${CONFORMANCE:-npx --yes @modelcontextprotocol/conformance@0.2.0}
export NO_PROXY=127.0.0.1
gw=http://127.0.0.1:18080
token=tgo_conformance-run-only-0123456789abcdef
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

node "$here/fixture.mjs" 19200 &
TOOLGANTRY_LISTEN=127.0.0.1:18080 TOOLGANTRY_PUBLIC_URL=$gw TOOLGANTRY_DATA_DIR=$out/data \
  TOOLGANTRY_BOOTSTRAP_TOKEN=$token TOOLGANTRY_EGRESS_ALLOW=127.0.0.0/8 "$bin" serve >"$out/gateway.log" 2>&1 &
for url in $gw/readyz http://127.0.0.1:19200; do
  for _ in $(seq 50); do curl -s -o /dev/null "$url" && break || sleep 0.2; done
done

api() { curl -fsS -X "$1" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' "$gw/api$2" ${3:+-d "$3"}; }
svc=$(api POST /services '{"slug":"fixture","name":"Fixture","kind":"mcp","base_url":"http://127.0.0.1:19200/mcp"}')
rev=$(jq -r .revision <<<"$svc")
# The gateway treats tools of unknown effect as writes. A reviewer marks these as read-only, which public access needs.
api PATCH "/revisions/$rev" "$(api GET "/revisions/$rev" | jq '{overrides: [.catalog.tools[] | {(.name): {risk: "read"}}] | add}')" >/dev/null
api POST "/revisions/$rev/approve" "$(api GET "/revisions/$rev" | jq '{content_hash}')" >/dev/null
api POST /servers "$(jq '{slug: "conformance", name: "Conformance", prefix_names: false, members: [{service_id: .id}], access: [{subject: "public"}]}' <<<"$svc")" >/dev/null

status=0
for version in 2026-07-28 2025-11-25; do
  echo "== MCP $version"
  $suite server --url "$gw/mcp/conformance" --suite all --spec-version $version --timeout 10000 \
    --expected-failures "$here/expected-failures-$version.yaml" >"$out/$version.txt" 2>&1 || status=1
  sed -n '/=== SUMMARY/,$p' "$out/$version.txt"
done
exit $status
