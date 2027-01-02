#!/usr/bin/env bash
# Runs the sample order API and a gateway on this machine, on free ports, with a throwaway database.
#
#   scripts/local.sh e2e      # run the end-to-end test against them, then stop both
#   scripts/local.sh demo     # fill the gateway with sample data and keep it running for you
#   scripts/local.sh console  # fill it, walk through the console in a browser, then stop both
#   scripts/local.sh story    # fill it, play the demo agent's job with an approval and a pause, then stop both
#   scripts/local.sh shots    # fill it and take the screenshots in docs/images, then stop both
#   scripts/local.sh dark     # fill it, measure the contrast of every text in light and dark, then stop both
#
# Needs Rust and Python 3, Node.js for the web console, and for "console", "shots" and "dark" also Playwright.
# Set BIN=/path/to/kronborg to use a binary you already have. The web console is compiled into the binary:
# this script builds it first when it is missing and Node.js is there, and leaves a built one as it is.
set -euo pipefail
mode="${1:-}"
case "$mode" in e2e | demo | console | story | shots | dark) ;; *)
  sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
  ;;
esac
cd "$(dirname "$0")/.."

bin="${BIN:-}"
if [ -z "$bin" ]; then
  # The web console is compiled into the binary. Whoever runs the demo wants it, so it is built here when it is missing.
  if [ "$mode" != e2e ] && [ ! -d console/dist/assets ]; then
    if command -v npm >/dev/null 2>&1; then
      (cd console && npm ci --no-audit --no-fund && npm run build)
    else
      echo "Node.js is not installed, so the web console cannot be built, and the gateway will show a page that says so." >&2
      echo "Everything else works. Install Node.js and run this again to get the console." >&2
    fi
  fi
  cargo build --locked
  bin=target/debug/kronborg
fi

began=$(date +%s)
work=$(mktemp -d)
pids=()
stop() {
  # Written this way because the bash 3.2 of macOS treats an empty array as unset.
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap stop EXIT
trap 'exit 130' INT TERM

free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
# The contrast check adds a service whose callers are seen as themselves, which needs a trusted issuer.
# Nothing is ever asked of this one: the name cannot be resolved.
if [ "$mode" = dark ]; then
  issuer="${KRONBORG_OIDC_ISSUERS:-https://sign-in.invalid/realms/check}"
  export KRONBORG_OIDC_ISSUERS="$issuer"
fi
api="127.0.0.1:$(free_port)"
gateway="127.0.0.1:${PORT:-$(free_port)}"
token="kbo_$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

"$bin" demo-api --listen "$api" >"$work/api.log" 2>&1 &
pids+=($!)
KRONBORG_LISTEN="$gateway" KRONBORG_PUBLIC_URL="http://$gateway" KRONBORG_DATA_DIR="$work/data" \
  KRONBORG_MASTER_KEY="$(python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')" \
  KRONBORG_BOOTSTRAP_TOKEN="$token" KRONBORG_EGRESS_ALLOW=127.0.0.0/8 KRONBORG_DRIFT_INTERVAL=0 \
  "$bin" serve >"$work/gateway.log" 2>&1 &
pids+=($!)

ready=
for _ in $(seq 60); do
  if curl -fsS --noproxy 127.0.0.1 "http://$gateway/readyz" >/dev/null 2>&1 && curl -fsS --noproxy 127.0.0.1 "http://$api/demo/state" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ -z "$ready" ]; then
  echo "The gateway or the sample API did not start:" >&2
  tail -n 20 "$work/gateway.log" "$work/api.log" >&2
  exit 1
fi

if [ "$mode" = e2e ]; then
  status=0
  python3 examples/orders/e2e.py --url "http://$gateway" --token "$token" --api "http://$api" || status=$?
  if [ "$status" -ne 0 ]; then
    echo "Last lines of the gateway log:" >&2
    tail -n 30 "$work/gateway.log" >&2
  fi
  exit "$status"
fi

key=$(python3 scripts/demo.py --url "http://$gateway" --token "$token" --api "http://$api")
if [ "$mode" != demo ]; then
  status=0
  case "$mode" in
  console) node scripts/console_check.mjs "$token" "http://$gateway" || status=$? ;;
  story) python3 scripts/story_check.py --url "http://$gateway" --token "$token" --key "$key" --since "$began" || status=$? ;;
  shots) node scripts/screenshots.mjs "$token" "http://$gateway" docs/images "$key" || status=$? ;;
  dark) node scripts/dark_check.mjs "$token" "http://$gateway" "${DARK_OUT:-target/dark-check}" || status=$? ;;
  esac
  if [ "$status" -ne 0 ]; then
    echo "Last lines of the gateway log:" >&2
    tail -n 30 "$work/gateway.log" >&2
  fi
  exit "$status"
fi
cat <<TEXT

The gateway is running with sample data.

  Console        http://$gateway
  Sign in with   $token
  MCP endpoint   http://$gateway/mcp/support
  Agent key      $key
  Sample API     http://$api  (definition at /openapi.json)

To watch an agent at work, run this in a second terminal:

  scripts/demo_agent.py --url http://$gateway --key $key

It is a script with canned model answers. It asks a model, reads an order and asks for a refund, and the
refund waits under Approvals in the console until you decide.

Press Ctrl-C to stop. Nothing is kept.
TEXT
wait
