#!/bin/sh
# Regenerates docs/img/screens/*.png from the real console.
#
# Builds the console, starts stit-demo on a free loopback port, drives the
# installed Chrome through the screens (ui/scripts/screenshots.mjs) and stops
# the demo again. Needs Go, pnpm and Google Chrome.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
port=${STIT_DEMO_PORT:-8189}
tmp=$(mktemp -d -t stit-demo.XXXXXX)
log="$tmp/demo.log"
demo=""
trap 'if [ -n "$demo" ]; then kill "$demo" 2>/dev/null || true; fi; rm -rf "$tmp"' EXIT INT TERM

pnpm -C "$root/ui" install --frozen-lockfile
pnpm -C "$root/ui" build

# The binary is built outside ui/dist: that directory is served to the browser.
(cd "$root" && go build -o "$tmp/stit-demo" ./cmd/stit-demo)
"$tmp/stit-demo" -addr "127.0.0.1:$port" -ui "$root/ui/dist" >"$log" 2>&1 &
demo=$!

i=0
until curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 50 ]; then
    echo "stit-demo did not start; its log:" >&2
    cat "$log" >&2
    exit 1
  fi
  sleep 0.2
done

STIT_URL="http://127.0.0.1:$port" node "$root/ui/scripts/screenshots.mjs"
