#!/usr/bin/env bash
# Tries to get rid of locked audit checkpoints on a real S3 server with Object
# Lock (SeaweedFS), holding the credentials they were written with.
#
#   WEED=/path/to/weed scripts/s3-lock.sh
set -euo pipefail
cd "$(dirname "$0")/.."
weed=${WEED:?}
work=$(mktemp -d)
cat > "$work/s3.json" <<'JSON'
{"identities": [{"name": "stit", "credentials": [{"accessKey": "stit-check", "secretKey": "stit-check-secret"}], "actions": ["Admin", "Read", "Write", "List"]}]}
JSON
port=${PORT:-18333}
"$weed" server -dir "$work" -ip 127.0.0.1 -ip.bind 127.0.0.1 -filer -s3 -s3.config "$work/s3.json" -s3.port "$port" \
  -master.port $((port + 1)) -volume.port $((port + 2)) -filer.port $((port + 3)) -master.volumeSizeLimitMB 64 > "$work/weed.log" 2>&1 &
server=$!
trap 'kill -9 $server 2> /dev/null; wait 2> /dev/null || true' EXIT
ready=no
for _ in $(seq 60); do
  # An answer in S3's own words, even a refusal, means that it is up.
  if curl -s "http://127.0.0.1:$port/" | grep -q "<Error>"; then ready=yes; break; fi
  sleep 1
done
[ $ready = yes ] || { tail -30 "$work/weed.log"; exit 1; }
sleep 3
STIT_TEST_S3_URL="http://127.0.0.1:$port" STIT_AUDIT_S3_ACCESS_KEY=stit-check STIT_AUDIT_S3_SECRET_KEY=stit-check-secret \
  go test -count=1 -v -run 'TestLockedCheckpointsOutliveTheirCredentials' ./internal/audit | tee "$work/test.log"
grep -q -- "--- PASS: TestLockedCheckpointsOutliveTheirCredentials" "$work/test.log"
