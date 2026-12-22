#!/usr/bin/env bash
# The drill for "The CA or several keys are compromised" in
# docs/operations.md, with the shipped programs: an installation is used, then
# its CA and every signing key are given up. A second one with a new trust
# domain, CA, keys and certificates starts on the same database and the same
# audit checkpoints. What the old one issued must be worth nothing, people must
# get back in, and the trail must be whole across the change.
# Needs PostgreSQL, python3, jq and curl; everything else is dev-stack.sh.
#   DATABASE_URL=postgres:///postgres?host=/tmp scripts/key-recovery.sh
set -euo pipefail
cd "$(dirname "$0")/.."
admin=${DATABASE_URL:?URL of a PostgreSQL where a database may be created}
name=stit_drill_$$
work=$(mktemp -d "${TMPDIR:-/tmp}/stit-drill.XXXXXX")
stack="" service=""
stop() { [ -z "$stack" ] || { kill -TERM "$stack" 2> /dev/null || true; wait "$stack" 2> /dev/null || true; stack=""; }; }
finish() {
  local code=$?
  stop
  [ -z "$service" ] || { kill "$service" 2> /dev/null; wait "$service" 2> /dev/null; } || true
  psql -q "$admin" -c "DROP DATABASE IF EXISTS $name WITH (FORCE)" || true
  [ $code = 0 ] || echo "failed; the logs are in $work"
  exit $code
}
trap finish EXIT
say() { echo; echo "== $*"; }
no() { echo "BAD  $*"; exit 1; }
psql -q "$admin" -c "CREATE DATABASE $name"
export STIT_DEV_DATABASE_URL="${admin%/postgres*}/$name${admin##*/postgres}"
export STIT_DEV_ANCHOR=$work/anchor STIT_DEV_API_PORT=18443
# The private service has nothing to do with STIT's keys and stays.
python3 -c 'import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096): self.request.sendall(data)
class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True; daemon_threads = True
Server(("127.0.0.1", 17399), Echo).serve_forever()' > "$work/service.log" 2>&1 &
service=$!
export STIT_DEV_DEST=127.0.0.1:17399
base=17400
start() { # directory trust-domain arguments
  local dir=$1 td=$2
  shift 2
  STIT_DEV_DIR=$dir STIT_DEV_TRUST_DOMAIN=$td STIT_DEV_PORT_BASE=$base scripts/dev-stack.sh "$@" > "$dir.log" 2>&1 &
  stack=$!
  for _ in $(seq 300); do
    if grep -q "development stack is running" "$dir.log"; then return 0; fi
    kill -0 "$stack" 2> /dev/null || break
    sleep 0.5
  done
  tail -30 "$dir.log"
  no "the installation did not start"
}
as() { local dir=$1 user=$2; shift 2; "$dir/bin/stit" "$@" --home "$dir/users/$user"; }
through() { # directory: opens a session as mila and sends a line through it
  "$1/bin/stit" connect orders-db -L 15439 --purpose maintenance --home "$1/users/mila" > "$1.connect" 2>&1 &
  local c=$! got=""
  for _ in $(seq 40); do
    got=$(python3 -c 'import socket
s = socket.create_connection(("127.0.0.1", 15439), 2); s.settimeout(3); s.sendall(b"through"); print(s.recv(64).decode())' 2> /dev/null || true)
    [ "$got" = through ] && break
    kill -0 $c 2> /dev/null || break
    sleep 0.25
  done
  kill $c 2> /dev/null || true
  wait $c 2> /dev/null || true
  [ "$got" = through ]
}

say "an installation in use"
old=$work/old new=$work/new
mkdir "$old"
start "$old" old.test --bootstrap
through "$old" || { cat "$old.connect"; no "no access before the drill"; }
as "$old" oto audit checkpoint
as "$old" oto audit verify
stop

say "its CA and all keys are given up; only the database, the checkpoints and public halves remain"
began=$(date +%s)
mkdir "$new"
cp -r "$old/users" "$new/users"
rm -f "$new"/users/*/token "$new"/users/*/profile.json
STIT_DEV_FORMER_KEYS=$(jq -c .audit "$old/keys/trust.json")
export STIT_DEV_FORMER_KEYS
base=17500
start "$new" new.test
for u in olga vera oto mila; do
  as "$new" $u login --control https://127.0.0.1:18443 --trust "$new/keys/trust.json" --user $u > /dev/null
done
jq -r '[.grant, .lease, .revocation, .bundle, .audit] | map(keys[]) | .[]' "$old/keys/trust.json" "$new/keys/trust.json" | sort | uniq -d > "$work/shared"
[ ! -s "$work/shared" ] || no "a key is in both installations"

say "everything issued before is void"
as "$new" oto instances list --wait 1 --timeout 30s
as "$new" oto revoke everything --reason "keys stolen" --wait 30s
# The cut-off is in whole seconds and takes the second it falls into with it.
sleep 1

say "what the old CA and keys made is refused"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$new/pki/control/ca.crt" --cert "$old/pki/connector/connector.crt" --key "$old/pki/connector/connector.key" \
  -X POST -d '{}' https://127.0.0.1:17501/agent/v1/sync || true)
[ "$code" = 000 ] || no "the control plane talks to a certificate of the old CA ($code)"
echo "ok   the old connector's certificate"
own=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$new/pki/control/ca.crt" --cert "$new/pki/connector/connector.crt" --key "$new/pki/connector/connector.key" \
  -X POST -d '{}' https://127.0.0.1:17501/agent/v1/sync || true)
[ "$own" != 000 ] || no "the comparison proves nothing: the new certificate is refused too"
if as "$old" oto sessions list > /dev/null 2>&1; then no "an old sign-in still works"; fi
echo "ok   the old sign-in"

say "people get back in, and policy can change"
through "$new" || { cat "$new.connect"; tail -5 "$new/logs/connector.log"; no "no access after the drill"; }
echo "ok   a session through the new installation, $(($(date +%s) - began)) s after the start of the drill"
sed 's/maxSessionSeconds: 1800/maxSessionSeconds: 1200/' "$new/policy/30-access.yaml" > "$work/access" && cp "$work/access" "$new/policy/30-access.yaml"
as "$new" olga policy propose --summary "after the drill" "$new/policy"
as "$new" vera approve policy 2 --yes > /dev/null
as "$new" oto policy release 2 --wait 60s

say "the trail is whole across the change"
as "$new" oto audit checkpoint
as "$new" oto audit verify
echo
echo "the drill passed"
