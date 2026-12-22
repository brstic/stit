#!/usr/bin/env bash
# The drill for replacing keys in docs/operations.md, with the shipped
# programs: every key of an installation in use is replaced, one after the
# other - grant, lease, revocation, audit, then the two that sign releases.
# After each a person must get to a private service, and what the key signs
# must work with the new one alone.
# Needs PostgreSQL, python3 and jq; the installation is made by dev-stack.sh.
#   DATABASE_URL=postgres:///postgres?host=/tmp scripts/key-rotation.sh
set -euo pipefail
cd "$(dirname "$0")/.."
admin=${DATABASE_URL:?URL of a PostgreSQL where a database may be created}
name=stit_rotation_$$
work=$(mktemp -d "${TMPDIR:-/tmp}/stit-rotation.XXXXXX")
d=$work/stack
control=0 signer=0 relay_a=0 relay_b=0 connector=0 service=0 stack=0
end() { # pid
  [ "$1" = 0 ] && return 0
  kill "$1" 2> /dev/null || true
  wait "$1" 2> /dev/null || true
}
finish() {
  local code=$?
  for p in $stack $connector $relay_a $relay_b $control $signer $service; do end "$p"; done
  psql -q "$admin" -c "DROP DATABASE IF EXISTS $name WITH (FORCE)" || true
  [ $code = 0 ] || echo "failed; the logs are in $work"
  exit $code
}
trap finish EXIT
say() { echo; echo "== $*"; }
no() { echo "BAD  $*"; exit 1; }
port() { for _ in $(seq 100); do if (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null; then return 0; fi; sleep 0.1; done; no "nothing listens on $1"; }

psql -q "$admin" -c "CREATE DATABASE $name"
export STIT_DEV_DATABASE_URL="${admin%/postgres*}/$name${admin##*/postgres}"
export STIT_DEV_API_PORT=18443 STIT_DEV_PORT_BASE=17600 STIT_DEV_DEST=127.0.0.1:17399 STIT_DEV_DIR=$d
python3 -c 'import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096): self.request.sendall(data)
class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True; daemon_threads = True
Server(("127.0.0.1", 17399), Echo).serve_forever()' > "$work/service.log" 2>&1 &
service=$!

say "an installation in use"
scripts/dev-stack.sh --bootstrap > "$work/stack.log" 2>&1 &
stack=$!
for _ in $(seq 300); do
  if grep -q "development stack is running" "$work/stack.log"; then break; fi
  kill -0 $stack 2> /dev/null || { tail -20 "$work/stack.log"; no "the installation did not start"; }
  sleep 0.5
done
bin=$d/bin
connector_bin=$(sed -n 's/^dev-stack: connector: //p' "$work/stack.log")
end $stack
stack=0
# From here on each program is started and stopped on its own.
run() { "$@" >> "$d/logs/rotation.log" 2>&1 & }
start_signer() { end $signer; run "$bin/stit-signer" --config "$d/config/signer.yaml"; signer=$!; port 17602; }
start_control() { end $control; run "$bin/stit-control" --dev --config "$d/config/control.yaml"; control=$!; port 18443; }
start_edges() { # both relays, one after the other, and the connector
  end $relay_a; run "$bin/stit-relay" --config "$d/config/relay-a.yaml"; relay_a=$!; port 17612
  end $relay_b; run "$bin/stit-relay" --config "$d/config/relay-b.yaml"; relay_b=$!; port 17622
  end $connector
  rm -f "$d/config/connector.json"
  "$bin/stit" config connector --fast --trust "$d/keys/trust.json" --instance connector-1 --tenant workshop --env production --site belgrade-dc \
    --relay 127.0.0.1:17611 --relay 127.0.0.1:17621 --control-url https://127.0.0.1:17601 \
    --cert "$d/pki/connector/connector.crt" --key "$d/pki/connector/connector.key" --ca "$d/pki/connector/ca.crt" \
    --state-dir "$d/state/connector" --out "$d/config/connector.json" > /dev/null
  run "$connector_bin" --config "$d/config/connector.json"; connector=$!
}
as() { local user=$1; shift; "$bin/stit" "$@" --home "$d/users/$user"; }
signin() { for u in olga vera oto mila; do as $u login --control https://127.0.0.1:18443 --trust "$d/keys/trust.json" --user $u > /dev/null; done; }
echoes() { # port
  python3 -c 'import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2); s.settimeout(2); s.sendall(b"through"); sys.exit(s.recv(64) != b"through")' "$1" 2> /dev/null
}
reached() { # opens sessions as mila until a line comes back through one
  local began c; began=$(date +%s)
  while [ $(($(date +%s) - began)) -lt 60 ]; do
    "$bin/stit" connect orders-db -L 15440 --purpose maintenance --home "$d/users/mila" >> "$d/logs/connect.log" 2>&1 &
    c=$!
    for _ in 1 2 3 4 5 6; do
      if echoes 15440; then end $c; echo "ok   a person gets to the service, after $(($(date +%s) - began)) s"; return 0; fi
      sleep 0.3
    done
    end $c
  done
  tail -5 "$d/logs/connect.log"; grep stit-connector "$d/logs/rotation.log" | tail -5
  no "nobody gets to the service"
}
signed_with() { # purpose key-id: the trust file names this key alone
  [ "$(jq -r ".$1 | keys | join(\" \")" "$d/keys/trust.json")" = "$2" ] || no "the trust file has other $1 keys"
}
for p in grant lease revocation bundle audit; do "$bin/stit" keys public --dir "$d/keys/control" $p > "$work/$p.json"; done
"$bin/stit" keys public --dir "$d/keys/signer" cosign > "$work/cosign.json"
trust() { # public halves...
  rm -f "$d/keys/trust.json"
  "$bin/stit" keys trust --trust-domain stit.test --ca "$d/pki/ca/ca.crt" -o "$d/keys/trust.json" "$@" > /dev/null
}
current() { echo "$work"/{grant,lease,revocation,bundle,audit,cosign}.json; }
id() { jq -r .id "$1"; }
revision=1
release() { # why: the example policy with room for the drill's sessions
  revision=$((revision + 1))
  sed -E "s/sessionsPerPrincipalPerHour: [0-9]+/sessionsPerPrincipalPerHour: 500/; s/maxSessionSeconds: 1800/maxSessionSeconds: $((1800 - revision))/" \
    examples/workshop/target/30-access.yaml > "$d/policy/30-access.yaml"
  as olga policy propose --summary "$1" "$d/policy" > /dev/null
  as vera approve policy $revision --yes > /dev/null
  as oto policy release $revision --wait 60s
}
start_signer; start_control; start_edges; signin
as oto instances list --wait 1 --timeout 30s > /dev/null
release "room for the drill"
reached
as oto audit checkpoint # signed by the audit key that is replaced below

for p in grant lease revocation audit; do
  say "the $p key"
  "$bin/stit" keys new --dir "$work/next-$p" $p > "$work/new-$p.json"
  old=$(id "$work/$p.json")
  # shellcheck disable=SC2046
  trust $(current) "$work/new-$p.json"
  start_edges
  reached
  cp "$work/next-$p/$p.key" "$d/keys/control/$p.key"
  if [ $p = audit ]; then
    sed -i.bak "s|formerKeys: {}|formerKeys: $(jq -c '{(.id): .publicKey}' "$work/audit.json")|" "$d/config/control.yaml"
  fi
  start_control; signin
  if [ $p = grant ]; then as oto revoke key --reason "suspected leak" --wait 30s "$old"; sleep 1; fi
  cp "$work/new-$p.json" "$work/$p.json"
  # shellcheck disable=SC2046
  trust $(current)
  signed_with $p "$(id "$work/$p.json")"
  start_edges
  reached
done
as oto revoke subject --reason "drill" --wait 30s nobody
as oto audit checkpoint
as oto audit verify | tee "$work/verified"
grep -q ", 2 checkpoints" "$work/verified" || no "the trail does not hold a checkpoint of each audit key"

for p in bundle cosign; do
  say "the $p key, one of the two that sign releases"
  "$bin/stit" keys new --dir "$work/next-$p" $p > "$work/new-$p.json"
  cp "$work/new-$p.json" "$work/$p.json"
  # shellcheck disable=SC2046
  trust $(current)
  if [ $p = bundle ]; then
    cp "$work/next-$p/$p.key" "$d/keys/control/$p.key"
    jq '{(.id): .publicKey}' "$work/bundle.json" > "$d/keys/signer/control-keys.json"
  else
    cp "$work/next-$p/$p.key" "$d/keys/signer/$p.key"
  fi
  start_signer; start_control; signin; start_edges
  reached
  release "after the $p key"
  reached
done
for p in grant lease revocation bundle audit; do [ "$(jq -r .id <("$bin/stit" keys public --dir "$d/keys/control" $p))" = "$(id "$work/new-$p.json")" ] || no "the $p key is still the old one"; done
as oto audit verify
echo
echo "the drill passed"
