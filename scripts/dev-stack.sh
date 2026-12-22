#!/usr/bin/env bash
# dev-stack.sh - a complete STIT installation on the loopback interface, for
# development and for getting to know the CLI.
#
# It builds the Go binaries, creates a throwaway CA and key set with the
# `stit` CLI, and starts: the control plane (in-memory store, --dev sign-in),
# the independent signer, two relays and the Rust connector. Everything lives
# in one temporary directory and stops with Ctrl-C.
#
# INSECURE BY DESIGN: `stit-control --dev` signs in whoever asks, without a
# password. It listens on 127.0.0.1 only; never forward these ports.
#
# Usage:
#   scripts/dev-stack.sh [--bootstrap] [--keep]
#
#   --bootstrap   also release the Workshop example policy (as olga, vera and
#                 oto) and register mila's device, so `stit connect` works at
#                 once
#   --keep        keep the directory after the stack stops
#
# Environment:
#   STIT_DEV_DIR        directory to use (default: a new temporary one)
#   STIT_DEV_DEST       host:port the private service "orders-db" stands for
#                       (default: an echo server started here with python3)
#   STIT_DEV_API_PORT   user API port (default 8443); the other ports follow
#                       from STIT_DEV_PORT_BASE (default 17400)
#   STIT_DEV_TRUST_DOMAIN, STIT_DEV_DATABASE_URL (PostgreSQL in place of memory),
#   STIT_DEV_ANCHOR (directory of the audit checkpoints), STIT_DEV_FORMER_KEYS
#   (audit.formerKeys, as JSON): for scripts/key-recovery.sh
#   STIT_CONNECTOR_BIN  stit-connector binary (default: agent/target, built
#                       with cargo when missing)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BOOTSTRAP=0
KEEP=0
for arg in "$@"; do
  case "$arg" in
    --bootstrap) BOOTSTRAP=1 ;;
    --keep) KEEP=1 ;;
    -h|--help) sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "dev-stack: unknown argument $arg" >&2; exit 2 ;;
  esac
done

TD=${STIT_DEV_TRUST_DOMAIN:-stit.test}
TENANT=workshop
ENVIRONMENT=production
SITE=belgrade-dc
API_PORT=${STIT_DEV_API_PORT:-8443}
BASE=${STIT_DEV_PORT_BASE:-17400}
INSTANCE_PORT=$((BASE + 1))
SIGNER_PORT=$((BASE + 2))
RELAY_A_TUNNEL=$((BASE + 11)); RELAY_A_CLIENTS=$((BASE + 12))
RELAY_B_TUNNEL=$((BASE + 21)); RELAY_B_CLIENTS=$((BASE + 22))
ECHO_PORT=$((BASE + 30))

if [ -n "${STIT_DEV_DIR:-}" ]; then
  DIR=$STIT_DEV_DIR
  mkdir -p "$DIR"
else
  DIR=$(mktemp -d "${TMPDIR:-/tmp}/stit-dev.XXXXXX")
fi
BIN=$DIR/bin
LOGS=$DIR/logs
mkdir -p "$BIN" "$LOGS" "$DIR/config" "$DIR/state"
chmod 700 "$DIR"

PIDS=()
cleanup() {
  trap - EXIT INT TERM
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "$KEEP" = 1 ] || [ -n "${STIT_DEV_DIR:-}" ]; then
    echo "dev-stack: stopped; files are in $DIR" >&2
  else
    rm -rf "$DIR"
    echo "dev-stack: stopped and removed $DIR" >&2
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say() { echo "dev-stack: $*" >&2; }

# ---- binaries ---------------------------------------------------------------
if [ -n "${STIT_DEV_BIN:-}" ]; then
  # Built elsewhere, for a machine without Go.
  cp "$STIT_DEV_BIN"/stit "$STIT_DEV_BIN"/stit-control "$STIT_DEV_BIN"/stit-signer "$STIT_DEV_BIN"/stit-relay "$BIN/"
else
  say "building the Go binaries"
  (cd "$ROOT" && go build -o "$BIN/" ./cmd/stit ./cmd/stit-control ./cmd/stit-signer ./cmd/stit-relay)
fi
STIT=$BIN/stit

CONNECTOR=${STIT_CONNECTOR_BIN:-}
if [ -z "$CONNECTOR" ]; then
  # The newest of the release and debug builds, so a rebuild in either
  # profile is picked up (a stale build speaks an older bundle format).
  for profile in release debug; do
    candidate=$ROOT/agent/target/$profile/stit-connector
    if [ -x "$candidate" ] && { [ -z "$CONNECTOR" ] || [ "$candidate" -nt "$CONNECTOR" ]; }; then
      CONNECTOR=$candidate
    fi
  done
fi
if [ -z "$CONNECTOR" ]; then
  say "building stit-connector (cargo build -p stit-connector)"
  (cd "$ROOT/agent" && cargo build -p stit-connector)
  CONNECTOR=$ROOT/agent/target/debug/stit-connector
fi
say "connector: $CONNECTOR"

# ---- CA, certificates, keys --------------------------------------------------
say "creating the CA, the certificates and the key set in $DIR"
PKI=$DIR/pki
"$STIT" ca init --dir "$PKI/ca" --trust-domain "$TD" --validity 8760h >/dev/null
issue() { "$STIT" ca issue --ca-dir "$PKI/ca" --ttl 24h "$@" >/dev/null; }
issue --out "$PKI/control" --role control --host control.stit.internal,localhost,127.0.0.1
issue --out "$PKI/signer" --role signer --name policy --host signer.stit.internal,localhost,127.0.0.1
issue --out "$PKI/relay-a" --role relay --name zone-a --host relay.stit.internal,localhost,127.0.0.1
issue --out "$PKI/relay-b" --role relay --name zone-b --host relay.stit.internal,localhost,127.0.0.1
issue --out "$PKI/connector" --role connector --tenant "$TENANT" --env "$ENVIRONMENT" --site "$SITE" --name connector-1
"$STIT" keys generate --dir "$DIR/keys" --trust-domain "$TD" --ca "$PKI/ca/ca.crt" >/dev/null
TRUST=$DIR/keys/trust.json

# Device keys of the people of the example. The signer pins the reviewer's.
for user in olga vera oto mila; do
  "$STIT" device init --home "$DIR/users/$user" >/dev/null
done
VERA_KEY=$("$STIT" device pubkey --home "$DIR/users/vera")

# ---- configuration -----------------------------------------------------------
STORE="{driver: memory}"
if [ -n "${STIT_DEV_DATABASE_URL:-}" ]; then
  STORE="{driver: postgres, url: \"$STIT_DEV_DATABASE_URL\", migrate: true}"
fi
cat >"$DIR/config/control.yaml" <<YAML
trustDomain: $TD
issuer: stit-control
store: $STORE
keys: {dir: $DIR/keys/control}
api:
  listen: 127.0.0.1:$API_PORT
  tls: {cert: $PKI/control/control.crt, key: $PKI/control/control.key}
instance:
  listen: 127.0.0.1:$INSTANCE_PORT
  tls: {cert: $PKI/control/control.crt, key: $PKI/control/control.key, ca: $PKI/control/ca.crt}
signer: {url: "https://127.0.0.1:$SIGNER_PORT", name: policy}
relays: ["127.0.0.1:$RELAY_A_CLIENTS", "127.0.0.1:$RELAY_B_CLIENTS"]
tenants:
  - {name: $TENANT, environments: [$ENVIRONMENT]}
audit: {anchorDir: "${STIT_DEV_ANCHOR:-$DIR/state/anchor}", checkpointInterval: 1m, formerKeys: ${STIT_DEV_FORMER_KEYS:-"{}"}}
rollout: {tickInterval: 500ms}
YAML
cat >"$DIR/config/signer.yaml" <<YAML
trustDomain: $TD
listen: 127.0.0.1:$SIGNER_PORT
tls: {cert: $PKI/signer/signer.crt, key: $PKI/signer/signer.key, ca: $PKI/signer/ca.crt}
keyDir: $DIR/keys/signer
controlKeysFile: $DIR/keys/signer/control-keys.json
approvers:
  vera: ["$VERA_KEY"]
minApprovals: 1
statePath: $DIR/state/signer/state.json
YAML
relay_config() { # zone tunnel-port clients-port cert-dir
  cat >"$DIR/config/relay-$1.yaml" <<YAML
trustDomain: $TD
zone: zone-$1
tunnel: {listen: 127.0.0.1:$2}
clients: {listen: 127.0.0.1:$3}
tls: {cert: $PKI/relay-$1/relay.crt, key: $PKI/relay-$1/relay.key, ca: $PKI/relay-$1/ca.crt}
trust: $TRUST
helloInterval: 500ms
YAML
}
relay_config a "$RELAY_A_TUNNEL" "$RELAY_A_CLIENTS"
relay_config b "$RELAY_B_TUNNEL" "$RELAY_B_CLIENTS"
"$STIT" config connector --fast --trust "$TRUST" --instance connector-1 --tenant "$TENANT" --env "$ENVIRONMENT" --site "$SITE" \
  --relay "127.0.0.1:$RELAY_A_TUNNEL" --relay "127.0.0.1:$RELAY_B_TUNNEL" --control-url "https://127.0.0.1:$INSTANCE_PORT" \
  --cert "$PKI/connector/connector.crt" --key "$PKI/connector/connector.key" --ca "$PKI/connector/ca.crt" \
  --state-dir "$DIR/state/connector" --out "$DIR/config/connector.json" >/dev/null

# ---- the private service behind the connector --------------------------------
DEST=${STIT_DEV_DEST:-}
if [ -z "$DEST" ]; then
  if command -v python3 >/dev/null 2>&1; then
    DEST=127.0.0.1:$ECHO_PORT
    python3 -c '
import socket, sys, threading
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1]))); srv.listen(16)
def echo(c):
    with c:
        while True:
            data = c.recv(65536)
            if not data:
                return
            c.sendall(data)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=echo, args=(conn,), daemon=True).start()
' "$ECHO_PORT" >"$LOGS/echo.log" 2>&1 &
    PIDS+=($!)
    say "orders-db is an echo server on $DEST (set STIT_DEV_DEST to use a real service)"
  else
    DEST=127.0.0.1:5432
    say "python3 not found: orders-db points at $DEST (set STIT_DEV_DEST to change it)"
  fi
fi
# The example policy with the destination of orders-db replaced; everything
# else in it is unchanged.
mkdir -p "$DIR/policy"
for f in "$ROOT"/examples/workshop/target/*.yaml; do
  sed "s|destination: 10\.0\.4\.12:5432|destination: $DEST|" "$f" >"$DIR/policy/$(basename "$f")"
done

# ---- processes ---------------------------------------------------------------
wait_port() { # name port
  for _ in $(seq 1 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$2") 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  say "$1 did not start listening on port $2; see $LOGS/$1.log"
  tail -n 20 "$LOGS/$1.log" >&2 || true
  exit 1
}
start() { # name command...
  local name=$1
  shift
  "$@" >"$LOGS/$name.log" 2>&1 &
  PIDS+=($!)
}
say "starting signer, control plane, relays and connector (logs in $LOGS)"
start signer "$BIN/stit-signer" --config "$DIR/config/signer.yaml"
wait_port signer "$SIGNER_PORT"
start control "$BIN/stit-control" --dev --config "$DIR/config/control.yaml"
wait_port control "$API_PORT"
start relay-a "$BIN/stit-relay" --config "$DIR/config/relay-a.yaml"
start relay-b "$BIN/stit-relay" --config "$DIR/config/relay-b.yaml"
wait_port relay-a "$RELAY_A_CLIENTS"
wait_port relay-b "$RELAY_B_CLIENTS"
start connector "$CONNECTOR" --config "$DIR/config/connector.json"

CONTROL=https://127.0.0.1:$API_PORT
as() { # user command...
  local user=$1
  shift
  "$STIT" "$@" --home "$DIR/users/$user"
}
signin() { as "$1" login --control "$CONTROL" --trust "$TRUST" --user "$1" >/dev/null; }

if [ "$BOOTSTRAP" = 1 ]; then
  say "releasing the Workshop example policy"
  for user in olga vera oto mila; do signin "$user"; done
  as vera device register --name vera-laptop >/dev/null
  as mila device register --name mila-laptop >/dev/null
  as olga policy propose --summary "Workshop example" "$DIR/policy" >/dev/null
  as vera approve policy 1 --yes --comment "dev stack" >/dev/null
  # A release goes to the instances known when it starts.
  as oto instances list --wait 1 --timeout 30s >/dev/null
  as oto policy release 1 --wait 60s
fi

cat >&2 <<TEXT

STIT development stack is running (INSECURE: development sign-in, loopback only).

  directory     $DIR
  user API      $CONTROL            (dev identity provider at $CONTROL/idp)
  instance API  https://127.0.0.1:$INSTANCE_PORT   (mutual TLS)
  signer        https://127.0.0.1:$SIGNER_PORT   (mutual TLS, control plane only)
  relays        127.0.0.1:$RELAY_A_CLIENTS (zone-a), 127.0.0.1:$RELAY_B_CLIENTS (zone-b)
  orders-db     -> $DEST
  logs          $LOGS/{control,signer,relay-a,relay-b,connector}.log

Use the CLI (each person has an own --home with a device key):

  export PATH="$BIN:\$PATH"
  U=$DIR/users
TEXT
if [ "$BOOTSTRAP" = 1 ]; then
  cat >&2 <<TEXT
  # revision 1 of the example policy is released; mila's device is registered
  stit connect orders-db -L 15432 --purpose maintenance --home \$U/mila
  # in another terminal: talk to 127.0.0.1:15432, then
  stit sessions list --home \$U/oto
  stit revoke session <id> --reason test --wait 10s --home \$U/oto
TEXT
else
  cat >&2 <<TEXT
  for u in olga vera oto mila; do stit login --control $CONTROL --trust $TRUST --user \$u --home \$U/\$u; done
  stit device register --home \$U/vera && stit device register --home \$U/mila
  stit policy validate $DIR/policy --home \$U/olga
  stit policy propose --summary "Workshop example" $DIR/policy --home \$U/olga
  stit approve policy 1 --yes --home \$U/vera          # or --hash <the hash you reviewed>
  stit instances list --wait 1 --home \$U/oto         # the connector has reported
  stit policy release 1 --wait 60s --home \$U/oto
  stit connect orders-db -L 15432 --purpose maintenance --home \$U/mila
  # in another terminal: talk to 127.0.0.1:15432, then
  stit sessions list --home \$U/oto
  stit revoke session <id> --reason test --wait 10s --home \$U/oto
TEXT
fi
cat >&2 <<TEXT
  stit audit verify --home \$U/oto

Sign-ins last one hour; privileged steps need one from the last 15 minutes
(device registration: 5 minutes). Sign in again with the login line above.
Press Ctrl-C to stop everything.
TEXT

# Stop when any of the processes ends.
while true; do
  for pid in "${PIDS[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      say "a process of the stack ended unexpectedly; see $LOGS"
      exit 1
    fi
  done
  sleep 1
done
