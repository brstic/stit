#!/bin/sh
# One-shot initialisation of the single-host evaluation stack
# (deploy/docker-compose.yml): deployment CA, certificates, signing keys,
# trust file, device keys of the development users, the signer's approvers
# file and one configuration file per service.
#
# Everything is created only when absent, so the script is safe to run on
# every `docker compose up`. Certificates live 30 days:
#
#   RENEW=1        issue every certificate again
#   RECONFIGURE=1  write every configuration file again
#
# It needs the `stit` CLI on PATH and a POSIX shell, nothing else, and takes
# every location and name from the environment, so it can also be run
# outside a container:
#
#   OUT=/tmp/stit-eval ETC=- STATE=- USERS=/tmp/stit-eval/users \
#   CONTROL_HOST=127.0.0.1 SIGNER_HOST=127.0.0.1 RELAY_A_HOST=127.0.0.1 ... \
#   sh deploy/compose/init.sh
#
# EVALUATION ONLY: the CA key and every service's material are created by one
# process on one machine. In production the CA key stays offline, every host
# receives only its own key, and nothing below replaces that.
set -eu

# ---- where things go ---------------------------------------------------------
# OUT holds one directory per service (control, signer, relay-a, ...) plus
# "ca", which is private to this script.
OUT="${OUT:-/out}"
# USERS holds one CLI home per development user (device key, later the token).
USERS="${USERS:-/var/lib/stit/users}"
# ETC is the path at which a service sees its own directory of OUT; STATE is
# its state directory. "-" means the service runs on this machine and reads
# OUT directly ($OUT/<service> and $OUT/state/<service>).
ETC="${ETC:-/etc/stit}"
STATE="${STATE:-/var/lib/stit}"
# Owner of everything the services read, when this script runs as root.
RUN_UID="${RUN_UID:-10001}"
RUN_GID="${RUN_GID:-10001}"

# ---- the installation --------------------------------------------------------
TRUST_DOMAIN="${TRUST_DOMAIN:-stit.test}"
ISSUER="${ISSUER:-stit-control}"
TENANT="${TENANT:-workshop}"
ENVIRONMENT="${ENVIRONMENT:-production}"
SITE="${SITE:-belgrade-dc}"
CERT_TTL="${CERT_TTL:-720h}"
# People of the development identity provider that get a device key, and the
# reviewers among them whose key the signer pins.
DEV_USERS="${DEV_USERS:-olga vera oto mila}"
APPROVERS="${APPROVERS:-vera}"

# ---- names and ports of the services ----------------------------------------
BIND="${BIND:-0.0.0.0}"
# Health listener of every Go service; empty disables it.
HEALTH="${HEALTH-127.0.0.1:8081}"

CONTROL_HOST="${CONTROL_HOST:-control}"
# The user API must stay on loopback: stit-control runs with --dev.
CONTROL_API_LISTEN="${CONTROL_API_LISTEN:-127.0.0.1:8443}"
CONTROL_INSTANCE_PORT="${CONTROL_INSTANCE_PORT:-9443}"
CONTROL_STORE_DRIVER="${CONTROL_STORE_DRIVER:-postgres}"

SIGNER_HOST="${SIGNER_HOST:-signer}"
SIGNER_PORT="${SIGNER_PORT:-7445}"
SIGNER_NAME="${SIGNER_NAME:-policy}"

RELAY_A_HOST="${RELAY_A_HOST:-relay-a}"
RELAY_A_ZONE="${RELAY_A_ZONE:-zone-a}"
RELAY_A_TUNNEL_PORT="${RELAY_A_TUNNEL_PORT:-7444}"
RELAY_A_CLIENT_PORT="${RELAY_A_CLIENT_PORT:-7443}"
RELAY_B_HOST="${RELAY_B_HOST:-relay-b}"
RELAY_B_ZONE="${RELAY_B_ZONE:-zone-b}"
RELAY_B_TUNNEL_PORT="${RELAY_B_TUNNEL_PORT:-7444}"
RELAY_B_CLIENT_PORT="${RELAY_B_CLIENT_PORT:-7443}"
# DNS names the Rust connector expects in the certificates (the identity it
# checks is the SPIFFE id; rustls still wants a name to match).
RELAY_SERVER_NAME="${RELAY_SERVER_NAME:-relay.stit.internal}"
CONTROL_SERVER_NAME="${CONTROL_SERVER_NAME:-control.stit.internal}"

CONNECTOR_NAME="${CONNECTOR_NAME:-connector-1}"

GATEWAY_HOST="${GATEWAY_HOST:-gateway}"
GATEWAY_NAME="${GATEWAY_NAME:-gateway-1}"
GATEWAY_PORT="${GATEWAY_PORT:-8443}"
GATEWAY_PUBLIC_HOST="${GATEWAY_PUBLIC_HOST:-shop.workshop.example}"
GATEWAY_BACKEND_WORKLOAD="${GATEWAY_BACKEND_WORKLOAD:-shop-web}"
GATEWAY_BACKEND_URL="${GATEWAY_BACKEND_URL:-http://shop-web:8080}"

BROKER_HOST="${BROKER_HOST:-broker}"
BROKER_NAME="${BROKER_NAME:-orders-broker-1}"
BROKER_PORT="${BROKER_PORT:-8443}"
BROKER_STORE_DRIVER="${BROKER_STORE_DRIVER:-postgres}"

# ---- helpers -----------------------------------------------------------------
log() { printf 'init: %s\n' "$*"; }
die() { printf 'init: error: %s\n' "$*" >&2; exit 1; }

command -v stit >/dev/null 2>&1 || die "the stit CLI is not on PATH"

# etc_of <service>: the directory the service reads its files from.
etc_of() {
	if [ "$ETC" = "-" ]; then printf '%s' "$OUT/$1"; else printf '%s' "$ETC"; fi
}
# state_of <service>: the directory the service keeps its state in.
state_of() {
	if [ "$STATE" = "-" ]; then printf '%s' "$OUT/state/$1"; else printf '%s' "$STATE"; fi
}

SERVICES="control signer relay-a relay-b connector gateway broker"
CA_DIR="$OUT/ca"
KEYS_DIR="$CA_DIR/keys"

umask 077
mkdir -p "$CA_DIR" "$USERS"
chmod 700 "$CA_DIR"
for s in $SERVICES; do
	mkdir -p "$OUT/$s/tls"
	if [ "$STATE" = "-" ]; then mkdir -p "$OUT/state/$s"; fi
done

# ---- deployment CA -----------------------------------------------------------
if [ ! -f "$CA_DIR/ca.crt" ]; then
	log "creating the deployment CA for trust domain $TRUST_DOMAIN"
	stit ca init --dir "$CA_DIR" --trust-domain "$TRUST_DOMAIN"
fi

# issue <service> <file> <hosts> <identity flags...>
# Writes $OUT/<service>/tls/<file>.crt, <file>.key and ca.crt.
issue() {
	svc="$1"; file="$2"; hosts="$3"; shift 3
	dir="$OUT/$svc/tls"
	if [ -f "$dir/$file.crt" ] && [ -f "$dir/$file.key" ] && [ "${RENEW:-0}" != "1" ]; then
		return 0
	fi
	rm -f "$dir/$file.crt" "$dir/$file.key"
	log "issuing the certificate of $svc"
	stit ca issue --ca-dir "$CA_DIR" --out "$dir" --file "$file" --ttl "$CERT_TTL" --host "$hosts" "$@"
	chmod 600 "$dir/$file.key"
	chmod 644 "$dir/$file.crt" "$dir/ca.crt"
}

issue control control "$CONTROL_SERVER_NAME,$CONTROL_HOST,localhost,127.0.0.1" --role control
issue signer signer "$SIGNER_HOST,localhost,127.0.0.1" --role signer --name "$SIGNER_NAME"
issue relay-a relay "$RELAY_SERVER_NAME,$RELAY_A_HOST,localhost,127.0.0.1" --role relay --name "$RELAY_A_ZONE"
issue relay-b relay "$RELAY_SERVER_NAME,$RELAY_B_HOST,localhost,127.0.0.1" --role relay --name "$RELAY_B_ZONE"
issue connector connector "localhost" --role connector \
	--tenant "$TENANT" --env "$ENVIRONMENT" --site "$SITE" --name "$CONNECTOR_NAME"
issue gateway gateway "$GATEWAY_PUBLIC_HOST,$GATEWAY_HOST,localhost,127.0.0.1" --role gateway \
	--tenant "$TENANT" --env "$ENVIRONMENT" --name "$GATEWAY_NAME"
issue broker broker "$BROKER_HOST,localhost,127.0.0.1" --role broker \
	--tenant "$TENANT" --env "$ENVIRONMENT" --name "$BROKER_NAME"

# ---- signing keys and trust file --------------------------------------------
# The keys are generated into the private directory and moved to the one
# service that uses them; only the public trust material stays behind, and
# it is also what marks this step as done.
if [ ! -f "$KEYS_DIR/trust.json" ]; then
	log "generating the signing keys"
	rm -rf "$KEYS_DIR"
	stit keys generate --dir "$KEYS_DIR" --trust-domain "$TRUST_DOMAIN" --issuer "$ISSUER" --ca "$CA_DIR/ca.crt"
	mkdir -p "$OUT/control/keys" "$OUT/signer/keys"
	for k in grant lease revocation bundle audit; do
		mv "$KEYS_DIR/control/$k.key" "$OUT/control/keys/$k.key"
		chmod 600 "$OUT/control/keys/$k.key"
	done
	mv "$KEYS_DIR/signer/cosign.key" "$OUT/signer/keys/cosign.key"
	chmod 600 "$OUT/signer/keys/cosign.key"
fi
[ -f "$OUT/control/keys/bundle.key" ] || die "$OUT/control/keys is incomplete; remove $KEYS_DIR/trust.json and every service volume to start over"
[ -f "$OUT/signer/keys/cosign.key" ] || die "$OUT/signer/keys is incomplete; remove $KEYS_DIR/trust.json and every service volume to start over"

# Public material, copied on every run (cheap, and it repairs a wiped volume).
for s in control relay-a relay-b connector gateway broker; do
	cp "$KEYS_DIR/trust.json" "$OUT/$s/trust.json"
	chmod 644 "$OUT/$s/trust.json"
done
cp "$KEYS_DIR/signer/control-keys.json" "$OUT/signer/control-keys.json"
chmod 644 "$OUT/signer/control-keys.json"
cp "$KEYS_DIR/trust.json" "$USERS/trust.json"
cp "$CA_DIR/ca.crt" "$USERS/ca.crt"
chmod 644 "$USERS/trust.json" "$USERS/ca.crt"

# ---- device keys of the development users -----------------------------------
for u in $DEV_USERS; do
	mkdir -p "$USERS/$u"
	STIT_HOME="$USERS/$u" stit device init >/dev/null
done

# The signer pins the device keys reviewers sign approvals with. A reviewer
# gets a device key even when not listed in DEV_USERS.
approvers="$OUT/signer/approvers.yaml"
{
	printf '# Reviewers and their device keys (public). Written by init.sh.\n'
	for u in $APPROVERS; do
		mkdir -p "$USERS/$u"
		STIT_HOME="$USERS/$u" stit device init >/dev/null
		pub="$(STIT_HOME="$USERS/$u" stit device pubkey)"
		[ -n "$pub" ] || die "no device public key for $u"
		printf '%s:\n  - "%s"\n' "$u" "$pub"
	done
} > "$approvers.tmp"
mv "$approvers.tmp" "$approvers"
chmod 644 "$approvers"

# ---- configuration files -----------------------------------------------------
# write_config <service> <file>: stdin becomes $OUT/<service>/<file> unless it
# exists.
write_config() {
	target="$OUT/$1/$2"
	if [ -f "$target" ] && [ "${RECONFIGURE:-0}" != "1" ]; then
		cat >/dev/null
		return 0
	fi
	log "writing $1/$2"
	cat > "$target.tmp"
	mv "$target.tmp" "$target"
	chmod 644 "$target"
}

health_block() {
	if [ -n "$HEALTH" ]; then printf 'health:\n  listen: %s\n' "$HEALTH"; fi
}

e="$(etc_of control)"; st="$(state_of control)"
write_config control control.yaml <<EOF
# stit-control, evaluation stack. Written by deploy/compose/init.sh.
# Started with --dev: sign-in is a pick from a list, so the user API is on
# loopback. The database URL comes from STIT_DATABASE_URL.
trustDomain: $TRUST_DOMAIN
issuer: $ISSUER
store:
  driver: $CONTROL_STORE_DRIVER
  migrate: true
keys:
  dir: $e/keys
api:
  listen: $CONTROL_API_LISTEN
  tls:
    cert: $e/tls/control.crt
    key: $e/tls/control.key
instance:
  listen: $BIND:$CONTROL_INSTANCE_PORT
  tls:
    cert: $e/tls/control.crt
    key: $e/tls/control.key
    ca: $e/tls/ca.crt
signer:
  url: https://$SIGNER_HOST:$SIGNER_PORT
  name: $SIGNER_NAME
relays:
  - $RELAY_A_HOST:$RELAY_A_CLIENT_PORT
  - $RELAY_B_HOST:$RELAY_B_CLIENT_PORT
tenants:
  - name: $TENANT
    environments: [$ENVIRONMENT]
audit:
  anchorDir: $st/anchor
  checkpointInterval: 1m
outbox:
  sink: log
$(health_block)
EOF

e="$(etc_of signer)"; st="$(state_of signer)"
write_config signer signer.yaml <<EOF
# stit-signer, evaluation stack. Written by deploy/compose/init.sh.
trustDomain: $TRUST_DOMAIN
listen: $BIND:$SIGNER_PORT
tls:
  cert: $e/tls/signer.crt
  key: $e/tls/signer.key
  ca: $e/tls/ca.crt
keyDir: $e/keys
controlKeysFile: $e/control-keys.json
approversFile: $e/approvers.yaml
minApprovals: 1
statePath: $st/signer-state.json
$(health_block)
EOF

relay_config() {
	svc="$1"; zone="$2"; tunnel="$3"; clients="$4"
	e="$(etc_of "$svc")"
	write_config "$svc" relay.yaml <<EOF
# stit-relay ($zone), evaluation stack. Written by deploy/compose/init.sh.
trustDomain: $TRUST_DOMAIN
zone: $zone
tunnel:
  listen: $BIND:$tunnel
clients:
  listen: $BIND:$clients
tls:
  cert: $e/tls/relay.crt
  key: $e/tls/relay.key
  ca: $e/tls/ca.crt
trust: $e/trust.json
$(health_block)
EOF
}
relay_config relay-a "$RELAY_A_ZONE" "$RELAY_A_TUNNEL_PORT" "$RELAY_A_CLIENT_PORT"
relay_config relay-b "$RELAY_B_ZONE" "$RELAY_B_TUNNEL_PORT" "$RELAY_B_CLIENT_PORT"

e="$(etc_of gateway)"; st="$(state_of gateway)"
write_config gateway gateway.yaml <<EOF
# stit-gateway, evaluation stack. Written by deploy/compose/init.sh.
# No auth.oidc: only anonymous routes are served. No secrets: the payment
# webhook route is refused. TLS uses the identity certificate, which carries
# $GATEWAY_PUBLIC_HOST; a real gateway serves a public certificate.
trustDomain: $TRUST_DOMAIN
tenant: $TENANT
environment: $ENVIRONMENT
name: $GATEWAY_NAME
identity:
  cert: $e/tls/gateway.crt
  key: $e/tls/gateway.key
  ca: $e/tls/ca.crt
control:
  url: https://$CONTROL_HOST:$CONTROL_INSTANCE_PORT
trust: $e/trust.json
stateDir: $st
listen: $BIND:$GATEWAY_PORT
tls:
  cert: $e/tls/gateway.crt
  key: $e/tls/gateway.key
backends:
  $GATEWAY_BACKEND_WORKLOAD:
    url: $GATEWAY_BACKEND_URL
quarantine:
  dir: $st/quarantine
  published: $st/published
$(health_block)
EOF

e="$(etc_of broker)"; st="$(state_of broker)"
write_config broker broker.yaml <<EOF
# stit-broker (orders), evaluation stack. Written by deploy/compose/init.sh.
# The database URL comes from STIT_BROKER_DATABASE_URL.
trustDomain: $TRUST_DOMAIN
tenant: $TENANT
environment: $ENVIRONMENT
name: $BROKER_NAME
identity:
  cert: $e/tls/broker.crt
  key: $e/tls/broker.key
  ca: $e/tls/ca.crt
control:
  url: https://$CONTROL_HOST:$CONTROL_INSTANCE_PORT
trust: $e/trust.json
stateDir: $st
domain: orders
listen: $BIND:$BROKER_PORT
store:
  driver: $BROKER_STORE_DRIVER
  migrate: true
$(health_block)
EOF

# The Rust connector reads JSON with the pinned keys in its own form.
e="$(etc_of connector)"; st="$(state_of connector)"
if [ ! -f "$OUT/connector/connector.json" ] || [ "${RECONFIGURE:-0}" = "1" ]; then
	log "writing connector/connector.json"
	rm -f "$OUT/connector/connector.json"
	stit config connector \
		--trust "$KEYS_DIR/trust.json" \
		--instance "$CONNECTOR_NAME" --tenant "$TENANT" --env "$ENVIRONMENT" --site "$SITE" \
		--relay "$RELAY_A_HOST:$RELAY_A_TUNNEL_PORT=$RELAY_SERVER_NAME" \
		--relay "$RELAY_B_HOST:$RELAY_B_TUNNEL_PORT=$RELAY_SERVER_NAME" \
		--control-url "https://$CONTROL_HOST:$CONTROL_INSTANCE_PORT" \
		--control-server-name "$CONTROL_SERVER_NAME" \
		--cert "$e/tls/connector.crt" --key "$e/tls/connector.key" --ca "$e/tls/ca.crt" \
		--state-dir "$st" \
		--out "$OUT/connector/connector.json"
	chmod 644 "$OUT/connector/connector.json"
fi

# ---- ownership ---------------------------------------------------------------
# Key files are mode 0600 and the services run as RUN_UID, so they must own
# them. The CA directory stays with root: no service ever mounts it.
if [ "$(id -u)" = "0" ]; then
	for s in $SERVICES; do
		chown -R "$RUN_UID:$RUN_GID" "$OUT/$s"
		chmod 700 "$OUT/$s"
	done
	if [ "$STATE" = "-" ]; then chown -R "$RUN_UID:$RUN_GID" "$OUT/state"; fi
	chown -R "$RUN_UID:$RUN_GID" "$USERS"
fi

log "done: trust domain $TRUST_DOMAIN, services: $SERVICES"
