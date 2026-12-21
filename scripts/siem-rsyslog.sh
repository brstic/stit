#!/usr/bin/env bash
# The audit export against a real rsyslog that listens with TLS.
# Needs rsyslog, rsyslog-gnutls and openssl.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2> /dev/null
cat > "$work/rsyslog.conf" <<CONF
global(workDirectory="$work" maxMessageSize="64k"
  defaultNetstreamDriver="gtls"
  defaultNetstreamDriverCAFile="$work/cert.pem"
  defaultNetstreamDriverCertFile="$work/cert.pem"
  defaultNetstreamDriverKeyFile="$work/key.pem")
module(load="imtcp" streamDriver.name="gtls" streamDriver.mode="1" streamDriver.authMode="anon")
template(name="body" type="string" string="%msg%\n")
ruleset(name="stit") { action(type="omfile" file="$work/audit.log" template="body") }
input(type="imtcp" port="16514" ruleset="stit")
CONF
rsyslogd -n -f "$work/rsyslog.conf" -i "$work/pid" &
pid=$!
trap 'kill $pid' EXIT
for _ in $(seq 50); do
  if openssl s_client -connect localhost:16514 < /dev/null > /dev/null 2>&1; then break; fi
  sleep 0.2
done
STIT_TEST_SYSLOG=localhost:16514 STIT_TEST_SYSLOG_CA="$work/cert.pem" STIT_TEST_SYSLOG_FILE="$work/audit.log" \
  go test -count=1 -v -run TestExportToRsyslog ./internal/audit
