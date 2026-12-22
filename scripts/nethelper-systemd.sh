#!/usr/bin/env bash
# The shipped unit of stit-nethelper on a real systemd: a signed policy
# changes the packet filter, anything else does not.
# Changes the machine; run it on a throwaway one, as root, with nft.
#   NETHELPER=.../stit-nethelper FIXTURE=dir with bundle and nethelper.json
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
cd "$(dirname "$0")/.."
install -m 0755 "${NETHELPER:?}" /usr/local/bin/stit-nethelper
install -m 0644 deploy/systemd/stit.sysusers.conf /usr/lib/sysusers.d/stit.conf
systemd-sysusers
install -d -m 0755 /etc/stit
install -o root -g stit-nethelper -m 0640 "${FIXTURE:?}/nethelper.json" /etc/stit/nethelper.json
cp deploy/systemd/stit-nethelper.service /etc/systemd/system/
systemctl daemon-reload
trap '[ $? = 0 ] || journalctl -u stit-nethelper --no-pager -o cat | tail -30' EXIT
systemctl start stit-nethelper
for _ in $(seq 50); do [ -S /run/stit-nethelper/socket ] && break; sleep 0.1; done
sleep 0.5
ask() { # file, with sudo -u for another account
  "${@:2}" python3 -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect("/run/stit-nethelper/socket")
s.sendall(sys.stdin.buffer.read()); s.shutdown(1); print(s.recv(65536).decode())' < "$1" 2>&1 || true
}
has() { nft list tables | grep -q stit_lab_helper; }
nft delete table inet stit_lab_helper 2> /dev/null || true
echo 'table inet filter {}' > /tmp/not-a-bundle
ask /tmp/not-a-bundle | tee /dev/stderr | grep -q bundle_malformed
ask "$FIXTURE/bundle" sudo -u nobody | tee /dev/stderr | grep -q PermissionError
if has; then echo "a refused request changed the packet filter"; exit 1; fi
ask "$FIXTURE/bundle" | tee /dev/stderr | grep -q '"ok":true'
has || { echo "the table is not there"; exit 1; }
# After a restart the policy in force is applied again.
nft delete table inet stit_lab_helper
systemctl restart stit-nethelper; sleep 1
ask "$FIXTURE/bundle" | grep -q '"ok":true'
has
pid=$(systemctl show -p MainPID --value stit-nethelper)
grep -E '^(Uid|CapEff|NoNewPrivs)' "/proc/$pid/status"
[ "$(awk '/^CapEff/ {print $2}' "/proc/$pid/status")" = 0000000000001001 ] || { echo "other capabilities than expected"; exit 1; }
[ "$(awk '/^Uid/ {print $2}' "/proc/$pid/status")" != 0 ] || { echo "it runs as root"; exit 1; }
nft delete table inet stit_lab_helper
echo "the helper works under its unit"
