#!/usr/bin/env bash
# The shipped unit of stit-watcher on a real systemd and kernel: what an account
# does for a moment is counted, and only the agent's account hears of it.
# Changes the machine; run it on a throwaway one, as root.
#   WATCHER=.../stit-watcher
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
cd "$(dirname "$0")/.."
install -m 0755 "${WATCHER:?}" /usr/local/bin/stit-watcher
install -m 0644 deploy/systemd/stit.sysusers.conf /usr/lib/sysusers.d/stit.conf
systemd-sysusers
install -d -m 0755 /etc/stit
install -o root -g stit-watcher -m 0640 deploy/config/watcher.json /etc/stit/watcher.json
cp deploy/systemd/stit-watcher.service /etc/systemd/system/
systemctl daemon-reload
trap '[ $? = 0 ] || journalctl -u stit-watcher --no-pager -o cat | tail -30' EXIT
systemctl restart stit-watcher
for _ in $(seq 50); do [ -S /run/stit-watcher/socket ] && break; sleep 0.1; done
ask() { # with sudo -u for another account
  "$@" python3 -c 'import socket
s=socket.socket(socket.AF_UNIX); s.connect("/run/stit-watcher/socket")
while b := s.recv(65536): print(b.decode(), end="")' 2>&1 || true
}
ask sudo -u nobody | grep -q PermissionError || { echo "another account was answered"; exit 1; }
ask env > /dev/null
uid=$(id -u nobody)
# 192.0.2.0/24 is for documentation: nobody is there.
sudo -u nobody python3 -c 'import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", ("192.0.2.9", 5353))
t=socket.socket(); t.settimeout(0.05)
try: t.connect(("192.0.2.7", 4431))
except OSError: pass'
sudo -u nobody /usr/bin/id > /dev/null
ask env | python3 -c 'import json,sys
d=json.load(sys.stdin); uid=int(sys.argv[1])
c={(c["address"],c["port"],c.get("proto")) for c in d["connections"] if c["uid"]==uid}
p={p["name"] for p in d["programs"] if p["uid"]==uid}
print(c, p)
assert {("192.0.2.9",5353,"udp"),("192.0.2.7",4431,None)} <= c and "id" in p and d["lost"]==0' "$uid"
pid=$(systemctl show -p MainPID --value stit-watcher)
grep -E '^(Uid|CapEff|NoNewPrivs)' "/proc/$pid/status"
# CAP_CHOWN, CAP_NET_ADMIN, CAP_PERFMON, CAP_BPF
[ "$(awk '/^CapEff/ {print $2}' "/proc/$pid/status")" = 000000c000001001 ] || { echo "other capabilities than expected"; exit 1; }
[ "$(awk '/^Uid/ {print $2}' "/proc/$pid/status")" != 0 ] || { echo "it runs as root"; exit 1; }
systemctl stop stit-watcher
echo "the watcher works under its unit"
