#!/bin/sh
# What deploy/host/control-priority.sh is worth: a line of 20 Mbit/s with a
# deep queue, filled by eight bulk transfers, and short exchanges with the
# instance API's port over it, without and with the rule. Needs root, ip, tc
# and python3.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
ns="cp-host cp-line cp-peer"
pids=""
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  for n in $ns; do ip netns del "$n" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM
for n in $ns; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip -n cp-host link add eth0 type veth peer name a netns cp-line
ip -n cp-peer link add eth0 type veth peer name b netns cp-line
ip -n cp-host addr add 10.7.1.2/24 dev eth0; ip -n cp-line addr add 10.7.1.1/24 dev a
ip -n cp-peer addr add 10.7.2.2/24 dev eth0; ip -n cp-line addr add 10.7.2.1/24 dev b
for l in "cp-host eth0" "cp-line a" "cp-peer eth0" "cp-line b"; do
  # shellcheck disable=SC2086
  set -- $l; ip -n "$1" link set dev "$2" up
  ip netns exec "$1" ethtool -K "$2" tso off gso off gro off >/dev/null 2>&1 || true
done
ip -n cp-host route add default via 10.7.1.1; ip -n cp-peer route add default via 10.7.2.1
ip netns exec cp-line sysctl -qw net.ipv4.ip_forward=1
# The line behind the host, with room for a second of data.
ip netns exec cp-line tc qdisc add dev b root tbf rate 20mbit burst 32k limit 2500000

cat >"$work/net.py" <<'PY'
import socket, sys, threading, time
mode, port = sys.argv[1], int(sys.argv[2])
def echo(c):
    while d := c.recv(65536):
        if mode == "echo": c.sendall(d)
if mode in ("echo", "sink"):
    s = socket.create_server(("0.0.0.0", port))
    while True:
        threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
if mode == "bulk":
    s = socket.create_connection(("10.7.2.2", port))
    while True: s.sendall(b"x" * 65536)
s = socket.create_connection(("10.7.2.2", port), 20)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); s.settimeout(20)
took = []
for _ in range(60):
    t = time.monotonic(); s.sendall(b"r" * 400); n = 0
    while n < 400: n += len(s.recv(400))
    took.append((time.monotonic() - t) * 1000); time.sleep(0.05)
took.sort(); print(f"{took[30]:.1f} {took[57]:.1f}")
PY
py() { n=$1; shift; exec ip netns exec "$n" python3 -I "$work/net.py" "$@"; }
py cp-peer echo 9443 & pids="$pids $!"
py cp-peer sink 5001 & pids="$pids $!"
sleep 1
for _ in 1 2 3 4 5 6 7 8; do py cp-host bulk 5001 & pids="$pids $!"; done
sleep 5
received() { ip netns exec cp-line cat /sys/class/net/b/statistics/tx_bytes; }
measure() {
  a=$(received); t=$(date +%s%N)
  r=$(ip netns exec cp-host python3 -I "$work/net.py" ask 9443)
  rate=$((($(received) - a) * 8000 / ($(date +%s%N) - t)))
  echo "$1: p50 ${r% *} ms, p95 ${r#* } ms, line at $rate Mbit/s"
  p95=${r#* }; p95=${p95%.*}
}
measure "without"; before=$p95
ip netns exec cp-host sh "$root/deploy/host/control-priority.sh" start eth0 18 9443
sleep 15 # what already waits in the line has to drain first
measure "with   "; after=$p95
ip netns exec cp-host sh "$root/deploy/host/control-priority.sh" start eth0 18 9443 # again: replaced
ip netns exec cp-host sh "$root/deploy/host/control-priority.sh" stop eth0
[ "$before" -gt 200 ] || { echo "the line was not full: nothing is shown" >&2; exit 1; }
[ "$after" -lt 50 ] && [ "$rate" -ge 14 ] || { echo "the control channel was held up, or the line was not used" >&2; exit 1; }
echo "control priority: passed"
