#!/bin/sh
# The router of a site, as `stit policy firewall` writes it, on a real kernel:
# four network namespaces (office, connector, services, outside) with a fifth
# between them as the router. Needs root, nft, ip, python3 and STIT, the path
# of the stit command.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
stit=${STIT:?path of the stit command}
work=$(mktemp -d)
ns="sf-router sf-office sf-conn sf-serv sf-out"
pids=""
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  for n in $ns; do ip netns del "$n" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM
for n in $ns; do ip netns add "$n"; done

# segment NAME ROUTER-ADDRESS/BITS HOST-ADDRESS...
segment() {
  name=$1 gw=$2; shift 2
  ip link add "r-$name" netns sf-router type veth peer name eth0 netns "sf-$name"
  ip -n sf-router addr add "$gw" dev "r-$name"
  ip -n sf-router link set "r-$name" up
  ip -n "sf-$name" link set lo up
  ip -n "sf-$name" link set eth0 up
  for a in "$@"; do ip -n "sf-$name" addr add "$a" dev eth0; done
  ip -n "sf-$name" route add default via "${gw%/*}"
}
ip netns exec sf-router sysctl -qw net.ipv4.ip_forward=1
segment office 10.0.9.1/24 10.0.9.50/24
segment conn 10.0.8.1/24 10.0.8.10/24 10.0.8.11/24
segment serv 10.0.4.1/24 10.0.4.12/24 10.0.4.20/24 10.0.5.10/24 10.0.5.11/24
ip -n sf-router addr add 10.0.5.1/24 dev r-serv
segment out 192.0.2.1/24 192.0.2.10/24 192.0.2.99/24

cat >"$work/listen.py" <<'PY'
import socket, sys, threading
def serve(port):
    s = socket.create_server(("0.0.0.0", port))
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(100), b"")], daemon=True).start()
for p in sys.argv[2:]:
    threading.Thread(target=serve, args=(int(p),), daemon=True).start()
threading.Event().wait()
PY
listen() { n=$1; shift; ip netns exec "$n" python3 -I "$work/listen.py" - "$@" & pids="$pids $!"; }
listen sf-serv 5432 22 8443 9443 80
listen sf-conn 22
listen sf-out 7444 443
sleep 1

# try NAMESPACE SOURCE ADDRESS PORT
try() {
  ip netns exec "$1" python3 -I -c '
import socket, sys
s = socket.create_connection((sys.argv[2], int(sys.argv[3])), 3, (sys.argv[1], 0))
s.sendall(b"x"); sys.exit(0 if s.recv(1) == b"x" else 1)' "$2" "$3" "$4" 2>/dev/null
}
failed=0
open() { if try "$2" "$3" "$4" "$5"; then echo "ok   open    $1"; else echo "FAIL should be open: $1"; failed=1; fi; }
shut() { if try "$2" "$3" "$4" "$5"; then echo "FAIL should be shut: $1"; failed=1; else echo "ok   refused $1"; fi; }

echo "== without the rules"
open "office to the database" sf-office 10.0.9.50 10.0.4.12 5432

# A port forward on the router, as somebody may have left behind.
ip netns exec sf-router nft -f - <<'NFT'
table ip leftover {
  chain pre { type nat hook prerouting priority dstnat; ip daddr 192.0.2.1 tcp dport 5432 dnat to 10.0.4.12:5432; }
}
NFT
open "outside to the database through a port forward" sf-out 192.0.2.99 192.0.2.1 5432

"$stit" policy firewall --tenant workshop --env production --site belgrade-dc \
  --connector 10.0.8.10 --connector 10.0.8.11 --connector fd00:8::10 --out 192.0.2.10:7444 --out "[2001:db8::10]:7444" --host shop-web=10.0.9.50 \
  "$root/examples/workshop/target" >"$work/site.nft" 2>"$work/notes"
# Twice: a second load replaces the first.
ip netns exec sf-router nft -f "$work/site.nft"
ip netns exec sf-router nft -f "$work/site.nft"
test "$(ip netns exec sf-router nft list table inet stit_site_belgrade_dc | grep -c 'connectors to orders-db')" = 1

echo "== with the rules"
for c in 10.0.8.10 10.0.8.11; do
  open "connector $c to the database" sf-conn "$c" 10.0.4.12 5432
  open "connector $c to SSH" sf-conn "$c" 10.0.4.20 22
  open "connector $c to the relay" sf-conn "$c" 192.0.2.10 7444
done
shut "connector to another port outside" sf-conn 10.0.8.10 192.0.2.10 443
shut "connector to a service nobody registered" sf-conn 10.0.8.10 10.0.4.12 80
shut "office to the database" sf-office 10.0.9.50 10.0.4.12 5432
shut "office to SSH" sf-office 10.0.9.50 10.0.4.20 22
shut "outside to the database through the port forward" sf-out 192.0.2.99 192.0.2.1 5432
shut "office to the connector" sf-office 10.0.9.50 10.0.8.10 22
shut "outside to the connector" sf-out 192.0.2.99 10.0.8.10 22
open "the shop to the orders broker, as its egress policy says" sf-office 10.0.9.50 10.0.5.10 8443
open "what is not a private service stays as it was" sf-office 10.0.9.50 10.0.4.12 80
[ "$failed" = 0 ] && echo "site firewall: passed"
exit "$failed"
