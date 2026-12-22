#!/bin/sh
# Keeps a part of the host's network for the control channel, over which
# revocations travel, so that flows, uploads or a backup cannot hold it up.
#
#   control-priority.sh start DEVICE MBIT PORT
#   control-priority.sh stop DEVICE
#
# DEVICE is the interface towards the control plane (on its own host: towards
# the enforcement points), PORT the port of its instance API, as in
# instance.listen. MBIT has to be a little below what the line really carries,
# in the direction away from this host: the queue must form here, where the
# order can be chosen, and not in a router further on.
#
# It replaces the root queueing discipline of DEVICE. Needs root and tc.
set -eu
usage() { sed -n '5,6p' "$0" | cut -c3- >&2; exit 2; }
number() { case $1 in '' | *[!0-9]* | 0*) usage ;; esac; }
[ $# -ge 2 ] || usage
dev=$2
case $1 in
stop) [ $# = 2 ] || usage; exec tc qdisc del dev "$dev" root ;;
start) [ $# = 4 ] || usage ;;
*) usage ;;
esac
mbit=$3 port=$4
number "$mbit"; number "$port"

# An earlier version of this rule cannot be changed in place.
tc qdisc del dev "$dev" root 2>/dev/null || true
tc -batch - <<TC
qdisc add dev $dev root handle 1: htb default 20
class add dev $dev parent 1: classid 1:1 htb rate ${mbit}mbit ceil ${mbit}mbit quantum 15000
class add dev $dev parent 1:1 classid 1:10 htb rate $((mbit * 1000 / 10))kbit ceil $((mbit * 1000 / 4))kbit prio 0 quantum 15000
class add dev $dev parent 1:1 classid 1:20 htb rate $((mbit * 1000 * 9 / 10))kbit ceil ${mbit}mbit prio 1 quantum 15000
qdisc add dev $dev parent 1:10 fq_codel
qdisc add dev $dev parent 1:20 fq_codel
filter add dev $dev parent 1: protocol ip prio 1 flower ip_proto tcp dst_port $port classid 1:10
filter add dev $dev parent 1: protocol ip prio 1 flower ip_proto tcp src_port $port classid 1:10
filter add dev $dev parent 1: protocol ipv6 prio 2 flower ip_proto tcp dst_port $port classid 1:10
filter add dev $dev parent 1: protocol ipv6 prio 2 flower ip_proto tcp src_port $port classid 1:10
TC
