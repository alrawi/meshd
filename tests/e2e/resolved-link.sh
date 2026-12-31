#!/usr/bin/env bash
# Where does systemd-resolved send the queries for a link's public name server
# while an exit node is in use? It looks, and prints lines "Y9: ...", which
# docs/SECURITY.md and docs/INSTALL.md go by.
#
# The name server is in a network namespace behind a veth. meshd's exit rules
# are played with rules for that one address only, so that nothing else on this
# computer changes: the link's default route, which the `suppress_prefixlength
# 0` of meshd's rule passes over; the table with the default into the tunnel
# (a veth that leads nowhere here); and the link's default route again, as the main
# table has it at the end.
#
#     sudo tests/e2e/resolved-link.sh
set -u

NS=y9-dns
VETH=y9-h
TUN=y9-tun
SERVER=198.51.100.53
NAME=probe.y9.test

if ! resolvectl status >/dev/null 2>&1; then
  echo "SKIP: systemd-resolved does not answer here"
  exit 0
fi
WORK=$(mktemp -d)
SERVER_PID=""
cleanup() {
  [ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null
  for prio in 100 101 102; do ip rule del priority "$prio" to "$SERVER" 2>/dev/null; done
  ip link del "$VETH" 2>/dev/null
  ip link del "$TUN" 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT
die() { echo "FAIL: cannot set up: $*" >&2; exit 1; }

ip netns add "$NS" || die namespace
ip link add "$VETH" type veth peer name eth0 netns "$NS" || die veth
# (no ARP, so that what is sent into it is counted as it is)
ip link add "$TUN" type veth peer name "${TUN}b" || die "the tunnel's pair"
ip link set "$TUN" arp off || die "arp off"
ip link set "${TUN}b" up
{ ip addr add 10.201.0.1/30 dev "$VETH" && ip link set "$VETH" up; } || die "the link"
{ ip addr add 10.201.1.1/30 dev "$TUN" && ip link set "$TUN" up; } || die "the tunnel"
ip -n "$NS" link set lo up
ip -n "$NS" addr add "$SERVER/32" dev lo
ip -n "$NS" addr add 10.201.0.2/30 dev eth0
ip -n "$NS" link set eth0 up
sysctl -qw "net.ipv4.conf.$VETH.rp_filter=0" || die rp_filter

# answers every A query with 192.0.2.7 and says in a file that it was asked
cat >"$WORK/server.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 53))
while True:
    q, who = s.recvfrom(4096)
    end = 12
    while q[end]:
        end += q[end] + 1
    name, kind, end = q[12:end + 1], q[end + 2], end + 5
    open(sys.argv[2], "a").write("asked\n")
    a = kind == 1
    r = q[:2] + b"\x81\x80\x00\x01" + bytes([0, a, 0, 0, 0, 0]) + q[12:end]
    if a:
        r += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x07"
    s.sendto(r, who)
PY
ip netns exec "$NS" python3 -I "$WORK/server.py" "$SERVER" "$WORK/asked" &
SERVER_PID=$!

ip route add default via 10.201.0.2 dev "$VETH" table 201 || die "table 201"
ip route add default dev "$TUN" table 202 || die "table 202"
ip rule add priority 100 to "$SERVER" lookup 201 suppress_prefixlength 0 || die "rule 100"
ip rule add priority 101 to "$SERVER" lookup 202 || die "rule 101"
ip rule add priority 102 to "$SERVER" lookup 201 || die "rule 102"
resolvectl dns "$VETH" "$SERVER" || die "resolvectl dns"
resolvectl domain "$VETH" '~y9.test' || die "resolvectl domain"

sent() { cat "/sys/class/net/$TUN/statistics/tx_packets"; }
echo "Y9: a route for the server, any program: $(ip route get "$SERVER" | head -1)"
echo "Y9: a route for a socket bound to the link: $(ip route get "$SERVER" oif "$VETH" | head -1)"
before=$(sent)
answer=$(timeout 20 resolvectl query --cache=no "$NAME" 2>&1)
echo "Y9: resolvectl query: $(echo "$answer" | head -1)"
echo "Y9: the server was asked $(wc -l <"$WORK/asked" 2>/dev/null || echo 0) time(s) by the link"
echo "Y9: packets into the tunnel meanwhile: $(($(sent) - before))"
if echo "$answer" | grep -q 192.0.2.7; then
  echo "Y9: RESULT: resolved asks a link's public name server by the link, past the exit"
else
  echo "Y9: RESULT: resolved's query did not get round the exit"
fi
