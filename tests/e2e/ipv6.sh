#!/usr/bin/env bash
# IPv6 between the daemons, in network namespaces: a lighthouse and two nodes
# on one link with both families.
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/ipv6.sh
#
# 1 the nodes find a direct path over IPv6 when IPv4 between them is filtered;
# 2 an IPv6 address that changes is learned; 3 a node with no IPv4 at all
# joins the mesh through the lighthouse's IPv6 address; 4 a node whose IPv4
# way to the lighthouse is dead, and UDP with it, reaches it by TCP over IPv6.
# Inside the mesh each node has an IPv6 address too, with an AAAA name, and
# none is sent to a node with `ipv6 = false`.
# 5 an exit node with an IPv6 default route carries IPv6, by NAT, and gives the
# machine its settings back.
# Beside 1 and 4, A uses B as its exit node behind a firewall that checks the
# reverse path as firewalld's does: meshd's own IPv6 packets still arrive.
# Skipped on a machine without IPv6.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=m6

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
if [ ! -e /proc/net/if_inet6 ]; then echo "skipped: no IPv6 on this machine"; exit 0; fi
for t in ip nft ping; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }; done

WORK=$(mktemp -d /tmp/meshd-v6.XXXXXX)
NETNS_ETC_NEW=0; [ -e /etc/netns ] || NETNS_ETC_NEW=1
declare -A PID
PASSES=0
FAILS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
nsx() { local ns=$1; shift; ip netns exec "$P-$ns" "$@"; }

eventually() { # desc seconds cmd...     passes once the command succeeds
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)"; return 1
}

cleanup() {
  local rc=$? n
  trap '' INT TERM HUP; trap - EXIT
  for n in "${!PID[@]}"; do kill -TERM "${PID[$n]}" 2>/dev/null; done
  sleep 3
  for n in "${!PID[@]}"; do kill -KILL "${PID[$n]}" 2>/dev/null; done
  if ((rc != 0 || FAILS != 0)); then
    for n in "$WORK"/*.log; do echo "----- $n"; tail -n 60 "$n"; done
    for n in a b; do echo "----- status of $n"; status_of "$n"; done
  fi
  for n in br lh a b; do ip netns del "$P-$n" 2>/dev/null; rm -rf "/etc/netns/$P-$n"; done
  [ "$NETNS_ETC_NEW" = 1 ] && rmdir /etc/netns 2>/dev/null
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

# one link: lh, a and b on a bridge
i=0
for n in br lh a b; do
  ip netns del "$P-$n" 2>/dev/null
  ip netns add "$P-$n" || { echo "cannot create namespaces" >&2; exit 2; }
  ip -n "$P-$n" link set lo up
  mkdir -p "/etc/netns/$P-$n"
  printf '127.0.0.1 localhost\n::1 localhost\n203.0.113.1 lh.meshd.test\n2001:db8:1::1 lh.meshd.test\n' >"/etc/netns/$P-$n/hosts"
done
ip -n "$P-br" link add br0 type bridge; ip -n "$P-br" link set br0 up
for n in lh a b; do
  i=$((i + 1))
  ip link add "$n-br" netns "$P-br" type veth peer name eth0 netns "$P-$n"
  ip -n "$P-br" link set "$n-br" master br0 up
  ip -n "$P-$n" addr add "203.0.113.$i/24" dev eth0
  ip -n "$P-$n" addr add "2001:db8:1::$i/64" dev eth0 nodad
  ip -n "$P-$n" link set eth0 up
done

"$MESHD" lighthouse init --dir "$WORK/lh" --network 10.77.0.0/24 --endpoint lh.meshd.test:443 --tcp-port 443 --pad-data 1472 >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
ip netns exec "$P-lh" "$MESHD" lighthouse run --dir "$WORK/lh" >"$WORK/lighthouse.log" 2>&1 &
PID[lh]=$!

start_node() {
  local n=$1; shift
  ip netns exec "$P-$n" "$MESHD" up --dir "$WORK/$n" "$@" >>"$WORK/$n.log" 2>&1 &
  PID[$n]=$!
}
stop_node() { kill -TERM "${PID[$1]}"; wait "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }
status_of() { nsx "$1" "$MESHD" status --dir "$WORK/$1" 2>/dev/null; }
join_code() { grep -o 'Verification code: [0-9A-F-]*' "$WORK/join-$1.log" | awk '{print $3}'; }
mesh_ip() { grep -o '10\.77\.0\.[0-9]*' "$WORK/join-$1.log" | head -1; }

for n in a b; do
  ip netns exec "$P-$n" timeout 60 "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/$n" --poll-ms 500 >"$WORK/join-$n.log" 2>&1 &
  joining=$!
  eventually "request from $n is pending" 30 bash -c "grep -q 'Verification code' '$WORK/join-$n.log'"
  sleep 2
  as=(); [ "$n" = b ] && as=(--exit)
  "$MESHD" approve "$n" "${as[@]}" --code "$(join_code "$n")" --dir "$WORK/lh" >"$WORK/approve-$n.log" 2>&1
  if wait "$joining"; then pass "$n joined"; else fail "$n joined"; exit 1; fi
  sed -i "s|^runtime_dir.*|runtime_dir = \"$WORK/run-$n\"|" "$WORK/$n/config.toml"
done

A=$(mesh_ip a); B=$(mesh_ip b)
# the two cannot reach each other over IPv4
nsx a nft -f - <<'NFT'
table ip m6test {
  chain in { type filter hook input priority 0; ip saddr 203.0.113.3 drop; }
  chain out { type filter hook output priority 0; ip daddr 203.0.113.3 drop; }
}
NFT
# pad_data asks for 1472-byte datagrams; over IPv6 none may be longer than 1452
# (1460 with the UDP header), relayed ones included
for n in lh a b; do
  nsx "$n" nft -f - <<'NFT'
table inet m6size {
  chain in {
    type filter hook input priority 10;
    meta nfproto ipv6 udp length > 1460 counter comment "over"
    meta nfproto ipv6 udp length 1460 counter comment "full"
  }
}
NFT
done
counted() { nsx "$1" nft list table inet m6size | grep "\"$2\"" | grep -o 'packets [0-9]*' | awk '{print $2}'; }
start_node a
start_node b

# the line of peer $2 in the status of $1 is a direct one to an address in $3
direct_at() {
  nsx "$1" ping -c1 -W1 "$4" >/dev/null 2>&1
  status_of "$1" | grep -E "^  $2 " | grep -w direct | grep -qF "[$3]:"
}
eventually "A reaches B directly over IPv6" 60 direct_at a b 2001:db8:1::3 "$B"
eventually "B reaches A directly over IPv6" 30 direct_at b a 2001:db8:1::2 "$A"
eventually "A pings B" 10 nsx a ping -c3 -W1 "$B"
# the IPv6 addresses inside the mesh
mesh_ip6() { status_of "$1" | sed -n 's/^ipv6 address: //p'; }
A6=$(mesh_ip6 a); B6=$(mesh_ip6 b)
case "$A6 $B6" in fd*' 'fd*) pass "both have an IPv6 mesh address" ;; *) fail "both have an IPv6 mesh address ($A6 / $B6)" ;; esac
eventually "A keeps the mesh's /48 in main by a rule, as the IPv4 network" 10 \
  bash -c "ip -n $P-a -6 rule show | grep -Eq '^5100:.*to fd[0-9a-f:]*/48 lookup main'"
eventually "A pings B at its IPv6 mesh address" 20 nsx a ping -6 -c3 -W1 "$B6"
eventually "... and B pings A at its" 10 nsx b ping -6 -c3 -W1 "$A6"
eventually "... also with packets as long as the interface takes" 10 nsx a ping -6 -c3 -W1 -M do -s "$(($(nsx a cat /sys/class/net/mesh0/mtu) - 48))" "$B6"
# the link (lh is on it) cannot reach B's mesh address, nor speak into the mesh
# in B's name through B as a router that forwards by a setting of its own
# (B's link is its way out: a veth with a default route is not taken for one of
# B's own guests)
ip -n "$P-b" route add default via 203.0.113.1
sleep 3
ip -n "$P-lh" -6 route add "$B6/128" via 2001:db8:1::3
ip -n "$P-lh" -6 route add "$A6/128" via 2001:db8:1::3
if nsx lh ping -6 -c2 -W1 "$B6" >/dev/null 2>&1; then
  fail "from B's link its IPv6 mesh address is not reached"
else
  pass "from B's link its IPv6 mesh address is not reached"
fi
ip netns exec "$P-a" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 5140))
s.settimeout(20)
while True:
    print(s.recv(100).decode(), flush=True)
' "$A6" >"$WORK/udp6.log" 2>&1 &
listening=$!
sleep 1
# one UDP packet over IPv6 with a source of one's choice: src dst text
say6() {
  nsx "$1" python3 -c '
import socket, struct, sys
src, dst, data = sys.argv[1], sys.argv[2], sys.argv[3].encode()
S, D = (socket.inet_pton(socket.AF_INET6, x) for x in (src, dst))
def check(b):
    b += b"\0" * (len(b) % 2)
    n = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while n >> 16:
        n = (n >> 16) + (n & 0xffff)
    return ~n & 0xffff
u = struct.pack("!4H", 514, 5140, 8 + len(data), 0) + data
c = check(S + D + struct.pack("!I3xB", len(u), 17) + u) or 0xffff
u = u[:6] + struct.pack("!H", c) + u[8:]
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.sendto(struct.pack("!IHBB", 6 << 28, len(u), 17, 64) + S + D + u, (dst, 0))
' "$2" "$3" "$4"
}
was=$(nsx b cat /proc/sys/net/ipv6/conf/all/forwarding)
nsx b sh -c 'echo 1 >/proc/sys/net/ipv6/conf/all/forwarding'
say6 lh "$B6" "$A6" forged
nsx b python3 -c 'import socket,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.bind((sys.argv[1],0)); s.sendto(b"genuine",(sys.argv[2],5140))' "$B6" "$A6"
eventually "what B sends to A's IPv6 mesh address arrives" 10 grep -q genuine "$WORK/udp6.log"
if grep -q forged "$WORK/udp6.log"; then
  fail "what is sent in B's name from B's link does not"
else
  pass "what is sent in B's name from B's link does not"
fi
nsx b sh -c "echo $was >/proc/sys/net/ipv6/conf/all/forwarding"
kill "$listening" 2>/dev/null
ip -n "$P-lh" -6 route del "$B6/128"
ip -n "$P-lh" -6 route del "$A6/128"
ip -n "$P-b" route del default via 203.0.113.1
named6() { [ "$(nsx "$1" getent ahostsv6 "$2.mesh" | awk 'NR==1{print $1}')" = "$3" ]; }
eventually "b.mesh has that address on A" 30 named6 a b "$B6"
if [ "$(counted a full)" -gt 0 ] && [ "$(counted b full)" -gt 0 ] &&
  [ "$(counted a over)$(counted b over)$(counted lh over)" = 000 ]; then
  pass "datagrams over IPv6 are padded to 1452 bytes and none is longer"
else
  fail "datagrams over IPv6 are padded to 1452 bytes and none is longer (over: $(counted a over) $(counted b over) $(counted lh over))"
fi

# A uses B as its exit node. What A hears from others over IPv6 now has to
# pass a reverse-path check that meets the refusal unless it carries meshd's
# mark. (On one /64 the check passes by the link's own route, so A gets a /128
# and reaches the others by its default route.)
exit_on() {
  ip -n "$P-a" route add default via 203.0.113.1
  ip -n "$P-a" addr del 2001:db8:1::2/64 dev eth0
  ip -n "$P-a" addr add 2001:db8:1::2/128 dev eth0 nodad
  ip -n "$P-a" -6 route add default dev eth0
  nsx a nft -f - <<'NFT'
table inet m6fw {
  chain pre {
    type filter hook prerouting priority -290;
    icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
    meta nfproto ipv6 fib saddr . mark . iif oif missing counter drop
  }
}
NFT
  start_node a --exit-node b
}
exit_off() {
  stop_node a
  nsx a nft delete table inet m6fw
  ip -n "$P-a" -6 route del default dev eth0
  ip -n "$P-a" addr del 2001:db8:1::2/128 dev eth0
  ip -n "$P-a" addr add 2001:db8:1::2/64 dev eth0 nodad
  ip -n "$P-a" route del default via 203.0.113.1
}
exit_refuses() { status_of a | grep -q '^ipv6: refused'; }
marked() { nsx a nft list ruleset | grep -q 'socket mark'; }
none_dropped() { nsx a nft list table inet m6fw | grep -q 'counter packets 0 '; }

stop_node a
exit_on
eventually "A, with B as its exit node, refuses IPv6 and marks what is for meshd" 60 \
  eval 'exit_refuses && marked'
eventually "... and still reaches B directly over IPv6, past the firewall's check" 60 direct_at a b 2001:db8:1::3 "$B"
sleep 5
if none_dropped; then pass "... and that check has dropped nothing"; else fail "... and that check has dropped nothing"; fi
nsx a nft delete table ip6 meshd-mark-mesh0
eventually "... the mark rule comes back when it is removed" 90 marked
exit_off
if nsx a nft list ruleset | grep -q meshd; then fail "nothing of meshd's is left in A's firewall"; else pass "nothing of meshd's is left in A's firewall"; fi
start_node a
eventually "A without the exit node is direct to B again" 60 direct_at a b 2001:db8:1::3 "$B"

stop_node b
sed -i '1i ipv6 = false' "$WORK/b/config.toml"
start_node b
eventually "B with ipv6 = false is back" 60 nsx a ping -c1 -W1 "$B"
if nsx a ping -6 -c2 -W1 "$B6" >/dev/null 2>&1; then fail "... and is sent no IPv6"; else pass "... and is sent no IPv6"; fi
if [ -z "$(mesh_ip6 b)" ]; then pass "... and has no IPv6 mesh address"; else fail "... and has no IPv6 mesh address"; fi
eventually "... nor an AAAA name on A" 30 eval '! named6 a b "$B6"'
stop_node b
sed -i '/^ipv6 = false$/d' "$WORK/b/config.toml"
start_node b
eventually "B with IPv6 on again is pinged at its IPv6 mesh address" 60 nsx a ping -6 -c1 -W1 "$B6"

ip -n "$P-b" addr add 2001:db8:1::33/64 dev eth0 nodad
ip -n "$P-b" addr del 2001:db8:1::3/64 dev eth0
eventually "B's new IPv6 address is learned, and the path is direct to it" 90 direct_at a b 2001:db8:1::33 "$B"

stop_node a
ip -n "$P-a" addr del 203.0.113.2/24 dev eth0
start_node a
eventually "A, with no IPv4 at all, is in the mesh: it pings B" 60 nsx a ping -c1 -W1 "$B"
eventually "... directly, over IPv6" 30 direct_at a b 2001:db8:1::33 "$B"
eventually "... and B pings A" 30 nsx b ping -c1 -W1 "$A"

# IPv4 is back, but leads nowhere; UDP to the lighthouse is dropped as well
stop_node a
ip -n "$P-a" addr add 203.0.113.2/24 dev eth0
nsx lh nft -f - <<'NFT'
table inet m6test {
  chain in { type filter hook input priority 0; ip saddr 203.0.113.2 drop; ip6 saddr 2001:db8:1::2 udp dport 443 drop; }
}
NFT
start_node a
tcp_up() { status_of a | grep -q '^lighthouse: \[2001:db8:1::1\]:443 up (tcp)'; }
eventually "A, with its IPv4 way dead and no UDP, reaches the lighthouse by TCP over IPv6" 90 tcp_up
eventually "... and is in the mesh: it pings B" 30 nsx a ping -c1 -W1 "$B"

stop_node a
exit_on
eventually "the same by TCP with an exit node in use: IPv6 refused" 90 exit_refuses
sleep 20
eventually "... and the connection to the lighthouse stands" 30 eval 'tcp_up && nsx a ping -c1 -W1 "$B"'
if none_dropped; then pass "... and the check has dropped nothing"; else fail "... and the check has dropped nothing"; fi
exit_off

# B gets an IPv6 default route, to a host beyond (on lh): it carries IPv6 now
ip -n "$P-lh" addr add 2001:db8:99::1/128 dev lo nodad
far=2001:db8:99::1
nsx b sh -c 'echo 1 >/proc/sys/net/ipv6/conf/eth0/accept_ra; echo 0 >/proc/sys/net/ipv6/conf/all/forwarding'
stop_node b
# an interface of B's that forwards by itself
ip -n "$P-b" link add own0 type veth peer name own1
nsx b sh -c 'echo 1 >/proc/sys/net/ipv6/conf/own0/forwarding'
sed -i 's/^refresh_secs.*/refresh_secs = 5/' "$WORK/b/config.toml"
start_node b
start_node a --exit-node b
eventually "A, with an exit node that has no IPv6 way out, refuses IPv6" 90 exit_refuses
ip -n "$P-b" -6 route add default via 2001:db8:1::1 dev eth0
# who the host beyond hears from
nsx lh nft -f - <<'NFT'
table inet m6nat {
  chain in {
    type filter hook input priority 0;
    ip6 daddr 2001:db8:99::1 ip6 saddr 2001:db8:1::33 counter comment "natted"
    ip6 daddr 2001:db8:99::1 ip6 saddr != 2001:db8:1::33 counter comment "other"
  }
}
NFT
carried() { status_of a | grep -q '^ipv6: through the exit node too'; }
eventually "... and with one, IPv6 goes through it" 60 carried
eventually "... to a host beyond" 30 nsx a ping -6 -c3 -W1 "$far"
natted() { nsx lh nft list table inet m6nat | grep "\"$1\"" | grep -o 'packets [0-9]*' | awk '{print $2}'; }
if [ "$(natted natted)" -gt 0 ] && [ "$(natted other)" = 0 ]; then
  pass "... which sees the exit node's address"
else
  fail "... which sees the exit node's address (from B: $(natted natted), others: $(natted other))"
fi
sysctl6() { nsx b cat "/proc/sys/net/ipv6/conf/$1"; }
if [ "$(sysctl6 all/forwarding) $(sysctl6 eth0/accept_ra)" = "1 2" ]; then
  pass "B forwards IPv6 and still takes router advertisements"
else
  fail "B forwards IPv6 and still takes router advertisements ($(sysctl6 all/forwarding) $(sysctl6 eth0/accept_ra))"
fi
nsx b nft delete table ip6 meshd-mesh0
eventually "... its firewall comes back when it is removed" 30 nsx b nft list table ip6 meshd-mesh0
ip -n "$P-b" -6 route del default
eventually "B loses its IPv6 way out: A refuses IPv6 again" 60 exit_refuses
ip -n "$P-b" -6 route add default via 2001:db8:1::1 dev eth0
eventually "... and has it again when B does" 60 carried
stop_node b
if [ "$(sysctl6 all/forwarding) $(sysctl6 eth0/accept_ra)" = "0 1" ]; then
  pass "B's IPv6 settings are as before once it stops"
else
  fail "B's IPv6 settings are as before once it stops ($(sysctl6 all/forwarding) $(sysctl6 eth0/accept_ra))"
fi
if [ "$(sysctl6 own0/forwarding) $(sysctl6 own1/forwarding)" = "1 0" ]; then
  pass "... and the interface that forwarded by itself still does"
else
  fail "... and the interface that forwarded by itself still does ($(sysctl6 own0/forwarding) $(sysctl6 own1/forwarding))"
fi
if nsx b nft list ruleset | grep -q meshd; then fail "... and its firewall is gone"; else pass "... and its firewall is gone"; fi
stop_node a

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
