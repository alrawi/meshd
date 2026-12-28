#!/usr/bin/env bash
# End-to-end test of stealth mode with network namespaces. Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/stealth.sh
#
# Needs: iproute2, nftables (with connection tracking), iputils-ping, awk,
# tcpdump. Takes about seven minutes.
#
#   A ---------- NAT ---------- lighthouse ---------- B
#
# A has `stealth` on. NAT is a masquerading router that forgets an idle TCP
# connection after ROUTER seconds and then drops whatever follows, either way,
# telling neither end. A short ladder of idle times stands for the real one.
#
# Checked: A measures the router and rests; while it rests its router sees no
# UDP and only a few TCP packets; B reaches it; the router is made stingier
# and A learns that and stays reachable; A, with B as its exit node, does not
# rest while B is away and uses it at once when it is back.
#
# Prints PASS/FAIL per assertion; exits non-zero if any failed. KEEP=1 keeps
# the working directory (state and logs).
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=ms                       # namespace name prefix
LH_IP=198.51.100.1
NAT_WAN=198.51.100.2
ROUTER=15                  # seconds the router keeps an idle connection
ROUTER_LATER=6
LADDER="5, 10, 30"
WATCH=90                   # seconds of rest that are counted

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip nft ping awk tcpdump; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-stealth.XXXXXX)
PIDS=()
PASSES=0
FAILS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }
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
  local rc=$? pid ns f
  trap '' INT TERM HUP; trap - EXIT
  for pid in "${PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for pid in "${PIDS[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  for ns in lh nat a b; do ip netns del "$P-$ns" 2>/dev/null; rm -rf "/etc/netns/$P-$ns"; done
  if [ "$FAILS" != 0 ] || [ "$rc" != 0 ]; then
    for f in "$WORK"/*.log "$WORK"/run-?/status "$WORK"/a/stealth.toml; do
      [ -f "$f" ] && { echo "----- $f"; tail -n 60 "$f"; }
    done
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

for ns in lh nat a b; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces" >&2; exit 2; }
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$ns" && cp /etc/hosts "/etc/netns/$P-$ns/hosts"
  ip -n "$P-$ns" link set lo up
done

link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" type veth peer name "$5" || exit 2
  ip link set "$2" netns "$P-$1"
  ip link set "$5" netns "$P-$4"
  ip -n "$P-$1" addr add "$3" dev "$2"; ip -n "$P-$1" link set "$2" up
  ip -n "$P-$4" addr add "$6" dev "$5"; ip -n "$P-$4" link set "$5" up
}
info "building the topology"
link lh  l-n  "$LH_IP/30"     nat n-l "$NAT_WAN/30"
link lh  l-b  198.51.100.5/30 b   b-l 198.51.100.6/30
link nat n-a  10.1.0.1/24     a   a-n 10.1.0.2/24
nsx lh sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
nsx nat sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip -n "$P-a" route add default via 10.1.0.1
ip -n "$P-b" route add default via 198.51.100.5
# the lighthouse has two addresses: it answers B from the one B calls
ip -n "$P-lh" route add 198.51.100.6/32 dev l-b src "$LH_IP" || exit 2

# The router. What it has forgotten is "invalid" to it (no picking up a
# connection in the middle): dropped on the way out, and on the way in before
# the router's own TCP stack could answer it with a reset.
nsx nat nft -f - <<NFT || { echo "cannot install the router's rules" >&2; exit 2; }
table ip router {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "n-l" masquerade
  }
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "n-l" ct state != established,related drop
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    ct state invalid drop
    iifname "n-l" ct state new drop
  }
}
NFT
router_keeps() { # seconds
  nsx nat sh -c "echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose &&
    echo $1 > /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established"
}
router_keeps "$ROUTER" || { echo "cannot set the router's timeout in a namespace" >&2; exit 2; }

info "lighthouse and two nodes"
"$MESHD" lighthouse init --dir "$WORK/lh" --network 10.77.0.0/24 --endpoint "$LH_IP:51820" --tcp-port 443 >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
[ -n "$JOIN" ] || { cat "$WORK/init.out"; fail "lighthouse init"; exit 1; }
ip netns exec "$P-lh" "$MESHD" lighthouse run --dir "$WORK/lh" --listen 0.0.0.0:51820 >"$WORK/lighthouse.log" 2>&1 &
LH_PID=$!; PIDS+=("$LH_PID")

pending_code() { "$MESHD" pending --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $3 }'; }
has_pending() { [ -n "$(pending_code "$1")" ]; }
for n in a b; do
  ip netns exec "$P-$n" "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/$n" --poll-ms 500 >"$WORK/join-$n.log" 2>&1 &
  joinpid=$!; PIDS+=("$joinpid")
  eventually "request from $n is pending" 30 has_pending "$n" || exit 1
  extra=()
  [ "$n" = b ] && extra=(--exit) # the last part of the test uses it
  "$MESHD" approve "$n" --code "$(pending_code "$n")" "${extra[@]}" --dir "$WORK/lh" >/dev/null 2>&1
  if wait "$joinpid"; then pass "join of $n"; else fail "join of $n"; exit 1; fi
  mkdir -p "$WORK/run-$n"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run-$n\"|" "$WORK/$n/config.toml"
done
"$MESHD" stealth on --dir "$WORK/a" >/dev/null 2>&1 || { fail "meshd stealth on"; exit 1; }
printf 'stealth_ladder = [%s]\nstealth_min_gap = 2\nstealth_quiet_after = 3\n' "$LADDER" >>"$WORK/a/config.toml"

for n in b a; do
  ip netns exec "$P-$n" "$MESHD" up --dir "$WORK/$n" >"$WORK/$n.log" 2>&1 &
  PIDS+=($!)
  [ "$n" = a ] && A_PID=$!
  [ "$n" = b ] && B_PID=$!
done
mesh_ip() { grep -o 'is [0-9.]* on the mesh' "$WORK/join-$1.log" | awk '{print $2}'; }
A_IP=$(mesh_ip a); B_IP=$(mesh_ip b)
status() { "$MESHD" status --dir "$WORK/a" 2>/dev/null; }
stealth_line() { status | sed -n 's/^stealth: //p'; }
resting() { case "$(stealth_line)" in resting*) return 0 ;; esac; return 1; }
# the idle time the router is believed to keep, in seconds
keeps() { stealth_line | sed -n 's/.*at least \([0-9]*\) s.*/\1/p'; }
rests_at() { resting && [ "$(keeps)" = "$1" ]; }
rests_below() { resting && [ -n "$(keeps)" ] && [ "$(keeps)" -lt "$1" ]; }
ping_to() { nsx "$1" ping -c1 -W2 "$2"; }

eventually "A pings B over the mesh" 60 ping_to a "$B_IP"
eventually "A measures the router (10 s kept, 30 s not) and rests" 240 rests_at 10 || exit 1
echo "stealth: $(stealth_line)"

# B still pings A until it gives up on the session (60 s)
sleep 75
info "counting what the router sees of A for $WATCH s of rest"
ip netns exec "$P-nat" timeout "$WATCH" tcpdump -i n-l -nn -t -U >"$WORK/rest.txt" 2>"$WORK/tcpdump.log"
udp=$(grep -c ' UDP' "$WORK/rest.txt")
tcp=$(grep -c ' Flags ' "$WORK/rest.txt")
# the node sends one message per check-in (its Rest)
checkins=$(grep "^IP $NAT_WAN\." "$WORK/rest.txt" | grep -c ' Flags \[P')
other=$(grep -vc -e ' Flags ' -e ' UDP' -e ARP "$WORK/rest.txt")
echo "in $WATCH s: $tcp TCP packets, $udp UDP, $other other, $checkins check-ins"
if [ "$udp" = 0 ]; then pass "no UDP while resting"; else fail "$udp UDP packets while resting"; fi
# gaps of 2 to 8 s
if [ "$checkins" -ge 8 ] && [ "$checkins" -le 45 ]; then pass "$checkins check-ins"; else fail "$checkins check-ins in $WATCH s"; fi
# ring, rest, TCP ACK
if [ "$checkins" -gt 0 ] && [ "$tcp" -le $((checkins * 4)) ]; then
  pass "about 3 packets for a check-in ($(awk "BEGIN { printf \"%.1f\", $tcp / $checkins }"))"
else
  fail "$tcp packets for $checkins check-ins"
  head -40 "$WORK/rest.txt"
fi

info "a peer reaches the resting node"
if resting; then pass "A rests"; else fail "A rests"; fi
eventually "B pings A" 30 ping_to b "$A_IP"

info "the router now forgets after $ROUTER_LATER s"
eventually "A rests again" 90 resting
router_keeps "$ROUTER_LATER"
eventually "A learns that the router keeps less than 10 s" 240 rests_below 10
echo "stealth: $(stealth_line)"
eventually "B still reaches A" 90 ping_to b "$A_IP"
eventually "A still reaches B" 30 ping_to a "$B_IP"

info "an exit node that comes back"
# only through B does A reach the lighthouse's other address: the NAT has no
# route to it
OUTSIDE=198.51.100.5
kill -TERM "$A_PID" "$B_PID" 2>/dev/null
wait "$A_PID" "$B_PID" 2>/dev/null
# until then the lighthouse would still name B
sleep 70
ip netns exec "$P-a" "$MESHD" up --dir "$WORK/a" --exit-node b >"$WORK/a-exit.log" 2>&1 &
PIDS+=($!)
# (without an exit node it would rest after 3 s: what it measured is kept)
sleep 20
case "$(stealth_line)" in
  "" | resting*) fail "A with an exit node configured and away: '$(stealth_line)'" ;;
  *) pass "A does not rest while its exit node is away" ;;
esac
ip netns exec "$P-b" "$MESHD" up --dir "$WORK/b" >"$WORK/b-again.log" 2>&1 &
PIDS+=($!)
started=$(date +%s%N)
first=""
while (($(date +%s%N) - started < 30000000000)); do
  if ping_to a "$OUTSIDE" >/dev/null 2>&1; then
    first=$((($(date +%s%N) - started) / 1000000))
    break
  fi
done
# The lighthouse tells A that B is back as soon as B registers. (Counted from
# the start of B's process, which has to connect first: about 2 s here.)
if [ -n "$first" ] && [ "$first" -le 5000 ]; then
  pass "first reply through the exit node ${first} ms after it was started"
else
  fail "no reply through the exit node within 5 s (${first:-none} ms)"
fi
if kill -0 "$LH_PID" 2>/dev/null; then pass "the lighthouse is still running"; else fail "the lighthouse died"; fi

echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
