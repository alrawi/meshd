#!/usr/bin/env bash
# End-to-end test of meshd on Linux with network namespaces. Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/netns.sh
#
# Needs: iproute2, nftables, iputils-ping, curl, python3 (and iptables for the
# fallback phase, which is skipped without it). Builds this topology, every
# box a network namespace, every line a veth pair:
#
#        10.1.0.0/24             198.51.100.0/30 x3            192.168.50.0/24
#   A ---------- NAT1 -------+
#                             |
#   B ---------- NAT2 -------+---- INTERNET ---- C ----------- LAN (.7)
#                                 lighthouse 203.0.113.1       (C: subnet router
#                                 web target 203.0.113.80:8080  and exit node)
#
# NAT1 and NAT2 masquerade and drop unsolicited inbound packets, so A and B
# can only reach each other directly by hole punching. All three nodes are
# enrolled through the real CLI (join, pending, approve --code).
#
# Prints PASS/FAIL per assertion; exits non-zero if any failed. Everything is
# cleaned up on exit; KEEP=1 keeps the working directory (state and logs).

set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=mz                       # namespace name prefix
LH_IP=203.0.113.1
WEB_IP=203.0.113.80
WEB_PORT=8080
LAN_HOST=192.168.50.7
MESH_NET=10.77.0.0/24

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip nft ping curl python3; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done
HAVE_IPT=0; command -v iptables >/dev/null && HAVE_IPT=1

WORK=$(mktemp -d /tmp/meshd-e2e.XXXXXX)
LOG=$WORK/log
mkdir -p "$LOG" "$WORK/nodes" "$WORK/run"
declare -A PID
EXTRA_PIDS=()
PASSES=0
FAILS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }

# run a command inside namespace $1
nsx() { local ns=$1; shift; ip netns exec "$P-$ns" "$@"; }

ok() { # desc cmd...      passes when the command succeeds now
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi
}

eventually() { # desc seconds cmd...     passes once the command succeeds
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)"; return 1
}

eventually_fails() { # desc seconds cmd...   passes once the command keeps failing
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t)) i bad
  while ((SECONDS < end)); do
    if ! "$@" >/dev/null 2>&1; then
      bad=0
      for i in 1 2 3; do sleep 1; "$@" >/dev/null 2>&1 && bad=1; done
      if ((bad == 0)); then pass "$d"; return 0; fi
    fi
    sleep 1
  done
  fail "$d (still working after ${t}s)"; return 1
}

dump_logs() {
  echo
  echo "================ logs ================"
  local f
  for f in "$LOG"/*; do
    [ -f "$f" ] || continue
    echo "----- $f"
    tail -n 80 "$f"
  done
  for n in a b c; do
    [ -f "$WORK/run/$n/status" ] && { echo "----- status of $n"; cat "$WORK/run/$n/status"; }
    echo "----- routes in $n"; nsx "$n" ip route 2>&1 | head -30
  done
}

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  local n pid
  for n in "${!PID[@]}"; do
    pid=${PID[$n]}
    kill -TERM "$pid" 2>/dev/null
  done
  for pid in "${EXTRA_PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for n in "${!PID[@]}"; do kill -KILL "${PID[$n]}" 2>/dev/null; done
  for pid in "${EXTRA_PIDS[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  for ns in inet nat1 nat2 a b c lan; do ip netns del "$P-$ns" 2>/dev/null; done
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------
for ns in inet nat1 nat2 a b c lan; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces (need root and iproute2)" >&2; exit 2; }
  ip -n "$P-$ns" link set lo up
  nsx "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
done

link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" type veth peer name "$5" || exit 2
  ip link set "$2" netns "$P-$1"
  ip link set "$5" netns "$P-$4"
  ip -n "$P-$1" addr add "$3" dev "$2"; ip -n "$P-$1" link set "$2" up
  ip -n "$P-$4" addr add "$6" dev "$5"; ip -n "$P-$4" link set "$5" up
}

info "building the topology"
link inet i-n1 198.51.100.1/30 nat1 n1-i 198.51.100.2/30
link inet i-n2 198.51.100.5/30 nat2 n2-i 198.51.100.6/30
link inet i-c  198.51.100.9/30 c    c-i  198.51.100.10/30
link nat1 n1-a 10.1.0.1/24     a    a-n1 10.1.0.2/24
link nat2 n2-b 10.2.0.1/24     b    b-n2 10.2.0.2/24
link c    c-lan 192.168.50.1/24 lan lan-c "$LAN_HOST/24"
ip -n "$P-inet" addr add "$LH_IP/32" dev lo
ip -n "$P-inet" addr add "$WEB_IP/32" dev lo

nsx inet sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
for n in nat1 nat2; do nsx "$n" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'; done
ip -n "$P-nat1" route add default via 198.51.100.1
ip -n "$P-nat2" route add default via 198.51.100.5
ip -n "$P-a" route add default via 10.1.0.1
ip -n "$P-b" route add default via 10.2.0.1
ip -n "$P-c" route add default via 198.51.100.9
ip -n "$P-lan" route add default via 192.168.50.1
# Each NAT is a masquerading router with a stateful firewall: unsolicited
# inbound packets are dropped *before* connection tracking confirms them (a
# confirmed one would collide with the outbound mapping a hole-punching peer
# needs, and Linux would then pick another source port). So A and B only get
# through to each other by both sending first.
for pair in "nat1 n1-i" "nat2 n2-i"; do
  set -- $pair
  nsx "$1" nft -f - <<NFT
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "$2" masquerade
  }
}
table ip wanfw {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "$2" ct state new drop
  }
}
NFT
done

# a web target that answers with the address it sees the request come from
WEB_PY='
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.client_address[0] + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("'$WEB_IP'", '$WEB_PORT'), H).serve_forever()
'
ip netns exec "$P-inet" python3 -c "$WEB_PY" >"$LOG/web.log" 2>&1 &
EXTRA_PIDS+=($!)

web_from() { nsx "$1" curl -s --max-time 5 "http://$WEB_IP:$WEB_PORT/"; }
sees() { [ "$(web_from "$1")" = "$2" ]; }
ping_from() { nsx "$1" ping -c1 -W2 "$2"; }

# baseline state, to prove nothing is left behind
for n in a b c; do ip -n "$P-$n" route show >"$WORK/routes.$n.before"; done

info "connectivity of the bare topology"
ok "A reaches the lighthouse address" ping_from a "$LH_IP"
ok "C reaches the LAN host" ping_from c "$LAN_HOST"
ok "A cannot reach B's private address (no shortcut around the NATs)" bash -c "! ip netns exec $P-a ping -c1 -W1 10.2.0.2"
eventually "the web target answers" 10 web_from a
ok "without an exit node the web target sees A as NAT1's address" sees a 198.51.100.2

# ---------------------------------------------------------------------------
# lighthouse and enrollment
# ---------------------------------------------------------------------------
info "starting the lighthouse and enrolling a, b, c"
"$MESHD" lighthouse init --dir "$WORK/lh" --network "$MESH_NET" --endpoint "$LH_IP:51820" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
if [ -z "$JOIN" ]; then cat "$WORK/init.out"; fail "lighthouse init printed a join string"; exit 1; fi
pass "lighthouse init printed a join string"

ip netns exec "$P-inet" "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_IP:51820" >"$LOG/lighthouse.log" 2>&1 &
PID[lighthouse]=$!
eventually "the lighthouse is listening" 10 grep -q "listening on" "$LOG/lighthouse.log"

declare -A JOINPID
for n in a b c; do
  ip netns exec "$P-$n" "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/nodes/$n" --poll-ms 500 >"$LOG/join-$n.log" 2>&1 &
  JOINPID[$n]=$!
done

pending_code() { "$MESHD" pending --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $3 }'; }
has_pending() { [ -n "$(pending_code "$1")" ]; }
join_code() { grep -o 'Verification code: [0-9A-F-]*' "$LOG/join-$1.log" | head -1 | awk '{print $3}'; }
for n in a b c; do
  eventually "request from $n is pending on the lighthouse" 20 has_pending "$n"
  code=$(pending_code "$n")
  if [ -n "$code" ] && [ "$code" = "$(join_code "$n")" ]; then
    pass "verification code of $n matches on both ends ($code)"
  else
    fail "verification code of $n differs: lighthouse '$code', machine '$(join_code "$n")'"
  fi
  extra=()
  [ "$n" = c ] && extra=(--routes 192.168.50.0/24 --exit)
  "$MESHD" approve "$n" --code "$code" "${extra[@]}" --dir "$WORK/lh" >"$LOG/approve-$n.log" 2>&1
  ok "approve $n --code succeeded" test $? -eq 0
done
for n in a b c; do
  if wait "${JOINPID[$n]}"; then pass "join of $n completed"; else fail "join of $n failed"; fi
done
mesh_ip() { grep -o 'is [0-9.]* on the mesh' "$LOG/join-$1.log" | awk '{print $2}'; }
A_IP=$(mesh_ip a); B_IP=$(mesh_ip b); C_IP=$(mesh_ip c)
echo "mesh addresses: a=$A_IP b=$B_IP c=$C_IP"
for n in a b c; do
  mkdir -p "$WORK/run/$n"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/$n\"|" "$WORK/nodes/$n/config.toml"
done

# ---------------------------------------------------------------------------
# node control
# ---------------------------------------------------------------------------
SHADOW=$WORK/no-nft-bin     # a PATH without nft, for the iptables fallback
mkdir -p "$SHADOW"
for t in ip iptables; do command -v "$t" >/dev/null && ln -sf "$(command -v "$t")" "$SHADOW/$t"; done

start_node() { # name [args...]
  local n=$1; shift
  ip netns exec "$P-$n" "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/$n.log" 2>&1 &
  PID[$n]=$!
}

start_node_without_nft() { # name [args...]
  local n=$1; shift
  ip netns exec "$P-$n" env PATH="$SHADOW" "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/$n.log" 2>&1 &
  PID[$n]=$!
}

routes_unchanged() { [ "$(ip -n "$P-$1" route show)" = "$(cat "$WORK/routes.$1.before")" ]; }
no_link() { ! ip -n "$P-$1" link show "$2" >/dev/null 2>&1; }

stop_node() { # name: SIGTERM, then check that it left no trace
  local n=$1 pid=${PID[$1]} i rc
  kill -TERM "$pid" 2>/dev/null
  for i in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid"; fail "$n exits within 30 s of SIGTERM"
  else
    wait "$pid"; rc=$?
    if [ "$rc" = 0 ]; then pass "$n exits cleanly on SIGTERM"; else fail "$n exited with status $rc on SIGTERM"; fi
  fi
  unset 'PID[$n]'
  ok "after stopping $n its interface is gone" no_link "$n" mesh0
  ok "after stopping $n its routing table is as before" routes_unchanged "$n"
}

lh_up() { grep -q '^lighthouse: .* up' "$WORK/run/$1/status" 2>/dev/null; }
status_of() { nsx "$1" "$MESHD" status --dir "$WORK/nodes/$1" 2>/dev/null; }
peer_path() { status_of "$1" | awk -v p="$2" '$1 == p { print $3 }'; }
is_path() { [ "$(peer_path "$1" "$2")" = "$3" ]; }
has_route() { ip -n "$P-$1" route show | grep -q "$2"; }
has_ping() { ping_from "$1" "$2"; }
nft_table_present() { nsx "$1" nft list table ip meshd; }
ipt_tagged() { nsx "$1" iptables -S 2>/dev/null | grep -q -- '--comment meshd'; nsx "$1" iptables -t nat -S 2>/dev/null | grep -q -- '--comment meshd'; }
c_ip_forward() { nsx c cat /proc/sys/net/ipv4/ip_forward; }

# ---------------------------------------------------------------------------
# phase 1: a plain mesh, direct paths through two NATs, a subnet router
# ---------------------------------------------------------------------------
info "phase 1: mesh, hole punching, subnet route"
start_node c
start_node a
start_node b
for n in a b c; do eventually "$n is connected to the lighthouse" 30 lh_up "$n"; done
eventually "mesh interface of a has its address" 10 bash -c "ip -n $P-a addr show mesh0 | grep -q 'inet $A_IP/24'"
eventually "A pings B over the mesh" 40 has_ping a "$B_IP"
eventually "B pings A over the mesh" 40 has_ping b "$A_IP"
eventually "meshd status on A shows B direct (hole punching through two NATs)" 40 is_path a b direct
eventually "meshd status on B shows A direct" 40 is_path b a direct
ok "status on A shows C" bash -c "ip netns exec $P-a '$MESHD' status --dir '$WORK/nodes/a' | grep -q '^  c '"

ok "C enabled IPv4 forwarding" test "$(c_ip_forward)" = 1
ok "C installed the nft table 'ip meshd'" nft_table_present c
eventually "A installed the subnet route 192.168.50.0/24 via mesh0" 20 has_route a '192.168.50.0/24 dev mesh0'
eventually "A pings 192.168.50.7 through C (subnet route)" 30 has_ping a "$LAN_HOST"
ok "A's own forwarding stays off (it is no router)" test "$(nsx a cat /proc/sys/net/ipv4/ip_forward)" = 0
ok "B also got the subnet route" has_route b '192.168.50.0/24 dev mesh0'

if [ "${HOLD_AFTER_PHASE1:-0}" = 1 ]; then echo "holding after phase 1 (kill the script to continue)"; sleep 3600; fi

# ---------------------------------------------------------------------------
# phase 2: exit node
# ---------------------------------------------------------------------------
info "phase 2: exit node"
stop_node a
start_node a --exit-node c
eventually "a is connected to the lighthouse (exit mode)" 30 lh_up a
eventually "A installed 0.0.0.0/1 and 128.0.0.0/1 via mesh0" 30 bash -c "ip -n $P-a route show | grep -q '^0.0.0.0/1 dev mesh0' && ip -n $P-a route show | grep -q '^128.0.0.0/1 dev mesh0'"
eventually "A keeps the lighthouse outside the tunnel (host route via NAT1)" 30 has_route a "^$LH_IP via 10.1.0.1 dev a-n1"
ok "A's original default route is untouched" has_route a '^default via 10.1.0.1 dev a-n1'
eventually "with --exit-node c, A reaches the web target" 40 web_from a
eventually "the web target sees C's address as the source" 20 sees a 198.51.100.10
eventually "the lighthouse session survives the exit route" 20 lh_up a
eventually "A still pings C over the mesh" 20 has_ping a "$C_IP"

# ---------------------------------------------------------------------------
# phase 3: the iptables fallback when nft is not available
# ---------------------------------------------------------------------------
if [ "$HAVE_IPT" = 1 ]; then
  info "phase 3: iptables fallback on C (nft hidden from PATH)"
  stop_node a
  stop_node c
  ok "after stopping C no nft table 'ip meshd' remains" bash -c "! ip netns exec $P-c nft list table ip meshd"
  start_node_without_nft c
  eventually "c is connected to the lighthouse (no nft)" 30 lh_up c
  eventually "C tagged its iptables rules with the comment meshd" 20 ipt_tagged c
  ok "C did not create an nft table" bash -c "! ip netns exec $P-c nft list table ip meshd"
  start_node a --exit-node c
  eventually "a is connected to the lighthouse (after C restarted)" 30 lh_up a
  eventually "exit through the iptables-masqueraded C: the target sees C" 60 sees a 198.51.100.10
  eventually "subnet route through the iptables-masqueraded C" 30 has_ping a "$LAN_HOST"
  stop_node a
  stop_node c
  ok "after stopping C no iptables rule tagged meshd remains" bash -c "! (ip netns exec $P-c iptables -S; ip netns exec $P-c iptables -t nat -S) 2>/dev/null | grep -q -- '--comment meshd'"
  start_node c
  start_node a
  eventually "c is connected again" 30 lh_up c
  eventually "a is connected again" 30 lh_up a
else
  echo "SKIP: phase 3 (iptables is not installed)"
  stop_node a
  start_node a
fi

# ---------------------------------------------------------------------------
# phase 4: relay only
# ---------------------------------------------------------------------------
info "phase 4: relay_only"
stop_node a
stop_node b
start_node a --relay-only
start_node b --relay-only
eventually "a is connected (relay only)" 30 lh_up a
eventually "b is connected (relay only)" 30 lh_up b
eventually "relay_only: A pings B" 60 has_ping a "$B_IP"
eventually "relay_only: meshd status on A shows B relayed" 40 is_path a b relayed
sleep 12
ok "relay_only: B is still relayed (never direct) after the direct window" is_path a b relayed
ok "relay_only: A still pings B" has_ping a "$B_IP"

# ---------------------------------------------------------------------------
# phase 5: revocation
# ---------------------------------------------------------------------------
info "phase 5: revocation"
stop_node a
stop_node b
start_node a
start_node b
eventually "a is connected again" 30 lh_up a
eventually "b is connected again" 30 lh_up b
eventually "A pings B again" 40 has_ping a "$B_IP"
eventually "A and B are direct again" 40 is_path a b direct
"$MESHD" revoke b --dir "$WORK/lh" >"$LOG/revoke.log" 2>&1
ok "revoke b succeeded" test $? -eq 0
eventually_fails "after revoking B, A can no longer ping B" 45 has_ping a "$B_IP"
ok "A can still ping C" has_ping a "$C_IP"
ok "A still reaches the LAN through C" has_ping a "$LAN_HOST"

# ---------------------------------------------------------------------------
# phase 6: shutdown leaves nothing behind
# ---------------------------------------------------------------------------
info "phase 6: shutdown"
stop_node a
stop_node b
stop_node c
ok "no nft table 'ip meshd' on C" bash -c "! ip netns exec $P-c nft list table ip meshd"
# (not "as before": listing iptables rules with iptables-nft creates its empty
# base tables, which is not ours to undo)
ok "C's nft ruleset has no meshd table or tagged rule" bash -c "! ip netns exec $P-c nft list ruleset | grep -q meshd"
ok "C's ip_forward is back to 0" test "$(c_ip_forward)" = 0

echo
echo "$PASSES passed, $FAILS failed"
if ((FAILS > 0)); then dump_logs; exit 1; fi
exit 0
