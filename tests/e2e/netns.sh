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
# enrolled through the real CLI (join, pending, approve --code). B's
# certificate also carries the route 203.0.113.0/28, which covers the
# lighthouse: nodes must refuse to install it.
#
# Phases: 1 mesh, routing in meshd's own table; 2 exit node (policy rules,
# direct paths while the exit is in use, firewall: nothing initiated outside
# the mesh gets in, uplink flap, rules removed behind meshd's back, a route
# covering the lighthouse, IPv6 warning); 3 exit node unavailable (fail open,
# exit_strict); 4 iptables fallback; 5 relay only and a hard NAT; 6 crashes
# and kills (kill -9 of an exit client and of a router, ip_forward restored,
# second instance refused, interface deleted, second signal, other
# firewall's drop policy); 7 revocation; 8 shutdown leaves nothing behind.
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
TABLE=51900                # meshd's routing table and fwmark (the defaults)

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
  SAW=""
  if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d${SAW:+ [$SAW]}"; fi
}

eventually() { # desc seconds cmd...     passes once the command succeeds
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  SAW=""
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)${SAW:+ [$SAW]}"; return 1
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
  trap '' INT TERM HUP; trap - EXIT   # a second signal must not interrupt the cleanup
  local n pid
  for n in "${!PID[@]}"; do
    pid=${PID[$n]}
    kill -TERM "$pid" 2>/dev/null
  done
  for pid in "${EXTRA_PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for n in "${!PID[@]}"; do kill -KILL "${PID[$n]}" 2>/dev/null; done
  for pid in "${EXTRA_PIDS[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  if [ -f "$WORK/hang.pids" ]; then
    while read -r pid; do kill -KILL "$pid" 2>/dev/null; done <"$WORK/hang.pids"
  fi
  for ns in inet nat1 nat2 a b c lan; do ip netns del "$P-$ns" 2>/dev/null; done
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------
for ns in inet nat1 nat2 a b c lan; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces (need root and iproute2)" >&2; exit 2; }
  ip -n "$P-$ns" link set lo up
  nsx "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
  # loose reverse-path filtering, as on Ubuntu (and the CI runner): a new
  # namespace would otherwise have it off, which hides real problems
  nsx "$ns" sh -c 'echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 2 > /proc/sys/net/ipv4/conf/default/rp_filter'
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
sees() {
  local got; got=$(web_from "$1")
  [ "$got" = "$2" ] && return 0
  SAW="saw '${got:-nothing}'"; return 1
}
ping_from() { nsx "$1" ping -c1 -W2 "$2"; }

# baseline state, to prove nothing is left behind
for n in a b c; do
  ip -n "$P-$n" route show >"$WORK/routes.$n.before"
  ip -n "$P-$n" -4 rule show >"$WORK/rules.$n.before"
done

# a service on the LAN host, and a directory for the services below
mkdir -p "$WORK/www"; echo ok >"$WORK/www/index.html"
ip netns exec "$P-lan" python3 -m http.server 8082 --bind "$LAN_HOST" --directory "$WORK/www" >"$LOG/lan-web.log" 2>&1 &
EXTRA_PIDS+=($!)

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
  [ "$n" = b ] && extra=(--routes 203.0.113.0/28)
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
  # re-assert rules and routes every 5 s, so that the tests need not wait 30
  sed -i "s|^refresh_secs = .*|refresh_secs = 5|" "$WORK/nodes/$n/config.toml"
  grep -q '^refresh_secs = 5' "$WORK/nodes/$n/config.toml" || { fail "config.toml has refresh_secs"; exit 1; }
done

# ---------------------------------------------------------------------------
# node control
# ---------------------------------------------------------------------------
SHADOW=$WORK/no-nft-bin     # a PATH without nft, for the iptables fallback
mkdir -p "$SHADOW"
for t in ip iptables; do command -v "$t" >/dev/null && ln -sf "$(command -v "$t")" "$SHADOW/$t"; done

# a PATH whose `ip` hangs while $WORK/hang exists (to test the second signal)
HANGBIN=$WORK/hang-bin
mkdir -p "$HANGBIN"
REAL_IP=$(command -v ip)
cat >"$HANGBIN/ip" <<EOF
#!/bin/sh
if [ -e "$WORK/hang" ]; then echo \$\$ >>"$WORK/hang.pids"; exec sleep 25; fi
exec "$REAL_IP" "\$@"
EOF
chmod +x "$HANGBIN/ip"

declare -A LOGMARK
start_node() { # name [args...]
  local n=$1; shift
  LOGMARK[$n]=$(wc -l <"$LOG/$n.log" 2>/dev/null || echo 0)
  rm -f "$WORK/run/$n/status"
  ip netns exec "$P-$n" "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/$n.log" 2>&1 &
  PID[$n]=$!
}

start_node_without_nft() { # name [args...]
  local n=$1; shift
  LOGMARK[$n]=$(wc -l <"$LOG/$n.log" 2>/dev/null || echo 0)
  rm -f "$WORK/run/$n/status"
  ip netns exec "$P-$n" env PATH="$SHADOW" "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/$n.log" 2>&1 &
  PID[$n]=$!
}

start_node_hangable() { # name [args...]
  local n=$1; shift
  LOGMARK[$n]=$(wc -l <"$LOG/$n.log" 2>/dev/null || echo 0)
  rm -f "$WORK/run/$n/status"
  ip netns exec "$P-$n" env PATH="$HANGBIN:$PATH" "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/$n.log" 2>&1 &
  PID[$n]=$!
}

# what this run of node $1 has logged
log_new() { tail -n +$((${LOGMARK[$1]:-0} + 1)) "$LOG/$1.log" 2>/dev/null | grep -q -- "$2"; }

routes_unchanged() { [ "$(ip -n "$P-$1" route show)" = "$(cat "$WORK/routes.$1.before")" ]; }
rules_unchanged() { [ "$(ip -n "$P-$1" -4 rule show)" = "$(cat "$WORK/rules.$1.before")" ]; }
no_link() { ! ip -n "$P-$1" link show "$2" >/dev/null 2>&1; }
table_empty() { [ -z "$(nsx "$1" ip -4 route show table $TABLE)" ]; }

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
  ok "after stopping $n its policy rules are as before" rules_unchanged "$n"
  ok "after stopping $n its routing table $TABLE is empty" table_empty "$n"
  ok "after stopping $n there is no status or state file" bash -c "! ls $WORK/run/$n/status $WORK/run/$n/state"
}

# a status file written by *this* process (a stale one from an earlier run of
# the node has another pid) that says the lighthouse session is up
lh_up() {
  local pid=${PID[$1]:-}
  [ -n "$pid" ] || return 1
  grep -q "^pid: $pid\$" "$WORK/run/$1/status" 2>/dev/null \
    && grep -q '^lighthouse: .* up' "$WORK/run/$1/status" 2>/dev/null
}
status_of() { nsx "$1" "$MESHD" status --dir "$WORK/nodes/$1" 2>/dev/null; }
peer_path() { status_of "$1" | awk -v p="$2" '$1 == p { print $3 }'; }
peer_addr() { case $1 in a) echo "$A_IP";; b) echo "$B_IP";; c) echo "$C_IP";; esac; }
# paths are made on demand: send something first, then look
direct_to() { ping_from "$1" "$(peer_addr "$2")" >/dev/null 2>&1; is_path "$1" "$2" direct; }
is_path() { [ "$(peer_path "$1" "$2")" = "$3" ]; }
status_has() { status_of "$1" | grep -q -- "$2"; }
has_route() { ip -n "$P-$1" route show | grep -q "$2"; }
in_table() { nsx "$1" ip -4 route show table $TABLE | grep -q -- "$2"; }
has_rule() { nsx "$1" ip -4 rule show | grep -q "^$2:"; }
has_ping() { ping_from "$1" "$2"; }
curl_ok() { [ "$(nsx "$1" curl -s --max-time 4 -o /dev/null -w '%{http_code}' "$2")" = 200 ]; }
nft_table_present() { nsx "$1" nft list table ip meshd; }
ipt_tagged() { nsx "$1" iptables -S 2>/dev/null | grep -q -- '--comment meshd'; nsx "$1" iptables -t nat -S 2>/dev/null | grep -q -- '--comment meshd'; }
ip_forward() { nsx "$1" cat /proc/sys/net/ipv4/ip_forward; }
c_ip_forward() { ip_forward c; }
route_dev() { nsx "$1" ip -4 route get "${@:2}" | head -1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }
exits_with() { # name rc seconds: the process exits within the time, with rc != 0 / == rc
  local pid=${PID[$1]} i
  for i in $(seq 1 "$3"); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  kill -0 "$pid" 2>/dev/null && return 1
  wait "$pid"; EXIT_RC=$?
  unset 'PID[$1]'
  return 0
}

A_SVC_PID=""
start_a_service() {
  ip netns exec "$P-a" python3 -m http.server 8081 --bind "$A_IP" --directory "$WORK/www" >"$LOG/a-web.log" 2>&1 &
  A_SVC_PID=$!
  EXTRA_PIDS+=($A_SVC_PID)
}
stop_a_service() { [ -n "$A_SVC_PID" ] && kill -TERM "$A_SVC_PID" 2>/dev/null; A_SVC_PID=""; }

# ---------------------------------------------------------------------------
# phase 1: a plain mesh, direct paths through two NATs, a subnet router
# ---------------------------------------------------------------------------
info "phase 1: mesh, hole punching, subnet route"
start_node c
start_node a
start_node b
for n in a b c; do eventually "$n is connected to the lighthouse (status written by this process)" 30 lh_up "$n"; done
eventually "mesh interface of a has its address" 10 bash -c "ip -n $P-a addr show mesh0 | grep -q 'inet $A_IP/24'"
eventually "A pings B over the mesh" 40 has_ping a "$B_IP"
eventually "B pings A over the mesh" 40 has_ping b "$A_IP"
eventually "meshd status on A shows B direct (hole punching through two NATs)" 40 direct_to a b
eventually "meshd status on B shows A direct" 40 direct_to b a
ok "status on A shows C" bash -c "ip netns exec $P-a '$MESHD' status --dir '$WORK/nodes/a' | grep -q '^  c '"
ok "the status file carries the pid and start time of the daemon" bash -c "grep -q '^pid: ${PID[a]}\$' $WORK/run/a/status && grep -q '^started: [0-9]' $WORK/run/a/status"

ok "C enabled IPv4 forwarding" test "$(c_ip_forward)" = 1
ok "C installed the nft table 'ip meshd'" nft_table_present c
ok "C's forward chain ends in an explicit, counted drop into the mesh interface" bash -c "ip netns exec $P-c nft list chain ip meshd forward | grep -q 'oifname \"mesh0\" counter packets [0-9]* bytes [0-9]* drop'"
eventually "A installed the subnet route 192.168.50.0/24 in meshd's table" 20 in_table a '192.168.50.0/24 dev mesh0'
ok "A's main routing table has no such route (meshd leaves the main table alone)" bash -c "! ip -n $P-a route show | grep -q '192.168.50.0/24'"
ok "A has the policy rule 'not fwmark -> table $TABLE' ..." has_rule a 31901
ok "... and no suppress rule without an exit route" bash -c "! ip netns exec $P-a ip -4 rule show | grep -q '^31900:'"
eventually "A pings 192.168.50.7 through C (subnet route)" 30 has_ping a "$LAN_HOST"
ok "A's own forwarding stays off (it is no router)" test "$(ip_forward a)" = 0
ok "B also got the subnet route" in_table b '192.168.50.0/24 dev mesh0'
ok "A's main table has no per-host route for the lighthouse" bash -c "! ip -n $P-a route show | grep -q '^$LH_IP'"

# B's certificate carries 203.0.113.0/28, which covers the lighthouse (but not the web target)
info "S1: a peer's route that covers the lighthouse"
eventually "A refuses the route 203.0.113.0/28 (it covers the lighthouse): shown in meshd status" 30 status_has a "skipped route 203.0.113.0/28: it contains"
ok "A has no route for 203.0.113.0/28 anywhere" bash -c "! ip -n $P-a route show table all | grep -q '203.0.113.0/28'"
ok "A still reaches the lighthouse and the web target the way it did" bash -c "[ \"\$(route_dev() { ip netns exec $P-a ip -4 route get \"\$@\" | head -1 | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'; }; route_dev $LH_IP)\" = a-n1 ]"
eventually "A's session with the lighthouse is still up" 20 lh_up a
ok "A and B are still direct" direct_to a b

if [ "${HOLD_AFTER_PHASE1:-0}" = 1 ]; then echo "holding after phase 1 (kill the script to continue)"; sleep 3600 & wait $!; fi

# ---------------------------------------------------------------------------
# phase 2: exit node
# ---------------------------------------------------------------------------
info "phase 2: exit node"
HAVE_V6=0
if nsx a ip -6 addr add 2001:db8:a::2/64 dev a-n1 2>/dev/null; then HAVE_V6=1; fi
stop_node a
start_node a --exit-node c
eventually "a is connected to the lighthouse (exit mode)" 30 lh_up a
eventually "A put a default route into meshd's table" 30 in_table a '^default dev mesh0'
ok "A has both policy rules: suppress main's defaults, and unmarked traffic to table $TABLE" bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^31900:.*suppress_prefixlength 0' && ip netns exec $P-a ip -4 rule show | grep -q '^31901:.*not.*fwmark 0xcabc\\|^31901:.*not.*fwmark 0x$(printf '%x' $TABLE)'"
ok "A's original default route is untouched" has_route a '^default via 10.1.0.1 dev a-n1'
ok "the main table has no 0/1 halves and no host route for the lighthouse" bash -c "! ip -n $P-a route show | grep -Eq '^(0.0.0.0/1|128.0.0.0/1|$LH_IP)'"
ok "unmarked traffic to the internet goes into the tunnel" test "$(route_dev a 8.8.8.8)" = mesh0
ok "meshd's own (marked) packets to the lighthouse take the normal path" test "$(route_dev a "$LH_IP" mark $TABLE)" = a-n1
ok "the LAN-side route of the main table still wins (A's own uplink subnet)" test "$(route_dev a 10.1.0.1)" = a-n1
eventually "with --exit-node c, A reaches the web target" 40 web_from a
eventually "the web target sees C's address as the source" 20 sees a 198.51.100.10
eventually "the lighthouse session survives the exit route (fresh status)" 20 lh_up a
eventually "A still pings C over the mesh" 20 has_ping a "$C_IP"
eventually "meshd status on A says the exit is active" 20 status_has a '^exit: ACTIVE'
# S4
eventually "S4: with the exit in use, A reaches B directly (hole punching still works)" 60 direct_to a b
eventually "S4: ... and reaches the exit node itself directly, not through the lighthouse" 60 direct_to a c
ok "S4: and the exit still works" sees a 198.51.100.10
if [ "$HAVE_V6" = 1 ]; then
  eventually "IPv6: meshd warned that IPv6 is not tunnelled (log)" 15 log_new a "IPv6 is NOT tunnelled"
  ok "IPv6: the warning is in meshd status" status_has a "^warning: IPv6 is NOT tunnelled"
else
  echo "SKIP: IPv6 warning (no IPv6 support in this sandbox)"
fi
S1_PEER_COUNT=$(status_of a | grep -c '^skipped route 203.0.113.0/28')
ok "S1: the route covering the lighthouse is still refused while the exit is in use" test "$S1_PEER_COUNT" = 1

info "B1: nothing initiated from outside the mesh gets in through C"
start_a_service
eventually "control: C reaches A's mesh-only service over the mesh" 20 curl_ok c "http://$A_IP:8081/"
eventually "control: A reaches the LAN service through C's subnet route" 20 curl_ok a "http://$LAN_HOST:8082/"
ip -n "$P-inet" route add 10.77.0.0/24 via 198.51.100.10
ip -n "$P-lan" route add 10.77.0.0/24 via 192.168.50.1
ok "setup: the WAN host routes the mesh network via C" bash -c "ip -n $P-inet route get $A_IP | grep -q 198.51.100.10"
ok "setup: the LAN host routes the mesh network via C" bash -c "ip -n $P-lan route get $A_IP | grep -q 192.168.50.1"
ok "B1: a host on C's WAN cannot reach A's mesh-only service" bash -c "! ip netns exec $P-inet curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
ok "B1: a host on C's LAN cannot reach it either" bash -c "! ip netns exec $P-lan curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
ok "B1: the WAN host cannot ping A's mesh address through C" bash -c "! ip netns exec $P-inet ping -c1 -W2 $A_IP"
ok "B1: the LAN host cannot ping A's mesh address through C" bash -c "! ip netns exec $P-lan ping -c1 -W2 $A_IP"
ok "B1: it was C's drop rule that dropped them (the counter moved)" bash -c "ip netns exec $P-c nft list chain ip meshd forward | grep -Eq 'oifname \"mesh0\" counter packets [1-9][0-9]* '"
ok "B1: A still reaches the web target on C's WAN (initiated from the mesh)" sees a 198.51.100.10
ok "B1: A still reaches the LAN service (initiated from the mesh)" curl_ok a "http://$LAN_HOST:8082/"
ok "B1: A still pings the LAN host" has_ping a "$LAN_HOST"
ok "B1: C reaches A's service: the node's own mesh address is not firewalled" curl_ok c "http://$A_IP:8081/"
ip -n "$P-inet" route del 10.77.0.0/24 via 198.51.100.10
ip -n "$P-lan" route del 10.77.0.0/24 via 192.168.50.1

info "B2: the uplink flaps while the exit is in use"
nsx a ip addr flush dev a-n1
sleep 2
ip -n "$P-a" addr add 10.1.0.2/24 dev a-n1
ip -n "$P-a" route add default via 10.1.0.1
eventually "B2: A reaches the web target through the exit again after the flap" 25 sees a 198.51.100.10
eventually "B2: A and C are direct again" 40 direct_to a c
eventually "B2: the lighthouse session is up" 20 lh_up a
info "meshd's rules are removed behind its back"
nsx a ip -4 rule del priority 31901
nsx a ip -4 rule del priority 31900
ok "with the rules gone, traffic leaves directly (as it must)" sees a 198.51.100.2
eventually "within a few refresh intervals meshd put its rules back: the exit works again" 25 sees a 198.51.100.10
nsx a ip -4 route flush table $TABLE
eventually "...and the same after its table was flushed" 25 sees a 198.51.100.10
stop_a_service

# ---------------------------------------------------------------------------
# phase 3: the exit node is unavailable
# ---------------------------------------------------------------------------
info "phase 3: exit node unavailable (fail open, then exit_strict)"
stop_node a
stop_node c
# C is enrolled but offline: its name resolves, so the exit route is in, and
# what A sends has nowhere to go. That is fail-closed, never a leak.
start_node a --exit-node c
eventually "a is connected to the lighthouse (exit node c is offline)" 30 lh_up a
ok "an exit node that is enrolled but offline: traffic is not leaked to the direct path" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/ | grep -q 198.51.100.2"
start_node c
eventually "c is connected again" 30 lh_up c
eventually "when C comes online the exit works, and the target sees C" 60 sees a 198.51.100.10
stop_node a

# an exit node that cannot be resolved at all (no such node): fail open, loudly
start_node a --exit-node ghost
eventually "a is connected to the lighthouse (exit node 'ghost' does not exist)" 30 lh_up a
eventually "S8: meshd status says the exit is NOT ACTIVE, traffic going out directly" 30 status_has a '^exit: NOT ACTIVE (traffic is going out directly)'
eventually "S8: meshd logged it" 10 log_new a "EXIT NODE NOT ACTIVE"
ok "S8: fail open: A still reaches the web target, directly (NAT1's address)" sees a 198.51.100.2
ok "S8: there is no default route in meshd's table" bash -c "! ip netns exec $P-a ip -4 route show table $TABLE | grep -q '^default'"
ok "S8: and no suppress rule" bash -c "! ip netns exec $P-a ip -4 rule show | grep -q '^31900:'"
stop_node a

# exit_strict: the same, but closed
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
grep -q '^exit_strict = true' "$WORK/nodes/a/config.toml" || fail "config.toml has exit_strict"
start_node a --exit-node ghost
eventually "a is connected to the lighthouse (strict, no exit node)" 30 lh_up a
eventually "S8: strict: meshd status says traffic is blocked" 30 status_has a '^exit: NOT ACTIVE (strict'
ok "S8: strict: a blackhole default route is in meshd's table" in_table a '^blackhole default'
ok "S8: strict: the web target is unreachable (blocked, not leaked)" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/"
ok "S8: strict: the lighthouse session still works (meshd's own packets are marked)" lh_up a
ok "S8: strict: the uplink's own subnet is still reachable (main's connected route wins)" has_ping a 10.1.0.1
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
sleep 1
ok "S8: strict: after kill -9 the blackhole is still there (fails closed, not open)" in_table a '^blackhole default'
ok "S8: strict: after kill -9 the web target is still unreachable" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/"
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
start_node a
eventually "a is connected after the restart (not strict)" 30 lh_up a
eventually "the next start removed the stale blackhole and rules" 20 log_new a "removed stale policy rules"
ok "after the restart the web target is reachable again, directly" sees a 198.51.100.2
stop_node a

# strict with a real exit node
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
start_node a --exit-node c
eventually "a is connected (strict, real exit node)" 30 lh_up a
eventually "S8: strict: the exit is ACTIVE with a real exit node" 40 status_has a '^exit: ACTIVE'
eventually "S8: strict: the web target sees C" 30 sees a 198.51.100.10
stop_node a
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
start_node a --exit-node c
eventually "a is connected again" 30 lh_up a
eventually "the exit is active again" 60 status_has a '^exit: ACTIVE'

[ "${STOP_AFTER:-}" = 3 ] && { echo "stopping after phase 3 (STOP_AFTER=3)"; exit 0; }   # for development

# ---------------------------------------------------------------------------
# phase 4: the iptables fallback when nft is not available
# ---------------------------------------------------------------------------
if [ "$HAVE_IPT" = 1 ]; then
  info "phase 4: iptables fallback on C (nft hidden from PATH)"
  stop_node a
  stop_node c
  ok "after stopping C no nft table 'ip meshd' remains" bash -c "! ip netns exec $P-c nft list table ip meshd"
  start_node_without_nft c
  eventually "c is connected to the lighthouse (no nft)" 30 lh_up c
  eventually "C tagged its iptables rules with the comment meshd" 20 ipt_tagged c
  ok "C did not create an nft table" bash -c "! ip netns exec $P-c nft list table ip meshd"
  ok "the FORWARD rules are at the top: accept from mesh0, accept replies, drop the rest into mesh0" bash -c "ip netns exec $P-c iptables -S FORWARD | sed -n '2,4p' | tr '\n' '|' | grep -q -- '-i mesh0 .*ACCEPT|.*-o mesh0 .*ESTABLISHED.*ACCEPT|.*-o mesh0 .*DROP|'"
  start_node a --exit-node c
  eventually "a is connected to the lighthouse (after C restarted)" 30 lh_up a
  eventually "exit through the iptables-masqueraded C: the target sees C" 60 sees a 198.51.100.10
  eventually "subnet route through the iptables-masqueraded C" 30 has_ping a "$LAN_HOST"
  start_a_service
  ip -n "$P-inet" route add 10.77.0.0/24 via 198.51.100.10
  ip -n "$P-lan" route add 10.77.0.0/24 via 192.168.50.1
  eventually "control (iptables): C reaches A's mesh-only service" 20 curl_ok c "http://$A_IP:8081/"
  ok "B1 (iptables): a host on C's WAN cannot reach A's mesh-only service" bash -c "! ip netns exec $P-inet curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
  ok "B1 (iptables): a host on C's LAN cannot reach it" bash -c "! ip netns exec $P-lan curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
  ok "B1 (iptables): the DROP rule counted them" bash -c "ip netns exec $P-c iptables -nvxL FORWARD | awk '/DROP/ && /meshd/ { n += \$1 } END { exit !(n > 0) }'"
  ok "B1 (iptables): A still reaches the web target through C" sees a 198.51.100.10
  ip -n "$P-inet" route del 10.77.0.0/24 via 198.51.100.10
  ip -n "$P-lan" route del 10.77.0.0/24 via 192.168.50.1
  stop_a_service
  stop_node a
  stop_node c
  ok "after stopping C no iptables rule tagged meshd remains" bash -c "! (ip netns exec $P-c iptables -S; ip netns exec $P-c iptables -t nat -S) 2>/dev/null | grep -q -- '--comment meshd'"
  start_node c
  start_node a
  eventually "c is connected again" 30 lh_up c
  eventually "a is connected again" 30 lh_up a
else
  echo "SKIP: phase 4 (iptables is not installed)"
  stop_node a
  start_node a
fi

# ---------------------------------------------------------------------------
# phase 5: relay only, and a NAT that cannot be punched
# ---------------------------------------------------------------------------
info "phase 5: relay_only"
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

info "phase 5b: B behind a NAT that picks random ports (hole punching cannot work)"
stop_node a
stop_node b
nsx nat2 nft flush table ip nat
nsx nat2 nft add rule ip nat postrouting oifname n2-i masquerade fully-random
nsx nat2 conntrack -F >/dev/null 2>&1
start_node a
start_node b
eventually "a is connected (hard NAT)" 30 lh_up a
eventually "b is connected (hard NAT)" 30 lh_up b
eventually "hard NAT: A pings B anyway (automatic relay fallback)" 60 has_ping a "$B_IP"
eventually "hard NAT: meshd status on A shows B relayed" 40 is_path a b relayed
sleep 20
ok "hard NAT: B is still relayed after 20 s (no punch was possible)" is_path a b relayed
ok "hard NAT: and the path keeps working" has_ping b "$A_IP"
stop_node a
stop_node b
nsx nat2 nft flush table ip nat
nsx nat2 nft add rule ip nat postrouting oifname n2-i masquerade
nsx nat2 conntrack -F >/dev/null 2>&1
start_node a
start_node b
eventually "a is connected again" 30 lh_up a
eventually "b is connected again" 30 lh_up b
eventually "with the normal NAT back, A and B are direct again" 60 direct_to a b

# ---------------------------------------------------------------------------
# phase 6: crashes, kills and other things that go wrong
# ---------------------------------------------------------------------------
info "phase 6: kill -9 of an exit client"
stop_node a
start_node a --exit-node c
eventually "a is connected (exit, to be killed)" 30 lh_up a
eventually "the exit is active before the kill" 40 status_has a '^exit: ACTIVE'
ok "setup: traffic goes through C" sees a 198.51.100.10
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
sleep 1
ok "kill -9 left the policy rules behind (they cannot be removed by a dead process)" has_rule a 31901
ok "kill -9: the interface and so the routes in meshd's table are gone" bash -c "table_empty() { [ -z \"\$(ip netns exec $P-a ip -4 route show table $TABLE)\" ]; }; table_empty"
eventually "kill -9: connectivity to the web target recovers by itself, on the normal path (no restart)" 10 sees a 198.51.100.2
ok "kill -9: the state file of the dead run is there" test -s "$WORK/run/a/state"
start_node a --exit-node c
eventually "the next start finds and removes the stale rules" 20 log_new a "removed stale policy rules"
eventually "... and logs that it restored from the state file" 5 log_new a "ended without cleaning up"
eventually "a is connected after the restart" 30 lh_up a
eventually "the exit works again after the restart" 40 sees a 198.51.100.10
stop_node a
start_node a
eventually "a is connected again (plain)" 30 lh_up a

info "B3: kill -9 of a router"
stop_node c
ok "C starts from ip_forward=0" test "$(c_ip_forward)" = 0
start_node c
eventually "c is connected" 30 lh_up c
ok "while running C has forwarding on" test "$(c_ip_forward)" = 1
ok "the state file records the original value" grep -q 'forwarding_orig = "0"' "$WORK/run/c/state"
kill -KILL "${PID[c]}"; wait "${PID[c]}" 2>/dev/null; unset 'PID[c]'
sleep 1
ok "after kill -9 ip_forward is still 1 (documented leftover)" test "$(c_ip_forward)" = 1
ok "after kill -9 the nft table is still there" nft_table_present c
start_node c
eventually "c is up again" 30 lh_up c
ok "the restart said it restored from the dead run's state file" log_new c "restored ip_forward to 0"
stop_node c
ok "B3: after a clean stop ip_forward is 0 again (the original), not 1" test "$(c_ip_forward)" = 0
info "ip_forward already 1 before meshd starts stays 1"
nsx c sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
start_node c
eventually "c is connected (forwarding was already on)" 30 lh_up c
ok "the state file does not claim the value" bash -c "! grep -q forwarding_orig $WORK/run/c/state"
stop_node c
ok "ip_forward is still 1 after the stop (meshd did not enable it)" test "$(c_ip_forward)" = 1
nsx c sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
start_node c
eventually "c is connected again" 30 lh_up c

info "a second meshd with the same runtime directory is refused"
ip netns exec "$P-a" "$MESHD" up --dir "$WORK/nodes/a" >"$LOG/a-second.log" 2>&1
rc=$?
ok "the second 'meshd up' exits with an error" test "$rc" -ne 0
ok "... and says that another meshd is running" grep -q "already running" "$LOG/a-second.log"
ok "the first one did not lose its rules and interface" bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^31901:' && ip -n $P-a link show mesh0 >/dev/null"
ok "the first one is still connected" lh_up a
ok "the first one has not logged any cleanup" bash -c "! tail -n +$((${LOGMARK[a]} + 1)) $LOG/a.log | grep -q 'removed stale'"

info "S5: the interface disappears under a running node"
ok "setup: C has its nft table" nft_table_present c
ip -n "$P-c" link del mesh0
exits_with c 1 15; ok "S5: the daemon ends by itself within 15 s" test $? -eq 0
ok "S5: with a non-zero exit status ($EXIT_RC)" test "${EXIT_RC:-0}" -ne 0
ok "S5: it did not spin: the log has only a few read errors" bash -c "[ \$(tail -n +$((${LOGMARK[c]} + 1)) $LOG/c.log | grep -c 'device read failed') -le 3 ]"
ok "S5: it cleaned up (no nft table)" bash -c "! ip netns exec $P-c nft list table ip meshd"
ok "S5: ip_forward is back to 0" test "$(c_ip_forward)" = 0
ok "S5: no state or status file is left" bash -c "! ls $WORK/run/c/state $WORK/run/c/status"
ok "S5: the log says why it stopped" log_new c "fatal"
start_node c
eventually "c is back after the fatal error (as a service manager would restart it)" 30 lh_up c

info "S7: another firewall with a drop policy on the forward hook"
nsx c nft -f - <<'NFT'
table inet otherfw {
  chain forward { type filter hook forward priority 0; policy drop; }
}
NFT
eventually "S7: C warns in meshd status (within a refresh)" 20 status_has c '^warning: another firewall drops forwarded packets'
ok "S7: ... and in the log, pointing at INSTALL.md" log_new c "INSTALL.md"
ok "S7: and indeed A cannot reach the LAN through C now" bash -c "! ip netns exec $P-a ping -c1 -W2 $LAN_HOST"
ok "S7: meshd did not touch the other table" bash -c "ip netns exec $P-c nft list table inet otherfw | grep -q 'policy drop'"
nsx c nft delete table inet otherfw
eventually "S7: the warning goes away once the other firewall does" 20 bash -c "! ip netns exec $P-c '$MESHD' status --dir '$WORK/nodes/c' | grep -q '^warning: another firewall'"
eventually "S7: A reaches the LAN through C again" 20 has_ping a "$LAN_HOST"

info "a second signal forces an immediate exit"
stop_node b
start_node_hangable b
eventually "b is connected (hangable)" 30 lh_up b
touch "$WORK/hang"
kill -TERM "${PID[b]}"
sleep 2
ok "the first SIGTERM does not end a node that is stuck in its cleanup" kill -0 "${PID[b]}"
T0=$SECONDS
kill -TERM "${PID[b]}"
exits_with b 1 12; ok "the second SIGTERM ends it within 12 s" test $? -eq 0
ok "... in $((SECONDS - T0)) s, with status 143" test "${EXIT_RC:-0}" -eq 143
rm -f "$WORK/hang"
ok "after the forced exit the interface is gone" no_link b mesh0
ok "the forced exit kept the state file for the next start" test -s "$WORK/run/b/state"
start_node b
eventually "b is connected after a forced exit" 30 lh_up b
eventually "A and B are direct again" 60 direct_to a b
stop_node b
start_node b
eventually "b is connected again" 30 lh_up b

# ---------------------------------------------------------------------------
# phase 7: revocation
# ---------------------------------------------------------------------------
info "phase 7: revocation"
stop_node a
stop_node b
start_node a
start_node b
eventually "a is connected again" 30 lh_up a
eventually "b is connected again" 30 lh_up b
eventually "A pings B again" 40 has_ping a "$B_IP"
eventually "A and B are direct again" 40 direct_to a b
"$MESHD" revoke b --dir "$WORK/lh" >"$LOG/revoke.log" 2>&1
ok "revoke b succeeded" test $? -eq 0
eventually_fails "after revoking B, A can no longer ping B" 45 has_ping a "$B_IP"
ok "A can still ping C" has_ping a "$C_IP"
ok "A still reaches the LAN through C" has_ping a "$LAN_HOST"

# ---------------------------------------------------------------------------
# phase 8: shutdown leaves nothing behind
# ---------------------------------------------------------------------------
info "phase 8: shutdown"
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
