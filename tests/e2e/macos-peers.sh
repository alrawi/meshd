#!/usr/bin/env bash
# Round trips through `meshd up` on a real macOS. Run as root:
#
#     cargo build --examples && cargo build && sudo tests/e2e/macos-peers.sh
#
# The real `meshd up` and a real lighthouse run on this machine. The other
# computers are tests/macos/player.rs: the engine with a virtual device, which
# answers ping, DNS and TCP from user space and can send its own. Everything
# meets on the address of the default interface, so meshd's socket is bound to
# it (IP_BOUND_IF) as in real use, and every packet asserted here went through
# the utun. Behind a played exit node or subnet router any address answers;
# where meshd is the exit node or router, the answer comes from the real
# internet through pf's NAT.
#
# Prints PASS/FAIL per assertion, exits non-zero if any failed, and puts the
# machine back. KEEP=1 keeps the work directory. STOP_AFTER=<part> ends early.
#
# The script also runs on Linux (a trial without a Mac, in a network namespace
# with a default route).

# No pipefail: see macos-smoke.sh.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
PLAYER=${PLAYER:-$(dirname "$MESHD")/examples/player}
PORT=${PORT:-41830}
TCPPORT=$((PORT + 1))
ECHOPORT=$((PORT + 2))
OS=$(uname -s)

if [ "$(id -u)" != 0 ]; then echo "run as root (sudo)" >&2; exit 2; fi
if [ ! -x "$MESHD" ] || [ ! -x "$PLAYER" ]; then
  echo "need $MESHD and $PLAYER (cargo build && cargo build --example player)" >&2; exit 2
fi

# ---- what differs between the two systems -----------------------------------
if [ "$OS" = Darwin ]; then
  DEFAULT_IF=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2 }')
  IP=$(ipconfig getifaddr "$DEFAULT_IF" 2>/dev/null)
  ping1() { ping -c1 -t2 "$@"; }
  route_iface() { route -n get "$1" 2>/dev/null | awk '/interface:/ { print $2 }'; }
  flush_names() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null; }
  links() { ifconfig -l; }
  add_address() { ifconfig "$DEFAULT_IF" alias "$1" 255.255.255.255; }
  del_address() { ifconfig "$DEFAULT_IF" -alias "$1"; }
else
  DEFAULT_IF=$(ip -4 route show default | awk '{ print $5; exit }')
  IP=$(ip -4 -o addr show dev "$DEFAULT_IF" | awk '{ sub("/.*", "", $4); print $4; exit }')
  ping1() { ping -c1 -W2 "$@"; }
  route_iface() { ip -4 route get "$1" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }
  flush_names() { :; }
  links() { ip -o link | awk -F': ' '{ print $2 }'; }
  add_address() { ip addr add "$1/32" dev "$DEFAULT_IF"; }
  del_address() { ip addr del "$1/32" dev "$DEFAULT_IF"; }
fi
if [ -z "$IP" ]; then echo "no address on a default interface" >&2; exit 2; fi
# The lighthouse has an address of its own on this machine: meshd takes no
# computer's endpoint on the lighthouse's address.
LHIP=${LHIP:-198.18.77.1}

if [ "$OS" = Darwin ]; then
  PF_TEST=com.apple/meshd-test
  PF_TOKEN=""
  pf_load() { # rules
    echo "$1" | pfctl -a "$PF_TEST" -f - >/dev/null 2>&1 || return 1
    [ -n "$PF_TOKEN" ] || PF_TOKEN=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p')
  }
  unfilter() {
    pfctl -a "$PF_TEST" -F all >/dev/null 2>&1
    [ -n "$PF_TOKEN" ] && pfctl -X "$PF_TOKEN" >/dev/null 2>&1
    PF_TOKEN=""
    dnctl -q flush 2>/dev/null
  }
  # no UDP to or from this port
  block_udp_port() {
    pf_load "block drop quick proto udp from any to any port = $1"
  }
  # this share (0.05) of the datagrams to and from this port is lost
  lose_udp_port() { # port share
    dnctl pipe 1 config plr "$2" &&
      pf_load "dummynet in quick proto udp from any to any port = $1 pipe 1"
  }
else
  nft_load() { nft -f - <<NFT
table ip meshd-test {
  chain input { type filter hook input priority -10; policy accept; $1; }
}
NFT
  }
  unfilter() { nft delete table ip meshd-test 2>/dev/null; }
  block_udp_port() { nft_load "udp dport $1 drop; udp sport $1 drop"; }
  lose_udp_port() {
    local n; n=$(awk -v s="$2" 'BEGIN { printf "%d", s * 1000 }')
    nft_load "udp dport $1 numgen random mod 1000 < $n drop; udp sport $1 numgen random mod 1000 < $n drop"
  }
fi

WORK=$(mktemp -d /tmp/meshd-peers.XXXXXX)
PASSES=0
FAILS=0
LH_PID=""
UP_PID=""
ECHO_PID=""
WATCHDOG=""
CAPTURES=""
PLAYER_PIDS=()
PLAYERS=()
BASE_ROUTES=""
PREV_FWD=""

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
info() { echo "---- $*"; }
eventually() { # desc seconds cmd...
  local d=$1 t=$2; shift 2
  local start=$SECONDS
  while ((SECONDS <= start + t)); do
    if "$@" >/dev/null 2>&1; then pass "$d ($((SECONDS - start)) s)"; return 0; fi
    sleep 0.5
  done
  fail "$d (gave up after ${t}s)"; return 1
}
stop_after() { [ "${STOP_AFTER:-}" != "$1" ] || { echo "stopping after $1"; finish; }; }

dump() {
  echo
  echo "================ diagnostics ================"
  local f
  for f in "$WORK"/*.log; do [ -f "$f" ] && { echo "----- $f"; tail -n 40 "$f"; }; done
  echo "----- status"; cat "$WORK/run/status" 2>&1
  if [ "$OS" = Darwin ]; then
    echo "----- routes"; netstat -rn -f inet 2>&1 | head -40
    echo "----- pf"; pfctl -a com.apple/meshd -s nat 2>&1; pfctl -a com.apple/meshd -s rules 2>&1
  else
    echo "----- routes"; ip route show table all 2>&1 | head -40
  fi
}

finish() {
  if ((FAILS > 0)); then dump; fi
  echo
  echo "$PASSES passed, $FAILS failed"
  ((FAILS == 0)) && exit 0
  exit 1
}

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  [ -n "$UP_PID" ] && kill -TERM "$UP_PID" 2>/dev/null
  [ -n "$LH_PID" ] && kill -TERM "$LH_PID" 2>/dev/null
  [ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null
  [ ${#PLAYER_PIDS[@]} -gt 0 ] && kill "${PLAYER_PIDS[@]}" 2>/dev/null
  [ -n "$CAPTURES" ] && kill $CAPTURES 2>/dev/null
  disarm_watchdog
  if [ -n "$UP_PID" ]; then
    for _ in $(seq 1 30); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 1; done
    kill -KILL "$UP_PID" 2>/dev/null
  fi
  if grep -q '# meshd-peers$' /etc/hosts; then
    cp /etc/hosts "$WORK/hosts.now"
    grep -v '# meshd-peers$' "$WORK/hosts.now" >/etc/hosts
  fi
  del_address "$LHIP" 2>/dev/null
  unfilter
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# while an exit node is on, this machine is cut off from the internet
arm_watchdog() { # seconds
  ( sleep "$1" || exit 0
    echo "WATCHDOG: taking meshd out" >>"$WORK/watchdog.log"
    pkill -KILL -f "$MESHD up --dir $WORK/nodes/mac"
    if [ "$OS" = Darwin ]; then
      route -n delete -net 0.0.0.0/1; route -n delete -net 128.0.0.0/1
      route -n delete -ifscope "$DEFAULT_IF" -net default
    fi ) >/dev/null 2>&1 &
  WATCHDOG=$!
}
disarm_watchdog() {
  [ -n "$WATCHDOG" ] || return 0
  pkill -P "$WATCHDOG" 2>/dev/null; kill "$WATCHDOG" 2>/dev/null; wait "$WATCHDOG" 2>/dev/null
  WATCHDOG=""
  if [ -s "$WORK/watchdog.log" ]; then fail "the watchdog had to step in"; : >"$WORK/watchdog.log"; fi
}

# ---- lighthouse, computers --------------------------------------------------
"$MESHD" lighthouse init --dir "$WORK/lh" --network 10.77.0.0/24 --endpoint "$LHIP:$PORT" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
if [ -z "$JOIN" ]; then cat "$WORK/init.out"; fail "lighthouse init printed a join string"; finish; fi

start_lighthouse() {
  "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LHIP:$PORT" --listen-tcp "$LHIP:$TCPPORT" >>"$WORK/lighthouse.log" 2>&1 &
  LH_PID=$!
  eventually "the lighthouse is listening" 10 grep -q "listening on" "$WORK/lighthouse.log"
}

ADDR=""
mesh_ip() { "$MESHD" list --dir "$WORK/lh" | awk -v n="$1" '$1 == n' | grep -o '10\.77\.0\.[0-9]*' | head -1; }
enroll() { # name approve-args...
  local name=$1; shift
  "$MESHD" join "$JOIN" --name "$name" --dir "$WORK/nodes/$name" --poll-ms 300 >"$WORK/join-$name.log" 2>&1 &
  local pid=$! code=""
  for _ in $(seq 1 100); do
    code=$("$MESHD" pending --dir "$WORK/lh" | awk -v n="$name" '$1 == n { print $3 }')
    [ -n "$code" ] && break
    sleep 0.2
  done
  "$MESHD" approve "$name" --code "$code" --dir "$WORK/lh" "$@" >"$WORK/approve-$name.log" 2>&1
  if ! wait "$pid"; then cat "$WORK/join-$name.log" "$WORK/approve-$name.log"; fail "$name enrolled"; finish; fi
}
configure() { # name line...: put settings at the top of a config.toml
  local f="$WORK/nodes/$1/config.toml" line; shift
  for line in "$@"; do
    { echo "$line"; grep -v "^${line%% *} *=" "$f"; } >"$f.new"
    mv "$f.new" "$f"
  done
}

start_player() { # name
  "$PLAYER" "$WORK/nodes/$1" "$IP" >>"$WORK/player-$1.log" 2>&1 &
  PLAYER_PIDS+=($!)
  PLAYERS+=("$1")
}
stop_player() { # name
  local i
  for i in "${!PLAYERS[@]}"; do
    if [ "${PLAYERS[$i]}" = "$1" ]; then
      kill "${PLAYER_PIDS[$i]}" 2>/dev/null; wait "${PLAYER_PIDS[$i]}" 2>/dev/null
      unset "PLAYERS[$i]" "PLAYER_PIDS[$i]"
    fi
  done
}
# what a played computer sends by itself
probes() { # name line...
  local f="$WORK/nodes/$1/probes"; shift
  : >"$f"
  local l
  for l in "$@"; do echo "$l" >>"$f"; done
}
forget() { : >"$WORK/player-$1.log"; }
heard() { grep -q -- "$2" "$WORK/player-$1.log"; }

start_up() { # [args...]
  rm -f "$WORK/run/status"
  : >"$WORK/up.log"
  "$MESHD" up --dir "$WORK/nodes/mac" "$@" >>"$WORK/up.log" 2>&1 &
  UP_PID=$!
}
stop_up() {
  [ -n "$UP_PID" ] || return 0
  kill -TERM "$UP_PID"
  for _ in $(seq 1 30); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$UP_PID" 2>/dev/null; then
    kill -KILL "$UP_PID"; fail "meshd up exits within 30 s of SIGTERM"
  fi
  wait "$UP_PID" 2>/dev/null
  UP_PID=""
}
kill_up() { kill -KILL "$UP_PID"; wait "$UP_PID" 2>/dev/null; UP_PID=""; }
is_up() { grep -q " is up as " "$WORK/up.log"; }
status() { "$MESHD" status --dir "$WORK/nodes/mac" 2>/dev/null; }
status_has() { status | grep -q -- "$1"; }
lighthouse_up() {
  grep -q "^pid: $UP_PID\$" "$WORK/run/status" 2>/dev/null && grep -q '^lighthouse: .* up' "$WORK/run/status"
}
peer_path() { status | awk -v p="$1" '$1 == p { print $3 }'; }
path_is() { [ "$(peer_path "$1")" = "$2" ]; }

# TCP to ADDR PORT: one line out, the echo back (the player says who it is and
# which source it saw)
tcp_echo() { # addr port
  python3 -I -c '
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)
s.settimeout(3)
s.sendall(b"hello\n")
got = b""
while not got.endswith(b"hello\n"):
    d = s.recv(2000)
    if not d:
        sys.exit(1)
    got += d
print(got.decode().strip())
' "$@"
}
echo_from() { # addr port name source
  [ "$(tcp_echo "$1" "$2")" = "$3 saw $4: hello" ]
}
dns_to() { # server: one query for example.com, any answer
  python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect((sys.argv[1], 53))
s.send(b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01")
a = s.recv(2000)
sys.exit(0 if a[:2] == b"\x12\x34" and a[6:8] != b"\0\0" else 1)
' "$1"
}

if ! add_address "$LHIP"; then fail "an address for the lighthouse"; finish; fi
start_lighthouse
info "enrolling"
enroll mac --exit --routes 1.1.1.0/24
enroll peer
enroll far
enroll gw --exit
enroll router --routes 10.99.0.0/24
enroll client
for n in mac peer far gw router client; do
  configure "$n" "lighthouse_tcp = \"$LHIP:$TCPPORT\""
done
configure mac "listen_port = $((PORT + 3))"
configure far 'relay_only = true'
configure client 'exit_node = "mac"'
MAC=$(mesh_ip mac); PEER=$(mesh_ip peer); FAR=$(mesh_ip far); GW=$(mesh_ip gw)
echo "this machine: $IP on $DEFAULT_IF, lighthouse $LHIP; mac=$MAC peer=$PEER far=$FAR gw=$GW"
ok "every computer has a mesh address" test -n "$MAC" -a -n "$PEER" -a -n "$FAR" -a -n "$GW"
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/nodes/mac/config.toml"
cp "$WORK/nodes/mac/config.toml" "$WORK/config.toml.mac"

# a TCP server on this machine, for what comes in from the mesh
python3 -I -c '
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen(16)
while True:
    c, a = s.accept()
    c.close()
' "$ECHOPORT" &
ECHO_PID=$!

if [ "$OS" = Darwin ] && ! pfctl -s nat 2>/dev/null | grep -q 'nat-anchor "com.apple/\*"'; then
  pfctl -f /etc/pf.conf >/dev/null 2>&1
fi

for n in peer far gw router client; do start_player "$n"; done

# ---- peers, direct and relayed ----------------------------------------------
info "a peer round trip: ping and TCP, direct and relayed"
start_up
eventually "meshd up is up" 20 is_up
eventually "the lighthouse session is up, the socket bound to $DEFAULT_IF" 30 lighthouse_up
IF=$(route_iface "$PEER")
echo "mesh interface: $IF"
ok "the peer is routed into the tunnel" test "$IF" != "$DEFAULT_IF"
eventually "ping of a peer is answered" 30 ping1 "$PEER"
eventually "... over a direct path" 30 path_is peer direct
ok "TCP to the peer and the answer back" echo_from "$PEER" 7777 peer "$MAC"
eventually "ping of a relay_only peer is answered" 30 ping1 "$FAR"
eventually "... through the lighthouse" 10 path_is far relayed
ok "TCP to the relayed peer and the answer back" echo_from "$FAR" 7777 far "$MAC"
probes peer "ping $MAC" "syn $MAC $ECHOPORT"
eventually "a peer's ping to this machine is answered" 20 heard peer "reply ping $MAC"
eventually "a peer's TCP connection to a server on this machine is accepted" 20 heard peer "reply syn $MAC $ECHOPORT"
probes peer
probes far "ping $MAC"
eventually "a relayed peer's ping to this machine is answered" 20 heard far "reply ping $MAC"
probes far

info "names"
eventually "ping of peer.mesh is answered" 20 ping1 peer.mesh
ok "/etc/hosts names the peer" grep -q "^$PEER.peer\.mesh$" /etc/hosts

# ---- a subnet route, there and back -----------------------------------------
info "a subnet route through a played router"
eventually "a host behind the router answers ping" 30 ping1 10.99.0.7
ok "... through the mesh interface" test "$(route_iface 10.99.0.7)" = "$IF"
ok "TCP to it and the answer back" echo_from 10.99.0.7 80 router "$MAC"
ok "DNS to it and the answer back" dns_to 10.99.0.53
ok "the router saw this machine's mesh address" heard router "served ping from $MAC to 10.99.0.7"

# ---- this machine as a subnet router ----------------------------------------
info "this machine as a subnet router: a played computer reaches 1.1.1.1 through it"
ok "(control) this machine reaches 1.1.1.1 itself" dns_to 1.1.1.1
# what was on the wire and in the tunnel, shown if the DNS answer does not come
watch_dns() { # server
  tcpdump -l -v -nn -i "$DEFAULT_IF" "udp and host $1" >"$WORK/dns-up" 2>/dev/null &
  CAPTURES=$!
  tcpdump -l -v -nn -i "$IF" "udp and host $1" >"$WORK/dns-tun" 2>/dev/null &
  CAPTURES="$CAPTURES $!"
}
unwatch_dns() { # player
  kill $CAPTURES 2>/dev/null; wait $CAPTURES 2>/dev/null; CAPTURES=""
  if ! heard "$1" "reply dns"; then
    echo "-- on $DEFAULT_IF"; head -20 "$WORK/dns-up"
    echo "-- on $IF"; head -20 "$WORK/dns-tun"
  fi
}
watch_dns 1.1.1.1
probes peer "dns 1.1.1.1" "syn 1.1.1.1 443"
eventually "DNS through this router: the answer comes back (pf NAT)" 30 heard peer "reply dns 1.1.1.1"
eventually "TCP through this router: the SYN is answered" 30 heard peer "reply syn 1.1.1.1 443"
probes peer
unwatch_dns peer

# ---- this machine as an exit node -------------------------------------------
info "this machine as an exit node: a played client reaches 8.8.8.8 through it"
ok "(control) this machine reaches 8.8.8.8 itself" dns_to 8.8.8.8
watch_dns 8.8.8.8
probes client "dns 8.8.8.8" "syn 8.8.8.8 443"
eventually "DNS through this exit node: the answer comes back (pf NAT)" 30 heard client "reply dns 8.8.8.8"
eventually "TCP through this exit node: the SYN is answered" 30 heard client "reply syn 8.8.8.8 443"
probes client
unwatch_dns client
stop_up
stop_after forward

# ---- a played exit node, there and back -------------------------------------
info "a played exit node"
exit_on() { status_has '^exit: ACTIVE'; }
arm_watchdog 120
start_up --exit-node gw
if eventually "the exit becomes active" 45 exit_on; then
  IF=$(route_iface 203.0.113.9)
  ok "an address out there leads into the tunnel" test "$IF" != "$DEFAULT_IF"
  CAPTURES=""
  tcpdump -l -nn -i "$DEFAULT_IF" "net 203.0.113.0/24" >"$WORK/cap-exit" 2>"$WORK/cap-exit.err" &
  CAPTURES=$!
  sleep 1
  eventually "ping through the exit node is answered" 20 ping1 203.0.113.9
  ok "TCP through the exit node and the answer back" echo_from 203.0.113.9 80 gw "$MAC"
  ok "DNS through the exit node and the answer back" dns_to 203.0.113.53
  ok "a real internet address goes through it too" echo_from 1.0.0.1 80 gw "$MAC"
  ok "the exit node saw this machine's mesh address" heard gw "served ping from $MAC to 203.0.113.9"
  eventually "peers are still reached with the exit on" 20 ping1 "$PEER"
  ok "... and the relayed one" ping1 "$FAR"
  sleep 1; kill $CAPTURES 2>/dev/null; wait $CAPTURES 2>/dev/null; CAPTURES=""
  ok "nothing of it left through $DEFAULT_IF" bash -c "! grep -q ' IP ' '$WORK/cap-exit'"

  info "a restart and kill -9 with the exit on"
  stop_up
  start_up --exit-node gw
  eventually "after a restart the exit works again" 45 echo_from 203.0.113.9 80 gw "$MAC"
  kill_up
  start_up --exit-node gw
  eventually "after kill -9 and a start the exit works again" 45 echo_from 203.0.113.9 80 gw "$MAC"
  eventually "... and meshd says ACTIVE" 20 exit_on
fi
stop_up
disarm_watchdog
ok "after the stop an address out there is not in the tunnel" test "$(route_iface 203.0.113.9)" = "$DEFAULT_IF"
ok "... and this machine reaches the internet again" dns_to 8.8.8.8
stop_after exit

# ---- restart and kill -9 with traffic ---------------------------------------
info "restart and kill -9 while a peer sends"
start_up
eventually "ping of the peer after a start" 30 ping1 "$PEER"
probes peer "ping $MAC"
eventually "the peer's pings are answered" 20 heard peer "reply ping $MAC"
for how in "a restart" "kill -9"; do
  if [ "$how" = "kill -9" ]; then kill_up; else stop_up; fi
  start_up
  eventually "meshd up is up after $how" 20 is_up
  forget peer
  eventually "a peer that was sending reaches this machine within 10 s of $how" 10 heard peer "reply ping $MAC"
  eventually "... and this machine reaches it" 10 ping1 "$PEER"
done
probes peer

# ---- the lighthouse restarts --------------------------------------------------
info "the lighthouse goes away and comes back"
kill -TERM "$LH_PID"; wait "$LH_PID" 2>/dev/null; LH_PID=""
sleep 2
ok "with the lighthouse gone the direct peer is still reached" ping1 "$PEER"
start_lighthouse
eventually "the relayed peer is reached again" 60 ping1 "$FAR"

stop_up
ok "no leftover route to the subnet" test "$(route_iface 10.99.0.7)" = "$DEFAULT_IF"
stop_after restart

# ---- UDP blocked: the TCP fallback ------------------------------------------
info "UDP to the lighthouse is blocked: TCP, and back to UDP"
start_up --tcp-fallback-secs 3 --tcp-reprobe-secs 3 --tcp-reprobe-cap-secs 3
eventually "the lighthouse session is up over UDP" 30 status_has '^lighthouse: .* up (udp)'
eventually "the relayed peer is reached" 30 ping1 "$FAR"
if block_udp_port "$PORT"; then
  eventually "with UDP blocked the session is up over TCP" 60 status_has '^lighthouse: .* up (tcp)'
  eventually "a relayed peer is reached over TCP" 90 ping1 "$FAR"
  ok "TCP to it and the answer back" echo_from "$FAR" 7777 far "$MAC"
  unfilter
  eventually "with the block gone meshd goes back to UDP" 60 status_has '^lighthouse: .* up (udp)'
  eventually "... and the relayed peer is reached" 60 ping1 "$FAR"
else
  fail "UDP cannot be blocked here"
fi
stop_up
stop_after tcp

# ---- repair -----------------------------------------------------------------
info "repair: the line to a peer loses packets"
configure mac 'repair = "on"'
start_up
eventually "the peer is reached directly" 30 ping1 "$PEER"
eventually "... over a direct path" 30 path_is peer direct
# the peer sends plenty to this machine: what is lost on the way is repaired
if lose_udp_port "$((PORT + 3))" 0.03; then
  probes peer "load $MAC 9"
  restored() { status | grep -Eq 'packets lost on the way, ([5-9][0-9]|100)% of them restored'; }
  eventually "most of what is lost on the way is restored (repair)" 60 restored
  status | grep -A1 '^  peer'
  probes peer
  unfilter
else
  fail "no loss can be made here"
fi
stop_up
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
stop_after repair

# ---- stealth ----------------------------------------------------------------
info "stealth: this machine rests, and a peer still reaches it"
configure mac 'stealth = true' 'stealth_ladder = [2, 4]' 'stealth_min_gap = 2' 'stealth_quiet_after = 3'
resting() { status_has '^stealth: resting'; }
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
if eventually "this machine goes to rest" 120 resting; then
  status | grep '^stealth:'
  probes peer "ping $MAC"
  forget peer
  eventually "a peer reaches the resting machine" 40 heard peer "reply ping $MAC"
  probes peer
  eventually "it rests again" 120 resting
  eventually "and what it sends itself wakes it" 30 ping1 "$PEER"
fi
stop_up
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
stop_after stealth

# ---- rotation and revocation ------------------------------------------------
info "the mesh secret is rotated while a peer sends"
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
eventually "... and the relayed one" 30 ping1 "$FAR"
probes peer "ping $MAC"
ok "rotate-secret" "$MESHD" lighthouse rotate-secret --grace 15s --force --dir "$WORK/lh"
eventually "this machine has the new secret" 30 status_has '^mesh secret: epoch 2'
sleep 17
forget peer
eventually "after the grace the peer still reaches this machine" 15 heard peer "reply ping $MAC"
ok "... and this machine the peer" ping1 "$PEER"
ok "... and the relayed one" ping1 "$FAR"
SECRETS="$WORK/nodes/mac/secrets/mesh.secrets"
ok "the old secret is gone from this machine's file" bash -c "grep -q '^current' '$SECRETS' && ! grep -q '^previous' '$SECRETS'"
stop_up
start_up
eventually "after a restart the peers are still reached (the new secret was kept)" 30 ping1 "$PEER"
probes peer

info "a peer is revoked"
ok "revoke" "$MESHD" revoke far --dir "$WORK/lh"
cut_off() { ! ping1 "$FAR"; }
eventually "the revoked peer is no longer reached" 30 cut_off
sleep 3
ok "... and stays so" cut_off
ok "the others are" ping1 "$PEER"
stop_up
stop_after revoke
finish
