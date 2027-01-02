#!/usr/bin/env bash
# macOS smoke test of `meshd up`. Run as root (it creates a utun interface):
#
#     cargo build && sudo tests/e2e/macos-smoke.sh
#
# One machine, no NAT: a lighthouse bound to the machine's primary interface
# address (not loopback: meshd's socket is pinned to the default interface with
# IP_BOUND_IF, so reaching the lighthouse proves that binding works), one node
# enrolled through the real CLI (join, pending, approve --code) with a subnet
# route in its certificate, so the node is a router and the forwarding and
# `pf` code runs too. There is no second machine, so there is no peer-to-peer
# traffic and no real exit node here; the exit client is tried with an exit node
# that is a second meshd on the same machine (see below).
#
# Asserts: the utun interface carries the mesh address, the mesh network is
# routed through it, pinging our own mesh address works, `meshd status` is a
# fresh one (this process's pid) and shows the lighthouse connected over the
# bound socket, IPv4 forwarding is on, the main pf ruleset evaluates the
# com.apple/* anchors and the anchor holds the NAT rule and the filter rules
# (stateful pass for mesh-sourced traffic, block of new connections into the
# mesh); then, after SIGTERM, the process exits 0 and the interface, the
# routes, the pf anchor and the forwarding setting are all back as before.
# A second run names an exit node that does not exist: the daemon must stay
# healthy, change no route, and say `exit: NOT ACTIVE`. Runs with an exit node
# configured check the exit route and the scoped default, that meshd's sockets
# still get out, what goes around the exit, an exit route held by another
# interface, a change of network, and kill -9. Another kill -9 run checks
# the next start restores what the dead one changed.
#
# Prints PASS/FAIL per assertion, exits non-zero if any failed, prints the logs
# on failure, and cleans up after itself. KEEP=1 keeps the work directory.

# No pipefail: the assertions are pipelines ending in `grep -q`, which exits at
# the first match; with pipefail the writer's SIGPIPE would then fail an
# assertion that actually matched.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
PORT=${PORT:-41820}
# the lighthouse listens on the primary interface address (override: LH_BIND)
DEFAULT_IF=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2 }')
PRIMARY_IP=$( [ -n "$DEFAULT_IF" ] && ipconfig getifaddr "$DEFAULT_IF" 2>/dev/null )
LH_BIND=${LH_BIND:-${PRIMARY_IP:-127.0.0.1}}
# no pf rules of the exit node on this computer's own card: they would end its
# connections (macos-oldconn.sh tries them on played cards)
export MESHD_TEST_PF_CARDS=none
MESH_NET=10.77.0.0/24
ROUTE_NET=10.99.0.0/24

# a server off this machine that answers TCP on port 443
OFF_HOST=${OFF_HOST:-1.1.1.1}

if [ "$(uname -s)" != Darwin ]; then echo "this script is for macOS (Linux: netns.sh)" >&2; exit 2; fi
if [ "$(id -u)" != 0 ]; then echo "run as root (sudo)" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
# shellcheck source=tests/e2e/macos-refuse.sh
. "$HERE/macos-refuse.sh"

WORK=$(mktemp -d /tmp/meshd-smoke.XXXXXX)
PASSES=0
FAILS=0
LH_PID=""
UP_PID=""
GW_PID=""
GW_IF=""
WATCHDOG=""
CAPTURES=""
OLD_PID=""
default_gw() { route -n get default 2>/dev/null | awk '/gateway:/ { print $2 }'; }
REAL_GW=$(default_gw)
# the gateway that the network changes make up
FAKE_GW=${REAL_GW%.*}.250
# Put the default route back, if what is there is none or one this script made.
# (`add` alone fails while another one is there.)
restore_gw() {
  [ -n "$REAL_GW" ] || return 0
  case "$(default_gw)" in
    "" | 10.200.0.2 | "$FAKE_GW") ;;
    *) return 0 ;;
  esac
  route -n delete default >/dev/null 2>&1
  route -n add default "$REAL_GW" >/dev/null 2>&1
}

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
eventually() { # desc seconds cmd...
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)"; return 1
}

dump() {
  echo
  echo "================ diagnostics ================"
  local f
  for f in "$WORK"/*.log; do [ -f "$f" ] && { echo "----- $f"; tail -n 60 "$f"; }; done
  echo "----- status"; cat "$WORK/run/status" 2>&1
  echo "----- ifconfig"; ifconfig 2>&1 | head -80
  echo "----- routes"; netstat -rn -f inet 2>&1 | head -40
  echo "----- pf"; pfctl -s info 2>&1 | head -3; pfctl -a com.apple/meshd -s nat 2>&1
  echo "----- forwarding"; sysctl net.inet.ip.forwarding 2>&1
  echo "----- route snapshot before"; echo "$BASE_ROUTES"
  echo "----- route snapshot now"; route_snapshot
}

cleanup() {
  local rc=$?
  trap - EXIT
  trap '' HUP INT TERM
  [ -n "$UP_PID" ] && kill -TERM "$UP_PID" 2>/dev/null
  [ -n "$GW_PID" ] && kill -TERM "$GW_PID" 2>/dev/null
  [ -n "$LH_PID" ] && kill -TERM "$LH_PID" 2>/dev/null
  sleep 2
  [ -n "$UP_PID" ] && kill -KILL "$UP_PID" 2>/dev/null
  [ -n "$GW_PID" ] && kill -KILL "$GW_PID" 2>/dev/null
  [ -n "$LH_PID" ] && kill -KILL "$LH_PID" 2>/dev/null
  [ -n "$WATCHDOG" ] && { pkill -P "$WATCHDOG"; kill "$WATCHDOG"; } 2>/dev/null
  [ -n "$CAPTURES" ] && kill $CAPTURES 2>/dev/null
  [ -n "$OLD_PID" ] && kill "$OLD_PID" 2>/dev/null
  # what the exit node cases may have left, whatever went wrong
  if grep -q '# meshd-smoke$' /etc/hosts; then
    route -n delete -ifscope "$DEFAULT_IF" -net default >/dev/null 2>&1
    ifconfig feth7 destroy >/dev/null 2>&1; ifconfig feth8 destroy >/dev/null 2>&1
    restore_gw
    sed -i.smoke '/# meshd-smoke$/d' /etc/hosts
  fi
  # what a meshd that was killed left: its names and routes, IPv6 refused too
  [ ! -d "$WORK/node" ] || "$MESHD" remove-device --dir "$WORK/node" >/dev/null 2>&1
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# the utun interface that carries $1 (an IPv4 address), if any
iface_with_ip() {
  local i
  for i in $(ifconfig -l); do
    if ifconfig "$i" inet 2>/dev/null | grep -q "inet $1 "; then echo "$i"; return 0; fi
  done
  return 1
}
route_iface() { route -n get "$1" 2>/dev/null | awk '/interface:/ { print $2 }'; }
# a status written by the process we started (not a stale file) that says the
# session with the lighthouse is up
lighthouse_up() {
  [ -n "$UP_PID" ] || return 1
  grep -q "^pid: $UP_PID\$" "$WORK/run/status" 2>/dev/null \
    && grep -q '^lighthouse: .* up' "$WORK/run/status" 2>/dev/null
}
status_has() { grep -q -- "$1" "$WORK/run/status" 2>/dev/null; }
log_has() { grep -q -- "$1" "$WORK/up.log"; }
pf_status() { pfctl -s info 2>&1 | awk '/^Status:/ { print $2 }'; }

PREV_FWD=$(sysctl -n net.inet.ip.forwarding)
PREV_PF=$(pf_status)
echo "before: net.inet.ip.forwarding=$PREV_FWD pf=$PREV_PF"

# ---- lighthouse and enrollment -------------------------------------------
"$MESHD" lighthouse init --dir "$WORK/lh" --network "$MESH_NET" --endpoint "$LH_BIND:$PORT" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
if [ -z "$JOIN" ]; then cat "$WORK/init.out"; fail "lighthouse init printed a join string"; dump; exit 1; fi
pass "lighthouse init printed a join string"
TCPPORT=$((PORT + 1))
start_lighthouse() {
  "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_BIND:$PORT" --listen-tcp "$LH_BIND:$TCPPORT" >"$WORK/lighthouse.log" 2>&1 &
  LH_PID=$!
  eventually "the lighthouse is listening" 10 grep -q "listening on" "$WORK/lighthouse.log"
}
start_lighthouse

"$MESHD" join "$JOIN" --name smoke --dir "$WORK/node" --poll-ms 500 >"$WORK/join.log" 2>&1 &
JOIN_PID=$!
pending_code() { "$MESHD" pending --dir "$WORK/lh" | awk '$1 == "smoke" { print $3 }'; }
has_pending() { [ -n "$(pending_code)" ]; }
eventually "the join request is pending" 20 has_pending
CODE=$(pending_code)
if [ "$CODE" = "$(grep -o 'Verification code: [0-9A-F-]*' "$WORK/join.log" | head -1 | awk '{print $3}')" ]; then
  pass "verification code matches on both ends ($CODE)"
else
  fail "verification code differs"
fi
"$MESHD" approve smoke --code "$CODE" --routes "$ROUTE_NET" --dir "$WORK/lh" >"$WORK/approve.log" 2>&1
ok "approve --code succeeded" test $? -eq 0
if wait "$JOIN_PID"; then pass "join completed"; else fail "join failed"; fi
MESH_IP=$(grep -o 'is [0-9.]* on the mesh' "$WORK/join.log" | awk '{print $2}')
MESH_GW=10.77.0.1
echo "mesh address: $MESH_IP"
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/node/config.toml"

# ---- pf: the main ruleset must evaluate the com.apple/* anchors ------------
# meshd loads its rules into the anchor com.apple/meshd. They only take effect
# if the main ruleset has `nat-anchor "com.apple/*"` and `anchor "com.apple/*"`.
pf_main_has_anchors() {
  pfctl -s nat 2>/dev/null | grep -q 'nat-anchor "com.apple/\*"' \
    && pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple/\*"'
}
echo "---- main pf ruleset (pfctl -sn / -sr)"
pfctl -sn 2>&1 | head -20
pfctl -sr 2>&1 | head -20
if ! pf_main_has_anchors; then
  echo "the main ruleset does not reference com.apple/*: loading /etc/pf.conf"
  pfctl -f /etc/pf.conf 2>&1 | head -5
  pfctl -sn 2>&1 | head -20
  pfctl -sr 2>&1 | head -20
fi
ok "the main pf ruleset has nat-anchor and anchor \"com.apple/*\"" pf_main_has_anchors

# ---- meshd up ---------------------------------------------------------------
start_up() { # [args...]
  rm -f "$WORK/run/status"
  "$MESHD" up --dir "$WORK/node" "$@" >"$WORK/up.log" 2>&1 &
  UP_PID=$!
}
stop_up() { # waits for a clean exit
  kill -TERM "$UP_PID"
  for _ in $(seq 1 30); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$UP_PID" 2>/dev/null; then
    kill -KILL "$UP_PID"; fail "meshd up exits within 30 s of SIGTERM"
  else
    wait "$UP_PID"; local rc=$?
    if [ "$rc" = 0 ]; then pass "meshd up exits with status 0 on SIGTERM"; else fail "meshd up exited with status $rc on SIGTERM"; fi
  fi
  UP_PID=""
}
# the routes that matter: the default route, anything through a utun, the mesh
# and advertised networks and the exit halves (the rest of the table, ARP
# entries and the like, changes by itself)
route_snapshot() {
  netstat -rn -f inet | awk '$1 == "default" || $1 ~ /^(0|128\.0|128)\/1$/ || $1 ~ /^10\.(77|99)\./ || $4 ~ /^utun/ { print $1, $2, $3, $4 }' | sort
}

echo "lighthouse bound to $LH_BIND (default interface: ${DEFAULT_IF:-none})"
if [ "$LH_BIND" = 127.0.0.1 ]; then
  echo "WARNING: no primary interface address: the IP_BOUND_IF case below is not exercised"
fi
BASE_ROUTES=$(route_snapshot)

start_up
eventually "meshd up reports it is up" 20 grep -q " is up as " "$WORK/up.log"
IF=$(iface_with_ip "$MESH_IP")
case "$IF" in
  utun*) pass "interface $IF carries $MESH_IP" ;;
  *) fail "no utun interface carries $MESH_IP (found '${IF:-none}')"; IF="" ;;
esac
ok "the interface MTU is 1300" bash -c "ifconfig '$IF' | grep -q 'mtu 1300'"
ok "the mesh network is routed through $IF" test "$(route_iface "$MESH_GW")" = "$IF"
echo "---- routing state, for the record"
ifconfig "$IF"
netstat -rn -f inet | grep -E '^(Destination|10\.77|10\.99|127|default)'
route -n get "$MESH_IP"
echo "---- ping of our own mesh address"
ping -c1 -t3 "$MESH_IP"; echo "ping exit status: $?"
eventually "ping -c1 of our own mesh address works" 10 ping -c1 -t3 "$MESH_IP"
# IP_BOUND_IF: the daemon's UDP socket is pinned to the default interface and
# the lighthouse is on that interface's address, so a session proves it works
if [ "$LH_BIND" != 127.0.0.1 ]; then
  eventually "IP_BOUND_IF: the node reaches the lighthouse on $LH_BIND (not loopback) with its socket bound to $DEFAULT_IF" 30 lighthouse_up
else
  eventually "the node reaches the lighthouse on loopback (fresh status)" 30 lighthouse_up
fi
ok "status carries this daemon's pid and start time" bash -c "grep -q '^pid: $UP_PID\$' '$WORK/run/status' && grep -q '^started: [0-9]' '$WORK/run/status'"
ok "no exit node is configured: no 0/1 or 128.0/1 exit route exists" bash -c "! netstat -rn -f inet | awk '\$1 == \"0/1\" || \$1 == \"128.0/1\"' | grep -q ."
# the check above must be able to fail: the same awk finds the default route
ok "(control) the awk filter used for the exit route check does see a real route" bash -c "netstat -rn -f inet | awk '\$1 == \"default\"' | grep -q ."
ok "the default route still leaves through $DEFAULT_IF, not the tunnel" test "$(route_iface 8.8.8.8)" != "$IF"
ok "the subnet route $ROUTE_NET is not installed for ourselves (we advertise it)" bash -c "! netstat -rn -f inet | grep -q '^10.99'"

# a router: forwarding on, NAT and filter rules in the pf anchor
ok "IPv4 forwarding is on" test "$(sysctl -n net.inet.ip.forwarding)" = 1
ok "pf is enabled" test "$(pf_status)" = Enabled
echo "---- pf anchor com.apple/meshd"
pfctl -a com.apple/meshd -s nat 2>&1
pfctl -a com.apple/meshd -s rules 2>&1
eventually "the pf anchor com.apple/meshd holds the NAT rule" 10 bash -c "pfctl -a com.apple/meshd -s nat 2>&1 | grep -q 'nat on .*10.77.0.0/24 to any -> ('"
ok "the anchor passes mesh-sourced traffic statefully" bash -c "pfctl -a com.apple/meshd -s rules 2>&1 | grep -Eq 'pass in quick on $IF inet from 10.77.0.0/24 to any .*keep state'"
ok "the anchor blocks new connections into the mesh from other interfaces" bash -c "pfctl -a com.apple/meshd -s rules 2>&1 | grep -q 'block drop in quick on ! $IF inet from any to 10.77.0.0/24'"
ok "the state file records what meshd changed" test -s "$WORK/run/state"
ok "N12: ... including the interface and the address it had (so that a reused utun name is not mistaken for ours)" bash -c "grep -q '^interface = \"$IF\"' '$WORK/run/state' && grep -q '^interface_ip = \"$MESH_IP\"' '$WORK/run/state'"
ok "N10: the runtime directory is private (mode 700)" test "$(stat -f %Lp "$WORK/run")" = 700

echo "---- a second meshd with the same runtime directory"
"$MESHD" up --dir "$WORK/node" >"$WORK/second.log" 2>&1
ok "the second meshd up is refused" test $? -ne 0
ok "... and says why" grep -q "already running" "$WORK/second.log"
ok "the first one is untouched" lighthouse_up

# A Mac as a router or exit node: what comes in from a tunnel with a mesh
# source address is forwarded and NATed by meshd's pf rules. No peer can send
# through meshd's own utun from here, so the packet (a DNS query) comes in
# through a utun of the test's, which gets a mesh address of its own.
ok "pf and forwarding carry a mesh source address out and the answer back" \
  python3 -I "$HERE/macos_nat.py" 10.77.0.200 1.1.1.1 9.9.9.9

# smoke.mesh is in /etc/hosts while meshd runs, and resolves
eventually "/etc/hosts names this computer smoke.mesh" 10 grep -q "^$MESH_IP.smoke\.mesh$" /etc/hosts
eventually "ping by name works" 20 ping -c1 -t3 smoke.mesh

# ---- SIGTERM ----------------------------------------------------------------
stop_up
ok "a clean stop takes the .mesh names out of /etc/hosts" bash -c "! grep -q -e '\.mesh$' -e '^# meshd ' /etc/hosts"
grep -q "meshd: stopped" "$WORK/up.log" && pass "meshd up logged a clean stop" || fail "meshd up did not log a clean stop"
if [ -n "$IF" ]; then ok "the interface $IF is gone" bash -c "! ifconfig '$IF'"; fi
ok "no route to the mesh network remains" bash -c "! netstat -rn -f inet | grep -q '^10.77.0'"
ok "the pf anchor is empty again (nat)" bash -c "[ -z \"\$(pfctl -a com.apple/meshd -s nat 2>/dev/null)\" ]"
ok "the pf anchor is empty again (rules)" bash -c "[ -z \"\$(pfctl -a com.apple/meshd -s rules 2>/dev/null)\" ]"
ok "net.inet.ip.forwarding is back to $PREV_FWD" test "$(sysctl -n net.inet.ip.forwarding)" = "$PREV_FWD"
ok "pf is back to $PREV_PF" test "$(pf_status)" = "$PREV_PF"
ok "the routing table is as it was" test "$(route_snapshot)" = "$BASE_ROUTES"
ok "no state file is left" bash -c "[ ! -e '$WORK/run/state' ]"

# ---- an exit node that never comes online -------------------------------------
# (one that is not enrolled at all, so it cannot appear: meshd must keep the
# daemon healthy, leave the routes alone and say that the exit is not active.
# A real exit route would blackhole this runner's own network.)
echo "---- --exit-node naming a node that never comes online"
start_up --exit-node never-online
eventually "meshd up reports it is up (exit node never-online)" 20 grep -q " is up as " "$WORK/up.log"
eventually "the node reaches the lighthouse" 30 lighthouse_up
eventually "status says: exit: NOT ACTIVE (traffic is going out directly)" 20 status_has '^exit: NOT ACTIVE (traffic is going out directly)'
eventually "the log says so too" 10 log_has "EXIT NODE NOT ACTIVE"
ok "the daemon is still running" kill -0 "$UP_PID"
ok "no exit route was installed" bash -c "! netstat -rn -f inet | awk '\$1 == \"0/1\" || \$1 == \"128.0/1\"' | grep -q ."
ok "the default route is unchanged" test "$(route_iface 8.8.8.8)" = "$DEFAULT_IF"
stop_up
ok "the routing table is as it was after the exit-node run" test "$(route_snapshot)" = "$BASE_ROUTES"

# ---- an exit node on this machine (the bug of 0.6.0) ---------------------------
# A second meshd, "gw", with exit permission, runs beside the node under test.
# It has to be online: the lighthouse only introduces nodes it heard from in the
# last minute, and a node that never saw its exit node leaves the routes alone.
# gw has `forward = false`, so that it leaves pf and the forwarding sysctl to
# the node under test, its own runtime directory, and its own utun (its mesh
# network route is skipped by whoever comes second). Traffic cannot make the
# round trip through it on one machine (the kernel has one routing table, so
# what gw receives would come back into the tunnel). What can be shown: meshd's own sockets (bound to the uplink) still get something off
# this runner through the real gateway and the answer back; everything else
# goes into the utun; nothing is left behind. No traffic round trip through an
# exit node. While the route is in, this runner is cut off from the internet,
# so a watchdog takes it out again whatever happens.
echo "---- an exit node (a second meshd on this machine)"
"$MESHD" join "$JOIN" --name gw --dir "$WORK/gw" --poll-ms 500 >"$WORK/join-gw.log" 2>&1 &
JOIN_PID=$!
gw_code() { "$MESHD" pending --dir "$WORK/lh" | awk '$1 == "gw" { print $3 }'; }
has_gw() { [ -n "$(gw_code)" ]; }
eventually "the exit node's join request is pending" 20 has_gw
ok "approve --exit succeeded" "$MESHD" approve gw --code "$(gw_code)" --exit --dir "$WORK/lh"
if wait "$JOIN_PID"; then pass "the exit node's join completed"; else fail "the exit node's join failed"; fi

sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/gwrun\"|" "$WORK/gw/config.toml"
{ echo 'forward = false'; grep -v '^forward *=' "$WORK/gw/config.toml"; } >"$WORK/gw.toml"
cp "$WORK/gw.toml" "$WORK/gw/config.toml"
start_gw() {
  rm -f "$WORK/gwrun/status"
  "$MESHD" up --dir "$WORK/gw" >"$WORK/gw.log" 2>&1 &
  GW_PID=$!
  eventually "the exit node is up and registered with the lighthouse" 30 \
    grep -q '^lighthouse: .* up' "$WORK/gwrun/status"
  GW_IF=$(iface_with_ip "$(awk '/^node:/ { sub("/.*", "", $3); print $3 }' "$WORK/gwrun/status")")
}
stop_gw() {
  [ -n "$GW_PID" ] || return 0
  kill -TERM "$GW_PID" 2>/dev/null
  for _ in $(seq 1 10); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 1; done
  kill -KILL "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null
  GW_PID=""
}

# the lighthouse by a name (so that it can be moved off this machine later),
# TCP to a server that is off it, and a short refresh
cp "$WORK/node/config.toml" "$WORK/config.toml.plain"
printf '%s lh.meshd-smoke.test # meshd-smoke\n' "$LH_BIND" >>/etc/hosts
dscacheutil -flushcache
{
  printf 'lighthouse = "lh.meshd-smoke.test:%s"\n' "$PORT"
  printf 'lighthouse_tcp = "%s:443"\nrefresh_secs = 2\n' "$OFF_HOST"
  grep -Ev '^(lighthouse|lighthouse_tcp|refresh_secs) *=' "$WORK/config.toml.plain"
} >"$WORK/node/config.toml"

scoped_lines() { netstat -rn -f inet | awk '$1 == "default" && $3 ~ /I/ { print $4, $2 }'; }
has_scoped() { scoped_lines | grep -qx "$DEFAULT_IF $REAL_GW"; }
no_scoped() { ! scoped_lines | grep -q "^$DEFAULT_IF "; }
# the one with `route add -proto1`, flag `1`
has_marked_scoped() { netstat -rn -f inet | awk -v i="$DEFAULT_IF" '$1 == "default" && $3 ~ /I/ && $3 ~ /1/ && $4 == i' | grep -q .; }
halves() { netstat -rn -f inet | awk '($1 == "0/1" || $1 == "128.0/1") && $4 ~ /^utun/' | wc -l | tr -d ' '; }
no_halves() { [ "$(halves)" = 0 ]; }
arm_watchdog() { # seconds
  ( sleep "$1" || exit 0 # disarmed
    echo "WATCHDOG: taking meshd and its routes out"
    pkill -KILL -f "$MESHD up --dir $WORK/node"
    route -n delete -net 0.0.0.0/1 >/dev/null 2>&1
    route -n delete -net 128.0.0.0/1 >/dev/null 2>&1
    route -n delete -ifscope "$DEFAULT_IF" -net default >/dev/null 2>&1
    restore_gw ) >>"$WORK/watchdog.log" 2>&1 &
  WATCHDOG=$!
}
disarm_watchdog() {
  pkill -P "$WATCHDOG" 2>/dev/null; kill "$WATCHDOG" 2>/dev/null; wait "$WATCHDOG" 2>/dev/null
  WATCHDOG=""
  # (bash may note the killed `sleep` in the log: only the watchdog's own line counts)
  if grep -q '^WATCHDOG' "$WORK/watchdog.log" 2>/dev/null; then
    fail "the watchdog had to step in"
    cat "$WORK/watchdog.log"
  fi
  : >"$WORK/watchdog.log"
}
capture() { # file interface filter...
  local f=$1 i=$2; shift 2
  tcpdump -l -nn -i "$i" "$@" >"$f" 2>"$f.err" &
  CAPTURES="$CAPTURES $!"
}
end_captures() { sleep 1; kill $CAPTURES 2>/dev/null; wait $CAPTURES 2>/dev/null; CAPTURES=""; }
# gw accepts the subnet route of the node under test once it sees that one, so
# that one route through gw's interface comes and goes with it. Everything else
# of gw's is compared: meshd must not take another process's route out. What
# goes through the node under test's own interface is checked separately:
# nothing may be left there.
# (`sub` is a function of awk's, not a name for a variable)
comparable() { awk -v gw="$GW_IF" -v theirs="${ROUTE_NET%.0.0/24}/24" '!($4 == gw && $1 == theirs)'; }
same_routes() { # desc snapshot client-interface
  local now was
  now=$(route_snapshot | comparable)
  was=$(echo "$2" | comparable)
  # two empty lists are equal: that must not count
  if [ -n "$was" ] && [ "$now" = "$was" ]; then pass "$1"; else
    fail "$1"
    diff <(echo "$was") <(echo "$now")
  fi
  if [ -z "$3" ] || [ "$3" = "$GW_IF" ]; then
    fail "$1: cannot tell the client's interface (client '$3', gw '$GW_IF')"
  elif netstat -rn -f inet | awk -v i="$3" '$4 == i' | grep .; then
    fail "$1: nothing is left on $3"
  else
    pass "$1: nothing is left on $3"
  fi
}
# every check of an exit case is about the moment it is made at
exit_is_on() { status_has '^exit: ACTIVE' && [ "$(halves)" = 2 ]; }
# global IPv6 is refused by a reject route while an exit is in use
rejected6() { netstat -rn -f inet6 | awk -v n="$1" '$1 == n && $2 == "::1" && $3 ~ /R/' | grep -q .; }
v6_refused() { rejected6 2000::/3 && rejected6 64:ff9b::/32; }
# start meshd with the exit node; if the exit does not come up, say so once and
# let the case be skipped
exit_up() { # what watchdog-seconds args...
  local what=$1 secs=$2; shift 2
  arm_watchdog "$secs"
  start_up --exit-node gw "$@"
  eventually "$what: the exit becomes active (the rest of this case is skipped if not)" 45 exit_is_on && return 0
  grep -E '^(exit|lighthouse|peers|  gw)' "$WORK/run/status"
  tail -n 20 "$WORK/up.log"
  stop_up
  disarm_watchdog
  return 1
}

if [ -z "$REAL_GW" ] || [ "$LH_BIND" = 127.0.0.1 ]; then
  fail "no default gateway or primary address here: the exit node cases cannot run"
else
ok "setup: no scoped default on $DEFAULT_IF before" no_scoped
start_gw
BEFORE_EXIT=$(route_snapshot)
# What a socket that does not look for the tunnel does under an exit: a TCP
# connection that was open before it, and a program bound to the uplink's
# address. Which way those go depends on net.inet.ip.forwarding (seen on macOS
# 26.7.3; other versions may differ).
OLD_DST=104.16.132.229
open_old_connection() {
  rm -f "$WORK/old.ready" "$WORK/old.go"
  python3 -I -u -c '
import os, socket, sys, time
s = socket.create_connection((sys.argv[2], 80), 10)
open(sys.argv[1] + ".ready", "w").close()
for _ in range(600):
    if os.path.exists(sys.argv[1] + ".go"):
        try:
            print("old connection: wrote %d bytes" % s.send(b"GET / HTTP/1.0\r\n\r\n"))
        except OSError as e:
            print("old connection: errno %s %s" % (e.errno, e))
        time.sleep(3)
        break
    time.sleep(0.2)
' "$WORK/old" "$OLD_DST" >"$WORK/old.log" 2>&1 &
  OLD_PID=$!
  eventually "a TCP connection is open before the exit" 15 test -e "$WORK/old.ready"
}
# send on the old connection and open one from the uplink's address, watching
# both the uplink and the tunnel
send_around() { # client-interface
  CAPTURES=""
  capture "$WORK/cap-old-up" "$DEFAULT_IF" "tcp and dst host $OLD_DST and dst port 80"
  capture "$WORK/cap-old-tun" "$1" "tcp and dst host $OLD_DST and dst port 80"
  capture "$WORK/cap-addr-up" "$DEFAULT_IF" "tcp and dst host $OLD_DST and dst port 443"
  capture "$WORK/cap-addr-tun" "$1" "tcp and dst host $OLD_DST and dst port 443"
  sleep 2
  touch "$WORK/old.go"
  nc -v -z -G 4 -s "$LH_BIND" "$OLD_DST" 443; echo "nc exit status $?"
  end_captures
  wait "$OLD_PID" 2>/dev/null; OLD_PID=""
  cat "$WORK/old.log"
  local f
  for f in old-up old-tun addr-up addr-tun; do echo "---- $f"; head -3 "$WORK/cap-$f"; done
}
sent_to() { grep -q "IP $LH_BIND\.[0-9]* > $OLD_DST\.$2:" "$WORK/cap-$1"; }
not_sent() { ! grep -q " > $OLD_DST\." "$WORK/cap-$1"; }
sw_vers
open_old_connection
if exit_up "first run" 210 --tcp-fallback-secs 3; then
  IF=$(iface_with_ip "$MESH_IP")
  ok "meshd installed 0/1 and 128.0/1 through $IF" test "$(netstat -rn -f inet | awk -v i="$IF" '($1 == "0/1" || $1 == "128.0/1") && $4 == i' | wc -l | tr -d ' ')" = 2
  ok "meshd installed the default route scoped to $DEFAULT_IF via $REAL_GW" has_scoped
  ok "... and netstat shows its mark (flag 1)" has_marked_scoped
  netstat -rn -f inet | grep -E '^(default|0/1|128)'
  ok "an unbound lookup of $OFF_HOST leads into the tunnel" test "$(route_iface "$OFF_HOST")" = "$IF"

  # Ordinary traffic goes into the utun and not out of the uplink. It goes no
  # further: with `forward = false` gw drops what is not for itself, so this is
  # not a test of forwarding through an exit node. macOS tcpdump writes an empty
  # line when it is stopped, so look for a packet, not for output. The control
  # (a ping bound to the uplink, which goes around the exit) shows that the
  # same capture does see such a packet.
  ping_captured() { # tag ping-args...
    local tag=$1; shift
    CAPTURES=""
    capture "$WORK/cap-tun-$tag" "$IF" "dst host 1.0.0.1 and icmp"
    capture "$WORK/cap-up-$tag" "$DEFAULT_IF" "dst host 1.0.0.1 and icmp"
    sleep 2
    ping -c3 -t3 "$@" 1.0.0.1 >/dev/null 2>&1
    end_captures
    echo "---- ping of 1.0.0.1, $tag: [$IF]"; head -3 "$WORK/cap-tun-$tag"
    echo "[$DEFAULT_IF]"; head -3 "$WORK/cap-up-$tag"
  }
  saw_ping() { grep -q "> 1.0.0.1: ICMP" "$1"; }
  ping_captured plain
  ping_captured bound -b "$DEFAULT_IF"
  ok "ordinary traffic goes into the utun" saw_ping "$WORK/cap-tun-plain"
  ok "(control) the capture on $DEFAULT_IF does see a ping that leaves through it" saw_ping "$WORK/cap-up-bound"
  if saw_ping "$WORK/cap-up-plain"; then
    fail "ordinary traffic does not leave $DEFAULT_IF"
  else
    pass "ordinary traffic does not leave $DEFAULT_IF"
  fi

  # This node is a router, so forwarding is on: the two flows go into the
  # tunnel with the uplink's address as their source (no answer comes back to
  # that), and nothing of them leaves through the uplink.
  ok "forwarding is on in this case" test "$(sysctl -n net.inet.ip.forwarding)" = 1
  send_around "$IF"
  ok "forwarding on: an old connection goes into the tunnel" sent_to old-tun 80
  ok "forwarding on: ... and nothing of it leaves through $DEFAULT_IF" not_sent old-up
  ok "forwarding on: a socket bound to the uplink's address goes into the tunnel" sent_to addr-tun 443
  ok "forwarding on: ... and nothing of it leaves through $DEFAULT_IF" not_sent addr-up

  # meshd's own sockets get out: the lighthouse moves off this machine (by
  # name) and dies here, so meshd's UDP and, after the fallback, TCP go to
  # $OFF_HOST. gw stays known to the node (a peer is kept for 5 minutes).
  capture "$WORK/cap-udp" "$DEFAULT_IF" "udp and dst host $OFF_HOST and dst port $PORT"
  capture "$WORK/cap-synack" "$DEFAULT_IF" \
    "tcp and src host $OFF_HOST and src port 443 and tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)"
  sleep 2
  sed -i.smoke "s|^.* lh.meshd-smoke.test # meshd-smoke\$|$OFF_HOST lh.meshd-smoke.test # meshd-smoke|" /etc/hosts
  dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null
  kill -TERM "$LH_PID"; wait "$LH_PID" 2>/dev/null; LH_PID=""
  eventually "status says what is wrong once the lighthouse is gone" 60 status_has '^exit: ACTIVE .*, BUT '
  grep '^exit:\|^lighthouse:' "$WORK/run/status"
  udp_out() { [ -s "$WORK/cap-udp" ] && exit_is_on; }
  tcp_answered() { [ -s "$WORK/cap-synack" ] && exit_is_on; }
  eventually "meshd's UDP datagrams leave through $DEFAULT_IF while the exit is on" 30 udp_out
  eventually "meshd's TCP connection is answered from $OFF_HOST through the real gateway while the exit is on" 30 tcp_answered
  end_captures
  head -3 "$WORK/cap-udp" "$WORK/cap-synack"
  grep -E 'unreachable|No route to host' "$WORK/up.log" | head -5
  # (UDP send errors are not logged: for UDP the capture above is the evidence)
  ok "meshd's log shows no TCP connect refused as unreachable" bash -c "! grep -Eq 'Network is unreachable|No route to host' '$WORK/up.log'"
  ok "just before the stop the exit route and the scoped default are in" bash -c "[ $(halves) = 2 ] && [ -n '$(scoped_lines)' ]"
  stop_up
  disarm_watchdog
  ok "after a clean stop no 0/1 or 128.0/1 is left" no_halves
  ok "after a clean stop the scoped default is gone" no_scoped
  same_routes "after a clean stop the routing table is as it was" "$BEFORE_EXIT" "$IF"
fi

# the lighthouse back on this machine, and gw registered with it again
sed -i.smoke "s|^.* lh.meshd-smoke.test # meshd-smoke\$|$LH_BIND lh.meshd-smoke.test # meshd-smoke|" /etc/hosts
dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null
[ -n "$LH_PID" ] && { kill -TERM "$LH_PID"; wait "$LH_PID" 2>/dev/null; }
stop_gw
start_lighthouse
start_gw
BEFORE_EXIT=$(route_snapshot)

echo "---- what goes around the exit on a node that does not forward"
cp "$WORK/node/config.toml" "$WORK/config.toml.router"
{ echo 'forward = false'; grep -v '^forward *=' "$WORK/config.toml.router"; } >"$WORK/node/config.toml"
ok "setup: forwarding is off" test "$(sysctl -n net.inet.ip.forwarding)" = 0
open_old_connection
if exit_up "not forwarding" 90; then
  IF=$(iface_with_ip "$MESH_IP")
  ok "forwarding stays off" test "$(sysctl -n net.inet.ip.forwarding)" = 0
  send_around "$IF"
  ok "forwarding off: an old connection still leaves through $DEFAULT_IF" sent_to old-up 80
  ok "forwarding off: ... and does not go into the tunnel" not_sent old-tun
  ok "forwarding off: a socket bound to the uplink's address leaves through $DEFAULT_IF" sent_to addr-up 443
  ok "forwarding off: ... and does not go into the tunnel" not_sent addr-tun
  stop_up
  disarm_watchdog
fi
cp "$WORK/config.toml.router" "$WORK/node/config.toml"

echo "---- an exit route that another interface holds"
# (gw's utun stands for another VPN's; gw drops what arrives there)
arm_watchdog 60
route -n add -net 128.0.0.0/1 -interface "$GW_IF"
start_up --exit-node gw
eventually "the exit is refused, naming $GW_IF" 45 status_has "^exit: NOT ACTIVE (refused: .*through $GW_IF"
grep '^exit:' "$WORK/run/status"
held_by_gw() { netstat -rn -f inet | awk -v i="$GW_IF" '$1 == "128.0/1" && $4 == i' | grep -q .; }
ok "... with no half of meshd's and no scoped default" bash -c "[ $(halves) = 1 ] && [ -z '$(scoped_lines | grep "^$DEFAULT_IF ")' ]"
stop_up
ok "after meshd stopped the other one's route is still there" held_by_gw
route -n delete -net 128.0.0.0/1 -interface "$GW_IF"
disarm_watchdog

echo "---- a scoped default that is already there (added by hand)"
route -n add -ifscope "$DEFAULT_IF" -net default "$REAL_GW"
if exit_up "beside a scoped default" 90; then
  ok "meshd does not record it as its own" bash -c "! grep -q mac_scoped '$WORK/run/state'"
  stop_up
  disarm_watchdog
  ok "it is still there after meshd stopped" has_scoped
  ok "... and 0/1, 128.0/1 are not" no_halves
fi
route -n delete -ifscope "$DEFAULT_IF" -net default "$REAL_GW"

echo "---- the network changes under an active exit"
ifconfig feth7 create && ifconfig feth8 create && ifconfig feth7 peer feth8 \
  && ifconfig feth7 inet 10.200.0.1/24 up && ifconfig feth8 up
FAKE_GW=${REAL_GW%.*}.250
moved() { [ "$(scoped_lines | grep "^$1 ")" = "$1 $2" ] && exit_is_on; }
if exit_up "network changes" 120; then
  IF=$(iface_with_ip "$MESH_IP")
  netstat -rn -f inet6 | grep -E '^(Destination|2000::/3|64:ff9b|default)'
  ok "global IPv6 is refused while the exit is on" v6_refused
  # an IPv6 network appears, on another interface than IPv4's: meshd binds its
  # IPv6 sockets there, and a socket so bound sends past the reject route
  ifconfig feth7 inet6 2001:db8:feed::1 prefixlen 64
  route -n add -inet6 -ifscope feth7 default 2001:db8:feed::2 >/dev/null
  V6IF=$(python3 -I -c 'import socket; print(socket.if_nametoindex("feth7"))')
  bound6() { grep -Eq "now sending through interface index .*IPv6: Some\($V6IF\)" "$WORK/up.log"; }
  # send6 <interface index, or 0 for an unbound socket>; 125 is IPV6_BOUND_IF
  send6() {
    python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
i = int(sys.argv[1])
if i:
    s.setsockopt(socket.IPPROTO_IPV6, 125, i)
s.sendto(b"x", ("2001:db8:77::1", 9))' "$1" 2>/dev/null
  }
  eventually "meshd binds its IPv6 sockets to the interface of IPv6's default route" 45 bound6
  ok "... a socket bound there sends with the reject route in" send6 "$V6IF"
  ok "... and an unbound one does not" bash -c "$(declare -f send6); ! send6 0"
  route -n delete -inet6 -ifscope feth7 default >/dev/null
  # the same interface, another gateway
  route -n delete default >/dev/null; route -n add default "$FAKE_GW"
  eventually "the scoped default follows a new gateway on $DEFAULT_IF" 20 moved "$DEFAULT_IF" "$FAKE_GW"
  # another interface takes over
  route -n delete default >/dev/null; route -n add default 10.200.0.2
  eventually "... and a new default interface, with the exit still on" 20 moved feth7 10.200.0.2
  eventually "... and leaves the old one" 10 no_scoped
  route -n delete default >/dev/null; route -n add default "$REAL_GW"
  eventually "... and back again" 20 moved "$DEFAULT_IF" "$REAL_GW"
  # no IPv4 network at all for a moment, as between two Wi-Fi networks
  route -n delete default >/dev/null
  eventually "without an IPv4 default route the exit route is out" 20 no_halves
  sleep 3
  ok "... and IPv6 is still refused" v6_refused
  route -n add default "$REAL_GW"
  eventually "... and the exit is back with the route" 20 moved "$DEFAULT_IF" "$REAL_GW"
  ok "nothing is left on feth7" bash -c "! netstat -rn -f inet | awk '\$1 == \"default\" && \$4 == \"feth7\"' | grep -q ."
  netstat -rn -f inet | grep -E '^(default|0/1|128)'
  stop_up
  disarm_watchdog
  ok "after the network changes a clean stop leaves no exit route" no_halves
  ok "... and no scoped default" no_scoped
  ok "... and IPv6 is no longer refused" bash -c "! netstat -rn -f inet6 | grep -Eq '^(2000::/3|64:ff9b::/32)'"
  same_routes "the routing table is as it was after the network changes" "$BEFORE_EXIT" "$IF"
fi
route -n add default "$REAL_GW" >/dev/null 2>&1
ifconfig feth7 destroy; ifconfig feth8 destroy

echo "---- kill -9 with the exit on"
if exit_up "before kill -9" 90; then
  IF=$(iface_with_ip "$MESH_IP")
  ok "kill -9: the scoped default is in and recorded" bash -c "grep -q '^mac_scoped_if = \"$DEFAULT_IF\"' '$WORK/run/state' && [ -n '$(scoped_lines)' ]"
  kill -KILL "$UP_PID"; wait "$UP_PID" 2>/dev/null; UP_PID=""
  sleep 1
  disarm_watchdog
  ok "kill -9: 0/1 and 128.0/1 went with the interface" no_halves
  ok "kill -9: the scoped default is left in the table" has_scoped
  ok "kill -9: IPv6 stays refused until the next start" v6_refused
  start_up
  eventually "the next start removes it" 20 log_has "removed the scoped default route of an earlier run"
  eventually "meshd up reports it is up (after the kill)" 20 grep -q " is up as " "$WORK/up.log"
  ok "no scoped default is left" no_scoped
  ok "... and IPv6 is no longer refused" bash -c "! netstat -rn -f inet6 | grep -Eq '^(2000::/3|64:ff9b::/32)'"
  stop_up
  same_routes "the routing table is as it was after the kill -9 run" "$BEFORE_EXIT" "$IF"
fi
echo "---- kill -9, and the state file is lost"
if exit_up "before losing the state file" 90; then
  kill -KILL "$UP_PID"; wait "$UP_PID" 2>/dev/null; UP_PID=""
  sleep 1
  disarm_watchdog
  rm -f "$WORK/run/state"
  ok "lost state: IPv6 is refused after the kill" v6_refused
  start_up
  eventually "meshd up reports it is up (lost state)" 20 grep -q " is up as " "$WORK/up.log"
  ok "lost state: the next start takes the reject routes away all the same" bash -c "! netstat -rn -f inet6 | grep -Eq '^(2000::/3|64:ff9b::/32)'"
  stop_up
  # (the scoped default has only the record to go by)
  route -n delete -ifscope "$DEFAULT_IF" -net default "$REAL_GW" >/dev/null 2>&1
  # documented leftover: forwarding stays on and pf enabled, for the record of
  # what they were went with the state file. Put back by hand: the cases below
  # would take them for their own.
  echo "lost state leaves: net.inet.ip.forwarding=$(sysctl -n net.inet.ip.forwarding) pf=$(pf_status)"
  sysctl -w net.inet.ip.forwarding="$PREV_FWD" >/dev/null
  [ "$PREV_PF" = Disabled ] && pfctl -d >/dev/null 2>&1
  ok "lost state: forwarding is put back by hand" test "$(sysctl -n net.inet.ip.forwarding)" = "$PREV_FWD"
  ok "lost state: ... and pf" test "$(pf_status)" = "$PREV_PF"
fi
stop_gw
fi
cp "$WORK/config.toml.plain" "$WORK/node/config.toml"

# ---- TCP fallback transport ---------------------------------------------------
# transport = "tcp" forces the TCP path; the TCP socket is bound to the default
# interface with IP_BOUND_IF like the UDP one, so it bypasses the tunnel
echo "---- transport = tcp against the local lighthouse"
cp "$WORK/node/config.toml" "$WORK/node/config.toml.udp"
printf 'transport = "tcp"\nlighthouse_tcp = "%s:%s"\n' "$LH_BIND" "$TCPPORT" >"$WORK/tcp-head.toml"
cat "$WORK/tcp-head.toml" "$WORK/node/config.toml.udp" >"$WORK/node/config.toml"
start_up
eventually "meshd up reports it is up (tcp)" 20 grep -q " is up as " "$WORK/up.log"
eventually "the lighthouse session is up over tcp" 30 status_has "^lighthouse: .* up (tcp)"
stop_up
cp "$WORK/node/config.toml.udp" "$WORK/node/config.toml"
ok "the routing table is as it was after the tcp run" test "$(route_snapshot)" = "$BASE_ROUTES"

# ---- kill -9 ------------------------------------------------------------------
echo "---- kill -9, then a restart"
start_up
eventually "meshd up reports it is up (to be killed)" 20 grep -q " is up as " "$WORK/up.log"
eventually "the node reaches the lighthouse (to be killed)" 30 lighthouse_up
ok "setup: forwarding is on while running" test "$(sysctl -n net.inet.ip.forwarding)" = 1
kill -KILL "$UP_PID"; wait "$UP_PID" 2>/dev/null; UP_PID=""
sleep 1
ok "kill -9: the dead run's state file is there" test -s "$WORK/run/state"
ok "kill -9: forwarding was left on (documented leftover)" test "$(sysctl -n net.inet.ip.forwarding)" = 1
start_up
eventually "the next start says it is restoring from the dead run's state" 20 log_has "ended without cleaning up"
eventually "meshd up reports it is up again" 20 grep -q " is up as " "$WORK/up.log"
eventually "the node reaches the lighthouse again" 30 lighthouse_up
stop_up
ok "after a clean stop forwarding is back to $PREV_FWD" test "$(sysctl -n net.inet.ip.forwarding)" = "$PREV_FWD"
ok "after a clean stop pf is back to $PREV_PF" test "$(pf_status)" = "$PREV_PF"
ok "after a clean stop the pf anchor is empty" bash -c "[ -z \"\$(pfctl -a com.apple/meshd -s nat 2>/dev/null)\$(pfctl -a com.apple/meshd -s rules 2>/dev/null)\" ]"
ok "after a clean stop the routing table is as it was" test "$(route_snapshot)" = "$BASE_ROUTES"

# ---- a state file that is not meshd's (N8, N9, N10) -----------------------------
echo "---- a corrupt state file, then values that meshd could not have written"
start_up
eventually "the node reaches the lighthouse (state file to be corrupted)" 30 lighthouse_up
kill -KILL "$UP_PID"; wait "$UP_PID" 2>/dev/null; UP_PID=""
sleep 1
echo 'this is not toml {{{' >"$WORK/run/state"
chmod 600 "$WORK/run/state"
start_up
eventually "N8: the node starts with a corrupt state file" 30 lighthouse_up
ok "N8: the garbage was kept as state.corrupt" grep -q 'not toml' "$WORK/run/state.corrupt"
ok "N8: the log says the file is unusable" log_has "state file of an earlier run is unusable"
ok "N8: ... and that forwarding is for the operator to check" log_has "net.inet.ip.forwarding"
stop_up
ok "N8: forwarding was already on when this run started, so it stays on (meshd cannot know the original)" test "$(sysctl -n net.inet.ip.forwarding)" = 1
sysctl -w net.inet.ip.forwarding="$PREV_FWD" >/dev/null
rm -f "$WORK/run/state.corrupt"
start_up
eventually "the node reaches the lighthouse (state file to be edited)" 30 lighthouse_up
kill -KILL "$UP_PID"; wait "$UP_PID" 2>/dev/null; UP_PID=""
sleep 1
sed -i.bak 's|^interface = .*|interface = "bad name; rm"|' "$WORK/run/state"
rm -f "$WORK/run/state.bak"
start_up
eventually "N9: the node starts with an implausible state file" 30 lighthouse_up
ok "N9: the file was refused and kept" test -s "$WORK/run/state.corrupt"
stop_up
rm -f "$WORK/run/state.corrupt"
ok "after N8/N9 the routing table is as it was" test "$(route_snapshot)" = "$BASE_ROUTES"
chmod 777 "$WORK/run"
start_up
sleep 3
ok "N10: a group/world-writable runtime directory: meshd up exits with an error" bash -c "! kill -0 $UP_PID 2>/dev/null"
ok "N10: ... and says why" log_has "writable by group or others"
wait "$UP_PID" 2>/dev/null; UP_PID=""
chmod 700 "$WORK/run"

echo
echo "$PASSES passed, $FAILS failed in $SECONDS s"
if ((FAILS > 0)); then dump; exit 1; fi
exit 0
