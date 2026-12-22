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
# traffic and no real exit node here.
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
# healthy, change no route, and say `exit: NOT ACTIVE`. A kill -9 run checks the
# next start restores what the dead one changed.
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
MESH_NET=10.77.0.0/24
ROUTE_NET=10.99.0.0/24

if [ "$(uname -s)" != Darwin ]; then echo "this script is for macOS (Linux: netns.sh)" >&2; exit 2; fi
if [ "$(id -u)" != 0 ]; then echo "run as root (sudo)" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi

WORK=$(mktemp -d /tmp/meshd-smoke.XXXXXX)
PASSES=0
FAILS=0
LH_PID=""
UP_PID=""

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
  trap - EXIT INT TERM
  [ -n "$UP_PID" ] && kill -TERM "$UP_PID" 2>/dev/null
  [ -n "$LH_PID" ] && kill -TERM "$LH_PID" 2>/dev/null
  sleep 2
  [ -n "$UP_PID" ] && kill -KILL "$UP_PID" 2>/dev/null
  [ -n "$LH_PID" ] && kill -KILL "$LH_PID" 2>/dev/null
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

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
"$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_BIND:$PORT" --listen-tcp "$LH_BIND:$TCPPORT" >"$WORK/lighthouse.log" 2>&1 &
LH_PID=$!
eventually "the lighthouse is listening" 10 grep -q "listening on" "$WORK/lighthouse.log"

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

# ---- SIGTERM ----------------------------------------------------------------
stop_up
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
echo "$PASSES passed, $FAILS failed"
if ((FAILS > 0)); then dump; exit 1; fi
exit 0
