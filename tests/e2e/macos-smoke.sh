#!/usr/bin/env bash
# macOS smoke test of `meshd up`. Run as root (it creates a utun interface):
#
#     cargo build && sudo tests/e2e/macos-smoke.sh
#
# One machine, no NAT: a lighthouse on 127.0.0.1, one node enrolled through the
# real CLI (join, pending, approve --code) with a subnet route in its
# certificate, so the node is a router and the forwarding and `pf` code runs
# too. Loopback endpoints are filtered for peers in production, which does not
# matter here: only the node's session with the lighthouse is needed.
#
# Asserts: the utun interface carries the mesh address, the mesh network is
# routed through it, pinging our own mesh address works, `meshd status` shows
# the lighthouse connected, IPv4 forwarding is on and the pf anchor holds the
# NAT rule; then, after SIGTERM, the process exits 0 and the interface, the
# routes, the pf anchor and the forwarding setting are all back as before.
#
# Prints PASS/FAIL per assertion, exits non-zero if any failed, prints the logs
# on failure, and cleans up after itself. KEEP=1 keeps the work directory.

set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
PORT=${PORT:-41820}
LH_BIND=${LH_BIND:-127.0.0.1}      # set to the primary interface address if loopback is refused
MESH_NET=10.77.0.0/24
ROUTE_NET=10.99.0.0/24

if [ "$(uname -s)" != Darwin ]; then echo "this script is for macOS (Linux: netns.sh)" >&2; exit 2; fi
if [ "$(id -u)" != 0 ]; then echo "run as root (sudo)" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi

WORK=$(mktemp -d /tmp/meshd-smoke.XXXXXX)
mkdir -p "$WORK/run"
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
lighthouse_up() { "$MESHD" status --dir "$WORK/node" 2>/dev/null | grep -q '^lighthouse: .* up'; }
pf_status() { pfctl -s info 2>&1 | awk '/^Status:/ { print $2 }'; }

PREV_FWD=$(sysctl -n net.inet.ip.forwarding)
PREV_PF=$(pf_status)
echo "before: net.inet.ip.forwarding=$PREV_FWD pf=$PREV_PF"

# ---- lighthouse and enrollment -------------------------------------------
"$MESHD" lighthouse init --dir "$WORK/lh" --network "$MESH_NET" --endpoint "$LH_BIND:$PORT" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
if [ -z "$JOIN" ]; then cat "$WORK/init.out"; fail "lighthouse init printed a join string"; dump; exit 1; fi
pass "lighthouse init printed a join string"
"$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_BIND:$PORT" >"$WORK/lighthouse.log" 2>&1 &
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

# ---- meshd up ---------------------------------------------------------------
"$MESHD" up --dir "$WORK/node" >"$WORK/up.log" 2>&1 &
UP_PID=$!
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
eventually "meshd status shows the lighthouse connected" 30 lighthouse_up
ok "the node did not leave routes of its own to the lighthouse (no exit node)" bash -c "! netstat -rn -f inet | grep -q '^0/1 '"

# a router: forwarding on, NAT rule in the pf anchor
ok "IPv4 forwarding is on" test "$(sysctl -n net.inet.ip.forwarding)" = 1
ok "pf is enabled" test "$(pf_status)" = Enabled
eventually "the pf anchor com.apple/meshd holds the NAT rule" 10 bash -c "pfctl -a com.apple/meshd -s nat 2>&1 | grep -q 'nat on .*10.77.0.0/24 to any -> ('"

# ---- SIGTERM ----------------------------------------------------------------
kill -TERM "$UP_PID"
for _ in $(seq 1 30); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 1; done
if kill -0 "$UP_PID" 2>/dev/null; then
  kill -KILL "$UP_PID"; fail "meshd up exits within 30 s of SIGTERM"
else
  wait "$UP_PID"; rc=$?
  if [ "$rc" = 0 ]; then pass "meshd up exits with status 0 on SIGTERM"; else fail "meshd up exited with status $rc on SIGTERM"; fi
fi
UP_PID=""
grep -q "meshd: stopped" "$WORK/up.log" && pass "meshd up logged a clean stop" || fail "meshd up did not log a clean stop"
if [ -n "$IF" ]; then ok "the interface $IF is gone" bash -c "! ifconfig '$IF'"; fi
ok "no route to the mesh network remains" bash -c "! netstat -rn -f inet | grep -q '^10.77.0'"
ok "the pf anchor is empty again" bash -c "[ -z \"\$(pfctl -a com.apple/meshd -s nat 2>/dev/null)\" ]"
ok "net.inet.ip.forwarding is back to $PREV_FWD" test "$(sysctl -n net.inet.ip.forwarding)" = "$PREV_FWD"
ok "pf is back to $PREV_PF" test "$(pf_status)" = "$PREV_PF"

echo
echo "$PASSES passed, $FAILS failed"
if ((FAILS > 0)); then dump; exit 1; fi
exit 0
