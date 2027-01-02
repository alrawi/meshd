#!/usr/bin/env bash
# The installer's macOS part with the real launchd (tests/install/ uses a fake
# launchctl), and a lighthouse that moves (Linux: move.sh). Run as root on a
# machine that has no meshd installed: it installs, moves and uninstalls.
#
#     cargo build && cargo build --example player && sudo tests/e2e/macos-launchd.sh

set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
PORT=${PORT:-41860}
NODE_DIR=/etc/meshd
PLIST=/Library/LaunchDaemons/com.meshd.plist

if [ "$(uname -s)" != Darwin ]; then echo "this script is for macOS" >&2; exit 2; fi
if launchctl print system/com.meshd >/dev/null 2>&1; then
  echo "not run: meshd is installed on this computer, and this test would take it out" >&2; exit 2
fi
DEADLINE=${DEADLINE:-420} # (80 s when all is well; the CI step has 8 min)
LOG_WAS=""
[ ! -e /var/log/meshd.log ] || LOG_WAS=1
# shellcheck source=tests/e2e/macos-lib.sh
. "$HERE/macos-lib.sh"

# (another network: a second alias on the first one's network gets no route of
# its own on macOS, and the machine asks on the wire for its own address)
LHIP2=198.18.78.1
NAME=lh.meshd-ld.test
installer() { sh "$ROOT/install.sh" "$@" </dev/null; }
# an installer under way, with what it started
kill_tree() { # pid
  local c
  for c in $(pgrep -P "$1"); do kill_tree "$c"; done
  kill "$1" 2>/dev/null
}
installing=""
installer_started=""
# (the library's clean-up calls this, whatever ended the script)
at_exit() {
  [ -z "$installing" ] || kill_tree "$installing"
  # (whenever it was started: the program is in place before /etc/meshd is)
  if [ -n "$installer_started" ]; then
    installer --uninstall --yes >>"$WORK/uninstall.log" 2>&1
    launchctl bootout system/com.meshd >/dev/null 2>&1
    rm -rf "$PLIST" "$NODE_DIR"
    [ -n "$LOG_WAS" ] || rm -f /var/log/meshd.log
  fi
  # (the lighthouse before its address goes: without it, it cannot end)
  end_process "$LH_PID" 10
  LH_PID=""
  del_address "$LHIP2" >/dev/null 2>&1
}

point_name() { # address
  grep -v " $NAME # meshd-peers\$" /etc/hosts >"$WORK/hosts"
  echo "$1 $NAME # meshd-peers" >>"$WORK/hosts"
  cat "$WORK/hosts" >/etc/hosts
  flush_names
}
point_name "$LHIP"
init_mesh "$NAME:$PORT"
start_lighthouse
enroll peer
PEER=$(mesh_ip peer)
start_player peer
# (the player's own status: meshd's is in the default runtime directory)
peer_status_has() { grep -q -- "$1" "$WORK/run-peer/status" 2>/dev/null; }
# what meshd under launchd says, for a failed check
said() {
  echo "---- status"; status
  echo "---- /var/log/meshd.log"; tail -n 60 /var/log/meshd.log
  echo "---- the lighthouse's log"; tail -n 30 "$WORK/lighthouse.log"
  echo "---- routes and ARP"; netstat -rn -f inet | grep '198\.18'; arp -an | grep '198\.18'
  echo "---- on the wire (10 s)"
  local i
  for i in lo0 "$DEFAULT_IF"; do
    tcpdump -l -nn -i "$i" "udp port $PORT" >"$WORK/said-$i" 2>/dev/null &
    CAPTURES="$CAPTURES $!"
  done
  sleep 10; kill $CAPTURES 2>/dev/null; wait $CAPTURES 2>/dev/null; CAPTURES=""
  for i in lo0 "$DEFAULT_IF"; do echo "-- $i"; head -12 "$WORK/said-$i"; done
  echo "---- the control"; python3 -I "$HERE/macos_echo.py" "$DEFAULT_IF" "$LHIP"
  echo "---- the name"; dscacheutil -q host -a name "$NAME"
  python3 -I -c 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))' "$NAME"
}
# wait long enough to know how long it takes; it passes within `limit` seconds
timed() { # description limit cmd...
  local d=$1 limit=$2 start=$SECONDS; shift 2
  while ! "$@" >/dev/null 2>&1; do
    if ((SECONDS - start > limit + 30)); then fail "$d (not after $((limit + 30)) s)"; said; return 1; fi
    sleep 1
  done
  local took=$((SECONDS - start))
  if ((took <= limit)); then pass "$d ($took s)"; else fail "$d (took $took s, more than $limit)"; said; fi
}

info "install as a computer, with the real launchd"
(umask 077; echo "$JOIN" >"$WORK/join.txt")
installer_started=1
installer --role node --name mac --join-string-file "$WORK/join.txt" --binary "$MESHD" \
  --packaging "$ROOT/packaging" --yes >"$WORK/install.log" 2>&1 &
installing=$!
pending() { "$MESHD" pending --dir "$WORK/lh" | awk '$1 == "mac" { print $3 }'; }
has_pending() { [ -n "$(pending)" ]; }
if ! eventually "(setup) the installer's join request is pending" 60 has_pending ||
  ! "$MESHD" approve mac --code "$(pending)" --dir "$WORK/lh" >"$WORK/approve-mac.log" 2>&1; then
  cat "$WORK/install.log"; fail "(setup) this computer is approved"; finish
fi
if wait "$installing"; then pass "the installer ends well"; else fail "(setup) the installer failed"; cat "$WORK/install.log"; finish; fi
installing=""
MAC=$(mesh_ip mac)
service_pid() { launchctl print system/com.meshd 2>/dev/null | sed -n 's/^[[:space:]]*pid = //p' | head -1; }
runs() { [ -n "$(service_pid)" ]; }
eventually "launchd runs meshd" 10 runs
eventually "status shows the lighthouse" 30 status_has '^lighthouse: .* up'
eventually "the peer is reached" 30 ping1 "$PEER"
probes peer "ping $MAC"
eventually "the peer reaches this machine" 20 heard peer "reply ping $MAC"

info "kill -9: launchd starts it again"
old=$(service_pid)
kill -KILL "$old"
again() { local p; p=$(service_pid); [ -n "$p" ] && [ "$p" != "$old" ]; }
eventually "launchd started a new one" 40 again
forget peer
eventually "the peer reaches this machine again" 30 heard peer "reply ping $MAC"
eventually "... and this machine the peer" 20 ping1 "$PEER"

info "the lighthouse moves to another port"
ok "new address in the lighthouse's join strings" "$MESHD" lighthouse endpoint "$NAME:$((PORT + 5))" --dir "$WORK/lh"
kill -TERM "$LH_PID"; wait "$LH_PID" 2>/dev/null; LH_PID=""
PORT=$((PORT + 5)); TCPPORT=$((PORT + 1))
: >"$WORK/lighthouse.log"
start_lighthouse
# the other computer is told first: what is timed is this Mac
stop_player peer
ok "the other computer takes the new port" "$MESHD" lighthouse-address "$NAME:$PORT" --dir "$WORK/nodes/peer"
start_player peer
eventually "... and is connected there" 30 peer_status_has "^lighthouse: .*:$PORT up"
if installer --lighthouse "$NAME:$PORT" --yes >"$WORK/moved.log" 2>&1; then pass "the installer takes the new port"
else fail "the installer did not take the new port"; cat "$WORK/moved.log"; fi
ok "... and writes it" grep -q "^lighthouse = \"$NAME:$PORT\"" "$NODE_DIR/config.toml"
eventually "launchd runs meshd" 30 runs
timed "status shows the lighthouse at the new port" 40 status_has "^lighthouse: .*:$PORT up"
forget peer
timed "... and the peer reaches this machine" 15 heard peer "reply ping $MAC"

info "the lighthouse moves to another address behind the name"
kill -TERM "$LH_PID"; wait "$LH_PID" 2>/dev/null; LH_PID=""
second=""
for a in "$LHIP2" 198.19.2.1 203.0.113.77; do
  if add_address "$a" && python3 -I "$HERE/macos_echo.py" "$DEFAULT_IF" "$a"; then second=$a; break; fi
  del_address "$a" >/dev/null 2>&1
  echo "setup: $a does not answer a socket bound to $DEFAULT_IF"
done
if [ -z "$second" ]; then
  fail "setup: no second address of this machine answers a socket bound to $DEFAULT_IF: the move to another address cannot be checked"
else
pass "(control) $second answers a socket bound to $DEFAULT_IF"
LHIP2=$second
LHIP=$LHIP2
: >"$WORK/lighthouse.log"
start_lighthouse
point_name "$LHIP2"
moved_at=$SECONDS
# (35 s of silence before a session is given up, then the name is looked up)
timed "this machine comes back by itself" 120 status_has "^lighthouse: .*$LHIP2:$PORT up"
timed "... and so does the other computer" 120 peer_status_has "^lighthouse: .*$LHIP2:$PORT up"
echo "from the move to both back: $((SECONDS - moved_at)) s"
eventually "the peer is reached" 60 ping1 "$PEER"
LHIP=198.18.77.1
fi

info "uninstall"
# what is to be gone afterwards is there now, or its absence says nothing
there() {
  launchctl print system/com.meshd >/dev/null 2>&1 && test -e "$PLIST" && pgrep -f 'meshd up' >/dev/null &&
    netstat -rn -f inet | grep -q '^10\.77' && grep -q '\.mesh$' /etc/hosts
}
if eventually "(setup) service, launchd file, process, route and names are there" 30 there; then
  if installer --uninstall --yes >"$WORK/uninstall.log" 2>&1; then pass "the uninstaller ends well"
  else fail "the uninstaller failed"; cat "$WORK/uninstall.log"; fi
  ok "launchd no longer knows the service" bash -c "! launchctl print system/com.meshd"
  ok "the launchd file is gone" test ! -e "$PLIST"
  ok "no meshd up is left running" bash -c "! pgrep -f 'meshd up'"
  ok "no route to the mesh remains" bash -c "! netstat -rn -f inet | grep -q '^10\.77'"
  ok "the .mesh names are out of /etc/hosts" bash -c "! grep -q '\.mesh$' /etc/hosts"
  ok "the keys are kept" test -f "$NODE_DIR/node.cert"
fi
finish
