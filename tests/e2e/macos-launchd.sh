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
if [ -e "$NODE_DIR" ] || [ -e "$PLIST" ] || launchctl print system/com.meshd >/dev/null 2>&1; then
  echo "meshd is installed on this machine: not touching it" >&2; exit 2
fi
# shellcheck source=tests/e2e/macos-lib.sh
. "$HERE/macos-lib.sh"

LHIP2=198.18.77.2
NAME=lh.meshd-ld.test
installer() { sh "$ROOT/install.sh" "$@" </dev/null; }
# (cleanup of the library runs after this one)
uninstall_all() {
  if [ -e "$PLIST" ] || [ -e "$NODE_DIR" ]; then
    installer --uninstall --yes >>"$WORK/uninstall.log" 2>&1
    launchctl bootout system/com.meshd >/dev/null 2>&1
    rm -rf "$PLIST" "$NODE_DIR" /var/log/meshd.log
  fi
  del_address "$LHIP2" >/dev/null 2>&1
}
trap 'rc=$?; uninstall_all; (exit $rc); cleanup' EXIT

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

info "install as a computer, with the real launchd"
FORWARDING=$(sysctl -n net.inet.ip.forwarding)
(umask 077; echo "$JOIN" >"$WORK/join.txt")
installer --role node --name mac --join-string-file "$WORK/join.txt" --binary "$MESHD" \
  --packaging "$ROOT/packaging" --yes >"$WORK/install.log" 2>&1 &
installing=$!
pending() { "$MESHD" pending --dir "$WORK/lh" | awk '$1 == "mac" { print $3 }'; }
has_pending() { [ -n "$(pending)" ]; }
eventually "the installer's join request is pending" 60 has_pending
ok "approved" "$MESHD" approve mac --code "$(pending)" --dir "$WORK/lh"
if wait "$installing"; then pass "the installer ends well"; else fail "the installer failed"; cat "$WORK/install.log"; fi
MAC=$(mesh_ip mac)
service_pid() { launchctl print system/com.meshd 2>/dev/null | sed -n 's/^[[:space:]]*pid = //p' | head -1; }
ok "launchd runs meshd" test -n "$(service_pid)"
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
if installer --lighthouse "$NAME:$PORT" --yes >"$WORK/moved.log" 2>&1; then pass "the installer takes the new port"
else fail "the installer did not take the new port"; cat "$WORK/moved.log"; fi
ok "... and writes it" grep -q "^lighthouse = \"$NAME:$PORT\"" "$NODE_DIR/config.toml"
eventually "launchd runs meshd" 30 test -n "$(service_pid)"
eventually "status shows the lighthouse at the new port" 40 status_has "^lighthouse: .*:$PORT up"
forget peer
eventually "the peer reaches this machine" 60 heard peer "reply ping $MAC"

info "the lighthouse moves to another address behind the name"
kill -TERM "$LH_PID"; wait "$LH_PID" 2>/dev/null; LH_PID=""
ok "a second address" add_address "$LHIP2"
LHIP=$LHIP2
: >"$WORK/lighthouse.log"
start_lighthouse
point_name "$LHIP2"
eventually "this machine comes back by itself" 150 status_has "^lighthouse: .*$LHIP2:$PORT up"
eventually "the peer is reached" 60 ping1 "$PEER"
LHIP=198.18.77.1

info "uninstall"
if installer --uninstall --yes >"$WORK/uninstall.log" 2>&1; then pass "the uninstaller ends well"
else fail "the uninstaller failed"; cat "$WORK/uninstall.log"; fi
ok "launchd no longer knows the service" bash -c "! launchctl print system/com.meshd"
ok "the launchd file is gone" test ! -e "$PLIST"
ok "no meshd is left running" bash -c "! pgrep -f 'meshd up'"
ok "no route to the mesh remains" bash -c "! netstat -rn -f inet | grep -q '^10\.77'"
ok "the .mesh names are out of /etc/hosts" bash -c "! grep -q '\.mesh$' /etc/hosts"
ok "forwarding is as it was" test "$(sysctl -n net.inet.ip.forwarding)" = "$FORWARDING"
ok "the keys are kept" test -f "$NODE_DIR/node.cert"
finish
