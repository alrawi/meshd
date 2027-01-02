#!/usr/bin/env bash
# What happens on a real macOS to connections that are open when the exit node
# comes on. Run as root:
#
#     cargo build && cargo build --example player && sudo tests/e2e/macos-oldconn.sh
#
# The real `meshd up` with a played exit node. The connections are on played
# network cards (feth pairs, with macos_played.py behind them), and meshd's pf
# rules go on those cards only (MESHD_TEST_PF_CARDS, which only a debug build
# reads): the computer's own card and its connections are left alone.
#
# A played network is reached by a route of its own while a connection is
# opened; taken out before meshd starts, it leaves that address to the default
# route and then to the exit.
#
# Prints PASS/FAIL per assertion, exits non-zero if any failed.

# No pipefail: see macos-smoke.sh.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEADLINE=${DEADLINE:-1200} # (the CI step has 22 min)
PORT=${PORT:-41870}
export MESHD_TEST_PF_CARDS=feth5,feth3
if [ "$(uname -s)" != Darwin ]; then echo "this script is for macOS" >&2; exit 2; fi
# shellcheck source=tests/e2e/macos-lib.sh
. "$HERE/macos-lib.sh"

OURS=com.apple/meshd-exit
OTHER=com.apple/100.meshd-test # another program's rules, before meshd's
LATER=com.apple/zzz.meshd-test # and after them
OTHER_TOKEN=""
PROGRAMS=()
FWD4=$(sysctl -n net.inet.ip.forwarding)
FWD6=$(sysctl -n net.inet6.ip6.forwarding)
ENDED='^exit: TCP and QUIC connections opened before it came up were ended'
# (before macOS 26 not those of programs on macOS's own network code)
[ "$(uname -r | cut -d. -f1)" -ge 25 ] ||
  ENDED+=", but not those of programs on macOS's own network code \(Safari, Mail\): restart these"
ENDED+='; other UDP opened before may go on directly$'

now() { python3 -I -c 'import time; print("%.3f" % time.time())'; }
ether() { ifconfig "$1" | awk '$1 == "ether" { print $2 }'; }
card_up() { # n: feth<n> with feth<n+1> behind it
  local c=feth$1 far=feth$(($1 + 1))
  ifconfig "$c" create && ifconfig "$far" create && ifconfig "$c" peer "$far" &&
    ifconfig "$c" inet "10.20$1.0.1/24" up && ifconfig "$c" inet6 "2001:db8:c$1::1" prefixlen 64 &&
    ifconfig "$far" up || return 1
  : >"$WORK/commands$1"
  python3 -I "$HERE/macos_played.py" "$far" "$(ether "$far")" "$(ether "$c")" "$WORK/commands$1" \
    "10.20$1.0.2" "10.20$1.0.3" "2001:db8:c$1::2" "2001:db8:c$1::3" >"$WORK/played$1.log" 2>&1 &
  PROGRAMS+=($!)
  # (what a socket bound to this card uses)
  route -n add -ifscope "$c" -net 203.0.113.0/24 "10.20$1.0.2" >/dev/null &&
    route -n add -inet6 -ifscope "$c" -net 2001:db8:beef::/48 "2001:db8:c$1::2" >/dev/null
}
beyond_by_card() {
  route -n add -net 203.0.113.0/24 10.205.0.2 >/dev/null &&
    route -n add -inet6 -net 2001:db8:beef::/48 2001:db8:c5::2 >/dev/null
}
beyond_by_exit() {
  route -n delete -net 203.0.113.0/24 >/dev/null 2>&1
  route -n delete -inet6 -net 2001:db8:beef::/48 >/dev/null 2>&1
}
programs() { # log spec...
  local log=$1; shift
  python3 -I "$HERE/macos_sockets.py" "$@" >>"$WORK/$log" 2>&1 &
  PROGRAMS+=($!)
}
stop_programs() {
  [ ${#PROGRAMS[@]} -eq 0 ] || { kill "${PROGRAMS[@]}" 2>/dev/null; wait "${PROGRAMS[@]}" 2>/dev/null; }
  PROGRAMS=()
}
cards_down() {
  stop_programs
  beyond_by_exit
  local i
  for i in feth5 feth6 feth3 feth4; do ifconfig "$i" destroy 2>/dev/null; done
}
at_exit() {
  cards_down
  sysctl -w net.link.fake.nxattach=0 net.link.fake.user_access=0 net.link.fake.hwcsum=0 >/dev/null 2>&1
  pfctl -a "$OTHER" -F all >/dev/null 2>&1
  pfctl -a "$LATER" -F all >/dev/null 2>&1
  pfctl -a "$OURS" -F all >/dev/null 2>&1
  [ -z "$OTHER_TOKEN" ] || pfctl -X "$OTHER_TOKEN" >/dev/null 2>&1
  [ ! -e "$WORK/main-replaced" ] || pfctl -f /etc/pf.conf >/dev/null 2>&1
  sysctl -w net.inet.ip.forwarding="$FWD4" net.inet6.ip6.forwarding="$FWD6" >/dev/null
}

said() { # log name word [since]: lines of that
  awk -v n="$2" -v w="$3" -v t="${4:-0}" '$1 > t && $2 == n && $3 == w' "$WORK/$1"
}
is_ended() { said "$1" "$2" error "${3:-0}" | grep -q . || said "$1" "$2" closed "${3:-0}" | grep -q .; }
goes_on() { # log name since
  ! is_ended "$1" "$2" && { said "$1" "$2" alive "$3" | grep -q . || said "$1" "$2" answered "$3" | grep -q .; }
}
answered() { said "$1" "$2" answered | grep -q .; }
got_since() { awk -v n="$1" -v t="$2" '$1 > t && $2 == "server" && $3 == "got" && $4 == n' "$WORK/server.log" | grep -q .; }
not_got_since() { ! got_since "$@"; }
pf_status() { pfctl -s info 2>/dev/null | awk '/^Status:/ { print $2 }'; }
anchor() { pfctl -a "$OURS" -s rules 2>/dev/null; }
anchor_has() { anchor | grep -q -- "$1"; }
anchor_empty() { [ -z "$(anchor)" ]; }
exit_on() { status_has '^exit: ACTIVE'; }
exit_off() { status_has '^exit: NOT ACTIVE'; }
tells_ended() { status | grep -q "$ENDED"; }
# one new connection from a card: a line there and back
from_card() { # card address port
  python3 -I -c '
import socket, sys
s = socket.socket()
s.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(sys.argv[1]))
s.settimeout(3)
s.connect((sys.argv[2], int(sys.argv[3])))
s.sendall(b"hello\n")
sys.exit(0 if s.recv(100) else 1)
' "$@"
}
not_from_card() { ! from_card "$@"; }
# whether something with this in it left feth5 after a time
left_card() { awk -v w="$1" -v t="$2" '$1 > t && $2 == "rx" && index($0, w)' "$WORK/played5.log" | grep -q .; }
not_left_card() { ! left_card "$@"; }
left_between() { awk -v w="$1" -v a="$2" -v b="$3" '$1 > a && $1 < b && $2 == "rx" && index($0, w)' "$WORK/played5.log" | grep -q .; }
later() { awk -v t="$1" -v d="$2" 'BEGIN { printf "%.3f", t + d }'; }
# a main ruleset of the owner's, with these rules before Apple's anchors
owners_main() {
  : >"$WORK/main-replaced"
  {
    printf '%s-anchor "com.apple/*"\n' scrub nat rdr
    printf '%s\n' "$@" 'anchor "com.apple/*"'
  } | pfctl -f - >/dev/null 2>&1
}
main_back() { pfctl -f /etc/pf.conf >/dev/null 2>&1 && rm -f "$WORK/main-replaced"; }
mismatches() { pfctl -vs info 2>/dev/null | awk '$1 == "state-mismatch" { print $2 }'; }
show() { for f in "$@"; do echo "---- $f"; head -60 "$WORK/$f"; done; }

# the connections that are open before the exit
open_old() {
  rm -f "$WORK/go" "$WORK/old.log" "$WORK/server.log"
  beyond_by_card || { fail "(setup) routes to the played network"; finish; }
  programs server.log serve 2222
  sleep 0.5
  local w="wait=$WORK/go"
  programs old.log \
    "tcp4,tcp,203.0.113.9,8000,$w" "tcp4b,tcp,203.0.113.9,8000,if=feth5,$w" \
    "tcp6,tcp,2001:db8:beef::9,8000,$w" "tcp6b,tcp,2001:db8:beef::9,8000,if=feth5,$w" \
    "card2,tcp,203.0.113.9,8000,if=feth3,$w" \
    "lan4,tcp,10.205.0.3,8000,$w" "lan6,tcp,2001:db8:c5::3,8000,$w" \
    wg4,udp,203.0.113.9,443,if=feth5 wg6,udp,2001:db8:beef::9,443,if=feth5 \
    wgpush,udp,203.0.113.9,443,if=feth5 u9999,udp,203.0.113.9,9999,if=feth5
  echo "in-beyond 203.0.113.77 10.205.0.1 2222" >>"$WORK/commands5"
  echo "in-lan 10.205.0.3 10.205.0.1 2222" >>"$WORK/commands5"
  local n
  for n in tcp4 tcp4b tcp6 tcp6b card2 lan4 lan6 wg4 wg6 wgpush u9999; do
    eventually "(before) $n is open and answered" 10 answered old.log "$n"
  done
  eventually "(before) a connection from beyond to this machine" 10 got_since in-beyond 0
  eventually "(before) a connection from the local network to this machine" 10 got_since in-lan 0
}
# the exit comes on, and the old connections are used again
exit_in() {
  arm_watchdog 250
  # (the held connections send nothing meanwhile; the exit route comes in over
  # the default, as for any address out there)
  beyond_by_exit
  start_up --exit-node gw
  setup "the exit is active" 45 exit_on
  ACTIVE_AT=$SECONDS
  sleep 2
  GO=$(now)
  touch "$WORK/go"
  sleep 6
}

# ---- the mesh ---------------------------------------------------------------
init_mesh
start_lighthouse
# (10.205.0.0/24, the played card's network: this Mac is a subnet router for it,
# so that computers of the mesh reach it by the card's address)
enroll mac --exit --routes 10.99.0.0/24,10.205.0.0/24
enroll peer
enroll gw --exit
for n in mac gw peer; do
  configure "$n" "lighthouse_tcp = \"$LHIP:$TCPPORT\""
done
configure mac "listen_port = $((PORT + 3))"
configure mac "refresh_secs = 3"
MAC=$(mesh_ip mac)
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/nodes/mac/config.toml"
cp "$WORK/nodes/mac/config.toml" "$WORK/config.toml.mac"
start_player gw
start_player peer
sw_vers
pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -f /etc/pf.conf >/dev/null 2>&1
PF_BEFORE=$(pf_status)
echo "before: pf=$PF_BEFORE forwarding=$FWD4 $FWD6"
export MESHD_TEST_PF_CARDS=none
echo "#### without the rules"
# ---- a card with the path of macOS's own network code ------------------------
# (first: once any rules but Apple's are in pf, macOS gives that path to no new
# connection)
info "Network.framework on a card that takes its user-space path"
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
swiftc -O -o "$WORK/nw" "$HERE/macos-nw.swift" || { fail "(setup) the Swift program"; finish; }
sysctl -w net.link.fake.nxattach=1 net.link.fake.user_access=1 >/dev/null
card_up 5 || { fail "(setup) a played card"; finish; }
sleep 3
rm -f "$WORK/go"
beyond_by_card
"$WORK/nw" nw4 203.0.113.9 8000 >"$WORK/nw.log" 2>&1 &
NW=$!
PROGRAMS+=("$NW")
sleep 4
ok "(setup) it is on that path" bash -c "lsof -nP -p $NW 2>/dev/null | grep -qE 'CHAN +flowsw'"
echo "---- anchors"; pfctl -a com.apple -s Anchors 2>/dev/null
ok "(control) its data left the card" left_card nw4 0
# The card's route to the far end stays, so that nothing but meshd's rules can
# end the connection; no forwarding, whose rules would go in before them
configure mac 'forward = false'
rm -f "$WORK/full"
arm_watchdog 250
# a start and a stop with no exit load nothing of meshd's, and make no anchor
T=$(now)
start_up
setup "meshd is up with no exit" 45 is_up
sleep 5
ok "with a meshd that has no exit, its data still leaves the card" left_card nw4 "$(later "$T" 4)"
stop_up
T=$(now)
sleep 3
ok "... and after that one's stop" left_card nw4 "$(later "$T" 1)"
(
  for _ in $(seq 1 600); do
    if anchor_has "block return-rst"; then now >"$WORK/full"; break; fi
    sleep 0.1
  done
) &
POLL=$!
START=$(now)
start_up --exit-node gw
setup "the exit is active" 45 exit_on
sleep 6
kill "$POLL" 2>/dev/null
wait "$POLL" 2>/dev/null
ok "the rules went in" test -s "$WORK/full"
FULL=$(cat "$WORK/full" 2>/dev/null || now)
ok "its data still left the card while meshd started, before the rules" left_between nw4 "$START" "$FULL"
ok "... and none from a second after they were in" not_left_card nw4 "$(later "$FULL" 1)"
ok "status says they were ended" tells_ended
show nw.log
stop_up
disarm_watchdog
cards_down
sysctl -w net.link.fake.nxattach=0 net.link.fake.user_access=0 >/dev/null

export MESHD_TEST_PF_CARDS=feth5,feth3
echo "#### with the rules"
# ---- a card with the path of macOS's own network code ------------------------
# (first: once any rules but Apple's are in pf, macOS gives that path to no new
# connection)
info "Network.framework on a card that takes its user-space path"
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
swiftc -O -o "$WORK/nw" "$HERE/macos-nw.swift" || { fail "(setup) the Swift program"; finish; }
sysctl -w net.link.fake.nxattach=1 net.link.fake.user_access=1 >/dev/null
card_up 5 || { fail "(setup) a played card"; finish; }
sleep 3
rm -f "$WORK/go"
beyond_by_card
"$WORK/nw" nw4 203.0.113.9 8000 >"$WORK/nw.log" 2>&1 &
NW=$!
PROGRAMS+=("$NW")
sleep 4
ok "(setup) it is on that path" bash -c "lsof -nP -p $NW 2>/dev/null | grep -qE 'CHAN +flowsw'"
echo "---- anchors"; pfctl -a com.apple -s Anchors 2>/dev/null
ok "(control) its data left the card" left_card nw4 0
# The card's route to the far end stays, so that nothing but meshd's rules can
# end the connection; no forwarding, whose rules would go in before them
configure mac 'forward = false'
rm -f "$WORK/full"
arm_watchdog 250
# a start and a stop with no exit load nothing of meshd's, and make no anchor
T=$(now)
start_up
setup "meshd is up with no exit" 45 is_up
sleep 5
ok "with a meshd that has no exit, its data still leaves the card" left_card nw4 "$(later "$T" 4)"
stop_up
T=$(now)
sleep 3
ok "... and after that one's stop" left_card nw4 "$(later "$T" 1)"
(
  for _ in $(seq 1 600); do
    if anchor_has "block return-rst"; then now >"$WORK/full"; break; fi
    sleep 0.1
  done
) &
POLL=$!
START=$(now)
start_up --exit-node gw
setup "the exit is active" 45 exit_on
sleep 6
kill "$POLL" 2>/dev/null
wait "$POLL" 2>/dev/null
ok "the rules went in" test -s "$WORK/full"
FULL=$(cat "$WORK/full" 2>/dev/null || now)
ok "its data still left the card while meshd started, before the rules" left_between nw4 "$START" "$FULL"
ok "... and none from a second after they were in" not_left_card nw4 "$(later "$FULL" 1)"
ok "status says they were ended" tells_ended
show nw.log
stop_up
disarm_watchdog
cards_down
sysctl -w net.link.fake.nxattach=0 net.link.fake.user_access=0 >/dev/null

finish
