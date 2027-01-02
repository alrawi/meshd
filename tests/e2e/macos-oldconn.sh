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
# (what follows forwards again)
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"

card_up 5 || { fail "(setup) a played card"; finish; }
card_up 3 || { fail "(setup) a second played card"; finish; }
sleep 3 # (IPv6 addresses are tentative for a moment)

# ---- without the rules: old connections go on by the card -------------------
info "(control) the same with no card to put rules on, as 1.0 does it"
open_old
MESHD_TEST_PF_CARDS=none
exit_in
MESHD_TEST_PF_CARDS=feth5,feth3
for n in tcp4b tcp6b card2 lan4; do
  ok "(control) $n goes on by the card under the exit" goes_on old.log "$n" "$GO"
done
ok "(control) the connection from beyond goes on" got_since in-beyond "$GO"
ok "(control) nothing of meshd's is in the anchor" anchor_empty
ok "(control) status says they may go on" status_has '^exit: connections opened before it came up may still go out directly'
show old.log
stop_up
disarm_watchdog
cards_down

# ---- pf was off; this Mac is a router and an exit node itself ----------------
info "the rules; forwarding on"
card_up 5 && card_up 3 || { fail "(setup) the played cards"; finish; }
sleep 3
open_old
exit_in
ok "forwarding is on" test "$(sysctl -n net.inet.ip.forwarding)" = 1
echo "---- rules"; anchor
echo "---- references"; pfctl -s References 2>/dev/null
for n in tcp4 tcp4b tcp6 tcp6b card2; do
  eventually "$n, open before the exit, is ended" 10 is_ended old.log "$n"
done
ok "the local network survives (IPv4)" goes_on old.log lan4 "$GO"
ok "the local network survives (IPv6)" goes_on old.log lan6 "$GO"
ok "the connection from beyond is cut" not_got_since in-beyond "$GO"
ok "UDP 443 stays out though the server goes on sending" not_left_card wgpush "$(later "$GO" 1)"
ok "the connection from the local network goes on" got_since in-lan "$GO"
ok "other UDP opened before goes on directly" goes_on old.log u9999 "$GO"
ok "UDP to port 443 is blocked" said old.log wg4 error
ok "UDP to port 443 is blocked (IPv6)" said old.log wg6 error
ok "status says they were ended" tells_ended
# its answer leaves by the tunnel from the card's address
forget peer
probes peer "syn 10.205.0.1 2222"
eventually "a computer of the mesh that reaches this Mac by its card's address is answered" 15 \
  heard peer "reply syn 10.205.0.1 "
probes peer
echo "---- the tunnel"; ifconfig "$(route_iface "$(mesh_ip gw)")"
ok "... and the log" grep -q "EXIT NODE ACTIVE: new IPv4 connections.* were ended" "$WORK/up.log"
ok "meshd's forwarding rules are in beside these" bash -c "pfctl -a com.apple/meshd -s nat 2>/dev/null | grep -q '^nat '"
echo "---- counters"; pfctl -a "$OURS" -vs rules 2>/dev/null
# (forwarding on, macOS leads an old connection into the tunnel with the card's
# address: the rule there is what ends it)
in_tunnel() { pfctl -a "$OURS" -vs rules 2>/dev/null | grep -A1 'on utun.* proto tcp from 10.205.0.1 ' | grep -q 'Packets: [1-9]'; }
ok "the rule on the tunnel met an old connection" in_tunnel
IF=$(route_iface 203.0.113.9)
ok "an address of the played network now leads into the tunnel" test "$IF" != feth5
ok "... and a new connection there goes through the exit node" echo_from 203.0.113.9 80 gw "$MAC"
ok "a new connection bound to the card is let through" from_card feth5 203.0.113.9 8000

info "another program's block after meshd's rules still counts"
ok "(control) port 8001 answers" from_card feth5 203.0.113.9 8001
echo 'block return out quick on feth5 proto tcp from any to any port = 8001' | pfctl -a "$LATER" -f - >/dev/null 2>&1
ok "its block is in effect" not_from_card feth5 203.0.113.9 8001
ok "(control) and port 8000 still answers" from_card feth5 203.0.113.9 8000
pfctl -a "$LATER" -F all >/dev/null 2>&1

info "a large window from outside, whose state is made by our answer"
disarm_watchdog
arm_watchdog 450
python3 -I "$HERE/macos_bulk.py" serve 2223 20000000 >"$WORK/give.log" 2>&1 &
PROGRAMS+=($!)
sleep 1
MISMATCH=$(mismatches)
# (under the exit an address out there is answered into the tunnel unless a
# route of the card's says otherwise)
route -n add -host 203.0.113.77 10.205.0.2 >/dev/null
python3 -I "$HERE/macos_bulk.py" feth6 "$(ether feth6)" "$(ether feth5)" \
  203.0.113.77 10.205.0.1 2223 20000000 >"$WORK/bulk.log" 2>&1
BULK=$?
cat "$WORK/bulk.log"
ok "20 MB arrive, window scale 7" test "$BULK" = 0
ok "... and pf took none of it for bad ($MISMATCH, $(mismatches))" test "$(mismatches)" = "$MISMATCH"
route -n delete -host 203.0.113.77 >/dev/null 2>&1
disarm_watchdog
arm_watchdog 250

info "UDP to port 443 goes on once the time is up"
udp_back() { [ "$(said old.log wg4 answered | wc -l)" -ge 2 ] && [ "$(said old.log wg6 answered | wc -l)" -ge 2 ]; }
eventually "the WireGuard-like exchanges on port 443 are answered again" 100 udp_back
ok "... not before 80 s ($((SECONDS - ACTIVE_AT)) s)" test $((SECONDS - ACTIVE_AT)) -ge 80
ok "nothing about UDP is left in the rules" bash -c "! pfctl -a $OURS -s rules 2>/dev/null | grep -q 'proto udp'"
ok "the rules for TCP stay" anchor_has "block return-rst out on feth5"

info "the rules follow the cards, and come back if removed"
ifconfig feth3 destroy
eventually "a card that is gone leaves the rules" 15 bash -c "! pfctl -a $OURS -s rules 2>/dev/null | grep -q feth3"
ifconfig feth4 destroy 2>/dev/null
card_up 3
eventually "a card that comes is ruled" 15 anchor_has "on feth3"
pfctl -a "$OURS" -F all >/dev/null 2>&1
eventually "rules flushed behind meshd's back are put back" 15 anchor_has "block return-rst"

info "the main ruleset is replaced while the exit is on"
: >"$WORK/main-replaced"
echo 'pass all' | pfctl -f - >/dev/null 2>&1
eventually "status says they could not be ended" 15 status_has 'they could not be ended: .*com.apple'
main_back
eventually "... and that they were, once it is back" 20 tells_ended

info "the exit goes out and comes back"
disarm_watchdog
arm_watchdog 250
if vpn_up && vpn_takes 128.0.0.0/1; then
  eventually "another VPN takes the exit route: status says not active" 30 exit_off
  eventually "... the rules are out" 10 anchor_empty
  ok "... and no reference for them is recorded" bash -c "! grep -q -e '^mac_exit_pf = true' -e '^mac_exit_pf_token' '$WORK/run/state'"
  vpn_gives 128.0.0.0/1
  vpn_down
  eventually "the exit is back" 45 exit_on
  eventually "... and the rules with it" 10 anchor_has "block return-rst"
else
  fail "(setup) another VPN"
fi

info "a restart with the exit on (as launchctl kickstart -k does it)"
disarm_watchdog
arm_watchdog 250
rm -f "$WORK/new.log"
programs new.log tun,tcp,203.0.113.9,8000 "bound,tcp,203.0.113.9,8000,if=feth5"
eventually "a connection begun through the tunnel" 10 answered new.log tun
eventually "a new connection bound to the card" 10 answered new.log bound
stop_up
programs new.log "down,tcp,203.0.113.9,8000,if=feth5"
sleep 2
start_up --exit-node gw
eventually "the exit is active again" 45 exit_on
T=$(now)
sleep 12
show new.log
ok "the connection begun through the tunnel is not cut" goes_on new.log tun "$T"
# (said in INSTALL.md: the states are ended each time the exit comes on)
ok "a restart ends a bound connection once more" is_ended new.log bound
ok "one opened while meshd was down is ended" is_ended new.log down

info "kill -9, a start, a clean stop"
kill_up
ok "(control) the rules are still in after kill -9" anchor_has "block return-rst"
rm -f "$WORK/gap.log"
programs gap.log "gap,tcp,203.0.113.9,8000,if=feth5"
eventually "(setup) a direct connection after the kill" 10 answered gap.log gap
start_up --exit-node gw
eventually "the next start removes the rules of the dead one" 20 grep -q "removed the pf rules for the exit node of an earlier run" "$WORK/up.log"
eventually "... and puts its own in" 45 anchor_has "block return-rst"
eventually "what was opened after the kill is ended" 15 is_ended gap.log gap
stop_up
disarm_watchdog
ok "after a clean stop the anchor is empty" anchor_empty
ok "... pf is back to $PF_BEFORE" test "$(pf_status)" = "$PF_BEFORE"
ok "... and no state file is left" test ! -e "$WORK/run/state"
echo "---- references after"; pfctl -s References 2>/dev/null
cards_down

# ---- pf was on already, with another program's states ------------------------
info "pf on before meshd, another program's states; forwarding off"
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
configure mac 'forward = false'
sysctl -w net.inet.ip.forwarding=0 net.inet6.ip6.forwarding=0 >/dev/null
echo 'pass all keep state' | pfctl -a "$OTHER" -f - >/dev/null 2>&1
OTHER_TOKEN=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p')
card_up 5 && card_up 3 || { fail "(setup) the played cards"; finish; }
sleep 3
open_old
ok "(control) the other program holds states for them" bash -c "pfctl -s states 2>/dev/null | grep -q '203.0.113.9:8000'"
exit_in
echo "---- references"; pfctl -s References 2>/dev/null
for n in tcp4 tcp4b tcp6 tcp6b card2; do
  eventually "$n is ended in spite of its state" 10 is_ended old.log "$n"
done
ok "the local network survives" goes_on old.log lan4 "$GO"
ok "UDP to port 443 is blocked" said old.log wg4 error
ok "UDP to port 443 is blocked (IPv6)" said old.log wg6 error
ok "UDP 443 stays out though the server goes on sending" not_left_card wgpush "$(later "$GO" 1)"
ok "status says they were ended" tells_ended
rm -f "$WORK/new.log"
programs new.log "bound,tcp,203.0.113.9,8000,if=feth5"
eventually "a new connection bound to the card" 10 answered new.log bound
stop_up
start_up --exit-node gw
eventually "after a restart the exit is active" 45 exit_on
sleep 6
ok "with pf on by another too, a restart ends a bound connection once more" is_ended new.log bound
stop_up
disarm_watchdog
ok "after the stop the anchor is empty" anchor_empty
ok "... pf stays on for the other program" test "$(pf_status)" = Enabled
ok "... whose rules are untouched" bash -c "pfctl -a $OTHER -s rules 2>/dev/null | grep -q '^pass'"
pfctl -a "$OTHER" -F all >/dev/null 2>&1
pfctl -X "$OTHER_TOKEN" >/dev/null 2>&1
OTHER_TOKEN=""
cards_down

# ---- the rules cannot be put in ----------------------------------------------
info "a main pf ruleset that does not look into the anchors"
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
: >"$WORK/main-replaced"
echo 'pass all' | pfctl -f - >/dev/null 2>&1
card_up 5 && card_up 3 || { fail "(setup) the played cards"; finish; }
sleep 3
open_old
exit_in
ok "the exit is on all the same" exit_on
ok "status says why they could not be ended" status_has '^exit: connections opened before it came up may still go out directly: restart those programs (they could not be ended: .*com.apple'
ok "the log says it once" test "$(grep -c "cannot end the connections opened before it came up" "$WORK/up.log")" = 1
ok "a bound connection goes on" goes_on old.log tcp4b "$GO"
pfctl -f /etc/pf.conf >/dev/null 2>&1 && rm -f "$WORK/main-replaced"
eventually "tried again at the next refresh: status says they were ended" 20 tells_ended
ok "... and the log" grep -q "connections opened before it came up were ended" "$WORK/up.log"
stop_up
disarm_watchdog
ok "after the stop the anchor is empty" anchor_empty
main_back
cards_down

# ---- the owner's own blocks before Apple's anchors ---------------------------
info "the owner blocks what comes in, and lets out only with a state"
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
owners_main 'block in on feth5 all' 'pass out on feth5 all keep state' \
  'pass in on feth5 proto tcp from any to any port = 2224'
OTHER_TOKEN=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p')
card_up 5 || { fail "(setup) a played card"; finish; }
sleep 3
rm -f "$WORK/server.log" "$WORK/open.log"
beyond_by_card
programs server.log serve 2222
programs open.log serve 2224
sleep 1
echo "in-closed 203.0.113.80 10.205.0.1 2222" >>"$WORK/commands5"
sleep 4
ok "(control) the owner's block holds without the exit" not_got_since in-closed 0
rm -f "$WORK/go"
exit_in
eventually "the rules are in" 15 anchor_has "flags SA/SA"
for i in 81 82; do route -n add -host "203.0.113.$i" 10.205.0.2 >/dev/null; done
echo "in-closed2 203.0.113.81 10.205.0.1 2222" >>"$WORK/commands5"
echo "in-open 203.0.113.82 10.205.0.1 2224" >>"$WORK/commands5"
eventually "(control) what the owner lets in from outside is answered" 10 \
  grep -q "server got in-open " "$WORK/open.log"
ok "the owner's block holds with the exit on" not_got_since in-closed2 0
ok "the local network answers what begins now" from_card feth5 10.205.0.3 8000
ok "... and the exit node is usable" echo_from 203.0.113.9 80 gw "$MAC"
for i in 81 82; do route -n delete -host "203.0.113.$i" >/dev/null 2>&1; done
stop_up
disarm_watchdog

info "the owner blocks something that goes out, without quick"
owners_main 'block return out on feth5 proto tcp from any to any port = 8001'
beyond_by_card
ok "(control) port 8001 is blocked" not_from_card feth5 203.0.113.9 8001
exit_in
eventually "status says why nothing was ended" 15 status_has 'they could not be ended: a rule of another firewall, .block return out on feth5 '
ok "... no rules of meshd's are in" anchor_empty
ok "... and port 8001 is still blocked" not_from_card feth5 203.0.113.9 8001
ok "(control) and port 8000 answers" from_card feth5 203.0.113.9 8000
stop_up
disarm_watchdog
pfctl -X "$OTHER_TOKEN" >/dev/null 2>&1
OTHER_TOKEN=""
main_back
cards_down

# ---- a card that computes TCP checksums itself -------------------------------
info "checksum offload: no reset gets through, and nothing leaves"
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
sysctl -w net.link.fake.hwcsum=1 >/dev/null
card_up 5 && card_up 3 || { fail "(setup) the played cards"; finish; }
sleep 3
ok "(setup) the card computes checksums" bash -c "ifconfig feth5 | grep -q TXCSUM"
open_old
ok "(control) its data left the card" left_card tcp4b 0
exit_in
ok "nothing of the old connection leaves the card" not_left_card tcp4b "$(later "$GO" 1)"
echo "---- the program, which is not told"; grep ' tcp4b ' "$WORK/old.log"
stop_up
disarm_watchdog
cards_down
sysctl -w net.link.fake.hwcsum=0 >/dev/null

finish
