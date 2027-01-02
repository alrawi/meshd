#!/usr/bin/env bash
# macOS trial: what pf rules do to connections of Network.framework and
# URLSession, to a large window from outside, to a card that computes TCP
# checksums, and what Apple's own firewall puts into pf. Root, on a machine
# that may be thrown away.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT=${OUT:-/tmp/review}
rm -rf "$OUT"; mkdir -p "$OUT"
D=$OUT
ANCHOR=com.apple/meshd-exit
PIDS=()
TOKEN=""
say() { echo "==== $*"; }
now() { python3 -I -c 'import time; print("%.3f" % time.time())'; }
ether() { ifconfig "$1" | awk '$1 == "ether" { print $2 }'; }
card_up() {
  ifconfig feth5 create && ifconfig feth6 create && ifconfig feth5 peer feth6 &&
    ifconfig feth5 inet 10.205.0.1/24 up && ifconfig feth5 inet6 2001:db8:c5::1 prefixlen 64 && ifconfig feth6 up
  sleep 3
  route -n add -net 203.0.113.0/24 10.205.0.2 >/dev/null
  route -n add -ifscope feth5 -net 203.0.113.0/24 10.205.0.2 >/dev/null
}
player() {
  : >"$D/commands5"
  python3 -I "$HERE/played.py" feth6 "$(ether feth6)" "$(ether feth5)" "$D/commands5" \
    10.205.0.2 10.205.0.3 2001:db8:c5::2 2001:db8:c5::3 >"$D/player.log" 2>&1 &
  PIDS+=($!)
}
card_down() {
  route -n delete -net 203.0.113.0/24 >/dev/null 2>&1
  ifconfig feth5 destroy 2>/dev/null; ifconfig feth6 destroy 2>/dev/null
}
stop() { [ ${#PIDS[@]} -eq 0 ] || { kill "${PIDS[@]}" 2>/dev/null; wait "${PIDS[@]}" 2>/dev/null; }; PIDS=(); }
load() { # text on stdin
  pfctl -a "$ANCHOR" -f - 2>&1 | grep -v -e ALTQ -e '-f option' -e 'flushing of rules' -e 'present in the main' -e 'See /etc/pf.conf' -e '^$'
  [ -n "$TOKEN" ] || TOKEN=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p')
}
unload() {
  pfctl -a "$ANCHOR" -F all >/dev/null 2>&1
  [ -z "$TOKEN" ] || pfctl -X "$TOKEN" >/dev/null 2>&1
  TOKEN=""
}
rules() { # card
  cat <<RULES
table <meshd_local> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fe80::/10, fc00::/7, 2001:db8:c5::/64 }
block return-rst out on $1 proto tcp from any to any
pass out on $1 proto tcp from any to any flags S/SA keep state
pass out on $1 proto tcp from any to any flags SA/SA keep state
pass out on $1 proto tcp from any to <meshd_local> no state
block return out on $1 proto udp from any to any port = 443
pass out on $1 proto udp from any to <meshd_local> port = 443 no state
block drop in on $1 proto udp from ! <meshd_local> port = 443 to any port != 41830
RULES
}
trap 'stop; unload; card_down' EXIT
sw_vers
pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -f /etc/pf.conf 2>/dev/null
mismatch() { pfctl -vs info 2>/dev/null | awk '$1 == "state-mismatch" { print $2 }'; }
run() { # name, rules command
  say "C $1: 20 MB to a connection from outside with window scale 7"
  card_up
  python3 -I "$HERE/give.py" 2223 20000000 >"$D/give.log" 2>&1 &
  PIDS+=($!)
  sleep 1
  $2
  echo "state-mismatch before: $(mismatch)"
  python3 -I "$HERE/bulk.py" feth6 "$(ether feth6)" "$(ether feth5)" 203.0.113.77 10.205.0.1 2223 20000000
  echo "bulk exit status $?"
  echo "state-mismatch after: $(mismatch)"
  pfctl -ss 2>/dev/null | grep 2223
  pfctl -a "$ANCHOR" -vs rules 2>/dev/null | grep -A1 'SA/SA\|return-rst\|49152'
  cat "$D/give.log"
  stop; unload; card_down
}
nothing() { :; }
as_built() { rules feth5 | load; }
low_ports() { rules feth5 | sed 's/^pass out on feth5 proto tcp from any to any flags SA\/SA keep state$/pass out on feth5 proto tcp from any port < 49152 to any no state/' | load; }
run "without rules (control)" nothing
run "with SA/SA keep state" as_built
run "with low ports, no state" low_ports
say "done"
