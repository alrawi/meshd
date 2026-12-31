#!/usr/bin/env bash
# Where does macOS's own resolver send the questions for a name server of the
# network service while an exit node is in use? It looks, and prints lines
# "DNS look: ...". Run as root on a Mac:
#
#     cargo build && cargo build --example player && sudo tests/e2e/macos-dns.sh
#
# The exit node is played (see macos-lib.sh): behind it every name is
# 192.0.2.53, so the answer alone says which way a question went; tcpdump on
# the card and on the tunnel says it too. The network service's name servers
# are changed for the test and put back.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ "$(uname -s)" = Darwin ] || { echo "SKIP: macOS only"; exit 0; }
DEADLINE=${DEADLINE:-300}
# shellcheck source=tests/e2e/macos-lib.sh
. "$HERE/macos-lib.sh"

PUBLIC=9.9.9.9
PUBLIC6=2620:fe::fe
SVC=$(networksetup -listnetworkserviceorder | awk -v d="Device: $DEFAULT_IF)" '
  /^\([0-9*]+\) / { name = $0; sub(/^\([0-9*]+\) /, "", name) }
  index($0, d) { print name; exit }')
[ -n "$SVC" ] || { echo "no network service for $DEFAULT_IF" >&2; exit 2; }
DNS_BEFORE=$(networksetup -getdnsservers "$SVC")
echo "network service: $SVC on $DEFAULT_IF; its name servers before: $DNS_BEFORE" | tr '\n' ' '
echo
dns_set() { networksetup -setdnsservers "$SVC" "$@"; flush_names; sleep 3; }
at_exit() {
  case "$DNS_BEFORE" in
    *"aren't any"*) networksetup -setdnsservers "$SVC" Empty ;;
    # (one address a line)
    *) networksetup -setdnsservers "$SVC" $DNS_BEFORE ;;
  esac
}

init_mesh
start_lighthouse
enroll mac
enroll gw --exit
MAC=$(mesh_ip mac)
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/nodes/mac/config.toml"
start_player gw

# one fresh name each time, so that no cache answers
system_resolver() {
  python3 -I -c '
import socket, sys
try:
    print(socket.getaddrinfo(sys.argv[1], 80, socket.AF_INET)[0][4][0])
except OSError as e:
    print("none (%s)" % e)' "$1"
}
own_socket() { dig +tries=1 +time=3 +short "$1" A | tail -1; }
TUN=""
CASE=0
look() { # label how
  local name card tun=0 answer
  CASE=$((CASE + 1))
  name="q$CASE-$RANDOM$RANDOM.example.com"
  tcpdump -l -nn -i "$DEFAULT_IF" port 53 >"$WORK/cap-card" 2>/dev/null &
  CAPTURES=$!
  if [ -n "$TUN" ]; then
    tcpdump -l -nn -i "$TUN" port 53 >"$WORK/cap-tun" 2>/dev/null &
    CAPTURES="$CAPTURES $!"
  fi
  sleep 2
  answer=$($2 "$name")
  sleep 2
  kill $CAPTURES 2>/dev/null; wait $CAPTURES 2>/dev/null; CAPTURES=""
  card=$(grep -c "$name" "$WORK/cap-card")
  [ -z "$TUN" ] || tun=$(grep -c "$name" "$WORK/cap-tun")
  echo "DNS look: $1: answer ${answer:-none}; packets naming it: $card on $DEFAULT_IF, $tun in the tunnel"
  grep "$name" "$WORK/cap-card" | head -2 | sed 's/^/    card: /'
  LAST_CARD=$card LAST_TUN=$tun
}

dns_set "$PUBLIC"
info "without an exit node"
start_up
eventually "meshd up is up" 20 is_up
eventually "the lighthouse session is up" 30 lighthouse_up
TUN=$(route_iface 10.77.0.200)
look "no exit, system resolver" system_resolver
ok "(control) without an exit the system resolver asks by the card" test "$LAST_CARD" -gt 0 -a "$LAST_TUN" -eq 0
stop_up

info "with an exit node"
arm_watchdog 200
start_up --exit-node gw
if eventually "the exit is active" 45 status_has '^exit: ACTIVE'; then
  TUN=$(route_iface "$PUBLIC")
  eventually "DNS through the exit node is answered" 20 dns_to 203.0.113.53
  flush_names; sleep 3
  echo "-- routes to the server: $(route -n get "$PUBLIC" | awk '/interface:/ { print $2 }'), bound to the card: $(route -n get -ifscope "$DEFAULT_IF" "$PUBLIC" 2>&1 | awk '/interface:|gateway:/ { print $2 }' | tr '\n' ' ')"
  scutil --dns | sed -n '1,/^DNS configuration (for scoped queries)/p' | sed -n '1,12p'
  look "exit, dig (its own socket)" own_socket
  ok "(control) with the exit dig's question goes into the tunnel" test "$LAST_TUN" -gt 0 -a "$LAST_CARD" -eq 0
  for i in 1 2 3; do look "exit, system resolver, server set before the exit ($i)" system_resolver; done
  dns_set 149.112.112.112
  look "exit, system resolver, server changed while the exit is on" system_resolver
  GW=$(cat "$WORK/default-route")
  dns_set "$GW"
  look "exit, system resolver, a name server on the local network ($GW)" system_resolver
  if route -n get -inet6 default >/dev/null 2>&1; then
    dns_set "$PUBLIC6"
    look "exit, system resolver, a public IPv6 server" system_resolver
  else
    echo "DNS look: this machine has no IPv6 default route: not looked at"
  fi
fi
stop_up
disarm_watchdog
finish
