#!/usr/bin/env bash
# macOS's own resolver asks a public name server of the network service through
# the exit node, and not by its card (unlike systemd-resolved on Linux): this
# keeps it so, and prints what it saw in lines "DNS look: ...". As root on a Mac:
#
#     cargo build && cargo build --example player && sudo tests/e2e/macos-dns.sh
#
# The exit node is played (see macos-lib.sh): behind it every name is
# 192.0.2.53, so the answer alone says which way a question went. tcpdump on the
# card and on the tunnel says it too: it counts what names the question, and
# every packet to the name server whatever its port, as macOS may ask a server
# encrypted (TCP 853, 443). The network service's name servers are changed for
# the test and put back.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ "$(uname -s)" = Darwin ] || { echo "SKIP: macOS only"; exit 0; }
DEADLINE=${DEADLINE:-300}
# shellcheck source=tests/e2e/macos-lib.sh
. "$HERE/macos-lib.sh"

PUBLIC=9.9.9.9
PUBLIC2=149.112.112.112
PUBLIC6=2620:fe::fe
SVC=$(networksetup -listnetworkserviceorder | awk -v d="Device: $DEFAULT_IF)" '
  /^\([0-9*]+\) / { name = $0; sub(/^\([0-9*]+\) /, "", name) }
  index($0, d) { print name; exit }')
[ -n "$SVC" ] || { echo "no network service for $DEFAULT_IF" >&2; exit 2; }
DNS_BEFORE=$(networksetup -getdnsservers "$SVC")
echo "network service: $SVC on $DEFAULT_IF; its name servers before: $DNS_BEFORE" | tr '\n' ' '
echo
# the name servers of the system resolver's first entry
in_use() {
  scutil --dns | awk '/^resolver #2|for scoped queries/ { exit } /nameserver\[/ { printf "%s ", $3 }'
}
# (and until the resolver has it)
dns_set() { # server
  networksetup -setdnsservers "$SVC" "$1"
  local i
  for i in $(seq 1 40); do [ "$(in_use)" = "$1 " ] && break; sleep 0.5; done
  [ "$(in_use)" = "$1 " ] || echo "DNS look: after 20 s the resolver's servers are: $(in_use)(set: $1)"
  sleep 1
}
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

# (a capture is only there once it says so)
capture() { # interface file filter; its process: $CAPTURED
  tcpdump -l -nn -i "$1" "$3" >"$2" 2>"$2.err" &
  CAPTURED=$!
  CAPTURES="$CAPTURES $CAPTURED"
  local i
  for i in $(seq 1 40); do grep -q 'listening on' "$2.err" && return 0; sleep 0.25; done
  fail "(setup) tcpdump on $1"
}
end_capture() { # process...
  local p
  for p in "$@"; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; CAPTURES=${CAPTURES/ $p/}; done
}
# how many of a capture's packets went to or came from which port of the server
ports() { # file server
  awk -v s="$2." '{ for (i = 1; i < NF; i++) if ($i == ">") { a = $(i - 1); b = $(i + 1); sub(/:$/, "", b)
    for (x = 0; x < 2; x++) { e = x ? b : a; if (index(e, s) == 1) n[substr(e, length(s) + 1)]++ } } }
    END { for (p in n) printf "%s:%d ", p, n[p] }' "$1"
}
SERVERS="host $PUBLIC or host $PUBLIC2"
TUN=""
CASE=0
# one question, and every packet around it: to the servers, and naming it
look() { # label how server
  local name answer tun=0 tunsrv=0 n1 n2 n3="" n4=""
  CASE=$((CASE + 1))
  name="q$CASE-$RANDOM$RANDOM.example.com"
  capture "$DEFAULT_IF" "$WORK/card-53" "port 53"; n1=$CAPTURED
  capture "$DEFAULT_IF" "$WORK/card-srv" "host $3"; n2=$CAPTURED
  if [ -n "$TUN" ]; then
    capture "$TUN" "$WORK/tun-53" "port 53"; n3=$CAPTURED
    capture "$TUN" "$WORK/tun-srv" "host $3"; n4=$CAPTURED
  fi
  answer=$($2 "$name")
  sleep 2
  end_capture $n1 $n2 $n3 $n4
  CARD_NAME=$(grep -c "$name" "$WORK/card-53")
  CARD_SRV=$(grep -c ' IP6* ' "$WORK/card-srv")
  if [ -n "$TUN" ]; then
    tun=$(grep -c "$name" "$WORK/tun-53")
    tunsrv=$(grep -c ' IP6* ' "$WORK/tun-srv")
  fi
  TUN_NAME=$tun
  echo "DNS look: $1: answer ${answer:-none}; naming it: $CARD_NAME on $DEFAULT_IF, $tun in the tunnel; all to $3: $CARD_SRV on $DEFAULT_IF ($(ports "$WORK/card-srv" "$3")), $tunsrv in the tunnel ($([ -z "$TUN" ] || ports "$WORK/tun-srv" "$3")); servers in use: $(in_use)"
}

# ---- without an exit node: by the card (encrypted or not) --------------------
info "without an exit node"
start_up
eventually "meshd up is up" 20 is_up
eventually "the lighthouse session is up" 30 lighthouse_up
# (from before the server is set: macOS asks it things at once)
capture "$DEFAULT_IF" "$WORK/control-srv" "host $PUBLIC"; CONTROL=$CAPTURED
dns_set "$PUBLIC"
TUN=$(route_iface 10.77.0.200)
look "no exit, dig" own_socket "$PUBLIC"
look "no exit, system resolver" system_resolver "$PUBLIC"
sleep 3
end_capture $CONTROL
echo "DNS look: no exit, from the setting of the server on: $(grep -c ' IP6* ' "$WORK/control-srv") packets to it on $DEFAULT_IF ($(ports "$WORK/control-srv" "$PUBLIC"))"
ok "(control) without an exit the server is reached by the card" grep -q "> $PUBLIC\." "$WORK/control-srv"
stop_up

# ---- with an exit node: nothing to the server by the card --------------------
info "with an exit node"
arm_watchdog 200
# (the server stays as it was, and whatever the resolver has open to it)
start_up --exit-node gw
if eventually "the exit is active" 45 status_has '^exit: ACTIVE'; then
  capture "$DEFAULT_IF" "$WORK/whole" "$SERVERS or port 853"; WHOLE=$CAPTURED
  TUN=$(route_iface "$PUBLIC")
  in_tunnel() { # how it was asked
    ok "$1: the question goes into the tunnel" test "$TUN_NAME" -gt 0 -a "$CARD_NAME" -eq 0
  }
  eventually "DNS through the exit node is answered" 20 dns_to 203.0.113.53
  echo "-- routes to the server: $(route -n get "$PUBLIC" | awk '/interface:/ { print $2 }'), bound to the card: $(route -n get -ifscope "$DEFAULT_IF" "$PUBLIC" 2>&1 | awk '/interface:|gateway:/ { print $2 }' | tr '\n' ' ')"
  scutil --dns | sed -n '1,/^DNS configuration (for scoped queries)/p' | sed -n '1,12p'
  look "exit, system resolver, as it was when the exit came up" system_resolver "$PUBLIC"
  in_tunnel "the system resolver, at once"
  look "exit, dig (its own socket)" own_socket "$PUBLIC"
  in_tunnel "dig"
  flush_names; sleep 3
  for i in 1 2 3; do
    look "exit, system resolver, after a flush ($i)" system_resolver "$PUBLIC"
    in_tunnel "the system resolver ($i)"
  done
  dns_set "$PUBLIC2"
  look "exit, system resolver, server changed while the exit is on" system_resolver "$PUBLIC2"
  in_tunnel "a server set while the exit is on"
  # (by design: the local network is reached directly)
  GW=$(cat "$WORK/default-route")
  dns_set "$GW"
  look "exit, system resolver, a name server on the local network" system_resolver "$GW"
  ok "a name server on the local network is asked by the card" test "$CARD_NAME" -gt 0 -a "$TUN_NAME" -eq 0
  sleep 3
  end_capture $WHOLE
  echo "DNS look: exit, the whole time: $(grep -c ' IP6* ' "$WORK/whole") packets on $DEFAULT_IF to $PUBLIC, $PUBLIC2 or port 853"
  head -10 "$WORK/whole" | sed 's/^/    card: /'
  ok "not one packet to the public servers by the card while the exit is on, encrypted or not" test "$(grep -c ' IP6* ' "$WORK/whole")" -eq 0
  if route -n get -inet6 default >/dev/null 2>&1; then
    dns_set "$PUBLIC6"
    echo "-- IPv6 to the server: $(route -n get -inet6 "$PUBLIC6" 2>&1 | awk '/interface:|flags:/ { print $2 }' | tr '\n' ' ')"
    look "exit, system resolver, a public IPv6 server" system_resolver "$PUBLIC6"
  else
    echo "DNS look: this machine has no IPv6 default route: not looked at"
  fi
fi
stop_up
disarm_watchdog
finish
