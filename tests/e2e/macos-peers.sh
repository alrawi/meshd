#!/usr/bin/env bash
# Round trips through `meshd up` on a real macOS. Run as root:
#
#     cargo build && cargo build --example player && sudo tests/e2e/macos-peers.sh
#
# The other computers are played (see macos-lib.sh), and every packet asserted
# here went through meshd's utun. Behind a played exit node or subnet router
# any address answers; where meshd is the exit node or router, the answer comes
# from the real internet through pf's NAT.
#
# Prints PASS/FAIL per assertion, exits non-zero if any failed, and puts the
# machine back. KEEP=1 keeps the work directory. STOP_AFTER=<part> ends early.

# No pipefail: see macos-smoke.sh.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEADLINE=${DEADLINE:-960} # (the CI step has 18 min)
# shellcheck source=tests/e2e/macos-lib.sh
. "$HERE/macos-lib.sh"

init_mesh
start_lighthouse
info "enrolling"
# (both public servers the router part may ask: which one is chosen there)
enroll mac --exit --routes 1.1.1.0/24,9.9.9.0/24
enroll peer
enroll far
enroll gw --exit
enroll router --routes 10.99.0.0/24
enroll client
for n in mac peer far gw router client; do
  configure "$n" "lighthouse_tcp = \"$LHIP:$TCPPORT\""
done
configure mac "listen_port = $((PORT + 3))"
configure far 'relay_only = true'
configure client 'exit_node = "mac"'
MAC=$(mesh_ip mac); PEER=$(mesh_ip peer); FAR=$(mesh_ip far); GW=$(mesh_ip gw)
echo "this machine: $IP on $DEFAULT_IF, lighthouse $LHIP; mac=$MAC peer=$PEER far=$FAR gw=$GW"
ok "every computer has a mesh address" test -n "$MAC" -a -n "$PEER" -a -n "$FAR" -a -n "$GW"
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/nodes/mac/config.toml"
cp "$WORK/nodes/mac/config.toml" "$WORK/config.toml.mac"

# a TCP server on this machine, for what comes in from the mesh
python3 -I -c '
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen(16)
while True:
    c, a = s.accept()
    c.close()
' "$ECHOPORT" &
ECHO_PID=$!

if [ "$OS" = Darwin ] && ! pfctl -s nat 2>/dev/null | grep -q 'nat-anchor "com.apple/\*"'; then
  pfctl -f /etc/pf.conf >/dev/null 2>&1
fi

for n in peer far gw router client; do start_player "$n"; done

# ---- peers, direct and relayed ----------------------------------------------
info "a peer round trip: ping and TCP, direct and relayed"
start_up
eventually "meshd up is up" 20 is_up
eventually "the lighthouse session is up" 30 lighthouse_up
IF=$(route_iface "$PEER")
echo "mesh interface: $IF"
ok "the peer is routed into the tunnel" test "$IF" != "$DEFAULT_IF"
eventually "ping of a peer is answered" 30 ping1 "$PEER"
eventually "... over a direct path" 30 path_is peer direct
ok "TCP to the peer and the answer back" echo_from "$PEER" 7777 peer "$MAC"
eventually "ping of a relay_only peer is answered" 30 ping1 "$FAR"
eventually "... through the lighthouse" 10 path_is far relayed
ok "TCP to the relayed peer and the answer back" echo_from "$FAR" 7777 far "$MAC"
probes peer "ping $MAC" "syn $MAC $ECHOPORT"
eventually "a peer's ping to this machine is answered" 20 heard peer "reply ping $MAC"
eventually "a peer's TCP connection to a server on this machine is accepted" 20 heard peer "reply syn $MAC $ECHOPORT"
probes peer
probes far "ping $MAC"
eventually "a relayed peer's ping to this machine is answered" 20 heard far "reply ping $MAC"
probes far

info "names"
eventually "ping of peer.mesh is answered" 20 ping1 peer.mesh
ok "/etc/hosts names the peer" grep -q "^$PEER.peer\.mesh$" /etc/hosts

# ---- the mesh address from another link -------------------------------------
# Linux takes a packet for any of its addresses on any interface, and meshd has
# a rule against that. A Mac that is no router does not, with no rule of
# anybody's, and SECURITY.md relies on it: it must stay so. (A router's pf rules
# answer for IPv4, so here the Mac is none.) Asked over a feth pair; the
# controls, an address of the receiving end in each family, must be reached.
info "is the mesh address of a Mac that is no router reached from another link?"
stop_up
configure mac 'forward = false'
FWD4=$(sysctl -n net.inet.ip.forwarding)
FWD6=$(sysctl -n net.inet6.ip6.forwarding)
sysctl -w net.inet.ip.forwarding=0 net.inet6.ip6.forwarding=0 >/dev/null
start_up
eventually "meshd up is up" 20 is_up
eventually "the lighthouse session is up" 30 lighthouse_up
echo "Y1 macOS: net.inet.ip.forwarding=$(sysctl -n net.inet.ip.forwarding) net.inet6.ip6.forwarding=$(sysctl -n net.inet6.ip6.forwarding) (before: $FWD4 $FWD6)"
ANCHOR=$( (pfctl -a com.apple/meshd -sr; pfctl -a com.apple/meshd -sn) 2>/dev/null)
echo "Y1 macOS: rules in meshd's pf anchor: ${ANCHOR:-none}"
ok "no rule of meshd's is in pf, so none can answer for macOS" test -z "$ANCHOR"
if ifconfig feth5 create && ifconfig feth6 create && ifconfig feth5 peer feth6 &&
  ifconfig feth5 inet 10.201.0.1/24 up && ifconfig feth5 inet6 2001:db8:c9::1 prefixlen 64 && ifconfig feth6 up; then
  sleep 3 # (the IPv6 address is tentative for a moment)
  ether() { ifconfig "$1" | awk '$1 == "ether" { print $2 }'; }
  over_link() { python3 -I "$HERE/macos_link.py" feth6 "$(ether feth5)" "$(ether feth6)" "$1" "$2" 2>&1 | tail -1; }
  ok "(control) the probe over the feth pair arrives (IPv4)" test "$(over_link 10.201.0.1 10.201.0.2)" = reached
  ok "(control) the probe over the feth pair arrives (IPv6)" test "$(over_link 2001:db8:c9::1 2001:db8:c9::2)" = reached
  MAC6=$(status | sed -n 's/^ipv6 address: //p')
  not_reached() { # description address source
    local got
    got=$(over_link "$2" "$3")
    echo "Y1 macOS: $2 $1: $got"
    ok "the mesh address $2 is not reached $1" test "$got" = "not reached"
  }
  not_reached "from the link's network" "$MAC" 10.201.0.2
  not_reached "in a peer's name" "$MAC" "$PEER"
  MAC6=$(status | sed -n 's/^ipv6 address: //p')
  if [ -n "$MAC6" ]; then
    # (a peer's IPv6 address: the mesh's /48 and its IPv4 address)
    PEER6=$(python3 -I -c 'import ipaddress as i, sys
n = i.ip_network(sys.argv[1] + "/48", strict=False)
print(n.network_address + int(i.ip_address(sys.argv[2])))' "$MAC6" "$PEER")
    not_reached "from the link's network" "$MAC6" 2001:db8:c9::2
    not_reached "in a peer's name" "$MAC6" "$PEER6"
  else
    fail "this Mac has an IPv6 mesh address"
  fi
else
  fail "(setup) no second feth pair"
fi
ifconfig feth5 destroy 2>/dev/null
ifconfig feth6 destroy 2>/dev/null
stop_up
sysctl -w net.inet.ip.forwarding="$FWD4" net.inet6.ip6.forwarding="$FWD6" >/dev/null
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
start_up
eventually "meshd up is up again, as a router" 20 is_up
eventually "the lighthouse session is up" 30 lighthouse_up
IF=$(route_iface "$PEER")
eventually "ping of a peer is answered again" 30 ping1 "$PEER"

# ---- a local network with a computer's address ------------------------------
# A café hands this Mac an address inside the mesh range, and somebody there
# has a peer's address too. Played on a feth pair: before meshd, that one
# answers; with meshd the peer does, and every other address of that network is
# as it was.
CAFE=10.77.0.1
cafe_pings() { grep -c "^echo $1\$" "$WORK/cafe.log"; }
on_cafe() { [ "$(route_iface "$1")" = feth5 ]; }
in_mesh() { case "$(route_iface "$PEER")" in utun*) return 0 ;; *) return 1 ;; esac; }
cafe_play() { # what kind of Mac
  info "a local network that holds a peer's address: $1"
  CAFE_PID=""
  if ifconfig feth5 create && ifconfig feth6 create && ifconfig feth5 peer feth6 &&
    ifconfig feth5 inet 10.77.0.50/26 up && ifconfig feth6 up; then
    python3 -I "$HERE/macos_cafe.py" feth6 "$(ifconfig feth6 | awk '$1 == "ether" { print $2 }')" \
      "$CAFE" "$PEER" >"$WORK/cafe.log" 2>&1 &
    CAFE_PID=$!
    CAPTURES=$CAFE_PID
    eventually "(setup) the played network is there" 10 grep -q ready "$WORK/cafe.log"
    eventually "(before) without meshd the one there answers for the peer" 20 ping1 "$PEER"
    ok "(before) ... it was that one" test "$(cafe_pings "$PEER")" -gt 0
    start_up
    eventually "meshd up is up beside that network" 20 is_up
    eventually "the lighthouse session is up" 30 lighthouse_up
    eventually "the peer's address is routed into the tunnel" 30 in_mesh
    eventually "... and answers" 30 ping1 "$PEER"
    echo "pf: $(pfctl -a com.apple/meshd -sr 2>/dev/null | grep block)"
    echo "pf table: $(pfctl -a com.apple/meshd -t meshd_mesh -T show 2>/dev/null | tr -d ' ' | tr '\n' ' ')"
    BEFORE=$(cafe_pings "$PEER")
    ok "... the peer itself" ping1 "$PEER"
    ok "... and nothing of it reaches that network" test "$(cafe_pings "$PEER")" = "$BEFORE"
    ok "(control) another address of that network is answered there" ping1 "$CAFE"
    ok "(control) ... by the one there" test "$(cafe_pings "$CAFE")" -gt 0
    eventually "status says which addresses are held" 40 status_has "network of feth5 .*$PEER (peer)"
    # what a router's route, back after a change of Wi-Fi, does
    # (meshd may put its own back between the two commands: then again)
    TAKEN=$(grep -c "removing the route for $PEER through" "$WORK/up.log")
    taken() { test "$(grep -c "removing the route for $PEER through" "$WORK/up.log")" -gt "$TAKEN"; }
    route -n monitor >"$WORK/monitor" 2>&1 &
    MONITOR=$!
    CAPTURES="$CAFE_PID $MONITOR"
    sleep 1
    for _ in 1 2 3 4 5; do
      route -n delete -host "$PEER" >/dev/null 2>&1
      route -n add -host "$PEER" "$CAFE" >/dev/null 2>&1 && break
    done
    # (10 s: a route for one address wakes meshd, it does not wait for the
    # next look)
    eventually "a router's route for the peer's address is seen at once" 10 taken
    eventually "... and meshd takes the address back" 10 in_mesh
    ok "... and the peer answers" ping1 "$PEER"
    # meshd's own routes for single addresses wake its own watch: one more
    # look, no chain of them
    changes() { grep -c '^RTM_\(ADD\|DELETE\|CHANGE\).*errno 0.*HOST.*STATIC' "$WORK/monitor"; }
    sleep 6
    CHANGES=$(changes)
    echo "static host route changes around the router's route: $CHANGES"
    ok "(control) the routing socket showed them" test "$CHANGES" -gt 0
    sleep 10
    ok "... and then the routes rest" test "$(changes)" = "$CHANGES"
    kill "$MONITOR" 2>/dev/null
    wait "$MONITOR" 2>/dev/null
    CAPTURES=$CAFE_PID
    # the router itself has the peer's address: no route, and it is said
    route -n add -ifscope feth5 default "$PEER" >/dev/null 2>&1
    eventually "a router with the peer's address is left reachable" 45 on_cafe "$PEER"
    # (the status file is written every few seconds)
    eventually "... and status says it" 15 status_has "goes to the router and not to peer"
    route -n delete -ifscope feth5 default >/dev/null 2>&1
    eventually "... and without it the address is the peer's again" 45 in_mesh
    kill "$CAFE_PID" 2>/dev/null
    wait "$CAFE_PID" 2>/dev/null
    CAPTURES=""
    stop_up
    ok "after the stop no route for the peer's address is left" test -z "$(netstat -rn -f inet | awk -v p="$PEER" '($1 == p || $1 == p "/32") && $4 ~ /^utun/')"
  else
    fail "(setup) no third feth pair"
  fi
  ifconfig feth5 destroy 2>/dev/null
  ifconfig feth6 destroy 2>/dev/null
}
stop_up
cafe_play "a router"
# ... and one that only uses the mesh, as most do
configure mac 'forward = false'
CAFE_FWD=$(sysctl -n net.inet.ip.forwarding)
sysctl -w net.inet.ip.forwarding=0 >/dev/null
cafe_play "no router"
sysctl -w net.inet.ip.forwarding="$CAFE_FWD" >/dev/null
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
start_up
eventually "meshd up is up again" 20 is_up
eventually "the lighthouse session is up" 30 lighthouse_up
IF=$(route_iface "$PEER")
eventually "ping of a peer is answered without that network" 30 ping1 "$PEER"
# a route tied to the main interface, as a router could give one
GATEWAY=$(route -n get default | awk '$1 == "gateway:" { print $2 }')
ok "(setup) a route for the peer's address, tied to $DEFAULT_IF" \
  route -n add -host "$PEER" "$GATEWAY" -ifscope "$DEFAULT_IF"
echo "routes for it: $(netstat -rn -f inet | awk -v p="$PEER" '$1 == p || $1 == p "/32"' | tr '\n' ';')"
echo "route get: $(route -n get "$PEER" 2>&1 | tr -s ' \n' ' ')"
ok "... does not take the address from the mesh" in_mesh
ok "... and the peer answers" ping1 "$PEER"
route -n delete -host "$PEER" -ifscope "$DEFAULT_IF" >/dev/null 2>&1

# ---- a subnet route, there and back -----------------------------------------
info "a subnet route through a played router"
eventually "a host behind the router answers ping" 30 ping1 10.99.0.7
ok "... through the mesh interface" test "$(route_iface 10.99.0.7)" = "$IF"
ok "TCP to it and the answer back" echo_from 10.99.0.7 80 router "$MAC"
ok "DNS to it and the answer back" dns_to 10.99.0.53
ok "the router saw this machine's mesh address" heard router "served ping from $MAC to 10.99.0.7"

# ---- this machine as a subnet router ----------------------------------------
SRV=$(answering 1.1.1.1 9.9.9.9)
info "this machine as a subnet router: a played computer reaches $SRV through it"
eventually "(control) this machine reaches $SRV itself" 20 dns_to "$SRV"
# what was on the wire and in the tunnel, shown if the DNS answer does not come
watch_dns() { # server
  tcpdump -l -v -nn -i "$DEFAULT_IF" "udp and host $1" >"$WORK/dns-up" 2>/dev/null &
  CAPTURES=$!
  tcpdump -l -v -nn -i "$IF" "udp and host $1" >"$WORK/dns-tun" 2>/dev/null &
  CAPTURES="$CAPTURES $!"
}
unwatch_dns() { # player
  kill $CAPTURES 2>/dev/null; wait $CAPTURES 2>/dev/null; CAPTURES=""
  if ! heard "$1" "reply dns"; then
    echo "-- on $DEFAULT_IF"; head -20 "$WORK/dns-up"
    echo "-- on $IF"; head -20 "$WORK/dns-tun"
  fi
}
# Several in a row must all get through: one can be luck (pf NAT takes an
# interface's addresses in turn). The far side is a public server, which may
# leave the runner's queries unanswered, so a query counts against meshd only
# if it did not leave by the card with the card's address, or if its answer came
# in there and did not reach the played computer. Each query has a port of its
# own on either side of the NAT, and those are counted.
card_ports() { # src|dst filter: how many such ports the capture shows
  tcpdump -nn -r "$WORK/series.pcap" "$2" 2>/dev/null | awk -v end="$1" '
    { for (i = 2; i < NF; i++) if ($i == ">") { a = end == "src" ? $(i - 1) : $(i + 1); sub(/:$/, "", a); n = split(a, p, "."); print p[n] } }' |
    sort -u | grep -c .
}
player_ports() { # player sent|reply kind server
  # ("sent dns|syn SERVER PORT", "reply dns SERVER PORT", "reply syn SERVER 443 PORT")
  awk -v w="$2" -v k="$3" -v s="$4" '$1 == w && $2 == k && $3 == s { print $NF }' "$WORK/player-$1.log" | sort -u | grep -c .
}
# 0: all got through; 1: one was lost here; 2: too few answers to say
series() { # player dns|syn server [port]
  local who=$1 kind=$2 srv=$3 port=${4:-} sent got out back pid to from
  probes "$who"
  sleep 3 # (no stragglers of what went before)
  forget "$who"
  : >"$WORK/series.err"
  tcpdump -U -nn -i "$DEFAULT_IF" -w "$WORK/series.pcap" "host $srv" 2>"$WORK/series.err" &
  pid=$!
  for _ in $(seq 1 50); do grep -q listening "$WORK/series.err" && break; sleep 0.1; done
  probes "$who" "$kind $srv $port"
  # (one is sent every 0.6 s on the runner: 8 take 5 s, more when it is slow)
  for _ in $(seq 1 40); do
    [ "$(player_ports "$who" sent "$kind" "$srv")" -ge 8 ] && break
    sleep 0.5
  done
  probes "$who"
  sleep 3
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  sleep 1
  sent=$(player_ports "$who" sent "$kind" "$srv")
  got=$(player_ports "$who" reply "$kind" "$srv")
  if [ "$kind" = dns ]; then
    to="udp and src host $IP and dst host $srv and dst port 53"
    from="udp and src host $srv and src port 53 and dst host $IP"
  else
    to="tcp and src host $IP and dst host $srv and dst port $port and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
    from="tcp and src host $srv and src port $port and dst host $IP and tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)"
  fi
  out=$(card_ports src "$to")
  back=$(card_ports dst "$from")
  echo "$kind to $srv: $sent sent, $out left by the card, $back answered there, $got answers reached the played computer"
  [ "$sent" -ge 8 ] && [ "$out" -ge "$sent" ] && [ "$got" -ge "$back" ] || return 1
  [ "$got" -ge 3 ] || return 2
}
# The second server is asked only if the first answers too little to judge by.
check_all() { # description player dns|syn port server server
  local d=$1 who=$2 kind=$3 port=$4 srv rc=2
  shift 4
  for srv in "$@"; do
    series "$who" "$kind" "$srv" "$port"
    rc=$?
    [ "$rc" = 2 ] || break
    echo "(too few answers from $srv to judge by)"
  done
  if [ "$rc" = 0 ]; then pass "$d"; else fail "$d"; fi
}
[ "$OS" != Darwin ] || pfctl -a com.apple/meshd -s nat 2>&1
watch_dns "$SRV"
probes peer "dns $SRV" "syn $SRV 443"
eventually "DNS through this router: the answer comes back (pf NAT)" 30 heard peer "reply dns $SRV"
eventually "TCP through this router: the SYN is answered" 30 heard peer "reply syn $SRV 443"
probes peer
if [ "$SRV" = 9.9.9.9 ]; then ALT=1.1.1.1; else ALT=9.9.9.9; fi
# TRIAL: the NAT rule gone, both series must be red
if [ "${TRIAL:-}" = nonat ]; then pfctl -a com.apple/meshd -F nat 2>&1; fi
check_all "... and every one of a series of DNS queries" peer dns "" "$SRV" "$ALT"
check_all "... and every one of a series of TCP connections" peer syn 443 "$SRV" "$ALT"
unwatch_dns peer

# ---- this machine as an exit node -------------------------------------------
SRV=$(answering 8.8.8.8 9.9.9.9)
info "this machine as an exit node: a played client reaches $SRV through it"
eventually "(control) this machine reaches $SRV itself" 20 dns_to "$SRV"
watch_dns "$SRV"
probes client "dns $SRV" "syn $SRV 443"
eventually "DNS through this exit node: the answer comes back (pf NAT)" 30 heard client "reply dns $SRV"
eventually "TCP through this exit node: the SYN is answered" 30 heard client "reply syn $SRV 443"
probes client
if [ "$SRV" = 9.9.9.9 ]; then ALT=8.8.8.8; else ALT=9.9.9.9; fi
if [ "${TRIAL:-}" = nonat ]; then pfctl -a com.apple/meshd -F nat 2>&1; fi
check_all "... and every one of a series of DNS queries" client dns "" "$SRV" "$ALT"
check_all "... and every one of a series of TCP connections" client syn 443 "$SRV" "$ALT"
unwatch_dns client

info "meshd's rules and routes are removed behind its back"
if [ "$OS" = Darwin ]; then
  nat_there() { pfctl -a com.apple/meshd -s nat 2>/dev/null | grep -q '^nat '; }
  remove_them() {
    pfctl -a com.apple/meshd -F all >/dev/null 2>&1
    route -n delete -net 10.99.0.0/24 >/dev/null 2>&1
    ! nat_there && [ "$(route_iface 10.99.0.7)" != "$IF" ]
  }
else
  nat_there() { nft list table ip meshd-mesh0; }
  remove_them() { nft delete table ip meshd-mesh0 && ! nat_there; }
fi
ok "(control) the NAT rule is there" nat_there
gone=""
# (meshd may be quicker than the look: a second try, not more, as a route it
# has to repair three times in a minute waits for the next refresh)
for _ in 1 2; do remove_them >/dev/null 2>&1 && { gone=1; break; }; sleep 1; done
if [ -n "$gone" ]; then
  pass "(setup) they are gone"
  forget client
  probes client "dns $SRV"
  # (looked for every refresh_secs: 30 unless set)
  eventually "the NAT rule is put back" 45 nat_there
  forget client
  eventually "... and the client's query is answered again" 15 heard client "reply dns $SRV"
  eventually "the subnet route is put back" 45 ping1 10.99.0.7
  probes client
else
  fail "(setup) meshd's NAT rule and route could not be removed: not checked that they are put back"
fi

# (that a route which covers a lighthouse elsewhere is refused cannot be shown
# here: the lighthouse is this machine)
info "a peer advertises this computer's own network"
OWN=${IP%.*}.0/24
enroll cover --routes "$OWN"
start_player cover
eventually "it is refused, and the log says so" 45 grep -q "not installing route $OWN from cover" "$WORK/up.log"
ok "the network stays where it was" test "$(route_iface "${IP%.*}.1")" != "$IF"
stop_player cover
stop_up
stop_after forward

# ---- a played exit node, there and back -------------------------------------
info "a played exit node"
exit_on() { status_has '^exit: ACTIVE'; }
arm_watchdog 300 # (the look past 60 s takes its time)
start_up --exit-node gw
if eventually "the exit becomes active" 45 exit_on; then
  IF=$(route_iface 203.0.113.9)
  ok "an address out there leads into the tunnel" test "$IF" != "$DEFAULT_IF"
  capture_start cap-exit
  eventually "ping through the exit node is answered" 20 ping1 203.0.113.9
  ok "TCP through the exit node and the answer back" echo_from 203.0.113.9 80 gw "$MAC"
  ok "DNS through the exit node and the answer back" dns_to 203.0.113.53
  ok "a real internet address goes through it too" echo_from 1.0.0.1 80 gw "$MAC"
  # Other programs of this machine (a CI runner's agent among them) go into the
  # tunnel too while the exit is on: to a played node, their HTTPS gets no
  # answer, so that they wait and try again, instead of reading our echo.
  ok "... and what is sent to port 443 there is left unanswered" unanswered 1.0.0.1 443
  ok "the exit node saw this machine's mesh address" heard gw "served ping from $MAC to 203.0.113.9"
  eventually "peers are still reached with the exit on" 20 ping1 "$PEER"
  ok "... and the relayed one" ping1 "$FAR"
  capture_stop
  no_leak "nothing of it left through $DEFAULT_IF" cap-exit

  if [ "$OS" = Darwin ]; then
    info "the two halves of the exit route are deleted behind meshd's back"
    halves_back() { [ "$(route_iface 203.0.113.9)" = "$IF" ] && [ "$(route_iface 1.0.0.1)" = "$IF" ]; }
    halves_gone() {
      route -n delete -net 0.0.0.0/1 >/dev/null 2>&1
      route -n delete -net 128.0.0.0/1 >/dev/null 2>&1
      [ "$(route_iface 203.0.113.9)" != "$IF" ]
    }
    gone=""
    # (meshd may be quicker than the look: a second try, not more, as a route
    # it has to repair three times in a minute waits for the next refresh)
    for _ in 1 2; do halves_gone && { gone=1; break; }; sleep 1; done
    if [ -n "$gone" ]; then
      pass "(setup) they are gone"
      # (Linux looks every refresh_secs, 30 s; macOS is told of the change)
      eventually "they are put back within 4 s" 4 halves_back
      capture_start cap-back
      ok "the traffic goes through the exit node again" ping1 203.0.113.9
      capture_stop
      no_leak "... and not through $DEFAULT_IF" cap-back
    else
      fail "(setup) the exit route could not be deleted: not checked that it is put back"
    fi
  fi

  info "the exit node goes away and comes back"
  stop_player gw
  capture_start cap-gone
  gone() { ! ping1 203.0.113.9; }
  ok "(control) the exit node no longer answers" gone
  # the session to a silent peer is given up after 60 s: traffic past that
  # (what happens after 5 minutes is a test of the engine)
  end=$((SECONDS + 75))
  while ((SECONDS < end)); do ping1 203.0.113.9 >/dev/null 2>&1; sleep 3; done
  capture_stop
  no_leak "nothing leaves through $DEFAULT_IF instead, 75 s long" cap-gone
  ok "... and the exit route is still in" test "$(route_iface 203.0.113.9)" = "$IF"
  start_player gw
  eventually "the exit node is back: the traffic goes on" 90 ping1 203.0.113.9

  info "a restart and kill -9 with the exit on"
  stop_up
  start_up --exit-node gw
  eventually "after a restart the exit works again" 45 echo_from 203.0.113.9 80 gw "$MAC"
  kill_up
  start_up --exit-node gw
  eventually "after kill -9 and a start the exit works again" 45 echo_from 203.0.113.9 80 gw "$MAC"
  eventually "... and meshd says ACTIVE" 20 exit_on
  ok "(control) before the stop an address out there is in the tunnel" test "$(route_iface 203.0.113.9)" != "$DEFAULT_IF"
fi
stop_up
disarm_watchdog
ok "after the stop an address out there is not in the tunnel" test "$(route_iface 203.0.113.9)" = "$DEFAULT_IF"
# (one query to the real internet can be lost: tried again)
internet() { dns_to 8.8.8.8 || dns_to 9.9.9.9; }
eventually "... and this machine reaches the internet again" 20 internet
stop_after exit

# ---- an exit node that itself uses one --------------------------------------
# Two sets of pf rules at once: the forwarding's (com.apple/meshd) and those
# that end what was open before the exit (com.apple/meshd-exit), here on a
# played card so that this computer's own connections are left alone. A client
# of this exit node gets the same with the second set as without it.
if [ "$OS" = Darwin ]; then
  info "this machine as an exit node and a router, itself using an exit node"
  if ifconfig feth5 create && ifconfig feth6 create && ifconfig feth5 peer feth6 &&
    ifconfig feth5 inet 10.205.0.1/24 up && ifconfig feth6 up; then
    GOT=()
    for CARDS in none feth5; do
      export MESHD_TEST_PF_CARDS=$CARDS
      arm_watchdog 120
      start_up --exit-node gw
      eventually "the exit becomes active (rules on: $CARDS)" 45 status_has '^exit: ACTIVE'
      forget client
      probes client "dns $SRV" "syn 203.0.113.9 80"
      sleep 10
      probes client
      GOT+=("dns=$(heard client "reply dns" && echo yes || echo no) tcp=$(heard client "reply syn" && echo yes || echo no)")
      echo "a client of this exit node, rules on $CARDS: ${GOT[${#GOT[@]} - 1]}"
      ok "this machine's own TCP goes through the exit node" echo_from 203.0.113.9 80 gw "$MAC"
      if [ "$CARDS" = feth5 ]; then
        ok "the forwarding's rules are in" bash -c "pfctl -a com.apple/meshd -s nat 2>/dev/null | grep -q '^nat '"
        ok "... and beside them those for the card" bash -c "pfctl -a com.apple/meshd-exit -s rules 2>/dev/null | grep -q 'block return-rst out on feth5 '"
        ok "... and for what leaves the card's address through the tunnel" bash -c "pfctl -a com.apple/meshd-exit -s rules 2>/dev/null | grep -q 'on utun.* from 10.205.0.1 '"
        ok "the mesh's address is in no rule" bash -c "! pfctl -a com.apple/meshd-exit -s rules 2>/dev/null | grep -q 'from $MAC '"
      fi
      stop_up
      disarm_watchdog
    done
    ok "a client of this exit node gets the same with the rules as without" test "${GOT[0]}" = "${GOT[1]}"
    ok "after the stop the anchor for the card is empty" test -z "$(pfctl -a com.apple/meshd-exit -s rules 2>/dev/null)"
    export MESHD_TEST_PF_CARDS=none
  else
    fail "(setup) no played card"
  fi
  ifconfig feth5 destroy 2>/dev/null
  ifconfig feth6 destroy 2>/dev/null
fi

# ---- a second signal during the stop ----------------------------------------
if [ "$OS" = Darwin ]; then
  info "a second signal while the stop hangs"
  # a `route` that hangs once, the first time it is run after $WORK/hang exists
  mkdir -p "$WORK/hangbin"
  cat >"$WORK/hangbin/route" <<SH
#!/bin/sh
if [ -e "$WORK/hang" ] && mkdir "$WORK/hung" 2>/dev/null; then echo \$\$ >"$WORK/hung/pid"
  i=0; while [ \$i -lt 60 ] && kill -0 $$ 2>/dev/null; do sleep 1; i=\$((i + 1)); done; fi
exec $(command -v route) "\$@"
SH
  chmod +x "$WORK/hangbin/route"
  ROUTES_BEFORE=$(route_snapshot)
  FWD_BEFORE=$(sysctl -n net.inet.ip.forwarding)
  no_pf_rules() { ! { pfctl -a com.apple/meshd -s nat; pfctl -a com.apple/meshd -s rules; } 2>/dev/null | grep -q .; }
  no_names() { ! grep -q '\.mesh$' /etc/hosts; }
  arm_watchdog 90
  OLD_PATH=$PATH
  export PATH="$WORK/hangbin:$PATH"
  start_up --exit-node gw
  export PATH=$OLD_PATH
  all_there() {
    status_has '^exit: ACTIVE' && pfctl -a com.apple/meshd -s nat 2>/dev/null | grep -q '^nat ' &&
      grep -q '\.mesh$' /etc/hosts && [ "$(route_snapshot)" != "$ROUTES_BEFORE" ]
  }
  setup "the exit is active; pf rule, names and routes are there" 45 all_there
  touch "$WORK/hang"
  kill -TERM "$UP_PID"
  sleep 2
  ok "the first SIGTERM does not end a meshd that is stuck in its stop" kill -0 "$UP_PID"
  ok "(control) it is stuck in route" test -s "$WORK/hung/pid"
  START=$SECONDS
  kill -TERM "$UP_PID"
  for _ in $(seq 1 24); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 0.5; done
  if kill -0 "$UP_PID" 2>/dev/null; then fail "the second SIGTERM ends it within 12 s"; kill -KILL "$UP_PID"; fi
  wait "$UP_PID"; RC=$?
  UP_PID=""
  ok "the second SIGTERM ends it ($((SECONDS - START)) s), with status 143" test "$RC" -eq 143
  kill "$(cat "$WORK/hung/pid" 2>/dev/null)" 2>/dev/null
  rm -f "$WORK/hung/pid"
  rm -f "$WORK/hang"
  disarm_watchdog
  ok "after the forced exit the routes are as before" test "$(route_snapshot)" = "$ROUTES_BEFORE"
  ok "... no pf rule of meshd is left" no_pf_rules
  ok "... no name is left in /etc/hosts" no_names
  ok "... and forwarding is as before" test "$(sysctl -n net.inet.ip.forwarding)" = "$FWD_BEFORE"
  start_up
  eventually "the next start works" 30 ping1 "$PEER"
  stop_up
fi
stop_after signal

# ---- restart and kill -9 with traffic ---------------------------------------
info "restart and kill -9 while a peer sends"
start_up
eventually "ping of the peer after a start" 30 ping1 "$PEER"
probes peer "ping $MAC"
eventually "the peer's pings are answered" 20 heard peer "reply ping $MAC"
# like a closed terminal or a lost SSH session, which can send SIGHUP twice
hup_up() {
  kill -HUP "$UP_PID"
  sleep 0.02
  kill -HUP "$UP_PID" 2>/dev/null
  for _ in $(seq 1 30); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$UP_PID" 2>/dev/null; then fail "SIGHUP ends meshd up within 30 s"; kill -KILL "$UP_PID"; fi
  wait "$UP_PID"
  local rc=$?
  UP_PID=""
  ok "SIGHUP ends meshd up with status 0" test "$rc" = 0
  ok "... and leaves no route to the subnet" test "$(route_iface 10.99.0.7)" = "$DEFAULT_IF"
}
for how in "a restart" "kill -9" "a closed terminal"; do
  case $how in
  "kill -9") kill_up ;;
  "a restart") stop_up ;;
  *) hup_up ;;
  esac
  forget peer
  start_up
  # (both measured from the start; 1 to 2 s on the runner)
  eventually "a peer that was sending reaches this machine within 10 s of the start after $how" 10 heard peer "reply ping $MAC"
  eventually "... and this machine reaches it" 10 ping1 "$PEER"
  ok "meshd up says it is up" is_up
done
probes peer

# ---- the lighthouse restarts --------------------------------------------------
info "the lighthouse goes away and comes back"
eventually "(setup) the peer is direct" 30 path_is peer direct
kill -TERM "$LH_PID"; wait "$LH_PID" 2>/dev/null; LH_PID=""
sleep 2
ok "with the lighthouse gone the direct peer is still reached" ping1 "$PEER"
sleep 8 # what was seen is written down after 5 s
stop_up
stop_player peer
start_up
start_player peer
eventually "both restarted with the lighthouse gone: they find each other again" 60 ping1 "$PEER"
start_lighthouse
eventually "the relayed peer is reached again" 60 ping1 "$FAR"

ok "(control) before the stop the subnet leads into the tunnel" test "$(route_iface 10.99.0.7)" != "$DEFAULT_IF"
stop_up
ok "no leftover route to the subnet" test "$(route_iface 10.99.0.7)" = "$DEFAULT_IF"
stop_after restart

# ---- UDP blocked: the TCP fallback ------------------------------------------
info "UDP to the lighthouse is blocked: TCP, and back to UDP"
start_up --tcp-fallback-secs 3 --tcp-reprobe-secs 3 --tcp-reprobe-cap-secs 3
eventually "the lighthouse session is up over UDP" 30 status_has '^lighthouse: .* up (udp)'
eventually "the relayed peer is reached" 30 ping1 "$FAR"
if block_udp_port "$PORT"; then
  eventually "with UDP blocked the session is up over TCP" 60 status_has '^lighthouse: .* up (tcp)'
  eventually "a relayed peer is reached over TCP" 90 ping1 "$FAR"
  ok "TCP to it and the answer back" echo_from "$FAR" 7777 far "$MAC"
  # a new computer joins while no UDP gets through (the join string names the
  # TCP port, as after `init --tcp-port`)
  JOIN_UDP=$JOIN
  JOIN="$JOIN?tcp=$TCPPORT"
  enroll tcpjoin
  JOIN=$JOIN_UDP
  ok "a new computer joins with UDP blocked, over TCP" grep -q "^lighthouse_tcp = \"$LHIP:$TCPPORT\"" "$WORK/nodes/tcpjoin/config.toml"
  unfilter
  eventually "with the block gone meshd goes back to UDP" 60 status_has '^lighthouse: .* up (udp)'
  eventually "... and the relayed peer is reached" 60 ping1 "$FAR"
else
  fail "UDP cannot be blocked here"
fi
stop_up
stop_after tcp

# ---- repair -----------------------------------------------------------------
info "repair: the line to a peer loses packets"
configure mac 'repair = "on"'
start_up
eventually "the peer is reached directly" 30 ping1 "$PEER"
eventually "... over a direct path" 30 path_is peer direct
# the peer sends plenty to this machine: what is lost on the way is repaired
if lose_udp_port "$((PORT + 3))" 0.03; then
  probes peer "load $MAC 9"
  restored() { status | grep -Eq 'packets lost on the way, ([5-9][0-9]|100)% of them restored'; }
  eventually "most of what is lost on the way is restored (repair)" 60 restored
  status | grep -A1 '^  peer'
  probes peer
  unfilter
else
  fail "no loss can be made here"
fi
stop_up
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
stop_after repair

# ---- stealth ----------------------------------------------------------------
info "stealth: this machine rests, and a peer still reaches it"
configure mac 'stealth = true' 'stealth_ladder = [2, 4]' 'stealth_min_gap = 2' 'stealth_quiet_after = 3'
resting() { status_has '^stealth: resting'; }
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
if eventually "this machine goes to rest" 120 resting; then
  status | grep '^stealth:'
  probes peer "ping $MAC"
  forget peer
  eventually "a peer reaches the resting machine" 40 heard peer "reply ping $MAC"
  # (the status is written every few seconds: see it awake, then resting
  # again, or the last two checks read what was there before)
  awake() { status_has '^stealth: ' && ! resting; }
  if eventually "status says it is awake while the peer goes on" 20 awake; then
    probes peer
    eventually "it rests again" 120 resting &&
      eventually "and what it sends itself wakes it" 30 ping1 "$PEER"
  fi
fi
stop_up
cp "$WORK/config.toml.mac" "$WORK/nodes/mac/config.toml"
stop_after stealth

# ---- rotation and revocation ------------------------------------------------
info "the mesh secret is rotated"
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
eventually "... and the relayed one" 30 ping1 "$FAR"
probes peer "ping $MAC"
ok "rotate-secret" "$MESHD" lighthouse rotate-secret --grace 15s --force --dir "$WORK/lh"
eventually "this machine has the new secret" 30 status_has '^mesh secret: epoch 2'
SECRETS="$WORK/nodes/mac/secrets/mesh.secrets"
ok "(control) during the grace its file holds the old one too" grep -q '^previous' "$SECRETS"
sleep 17
forget peer
eventually "after the grace the peer still reaches this machine" 15 heard peer "reply ping $MAC"
ok "... and this machine the peer" ping1 "$PEER"
ok "... and the relayed one" ping1 "$FAR"
ok "the old secret is gone from this machine's file" bash -c "grep -q '^current' '$SECRETS' && ! grep -q '^previous' '$SECRETS'"
stop_up
start_up
eventually "after a restart the peers are still reached (the new secret was kept)" 30 ping1 "$PEER"
probes peer

info "a peer is revoked"
# What passes to and from the revoked computer's UDP port (all of this is on
# the loopback interface). It is started afresh, so that it is on UDP and not
# still on TCP from the block above.
stop_player far
start_player far
eventually "(setup) the computer to be revoked is reached" 60 ping1 "$FAR"
LO=lo; [ "$OS" != Darwin ] || LO=lo0
FARPORT=$(sed -n 's/^far is up as .*UDP port \([0-9]*\).*/\1/p' "$WORK/player-far.log" | tail -1)
capture_far() { # seconds
  tcpdump -l -nn -i "$LO" "udp port $FARPORT" >"$WORK/cap-far" 2>"$WORK/cap-far.err" &
  CAPTURES=$!
  sleep "$1"
  kill $CAPTURES 2>/dev/null; wait $CAPTURES 2>/dev/null; CAPTURES=""
  FAR_SENT=$(grep -c "\.$FARPORT > " "$WORK/cap-far")
  FAR_GOT=$(grep -c " > [0-9.]*\.$FARPORT: " "$WORK/cap-far")
  echo "the computer on port $FARPORT sent $FAR_SENT packets, got $FAR_GOT"
}
probes far "ping $MAC"
capture_far 6
ok "(control) before it is revoked the capture sees answers to it" test "${FAR_GOT:-0}" -gt 0
ok "revoke" "$MESHD" revoke far --dir "$WORK/lh"
cut_off() { ! ping1 "$FAR"; }
eventually "the revoked peer is no longer reached" 30 cut_off
sleep 3
ok "... and stays so" cut_off
capture_far 25
ok "it goes on trying" test "${FAR_SENT:-0}" -gt 0
ok "... and gets no answer at all" test "${FAR_GOT:-1}" -eq 0
[ "${FAR_GOT:-1}" -eq 0 ] || head -20 "$WORK/cap-far"
probes far
ok "the others are" ping1 "$PEER"
stop_up

info "revoke and rotate together, and a computer that missed two rotations"
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
setup "the router's host is reached before the router is revoked" 30 ping1 10.99.0.7
ok "revoke --rotate-secret" "$MESHD" revoke router --rotate-secret --grace 10s --force --dir "$WORK/lh"
router_gone() { ! ping1 10.99.0.7; }
eventually "the revoked router is cut off during the grace" 15 router_gone
eventually "the others have the new secret" 30 status_has '^mesh secret: epoch 3'
eventually "... and are reached" 20 ping1 "$PEER"
stop_up
# Two rotations that only this computer misses. The grace must be long enough
# for the lighthouse to hand the new secret to the computers that are online
# (it sends it after a moment, several times): with less they miss it too, and
# the check below would fail for them, not for this computer. The sleep lets
# each grace end, so that the secret this computer holds is accepted no more.
for _ in 1 2; do
  sleep 11
  "$MESHD" lighthouse rotate-secret --grace 8s --force --dir "$WORK/lh" >/dev/null 2>&1 || fail "rotate-secret"
done
sleep 3
start_up
sleep 15
ok "after two missed rotations this computer is not connected" lighthouse_away
stop_up
"$MESHD" lighthouse join-string --dir "$WORK/lh" | grep -o 'meshd://[^ ]*' >"$WORK/rekey.join"
chmod 600 "$WORK/rekey.join"
ok "meshd rekey" "$MESHD" rekey --join-string-file "$WORK/rekey.join" --dir "$WORK/nodes/mac"
start_up
eventually "... and it is back" 30 status_has '^lighthouse: .* up'
eventually "... with the peers" 90 ping1 "$PEER"
stop_up
stop_after revoke

# ---- the network changes, and back ------------------------------------------
info "the network changes and comes back"
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
probes peer "ping $MAC"
if eventually "(setup) the lighthouse session is up before" 20 lighthouse_up && other_network; then
  arm_watchdog 130
  # macOS: the socket follows the default route to the other network, where the
  # lighthouse is out of reach, and both are asserted. In a Linux trial the
  # lighthouse is a local address, reached whatever the default route: there is
  # nothing to wait for, so just stay as long as a session needs to die (35 s).
  if [ "$OS" = Darwin ]; then
    eventually "meshd sends through the other interface" 10 sends_through feth7
    eventually "... and loses the lighthouse there" 90 lighthouse_away # (50 to 56 s on the runner)
  else
    sleep 40
  fi
  first_network
  disarm_watchdog
  setup "the default route is back as it was" 10 default_as_found
  [ "$OS" != Darwin ] || eventually "back: meshd sends through $DEFAULT_IF again" 10 sends_through "$DEFAULT_IF"
  forget peer
  eventually "... the peer reaches this machine within 15 s" 15 heard peer "reply ping $MAC"
  eventually "... and this machine the peer" 15 ping1 "$PEER"
  eventually "... and the lighthouse session is up" 30 status_has '^lighthouse: .* up'
else
  fail "(setup) no other network, or no session to lose: the change of network is not checked"
  first_network
fi
probes peer
stop_up
stop_after network

# ---- another VPN takes the routes (F1) --------------------------------------
# (on Linux netns.sh covers this: the cure there is a policy rule)
if [ "$OS" != Darwin ]; then
  info "another VPN: macOS only"
  finish
fi
info "another VPN takes the mesh network's route"
ROUTES_BEFORE=$(route_snapshot)
if ! vpn_up; then fail "no second tunnel can be made here"; finish; fi

# both halves of the mesh network lead into meshd's tunnel
halves_on_us() {
  [ "$(route_iface 10.77.0.10)" = "$IF" ] && [ "$(route_iface 10.77.0.200)" = "$IF" ] &&
    [ "$(netstat -rn -f inet | awk -v i="$IF" '$1 ~ /^10\.77.*\/25$/ && $4 == i' | wc -l | tr -d ' ')" = 2 ]
}
# the same for the IPv6 /48
halves6_on_us() {
  [ "$(netstat -rn -f inet6 | awk -v i="$IF" '$1 ~ /^fd[0-9a-f:]*\/49$/ && $4 == i' | wc -l | tr -d ' ')" = 2 ]
}
no_halves_of_mesh() { ! netstat -rn -f inet | awk '$1 ~ /^10\.77.*\/25$/' | grep -q .; }
vpn_has_mesh() { netstat -rn -f inet | awk -v i="$VPN_IF" '$1 ~ /^10\.77(\.0)?(\.0)?\/24$/ && $4 == i' | grep -q .; }
holds() { status_has "mesh route: 10.77.0.0/24 leads through $VPN_IF"; }
not_held() { ! status_has 'mesh route: '; }
# pings five times a second from here to the end of what is done meanwhile
ping_start() { ping -i 0.2 "$PEER" >"$WORK/ping.log" 2>&1 & PING_PID=$!; CAPTURES=$!; sleep 1; }
ping_whole() { # description
  local d=$1 sent got
  sleep 1
  kill -INT "$PING_PID"; wait "$PING_PID" 2>/dev/null; CAPTURES=""
  sent=$(sed -n 's/^\([0-9]*\) packets transmitted.*/\1/p' "$WORK/ping.log")
  got=$(sed -n 's/.* \([0-9]*\) packets received.*/\1/p' "$WORK/ping.log")
  echo "ping: $got of $sent answered"
  # (the last one may still be on its way)
  if [ "${sent:-0}" -ge 10 ] && [ "${got:-0}" -ge $((sent - 1)) ]; then pass "$d"; else fail "$d"; fi
}

info "meshd first, then the other VPN"
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
IF=$(iface_with_ip "$MAC")
ok "the two halves lead into $IF" halves_on_us
ok "... and those of the IPv6 /48" halves6_on_us
netstat -rn -f inet6 | grep '^fd'
ping_start
vpn_takes 10.77.0.0/24
ok "the other one holds the /24" vpn_has_mesh
sleep 5
ok "the halves stay on meshd's tunnel" halves_on_us
ping_whole "ping goes on all the while"
eventually "meshd status says who holds the route" 5 holds
status | grep 'mesh route:'
# all three gone, as when that client tears its tunnel down and takes them
for n in 10.77.0.0/24 10.77.0.0/25 10.77.0.128/25; do route -n delete -net "$n" >/dev/null 2>&1; done
# (3 s measured; a ping that fails takes 2.5 s, so 4 s allowed two tries)
eventually "all three routes deleted: the peer is reached again within 8 s" 8 ping1 "$PEER"
# (the peer may answer by its own new route before meshd has put them back)
eventually "... the halves are back" 8 halves_on_us
eventually "... and status no longer names the other one" 10 not_held
arm_watchdog 60
vpn_takes_default
eventually "the default route goes to it: meshd follows within 5 s, no address changed" 5 sends_through "$VPN_IF"
vpn_gives_default
disarm_watchdog
setup "the default route is back as it was" 10 default_as_found
eventually "... and follows it back within 5 s" 5 sends_through "$DEFAULT_IF"
eventually "... the peer is reached" 10 ping1 "$PEER"
eventually "... and the lighthouse session is up" 30 status_has '^lighthouse: .* up'
stop_up
ok "after the stop none of meshd's routes is left" no_halves_of_mesh
ok "... nor of the IPv6 /48" bash -c "! netstat -rn -f inet6 | grep -q '^fd[0-9a-f:]*/49'"
ok "... and nothing of the mesh network" bash -c "! netstat -rn -f inet | grep -q '^10\.77'"

info "the other VPN first, then meshd"
route -n add -net 10.77.0.0/24 -interface "$VPN_IF" >/dev/null
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
IF=$(iface_with_ip "$MAC")
ok "the halves lead into $IF" halves_on_us
ok "... the other's /24 is left alone" vpn_has_mesh
eventually "meshd status says who holds the route" 5 holds
kill_up
start_up
eventually "kill -9 and a start: the peer is reached" 30 ping1 "$PEER"
IF=$(iface_with_ip "$MAC")
ok "... the halves lead into $IF, none are left over" halves_on_us
ok "... the other's /24 is still there" vpn_has_mesh
stop_up
ok "after the stop none of meshd's halves is left" no_halves_of_mesh
ok "... and the other's route is still there" vpn_has_mesh
vpn_gives 10.77.0.0/24
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
kill_up
sleep 1
ok "kill -9 without the other one: its routes went with the tunnel" no_halves_of_mesh
start_up
eventually "... and a start: the peer is reached" 30 ping1 "$PEER"
stop_up
vpn_down
ok "after all of it the routes are as before" test "$(route_snapshot)" = "$ROUTES_BEFORE"
finish
