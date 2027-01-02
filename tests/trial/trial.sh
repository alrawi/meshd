#!/usr/bin/env bash
# macOS trial: what happens to connections that are open when an exit route
# comes in, and what pf rules on the card do about it. As root on a Mac, for a
# machine that may be thrown away. Everything is on a played card (feth); the
# machine's own card and connections are not touched. The "exit" is meshd's
# shape of routes, for the played networks only: the default stays, two halves
# lead into a tunnel, and a scoped default stays on the card.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT=${OUT:-/tmp/trial}
rm -rf "$OUT"; mkdir -p "$OUT"
ANCHOR=com.apple/meshd-exit
OTHER=com.apple/100.other
LH=203.0.113.100
LHPORT=41831
MUDP=41830
PIDS=()
TOKEN=""
OTHER_TOKEN=""
UT=""
D=""
FWD4=$(sysctl -n net.inet.ip.forwarding)
FWD6=$(sysctl -n net.inet6.ip6.forwarding)

say() { echo "==== $*"; }
now() { python3 -I -c 'import time; print("%.3f" % time.time())'; }
mark() { echo "$(now) $*" >>"$D/marks"; say "$*"; }

card_up() { # card far n
  ifconfig "$1" create && ifconfig "$2" create && ifconfig "$1" peer "$2" &&
    ifconfig "$1" inet "10.20$3.0.1/24" up && ifconfig "$1" inet6 "2001:db8:c$3::1" prefixlen 64 &&
    ifconfig "$2" up
}
ether() { ifconfig "$1" | awk '$1 == "ether" { print $2 }'; }
player() { # card far n
  : >"$D/commands$3"
  python3 -I "$HERE/played.py" "$2" "$(ether "$2")" "$(ether "$1")" "$D/commands$3" \
    "10.20$3.0.2" "10.20$3.0.3" "2001:db8:c$3::2" "2001:db8:c$3::3" >"$D/player$3.log" 2>&1 &
  PIDS+=($!)
}
# the routes of a computer with no exit: everything beyond by the card's router
routes_plain() { # n
  route -n add -net 203.0.113.0/24 "10.20$1.0.2"
  route -n add -inet6 -net 2001:db8:beef::/48 "2001:db8:c$1::2"
}
scoped_in() { # card n
  route -n add -ifscope "$1" -net 203.0.113.0/24 "10.20$2.0.2"
  route -n add -inet6 -ifscope "$1" -net 2001:db8:beef::/48 "2001:db8:c$2::2"
}
exit_in() { # card n
  scoped_in "$1" "$2"
  route -n add -net 203.0.113.0/25 -interface "$UT"
  route -n add -net 203.0.113.128/25 -interface "$UT"
  # (meshd refuses IPv6 on a Mac when the exit carries none)
  route -n add -inet6 -net 2001:db8:beef::/49 ::1 -reject
  route -n add -inet6 -net 2001:db8:beef:8000::/49 ::1 -reject
}
halves_out() {
  route -n delete -net 203.0.113.0/25
  route -n delete -net 203.0.113.128/25
  route -n delete -inet6 -net 2001:db8:beef::/49
  route -n delete -inet6 -net 2001:db8:beef:8000::/49
}
exit_out() { # card
  halves_out
  route -n delete -ifscope "$1" -net 203.0.113.0/24
  route -n delete -inet6 -ifscope "$1" -net 2001:db8:beef::/48
}

rules() { # card...
  echo 'table <meshd_local> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fe80::/10, fc00::/7, 2001:db8:c5::/64, 2001:db8:c3::/64 }'
  local c
  for c; do
    cat <<RULES
pass out quick on $c proto tcp from any to <meshd_local> no state
pass out quick on $c proto tcp from any to $LH port = $LHPORT no state
pass out quick on $c proto udp from any port = $MUDP to any no state
pass in quick on $c proto tcp from any to any flags S/SA keep state
pass out quick on $c proto tcp from any to any flags S/SA keep state
block return-rst out quick on $c proto tcp from any to any
RULES
    [ -n "${NO443:-}" ] || cat <<RULES
pass out quick on $c proto udp from any to <meshd_local> port = 443 no state
block return out quick on $c proto udp from any to any port = 443
RULES
  done
  # what began on a card and was moved into the tunnel by the routes (forwarding
  # on): it still has the card's address
  [ -z "$UT" ] || cat <<RULES
block return-rst out quick on $UT proto tcp from { 10.205.0.1, 2001:db8:c5::1, 10.203.0.1, 2001:db8:c3::1 } to any
RULES
  [ -z "$UT" ] || [ -n "${NO443:-}" ] || cat <<RULES
block return out quick on $UT proto udp from { 10.205.0.1, 2001:db8:c5::1, 10.203.0.1, 2001:db8:c3::1 } to any port = 443
RULES
}
rules_in() { # card...
  rules "$@" | pfctl -a "$ANCHOR" -f - 2>&1 | grep -v -e ALTQ -e '-f option' -e 'flushing of rules' -e 'present in the main' -e 'See /etc/pf.conf' -e '^$'
  [ -n "$TOKEN" ] || TOKEN=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p')
  pfctl -s info 2>/dev/null | head -1
}
rules_out() {
  pfctl -a "$ANCHOR" -F all 2>&1 | grep -v ALTQ
  [ -z "$TOKEN" ] || pfctl -X "$TOKEN" 2>&1 | grep -v ALTQ
  TOKEN=""
}
states() { # label
  say "states, $1"
  pfctl -ss 2>/dev/null | grep -E '10\.20[0-9]\.|2001:db8:c[0-9]|203\.0\.113' | head -60
}
pf_shows() { # label
  say "pf, $1"
  pfctl -s info 2>/dev/null | head -1
  pfctl -s References 2>/dev/null
  echo "anchors: $(pfctl -a com.apple -s Anchors 2>/dev/null | tr -d ' ' | tr '\n' ' ')"
  echo "rules in $ANCHOR: $(pfctl -a "$ANCHOR" -s rules 2>/dev/null | wc -l | tr -d ' ') lines; tables: $(pfctl -a "$ANCHOR" -s Tables 2>/dev/null | tr '\n' ' ')"
}

programs() { # log spec...
  local log=$1; shift
  python3 -I "$HERE/sockets.py" "$@" >>"$D/$log" 2>&1 &
  PIDS+=($!)
}
real() { # mode name args...
  "$OUT/real" "$@" >>"$D/real.log" 2>&1 &
  PIDS+=($!)
}
connect_in() { echo "$1 $2 $3 2222" >>"$D/commands${4:-5}"; }

begin() { # name
  D="$OUT/$1"
  mkdir -p "$D"
  say "scenario $1"
  card_up feth5 feth6 5 || exit 1
  player feth5 feth6 5
  sleep 3 # (IPv6 addresses are tentative for a moment)
  routes_plain 5
}
end() {
  kill "${PIDS[@]}" 2>/dev/null; wait "${PIDS[@]}" 2>/dev/null
  PIDS=()
  [ -z "$UT" ] || { halves_out >/dev/null 2>&1; }
  rules_out >/dev/null 2>&1
  pfctl -a "$OTHER" -F all >/dev/null 2>&1
  [ -z "$OTHER_TOKEN" ] || pfctl -X "$OTHER_TOKEN" >/dev/null 2>&1
  OTHER_TOKEN=""
  route -n delete -net 203.0.113.0/24 >/dev/null 2>&1
  route -n delete -inet6 -net 2001:db8:beef::/48 >/dev/null 2>&1
  local i
  for i in feth5 feth6 feth3 feth4; do ifconfig "$i" destroy 2>/dev/null; done
  sysctl -w net.inet.ip.forwarding="$FWD4" net.inet6.ip6.forwarding="$FWD6" >/dev/null
}
cleanup() {
  trap - EXIT
  end >/dev/null 2>&1
  [ -z "${UTUN_PID:-}" ] || kill "$UTUN_PID" 2>/dev/null
  [ -z "${DUMP_PID:-}" ] || kill "$DUMP_PID" 2>/dev/null
}
trap cleanup EXIT

say "the machine"
sw_vers
echo "forwarding $FWD4 $FWD6"
pfctl -s info 2>/dev/null | head -1
pfctl -sr 2>/dev/null
pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -f /etc/pf.conf 2>/dev/null
swiftc -O -o "$OUT/real" "$HERE/real.swift" 2>&1 | head -20
[ -x "$OUT/real" ] || echo "NO swift program"
python3 -I "$HERE/../e2e/macos_utun.py" >"$OUT/utun" 2>&1 &
UTUN_PID=$!
for _ in $(seq 1 50); do UT=$(head -1 "$OUT/utun"); case "$UT" in utun*) break ;; esac; sleep 0.1; done
echo "tunnel: $UT"
say "the rules, as pf reads them back"
rules feth5 | pfctl -n -v -f - 2>&1 | grep -v ALTQ
tcpdump -l -n -i "$UT" 'tcp[tcpflags] & tcp-syn != 0 or udp port 443' >"$OUT/tunnel.dump" 2>/dev/null &
DUMP_PID=$!

# ---- real QUIC against a block that ends after 90 s --------------------------
quic() { # name host idle [card]
  "$OUT/venv/bin/python3" "$HERE/quicpeer.py" client "$@" >>"$D/quic.log" 2>&1 &
  PIDS+=($!)
}
quic_scenario() {
  python3 -m venv "$OUT/venv" && "$OUT/venv/bin/pip" -q install aioquic==1.2.0 || exit 1
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$OUT/key.pem" -out "$OUT/cert.pem" -days 1 -subj /CN=trial 2>/dev/null
  swiftc -O -o "$OUT/nwquic" "$HERE/quic.swift" 2>&1 | head -20
  export RELAY=203.0.113.44,2001:db8:beef::44
  begin quic
  sysctl -w net.inet.ip.forwarding=0 net.inet6.ip6.forwarding=0 >/dev/null
  "$OUT/venv/bin/python3" "$HERE/quicpeer.py" serve "$OUT/cert.pem" "$OUT/key.pem" 4433 >"$D/server.log" 2>&1 &
  PIDS+=($!)
  sleep 2
  mark old-opened
  quic q4-idle30 203.0.113.44 30 feth5
  quic q4-idle60 203.0.113.44 60 feth5
  quic q6-idle30 2001:db8:beef::44 30 feth5
  "$OUT/nwquic" nw-default 203.0.113.44 0 >>"$D/quic.log" 2>&1 &
  PIDS+=($!)
  "$OUT/nwquic" nw-idle30 203.0.113.44 30000 >>"$D/quic.log" 2>&1 &
  PIDS+=($!)
  programs old.log wg-like,udp,203.0.113.9,443,if=feth5 wg-like6,udp,2001:db8:beef::9,443,if=feth5
  sleep 8
  mark exit-and-rules-in
  exit_in feth5 5 >/dev/null
  rules_in feth5
  sleep 10
  quic new-during-block 203.0.113.44 30
  sleep 80
  mark block-lifted
  NO443=1 rules_in feth5
  pfctl -a "$ANCHOR" -s rules 2>/dev/null
  sleep 5
  quic q4-new 203.0.113.44 30
  "$OUT/nwquic" nw-new 203.0.113.44 30000 >>"$D/quic.log" 2>&1 &
  PIDS+=($!)
  sleep 50
  mark end
  end
  say "QUIC clients"
  sed 's/^\([0-9.]*\)/\1/' "$D/quic.log" | head -80
  say "server side"; grep -v listening "$D/server.log" | head -30
  say "marks"; cat "$D/marks"
  say "into the tunnel, to port 443"
  grep -E '\.443:|\.443 ' "$OUT/tunnel.dump" | awk '{ print $3, $4, $5 }' | sort | uniq -c | head
  python3 -I "$HERE/report.py" "$D" quic
}
if [ "${1:-}" = quic ]; then quic_scenario; exit 0; fi

# ---- control, rules, new connections, removal --------------------------------
scenario() { # name forwarding pf(off|other)
  local name=$1 fwd=$2 prior=$3
  begin "$name"
  sysctl -w net.inet.ip.forwarding="$fwd" net.inet6.ip6.forwarding="$fwd" >/dev/null
  if [ "$prior" = other ]; then
    echo 'pass all keep state' | pfctl -a "$OTHER" -f - 2>/dev/null
    OTHER_TOKEN=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p')
  fi
  pf_shows "$name, before"
  programs server.log serve 2222
  sleep 0.5
  mark old-opened
  programs old.log \
    tcp4-unbound,tcp,203.0.113.9,8000 "tcp4-bound,tcp,203.0.113.9,8000,if=feth5" \
    tcp6-unbound,tcp,2001:db8:beef::9,8000 "tcp6-bound,tcp,2001:db8:beef::9,8000,if=feth5" \
    idle4-bound,idle,203.0.113.9,8000,if=feth5 idle4-unbound,idle,203.0.113.9,8000 \
    lan4,tcp,10.205.0.3,8000 lan6,tcp,2001:db8:c5::3,8000 \
    meshd-tcp,tcp,$LH,$LHPORT,if=feth5 meshd-udp,udp,203.0.113.9,443,if=feth5,from=$MUDP \
    udp4-443-unbound,udp,203.0.113.9,443 udp4-443-bound,udp,203.0.113.9,443,if=feth5 \
    udp6-443-unbound,udp,2001:db8:beef::9,443 udp6-443-bound,udp,2001:db8:beef::9,443,if=feth5 \
    udp4-9999-bound,udp,203.0.113.9,9999,if=feth5 udp4-443-lan,udp,10.205.0.3,443
  real url url4 http://203.0.113.9:8000/url4
  real url url6 'http://[2001:db8:beef::9]:8000/url6'
  real tcp nw4 203.0.113.9 8000
  real tcp nw6 2001:db8:beef::9 8000
  real udp nwudp4 203.0.113.9 443
  connect_in in-beyond-old 203.0.113.77 10.205.0.1
  connect_in in-lan-old 10.205.0.3 10.205.0.1
  sleep 6
  mark exit-in-no-rules
  exit_in feth5 5
  route -n get 203.0.113.9 | grep -E 'interface|gateway'
  programs new.log ctl4-unbound,tcp,203.0.113.9,8000 "ctl4-bound,tcp,203.0.113.9,8000,if=feth5"
  sleep 6
  mark rules-in
  rules_in feth5
  sleep 7
  if [ "$prior" = other ]; then
    states "$name, with the other program's states, before they are killed"
    mark states-killed
    pfctl -k 10.205.0.1 2>&1 | grep -v ALTQ
    pfctl -k 2001:db8:c5::1 2>&1 | grep -v ALTQ
    sleep 7
  fi
  mark new
  programs new.log \
    new4-unbound,tcp,203.0.113.9,8000 "new4-bound,tcp,203.0.113.9,8000,if=feth5" \
    "new6-bound,tcp,2001:db8:beef::9,8000,if=feth5" new6-unbound,tcp,2001:db8:beef::9,8000 \
    new-lan4,tcp,10.205.0.3,8000 new-meshd-tcp,tcp,$LH,$LHPORT,if=feth5 \
    new-udp4-443-bound,udp,203.0.113.9,443,if=feth5 new-udp4-443-lan,udp,10.205.0.3,443
  connect_in in-beyond-new 203.0.113.78 10.205.0.1
  connect_in in-lan-new 10.205.0.3 10.205.0.1
  sleep 7
  states "$name, rules in"
  say "the anchor's counters"
  pfctl -a "$ANCHOR" -vs rules 2>/dev/null
  mark rules-out
  rules_out
  pf_shows "$name, after -F all and the token"
  states "$name, after -F all"
  sleep 3
  mark end
  end
  pf_shows "$name, at the end"
}
scenario fwd0-pf-off 0 off
scenario fwd1-pf-off 1 off
scenario fwd0-pf-other 0 other

# ---- out and in again, another card, a link that goes away -------------------
begin changes
sysctl -w net.inet.ip.forwarding=0 net.inet6.ip6.forwarding=0 >/dev/null
card_up feth3 feth4 3 && player feth3 feth4 3
sleep 3
# (a second card that is up has a scoped default of its own from the system)
scoped_in feth3 3
mark exit-in
exit_in feth5 5
rules_in feth5
programs c.log "first-bound,tcp,203.0.113.9,8000,if=feth5"
sleep 4
mark exit-out
halves_out
route -n delete -ifscope feth5 -net 203.0.113.0/24
route -n delete -inet6 -ifscope feth5 -net 2001:db8:beef::/48
rules_out
sleep 1
programs c.log "between-bound,tcp,203.0.113.9,8000,if=feth5" between-unbound,tcp,203.0.113.9,8000
sleep 4
mark exit-in-again
exit_in feth5 5
rules_in feth5
sleep 5
programs c.log "card2-old,tcp,203.0.113.9,8000,if=feth3" "card1-before-change,tcp,203.0.113.9,8000,if=feth5"
sleep 4
mark card-changed-rules-on-old-card-only
route -n delete -net 203.0.113.0/24
route -n delete -inet6 -net 2001:db8:beef::/48
routes_plain 3
programs c.log "card2-unruled,tcp,203.0.113.9,8000,if=feth3"
sleep 5
mark rules-on-both-cards
rules_in feth5 feth3
sleep 6
programs c.log "card2-new,tcp,203.0.113.9,8000,if=feth3" "card1-new,tcp,203.0.113.9,8000,if=feth5"
sleep 5
mark link-down
ifconfig feth3 down
sleep 4
mark link-up
ifconfig feth3 up
sleep 3
# (the system puts the routes of a network back; here the script does)
routes_plain 3 >/dev/null 2>&1
scoped_in feth3 3 >/dev/null 2>&1
sleep 2
pf_shows "after the link came back"
netstat -rn -f inet | grep -E '203\.0\.113|10\.20'
programs c.log "after-link,tcp,203.0.113.9,8000,if=feth3"
sleep 4
mark end
rules_out
end
pf_shows "changes, at the end"

say "SYNs seen going into the tunnel"
awk '{ print $3, $4, $5 }' "$OUT/tunnel.dump" | sort | uniq -c | sort -rn | head -40
for s in fwd0-pf-off fwd1-pf-off fwd0-pf-other changes; do
  python3 -I "$HERE/report.py" "$OUT/$s" "$s"
done
for s in fwd0-pf-off fwd1-pf-off fwd0-pf-other changes; do
  for f in "$OUT/$s"/{marks,old.log,new.log,c.log,real.log}; do
    [ -f "$f" ] && { say "$s/$(basename "$f")"; head -150 "$f"; }
  done
  [ ! -f "$OUT/$s/server.log" ] || { say "$s: what the server of this machine was told"; grep -v ' got ' "$OUT/$s/server.log"; }
  say "$s: resets and first packets at the card"
  grep -hE 'flags=(4|20|2|18) ' "$OUT/$s"/player*.log | head -80
done
