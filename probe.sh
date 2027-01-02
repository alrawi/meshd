#!/bin/bash
# probe.sh VARIANT: none | elsewhere | rules | routes | both   (root, runner)
V=both; W=$1; A=com.apple/meshd-exit
now() { python3 -I -c 'import time; print("%.3f" % time.time())'; }
card=$(netstat -rn -f inet | awk '$1 == "default" && $4 ~ /^en/ { print $4; exit }')
gw=$(netstat -rn -f inet | awk '$1 == "default" && $4 ~ /^en/ { print $2; exit }')
echo "#### $W on $card, $(sw_vers -productVersion)"
text() { # card
  cat <<R
table <l> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fe80::/10, fc00::/7 }
block return-rst out on $1 proto tcp from any to any
pass out on $1 proto tcp from any to any flags S/SA keep state
pass out on $1 proto tcp from any to any flags SA/SA keep state
pass out on $1 proto tcp from any to <l> no state
block return out on $1 proto udp from any to any port = 443
pass out on $1 proto udp from any to <l> port = 443 keep state
R
}
/tmp/nwprobe > /tmp/nw.txt 2>&1 & P=$!
tcpdump -l -n -tt -k NP -i "$card" 'tcp port 80' > /tmp/cap.txt 2>/dev/null & C=$!
sleep 10
flows() { echo "flowsw: $(lsof -nP -p $P 2>/dev/null | grep -c flowsw)"; skywalkctl flow -n 2>/dev/null | grep -i nwprobe | cut -c1-230; }
echo "--- before"; flows
case $V in routes | both)
  python3 -I -c '
import socket, time
s = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
s.connect("com.apple.net.utun_control")
print(s.getsockopt(socket.SYSPROTO_CONTROL, 2, 20).rstrip(b"\0").decode(), flush=True)
time.sleep(40)' > /tmp/utun.txt & U=$!
  sleep 1; T=$(cat /tmp/utun.txt); ifconfig "$T" 10.77.0.2 10.77.0.2 netmask 255.255.255.0 up
  route -n add -ifscope "$card" default "$gw" > /dev/null 2>&1
  (sleep 25; route -n delete -net 0.0.0.0/1; route -n delete -net 128.0.0.0/1) > /dev/null 2>&1 &
  echo "routes at $(now)"
  route -n add -net 0.0.0.0/1 -interface "$T" > /dev/null; route -n add -net 128.0.0.0/1 -interface "$T" > /dev/null ;;
esac
case $V in
  elsewhere) text feth99 | pfctl -a $A -f - 2>/dev/null; TOK=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p'); echo "rules at $(now)" ;;
  rules | both) text "$card" | pfctl -a $A -f - 2>/dev/null; TOK=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p'); echo "rules at $(now)" ;;
esac
sleep 2; echo "answers so far at $(now): $(tail -1 /tmp/nw.txt)"
dflt() { route -n "$1" default "$gw" > /dev/null 2>&1; }
scoped() { route -n "$1" -ifscope "$card" default "$gw" > /dev/null 2>&1; }
echo "$W at $(now)"
case $W in
  default) dflt delete; dflt add ;;
  scoped) scoped delete; scoped add ;;
  twice) dflt delete; scoped delete; sleep 0.3; dflt add; scoped add ;;
  reject) for h in 0.0.0.0/1 128.0.0.0/1; do route -n add -ifscope "$card" -net $h 127.0.0.1 -reject; done; sleep 1
    for h in 0.0.0.0/1 128.0.0.0/1; do route -n delete -ifscope "$card" -net $h 127.0.0.1; done ;;
  mtu) ifconfig "$card" mtu 1400; sleep 0.3; ifconfig "$card" mtu 1500 ;;
  addr) a=$(ifconfig "$card" | awk '$1 == "inet" { print $2; exit }')
    ifconfig "$card" inet "$a" delete; sleep 0.1; ifconfig "$card" inet "$a" netmask 255.255.255.0; sleep 0.2; dflt add; scoped add ;;
  downup) ifconfig "$card" down; sleep 0.3; ifconfig "$card" up; sleep 1; dflt add; scoped add ;;
esac
echo "done at $(now)"; netstat -rn -f inet | grep -e '^default' -e '^0/1' -e '^128'
L=$(now); sleep 2; echo "a new connection's way now: $(route -n get 104.16.123.96 2>/dev/null | awk '/interface:/ { print $2 }')"
sleep 18; echo "--- after"; flows; sysctl net.filter_state
route -n delete -net 0.0.0.0/1 > /dev/null 2>&1; route -n delete -net 128.0.0.0/1 > /dev/null 2>&1
pfctl -a $A -vs rules 2>/dev/null | head -14
pfctl -a $A -F all 2>/dev/null; [ -z "$TOK" ] || pfctl -X "$TOK" 2>/dev/null
kill $P $C $U 2>/dev/null; sleep 1
echo "--- the program"; cat /tmp/nw.txt
echo "--- its packets that left by the card: before and after the change"
awk -v t="$L" '/nwprobe/ && / out/ { if ($1 < t) b++; else { a++; last = $1 } } END { printf "before %d, after %d, the last %.1f s after\n", b, a, a ? last - t : 0 }' /tmp/cap.txt
echo "--- the capture: $(grep -c . /tmp/cap.txt) lines, of this connection:"
LP=$(sed -n 's/.*state ready path [0-9.]*:\([0-9]*\).*/\1/p' /tmp/nw.txt | head -1)
grep "[.]$LP " /tmp/cap.txt | head -3 | cut -c1-200
grep "[.]$LP > " /tmp/cap.txt | awk -v t="$L" '{ if ($1 < t) b++; else { a++; last = $1 } } END { printf "out: before %d, after %d, the last %.1f s after\n", b, a, a ? last - t : 0 }'
