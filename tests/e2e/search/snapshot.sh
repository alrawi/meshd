#!/bin/sh
# For the time of a search only: the state of the network after a script (root).
echo "=== $(date -u +%H:%M:%S) after: $1"
echo "-- default, interfaces"; route -n get default 2>&1 | grep -E 'interface|gateway'; ifconfig -l
echo "-- netstat -rn"; netstat -rn
echo "-- pfctl -s info"; pfctl -s info 2>&1
echo "-- pf references"; pfctl -s References 2>&1
echo "-- pf anchors and their rules"
for a in "" $(pfctl -s Anchors 2>/dev/null) $(pfctl -a com.apple -s Anchors 2>/dev/null); do
  echo "anchor '${a:-main}':"
  { pfctl ${a:+-a "$a"} -sr; pfctl ${a:+-a "$a"} -sn; } 2>/dev/null
  pfctl ${a:+-a "$a"} -s Tables 2>/dev/null
done
echo "-- name servers"; scutil --dns | awk '/for scoped/ { exit } { print }' | head -20
echo "-- sysctl"; sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding
echo "-- processes left"; pgrep -fl 'meshd|macos_|player|tcpdump' || echo none
echo "-- the probe, last lines"; tail -n 8 /tmp/probe.log
