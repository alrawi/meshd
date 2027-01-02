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
sysctl net.link.fake.nxattach net.link.fake.user_access net.link.fake.hwcsum
pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -f /etc/pf.conf 2>/dev/null
swiftc -O -o "$OUT/real" "$HERE/real.swift" 2>&1 | head
swiftc -O -o "$OUT/nwquic" "$HERE/quic.swift" 2>&1 | head
swiftc -O -o "$OUT/ka" "$HERE/ka.swift" 2>&1 | head
python3 -m venv "$OUT/venv" && "$OUT/venv/bin/pip" -q install aioquic==1.2.0
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$OUT/key.pem" -out "$OUT/cert.pem" -days 1 -subj /CN=trial 2>/dev/null

listing() { # pid name
  echo "---- $2 (pid $1): lsof"
  lsof -nP -p "$1" 2>/dev/null | grep -E 'flowsw|TCP|UDP|CHAN'
  echo "---- $2: skywalkctl flow -n -P"
  skywalkctl flow -n -P "$1" 2>&1 | head -12
}
# packets the played gateway got, by connection, after a time: count, first and
# last in seconds from then (with data only for TCP)
seen() { # since
  awk -v t="$1" '$1 > t && $2 == "rx" {
      len = 0; for (i = 3; i <= NF; i++) if ($i ~ /^len=/) { split($i, a, "="); len = a[2] }
      if (len == 0) next
      k = $3 " " $4 ":" $5 " > " $6 ":" $7; n[k]++; if (!(k in f)) f[k] = $1 - t; l[k] = $1 - t }
    END { for (k in n) printf "  %s  packets=%d first=%.1f last=%.1f\n", k, n[k], f[k], l[k] }' "$D/player.log" | sort
}

# ---- part A: a played card that takes the user-space path --------------------
say "A: feth with net.link.fake.nxattach=1"
sysctl -w net.link.fake.nxattach=1 net.link.fake.user_access=1
card_up
export RELAY=203.0.113.44
player
"$OUT/venv/bin/python3" "$HERE/quicpeer.py" serve "$OUT/cert.pem" "$OUT/key.pem" 4433 >"$D/server.log" 2>&1 &
PIDS+=($!)
sleep 2
"$OUT/real" tcp nw-tcp 203.0.113.9 8000 >"$D/nwtcp.log" 2>&1 & P1=$!; PIDS+=($P1)
"$OUT/real" url urlsession http://203.0.113.9:8000/u >"$D/url.log" 2>&1 & P2=$!; PIDS+=($P2)
"$OUT/nwquic" nw-quic-default 203.0.113.44 0 >"$D/q0.log" 2>&1 & P3=$!; PIDS+=($P3)
"$OUT/nwquic" nw-quic-idle600 203.0.113.44 600000 >"$D/q6.log" 2>&1 & P4=$!; PIDS+=($P4)
python3 -I "$HERE/sockets.py" bsd,tcp,203.0.113.9,8000,if=feth5 >"$D/bsd.log" 2>&1 & P5=$!; PIDS+=($P5)
sleep 8
FLOWSW=0
for p in "$P1 nw-tcp" "$P2 urlsession" "$P3 nw-quic-default" "$P4 nw-quic-idle600" "$P5 bsd-socket"; do
  # shellcheck disable=SC2086
  listing $p
  lsof -nP -p "${p%% *}" 2>/dev/null | grep -qE 'CHAN +flowsw' && FLOWSW=$((FLOWSW + 1))
done
echo "programs with a flowsw channel on feth: $FLOWSW"
say "before the rules, what arrives"
seen "$(( $(date +%s) - 4 ))"
T=$(now)
rules feth5 | load
sleep 100
say "after the rules (seconds from the load)"
seen "$T"
echo "---- listings after"
for p in "$P1 nw-tcp" "$P3 nw-quic-default" "$P4 nw-quic-idle600"; do
  # shellcheck disable=SC2086
  listing $p
done
for f in nwtcp url q0 q6 bsd; do echo "---- $f"; awk -v t="$T" '{ if ($1 > t) $1 = sprintf("+%.1f", $1 - t); print }' "$D/$f.log" | head -30; done
pfctl -a "$ANCHOR" -vs rules 2>/dev/null | grep -A1 block
stop; unload; card_down
sysctl -w net.link.fake.nxattach=0 net.link.fake.user_access=0

# ---- part B: the runner's own card, for one address only ---------------------
EN=$(route -n get default | awk '/interface:/ { print $2 }')
if [ "$FLOWSW" = 0 ]; then
  say "B: $EN, rules for 1.1.1.1 only"
else
  say "B: $EN, listing only (no rules)"
fi
"$OUT/ka" tcp en-tcp 1.1.1.1 80 >"$D/entcp.log" 2>&1 & P1=$!; PIDS+=($P1)
"$OUT/ka" tls en-tls 1.1.1.1 443 >"$D/entls.log" 2>&1 & P2=$!; PIDS+=($P2)
"$OUT/ka" h3 en-h3 1.1.1.1 443 >"$D/enh3.log" 2>&1 & P3=$!; PIDS+=($P3)
sleep 8
for p in "$P1 en-tcp" "$P2 en-tls" "$P3 en-h3"; do
  # shellcheck disable=SC2086
  listing $p
done
for f in entcp entls enh3; do echo "---- $f"; head -8 "$D/$f.log"; done
if [ "$FLOWSW" = 0 ]; then
  tcpdump -l -n -k -i "$EN" 'host 1.1.1.1' >"$D/en.dump" 2>"$D/en.dump.err" &
  PIDS+=($!)
  sleep 5
  T=$(now)
  load <<RULES
block return-rst out on $EN proto tcp from any to 1.1.1.1
block return out on $EN proto udp from any to 1.1.1.1 port = 443
RULES
  sleep 5
  "$OUT/ka" tcp en-tcp-new 1.1.1.1 80 >"$D/ennew.log" 2>&1 & PIDS+=($!)
  sleep 95
  for f in entcp entls enh3 ennew; do echo "---- $f (from the load)"; awk -v t="$T" '$1 > t - 3 { $1 = sprintf("%+.1f", $1 - t); print }' "$D/$f.log" | head -40; done
  say "data leaving $EN to 1.1.1.1 after the load: per protocol and source port, count, first and last (s)"
  python3 -I - "$D/en.dump" "$T" <<'PY'
import re, sys, time
t = float(sys.argv[2])
day = time.mktime(time.localtime(t)[:3] + (0, 0, 0, 0, 0, -1))
out = {}
for line in open(sys.argv[1], errors="replace"):
    m = re.match(r"(\d\d):(\d\d):([\d.]+) (.*)", line)
    if not m or "> 1.1.1.1." not in line:
        continue
    at = day + int(m[1]) * 3600 + int(m[2]) * 60 + float(m[3]) - t
    p = re.search(r"IP \S+\.(\d+) > 1\.1\.1\.1\.(\d+): (.*)", line)
    if at < 0.5 or not p:
        continue
    rest = p[3]
    if rest.startswith("Flags"):
        n = re.search(r"length (\d+)", rest)
        if not n or n[1] == "0":
            continue
        proto = "tcp"
    else:
        proto = "udp"
    kernel = "ch" if re.search(r"\([^)]*\bch\b[^)]*\)", line) else "-"
    k = (proto, p[1], p[2], kernel)
    n, f, _ = out.get(k, (0, at, at))
    out[k] = (n + 1, f, at)
for k, (n, f, l) in sorted(out.items()):
    print("  %s %s>%s %s packets=%d first=%.1f last=%.1f" % (k + (n, f, l)))
PY
  grep -m5 '1\.1\.1\.1' "$D/en.dump"
  pfctl -a "$ANCHOR" -vs rules 2>/dev/null | grep -A1 block
  unload
fi
stop

# ---- a large window from outside, state from our SYN-ACK only ----------------
say "C: 20 MB to a connection from outside with window scale 7"
card_up
python3 -I "$HERE/give.py" 2223 20000000 >"$D/give.log" 2>&1 &
PIDS+=($!)
sleep 1
mismatch() { pfctl -vs info 2>/dev/null | awk '$1 == "state-mismatch" { print $2 }'; }
rules feth5 | load
echo "state-mismatch before: $(mismatch)"
python3 -I "$HERE/bulk.py" feth6 "$(ether feth6)" "$(ether feth5)" 203.0.113.77 10.205.0.1 2223 20000000
echo "bulk exit status $?"
echo "state-mismatch after: $(mismatch)"
pfctl -ss 2>/dev/null | grep 2223
pfctl -a "$ANCHOR" -vs rules 2>/dev/null | grep -A1 'SA/SA\|return-rst'
cat "$D/give.log"
stop; unload; card_down

# ---- a card that computes TCP checksums --------------------------------------
say "D: net.link.fake.hwcsum=1"
sysctl -w net.link.fake.hwcsum=1
card_up
ifconfig feth5
player
sleep 1
python3 -I "$HERE/sockets.py" old,tcp,203.0.113.9,8000,if=feth5 >"$D/hw.log" 2>&1 &
PIDS+=($!)
sleep 4
bad() { netstat -s -p tcp | grep -i 'checksum'; }
bad
T=$(now)
rules feth5 | load
sleep 20
echo "---- the program"; awk -v t="$T" '{ if ($1 > t) $1 = sprintf("+%.1f", $1 - t); print }' "$D/hw.log"
echo "---- at the gateway after the rules"; seen "$T"
bad
pfctl -a "$ANCHOR" -vs rules 2>/dev/null | grep -A1 'return-rst'
stop; unload; card_down
sysctl -w net.link.fake.hwcsum=0

# ---- Apple's own firewall ------------------------------------------------------
say "E: the application firewall with everything on"
FW=/usr/libexec/ApplicationFirewall/socketfilterfw
$FW --setglobalstate on; $FW --setblockall on; $FW --setstealthmode on
sleep 5
pfctl -s info 2>/dev/null | head -1
echo "---- main"; pfctl -sr 2>/dev/null
echo "---- anchors"; pfctl -a com.apple -s Anchors -v 2>/dev/null
for a in $(pfctl -a com.apple -s Anchors -v 2>/dev/null); do echo "---- $a"; pfctl -a "$a" -s rules 2>/dev/null; done
$FW --setblockall off; $FW --setstealthmode off; $FW --setglobalstate off
say done
