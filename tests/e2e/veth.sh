#!/usr/bin/env bash
# End-to-end test of meshd on machines without /dev/net/tun. Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/veth.sh
#
# Needs: iproute2, nftables, iputils-ping, python3, tcpdump, util-linux
# (unshare, nsenter, setpriv) and unprivileged user namespaces (on Ubuntu
# 24.04: sysctl -w kernel.apparmor_restrict_unprivileged_userns=0).
#
#   u (no TUN, unprivileged) ---+
#   c (no TUN, unprivileged) ---+--- inet: lighthouse 203.0.113.1,
#   k (kernel TUN)          ----+          web target 203.0.113.80:8080
#   c --- lan 192.168.50.7          (c: subnet router and exit node)
#
# u and c live in user namespaces of an ordinary user, with their own network
# and mount namespaces and an empty /dev/net: what a node in an unprivileged
# container without the TUN device has.

# No pipefail: assertions end in `grep -q`.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN=${MESHD:-$HERE/../../target/debug/meshd}
P="mv"               # namespace name prefix (netns.sh uses mz)
UID_C=100000         # the ordinary user that owns u and c
LH_IP=203.0.113.1
WEB_IP=203.0.113.80
LAN_HOST=192.168.50.7
MESH_NET=10.77.0.0/24

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$BIN" ]; then echo "no meshd binary at $BIN (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip nft ping python3 tcpdump unshare nsenter setpriv; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done
[ -c /dev/net/tun ] || { echo "this test needs a host with /dev/net/tun (for node k)" >&2; exit 2; }
if ! setpriv --reuid=$UID_C --regid=$UID_C --clear-groups unshare -U -r -n true; then
  echo "unprivileged user namespaces are not available (see the top of this script)" >&2
  exit 2
fi

WORK=$(mktemp -d /tmp/meshd-veth.XXXXXX)
LOG=$WORK/log
MESHD=$WORK/bin/meshd
mkdir -p "$LOG" "$WORK/bin" "$WORK/nodes" "$WORK/run" "$WORK/www"
cp "$BIN" "$MESHD"
chmod 755 "$WORK" "$WORK/bin" "$WORK/nodes" "$WORK/run" "$MESHD"
declare -A PID HOLD
EXTRA=()
PASSES=0
FAILS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }

# run a command on a machine: u and c (in their user namespace, as its root),
# k, lan and inet
on() {
  local n=$1; shift
  if [ -n "${HOLD[$n]:-}" ]; then
    setpriv --reuid=$UID_C --regid=$UID_C --clear-groups \
      nsenter -t "${HOLD[$n]}" -U -n -m --preserve-credentials "$@"
  else
    ip netns exec "$P-$n" "$@"
  fi
}

ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
nok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi; }
eventually() { # desc seconds cmd...
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)"; return 1
}

dump() {
  local f
  for f in "$LOG"/*.log; do echo "----- $f"; tail -n 40 "$f"; done
  for f in "$WORK"/run/*/status; do [ -f "$f" ] && { echo "----- $f"; cat "$f"; }; done
}

cleanup() {
  local rc=$? p
  trap '' INT TERM HUP; trap - EXIT
  for p in "${PID[@]}" "${EXTRA[@]}"; do kill -TERM "$p" 2>/dev/null; done
  sleep 1
  for p in "${PID[@]}" "${EXTRA[@]}" "${HOLD[@]}"; do kill -KILL "$p" 2>/dev/null; done
  for p in inet k lan; do ip netns del "$P-$p" 2>/dev/null; done
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

# ---------------------------------------------------------------------------
info "topology"
for n in inet k lan; do
  ip netns del "$P-$n" 2>/dev/null
  ip netns add "$P-$n" || exit 2
  ip -n "$P-$n" link set lo up
done
for n in u c; do
  setpriv --reuid=$UID_C --regid=$UID_C --clear-groups \
    unshare -U -r -n -m sh -c 'mount -t tmpfs none /dev/net && echo ready && exec sleep 100000' \
    >"$LOG/hold-$n.log" 2>&1 &
  HOLD[$n]=$!
  eventually "the unprivileged namespace of $n exists" 10 grep -q ready "$LOG/hold-$n.log" || exit 1
  on "$n" ip link set lo up
done
ok "u runs in a user namespace of an ordinary user" \
  bash -c "awk '{exit !(\$2 == $UID_C)}' /proc/${HOLD[u]}/uid_map"
nok "u has no /dev/net/tun" on u test -e /dev/net/tun

ip -n "$P-inet" link add br0 type bridge
ip -n "$P-inet" addr add 10.9.0.1/24 dev br0
ip -n "$P-inet" link set br0 up
ip -n "$P-inet" addr add "$LH_IP/32" dev lo
ip -n "$P-inet" addr add "$WEB_IP/32" dev lo
on inet sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
addr=2
for n in u c k; do
  ip link add "mv-$n-i" type veth peer name "mv-$n-o" || exit 2
  ip link set "mv-$n-i" netns "$P-inet"
  ip -n "$P-inet" link set "mv-$n-i" master br0 up
  if [ -n "${HOLD[$n]:-}" ]; then
    ip link set "mv-$n-o" netns "${HOLD[$n]}"
  else
    ip link set "mv-$n-o" netns "$P-$n"
  fi
  on "$n" ip link set "mv-$n-o" name eth0
  on "$n" ip addr add "10.9.0.$addr/24" dev eth0
  on "$n" ip link set eth0 up
  on "$n" ip route add default via 10.9.0.1
  addr=$((addr + 1))
done
ip link add mv-c-l type veth peer name mv-lan || exit 2
ip link set mv-c-l netns "${HOLD[c]}"
ip link set mv-lan netns "$P-lan"
on c ip addr add 192.168.50.1/24 dev mv-c-l
on c ip link set mv-c-l up
ip -n "$P-lan" addr add "$LAN_HOST/24" dev mv-lan
ip -n "$P-lan" link set mv-lan up
ip -n "$P-lan" route add default via 192.168.50.1
for n in u c; do on "$n" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'; done

cat >"$WORK/t.py" <<'PY'
import hashlib, http.server, os, socket, sys, threading
mode = sys.argv[1]
if mode == "web":  # /ip: the caller's address; /blob: a file
    root = sys.argv[4]
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = (self.client_address[0] + "\n").encode()
            if self.path == "/blob":
                body = open(root + "/blob", "rb").read()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass
    http.server.ThreadingHTTPServer((sys.argv[2], int(sys.argv[3])), H).serve_forever()
if mode == "serve":  # TCP: 'G' sends the blob, 'P' takes one and answers its hash
    s = socket.create_server((sys.argv[2], int(sys.argv[3])))
    blob = open(sys.argv[4] + "/blob", "rb").read()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((sys.argv[2], int(sys.argv[3])))
    def echo():
        while True:
            d, a = udp.recvfrom(65535)
            udp.sendto(d, a)
    threading.Thread(target=echo, daemon=True).start()
    def one(c):
        with c:
            if c.recv(1) == b"G":
                c.sendall(blob)
            else:
                h = hashlib.sha256()
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    h.update(d)
                c.sendall(h.hexdigest().encode())
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
if mode in ("get", "put"):
    want = hashlib.sha256(open(sys.argv[4] + "/blob", "rb").read()).hexdigest()
    c = socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=20)
    c.settimeout(60)
    if mode == "get":
        c.sendall(b"G")
        h = hashlib.sha256()
        while True:
            d = c.recv(65536)
            if not d:
                break
            h.update(d)
        got = h.hexdigest()
    else:
        c.sendall(b"P")
        c.sendall(open(sys.argv[4] + "/blob", "rb").read())
        c.shutdown(socket.SHUT_WR)
        got = c.recv(64).decode()
    sys.exit(0 if got == want else 1)
if mode == "udp":  # 100 datagrams of 1272 bytes (the whole MTU) there and back
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    good = 0
    for i in range(100):
        d = os.urandom(1272)
        s.sendto(d, (sys.argv[2], int(sys.argv[3])))
        try:
            good += s.recv(65535) == d
        except socket.timeout:
            pass
    print(good)
    sys.exit(0 if good >= 98 else 1)
if mode == "fetch":
    import urllib.request
    o = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    body = o.open(sys.argv[2], timeout=8).read()
    if len(sys.argv) > 3:
        sys.exit(0 if body == open(sys.argv[3] + "/blob", "rb").read() else 1)
    print(body.decode().strip())
PY
head -c 5000000 /dev/urandom >"$WORK/www/blob"
chmod 644 "$WORK/t.py" "$WORK/www/blob"
T="python3 -I $WORK/t.py"

serve() { # machine args...
  local n=$1; shift
  # (not through on(): $! must be the process itself, or nearly)
  on "$n" $T "$@" >>"$LOG/serve-$n.log" 2>&1 &
  EXTRA+=($!)
}
serve inet web "$WEB_IP" 8080 "$WORK/www"
serve lan web "$LAN_HOST" 8082 "$WORK/www"

# ---------------------------------------------------------------------------
info "probe"
probe_says() { [ "$(on "$1" "$MESHD" probe-device --dir "$WORK/nodes/none")" = "$2" ]; }
ok "probe-device in u says veth" probe_says u veth
ok "probe-device in c says veth" probe_says c veth
ok "probe-device with a TUN says tun" probe_says k tun
ok "the probe leaves nothing behind" bash -c "[ \$(ip -n $P-k -o link | wc -l) = 2 ]"
left=$(on u ip -o link | grep -c 'mdpr')
ok "nor in u" test "$left" = 0

info "an interrupted probe"
# an `ip` that lingers after making a pair, to interrupt the probe in between
mkdir -p "$WORK/slow"
cat >"$WORK/slow/ip" <<SH
#!/bin/sh
if [ "\$1 \$2" = "link add" ]; then "$(command -v ip)" "\$@"; rc=\$?; sleep 3; exit \$rc; fi
exec "$(command -v ip)" "\$@"
SH
chmod 755 "$WORK/slow" "$WORK/slow/ip"
slow_probe() { # sets SP
  # (`&` in a script would leave the child ignoring SIGINT)
  setpriv --reuid=$UID_C --regid=$UID_C --clear-groups \
    nsenter -t "${HOLD[u]}" -U -n -m --preserve-credentials \
    env --default-signal=INT "PATH=$WORK/slow:$PATH" "$MESHD" probe-device --dir "$WORK/nodes/none" >>"$LOG/probe-slow.log" 2>&1 &
  SP=$!
}
probe_links() { on u ip -o link | grep -c ': mdpr'; }
for sig in INT TERM; do
  slow_probe
  eventually "the probe's pair exists (SIG$sig)" 10 bash -c "$(declare -f on probe_links); $(declare -p HOLD); UID_C=$UID_C; [ \$(probe_links) = 2 ]"
  kill -$sig "$SP"; wait "$SP"
  ok "SIG$sig during a probe leaves no pair" test "$(probe_links)" = 0
done
slow_probe
eventually "the probe's pair exists (SIGKILL)" 10 bash -c "$(declare -f on probe_links); $(declare -p HOLD); UID_C=$UID_C; [ \$(probe_links) = 2 ]"
kill -KILL "$SP"; wait "$SP" 2>/dev/null
ok "a killed probe leaves its pair" test "$(probe_links)" = 2
on u ip link add mdpr0000 type veth peer name mdpr0000p
ok "the next probe works" probe_says u veth
ok "... and removes what the killed one left" test "$(probe_links)" = 2
ok "... but not a pair that only has a probe's name" on u ip link show dev mdpr0000
on u ip link del mdpr0000
slow_probe
eventually "a probe is running" 10 bash -c "$(declare -f on probe_links); $(declare -p HOLD); UID_C=$UID_C; [ \$(probe_links) = 2 ]"
ok "a second probe beside it works" probe_says u veth
ok "... and leaves the running one's pair alone" test "$(probe_links)" = 2
ok "the first ends well" wait "$SP"
ok "... and removes its pair" test "$(probe_links)" = 0

# neither: an ordinary user's namespace that does not own its network
nonet() { setpriv --reuid=$UID_C --regid=$UID_C --clear-groups unshare -U -r "$@"; }
nonet "$MESHD" probe-device --dir "$WORK/nodes/none" >"$LOG/probe-none.log" 2>&1
ok "no TUN and no veth: probe-device exits 78" test $? = 78
ok "... and says what was tried" grep -q 'veth pair:' "$LOG/probe-none.log"

# ---------------------------------------------------------------------------
info "lighthouse and enrollment"
"$MESHD" lighthouse init --dir "$WORK/lh" --network "$MESH_NET" --endpoint "$LH_IP:51820" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
[ -n "$JOIN" ] || { cat "$WORK/init.out"; exit 1; }
ip netns exec "$P-inet" "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_IP:51820" >"$LOG/lighthouse.log" 2>&1 &
PID[lh]=$!
eventually "the lighthouse is listening" 10 grep -q "listening on" "$LOG/lighthouse.log"

code_of() { "$MESHD" pending --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $3 }'; }
for n in u c k; do
  mkdir -p "$WORK/nodes/$n" "$WORK/run/$n"
  [ -n "${HOLD[$n]:-}" ] && chown $UID_C:$UID_C "$WORK/nodes/$n" "$WORK/run/$n"
  on "$n" "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/nodes/$n" --poll-ms 500 >"$LOG/join-$n.log" 2>&1 &
  join_pid=$!
  eventually "request from $n is pending" 20 bash -c "'$MESHD' pending --dir '$WORK/lh' | grep -q '^$n '"
  extra=()
  [ "$n" = c ] && extra=(--routes 192.168.50.0/24 --exit)
  "$MESHD" approve "$n" --code "$(code_of "$n")" "${extra[@]}" --dir "$WORK/lh" >"$LOG/approve-$n.log" 2>&1
  ok "$n joined" wait "$join_pid"
  nok "join on $n warns of nothing" grep -q 'warning: cannot create' "$LOG/join-$n.log"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/$n\"|" "$WORK/nodes/$n/config.toml"
done

ipof() { "$MESHD" list --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $2 }'; }
UIP=$(ipof u); CIP=$(ipof c); KIP=$(ipof k)

up() { # machine [args...]
  local n=$1; shift
  # setpriv and nsenter exec meshd, so $! is meshd itself
  if [ -n "${HOLD[$n]:-}" ]; then
    setpriv --reuid=$UID_C --regid=$UID_C --clear-groups \
      nsenter -t "${HOLD[$n]}" -U -n -m --preserve-credentials \
      "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/up-$n.log" 2>&1 &
  else
    ip netns exec "$P-$n" "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/up-$n.log" 2>&1 &
  fi
  PID[$n]=$!
}
alive() { kill -0 "${PID[$1]}" 2>/dev/null; }
stopm() { # machine [signal]
  kill "-${2:-TERM}" "${PID[$1]}" 2>/dev/null
  wait "${PID[$1]}" 2>/dev/null
}
ended() { ! alive "$1"; }
status_has() { grep -q "$2" "$WORK/run/$1/status"; }
links() { on "$1" ip -o link | grep -cE ': mesh0p?[@:]'; }
links_are() { [ "$(links "$1")" = "$2" ]; }

for n in u c k; do
  on "$n" ip route show >"$WORK/routes.$n.before"
  on "$n" ip -4 rule show >"$WORK/rules.$n.before"
done

info "kill -9 of a plain node, then another interface name"
# before any router is up: nothing but the pair would make u write a state file
cp "$WORK/nodes/u/config.toml" "$WORK/config.u"
up u
eventually "u is up as a plain node" 15 status_has u '^device: veth pair mesh0'
stopm u KILL
sed -i '/^interface *=/d' "$WORK/nodes/u/config.toml"
sed -i '1i interface = "mesh1"' "$WORK/nodes/u/config.toml"
: >"$LOG/up-u.log"
up u
eventually "u restarts as mesh1" 15 grep -q "is up as" "$LOG/up-u.log"
ok "... and the old pair is gone" links_are u 0
ok "... with the new one there" on u ip link show dev mesh1p
stopm u
nok "a normal stop removes mesh1" on u ip link show dev mesh1
ok "and leaves no state file" test ! -e "$WORK/run/u/state"
cp "$WORK/config.u" "$WORK/nodes/u/config.toml"
on u ip link del mesh0 2>/dev/null   # (left over if the check above failed)
: >"$LOG/up-u.log"

# ---------------------------------------------------------------------------
info "up"
up u; up c; up k
for n in u c k; do eventually "$n is up" 15 grep -q "is up as" "$LOG/up-$n.log"; done
eventually "u's status shows the veth pair" 15 status_has u '^device: veth pair mesh0 + mesh0p'
eventually "k's status shows the TUN" 15 status_has k '^device: tun mesh0'
ok "u logged the choice once" test "$(grep -c 'using a veth pair' "$LOG/up-u.log")" = 1
ok "u has both ends of the pair" links_are u 2
ok "ARP is off on mesh0" bash -c "$(declare -f on); $(declare -p HOLD); UID_C=$UID_C; on u ip -o link show dev mesh0 | grep -q NOARP"
nok "no IPv6 address on either end" bash -c "$(declare -f on); $(declare -p HOLD); UID_C=$UID_C; on u ip -6 addr show dev mesh0 | grep -q inet6"

# counters on c (a router with forwarding on): nothing that shows up on
# mesh0p may reach the IP stack's input or forwarding
on c nft -f - <<'NFT'
table inet watch {
  chain pre { type filter hook prerouting priority -300; iifname "mesh0p" ip protocol icmp ip daddr != { 10.77.0.255, 224.0.0.0/4 } counter; }
  chain in { type filter hook input priority -300; iifname "mesh0p" counter; }
  chain thru { type filter hook forward priority -300; iifname "mesh0p" counter; }
}
NFT
watch_is_zero() {
  local out; out=$(on c nft list table inet watch) || return 1
  [ "$(echo "$out" | grep -c 'counter packets 0 ')" = 3 ]
}

# every frame on u's mesh0p: nothing but IPv4
on u tcpdump -Z root -i mesh0p -nn -l 'not ip' >"$LOG/nonip.txt" 2>"$LOG/nonip.log" &
EXTRA+=($!)

for n in u c k; do serve "$n" serve "0.0.0.0" 7000 "$WORK/www"; done

mesh_checks() { # label
  local pair a ip
  eventually "[$1] u pings k" 30 on u ping -c1 -W1 "$KIP"
  eventually "[$1] c pings u" 90 on c ping -c1 -W1 "$UIP"
  for pair in "u $KIP" "u $CIP" "k $UIP" "c $UIP" "c $KIP" "k $CIP"; do
    set -- "$1" $pair
    a=$2; ip=$3
    ok "[$1] ping $a -> $ip, no duplicates" bash -c "$(declare -f on); $(declare -p HOLD); UID_C=$UID_C; P=$P; out=\$(on $a ping -c3 -i0.2 -W2 $ip) && ! echo \"\$out\" | grep -q DUP && echo \"\$out\" | grep -q ' 0% packet loss'"
    ok "[$1] full-MTU ping $a -> $ip (1300 bytes, do not fragment)" on "$a" ping -c2 -i0.2 -W2 -M "do" -s 1272 "$ip"
  done
  for pair in "u $KIP" "k $UIP" "u $CIP" "c $UIP"; do
    set -- "$1" $pair
    a=$2; ip=$3
    ok "[$1] TCP 5 MB from $ip to $a, hash matches" on "$a" $T get "$ip" 7000 "$WORK/www"
    ok "[$1] TCP 5 MB from $a to $ip, hash matches" on "$a" $T put "$ip" 7000 "$WORK/www"
    ok "[$1] UDP echo $a -> $ip" on "$a" $T udp "$ip" 7000
  done
}

info "direct paths"
mesh_checks direct
eventually "u reaches c directly" 20 bash -c "grep -E '^peer c ' '$WORK/run/u/status' | grep -q direct || grep -E '\\bc\\b.*direct' '$WORK/run/u/status'"
nok "a packet above the MTU is refused locally" on u ping -c1 -W1 -M "do" -s 1300 "$KIP"

info "subnet router (unprivileged, veth)"
lan_from() { [ -n "$(on "$1" $T fetch "http://$LAN_HOST:8082/ip")" ]; }
eventually "u reaches the LAN host through c" 30 lan_from u
ok "k reaches the LAN host through c" lan_from k
ok "5 MB from the LAN host through c to u" on u $T fetch "http://$LAN_HOST:8082/blob" "$WORK/www"
ok "5 MB from the LAN host through c to k" on k $T fetch "http://$LAN_HOST:8082/blob" "$WORK/www"
ok "c enabled forwarding in its namespace" bash -c "$(declare -f on); $(declare -p HOLD); UID_C=$UID_C; [ \$(on c cat /proc/sys/net/ipv4/ip_forward) = 1 ]"

info "broadcast and multicast stay harmless with ip_forward=1"
on u ping -b -c3 -i0.2 -W1 10.77.0.255 >/dev/null 2>&1
on u ping -I mesh0 -c3 -i0.2 -W1 224.0.0.1 >/dev/null 2>&1
on c ping -b -c3 -i0.2 -W1 10.77.0.255 >/dev/null 2>&1
on c ping -I mesh0 -c3 -i0.2 -W1 224.0.0.1 >/dev/null 2>&1
ok "nothing from mesh0p reached c's input or forwarding" watch_is_zero
watch_is_zero || on c nft list table inet watch
ok "the pings still work" on u ping -c2 -W2 "$CIP"

info "exit node (unprivileged, veth) and exit clients"
sees() { [ "$(on "$1" $T fetch "http://$WEB_IP:8080/ip")" = "$2" ]; }
ok "without an exit node u is seen as itself" sees u 10.9.0.2
stopm u; up u --exit-node c
stopm k; up k --exit-node c
eventually "u (veth) goes out through c" 30 sees u 10.9.0.3
eventually "k (TUN) goes out through c" 30 sees k 10.9.0.3
ok "5 MB through the exit node to u" on u $T fetch "http://$WEB_IP:8080/blob" "$WORK/www"
ok "5 MB through the exit node to k" on k $T fetch "http://$WEB_IP:8080/blob" "$WORK/www"

info "relay only"
stopm u; up u --relay-only
eventually "u is up again" 15 status_has u '^device: veth'
mesh_checks relay
ok "u's peers are relayed" bash -c "! grep -E '^peer .* direct' '$WORK/run/u/status' && grep -q relayed '$WORK/run/u/status'"
stopm u

info "kill -9: the pair stays, and the next start replaces it"
up u --exit-node c
eventually "u is an exit client again" 30 sees u 10.9.0.3
stopm u KILL
ok "the veth pair outlives a killed meshd" links_are u 2
: >"$LOG/up-u.log"
up u --exit-node c
eventually "u restarts" 15 grep -q "is up as" "$LOG/up-u.log"
ok "... having removed the leftover pair" grep -q 'removed the veth pair mesh0' "$LOG/up-u.log"
eventually "... and goes out through c again" 30 sees u 10.9.0.3
stopm c KILL
ok "c's pair outlives it too" links_are c 2
up c
# (u's session with the dead c times out first: up to 60 s)
eventually "c restarts and routes the LAN again" 90 lan_from u

info "remove-device, for uninstall"
stopm u
up u
eventually "u is up" 15 status_has u '^device: veth pair mesh0'
nok "it refuses while meshd runs" on u "$MESHD" remove-device --dir "$WORK/nodes/u"
ok "... and leaves the pair" links_are u 2
stopm u KILL
ok "it removes a killed meshd's pair" on u "$MESHD" remove-device --dir "$WORK/nodes/u"
ok "... both ends" links_are u 0

up u --exit-node c
eventually "u is an exit client once more" 30 sees u 10.9.0.3

info "the interface deleted under a running meshd"
on u ip link del mesh0
eventually "u's meshd ends" 10 ended u
wait "${PID[u]}" 2>/dev/null
ok "... with a failure" test $? = 1
ok "... saying why" grep -q 'interface is gone' "$LOG/up-u.log"

info "a normal stop leaves nothing behind"
up u --exit-node c
eventually "u is up" 30 sees u 10.9.0.3
on c nft delete table inet watch
for n in u c k; do stopm "$n"; done
for n in u c; do
  ok "$n: no mesh0, no mesh0p" links_are "$n" 0
  ok "$n: routes as before" bash -c "$(declare -f on); $(declare -p HOLD); UID_C=$UID_C; on $n ip route show | diff - '$WORK/routes.$n.before'"
  ok "$n: rules as before" bash -c "$(declare -f on); $(declare -p HOLD); UID_C=$UID_C; on $n ip -4 rule show | diff - '$WORK/rules.$n.before'"
  ok "$n: meshd's routing table is empty" test -z "$(on "$n" ip route show table 51900 2>/dev/null)"
  ok "$n: no firewall table left" test -z "$(on "$n" nft list tables)"
  ok "$n: no state file left" test ! -e "$WORK/run/$n/state"
done
ok "c's ip_forward is restored" bash -c "$(declare -f on); $(declare -p HOLD); UID_C=$UID_C; [ \$(on c cat /proc/sys/net/ipv4/ip_forward) = 0 ]"
ok "no ARP, IPv6 or other non-IPv4 frame ever reached u's mesh0p" test ! -s "$LOG/nonip.txt"

info "an interface that is not meshd's is left alone"
foreign() { # name kind...
  local name=$1; shift
  on u ip link add "$name" "$@"
  local before; before=$(on u ip -o link show dev "$name")
  on u timeout 20 "$MESHD" up --dir "$WORK/nodes/u" >"$LOG/foreign.log" 2>&1
  local rc=$?
  ok "meshd up fails beside a foreign $name (exit $rc)" test $rc = 1
  ok "... saying it did not make it" grep -q "$name was not made by this meshd" "$LOG/foreign.log"
  ok "... and leaves it as it was" test "$(on u ip -o link show dev "$name")" = "$before"
  ok "... and makes nothing else" links_are u 1
  on u ip link del "$name"
}
foreign mesh0 type veth peer name other0
foreign mesh0p type veth peer name other1

info "no interface possible: exit status 78, and no restart"
cp "$WORK/nodes/u/config.toml" "$WORK/config.bak"
sed -i '1i device = "tun"' "$WORK/nodes/u/config.toml"
on u timeout 20 "$MESHD" up --dir "$WORK/nodes/u" >"$LOG/tun-only.log" 2>&1
ok "device = \"tun\" without a TUN exits 78" test $? = 78
cp "$WORK/config.bak" "$WORK/nodes/u/config.toml"
nonet "$MESHD" up --dir "$WORK/nodes/u" >"$LOG/neither.log" 2>&1
ok "no TUN and no veth: meshd up exits 78" test $? = 78
ok "... and says what was tried" grep -q 'veth pair:' "$LOG/neither.log"
mkdir -p "$WORK/nodes/w"; chown $UID_C:$UID_C "$WORK/nodes/w"
nonet "$MESHD" join "$JOIN" --name w --dir "$WORK/nodes/w" --timeout-secs 2 >"$LOG/join-w.log" 2>&1
ok "join warns before enrolling when no interface can be made" \
  grep -q 'warning: cannot create a network interface' "$LOG/join-w.log"

info "device = \"veth\" where there is a TUN"
sed -i '1i device = "veth"' "$WORK/nodes/k/config.toml"
: >"$LOG/up-k.log"
up k
eventually "k is up with a veth pair" 15 status_has k '^device: veth pair mesh0 + mesh0p$'
stopm k
ok "and removes it" links_are k 0

echo
echo "$PASSES passed, $FAILS failed"
if ((FAILS > 0)); then dump; exit 1; fi
