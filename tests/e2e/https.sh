#!/usr/bin/env bash
# End-to-end test of the HTTPS fallback with network namespaces and a real Caddy.
# Run as root, with a DEBUG build (only that can trust Caddy's own certificate
# authority) and caddy in PATH:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/https.sh
#
#   e ----+                +---- INTERNET: lighthouse + Caddy :443 (203.0.113.1),
#         +-- router ------+               web target (203.0.113.80:8080)
#   d ----+                +---- c  (exit node, 198.51.100.10)
#
# The router masquerades e and d and can drop their UDP. What is checked: a node
# joined before the website was set up gets the address by itself and moves to
# HTTPS when UDP is cut; on the wire that is TLS naming the domain; an exit node
# that comes up afterwards leaves the HTTPS connection outside the tunnel, also
# across a reconnect; a node joins with UDP cut; a stranger sees an ordinary
# website; a changed secret path reaches a node that is on HTTPS; and UDP is
# taken again when it works.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=mzh
LH_IP=203.0.113.1
WEB_IP=203.0.113.80
C_WAN=198.51.100.10
DOMAIN=lh.meshd.test

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -x "$MESHD" ] || { echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; }
for t in ip nft ping curl python3 tcpdump caddy; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-https.XXXXXX)
LOG=$WORK/log
mkdir -p "$LOG" "$WORK/nodes" "$WORK/run" "$WORK/site"
declare -A PID
PASSES=0
FAILS=0
ROOT_CRT=$WORK/caddy/caddy/pki/authorities/local/root.crt

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }
nsx() { local ns=$1; shift; ip netns exec "$P-$ns" "$@"; }
ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
eventually() { # desc seconds cmd...
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)"; return 1
}

cleanup() {
  local rc=$? n
  trap '' INT TERM HUP; trap - EXIT
  for n in "${!PID[@]}"; do kill -TERM "${PID[$n]}" 2>/dev/null; done
  sleep 1
  for n in "${!PID[@]}"; do kill -KILL "${PID[$n]}" 2>/dev/null; done
  if ((FAILS > 0)); then
    for n in "$LOG"/*.log; do echo "----- $n"; tail -n 40 "$n"; done
    for n in e d c; do echo "----- status of $n"; cat "$WORK/run/$n/status" 2>/dev/null; done
  fi
  for n in inet rt e d c; do ip netns del "$P-$n" 2>/dev/null; rm -rf "/etc/netns/$P-$n"; done
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

# --- topology -----------------------------------------------------------------
for ns in inet rt e d c; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces (need root and iproute2)" >&2; exit 2; }
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$ns" && cp /etc/hosts "/etc/netns/$P-$ns/hosts"
  ip -n "$P-$ns" link set lo up
  nsx "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward; echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 2 > /proc/sys/net/ipv4/conf/default/rp_filter'
done
link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" type veth peer name "$5" || exit 2
  ip link set "$2" netns "$P-$1"; ip link set "$5" netns "$P-$4"
  ip -n "$P-$1" addr add "$3" dev "$2"; ip -n "$P-$1" link set "$2" up
  ip -n "$P-$4" addr add "$6" dev "$5"; ip -n "$P-$4" link set "$5" up
}
link inet i-rt 198.51.100.1/30 rt rt-i 198.51.100.2/30
link inet i-c  198.51.100.9/30 c  c-i  "$C_WAN/30"
link rt rt-e 10.3.0.1/24 e e-rt 10.3.0.2/24
link rt rt-d 10.4.0.1/24 d d-rt 10.4.0.2/24
ip -n "$P-inet" addr add "$LH_IP/32" dev lo
ip -n "$P-inet" addr add "$WEB_IP/32" dev lo
nsx inet sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
nsx rt sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip -n "$P-rt" route add default via 198.51.100.1
ip -n "$P-e" route add default via 10.3.0.1
ip -n "$P-d" route add default via 10.4.0.1
ip -n "$P-c" route add default via 198.51.100.9
nsx rt nft -f - <<NFT
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "rt-i" masquerade
  }
}
table ip udpblock {
  chain forward {
    type filter hook forward priority filter; policy accept;
    ip saddr 10.4.0.0/24 meta l4proto udp drop
  }
}
NFT
block_e() { nsx rt nft add rule ip udpblock forward ip saddr 10.3.0.0/24 meta l4proto udp drop; }
unblock_e() {
  nsx rt nft flush chain ip udpblock forward
  nsx rt nft add rule ip udpblock forward ip saddr 10.4.0.0/24 meta l4proto udp drop
}

cat >"$WORK/web.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.client_address[0] + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer((sys.argv[1], 8080), H).serve_forever()
PY
ip netns exec "$P-inet" python3 "$WORK/web.py" "$WEB_IP" >"$LOG/web.log" 2>&1 &
PID[web]=$!
sees() { [ "$(nsx "$1" curl -s --noproxy '*' --max-time 5 "http://$WEB_IP:8080/")" = "$2" ]; }

# --- lighthouse, Caddy, nodes ---------------------------------------------------
"$MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "$LH_IP:51820" --dir "$WORK/lh" >"$LOG/init.log" 2>&1
start_lighthouse() {
  ip netns exec "$P-inet" "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_IP:51820" >>"$LOG/lighthouse.log" 2>&1 &
  PID[lighthouse]=$!
}
stop() { kill -TERM "${PID[$1]}" 2>/dev/null; wait "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }
echo "the website" >"$WORK/site/index.html"
caddyfile() { # secret path, or nothing; a second one while the path changes
  cat >"$WORK/Caddyfile" <<CADDY
{
	local_certs
	skip_install_trust
}
$DOMAIN {
${1:+	reverse_proxy $1 127.0.0.1:9446
}${2:+	reverse_proxy $2 127.0.0.1:9446
}	root * $WORK/site
	encode gzip
	file_server
}
CADDY
}
start_caddy() {
  ip netns exec "$P-inet" env XDG_DATA_HOME="$WORK/caddy" XDG_CONFIG_HOME="$WORK/caddy-config" \
    caddy run --config "$WORK/Caddyfile" --adapter caddyfile >>"$LOG/caddy.log" 2>&1 &
  PID[caddy]=$!
}
web_path() { sed -n 's/^path = "\(.*\)"/\1/p' "$WORK/lh/mesh.toml"; }

start_lighthouse
pending_code() { "$MESHD" pending --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $3 }'; }
has_pending() { [ -n "$(pending_code "$1")" ]; }
join() { # node
  local js
  js=$("$MESHD" lighthouse join-string --dir "$WORK/lh")
  ip netns exec "$P-$1" "$MESHD" join "$js" --name "$1" --dir "$WORK/nodes/$1" --poll-ms 500 \
    ${2:+--https-test-root "$ROOT_CRT"} >"$LOG/join-$1.log" 2>&1 &
  local jp=$!
  eventually "$1's join request reaches the lighthouse" 90 has_pending "$1"
  local exit_flag=""
  [ "$1" != c ] || exit_flag=--exit
  "$MESHD" approve "$1" --code "$(pending_code "$1")" $exit_flag --dir "$WORK/lh" >"$LOG/approve-$1.log" 2>&1
  if wait "$jp"; then pass "$1 joined"; else fail "$1 did not join"; fi
  mkdir -p "$WORK/run/$1"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/$1\"|; s|^refresh_secs = .*|refresh_secs = 5|" "$WORK/nodes/$1/config.toml"
}
start_node() { # name [args...]
  local n=$1; shift
  rm -f "$WORK/run/$n/status"
  ip netns exec "$P-$n" "$MESHD" up --dir "$WORK/nodes/$n" --https-test-root "$ROOT_CRT" \
    --tcp-fallback-secs 3 --tcp-reprobe-secs 20 --tcp-reprobe-cap-secs 30 "$@" >>"$LOG/$n.log" 2>&1 &
  PID[$n]=$!
}
status_has() { nsx "$1" "$MESHD" status --dir "$WORK/nodes/$1" 2>/dev/null | grep -q -- "$2"; }
mesh_ip() { grep -o 'is [0-9.]* on the mesh' "$LOG/join-$1.log" | awk '{print $2}'; }
pings() { nsx "$1" ping -c1 -W2 "$2"; }

info "before the fallback: the website is up, e and c join and use UDP"
caddyfile
start_caddy
eventually "Caddy made its certificate authority" 30 test -s "$ROOT_CRT"
join c
join e
C_IP=$(mesh_ip c)
start_node c
start_node e
eventually "e is connected over UDP" 30 status_has e '^lighthouse: .* up (udp)'
eventually "e pings c" 30 pings e "$C_IP"
ok "e has no HTTPS address yet" bash -c "! grep -q lighthouse_web '$WORK/nodes/e/config.toml'"

info "the fallback is set up: the address reaches the nodes by itself"
stop c
"$MESHD" lighthouse web "$DOMAIN" --dir "$WORK/lh" >"$LOG/web-on.log" 2>&1
stop lighthouse
stop caddy
caddyfile "$(web_path)"
start_caddy
start_lighthouse
eventually "e saved the address it was sent" 60 grep -q "^lighthouse_web = \"$DOMAIN$(web_path)\"" "$WORK/nodes/e/config.toml"
eventually "e's status says the address is known and not tried" 20 status_has e "^https fallback: address known, not tried yet ($DOMAIN)"

info "UDP is cut: e moves to HTTPS"
ip netns exec "$P-inet" tcpdump -i i-rt -nn -U -s 0 -w "$WORK/443.pcap" tcp port 443 >"$LOG/tcpdump.log" 2>&1 &
PID[tcpdump]=$!
eventually "tcpdump is capturing" 10 grep -q "listening on" "$LOG/tcpdump.log"
# c is down here: the exit node comes up only after the HTTPS connection
stop e
block_e
start_node e --exit-node c
eventually "e is connected over HTTPS" 60 status_has e '^lighthouse: .* up (https)'
ok "the exit is not active yet" bash -c "! ip netns exec $P-e '$MESHD' status --dir '$WORK/nodes/e' | grep -q '^exit: ACTIVE'"
accepted() { kill -USR1 "${PID[lighthouse]}"; sleep 1; grep -o 'accepted [0-9]*, refused over a cap' "$LOG/lighthouse.log" | tail -n 1 | awk '{print $2}' | tr -d ,; }

info "then the exit node comes up"
before=$(accepted)
start_node c
eventually "e's exit is active" 60 status_has e '^exit: ACTIVE'
eventually "e reaches the web target through c" 40 sees e "$C_WAN"
eventually "e is still connected over HTTPS" 10 status_has e '^lighthouse: .* up (https)'
sleep 8
# (c itself uses UDP: the only HTTPS connections are e's)
ok "over the same connection: the lighthouse accepted no new one" test "$(accepted)" = "$before"

info "the web server restarts while the exit is active: e connects again, outside the tunnel"
# (the status may still show the old session: the lighthouse's count of
# connections is what shows a new one)
more_than() { [ "$(accepted)" -gt "$1" ]; }
before=$(accepted)
stop caddy
sleep 3
start_caddy
eventually "e made a new connection" 90 more_than "$before"
eventually "e is connected over HTTPS again" 90 status_has e '^lighthouse: .* up (https)'
eventually "e still reaches the web target through c" 40 sees e "$C_WAN"
ok "e pings c over the relay" pings e "$C_IP"

kill -TERM "${PID[tcpdump]}"; wait "${PID[tcpdump]}" 2>/dev/null; unset 'PID[tcpdump]'
cat >"$WORK/hello.py" <<'PY'
# every TCP connection to 443 starts with a TLS ClientHello that names the domain
import struct, sys
data = open(sys.argv[1], "rb").read()
link = struct.unpack("<I", data[20:24])[0]
assert link == 1, "not Ethernet"
i, first = 24, {}
while i < len(data):
    n = struct.unpack("<I", data[i + 8:i + 12])[0]
    f = data[i + 16:i + 16 + n]; i += 16 + n
    if len(f) < 54 or f[12:14] != b"\x08\x00" or f[23] != 6:
        continue
    ip = 14 + (f[14] & 15) * 4
    sport, dport = struct.unpack(">HH", f[ip:ip + 4])
    payload = f[ip + (f[ip + 12] >> 4) * 4:14 + struct.unpack(">H", f[16:18])[0]]
    if dport == 443 and payload:
        key = (f[26:30], sport)
        first[key] = first.get(key, b"") + payload
bad = [k for k, v in first.items() if not (v[:2] == b"\x16\x03" and v[5] == 1 and sys.argv[2].encode() in v)]
print(len(first), "connections,", len(bad), "without a ClientHello naming", sys.argv[2])
sys.exit(1 if bad or len(first) < 2 else 0)
PY
if python3 "$WORK/hello.py" "$WORK/443.pcap" "$DOMAIN"; then pass "on the wire: every connection to 443 is TLS with the domain as SNI"; else fail "on the wire: not every connection to 443 is a ClientHello naming the domain"; fi

info "a node joins with UDP cut"
join d debug
ok "d has the address from the join string" grep -q "^lighthouse_web = \"$DOMAIN$(web_path)\"" "$WORK/nodes/d/config.toml"
start_node d
eventually "d is connected over HTTPS" 60 status_has d '^lighthouse: .* up (https)'
eventually "d pings c through the relay" 40 pings d "$C_IP"

info "a stranger sees a website"
get() { nsx d curl -s --noproxy '*' --cacert "$ROOT_CRT" --resolve "$DOMAIN:443:$LH_IP" --max-time 5 -D "$WORK/headers" -o "$WORK/body" -w '%{http_code}' "$@" || true; }
is() { local want=$1; shift; [ "$(get "$@")" = "$want" ]; }
up=(--http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==')
ok "the front page" is 200 "https://$DOMAIN/"
ok "it is the site" grep -q 'the website' "$WORK/body"
ok "another path: 404" is 404 "https://$DOMAIN/nothing"
ok "from the web server" grep -qi '^server: caddy' "$WORK/headers"
ok "another path with upgrade headers: the same 404" is 404 "${up[@]}" "https://$DOMAIN/nothing"
ok "from the web server too" grep -qi '^server: caddy' "$WORK/headers"
ok "a guess of the right shape: 404" is 404 "${up[@]}" "https://$DOMAIN/AAAAAAAAAAAAAAAAAAAAAA"
ok "nothing on the loopback listener is reachable from outside" bash -c "! ip netns exec $P-d timeout 3 bash -c 'exec 3<>/dev/tcp/$LH_IP/9446'"

info "the secret path changes while d is on HTTPS"
old=$(web_path)
"$MESHD" lighthouse web --new-path --dir "$WORK/lh" >"$LOG/new-path.log" 2>&1
new=$(web_path)
ok "the path changed" test "$old" != "$new"
sleep 3
ok "d is not given the new path while the web server has the old one" grep -q "^lighthouse_web = \"$DOMAIN$old\"" "$WORK/nodes/d/config.toml"
# as meshd-setup does it: both paths, then the announcement, then the new alone
stop caddy
caddyfile "$old" "$new"
start_caddy
eventually "d is back through the old path" 90 status_has d '^lighthouse: .* up (https)'
"$MESHD" lighthouse web --announce --dir "$WORK/lh" >>"$LOG/new-path.log" 2>&1
eventually "d saved the new path (told over the connection it has)" 30 grep -q "^lighthouse_web = \"$DOMAIN$new\"" "$WORK/nodes/d/config.toml"
before=$(accepted)
stop caddy
caddyfile "$new"
start_caddy
eventually "d made a new connection through the new path" 90 more_than "$before"
eventually "d is connected over HTTPS on the new path" 90 status_has d '^lighthouse: .* up (https)'
eventually "d pings c" 40 pings d "$C_IP"

info "UDP works again"
unblock_e
eventually "e is back on UDP by itself" 120 status_has e '^lighthouse: .* up (udp)'
eventually "e still reaches the web target through c" 30 sees e "$C_WAN"

info "shutdown"
for n in e d c; do
  pid=${PID[$n]}
  kill -TERM "$pid"
  if wait "$pid"; then pass "$n exits cleanly"; else fail "$n exit status"; fi
  unset "PID[$n]"
done

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
