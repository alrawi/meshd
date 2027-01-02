#!/usr/bin/env bash
# End-to-end test of meshd on Linux with network namespaces. Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/netns.sh
#
# Needs: iproute2, nftables, iputils-ping, curl, python3, tcpdump, conntrack (and iptables
# for the fallback phase, which is skipped without it). Builds this topology, every
# box a network namespace, every line a veth pair:
#
#        10.1.0.0/24             198.51.100.0/30 x3            192.168.50.0/24
#   A ---------- NAT1 -------+
#                             |
#   B ---------- NAT2 -------+---- INTERNET ---- C ----------- LAN (.7)
#                                 lighthouse 203.0.113.1       (C: subnet router
#                                 web target 203.0.113.80:8080  and exit node)
#
# NAT1 and NAT2 masquerade and drop unsolicited inbound packets, so A and B
# can only reach each other directly by hole punching. All three nodes are
# enrolled through the real CLI (join, pending, approve --code). B's
# certificate also carries the route 203.0.113.0/28, which covers the
# lighthouse: nodes must refuse to install it.
#
# Phases: 1 mesh, routing in meshd's own table, subnet-route precedence, a
# node killed (-9) and started again that a peer in use reaches within 5 s,
# another VPN that takes the mesh network's route; the mesh address is reached
# through the mesh only (not from the link, but from A's own containers);
# 2 exit node (policy rules, IPv6 refused while it is in use, direct paths
# while the exit is in use, firewall:
# nothing initiated outside the mesh gets in, uplink flap, rules removed
# behind meshd's back, a route covering the lighthouse);
# 2b the exit under strict reverse-path filtering (connmark rules, and a
# refusal when they cannot be installed); 2c the forwarding firewall and the
# connmark rules deleted behind meshd's back; 2d two meshd instances on one
# host, a foreign rule at one of meshd's priorities; 3 exit node unavailable
# (fail open, exit_strict); 3b the lighthouse given by name with DNS off the
# LAN (exit_strict, remembered address, both sessions lost); 4 iptables
# fallback (and its re-assertion); 5 relay only (also: a route that leads
# meshd's own packets into the tunnel) and a hard NAT; 5d the TCP
# fallback (E behind a router that drops all UDP: join, up, pings through the
# relay, the subnet route, the exit node, rekey, and the move back to UDP when
# the block is lifted; a capture of TCP 443 that must show no structure; probes
# that must get no byte back); 5c the
# lighthouse padding what it relays (--pad-data 256: pings and TCP through the
# relay, only multiples of 256 on the wire in both directions); 6 crashes and
# kills (kill -9 of an exit client and of a router, ip_forward restored, a
# corrupt or implausible state file, the runtime directory's ownership,
# second instance refused, interface deleted, second signal, other
# firewall's drop policy); 7a rotation of the mesh secret with a
# grace period while A pings B (all nodes switch, pings go on, the previous
# secret disappears from every file after the grace); 7 plain revocation of B
# (revocation alone cuts it off; nothing rotates); 7b revoke D with
# --rotate-secret --grace 30s: D is cut off by the revocation during the grace,
# never given the new secret, and a capture after the grace shows the
# lighthouse sends nothing back to B or D; then A, stopped across two
# rotations, is silent until `meshd rekey` (online, with the lighthouse's epoch
# winning over an edited join string; key and certificate untouched); 8
# shutdown leaves nothing behind.
#
# Prints PASS/FAIL per assertion; exits non-zero if any failed. Everything is
# cleaned up on exit; KEEP=1 keeps the working directory (state and logs).
# STOP_AFTER=<phase> ends the run after that phase (2, 2b, 2c, 2d, 3, 3b, 5d),
# for development.

# No pipefail: the assertions are pipelines ending in `grep -q`, which exits at
# the first match; with pipefail the writer's SIGPIPE would then fail an
# assertion that actually matched.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=mz                       # namespace name prefix
LH_IP=203.0.113.1
WEB_IP=203.0.113.80
WEB_PORT=8080
LAN_HOST=192.168.50.7
DNS_IP=203.0.113.53        # a resolver on the WAN side, not on any LAN
LH_NAME=lh.meshd.test
MESH_NET=10.77.0.0/24
TABLE=51900                # meshd's routing table and fwmark (the defaults)

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip nft ping curl python3 awk tcpdump conntrack; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done
HAVE_IPT=0; command -v iptables >/dev/null && HAVE_IPT=1

WORK=$(mktemp -d /tmp/meshd-e2e.XXXXXX)
LOG=$WORK/log
mkdir -p "$LOG" "$WORK/nodes" "$WORK/run"
NETNS_ETC_NEW=0; [ -e /etc/netns ] || NETNS_ETC_NEW=1
declare -A PID
EXTRA_PIDS=()
PASSES=0
FAILS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }
# (so that a stale binary shows)
info "under test: $("$MESHD" --version), $MESHD, built $(date -u -r "$MESHD" +%FT%TZ)"

# run a command inside namespace $1
nsx() { local ns=$1; shift; ip netns exec "$P-$ns" "$@"; }

ok() { # desc cmd...      passes when the command succeeds now
  local d=$1; shift
  SAW=""
  if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d${SAW:+ [$SAW]}"; fi
}

eventually() { # desc seconds cmd...     passes once the command succeeds
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  SAW=""
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)${SAW:+ [$SAW]}"; return 1
}

eventually_fails() { # desc seconds cmd...   passes once the command keeps failing
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t)) i bad
  while ((SECONDS < end)); do
    if ! "$@" >/dev/null 2>&1; then
      bad=0
      for i in 1 2 3; do sleep 1; "$@" >/dev/null 2>&1 && bad=1; done
      if ((bad == 0)); then pass "$d"; return 0; fi
    fi
    sleep 1
  done
  fail "$d (still working after ${t}s)"; return 1
}

dump_logs() {
  echo
  echo "================ logs ================"
  local f
  for f in "$LOG"/*; do
    [ -f "$f" ] || continue
    echo "----- $f"
    tail -n 80 "$f"
  done
  for n in a b c; do
    [ -f "$WORK/run/$n/status" ] && { echo "----- status of $n"; cat "$WORK/run/$n/status"; }
    echo "----- routes in $n"; nsx "$n" ip route 2>&1 | head -30
  done
}

cleanup() {
  local rc=$?
  trap '' INT TERM HUP; trap - EXIT   # a second signal must not interrupt the cleanup
  local n pid
  for n in "${!PID[@]}"; do
    pid=${PID[$n]}
    kill -TERM "$pid" 2>/dev/null
  done
  for pid in "${EXTRA_PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for n in "${!PID[@]}"; do kill -KILL "${PID[$n]}" 2>/dev/null; done
  for pid in "${EXTRA_PIDS[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  if [ -f "$WORK/hang.pids" ]; then
    while read -r pid; do kill -KILL "$pid" 2>/dev/null; done <"$WORK/hang.pids"
  fi
  for ns in inet nat1 nat2 a b c lan e nat3 g gl f wl; do ip netns del "$P-$ns" 2>/dev/null; rm -rf "/etc/netns/$P-$ns"; done
  [ "$NETNS_ETC_NEW" = 1 ] && rmdir /etc/netns 2>/dev/null
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------
# leftovers of an interrupted earlier run: processes in our namespaces, the
# namespaces themselves (also half-dead ones), /etc/netns files, work dirs
for ns in $(ip netns list 2>/dev/null | awk -v p="$P-" 'index($1, p) == 1 { print $1 }'); do
  for pid in $(ip netns pids "$ns" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null; done
  ip netns del "$ns" 2>/dev/null
done
rm -rf "/etc/netns/$P-a"
echo $$ >"$WORK/owner"
for d in /tmp/meshd-e2e.*; do
  # (not one of a run that is still going)
  [ -d "$d" ] && [ "$d" != "$WORK" ] && ! kill -0 "$(cat "$d/owner" 2>/dev/null)" 2>/dev/null && rm -rf "$d"
done
ip netns del "$P-gl" 2>/dev/null
ip netns del "$P-f" 2>/dev/null; ip netns del "$P-wl" 2>/dev/null
for ns in inet nat1 nat2 a b c lan; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces (need root and iproute2)" >&2; exit 2; }
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$ns" && cp /etc/hosts "/etc/netns/$P-$ns/hosts"
  ip -n "$P-$ns" link set lo up
  nsx "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
  # loose reverse-path filtering, as on Ubuntu (and the CI runner): a new
  # namespace would otherwise have it off, which hides real problems
  nsx "$ns" sh -c 'echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 2 > /proc/sys/net/ipv4/conf/default/rp_filter'
done

link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" type veth peer name "$5" || exit 2
  ip link set "$2" netns "$P-$1"
  ip link set "$5" netns "$P-$4"
  ip -n "$P-$1" addr add "$3" dev "$2"; ip -n "$P-$1" link set "$2" up
  ip -n "$P-$4" addr add "$6" dev "$5"; ip -n "$P-$4" link set "$5" up
}

info "building the topology"
link inet i-n1 198.51.100.1/30 nat1 n1-i 198.51.100.2/30
link inet i-n2 198.51.100.5/30 nat2 n2-i 198.51.100.6/30
link inet i-c  198.51.100.9/30 c    c-i  198.51.100.10/30
link nat1 n1-a 10.1.0.1/24     a    a-n1 10.1.0.2/24
link nat2 n2-b 10.2.0.1/24     b    b-n2 10.2.0.2/24
# C's side of its LAN is no veth to meshd (outside a container a veth without a
# default route is one of this computer's own guests): a macvlan on one
link c    c-phys 169.254.50.1/32 lan lan-c "$LAN_HOST/24"
ip -n "$P-c" addr flush dev c-phys
ip -n "$P-c" link add c-lan link c-phys type macvlan mode bridge || exit 2
ip -n "$P-c" addr add 192.168.50.1/24 dev c-lan
ip -n "$P-c" link set c-lan up
ip -n "$P-inet" addr add "$LH_IP/32" dev lo
ip -n "$P-inet" addr add "$WEB_IP/32" dev lo

nsx inet sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
for n in nat1 nat2; do nsx "$n" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'; done
ip -n "$P-nat1" route add default via 198.51.100.1
ip -n "$P-nat2" route add default via 198.51.100.5
ip -n "$P-a" route add default via 10.1.0.1
ip -n "$P-b" route add default via 10.2.0.1
ip -n "$P-c" route add default via 198.51.100.9
ip -n "$P-lan" route add default via 192.168.50.1
# Each NAT is a masquerading router with a stateful firewall: unsolicited
# inbound packets are dropped *before* connection tracking confirms them (a
# confirmed one would collide with the outbound mapping a hole-punching peer
# needs, and Linux would then pick another source port). So A and B only get
# through to each other by both sending first.
for pair in "nat1 n1-i" "nat2 n2-i"; do
  set -- $pair
  nsx "$1" nft -f - <<NFT
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "$2" masquerade
  }
}
table ip wanfw {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "$2" ct state new drop
  }
}
NFT
done

# a web target that answers with the address it sees the request come from
WEB_PY='
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.client_address[0] + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("'$WEB_IP'", '$WEB_PORT'), H).serve_forever()
'
ip netns exec "$P-inet" python3 -c "$WEB_PY" >"$LOG/web.log" 2>&1 &
EXTRA_PIDS+=($!)

web_from() { nsx "$1" curl -s --max-time 5 "http://$WEB_IP:$WEB_PORT/"; }
sees() {
  local got; got=$(web_from "$1")
  [ "$got" = "$2" ] && return 0
  SAW="saw '${got:-nothing}'"; return 1
}
# The payload size varies from ping to ping: the lighthouse's capture would
# otherwise hold hundreds of identical 84-byte echoes (one fixed-size relayed
# datagram each, DATA is not padded here), which is the test's own doing and
# not what the length check on that capture is meant to judge.
ping_from() { nsx "$1" ping -c1 -W2 -s $((8 + RANDOM % 900)) "$2"; }

# baseline state, to prove nothing is left behind
for n in a b c; do
  ip -n "$P-$n" route show >"$WORK/routes.$n.before"
  ip -n "$P-$n" -4 rule show >"$WORK/rules.$n.before"
done

# a service on the LAN host, and a directory for the services below
mkdir -p "$WORK/www"; echo ok >"$WORK/www/index.html"
ip netns exec "$P-lan" python3 -m http.server 8082 --bind "$LAN_HOST" --directory "$WORK/www" >"$LOG/lan-web.log" 2>&1 &
EXTRA_PIDS+=($!)

info "connectivity of the bare topology"
ok "A reaches the lighthouse address" ping_from a "$LH_IP"
ok "C reaches the LAN host" ping_from c "$LAN_HOST"
ok "A cannot reach B's private address (no shortcut around the NATs)" bash -c "! ip netns exec $P-a ping -c1 -W1 10.2.0.2"
eventually "the web target answers" 10 web_from a
ok "without an exit node the web target sees A as NAT1's address" sees a 198.51.100.2

# ---------------------------------------------------------------------------
# lighthouse and enrollment
# ---------------------------------------------------------------------------
info "starting the lighthouse and enrolling a, b, c"
"$MESHD" lighthouse init --dir "$WORK/lh" --network "$MESH_NET" --endpoint "$LH_IP:51820" --tcp-port 443 >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
if [ -z "$JOIN" ]; then cat "$WORK/init.out"; fail "lighthouse init printed a join string"; exit 1; fi
pass "lighthouse init printed a join string"

ip netns exec "$P-inet" "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_IP:51820" >"$LOG/lighthouse.log" 2>&1 &
PID[lighthouse]=$!
eventually "the lighthouse is listening" 10 grep -q "listening on" "$LOG/lighthouse.log"
ok "the join string carries the TCP port (init --tcp-port 443)" bash -c "echo '$JOIN' | grep -q '?tcp=443\$'"
eventually "the lighthouse listens on TCP too (listen_tcp from mesh.toml)" 10 grep -q "(TCP fallback)" "$LOG/lighthouse.log"

# Everything the lighthouse's port carries from here on is recorded, to show
# that it looks like random bytes (checked after phase 1) and that a scan of
# the port gets no reply.
LH_PCAP=$WORK/lighthouse.pcap
ip netns exec "$P-inet" tcpdump -i any -nn -U -s 0 -w "$LH_PCAP" udp port 51820 >"$LOG/tcpdump.log" 2>&1 &
LH_TCPDUMP=$!
EXTRA_PIDS+=($LH_TCPDUMP)
eventually "tcpdump is capturing on the lighthouse side" 10 grep -q "listening on" "$LOG/tcpdump.log"

declare -A JOINPID
for n in a b c; do
  ip netns exec "$P-$n" "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/nodes/$n" --poll-ms 500 >"$LOG/join-$n.log" 2>&1 &
  JOINPID[$n]=$!
done

pending_code() { "$MESHD" pending --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $3 }'; }
has_pending() { [ -n "$(pending_code "$1")" ]; }
join_code() { grep -o 'Verification code: [0-9A-F-]*' "$LOG/join-$1.log" | head -1 | awk '{print $3}'; }
for n in a b c; do
  eventually "request from $n is pending on the lighthouse" 20 has_pending "$n"
  code=$(pending_code "$n")
  if [ -n "$code" ] && [ "$code" = "$(join_code "$n")" ]; then
    pass "verification code of $n matches on both ends ($code)"
  else
    fail "verification code of $n differs: lighthouse '$code', machine '$(join_code "$n")'"
  fi
  extra=()
  [ "$n" = c ] && extra=(--routes 192.168.50.0/24 --exit)
  [ "$n" = b ] && extra=(--routes 203.0.113.0/28)
  "$MESHD" approve "$n" --code "$code" "${extra[@]}" --dir "$WORK/lh" >"$LOG/approve-$n.log" 2>&1
  ok "approve $n --code succeeded" test $? -eq 0
done
for n in a b c; do
  if wait "${JOINPID[$n]}"; then pass "join of $n completed"; else fail "join of $n failed"; fi
done
mesh_ip() { grep -o 'is [0-9.]* on the mesh' "$LOG/join-$1.log" | awk '{print $2}'; }
A_IP=$(mesh_ip a); B_IP=$(mesh_ip b); C_IP=$(mesh_ip c)
echo "mesh addresses: a=$A_IP b=$B_IP c=$C_IP"
for n in a b c; do
  mkdir -p "$WORK/run/$n"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/$n\"|" "$WORK/nodes/$n/config.toml"
  # re-assert rules and routes every 5 s, so that the tests need not wait 30
  sed -i "s|^refresh_secs = .*|refresh_secs = 5|" "$WORK/nodes/$n/config.toml"
  grep -q '^refresh_secs = 5' "$WORK/nodes/$n/config.toml" || { fail "config.toml has refresh_secs"; exit 1; }
done

# ---------------------------------------------------------------------------
# node control
# ---------------------------------------------------------------------------
SHADOW=$WORK/no-nft-bin     # a PATH without nft, for the iptables fallback
mkdir -p "$SHADOW"
for t in ip iptables; do command -v "$t" >/dev/null && ln -sf "$(command -v "$t")" "$SHADOW/$t"; done

# a PATH whose `ip` hangs while $WORK/hang exists (to test the second signal)
HANGBIN=$WORK/hang-bin
mkdir -p "$HANGBIN"
REAL_IP=$(command -v ip)
cat >"$HANGBIN/ip" <<EOF
#!/bin/sh
if [ -e "$WORK/hang" ]; then echo \$\$ >>"$WORK/hang.pids"; exec sleep 25; fi
exec "$REAL_IP" "\$@"
EOF
chmod +x "$HANGBIN/ip"

# a PATH of a slow machine: nft takes 11 s the first time, iptables 1.2 s a call
SLOWBIN=$WORK/slow-bin
mkdir -p "$SLOWBIN"
printf '#!/bin/sh\n[ -e "%s" ] || { sleep 11; : >"%s"; }\nexec %s "$@"\n' \
  "$WORK/warm" "$WORK/warm" "$(command -v nft)" >"$SLOWBIN/nft"
chmod +x "$SLOWBIN/nft"
if command -v iptables >/dev/null; then
  printf '#!/bin/sh\nsleep 1.2\nexec %s "$@"\n' "$(command -v iptables)" >"$SLOWBIN/iptables"
  chmod +x "$SLOWBIN/iptables"
fi

# a PATH with `ip` and nothing else: no nft, no iptables, so that meshd cannot
# install connmark rules (or a firewall)
IPONLY=$WORK/ip-only-bin
mkdir -p "$IPONLY"
ln -sf "$(command -v ip)" "$IPONLY/ip"

# second meshd instances run in another node's namespace
declare -A NS
declare -A LOGMARK
start_node_path() { # PATH name [args...]
  local path=$1 n=$2; shift 2
  LOGMARK[$n]=$(cat "$LOG/$n.log" 2>/dev/null | wc -l)
  rm -f "$WORK/run/$n/status"
  ip netns exec "$P-${NS[$n]:-$n}" env ${SIGENV:-} PATH="$path" "$MESHD" up --dir "$WORK/nodes/$n" "$@" >>"$LOG/$n.log" 2>&1 &
  PID[$n]=$!
}
start_node() { start_node_path "$PATH" "$@"; }                   # name [args...]
start_node_without_nft() { start_node_path "$SHADOW" "$@"; }
start_node_hangable() { start_node_path "$HANGBIN:$PATH" "$@"; }

# what this run of node $1 has logged
log_new() { tail -n +$((${LOGMARK[$1]:-0} + 1)) "$LOG/$1.log" 2>/dev/null | grep -q -- "$2"; }

routes_unchanged() { [ "$(ip -n "$P-$1" route show)" = "$(cat "$WORK/routes.$1.before")" ]; }
rules_unchanged() { [ "$(ip -n "$P-$1" -4 rule show)" = "$(cat "$WORK/rules.$1.before")" ]; }
no_link() { ! ip -n "$P-$1" link show "$2" >/dev/null 2>&1; }
no_marks() { [ "$(nsx "$1" cat /proc/sys/net/ipv4/conf/all/src_valid_mark)" = 0 ] && ! nsx "$1" nft list table ip meshd-mark-mesh0 >/dev/null 2>&1; }
table_empty() { [ -z "$(nsx "$1" ip -4 route show table $TABLE)" ]; }

stop_node() { # name: SIGTERM (or $SIG), then check that it left no trace
  local n=$1 pid=${PID[$1]} i rc sig=${SIG:-TERM}
  kill -"$sig" "$pid" 2>/dev/null
  # (a closing terminal can send SIGHUP more than once)
  [ "$sig" != HUP ] || { sleep 0.02; kill -HUP "$pid" 2>/dev/null; }
  for i in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid"; fail "$n exits within 30 s of SIG$sig"
  else
    wait "$pid"; rc=$?
    if [ "$rc" = 0 ]; then pass "$n exits cleanly on SIG$sig"; else fail "$n exited with status $rc on SIG$sig"; fi
  fi
  unset 'PID[$n]'
  ok "after stopping $n its interface is gone" no_link "$n" mesh0
  ok "after stopping $n its routing table is as before" routes_unchanged "$n"
  ok "after stopping $n its policy rules are as before" rules_unchanged "$n"
  ok "after stopping $n its routing table $TABLE is empty" table_empty "$n"
  ok "after stopping $n src_valid_mark is back at 0 and no connmark table is left" no_marks "$n"
  ok "after stopping $n no table for what comes in is left" bash -c "! ip netns exec $P-$n nft list table inet meshd-in-mesh0 2>/dev/null"
  ok "after stopping $n there is no status or state file" bash -c "! ls $WORK/run/$n/status $WORK/run/$n/state"
}

# a status file written by *this* process (a stale one from an earlier run of
# the node has another pid) that says the lighthouse session is up
lh_up() {
  local pid=${PID[$1]:-}
  [ -n "$pid" ] || return 1
  grep -q "^pid: $pid\$" "$WORK/run/$1/status" 2>/dev/null \
    && grep -q '^lighthouse: .* up' "$WORK/run/$1/status" 2>/dev/null
}
status_of() { nsx "${NS[$1]:-$1}" "$MESHD" status --dir "$WORK/nodes/$1" 2>/dev/null; }
peer_path() { status_of "$1" | awk -v p="$2" '$1 == p { print $3 }'; }
peer_addr() { case $1 in a) echo "$A_IP";; b) echo "$B_IP";; c) echo "$C_IP";; d) echo "$D_IP";; e) echo "$E_IP";; esac; }
# paths are made on demand: send something first, then look
direct_to() { ping_from "$1" "$(peer_addr "$2")" >/dev/null 2>&1; is_path "$1" "$2" direct; }
is_path() { [ "$(peer_path "$1" "$2")" = "$3" ]; }
status_has() { status_of "$1" | grep -q -- "$2"; }
has_route() { ip -n "$P-$1" route show | grep -q "$2"; }
in_table() { nsx "$1" ip -4 route show table $TABLE | grep -q -- "$2"; }
has_rule() { nsx "$1" ip -4 rule show | grep -q "^$2:"; }
has_ping() { ping_from "$1" "$2"; }
curl_ok() { [ "$(nsx "$1" curl -s --max-time 4 -o /dev/null -w '%{http_code}' "$2")" = 200 ]; }
nft_table_present() { nsx "$1" nft list table ip meshd-mesh0; }
mark_table_present() { nsx "$1" nft list table ip meshd-mark-mesh0; }
# every table meshd writes iptables rules in: forwarding, NAT and connmark
ipt_tagged() {
  nsx "$1" iptables -S FORWARD 2>/dev/null | grep -Eq -- '--comment "?meshd:mesh0' \
    && nsx "$1" iptables -t nat -S POSTROUTING 2>/dev/null | grep -Eq -- '--comment "?meshd:mesh0'
}
ipt_marks_tagged() {
  nsx "$1" iptables -t mangle -S PREROUTING 2>/dev/null | grep -Eq -- '--comment "?meshd:mesh0' \
    && nsx "$1" iptables -t mangle -S POSTROUTING 2>/dev/null | grep -Eq -- '--comment "?meshd:mesh0'
}
ipt_any_tagged() { # no rule tagged meshd in any table
  (nsx "$1" iptables -S; nsx "$1" iptables -t nat -S; nsx "$1" iptables -t mangle -S) 2>/dev/null | grep -Eq -- '--comment "?meshd'
}
rp_set() { # ns value: reverse-path filtering for everything that exists and for new interfaces
  nsx "$1" sh -c "for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo $2 > \$f; done"
}
svm_of() { nsx "$1" cat /proc/sys/net/ipv4/conf/all/src_valid_mark; }
# packets the reverse-path filter dropped in a namespace (cumulative)
rpf_drops() { nsx "$1" awk '/^TcpExt:/ { if (!h) { for (i = 1; i <= NF; i++) if ($i == "IPReversePathFilter") c = i; h = 1 } else print $c }' /proc/net/netstat; }
rule_text() { nsx "$1" ip -4 rule show; }
three_rules() { # ns: the three rules of the defaults, in order
  rule_text "$1" | grep -q '^31899:.*not.*fwmark 0xcabc.*lookup 51900 suppress_prefixlength 0' \
    && rule_text "$1" | grep -q '^31900:.*not.*fwmark 0xcabc.*lookup main suppress_prefixlength 0' \
    && rule_text "$1" | grep -q '^31901:.*not.*fwmark 0xcabc.*lookup 51900$'
}
blackhole_rule() { rule_text "$1" | grep -q '^31902:.*not.*fwmark 0xcabc blackhole'; }
only_table_rule() { # ns: just the full-table rule
  rule_text "$1" | grep -q '^31901:.*not.*fwmark 0xcabc.*lookup 51900$' \
    && ! rule_text "$1" | grep -Eq '^3189[9]:|^31900:'
}
note_log() { echo "NOTE: $*"; }
ip_forward() { nsx "$1" cat /proc/sys/net/ipv4/ip_forward; }
c_ip_forward() { ip_forward c; }
route_dev() { nsx "$1" ip -4 route get "${@:2}" | head -1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }
exits_with() { # name rc seconds: the process exits within the time, with rc != 0 / == rc
  local pid=${PID[$1]} i
  for i in $(seq 1 "$3"); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  kill -0 "$pid" 2>/dev/null && return 1
  wait "$pid"; EXIT_RC=$?
  unset 'PID[$1]'
  return 0
}

A_SVC_PID=""
start_a_service() {
  ip netns exec "$P-a" python3 -m http.server 8081 --bind "$A_IP" --directory "$WORK/www" >"$LOG/a-web.log" 2>&1 &
  A_SVC_PID=$!
  EXTRA_PIDS+=($A_SVC_PID)
}
stop_a_service() { [ -n "$A_SVC_PID" ] && kill -TERM "$A_SVC_PID" 2>/dev/null; A_SVC_PID=""; }

# ---------------------------------------------------------------------------
# phase 1: a plain mesh, direct paths through two NATs, a subnet router
# ---------------------------------------------------------------------------
info "phase 1: mesh, hole punching, subnet route"
start_node c
start_node a
start_node b
for n in a b c; do eventually "$n is connected to the lighthouse (status written by this process)" 30 lh_up "$n"; done
eventually "mesh interface of a has its address" 10 bash -c "ip -n $P-a addr show mesh0 | grep -q 'inet $A_IP/24'"
eventually "A pings B over the mesh" 40 has_ping a "$B_IP"
eventually "B pings A over the mesh" 40 has_ping b "$A_IP"
eventually "meshd status on A shows B direct (hole punching through two NATs)" 40 direct_to a b
eventually "meshd status on B shows A direct" 40 direct_to b a
# --- a scan of the port gets nothing (the capture is judged before phase 7) ---
PCHECK="$HERE/pcap_check.py"
SCAN_PY='
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 0))
s.settimeout(0.3)
plain = [b"\x01" + bytes(range(60)), b"\x10" + b"x" * 40, b"GET / HTTP/1.0\r\n\r\n", b"\x00", bytes(1200), b"meshd"]
import os
payloads = plain + [os.urandom(n) for n in range(1, 120, 3)]
got = 0
for p in payloads:
    s.sendto(p, ("'$LH_IP'", 51820))
    try:
        s.recvfrom(4096); got += 1
    except socket.timeout:
        pass
print(s.getsockname()[1], got)
'
SCAN_OUT=$(ip netns exec "$P-a" python3 -c "$SCAN_PY")
SCAN_PORT=${SCAN_OUT% *}; SCAN_GOT=${SCAN_OUT#* }
ok "a scan of the lighthouse port with plain and random payloads gets no reply (client side: $SCAN_GOT replies)" test "$SCAN_GOT" = 0
sleep 1
ok "the capture shows the scan arrived and the lighthouse sent nothing back to it" python3 "$PCHECK" "$LH_PCAP" 51820 scan "$SCAN_PORT"

ok "status on A shows C" bash -c "ip netns exec $P-a '$MESHD' status --dir '$WORK/nodes/a' | grep -q '^  c '"
ok "the status file carries the pid and start time of the daemon" bash -c "grep -q '^pid: ${PID[a]}\$' $WORK/run/a/status && grep -q '^started: [0-9]' $WORK/run/a/status"

ok "C enabled IPv4 forwarding" test "$(c_ip_forward)" = 1
ok "C installed the nft table 'ip meshd-mesh0'" nft_table_present c
ok "C's forward chain ends in an explicit, counted drop into the mesh interface" bash -c "ip netns exec $P-c nft list chain ip meshd-mesh0 forward | grep -q 'oifname \"mesh0\" counter packets [0-9]* bytes [0-9]* drop'"
eventually "A installed the subnet route 192.168.50.0/24 in meshd's table" 20 in_table a '192.168.50.0/24 dev mesh0'
ok "A's main routing table has no such route (meshd leaves the main table alone)" bash -c "! ip -n $P-a route show | grep -q '192.168.50.0/24'"
ok "A has the policy rule 'not fwmark -> table $TABLE' (and only that: no suppress rules without an exit route)" only_table_rule a
eventually "A pings 192.168.50.7 through C (subnet route)" 30 has_ping a "$LAN_HOST"
ok "A's own forwarding stays off (it is no router)" test "$(ip_forward a)" = 0

# --- C switched forwarding on for the mesh, not for its other networks --------
# C's two networks did not forward to each other before meshd and must not now.
ip -n "$P-inet" route add 192.168.50.0/24 via 198.51.100.10
ok "a stranger outside C does not reach C's network through it" bash -c "! ip netns exec $P-inet curl -s --max-time 4 http://$LAN_HOST:8082/"
ok "nor does C's network reach past C by itself" bash -c "! ip netns exec $P-lan ping -c2 -W1 198.51.100.9"
# what was redirected on purpose still arrives
nsx c nft -f - <<NFT
table ip m6dnat {
  chain pre { type nat hook prerouting priority dstnat; iifname "c-i" tcp dport 8099 dnat to $LAN_HOST:8082; }
}
NFT
eventually "... a port that C redirects into its network does" 10 nsx inet curl -sf --max-time 4 -o /dev/null http://198.51.100.10:8099/
nsx c nft delete table ip m6dnat
# a bridge made later (Docker, LXC, a VM host started after meshd): untouched
ip netns add "$P-gl" && ip -n "$P-gl" link set lo up
nsx c ip link add br-late type bridge
nsx c ip addr add 10.66.0.1/24 dev br-late
nsx c ip link add gl-c type veth peer name gl netns "$P-gl"
nsx c ip link set gl-c master br-late up
nsx c ip link set br-late up
ip -n "$P-gl" addr add 10.66.0.2/24 dev gl
ip -n "$P-gl" link set gl up
ip -n "$P-gl" route add default via 10.66.0.1
ip -n "$P-inet" route add 10.66.0.0/24 via 198.51.100.10
eventually "a guest behind a bridge made after meshd reaches out through C" 15 nsx gl ping -c1 -W1 198.51.100.9
ok "... but a stranger does not reach it directly" bash -c "! ip netns exec $P-inet ping -c2 -W1 10.66.0.2"
eventually "C's status says what was not let through" 40 status_has c 'packet(s) from c-i to'
# another VPN's server on C: its tunnel is there when meshd starts again, and
# what its clients send goes on to C's network
nsx c ip tuntap add dev tun9 mode tun
nsx c ip addr add 10.55.0.1/24 dev tun9
nsx c ip link set tun9 up
TUN_PY='
import fcntl, os, select, socket, struct, sys
f = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(f, 0x400454ca, struct.pack("16sH22x", b"tun9", 0x1001))
def ck(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff
src, dst = socket.inet_aton("10.55.0.2"), socket.inet_aton(sys.argv[1])
icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
icmp = struct.pack("!BBHHH", 8, 0, ck(icmp), 1, 1)
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 1, 0, src, dst)
ip = ip[:10] + struct.pack("!H", ck(ip)) + ip[12:]
for _ in range(10):
    os.write(f, ip + icmp)
    while select.select([f], [], [], 1)[0]:
        d = os.read(f, 2000)
        if d[12:16] == dst and d[20] == 0:
            sys.exit(0)
sys.exit(1)
'
# meshd started again finds the bridge there: still nobody's to close
kill -TERM "${PID[c]}"; wait "${PID[c]}" 2>/dev/null; unset 'PID[c]'
ok "C's forwarding is off while meshd is stopped" test "$(c_ip_forward)" = 0
start_node c
eventually "C is back" 30 lh_up c
eventually "... and the guest behind the bridge reaches out again" 15 nsx gl ping -c1 -W1 198.51.100.9
ok "... while the stranger still does not reach C's network" bash -c "! ip netns exec $P-inet curl -s --max-time 4 http://$LAN_HOST:8082/"
ok "... and the other VPN's client reaches C's network" nsx c python3 -c "$TUN_PY" "$LAN_HOST"
nsx c ip link del tun9
eventually "... and A reaches it through C as before" 40 has_ping a "$LAN_HOST"
nsx c ip link del br-late
ip netns del "$P-gl"
ip -n "$P-inet" route del 10.66.0.0/24
ip -n "$P-inet" route del 192.168.50.0/24
ok "no connmark table and src_valid_mark untouched without an exit route" bash -c "! ip netns exec $P-a nft list table ip meshd-mark-mesh0 && [ \"\$(ip netns exec $P-a cat /proc/sys/net/ipv4/conf/all/src_valid_mark)\" = 0 ]"

info "N4: a subnet route beats a less specific route of the main table (no exit)"
ip -n "$P-a" route add 192.168.0.0/16 via 10.1.0.1 dev a-n1
ok "N4: 192.168.50.7 (inside the accepted /24, inside main's /16) goes into the mesh" test "$(route_dev a "$LAN_HOST")" = mesh0
ok "N4: 192.168.9.9 (only inside main's /16) follows the main table" test "$(route_dev a 192.168.9.9)" = a-n1
ip -n "$P-a" route del 192.168.0.0/16 via 10.1.0.1 dev a-n1
ip -n "$P-a" route add "$LAN_HOST/32" via 10.1.0.1 dev a-n1
ok "N4: ... and a narrower route of main does not take it from the mesh" test "$(route_dev a "$LAN_HOST")" = mesh0
ip -n "$P-a" route del "$LAN_HOST/32"
ok "B also got the subnet route" in_table b '192.168.50.0/24 dev mesh0'
ok "A's main table has no per-host route for the lighthouse" bash -c "! ip -n $P-a route show | grep -q '^$LH_IP'"

# B's certificate carries 203.0.113.0/28, which covers the lighthouse (but not the web target)
info "S1: a peer's route that covers the lighthouse"
eventually "A refuses the route 203.0.113.0/28 (it covers the lighthouse): shown in meshd status" 30 status_has a "skipped route 203.0.113.0/28: it contains"
ok "A has no route for 203.0.113.0/28 anywhere" bash -c "! ip -n $P-a route show table all | grep -q '203.0.113.0/28'"
ok "A still reaches the lighthouse and the web target the way it did" bash -c "[ \"\$(route_dev() { ip netns exec $P-a ip -4 route get \"\$@\" | head -1 | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'; }; route_dev $LH_IP)\" = a-n1 ]"
eventually "A's session with the lighthouse is still up" 20 lh_up a
ok "A and B are still direct" direct_to a b

info "a node that is killed and started again is reached at once"
# B goes on pinging A all the while, as a peer in use does: B holds a session
# that the new process does not have, and a direct path to the old port
ip netns exec "$P-b" ping -i 0.2 "$A_IP" >"$LOG/b-pings-a.log" 2>&1 &
PINGER=$!
EXTRA_PIDS+=("$PINGER")
eventually "B shows A direct before the kill" 40 direct_to b a
# twice, the second time right after the first: B has then just had A's
# address change, and does not yet trust a second change outright
for start in "its start" "a second start, right after"; do
  kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
  started=$(date +%s%N)
  start_node a
  took=
  while (( ($(date +%s%N) - started) < 90000000000 )); do
    if nsx b ping -c1 -W1 "$A_IP" >/dev/null 2>&1; then took=$((($(date +%s%N) - started) / 1000000)); break; fi
  done
  echo "  B reached A ${took:-never} ms after $start"
  ok "B reaches A again within 5 s of $start" test "${took:-99999}" -le 5000
done
kill -TERM "$PINGER" 2>/dev/null; wait "$PINGER" 2>/dev/null
eventually "A and B are direct again" 40 direct_to b a

# F1: another VPN that sends the networks of all other interfaces into its own
# tunnel, the way Tailscale does with its exit node on: a route in table 52 and
# a rule for that table ahead of `main`
info "F1: another VPN takes the mesh network's route"
mesh_rule() { nsx a ip -4 rule show | grep -q "^5100:.*to $MESH_NET lookup main suppress_prefixlength 0"; }
ip -n "$P-a" link add ts0 type veth peer name ts0p
ip -n "$P-a" link set ts0 up
ip -n "$P-a" link set ts0p up
ip -n "$P-a" route add "$MESH_NET" dev ts0 table 52
ip -n "$P-a" rule add priority 5270 lookup 52
ok "F1: A has its rule for the mesh network ahead of the other VPN's" mesh_rule
ok "F1: traffic for B stays in the mesh" test "$(route_dev a "$B_IP")" = mesh0
ok "F1: and A pings B" has_ping a "$B_IP"
ip -n "$P-a" rule del priority 5100
# (an address of no computer of the mesh: a member's has a rule of its own)
ok "F1: control: without the rule the other tunnel takes it" test "$(route_dev a 10.77.0.77)" = ts0
ok "F1: ... and B's address stays in the mesh even so" test "$(route_dev a "$B_IP")" = mesh0
eventually "F1: meshd puts the rule back" 40 mesh_rule
ok "F1: ... and the other addresses are the mesh's again" test "$(route_dev a 10.77.0.77)" = mesh0
ok "F1: A pings B again" has_ping a "$B_IP"
# (stop_node compares A's rules with those of before meshd: the other VPN's
# rule is taken out around it; its route goes back before meshd starts)
ip -n "$P-a" rule del priority 5270
stop_node a
ok "F1: the rule goes at stop" bash -c "! ip netns exec $P-a ip -4 rule show | grep -q '^5100:'"
ip -n "$P-a" rule add priority 5270 lookup 52
start_node a
eventually "F1: started while the other VPN is on: B answers" 60 has_ping a "$B_IP"
ok "F1: ... through the mesh" test "$(route_dev a "$B_IP")" = mesh0
ip -n "$P-a" rule add priority 100 lookup 52
eventually "F1: a rule ahead of meshd's: status says where the mesh network leads" 40 status_has a "^warning: $MESH_NET leads through ts0"
ok "F1: ... and the log says it once" test "$(grep -c "leads through ts0" "$LOG/a.log")" = 1
ip -n "$P-a" rule del priority 100
eventually "F1: and no longer once that rule is gone" 40 bash -c "! grep -q 'leads through ts0' '$WORK/run/a/status'"
ip -n "$P-a" rule del priority 5270
ip -n "$P-a" link del ts0
eventually "A and B are direct again after F1" 60 direct_to a b

# --- the link cannot reach the mesh address, nor speak in a member's name ---
info "the mesh address is reached through the mesh only"
ip netns exec "$P-a" python3 -m http.server 8090 --bind "$A_IP" --directory "$WORK/www" >"$LOG/mesh-web.log" 2>&1 &
EXTRA_PIDS+=($!)
on_mesh_ip() { nsx "$1" curl -s -o /dev/null --max-time 3 "http://$A_IP:8090/"; }
eventually "B reaches what listens on A's mesh address" 20 on_mesh_ip b
ok "A itself does" on_mesh_ip a
# NAT1 is on A's link: it needs no more than a route to send there
ip -n "$P-nat1" route add "$A_IP/32" via 10.1.0.2
ok "from A's link it is not reached" bash -c "! ip netns exec $P-nat1 curl -s -o /dev/null --max-time 3 http://$A_IP:8090/"
# ... nor does a packet "from B" arrive that does not come through the mesh
ip -n "$P-nat1" addr add "$B_IP/32" dev lo
UDP_PY='
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 5140))
s.settimeout(20)
while True:
    d, a = s.recvfrom(100)
    print(a[0], d.decode(), flush=True)
'
SAY_PY='import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((sys.argv[1],0)); s.sendto(sys.argv[3].encode(),(sys.argv[2],5140))'
ip netns exec "$P-a" python3 -c "$UDP_PY" "$A_IP" >"$LOG/a-udp.log" 2>&1 &
EXTRA_PIDS+=($!)
UDP_PID=$!
sleep 1
nsx nat1 python3 -c "$SAY_PY" "$B_IP" "$A_IP" forged
nsx b python3 -c "$SAY_PY" "$B_IP" "$A_IP" genuine
eventually "what B sends arrives" 10 grep -q "^$B_IP genuine" "$LOG/a-udp.log"
ok "what is sent in B's name from the link does not" bash -c "! grep -q forged '$LOG/a-udp.log'"
ip -n "$P-nat1" addr del "$B_IP/32" dev lo
# A's own containers go on using its mesh address: behind a bridge ...
ip netns add "$P-g" && ip -n "$P-g" link set lo up
ip -n "$P-a" link add br-g type bridge
ip -n "$P-a" link add v-g type veth peer name eth0 netns "$P-g"
ip -n "$P-a" link set v-g master br-g up
ip -n "$P-a" link set br-g up
ip -n "$P-a" addr add 172.30.0.1/24 dev br-g
ip -n "$P-g" addr add 172.30.0.2/24 dev eth0
ip -n "$P-g" link set eth0 up
ip -n "$P-g" route add default via 172.30.0.1
eventually "a container behind a bridge of A reaches A's mesh address" 15 on_mesh_ip g
ip -n "$P-g" addr add "$B_IP/32" dev lo
kill "$UDP_PID" 2>/dev/null; wait "$UDP_PID" 2>/dev/null
ip netns exec "$P-a" python3 -c "$UDP_PY" "$A_IP" >"$LOG/a-udp-guest.log" 2>&1 &
EXTRA_PIDS+=($!)
sleep 1
nsx g python3 -c "$SAY_PY" "$B_IP" "$A_IP" forged
nsx b python3 -c "$SAY_PY" "$B_IP" "$A_IP" genuine
eventually "what B sends arrives (again)" 10 grep -q "^$B_IP genuine" "$LOG/a-udp-guest.log"
ok "what A's container sends in B's name does not" bash -c "! grep -q forged '$LOG/a-udp-guest.log'"
ip -n "$P-g" addr del "$B_IP/32" dev lo
# ... and on a veth of its own, except where A is itself a container (the far
# end of a veth is then its link, and cannot be told from a guest's)
ip -n "$P-a" link add v-r type veth peer name eth1 netns "$P-g"
ip -n "$P-a" addr add 172.31.0.1/24 dev v-r
ip -n "$P-a" link set v-r up
ip -n "$P-g" addr add 172.31.0.2/24 dev eth1
ip -n "$P-g" link set eth1 up
ip -n "$P-g" route replace default via 172.31.0.1
if [ -e /run/systemd/container ] || [ -e /.dockerenv ] || [ -e /run/.containerenv ]; then
  echo "SKIP: a guest on a veth of its own: these tests run in a container"
else
  eventually "a namespace on a veth of A reaches A's mesh address" 15 on_mesh_ip g
fi
ip netns del "$P-g"
ip -n "$P-a" link del br-g
ip -n "$P-a" link del v-r 2>/dev/null
# A network of A's own that lies inside the mesh network: A is not cut off from
# it. (The second default route makes the link no guest's.)
ip netns add "$P-wl" && ip -n "$P-wl" link set lo up
ip -n "$P-a" link add v-w type veth peer name eth0 netns "$P-wl"
ip -n "$P-a" addr add 10.77.0.193/28 dev v-w
ip -n "$P-a" link set v-w up
ip -n "$P-wl" addr add 10.77.0.194/28 dev eth0
ip -n "$P-wl" link set eth0 up
ip -n "$P-wl" route add "$A_IP/32" via 10.77.0.193
ip -n "$P-a" route add default via 10.77.0.194 dev v-w metric 999
ip netns exec "$P-wl" python3 -m http.server 8083 --bind 10.77.0.194 --directory "$WORK/www" >"$LOG/wl-web.log" 2>&1 &
EXTRA_PIDS+=($!)
eventually "A reaches a host of its own network inside the mesh network" 15 curl_ok a http://10.77.0.194:8083/
ok "that host does not reach A's mesh address" bash -c "! ip netns exec $P-wl curl -s -o /dev/null --max-time 3 http://$A_IP:8090/"
eventually "A's status says that the two overlap" 15 status_has a 'lies inside the mesh network'
ok "B still reaches A" on_mesh_ip b
ip netns del "$P-wl"
ip -n "$P-a" link del v-w 2>/dev/null
# A network that somebody else runs, with addresses of computers of the mesh on
# it (a café that hands out part of the mesh range): what is meant for a member
# goes to the member, and nothing from that network speaks for one. Every other
# address of that network is as it was.
info "Y23: a local network that holds a member's address"
ip netns add "$P-wl" && ip -n "$P-wl" link set lo up
ip -n "$P-a" link add v-w type veth peer name eth0 netns "$P-wl"
ip -n "$P-a" addr add 10.77.0.50/26 dev v-w
ip -n "$P-a" link set v-w up
ip -n "$P-wl" addr add 10.77.0.1/26 dev eth0
ip -n "$P-wl" link set eth0 up
ip -n "$P-wl" addr add "$B_IP/32" dev lo          # the impostor
ip -n "$P-wl" addr add 172.31.9.1/32 dev lo       # behind the router
ip -n "$P-wl" route add "$A_IP/32" via 10.77.0.50
nsx wl sh -c 'echo 1 >/proc/sys/net/ipv4/conf/all/arp_announce'
mkdir -p "$WORK/real" "$WORK/impostor"
echo real >"$WORK/real/who"; echo impostor >"$WORK/impostor/who"
ip netns exec "$P-wl" python3 -m http.server 8091 --bind 0.0.0.0 --directory "$WORK/impostor" >"$LOG/wl-who.log" 2>&1 &
WL_WEB=$!
EXTRA_PIDS+=($!)
ip netns exec "$P-b" python3 -m http.server 8091 --bind "$B_IP" --directory "$WORK/real" >"$LOG/b-who.log" 2>&1 &
EXTRA_PIDS+=($!)
who() { [ "$(nsx a curl -s --max-time 3 "http://$1:8091/who")" = "$2" ]; }  # address answer
PORTS_PY='
import select, socket, sys
socks = []
for port in (68, 5142):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", port)); socks.append(s)
while True:
    for s in select.select(socks, [], [])[0]:
        d, a = s.recvfrom(100)
        print(s.getsockname()[1], a[0], d.decode(), flush=True)
'
FROM_PY='import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((sys.argv[1],int(sys.argv[2]))); s.sendto(sys.argv[5].encode(),(sys.argv[3],int(sys.argv[4])))'
ip netns exec "$P-a" python3 -c "$PORTS_PY" >"$LOG/a-ports.log" 2>&1 &
EXTRA_PIDS+=($!)
says() { nsx wl python3 -c "$FROM_PY" "$@"; }     # from sport to dport text
heard() { grep -q -- " $1\$" "$LOG/a-ports.log"; }
ip -n "$P-a" route add default via 10.77.0.1 dev v-w metric 999
ip -n "$P-a" route add 172.31.9.1/32 via "$B_IP" dev v-w
eventually "Y23: what A sends to B goes into the mesh" 20 test "$(route_dev a "$B_IP")" = mesh0
eventually "Y23: TCP to B's address is answered by B" 20 who "$B_IP" real
ok "Y23: control: another address of that network is answered there" who 10.77.0.1 impostor
nsx wl timeout 8 tcpdump -lnni eth0 "udp and dst port 9999" >"$LOG/wl-seen.log" 2>/dev/null &
SEEN=$!
sleep 1
for to in "$B_IP" 10.77.0.1; do
  nsx a python3 -c 'import socket,sys; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"mine",(sys.argv[1],9999))' "$to"
done
sleep 2; kill "$SEEN" 2>/dev/null; wait "$SEEN" 2>/dev/null
ok "Y23: a datagram for B is not seen on that network" bash -c "! grep -q '> $B_IP.9999' '$LOG/wl-seen.log'"
ok "Y23: control: one for its own address is" grep -q '> 10.77.0.1.9999' "$LOG/wl-seen.log"
says 10.77.0.1 4000 10.77.0.50 5142 neighbour
says "$B_IP" 4000 10.77.0.50 5142 in-b-s-name
says "$B_IP" 67 10.77.0.50 68 dhcp-answer
says "$B_IP" 67 10.77.0.50 5142 from-67-only
says "$B_IP" 4000 10.77.0.50 68 to-68-only
says "$B_IP" 67 "$A_IP" 68 to-the-mesh-address
eventually "Y23: control: the network reaches A's address on it" 10 heard neighbour
ok "Y23: ... a DHCP server's answer does, from B's address too" heard dhcp-answer
ok "Y23: ... nothing else does in B's name" bash -c "! grep -Eq 'in-b-s-name|from-67-only|to-68-only|to-the-mesh-address' '$LOG/a-ports.log'"
ok "Y23: the router has B's address: what goes through it goes on" nsx a ping -c1 -W3 172.31.9.1
# (a DHCP client sends on its own card: that asks no rule of meshd's table)
ok "Y23: ... and what is bound to that card still reaches the router" test "$(route_dev a "$B_IP" oif v-w)" = v-w
eventually "Y23: ... and status says so" 20 status_has a "the router on v-w has the address $B_IP of b"
ok "Y23: status names the addresses held for the mesh" status_has a "whatever is there: .*$B_IP (b)"
ip -n "$P-a" route del 172.31.9.1/32
ip -n "$P-a" rule del priority 5099
ok "Y23: control: without meshd's rule it goes to that network" test "$(route_dev a "$B_IP")" = v-w
eventually "Y23: ... and meshd puts the rule back" 40 who "$B_IP" real

# a router's route for the one address (by DHCP), from another network
ip -n "$P-a" route add "$B_IP/32" via 10.77.0.1 dev v-w proto dhcp
ok "Y23: with a DHCP route to B's address, B is still reached" who "$B_IP" real
ip -n "$P-a" route del "$B_IP/32" dev v-w

# Y24: a network of the mesh range behind that router
ip -n "$P-wl" addr add 10.77.0.129/32 dev lo
says 10.77.0.129 4000 10.77.0.50 5142 before-the-route
ip -n "$P-a" route add 10.77.0.128/26 via 10.77.0.1 dev v-w
eventually "Y24: a network behind the router, inside the mesh range, is reached" 40 who 10.77.0.129 impostor
says 10.77.0.129 4000 10.77.0.50 5142 after-the-route
says "$B_IP" 4000 10.77.0.50 5142 b-again
eventually "Y24: ... and is heard" 10 heard after-the-route
ok "Y24: control: not before there was a route to it" bash -c "! grep -q before-the-route '$LOG/a-ports.log'"
ok "Y24: ... and B's name is still not" bash -c "! grep -q b-again '$LOG/a-ports.log'"
ip -n "$P-a" route del 10.77.0.128/26

# a computer that becomes known while A runs, and is revoked again
ip netns add "$P-f" && ip -n "$P-f" link set lo up
link inet i-f 198.51.100.13/30 f f-i 198.51.100.14/30
ip -n "$P-f" route add default via 198.51.100.13
mkdir -p "/etc/netns/$P-f" && cp /etc/hosts "/etc/netns/$P-f/hosts"
F_IP=10.77.0.5
ip -n "$P-wl" addr add "$F_IP/32" dev lo
ok "Y23: an address of no computer known here is answered on that network" who "$F_IP" impostor
ip netns exec "$P-f" "$MESHD" join "$JOIN" --name f --dir "$WORK/nodes/f" --poll-ms 500 >"$LOG/join-f.log" 2>&1 &
JOINPID[f]=$!
eventually "Y23: request from f is pending" 20 has_pending f
"$MESHD" approve f --code "$(pending_code f)" --dir "$WORK/lh" >"$LOG/approve-f.log" 2>&1
ok "Y23: f joins" wait "${JOINPID[f]}"
ok "Y23: ... with the address the test expects" test "$(mesh_ip f)" = "$F_IP"
mkdir -p "$WORK/run/f"
sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/f\"|" "$WORK/nodes/f/config.toml"
start_node f
# (f is known to A once the two have been in touch: f calls A)
eventually "Y23: f reaches A" 60 nsx f ping -c1 -W2 "$A_IP"
ip netns exec "$P-f" python3 -m http.server 8091 --bind "$F_IP" --directory "$WORK/real" >"$LOG/f-who.log" 2>&1 &
F_WEB=$!
EXTRA_PIDS+=($!)
eventually "Y23: once f is known, its address is f's" 20 who "$F_IP" real

# killed and started again: from the remembered list, over what was left
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
start_node a
eventually "Y23: killed and started again: B's address is B's" 60 who "$B_IP" real
ok "Y23: ... and f's is f's" who "$F_IP" real
ok "Y23: ... with one rule for it" test "$(nsx a ip rule show | grep -c '^5099:')" = 1

kill -TERM "${PID[f]}"; wait "${PID[f]}" 2>/dev/null; unset 'PID[f]'
"$MESHD" revoke f --dir "$WORK/lh" >"$LOG/revoke-f.log" 2>&1
eventually "Y23: once f is revoked, its address is that network's again" 60 who "$F_IP" impostor
ok "Y23: ... while B's stays B's" who "$B_IP" real
# (a server left running would keep its namespace, and the link to the WAN)
kill "$F_WEB" "$WL_WEB"; wait "$F_WEB" "$WL_WEB" 2>/dev/null
ip -n "$P-inet" link del i-f
ip netns del "$P-f"
ip netns del "$P-wl"
ip -n "$P-a" link del v-w 2>/dev/null
eventually "Y23: with the network gone, B is reached as before" 30 who "$B_IP" real
# the table is put back when something removes it, and goes at stop
guard_in() { nsx a nft list table inet meshd-in-mesh0 >/dev/null 2>&1; }
ok "A has its table for what comes in" guard_in
nsx a nft delete table inet meshd-in-mesh0
eventually "it is put back after it was removed" 40 guard_in
ok "... and it holds again" bash -c "! ip netns exec $P-nat1 curl -s -o /dev/null --max-time 3 http://$A_IP:8090/"
stop_node a
ok "the table goes at stop" bash -c "! ip netns exec $P-a nft list tables | grep -q meshd-in-"
# the table is in before the address is, and goes after it
ORDERBIN=$WORK/order-bin ORDER=$WORK/order
mkdir -p "$ORDERBIN"
cat >"$ORDERBIN/ip" <<SH
#!/bin/sh
case "\$1 \$2" in
"addr add") echo "address in" >>"$ORDER" ;;
"addr flush") echo "address out" >>"$ORDER" ;;
esac
exec $(command -v ip) "\$@"
SH
cat >"$ORDERBIN/nft" <<SH
#!/bin/sh
if [ "\$1" = -f ]; then
  t=\$(cat)
  case \$t in *meshd-in-*) echo "table in" >>"$ORDER" ;; esac
  printf '%s\n' "\$t" | $(command -v nft) "\$@"
  exit
fi
[ "\$*" = "delete table inet meshd-in-mesh0" ] && echo "table out" >>"$ORDER"
exec $(command -v nft) "\$@"
SH
chmod +x "$ORDERBIN/ip" "$ORDERBIN/nft"
start_node_path "$ORDERBIN:$PATH" a
eventually "A is connected (its tools watched)" 30 lh_up a
stop_node a
ok "the table was in before the address" test "$(grep -E '^(table|address) in' "$ORDER" | head -1)" = "table in"
ok "the address was gone before the table went" test "$(grep -E ' out$' "$ORDER" | tail -2 | tr '\n' ,)" = "address out,table out,"
kill_guard_leftover() { kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset "PID[a]"; }
start_node a
eventually "A is connected again" 30 lh_up a
kill_guard_leftover
ok "a killed meshd leaves the table" guard_in
nsx a "$MESHD" remove-device --dir "$WORK/nodes/a" >"$LOG/remove-device.log" 2>&1
ok "... which remove-device takes out" bash -c "! ip netns exec $P-a nft list tables | grep -q meshd-in-"
# C's address on its LAN lies in the range it advertises, so A's probe of it
# takes the subnet route and is dropped. Nothing is wrong: nothing is said.
nsx a nft -f - <<'EOT'
table ip probes {
  chain out {
    type filter hook output priority 0;
    oifname "mesh0" ip daddr 192.168.50.1 meta l4proto udp counter
  }
}
EOT
probed() { nsx a nft list table ip probes | grep -q 'counter packets [1-9]'; }
start_node a
eventually "A and B are direct again" 60 direct_to a b
ip -n "$P-nat1" route del "$A_IP/32"
# (A probes C's other addresses only while it has no direct path to C, and may
# have met C before the subnet route was in. So: the route first, and then
# what comes from C's public address is dropped until A probes again.)
subnet_in() { nsx a ip route show table "$TABLE" | grep -q '^192\.168\.50\.0/24 dev mesh0'; }
eventually "A has the route to C's LAN" 30 subnet_in
nsx a nft -f - <<'EOT'
table ip probes {
  chain cut {
    type filter hook input priority 0;
    ip saddr 198.51.100.10 meta l4proto udp drop
  }
}
EOT
eventually "A's probe of C's address on its LAN comes out of mesh0" 60 probed
nsx a nft delete chain ip probes cut
sleep 3
no_astray_warning() { ! status_has "$1" "leads meshd's own packets"; }
ok "meshd status on A does not warn of it" no_astray_warning a
ok "and A still reaches C by its mesh address" has_ping a "$C_IP"
nsx a nft delete table ip probes

if [ "${HOLD_AFTER_PHASE1:-0}" = 1 ]; then echo "holding after phase 1 (kill the script to continue)"; sleep 3600 & wait $!; fi

# ---------------------------------------------------------------------------
# phase 2: exit node
# ---------------------------------------------------------------------------
info "phase 2: exit node"
# IPv6 on A's uplink: its router on the same prefix, and behind a default
# route an address that stands for the IPv6 internet
V6_NEAR=2001:db8:a::1
V6_FAR=2001:db8:ffff::80
v6_up() {
  ip -n "$P-a" addr add 2001:db8:a::2/64 dev a-n1 nodad 2>/dev/null &&
    ip -n "$P-a" -6 route replace default via "$V6_NEAR" dev a-n1
}
ping6_a() { nsx a ping -6 -c1 -W2 "$1"; }
refused6() { ping6_a "$V6_FAR" 2>&1 | grep -qi 'unreachable'; }
rules6() { nsx "$1" ip -6 rule show | awk -F: '$1 == 31900 || $1 == 31902' | wc -l; }
HAVE_V6=0
if ip -n "$P-nat1" addr add "$V6_NEAR/64" dev n1-a nodad 2>/dev/null &&
  ip -n "$P-nat1" addr add "$V6_FAR/128" dev lo nodad 2>/dev/null && v6_up; then HAVE_V6=1; fi
stop_node a
if [ "$HAVE_V6" = 1 ]; then
  eventually "setup: A reaches its IPv6 router and, behind it, the IPv6 internet" 10 bash -c "ip netns exec $P-a ping -6 -c1 -W1 $V6_NEAR && ip netns exec $P-a ping -6 -c1 -W1 $V6_FAR"
fi
start_node a --exit-node c
eventually "a is connected to the lighthouse (exit mode)" 30 lh_up a
eventually "A put a default route into meshd's table" 30 in_table a '^default dev mesh0'
ok "A has all three rules: meshd's table without its default (subnets first), main without its default (the LAN), meshd's table in full (the exit)" three_rules a
ok "N1: the connmark table of the client is installed ..." mark_table_present a
ok "N1: ... and net.ipv4.conf.all.src_valid_mark is 1" test "$(svm_of a)" = 1
ok "N1: the state file recorded the sysctl's original value" grep -q 'src_valid_mark_orig = "0"' "$WORK/run/a/state"
ok "A's original default route is untouched" has_route a '^default via 10.1.0.1 dev a-n1'
ok "the main table has no 0/1 halves and no host route for the lighthouse" bash -c "! ip -n $P-a route show | grep -Eq '^(0.0.0.0/1|128.0.0.0/1|$LH_IP)'"
ok "unmarked traffic to the internet goes into the tunnel" test "$(route_dev a 8.8.8.8)" = mesh0
info "N4: the same precedence with the exit in use"
ip -n "$P-a" route add 192.168.0.0/16 via 10.1.0.1 dev a-n1
ok "N4: 192.168.50.7 still goes into the mesh (subnet route beats main's /16, with and without an exit)" test "$(route_dev a "$LAN_HOST")" = mesh0
ok "N4: 192.168.9.9 follows the main table's /16, not the exit" test "$(route_dev a 192.168.9.9)" = a-n1
ok "N4: 8.8.8.8 goes through the exit" test "$(route_dev a 8.8.8.8)" = mesh0
ip -n "$P-a" route del 192.168.0.0/16 via 10.1.0.1 dev a-n1
ok "meshd's own (marked) packets to the lighthouse take the normal path" test "$(route_dev a "$LH_IP" mark $TABLE)" = a-n1
ok "the LAN-side route of the main table still wins (A's own uplink subnet)" test "$(route_dev a 10.1.0.1)" = a-n1
eventually "with --exit-node c, A reaches the web target" 40 web_from a
eventually "the web target sees C's address as the source" 20 sees a 198.51.100.10
eventually "the lighthouse session survives the exit route (fresh status)" 20 lh_up a
eventually "A still pings C over the mesh" 20 has_ping a "$C_IP"
eventually "meshd status on A says the exit is active" 20 status_has a '^exit: ACTIVE'
# S4
eventually "S4: with the exit in use, A reaches B directly (hole punching still works)" 60 direct_to a b
eventually "S4: ... and reaches the exit node itself directly, not through the lighthouse" 60 direct_to a c
ok "S4: and the exit still works" sees a 198.51.100.10
if [ "$HAVE_V6" = 1 ]; then
  ok "IPv6: with the exit in use the IPv6 internet is refused, at once (unreachable)" refused6
  ok "IPv6: the LAN's own prefix goes on" ping6_a "$V6_NEAR"
  ok "IPv6: meshd's own (marked) packets pass" bash -c "ip -n $P-a -6 route get $V6_FAR mark $TABLE | grep -q 'dev a-n1'"
  ok "IPv6: the two IPv6 rules are in" test "$(rules6 a)" = 2
  eventually "IPv6: meshd status says so" 15 status_has a '^ipv6: refused while the exit node is in use'
else
  echo "SKIP: IPv6 (no IPv6 support in this sandbox)"
fi
S1_PEER_COUNT=$(status_of a | grep -c '^skipped route 203.0.113.0/28')
ok "S1: the route covering the lighthouse is still refused while the exit is in use" test "$S1_PEER_COUNT" = 1

info "B1: nothing initiated from outside the mesh gets in through C"
start_a_service
eventually "control: C reaches A's mesh-only service over the mesh" 20 curl_ok c "http://$A_IP:8081/"
eventually "control: A reaches the LAN service through C's subnet route" 20 curl_ok a "http://$LAN_HOST:8082/"
ip -n "$P-inet" route add 10.77.0.0/24 via 198.51.100.10
ip -n "$P-lan" route add 10.77.0.0/24 via 192.168.50.1
ok "setup: the WAN host routes the mesh network via C" bash -c "ip -n $P-inet route get $A_IP | grep -q 198.51.100.10"
ok "setup: the LAN host routes the mesh network via C" bash -c "ip -n $P-lan route get $A_IP | grep -q 192.168.50.1"
ok "B1: a host on C's WAN cannot reach A's mesh-only service" bash -c "! ip netns exec $P-inet curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
ok "B1: a host on C's LAN cannot reach it either" bash -c "! ip netns exec $P-lan curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
ok "B1: the WAN host cannot ping A's mesh address through C" bash -c "! ip netns exec $P-inet ping -c1 -W2 $A_IP"
ok "B1: the LAN host cannot ping A's mesh address through C" bash -c "! ip netns exec $P-lan ping -c1 -W2 $A_IP"
ok "B1: it was C's drop rule that dropped them (the counter moved)" bash -c "ip netns exec $P-c nft list chain ip meshd-mesh0 forward | grep -Eq 'oifname \"mesh0\" counter packets [1-9][0-9]* '"
ok "B1: A still reaches the web target on C's WAN (initiated from the mesh)" sees a 198.51.100.10
ok "B1: A still reaches the LAN service (initiated from the mesh)" curl_ok a "http://$LAN_HOST:8082/"
ok "B1: A still pings the LAN host" has_ping a "$LAN_HOST"
ok "B1: C reaches A's service: the node's own mesh address is not firewalled" curl_ok c "http://$A_IP:8081/"
ip -n "$P-inet" route del 10.77.0.0/24 via 198.51.100.10
ip -n "$P-lan" route del 10.77.0.0/24 via 192.168.50.1

info "B2: the uplink flaps while the exit is in use"
nsx a ip addr flush dev a-n1
sleep 2
ip -n "$P-a" addr add 10.1.0.2/24 dev a-n1
ip -n "$P-a" route add default via 10.1.0.1
[ "$HAVE_V6" = 1 ] && v6_up
eventually "B2: A reaches the web target through the exit again after the flap" 25 sees a 198.51.100.10
eventually "B2: A and C are direct again" 40 direct_to a c
eventually "B2: the lighthouse session is up" 20 lh_up a
info "meshd's rules are removed behind its back"
# (a refresh may run between the deletions, or right after them, and put them
# back: then again; and seen once is enough, a second look could be too late)
GONE=0
for attempt in 1 2 3 4 5; do
  nsx a ip -4 rule del priority 31901 2>/dev/null
  nsx a ip -4 rule del priority 31900 2>/dev/null
  nsx a ip -4 rule del priority 31899 2>/dev/null
  sees a 198.51.100.2 && { GONE=1; break; }
done
ok "with the rules gone, traffic leaves directly (as it must)" test "$GONE" = 1
eventually "within a few refresh intervals meshd put its rules back: the exit works again" 25 sees a 198.51.100.10
eventually "... all three of them (a refresh may have run between the deletions: the next one completes it)" 15 three_rules a
nsx a ip -4 route flush table $TABLE
eventually "...and the same after its table was flushed" 25 sees a 198.51.100.10
stop_a_service

# another VPN's more specific routes in main win over the exit route: said
for half in 0.0.0.0/1 128.0.0.0/1; do ip -n "$P-a" route add "$half" via 10.1.0.1 dev a-n1; done
eventually "another's two halves win over the exit: status says so" 25 status_has a '^warning: exit: NOT all IPv4'
ok "... and does not say the exit is ACTIVE" test -z "$(status_of a | grep '^exit: ACTIVE')"
for half in 0.0.0.0/1 128.0.0.0/1; do ip -n "$P-a" route del "$half" via 10.1.0.1 dev a-n1; done
eventually "... gone with them" 25 status_has a '^exit: ACTIVE'
# a route that leaves out the address meshd asks the kernel about
ip -n "$P-a" route add 100.128.0.0/16 via 10.1.0.1 dev a-n1
eventually "a route of the LAN to a public network is named" 25 status_has a '^warning: exit: these routes of this network go round .*100\.128\.0\.0/16 via 10\.1\.0\.1'
ok "... and status does not say \"all\"" test -z "$(status_of a | grep '^exit: ACTIVE (all')"
ip -n "$P-a" route del 100.128.0.0/16 via 10.1.0.1 dev a-n1
eventually "... gone with it" 25 status_has a '^exit: ACTIVE (all'
if [ "$HAVE_V6" = 1 ]; then
  ip -n "$P-a" -6 route add 2000::/3 via "$V6_NEAR" dev a-n1
  ok "IPv6: a route of 2000::/3 through the uplink does not get around the refusal" refused6
  ip -n "$P-a" -6 route del 2000::/3 via "$V6_NEAR" dev a-n1
fi

if [ "$HAVE_V6" = 1 ]; then
  info "IPv6 refusal: removed behind meshd's back, after a stop, after kill -9"
  GONE=0
  for attempt in 1 2 3 4 5; do
    nsx a ip -6 rule del priority 31902 2>/dev/null
    nsx a ip -6 rule del priority 31900 2>/dev/null
    ping6_a "$V6_FAR" >/dev/null 2>&1 && { GONE=1; break; }
  done
  ok "IPv6: with the rules removed, IPv6 goes out again" test "$GONE" = 1
  eventually "IPv6: meshd puts them back" 25 refused6
  stop_node a
  ok "IPv6: after a stop no rule is left ..." test "$(rules6 a)" = 0
  ok "IPv6: ... and the IPv6 internet is reachable" ping6_a "$V6_FAR"
  start_node a --exit-node c
  eventually "IPv6: exit again: refused again" 60 refused6
  kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
  ok "IPv6: after kill -9 the refusal stays (closed until the next start)" refused6
  start_node a
  eventually "IPv6: the next start, without an exit, removes it" 20 ping6_a "$V6_FAR"
  ok "IPv6: ... both rules" test "$(rules6 a)" = 0
  stop_node a
  sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
  start_node a --exit-node ghost
  eventually "IPv6: exit_strict without the exit node refuses IPv6 too" 60 refused6
  eventually "IPv6: ... and says so" 15 status_has a '^ipv6: refused (exit_strict)'
  stop_node a
  sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
  ok "IPv6: stopped: reachable again" ping6_a "$V6_FAR"
  # the rest of the run is about IPv4
  ip -n "$P-a" -6 addr flush dev a-n1 scope global
  start_node a --exit-node c
  # (the phases that follow expect it so, and one begins by stopping it: not
  # before it has started)
  eventually "IPv6: a has its exit again" 60 status_has a '^exit: ACTIVE'
fi

[ "${STOP_AFTER:-}" = 2 ] && { echo "stopping after phase 2 (STOP_AFTER=2)"; exit 0; }   # for development

# ---------------------------------------------------------------------------
# phase 2b: N1: strict reverse-path filtering on the exit client
# ---------------------------------------------------------------------------
info "phase 2b: N1: the exit under strict reverse-path filtering (rp_filter=1) on the client"
stop_node a
rp_set a 1
ok "setup: A's reverse-path filter is strict (all, default and the uplink)" bash -c "[ \$(ip netns exec $P-a cat /proc/sys/net/ipv4/conf/all/rp_filter) = 1 ] && [ \$(ip netns exec $P-a cat /proc/sys/net/ipv4/conf/a-n1/rp_filter) = 1 ]"
start_node a --exit-node c
eventually "N1: a is connected to the lighthouse (strict rp_filter, exit)" 30 lh_up a
eventually "N1: the exit is ACTIVE" 40 status_has a '^exit: ACTIVE'
eventually "N1: the web target sees C" 40 sees a 198.51.100.10
ok "N1: the connmark table and src_valid_mark=1 are in place" bash -c "ip netns exec $P-a nft list table ip meshd-mark-mesh0 >/dev/null && [ \$(ip netns exec $P-a cat /proc/sys/net/ipv4/conf/all/src_valid_mark) = 1 ]"
eventually "N1: A reaches B directly (peers stay direct)" 60 direct_to a b
eventually "N1: A reaches C directly" 60 direct_to a c
RPF0=$(rpf_drops a)
sleep 40   # longer than lighthouse_dead_after: a session that the filter starves would be gone
ok "N1: the lighthouse session is still up after 40 s (the replies are not dropped)" lh_up a
ok "N1: the exit still works" sees a 198.51.100.10
ok "N1: peers are still direct" is_path a b direct
RPF1=$(rpf_drops a)
ok "N1: the reverse-path filter dropped nothing in those 40 s ($RPF0 -> $RPF1)" test "$RPF0" = "$RPF1"
stop_node a

info "N1: exit_strict with an exit node that does not exist, rp_filter=1: the blackhole has to leave meshd's own packets alone"
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
start_node a --exit-node ghost
eventually "N1: strict, rp_filter=1: a is connected to the lighthouse" 30 lh_up a
eventually "N1: strict: meshd status says traffic is blocked" 30 status_has a '^exit: NOT ACTIVE (strict'
ok "N1: strict: the blackhole rule is in" blackhole_rule a
ok "N1: strict: the web target is unreachable" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/"
sleep 40
ok "N1: strict: the lighthouse session is still up after 40 s (a bare blackhole, connmark rules in place: no sink route needed)" lh_up a
stop_node a
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"

info "N1: no way to mark (no nft, no iptables) and rp_filter=1: the exit is refused, nothing half-way"
start_node_path "$IPONLY" a --exit-node c
eventually "N1: refused: a is connected to the lighthouse and stays so" 30 lh_up a
eventually "N1: refused: meshd status says why" 30 status_has a '^exit: NOT ACTIVE (refused'
eventually "N1: refused: the log says why" 10 log_new a "not installing the exit route"
ok "N1: refused: no suppress rules, no blackhole, no default route in meshd's table" bash -c "! ip netns exec $P-a ip -4 rule show | grep -Eq '^(31899|31900|31902):' && ! ip netns exec $P-a ip -4 route show table $TABLE | grep -q default"
ok "N1: refused: src_valid_mark is still 0" test "$(svm_of a)" = 0
ok "N1: refused: traffic goes out directly (not into the tunnel)" sees a 198.51.100.2
sleep 10
ok "N1: refused: the lighthouse session is up" lh_up a
stop_node a
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
start_node_path "$IPONLY" a --exit-node c
exits_with a 1 30; ok "N1: exit_strict that cannot be enforced: meshd refuses to start" test $? -eq 0
ok "N1: ... with a non-zero status ($EXIT_RC)" test "${EXIT_RC:-0}" -ne 0
ok "N1: ... saying why" log_new a "cannot start"
ok "N1: ... and leaving nothing behind" bash -c "! ip -n $P-a link show mesh0 >/dev/null 2>&1 && ! ip netns exec $P-a ip -4 rule show | grep -q fwmark"
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
rp_set a 2
rm -f "$WORK/run/a/state.corrupt"
[ "${STOP_AFTER:-}" = 2b ] && { echo "stopping after phase 2b (STOP_AFTER=2b)"; exit 0; }

# ---------------------------------------------------------------------------
# phase 2c: N3: the firewall is re-asserted
# ---------------------------------------------------------------------------
info "phase 2c: N3: meshd's firewall rules are put back when somebody removes them"
start_node a --exit-node c
eventually "a is connected (exit)" 30 lh_up a
eventually "the exit is active" 40 status_has a '^exit: ACTIVE'
start_a_service
ip -n "$P-inet" route add 10.77.0.0/24 via 198.51.100.10
eventually "control: C reaches A's mesh-only service" 20 curl_ok c "http://$A_IP:8081/"
nsx c nft delete table ip meshd-mesh0
ok "N3: setup: C's forwarding table is gone" bash -c "! ip netns exec $P-c nft list table ip meshd-mesh0"
eventually "N3: within the refresh interval C installed it again" 15 nft_table_present c
eventually "N3: meshd status on C counts it" 10 status_has c '^warning: the forwarding firewall was removed'
ok "N3: the log says so" log_new c "installed it again"
ok "N3: the WAN host still cannot reach A's mesh-only service" bash -c "! ip netns exec $P-inet curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
ok "N3: A still reaches the web target through C" sees a 198.51.100.10
ok "N3: A still reaches the LAN service through C" curl_ok a "http://$LAN_HOST:8082/"
nsx c nft flush table ip meshd-mesh0
eventually "N3: a flushed (not deleted) table is repaired too: its drop rule is back" 15 bash -c "ip netns exec $P-c nft list chain ip meshd-mesh0 forward | grep -q 'oifname \"mesh0\" counter'"
ok "N3: ... and the WAN host still cannot get in" bash -c "! ip netns exec $P-inet curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
# the client's connmark table
nsx a nft delete table ip meshd-mark-mesh0
eventually "N3: A's connmark table is installed again" 15 mark_table_present a
eventually "N3: A's status counts it" 10 status_has a "^warning: meshd's connmark rules were removed"
ok "N3: A's lighthouse session is fine" lh_up a
ok "N3: the exit still works" sees a 198.51.100.10
ip -n "$P-inet" route del 10.77.0.0/24 via 198.51.100.10
stop_a_service
[ "${STOP_AFTER:-}" = 2c ] && { echo "stopping after phase 2c (STOP_AFTER=2c)"; exit 0; }

# ---------------------------------------------------------------------------
# phase 2d: N5: foreign rules and two instances
# ---------------------------------------------------------------------------
info "phase 2d: N5: another rule at meshd's priority, and two instances on one host"
stop_node a
nsx a ip -4 rule add priority 31900 from 10.99.0.0/16 lookup main
start_node a --exit-node c
exits_with a 1 30; ok "N5: a foreign rule at meshd's priority: meshd refuses to start" test $? -eq 0
ok "N5: ... naming the priority and rule_priority" bash -c "tail -n +$((${LOGMARK[a]} + 1)) $LOG/a.log | grep 'already used' | grep -q 31900 && tail -n +$((${LOGMARK[a]} + 1)) $LOG/a.log | grep -q rule_priority"
ok "N5: ... and naming what a second instance needs" log_new a "runtime_dir"
ok "N5: it left no interface behind" no_link a mesh0
ok "N5: the foreign rule is untouched" bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^31900:.*from 10.99.0.0/16 lookup main'"
nsx a ip -4 rule del priority 31900 from 10.99.0.0/16 lookup main
nsx a ip -4 rule add priority 31898 from 10.98.0.0/16 lookup 77
nsx a ip -4 rule add priority 31903 from 10.97.0.0/16 lookup 78
nsx a ip -4 rule add priority 31905 not fwmark 0x1 lookup $TABLE
foreign_rules() { # ns: the three foreign rules are all still there
  rule_text "$1" | grep -q '^31898:.*from 10.98.0.0/16 lookup 77' \
    && rule_text "$1" | grep -q '^31903:.*from 10.97.0.0/16 lookup 78' \
    && rule_text "$1" | grep -q '^31905:.*not.*fwmark 0x1 lookup 51900'
}
start_node a --exit-node c
eventually "N5: rules next to meshd's, and one for the same table with another mark, are no problem" 30 lh_up a
eventually "N5: the exit is active" 40 status_has a '^exit: ACTIVE'
ok "N5: all three foreign rules survive the start" foreign_rules a
ok "N5: ... and meshd has its own rules beside them" three_rules a
sleep 12
ok "N5: ... and two refreshes" foreign_rules a
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
sleep 1
ok "N5: after kill -9 the foreign rules are there" foreign_rules a
start_node a
eventually "N5: the restart removes the stale rules of the dead run" 20 log_new a "removed stale policy rules"
eventually "N5: a is connected" 30 lh_up a
ok "N5: only meshd's own rules were removed: the foreign ones are still there" foreign_rules a
ok "N5: ... and with no exit the suppress rules are not there, only the table rule" only_table_rule a
kill -TERM "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
ok "N5: after a clean stop the foreign rules are still there" foreign_rules a
nsx a ip -4 rule del priority 31898 from 10.98.0.0/16 lookup 77
nsx a ip -4 rule del priority 31903 from 10.97.0.0/16 lookup 78
nsx a ip -4 rule del priority 31905 not fwmark 0x1 lookup $TABLE
ok "N5: with the foreign rules gone, the rules are as before the test" rules_unchanged a

info "N5: a second enrolled instance on A's host (own interface, table, mark, priority, runtime dir)"
ip netns exec "$P-a" "$MESHD" join "$JOIN" --name a2 --dir "$WORK/nodes/a2" --poll-ms 500 >"$LOG/join-a2.log" 2>&1 &
JOIN_A2=$!
eventually "request from a2 is pending" 20 has_pending a2
code=$(pending_code a2)
"$MESHD" approve a2 --code "$code" --routes 172.31.7.0/24 --dir "$WORK/lh" >"$LOG/approve-a2.log" 2>&1
ok "approve a2 succeeded" test $? -eq 0
wait "$JOIN_A2"; ok "join of a2 completed" test $? -eq 0
mkdir -p "$WORK/run/a2"
A2_CFG=$WORK/nodes/a2/config.toml
sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/a2\"|; s|^refresh_secs = .*|refresh_secs = 5|; s|^interface = .*|interface = \"mesh1\"|; s|^route_table = .*|route_table = 51901|; s|^fwmark = .*|fwmark = 51901|; s|^rule_priority = .*|rule_priority = 200|" "$A2_CFG"
ok "a2's config has its own interface, table, mark and priority" bash -c "grep -q '^interface = \"mesh1\"' $A2_CFG && grep -q '^route_table = 51901' $A2_CFG && grep -q '^fwmark = 51901' $A2_CFG && grep -q '^rule_priority = 200' $A2_CFG"
NS[a2]=a
start_node a
start_node a2
eventually "a is connected" 30 lh_up a
eventually "a2 is connected" 30 lh_up a2
eventually "both instances have their rules: a's table rule at 31901 and a2's at 201" 30 bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^31901:.*fwmark 0xcabc lookup 51900\$' && ip netns exec $P-a ip -4 rule show | grep -q '^201:.*fwmark 0xcabd lookup 51901\$'"
ok "N5: a2 (a router) has its own forwarding table, named after its interface" nsx a nft list table ip meshd-mesh1
sleep 12
RULES_A=$(rule_text a | grep -c fwmark)
ok "N5: after two refreshes both instances still have exactly their rules ($RULES_A fwmark rules)" test "$RULES_A" = 4
ok "N5: a's routes are in table 51900 and a2's in 51901" bash -c "ip netns exec $P-a ip -4 route show table 51900 | grep -q 'dev mesh0' && ip netns exec $P-a ip -4 route show table 51901 | grep -q 'dev mesh1'"
ok "N5: a still pings C" has_ping a "$C_IP"
ip netns exec "$P-a" "$MESHD" up --dir "$WORK/nodes/a2" >"$LOG/a2-second.log" 2>&1
ok "N5: a third meshd with a2's runtime directory is refused" test $? -ne 0
ok "N5: ... and it says so" grep -q "already running" "$LOG/a2-second.log"
ok "N5: ... and a2 did not notice" lh_up a2
kill -TERM "${PID[a2]}"
exits_with a2 0 30; ok "a2 exits cleanly on SIGTERM" test "${EXIT_RC:-1}" -eq 0
ok "N5: stopping a2 left a's rule and routes alone" bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^31901:.*fwmark 0xcabc lookup 51900\$' && ip netns exec $P-a ip -4 route show table 51900 | grep -q 'dev mesh0'"
ok "N5: ... and removed a2's own: no rule at 201, no mesh1, no meshd-mesh1 table" bash -c "! ip netns exec $P-a ip -4 rule show | grep -q '^201:' && ! ip -n $P-a link show mesh1 >/dev/null 2>&1 && ! ip netns exec $P-a nft list table ip meshd-mesh1 >/dev/null 2>&1"
ok "N5: a is still connected" lh_up a
start_node a2
eventually "a2 is connected again" 30 lh_up a2
kill -KILL "${PID[a2]}"; wait "${PID[a2]}" 2>/dev/null; unset 'PID[a2]'
sleep 1
ok "N5: a2 died hard: its rule is still there" bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^201:'"
start_node a2
eventually "N5: a2's restart finds and removes its stale rule" 20 log_new a2 "removed stale policy rules"
eventually "N5: a2 is connected" 30 lh_up a2
ok "N5: a's rules and session were not touched by a2's cleanup" bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^31901:.*fwmark 0xcabc' "
ok "N5: a is still connected" lh_up a
kill -TERM "${PID[a2]}"; wait "${PID[a2]}" 2>/dev/null; unset 'PID[a2]'
stop_node a
start_node a
eventually "a is connected again (plain)" 30 lh_up a
[ "${STOP_AFTER:-}" = 2d ] && { echo "stopping after phase 2d (STOP_AFTER=2d)"; exit 0; }

# ---------------------------------------------------------------------------
# phase 3: the exit node is unavailable
# ---------------------------------------------------------------------------
info "phase 3: exit node unavailable (fail open, then exit_strict)"
stop_node a
stop_node c
# C is enrolled but offline: its name resolves, so the exit route is in, and
# what A sends has nowhere to go. That is fail-closed, never a leak.
start_node a --exit-node c
eventually "a is connected to the lighthouse (exit node c is offline)" 30 lh_up a
ok "an exit node that is enrolled but offline: traffic is not leaked to the direct path" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/ | grep -q 198.51.100.2"
start_node c
eventually "c is connected again" 30 lh_up c
eventually "when C comes online the exit works, and the target sees C" 60 sees a 198.51.100.10
stop_node a

# an exit node that cannot be resolved at all (no such node): fail open, loudly
start_node a --exit-node ghost
eventually "a is connected to the lighthouse (exit node 'ghost' does not exist)" 30 lh_up a
eventually "S8: meshd status says the exit is NOT ACTIVE, traffic going out directly" 30 status_has a '^exit: NOT ACTIVE (traffic is going out directly)'
eventually "S8: meshd logged it" 10 log_new a "EXIT NODE NOT ACTIVE"
ok "S8: fail open: A still reaches the web target, directly (NAT1's address)" sees a 198.51.100.2
ok "S8: there is no default route in meshd's table" bash -c "! ip netns exec $P-a ip -4 route show table $TABLE | grep -q '^default'"
ok "S8: and no suppress rule" bash -c "! ip netns exec $P-a ip -4 rule show | grep -Eq '^(31899|31900):'"
ok "S8: and no connmark table, src_valid_mark back at 0" bash -c "! ip netns exec $P-a nft list table ip meshd-mark-mesh0 && [ \"\$(ip netns exec $P-a cat /proc/sys/net/ipv4/conf/all/src_valid_mark)\" = 0 ]"
stop_node a

# exit_strict: the same, but closed
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
grep -q '^exit_strict = true' "$WORK/nodes/a/config.toml" || fail "config.toml has exit_strict"
start_node a --exit-node ghost
eventually "a is connected to the lighthouse (strict, no exit node)" 30 lh_up a
eventually "S8: strict: meshd status says traffic is blocked" 30 status_has a '^exit: NOT ACTIVE (strict'
ok "S8: strict: the blackhole is a rule (priority 31902, behind the table's), not a route in the table" blackhole_rule a
ok "S8: strict: ... and the table holds no default or blackhole route (a blackhole route would swallow the LAN: the kernel does not suppress it)" bash -c "! ip netns exec $P-a ip -4 route show table $TABLE | grep -Eq '^(default|blackhole)'"
ok "S8: strict: the web target is unreachable (blocked, not leaked)" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/"
ok "S8: strict: the lighthouse session still works (meshd's own packets are marked)" lh_up a
ok "S8: strict: the uplink's own subnet is still reachable (main's connected route wins)" has_ping a 10.1.0.1
# (the rule for the known computers looks into the same table, but the refusal
# is a rule of its own behind the others: it must stay so)
ip -n "$P-a" addr add 10.77.0.249/29 dev a-n1
ip -n "$P-nat1" addr add 10.77.0.250/29 dev n1-a
eventually "S8: strict: ... and so is an address of the uplink's subnet inside the mesh range that is no member's" 20 has_ping a 10.77.0.250
ip -n "$P-a" addr del 10.77.0.249/29 dev a-n1
ip -n "$P-nat1" addr del 10.77.0.250/29 dev n1-a
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
sleep 1
ok "S8: strict: after kill -9 the blackhole rule is still there (fails closed, not open)" blackhole_rule a
ok "S8: strict: after kill -9 the web target is still unreachable" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/"
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
start_node a
eventually "a is connected after the restart (not strict)" 30 lh_up a
eventually "the next start removed the stale blackhole and rules" 20 log_new a "removed stale policy rules"
ok "after the restart the web target is reachable again, directly" sees a 198.51.100.2
stop_node a

# strict with a real exit node
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
start_node a --exit-node c
eventually "a is connected (strict, real exit node)" 30 lh_up a
eventually "S8: strict: the exit is ACTIVE with a real exit node" 40 status_has a '^exit: ACTIVE'
eventually "S8: strict: the web target sees C" 30 sees a 198.51.100.10
stop_node a
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
start_node a --exit-node c
eventually "a is connected again" 30 lh_up a
eventually "the exit is active again" 60 status_has a '^exit: ACTIVE'

[ "${STOP_AFTER:-}" = 3 ] && { echo "stopping after phase 3 (STOP_AFTER=3)"; exit 0; }   # for development

# ---------------------------------------------------------------------------
# phase 3b: N2: the lighthouse is a name, the resolver is out on the WAN
# ---------------------------------------------------------------------------
info "phase 3b: N2: lighthouse by name, exit_strict, and a resolver that is only reachable off the LAN"
stop_node a
ip -n "$P-inet" addr add "$DNS_IP/32" dev lo
ip netns exec "$P-inet" python3 "$HERE/dns.py" "$DNS_IP" "$LH_IP" >"$LOG/dns.log" 2>&1 &
DNS_PID=$!
EXTRA_PIDS+=($DNS_PID)
mkdir -p /etc/netns/$P-a
echo "nameserver $DNS_IP" >/etc/netns/$P-a/resolv.conf
eventually "setup: A resolves $LH_NAME through the WAN resolver" 10 bash -c "[ \"\$(ip netns exec $P-a getent hosts $LH_NAME | awk '{print \$1}')\" = $LH_IP ]"
sed -i "s|^lighthouse = .*|lighthouse = \"$LH_NAME:51820\"|" "$WORK/nodes/a/config.toml"
grep -q "^lighthouse = \"$LH_NAME:51820\"" "$WORK/nodes/a/config.toml" || fail "config.toml has the lighthouse name"
rm -f "$WORK/nodes/a/lighthouse.addr"
LHADDR=$WORK/nodes/a/lighthouse.addr

start_node a
eventually "N2: control: no exit: a connects to the lighthouse by name" 30 lh_up a
ok "N2: the resolver was asked" grep -q query "$LOG/dns.log"
ok "N2: the resolved address is kept in the node directory (mode 644, names the setting and the address)" bash -c "[ \"\$(stat -c %a $LHADDR)\" = 644 ] && [ \"\$(sed -n 1p $LHADDR)\" = $LH_NAME:51820 ] && [ \"\$(sed -n 2p $LHADDR)\" = $LH_IP:51820 ]"
stop_node a

start_node a --exit-node c
eventually "N2: control: non-strict exit: a connects" 30 lh_up a
eventually "N2: control: the exit is active" 40 status_has a '^exit: ACTIVE'
stop_node a

# the reviewer's scenario: strict, a name, a resolver off the LAN, nothing cached
rm -f "$LHADDR"
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"
start_node a --exit-node c
eventually "N2: strict + lighthouse name + off-LAN resolver: a connects (the name was resolved before the routes went in)" 40 lh_up a
eventually "N2: ... and the exit is active" 40 status_has a '^exit: ACTIVE'
eventually "N2: ... and the web target sees C" 30 sees a 198.51.100.10
ok "N2: the log shows the lookup came first" log_new a "lighthouse $LH_NAME:51820 is $LH_IP:51820"
ok "N2: the address was saved" test "$(sed -n 2p "$LHADDR")" = "$LH_IP:51820"
stop_node a

# the resolver is gone altogether: the last known address is used
kill "$DNS_PID" 2>/dev/null; wait "$DNS_PID" 2>/dev/null
start_node a --exit-node c
eventually "N2: strict, resolver dead: a connects with the address it had last time" 40 lh_up a
ok "N2: ... and says so" log_new a "using the address it had last time"
eventually "N2: ... the exit is active" 40 status_has a '^exit: ACTIVE'

# after a kill, with a resolver that does not answer: the start waits for it,
# and nothing may leave meanwhile
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
nsx inet nft add table ip mute
nsx inet nft add chain ip mute i '{ type filter hook input priority 0; policy accept; }'
nsx inet nft add rule ip mute i udp dport 53 drop
# (what happens to the rules during the start, whenever it happens)
ip netns exec "$P-a" ip monitor rule >"$WORK/rules.monitor" 2>&1 &
MONITOR=$!
EXTRA_PIDS+=($MONITOR)
sleep 0.5
start_node a --exit-node c
LEAKED=0
for _ in $(seq 1 30); do
  # (NAT1's address: out directly; C's is the exit, which may be up by then)
  [ "$(nsx a curl -s --max-time 0.2 "http://$WEB_IP:$WEB_PORT/")" = 198.51.100.2 ] && LEAKED=1
  sleep 0.1
done
ok "N2: strict, restart after kill -9 with a mute resolver: nothing got out during the start" test "$LEAKED" = 0
kill "$MONITOR" 2>/dev/null; wait "$MONITOR" 2>/dev/null
ok "N2: ... the monitor saw the start" grep -q '^Deleted.*lookup 51900' "$WORK/rules.monitor"
ok "N2: ... and the blackhole rule was never taken out" bash -c "! grep -q '^Deleted.*blackhole' $WORK/rules.monitor"
eventually "N2: ... and a connects" 40 lh_up a
eventually "N2: ... with the exit active" 40 status_has a '^exit: ACTIVE'
nsx inet nft delete table ip mute

# both sessions lost with the exit routes in (and no resolver): the node must come back
nsx nat1 nft add table ip blockA
nsx nat1 nft add chain ip blockA f '{ type filter hook forward priority -50; policy accept; }'
nsx nat1 nft add rule ip blockA f iifname n1-a drop
nsx nat1 nft add rule ip blockA f oifname n1-a drop
eventually "N2: with the network cut the lighthouse session is lost (the exit node is lost too)" 100 bash -c "! grep -q '^lighthouse: .* up' $WORK/run/a/status"
ok "N2: the exit routes are still in (fail closed): the web target is unreachable" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/"
ok "N2: the blackhole rule is still in" blackhole_rule a
sleep 30   # the exit node's session is gone too by now (peer_dead_after)
nsx nat1 nft delete table ip blockA
eventually "N2: the network is back: the lighthouse session is re-established with no resolver and no exit" 90 lh_up a
eventually "N2: ... and so is the exit" 90 status_has a '^exit: ACTIVE'
eventually "N2: ... and the web target sees C" 40 sees a 198.51.100.10
stop_node a

# not strict, after a kill, with a resolver that does not answer: the lookup
# takes 5 s, and the killed run's table stays in until it is over
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
start_node a
eventually "N2: not strict, resolver dead: a connects" 40 lh_up a
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
nsx inet nft add table ip mute
nsx inet nft add chain ip mute i '{ type filter hook input priority 0; policy accept; }'
nsx inet nft add rule ip mute i udp dport 53 drop
start_node a
sleep 2
ok "N2: ... after kill -9 the table is still in while the name is looked up" guard_in
eventually "N2: ... and a connects" 40 lh_up a
nsx inet nft delete table ip mute
stop_node a
sed -i 's|^exit_strict = .*|exit_strict = true|' "$WORK/nodes/a/config.toml"

# A17: the exit node is dead and the lighthouse has a new address. The system's
# lookup goes into the dead tunnel; meshd asks the name server by itself. (The
# new address is one the lighthouse's host answers on by rewriting it, and the
# old one is cut off.) Under rp_filter=1, where the replies need the marks too.
info "phase 3b: A17: a dead exit and a lighthouse that has moved"
LH_NEW=203.0.113.54
ip -n "$P-inet" addr add "$LH_NEW/32" dev lo
ip netns exec "$P-inet" python3 "$HERE/dns.py" "$DNS_IP" "$LH_IP" >>"$LOG/dns.log" 2>&1 &
DNS_PID=$!
EXTRA_PIDS+=($DNS_PID)
rp_set a 1
start_node a --exit-node c
eventually "A17: a is connected and the exit is active" 40 status_has a '^exit: ACTIVE'
stop_node c
kill "$DNS_PID" 2>/dev/null; wait "$DNS_PID" 2>/dev/null
ip netns exec "$P-inet" python3 "$HERE/dns.py" "$DNS_IP" "$LH_NEW" >>"$LOG/dns.log" 2>&1 &
DNS_PID=$!
EXTRA_PIDS+=($DNS_PID)
nsx inet nft -f - <<NFT
table ip moved {
  chain old { type filter hook prerouting priority -300; ip daddr $LH_IP udp dport 51820 drop; ip daddr $LH_IP tcp dport 443 drop; }
  chain new { type nat hook prerouting priority -100; ip daddr $LH_NEW udp dport 51820 dnat to $LH_IP; }
  chain replies { type filter hook output priority 0; ip saddr $LH_IP udp sport 51820 ct status dnat accept; ip saddr $LH_IP udp sport 51820 drop; }
}
NFT
eventually "A17: the lighthouse is lost" 60 bash -c "! grep -q '^lighthouse: .* up' $WORK/run/a/status"
eventually "A17: meshd asks the name server itself and finds the lighthouse at its new address" 150 status_has a "^lighthouse: $LH_NEW:51820 up"
ok "A17: ... and says so" log_new a "asking $DNS_IP outside the tunnel"
ok "A17: the exit is still chosen: nothing goes out directly" bash -c "! ip netns exec $P-a curl -s --max-time 4 http://$WEB_IP:$WEB_PORT/"
# killed with the lookup in use: the next start and stop leave nothing
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null
start_node a --exit-node c
eventually "A17: started again after a kill (the lookup again), a is connected" 150 status_has a "^lighthouse: $LH_NEW:51820 up"
stop_node a
nsx inet nft delete table ip moved
kill "$DNS_PID" 2>/dev/null; wait "$DNS_PID" 2>/dev/null
ip -n "$P-inet" addr del "$LH_NEW/32" dev lo
rp_set a 0
start_node c

# A28: one slow run of a tool must not spoil those after it
info "phase 3b: A28: the exit node on a slow machine"
eventually "A28: c is up before it is stopped" 30 lh_up c
stop_node c
rm -f "$WORK/warm"
start_node_path "$SLOWBIN:$PATH" c
eventually "A28: the exit node comes up on a slow machine" 90 lh_up c
ok "A28: ... with its NAT" nsx c nft list table ip meshd-mesh0
ok "A28: ... and no tool was killed" bash -c "! tail -n +$((${LOGMARK[c]} + 1)) $LOG/c.log | grep -q 'and was killed'"
stop_node c
start_node c

# A25: a closed terminal (SIGHUP) stops meshd like SIGTERM; under nohup not
info "phase 3b: A25: SIGHUP"
sed -i "s|^lighthouse = .*|lighthouse = \"$LH_IP:51820\"|" "$WORK/nodes/a/config.toml"
SIGENV=--default-signal=HUP start_node a --exit-node c
eventually "A25: the exit is active" 40 status_has a '^exit: ACTIVE'
SIG=HUP stop_node a
ok "A25: ... and two SIGHUP do not cut the clean-up short" bash -c "! tail -n +$((${LOGMARK[a]} + 1)) $LOG/a.log | grep -q 'second signal'"
SIGENV=--ignore-signal=HUP start_node a --exit-node c
eventually "A25: (nohup) a is connected" 30 lh_up a
kill -HUP "${PID[a]}"
sleep 3
ok "A25: with SIGHUP ignored at the start it goes on" bash -c "kill -0 ${PID[a]} && grep -q '^lighthouse: .* up' $WORK/run/a/status"
stop_node a
sed -i 's|^exit_strict = .*|exit_strict = false|' "$WORK/nodes/a/config.toml"
sed -i "s|^lighthouse = .*|lighthouse = \"$LH_IP:51820\"|" "$WORK/nodes/a/config.toml"
start_node a --exit-node c
eventually "a is connected again (by address)" 30 lh_up a
eventually "the exit is active again" 60 status_has a '^exit: ACTIVE'
[ "${STOP_AFTER:-}" = 3b ] && { echo "stopping after phase 3b (STOP_AFTER=3b)"; exit 0; }

# ---------------------------------------------------------------------------
# phase 4: the iptables fallback when nft is not available
# ---------------------------------------------------------------------------
if [ "$HAVE_IPT" = 1 ]; then
  info "phase 4: iptables fallback on C (nft hidden from PATH)"
  stop_node a
  stop_node c
  ok "after stopping C no nft table 'ip meshd-mesh0' remains" bash -c "! ip netns exec $P-c nft list table ip meshd-mesh0"
  start_node_without_nft c
  eventually "c is connected to the lighthouse (no nft)" 30 lh_up c
  eventually "C tagged its iptables rules with the comment meshd" 20 ipt_tagged c
  ok "C did not create an nft table" bash -c "! ip netns exec $P-c nft list table ip meshd-mesh0"
  ok "the FORWARD rules are at the top: accept from mesh0, accept replies, drop the rest into mesh0" bash -c "ip netns exec $P-c iptables -S FORWARD | sed -n '2,4p' | tr '\n' '|' | grep -q -- '-i mesh0 .*ACCEPT|.*-o mesh0 .*ESTABLISHED.*ACCEPT|.*-o mesh0 .*DROP|'"
  start_node a --exit-node c
  eventually "a is connected to the lighthouse (after C restarted)" 30 lh_up a
  eventually "exit through the iptables-masqueraded C: the target sees C" 60 sees a 198.51.100.10
  eventually "subnet route through the iptables-masqueraded C" 30 has_ping a "$LAN_HOST"
  start_a_service
  ip -n "$P-inet" route add 10.77.0.0/24 via 198.51.100.10
  ip -n "$P-lan" route add 10.77.0.0/24 via 192.168.50.1
  eventually "control (iptables): C reaches A's mesh-only service" 20 curl_ok c "http://$A_IP:8081/"
  ok "B1 (iptables): a host on C's WAN cannot reach A's mesh-only service" bash -c "! ip netns exec $P-inet curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
  ok "B1 (iptables): a host on C's LAN cannot reach it" bash -c "! ip netns exec $P-lan curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
  ok "B1 (iptables): the DROP rule counted them" bash -c "ip netns exec $P-c iptables -nvxL FORWARD | awk '/DROP/ && /meshd/ { n += \$1 } END { exit !(n > 0) }'"
  ok "B1 (iptables): A still reaches the web target through C" sees a 198.51.100.10
  info "N3 (iptables): C's rules are flushed behind its back"
  nsx c iptables -F FORWARD
  nsx c iptables -t nat -F POSTROUTING
  ok "N3 (iptables): setup: the tagged rules are gone" bash -c "! ip netns exec $P-c iptables -S FORWARD | grep -q meshd"
  eventually "N3 (iptables): within the refresh interval they are back" 15 ipt_tagged c
  ok "N3 (iptables): ... at the top of FORWARD, in order" bash -c "ip netns exec $P-c iptables -S FORWARD | sed -n '2,4p' | tr '\n' '|' | grep -q -- '-i mesh0 .*ACCEPT|.*-o mesh0 .*ESTABLISHED.*ACCEPT|.*-o mesh0 .*DROP|'"
  eventually "N3 (iptables): meshd status counts it" 10 status_has c '^warning: the forwarding firewall was removed'
  ok "N3 (iptables): the WAN host still cannot reach A's mesh-only service" bash -c "! ip netns exec $P-inet curl -s --max-time 4 -o /dev/null http://$A_IP:8081/"
  ok "N3 (iptables): A still reaches the web target through C" sees a 198.51.100.10
  ip -n "$P-inet" route del 10.77.0.0/24 via 198.51.100.10
  ip -n "$P-lan" route del 10.77.0.0/24 via 192.168.50.1
  stop_a_service
  stop_node a
  stop_node c
  ok "after stopping C no iptables rule tagged meshd remains (any table)" bash -c "! (ip netns exec $P-c iptables -S; ip netns exec $P-c iptables -t nat -S; ip netns exec $P-c iptables -t mangle -S) 2>/dev/null | grep -Eq -- '--comment \"?meshd'"
  info "phase 4b: N1 with iptables on the client (connmark through iptables, rp_filter=1)"
  start_node c
  eventually "c is connected" 30 lh_up c
  rp_set a 1
  start_node_without_nft a --exit-node c
  eventually "N1 (iptables): a is connected under strict rp_filter" 30 lh_up a
  eventually "N1 (iptables): the exit is active" 40 status_has a '^exit: ACTIVE'
  eventually "N1 (iptables): the web target sees C" 30 sees a 198.51.100.10
  ok "N1 (iptables): the connmark rules are iptables rules, tagged meshd:mesh0, in the mangle table" ipt_marks_tagged a
  ok "N1 (iptables): no nft table was made, src_valid_mark is 1" bash -c "! ip netns exec $P-a nft list table ip meshd-mark-mesh0 && [ \"\$(ip netns exec $P-a cat /proc/sys/net/ipv4/conf/all/src_valid_mark)\" = 1 ]"
  nsx a iptables -t mangle -F
  ok "N3 (iptables): setup: the connmark rules are flushed" bash -c "! ip netns exec $P-a iptables -t mangle -S | grep -q meshd"
  eventually "N3 (iptables): they are back within the refresh interval" 15 ipt_marks_tagged a
  eventually "N3 (iptables): A's status counts it" 10 status_has a "^warning: meshd's connmark rules were removed"
  ok "N1 (iptables): ... the lighthouse" lh_up a
  ok "N1 (iptables): ... the exit" sees a 198.51.100.10
  stop_node a
  stop_node c
  ok "N13: after stopping, no iptables rule tagged meshd is left in any table (filter, nat, mangle)" bash -c "! (ip netns exec $P-a iptables -S; ip netns exec $P-a iptables -t nat -S; ip netns exec $P-a iptables -t mangle -S; ip netns exec $P-c iptables -S; ip netns exec $P-c iptables -t nat -S; ip netns exec $P-c iptables -t mangle -S) 2>/dev/null | grep -Eq -- '--comment \"?meshd'"
  rp_set a 2
  start_node c
  start_node a
  eventually "c is connected again" 30 lh_up c
  eventually "a is connected again" 30 lh_up a
else
  echo "SKIP: phase 4 (iptables is not installed)"
  stop_node a
  start_node a
fi

# ---------------------------------------------------------------------------
# phase 5: relay only, and a NAT that cannot be punched
# ---------------------------------------------------------------------------
info "phase 5: relay_only"
stop_node a
stop_node b
start_node a --relay-only
start_node b --relay-only
eventually "a is connected (relay only)" 30 lh_up a
eventually "b is connected (relay only)" 30 lh_up b
eventually "relay_only: A pings B" 60 has_ping a "$B_IP"
eventually "relay_only: meshd status on A shows B relayed" 40 is_path a b relayed
sleep 12
ok "relay_only: B is still relayed (never direct) after the direct window" is_path a b relayed
ok "relay_only: A still pings B" has_ping a "$B_IP"

# b advertises a range that holds the lighthouse. A relayed peer's route that
# covers it would send the datagrams to the lighthouse into the tunnel, where
# each is wrapped into a longer one for the same place, without end.
SLOWIP=$WORK/slow-ip-bin
mkdir -p "$SLOWIP"
printf '#!/bin/sh\nsleep 0.3\nexec %s "$@"\n' "$REAL_IP" >"$SLOWIP/ip"
chmod +x "$SLOWIP/ip"
stop_node a
ip netns exec "$P-a" ip monitor route >"$WORK/routes.monitor" 2>&1 &
MONITOR=$!
sleep 1
start_node_path "$SLOWIP:$PATH" a --relay-only
eventually "a with a slow \`ip\` is connected (relay only)" 60 lh_up a
eventually "and pings B" 60 has_ping a "$B_IP"
eventually "and has refused b's route" 10 log_new a "not installing the route 203.0.113.0/28"
sleep 3
ok "the route that holds the lighthouse was not in for a moment" \
  bash -c "! grep -q '203\.0\.113\.0/28 dev mesh0' $WORK/routes.monitor"
kill "$MONITOR" 2>/dev/null
wait "$MONITOR" 2>/dev/null

# ... and when something else puts such a route in
sent_into_tunnel() { nsx a cat /sys/class/net/mesh0/statistics/tx_packets; }
before=$(sent_into_tunnel)
ok "a route to the lighthouse through mesh0 is put in by hand" ip -n "$P-a" route add 203.0.113.0/28 dev mesh0
sleep 6
count=$(($(sent_into_tunnel) - before))
ok "meshd's own packets do not go round: $count packets into mesh0 in 6 s (at most 500)" test "$count" -le 500
eventually "meshd status says where the route leads them" 10 status_has a "leads meshd's own packets to 203.0.113.1 into the tunnel"
ip -n "$P-a" route del 203.0.113.0/28 dev mesh0 2>/dev/null
eventually "with the route gone A pings B again" 90 has_ping a "$B_IP"

info "phase 5b: B behind a NAT that picks random ports (hole punching cannot work)"
stop_node a
stop_node b
nsx nat2 nft flush table ip nat
nsx nat2 nft add rule ip nat postrouting oifname n2-i masquerade fully-random
ok "NAT2 forgets its old connections" nsx nat2 conntrack -F
start_node a
start_node b
eventually "a is connected (hard NAT)" 30 lh_up a
eventually "b is connected (hard NAT)" 30 lh_up b
eventually "hard NAT: A pings B anyway (automatic relay fallback)" 60 has_ping a "$B_IP"
eventually "hard NAT: meshd status on A shows B relayed" 40 is_path a b relayed
sleep 20
ok "hard NAT: B is still relayed after 20 s (no punch was possible)" is_path a b relayed
ok "hard NAT: and the path keeps working" has_ping b "$A_IP"
stop_node a
stop_node b
nsx nat2 nft flush table ip nat
nsx nat2 nft add rule ip nat postrouting oifname n2-i masquerade
ok "NAT2 forgets its old connections" nsx nat2 conntrack -F
start_node a
start_node b
eventually "a is connected again" 30 lh_up a
eventually "b is connected again" 30 lh_up b
eventually "with the normal NAT back, A and B are direct again" 60 direct_to a b

# ---------------------------------------------------------------------------
# the wire looked like noise throughout: judge everything the lighthouse's port
# carried since before enrollment (enrollment, handshakes, REGISTERs, PINGs,
# relayed traffic, restarts) in phases 1 to 5b, none of which pads DATA
# ---------------------------------------------------------------------------
info "the captured lighthouse traffic (phases 1 to 5b, no padding)"
kill -TERM "$LH_TCPDUMP" 2>/dev/null; wait "$LH_TCPDUMP" 2>/dev/null
eventually "at least 200 meshd datagrams were captured at the lighthouse (enrollment, handshakes, pings)" 90 python3 "$PCHECK" "$LH_PCAP" 51820 count 200
# No length may be more than 5% of the datagrams: the keepalives (relayed ones
# included: the sender pads the packet it relays by class, so the lighthouse's
# leg to the destination is not a fixed size either) and the REGISTERs all
# have lengths of their own, and the tests' pings (see ping_from) vary in size.
# The unit and integration tests hold keepalives to the same 5%. What is left
# of this capture's most common length is the test's own traffic, not a product
# pattern: the relayed 52-byte TCP ACKs of its transfers (156 bytes on the wire
# on both legs, 3.4% of 2400 datagrams) and the relayed 60-byte SYNs (164
# bytes, 1.7%). Relayed handshakes cannot stand out, they are uniform over 256
# lengths. It is unpadded relayed DATA, as expected with padding off (phase 5c
# is the padded run). More TCP in phases 1 to 5b raises that peak: the headroom
# under 5% is about 1.5 points. This capture ends before phase 5c, so the
# crash, revocation and CRL phases after it are not judged for length.
# The number first: a run has 3,000 to 5,000 datagrams. Many times that is
# something sending without end.
LH_COUNT=$(tcpdump -nn -r "$LH_PCAP" 2>/dev/null | wc -l)
echo "  the capture holds $LH_COUNT datagrams"
ok "the capture holds at most 20000 datagrams (nothing sends without end)" test "$LH_COUNT" -le 20000
# Show why, if it fails (no pipefail: the status of the check itself is below).
python3 "$PCHECK" "$LH_PCAP" 51820 random 0.05 2>&1 | sed 's/^/  pcap_check: /'
ok "the captured datagrams look random: nonce, masked header and tag bytes all vary, and no length is more than 5%" python3 "$PCHECK" "$LH_PCAP" 51820 random 0.05

# ---------------------------------------------------------------------------
# phase 5c: the lighthouse pads what it relays (--pad-data 256), relay only
# ---------------------------------------------------------------------------
# The lighthouse is restarted with --pad-data 256 and the nodes have no
# pad_data of their own, so the mesh-wide default reaches them. Once the
# relayed path is up, a capture of the lighthouse's port covers pings of several
# sizes and TCP transfers in both directions through the relay; the handshakes
# are over by then, so every datagram in it carries DATA, and each of them has
# to be a multiple of 256, to and from the lighthouse. (The mesh interface of
# both ends is set to an MTU of 1160 first: with the default 1300 a full-size
# TCP segment is a 1404-byte datagram, which is above the last multiple of 256
# that fits (1280) and is sent as 1472, by design.)
info "phase 5c: relay_only, the lighthouse pads with --pad-data 256"
restart_lighthouse() { # [lighthouse run arguments...]
  local pid=${PID[lighthouse]} i before
  before=$(grep -c "listening on" "$LOG/lighthouse.log")
  kill -TERM "$pid" 2>/dev/null
  for i in $(seq 1 15); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid"; fail "the lighthouse exits within 15 s of SIGTERM"; fi
  wait "$pid" 2>/dev/null
  ip netns exec "$P-inet" "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_IP:51820" "$@" >>"$LOG/lighthouse.log" 2>&1 &
  PID[lighthouse]=$!
  eventually "the lighthouse is listening again${1:+ ($*)}" 10 bash -c "[ \$(grep -c 'listening on' '$LOG/lighthouse.log') -gt $before ]"
}
stop_node a
stop_node b
stop_node c
restart_lighthouse --pad-data 256
ok "the lighthouse says it pads with 256" grep -q "lighthouse pad_data: 256" "$LOG/lighthouse.log"
start_node c
start_node a --relay-only
start_node b --relay-only
for n in a b c; do eventually "$n is connected to the padding lighthouse" 30 lh_up "$n"; done
for n in a b c; do eventually "$n has the mesh-wide pad_data from the lighthouse (status)" 30 status_has "$n" "pad_data: 256 (source: lighthouse)"; done
eventually "padded relay: A pings B" 60 has_ping a "$B_IP"
eventually "padded relay: meshd status on A shows B relayed" 40 is_path a b relayed
eventually "padded relay: B pings A" 40 has_ping b "$A_IP"
nsx a ip link set dev mesh0 mtu 1160
nsx b ip link set dev mesh0 mtu 1160
mkdir -p "$WORK/blob-a" "$WORK/blob-b"
head -c 3145728 /dev/urandom >"$WORK/blob-a/blob"
head -c 3145728 /dev/urandom >"$WORK/blob-b/blob"
ip netns exec "$P-a" python3 -m http.server 8083 --bind "$A_IP" --directory "$WORK/blob-a" >"$LOG/a-blob.log" 2>&1 &
EXTRA_PIDS+=($!); BLOB_A_PID=$!
ip netns exec "$P-b" python3 -m http.server 8083 --bind "$B_IP" --directory "$WORK/blob-b" >"$LOG/b-blob.log" 2>&1 &
EXTRA_PIDS+=($!); BLOB_B_PID=$!
eventually "the web servers on A and B answer through the relay" 30 bash -c "ip netns exec $P-a curl -sI --max-time 5 -o /dev/null http://$B_IP:8083/blob && ip netns exec $P-b curl -sI --max-time 5 -o /dev/null http://$A_IP:8083/blob"
sleep 3
PAD_PCAP=$WORK/lighthouse-padded.pcap
ip netns exec "$P-inet" tcpdump -i any -nn -U -s 0 -w "$PAD_PCAP" udp port 51820 >"$LOG/tcpdump-padded.log" 2>&1 &
PAD_TCPDUMP=$!
EXTRA_PIDS+=($PAD_TCPDUMP)
eventually "tcpdump is capturing the padded relay" 10 grep -q "listening on" "$LOG/tcpdump-padded.log"
for size in 8 56 200 500 900 1100; do
  ok "padded relay: A pings B with $size bytes of payload" nsx a ping -c 3 -i 0.2 -W 2 -s "$size" "$B_IP"
  ok "padded relay: B pings A with $size bytes of payload" nsx b ping -c 3 -i 0.2 -W 2 -s "$size" "$A_IP"
done
nsx a curl -s --max-time 90 -o "$WORK/blob-from-b" "http://$B_IP:8083/blob"
ok "padded relay: a 3 MB TCP transfer from B to A arrives byte for byte" cmp "$WORK/blob-from-b" "$WORK/blob-b/blob"
nsx b curl -s --max-time 90 -o "$WORK/blob-from-a" "http://$A_IP:8083/blob"
ok "padded relay: a 3 MB TCP transfer from A to B arrives byte for byte" cmp "$WORK/blob-from-a" "$WORK/blob-a/blob"
sleep 12   # a few keepalive rounds and REGISTERs after the transfers
kill -TERM "$PAD_TCPDUMP" 2>/dev/null; wait "$PAD_TCPDUMP" 2>/dev/null
kill -TERM "$BLOB_A_PID" "$BLOB_B_PID" 2>/dev/null
python3 "$PCHECK" "$PAD_PCAP" 51820 buckets 256 1000 2>&1 | sed 's/^/  pcap_check: /'
ok "every datagram to and from the lighthouse (DATA only: pings, TCP, keepalives) is a multiple of 256, in both directions" python3 "$PCHECK" "$PAD_PCAP" 51820 buckets 256 1000
ok "padded relay: A still pings B" has_ping a "$B_IP"
stop_node a
stop_node b
stop_node c
restart_lighthouse
start_node c
start_node a
start_node b
for n in a b c; do eventually "$n is connected to the lighthouse again (no padding)" 30 lh_up "$n"; done
ok "without --pad-data the nodes pad nothing: status says off (not set anywhere)" status_has a "pad_data: off (source: off)"
eventually "A and B are direct again after the padded phase" 60 direct_to a b

# ---------------------------------------------------------------------------
# phase 5d: the TCP fallback. E sits behind a router that drops ALL UDP, so
# the lighthouse's UDP port is out of reach; its only way in is TCP 443.
# ---------------------------------------------------------------------------
# E joins (UDP first, then TCP, from the same join string), comes up, shows
# the lighthouse as reached over tcp, pings A and B (relayed: there is no
# direct path), reaches C's subnet and, as a client of the exit node, the web
# target. Then the UDP block is lifted and E moves back to UDP by itself. A
# capture of the lighthouse's TCP port shows that no connection starts with
# anything a classifier could key on, and a probe without the secret gets no
# reply.
info "phase 5d: TCP fallback: E behind a router that drops all UDP"
for ns in nat3 e; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespace $ns" >&2; exit 2; }
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$ns" && cp /etc/hosts "/etc/netns/$P-$ns/hosts"
  ip -n "$P-$ns" link set lo up
  nsx "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward; echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 2 > /proc/sys/net/ipv4/conf/default/rp_filter'
done
link inet i-n3 198.51.100.13/30 nat3 n3-i 198.51.100.14/30
link nat3 n3-e 10.3.0.1/24 e e-n3 10.3.0.2/24
nsx nat3 sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip -n "$P-nat3" route add default via 198.51.100.13
ip -n "$P-e" route add default via 10.3.0.1
nsx nat3 nft -f - <<NFT
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "n3-i" masquerade
  }
}
table ip udpblock {
  chain forward {
    type filter hook forward priority filter; policy accept;
    meta l4proto udp drop
  }
}
NFT
ip -n "$P-e" route show >"$WORK/routes.e.before"
ip -n "$P-e" -4 rule show >"$WORK/rules.e.before"
tcp_open() { nsx e bash -c "exec 3<>/dev/tcp/$LH_IP/443"; }
ok "E reaches the lighthouse's TCP port" tcp_open
ok "E cannot reach the lighthouse over UDP (the router drops it)" bash -c "! ip netns exec $P-e python3 -c \"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect(('$LH_IP', 51820))
s.send(b'x' * 100)
s.recv(10)
\" 2>/dev/null"

# a client without the mesh secret is never answered (before the capture
# starts: its own bytes would be judged by the check below)
cat >"$WORK/probe.py" <<'PY'
import os, socket, sys, time
s = socket.create_connection((sys.argv[1], 443), timeout=5)
s.send(os.urandom(300) if sys.argv[2] == "random" else b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + os.urandom(250))
s.settimeout(4)
try:
    data = s.recv(100)
except socket.timeout:
    sys.exit(0)          # silence: what we want
sys.exit(1 if data else 0)
PY
ok "a probe with random bytes gets no byte back" nsx e python3 "$WORK/probe.py" "$LH_IP" random
ok "a probe with a TLS ClientHello gets no byte back" nsx e python3 "$WORK/probe.py" "$LH_IP" tls

TCP_PCAP=$WORK/lighthouse-tcp.pcap
ip netns exec "$P-inet" tcpdump -i any -nn -U -s 0 -w "$TCP_PCAP" tcp port 443 >"$LOG/tcpdump-tcp.log" 2>&1 &
TCP_TCPDUMP=$!
EXTRA_PIDS+=($TCP_TCPDUMP)
eventually "tcpdump is capturing the TCP port" 10 grep -q "listening on" "$LOG/tcpdump-tcp.log"

JOIN_E=$("$MESHD" lighthouse join-string --dir "$WORK/lh")
ip netns exec "$P-e" "$MESHD" join "$JOIN_E" --name e --dir "$WORK/nodes/e" --poll-ms 500 >"$LOG/join-e.log" 2>&1 &
JOINPID[e]=$!
eventually "E's request reaches the lighthouse (over TCP: UDP is dropped)" 90 has_pending e
code=$(pending_code e)
"$MESHD" approve e --code "$code" --dir "$WORK/lh" >"$LOG/approve-e.log" 2>&1
ok "approve e succeeded" test $? -eq 0
if wait "${JOINPID[e]}"; then pass "join of e completed over TCP"; else fail "join of e failed"; fi
E_IP=$(mesh_ip e)
ok "E's config.toml names the lighthouse's TCP endpoint (from the join string)" grep -q "^lighthouse_tcp = \"$LH_IP:443\"" "$WORK/nodes/e/config.toml"
mkdir -p "$WORK/run/e"
sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/e\"|; s|^refresh_secs = .*|refresh_secs = 5|" "$WORK/nodes/e/config.toml"

NS[e]=e
declare -A UDPBACK
start_node e --tcp-fallback-secs 3 --tcp-reprobe-secs 20 --tcp-reprobe-cap-secs 30
eventually "E is connected to the lighthouse" 60 lh_up e
eventually "E's status says the lighthouse is reached over tcp" 30 status_has e '^lighthouse: .* up (tcp)'
eventually "E pings A through the relay" 60 has_ping e "$A_IP"
eventually "E pings B through the relay" 60 has_ping e "$B_IP"
eventually "A pings E" 40 has_ping a "$E_IP"
eventually "E's path to A is relayed (no UDP gets through its router)" 30 is_path e a relayed
ok "E reaches the host on C's LAN through the subnet route" has_ping e "$LAN_HOST"

info "phase 5d: E uses C as its exit node, over TCP"
stop_node e
start_node e --exit-node c --tcp-fallback-secs 3 --tcp-reprobe-secs 20 --tcp-reprobe-cap-secs 30
eventually "E is connected to the lighthouse (exit mode)" 60 lh_up e
eventually "E reaches the web target through the exit node" 60 sees e 198.51.100.10
ok "E's connmark table covers the TCP connection" bash -c "ip netns exec $P-e nft list table ip meshd-mark-mesh0 | grep -q 'l4proto tcp'"
ok "E is still connected to the lighthouse over tcp" status_has e '^lighthouse: .* up (tcp)'

info "phase 5d: meshd rekey over TCP (22 connections more for the capture)"
for i in $(seq 1 22); do
  nsx e "$MESHD" rekey --transport tcp --dir "$WORK/nodes/e" - <<<"$("$MESHD" lighthouse join-string --dir "$WORK/lh")" >"$LOG/rekey-e$i.log" 2>&1
  ok "meshd rekey --transport tcp #$i reached the lighthouse ($(tail -n1 "$LOG/rekey-e$i.log" | cut -c1-60))" grep -Eq "already has mesh secret|Installed mesh secret" "$LOG/rekey-e$i.log"
done

info "phase 5d: UDP works again: E moves back to it by itself"
for ns in e a inet; do   # packet sizes and times, for a failure below
  ip netns exec "$P-$ns" tcpdump -i any -nn -tt -U -s 0 -w "$WORK/udp-back-$ns.pcap" udp >/dev/null 2>&1 &
  EXTRA_PIDS+=($!); UDPBACK[$ns]=$!
done
nsx nat3 nft delete table ip udpblock
UNBLOCKED=$SECONDS
eventually "E's status shows the lighthouse over udp again (UDP probe within the re-probe window)" 90 status_has e '^lighthouse: .* up (udp)'
echo "  E was back on UDP $((SECONDS - UNBLOCKED)) s after the block was lifted"
# a lost session would mean the rekey runs above pushed the daemon's own out
ok "E never lost its session with the lighthouse (not through the rekey runs either)" bash -c "! grep -q 'lighthouse silent' '$LOG/e.log'"
if grep -q 'lighthouse silent' "$LOG/e.log"; then
  echo "---- E log (all of it)"; cat -n "$LOG/e.log"
  echo "---- lighthouse log (tail)"; grep -v '^ ' "$LOG/lighthouse.log" | tail -40
fi
eventually "E still pings A" 30 has_ping e "$A_IP"
if ! status_has e '^lighthouse: .* up (udp)' || ! has_ping e "$A_IP"; then   # diagnostics for a failure
  for ns in e a inet; do
    echo "---- UDP to/from the lighthouse port seen in $ns (first and last)"
    tcpdump -nn -tt -r "$WORK/udp-back-$ns.pcap" port 51820 2>/dev/null | sed -n '1,30p;$p'
  done
  echo "---- E status"; cat "$WORK/run/e/status" 2>/dev/null
  echo "---- A status"; cat "$WORK/run/a/status" 2>/dev/null
  echo "---- lighthouse counters"; kill -USR1 "${PID[lighthouse]}"; sleep 1; tail -n 45 "$LOG/lighthouse.log"
  echo "---- E log"; tail -20 "$LOG/e.log" 2>/dev/null; echo "---- A log"; tail -20 "$LOG/a.log" 2>/dev/null
  echo "---- ping"; nsx e ping -c3 -W2 "$A_IP" 2>&1 | tail -4
fi
stop_node e

for ns in e a inet; do kill -TERM "${UDPBACK[$ns]}" 2>/dev/null; wait "${UDPBACK[$ns]}" 2>/dev/null; done
kill -TERM "$TCP_TCPDUMP" 2>/dev/null; wait "$TCP_TCPDUMP" 2>/dev/null
python3 "$PCHECK" "$TCP_PCAP" 443 tcpstart 20 2>&1 | sed 's/^/  pcap_check: /'
ok "at least 20 TCP connections were captured and the first 64 bytes of each look random (no fixed byte, no TLS header, no text), and the server never sent a segment before the client's first" python3 "$PCHECK" "$TCP_PCAP" 443 tcpstart 20
python3 "$PCHECK" "$TCP_PCAP" 443 tcpsegments 20 2>&1 | sed 's/^/  pcap_check: /'
ok "in at least 20 TCP connections the first data segment of each direction is never the bare 24-byte nonce, and the first-segment sizes vary (10+ distinct values each way)" python3 "$PCHECK" "$TCP_PCAP" 443 tcpsegments 20
ip netns del "$P-e"; ip netns del "$P-nat3"
[ "${STOP_AFTER:-}" = 5d ] && { echo "stopping after phase 5d (STOP_AFTER=5d)"; exit 0; }   # for development

# ---------------------------------------------------------------------------
# phase 6: crashes, kills and other things that go wrong
# ---------------------------------------------------------------------------
info "phase 6: kill -9 of an exit client"
stop_node a
start_node a --exit-node c
eventually "a is connected (exit, to be killed)" 30 lh_up a
eventually "the exit is active before the kill" 40 status_has a '^exit: ACTIVE'
ok "setup: traffic goes through C" sees a 198.51.100.10
kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
sleep 1
ok "kill -9 left the policy rules behind (they cannot be removed by a dead process)" has_rule a 31901
ok "kill -9 left src_valid_mark at 1 and the state file knows the original" bash -c "[ \"\$(ip netns exec $P-a cat /proc/sys/net/ipv4/conf/all/src_valid_mark)\" = 1 ] && grep -q 'src_valid_mark_orig = \"0\"' $WORK/run/a/state"
ok "kill -9: the interface and so the routes in meshd's table are gone" bash -c "table_empty() { [ -z \"\$(ip netns exec $P-a ip -4 route show table $TABLE)\" ]; }; table_empty"
eventually "kill -9: connectivity to the web target recovers by itself, on the normal path (no restart)" 10 sees a 198.51.100.2
ok "kill -9: the state file of the dead run is there" test -s "$WORK/run/a/state"
start_node a --exit-node c
eventually "the next start finds and removes the stale rules" 20 log_new a "removed stale policy rules"
eventually "... and logs that it restored from the state file" 5 log_new a "ended without cleaning up"
eventually "... and that it put src_valid_mark back before using it" 5 log_new a "restored src_valid_mark to 0"
eventually "a is connected after the restart" 30 lh_up a
eventually "the exit works again after the restart" 40 sees a 198.51.100.10
stop_node a
start_node a
eventually "a is connected again (plain)" 30 lh_up a

info "B3: kill -9 of a router"
stop_node c
ok "C starts from ip_forward=0" test "$(c_ip_forward)" = 0
# an interface of C's that forwards by a setting of its own
nsx c ip link add own0 type veth peer name own1
nsx c sh -c 'echo 1 > /proc/sys/net/ipv4/conf/own0/forwarding'
c_own_forward() { nsx c cat /proc/sys/net/ipv4/conf/own0/forwarding; }
start_node c
eventually "c is connected" 30 lh_up c
ok "while running C has forwarding on" test "$(c_ip_forward)" = 1
ok "the state file records the original value" grep -q 'forwarding_orig = "0"' "$WORK/run/c/state"
kill -KILL "${PID[c]}"; wait "${PID[c]}" 2>/dev/null; unset 'PID[c]'
sleep 1
ok "after kill -9 ip_forward is still 1 (documented leftover)" test "$(c_ip_forward)" = 1
ok "after kill -9 the nft table is still there" nft_table_present c
start_node c
eventually "c is up again" 30 lh_up c
ok "the restart said it restored from the dead run's state file" log_new c "restored ip_forward to 0"
stop_node c
ok "B3: after a clean stop ip_forward is 0 again (the original), not 1" test "$(c_ip_forward)" = 0
ok "... and the interface that forwarded by itself still does" test "$(c_own_forward)" = 1
nsx c ip link del own0
info "ip_forward already 1 before meshd starts stays 1"
nsx c sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
start_node c
eventually "c is connected (forwarding was already on)" 30 lh_up c
ok "the state file does not claim the value" bash -c "! grep -q forwarding_orig $WORK/run/c/state"
stop_node c
ok "ip_forward is still 1 after the stop (meshd did not enable it)" test "$(c_ip_forward)" = 1
nsx c sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
start_node c
eventually "c is connected again" 30 lh_up c

info "N8: a state file that is garbage is kept, not overwritten"
kill -KILL "${PID[c]}"; wait "${PID[c]}" 2>/dev/null; unset 'PID[c]'
sleep 1
ok "setup: kill -9 left ip_forward at 1 and the nft table" bash -c "[ \"\$(ip netns exec $P-c cat /proc/sys/net/ipv4/ip_forward)\" = 1 ] && ip netns exec $P-c nft list table ip meshd-mesh0 >/dev/null"
echo 'this is not toml {{{' >"$WORK/run/c/state"
chmod 600 "$WORK/run/c/state"
start_node c
eventually "N8: c starts anyway" 30 lh_up c
ok "N8: the garbage was kept as state.corrupt" grep -q 'not toml' "$WORK/run/c/state.corrupt"
ok "N8: the log says the file is unusable" log_new c "state file of an earlier run is unusable"
ok "N8: ... and that sysctl values are for the operator to check" log_new c "net.ipv4.ip_forward"
ok "N8: the stale nft table was found by its name and replaced (C is a router again)" nft_table_present c
stop_node c
ok "N8: ip_forward was already 1 when this run started, so it stays 1" test "$(c_ip_forward)" = 1
nsx c sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
rm -f "$WORK/run/c/state.corrupt"
start_node c
eventually "c is connected again" 30 lh_up c

info "N9: a state file with values meshd could not have written"
kill -KILL "${PID[b]}"; wait "${PID[b]}" 2>/dev/null; unset 'PID[b]'
sleep 1
if grep -q '^policy_table' "$WORK/run/b/state"; then
  sed -i 's|^policy_table = .*|policy_table = 254|' "$WORK/run/b/state"
else
  sed -i '1i policy_table = 254' "$WORK/run/b/state"
fi
ok "setup: B's state file now says its table is 254 (the main table)" grep -q '^policy_table = 254' "$WORK/run/b/state"
start_node b
eventually "N9: b starts" 30 lh_up b
ok "N9: the file was refused and kept" test -s "$WORK/run/b/state.corrupt"
ok "N9: B's main table was not flushed" bash -c "ip -n $P-b route show | grep -q '^default via 10.2.0.1' && ip -n $P-b route show | grep -q '^10.2.0.0/24'"
ok "N9: and its rules are in order" has_rule b 32766
stop_node b
rm -f "$WORK/run/b/state.corrupt"

info "N10: the runtime directory must be root's and not writable by others"
chmod 770 "$WORK/run/b"
start_node b
exits_with b 1 20; ok "N10: a group-writable runtime directory: meshd refuses to start" test $? -eq 0
ok "N10: ... and says why" log_new b "writable by group or others"
ok "N10: ... without having made an interface" no_link b mesh0
chmod 700 "$WORK/run/b"
printf 'x' >"$WORK/run/b/state"; chmod 666 "$WORK/run/b/state"
start_node b
exits_with b 1 20; ok "N10: a world-writable state file: meshd refuses to start" test $? -eq 0
ok "N10: ... and says it is the state file" log_new b "the state file"
rm -f "$WORK/run/b/state"
rm -rf "$WORK/run/b"
start_node b
eventually "N10: a missing runtime directory is created" 30 lh_up b
ok "N10: ... with mode 700, owned by root" bash -c "[ \"\$(stat -c '%a %u' $WORK/run/b)\" = '700 0' ]"
stop_node b
start_node b
eventually "b is connected again" 30 lh_up b

info "a second meshd with the same runtime directory is refused"
ip netns exec "$P-a" "$MESHD" up --dir "$WORK/nodes/a" >"$LOG/a-second.log" 2>&1
rc=$?
ok "the second 'meshd up' exits with an error" test "$rc" -ne 0
ok "... and says that another meshd is running" grep -q "already running" "$LOG/a-second.log"
ok "... and that a second instance needs its own rule_priority (and the rest)" grep -q "rule_priority" "$LOG/a-second.log"
ok "the first one did not lose its rules and interface" bash -c "ip netns exec $P-a ip -4 rule show | grep -q '^31901:' && ip -n $P-a link show mesh0 >/dev/null"
ok "the first one is still connected" lh_up a
ok "the first one has not logged any cleanup" bash -c "! tail -n +$((${LOGMARK[a]} + 1)) $LOG/a.log | grep -q 'removed stale'"

info "S5: the interface disappears under a running node"
ok "setup: C has its nft table" nft_table_present c
ip -n "$P-c" link del mesh0
exits_with c 1 15; ok "S5: the daemon ends by itself within 15 s" test $? -eq 0
ok "S5: with a non-zero exit status ($EXIT_RC)" test "${EXIT_RC:-0}" -ne 0
ok "S5: it did not spin: the log has only a few read errors" bash -c "[ \$(tail -n +$((${LOGMARK[c]} + 1)) $LOG/c.log | grep -c 'device read failed') -le 3 ]"
ok "S5: it cleaned up (no nft table)" bash -c "! ip netns exec $P-c nft list table ip meshd-mesh0"
ok "S5: ip_forward is back to 0" test "$(c_ip_forward)" = 0
ok "S5: no state or status file is left" bash -c "! ls $WORK/run/c/state $WORK/run/c/status"
ok "S5: the log says why it stopped" log_new c "fatal"
start_node c
eventually "c is back after the fatal error (as a service manager would restart it)" 30 lh_up c

info "S7: another firewall with a drop policy on the forward hook"
nsx c nft -f - <<'NFT'
table inet otherfw {
  chain forward { type filter hook forward priority 0; policy drop; }
}
NFT
eventually "S7: C warns in meshd status (within a refresh)" 20 status_has c '^warning: another firewall drops forwarded packets'
ok "S7: ... and in the log, pointing at INSTALL.md" log_new c "INSTALL.md"
ok "S7: and indeed A cannot reach the LAN through C now" bash -c "! ip netns exec $P-a ping -c1 -W2 $LAN_HOST"
ok "S7: meshd did not touch the other table" bash -c "ip netns exec $P-c nft list table inet otherfw | grep -q 'policy drop'"
nsx c nft delete table inet otherfw
eventually "S7: the warning goes away once the other firewall does" 20 bash -c "! ip netns exec $P-c '$MESHD' status --dir '$WORK/nodes/c' | grep -q '^warning: another firewall'"
eventually "S7: A reaches the LAN through C again" 20 has_ping a "$LAN_HOST"

info "a second signal forces an immediate exit"
stop_node b
start_node_hangable b
eventually "b is connected (hangable)" 30 lh_up b
touch "$WORK/hang"
kill -TERM "${PID[b]}"
sleep 2
ok "the first SIGTERM does not end a node that is stuck in its cleanup" kill -0 "${PID[b]}"
T0=$SECONDS
kill -TERM "${PID[b]}"
exits_with b 1 12; ok "the second SIGTERM ends it within 12 s" test $? -eq 0
ok "... in $((SECONDS - T0)) s, with status 143" test "${EXIT_RC:-0}" -eq 143
rm -f "$WORK/hang"
ok "after the forced exit the interface is gone" no_link b mesh0
ok "the forced exit kept the state file for the next start" test -s "$WORK/run/b/state"
start_node b
eventually "b is connected after a forced exit" 30 lh_up b
eventually "A and B are direct again" 60 direct_to a b
stop_node b
start_node b
eventually "b is connected again" 30 lh_up b

# ---------------------------------------------------------------------------
# phase 7: revocation
# ---------------------------------------------------------------------------
info "phase 7: revocation"
stop_node a
stop_node b
start_node a
start_node b
eventually "a is connected again" 30 lh_up a
eventually "b is connected again" 30 lh_up b
eventually "A pings B again" 40 has_ping a "$B_IP"
eventually "A and B are direct again" 40 direct_to a b

lh_stat() { kill -USR1 "${PID[lighthouse]}"; sleep 1; tail -n 40 "$LOG/lighthouse.log" | grep -q -- "$1"; }
no_previous() { ! status_of "$1" | grep -q 'previous secret'; }
no_pending() { [ -z "$(pending_code "$1")" ]; }

# ---------------------------------------------------------------------------
# phase 7a: mesh secret rotation with a grace period, while A and B talk
# ---------------------------------------------------------------------------
info "phase 7a: rotate the mesh secret (grace 12 s) while A pings B"
for n in a b c; do
  ok "$n starts on mesh secret epoch 1" status_has "$n" '^mesh secret: epoch 1$'
  ok "$n shows no previous secret" bash -c "! ip netns exec $P-$n '$MESHD' status --dir '$WORK/nodes/$n' | grep -q 'previous secret'"
done
ok "the lighthouse's join string has no epoch part yet (epoch 1)" bash -c "[ \$('$MESHD' lighthouse join-string --dir '$WORK/lh' | awk -F/ '{print NF}') = 5 ]"
nsx a ping -i 0.2 -c 120 -W1 "$B_IP" >"$LOG/rotation-ping.log" 2>&1 &
ROT_PING=$!
EXTRA_PIDS+=($ROT_PING)
sleep 3
"$MESHD" lighthouse rotate-secret --grace 12s --dir "$WORK/lh" >"$LOG/rotate1.log" 2>&1
ok "rotate-secret --grace 12s succeeded" test $? -eq 0
ok "... and printed the new join string with an epoch" grep -Eq 'meshd://[^ ]*/2(\?tcp=443)?$' "$LOG/rotate1.log"
"$MESHD" lighthouse rotate-secret --dir "$WORK/lh" >"$LOG/rotate-refused.log" 2>&1
ok "a second rotation inside the grace is refused without --force" test $? -ne 0
ok "... and says how to force it" grep -q -- '--force' "$LOG/rotate-refused.log"
for n in a b c; do
  eventually "$n picked up epoch 2 without a restart" 15 status_has "$n" '^mesh secret: epoch 2$'
done
ok "during the grace A says the previous secret is still accepted" status_has a '^previous secret accepted until'
ok "... and so do B and C" bash -c "ip netns exec $P-b '$MESHD' status --dir '$WORK/nodes/b' | grep -q 'previous secret accepted' && ip netns exec $P-c '$MESHD' status --dir '$WORK/nodes/c' | grep -q 'previous secret accepted'"
eventually "the lighthouse reports epoch 2 with all three nodes on it" 20 lh_stat 'mesh secret: epoch 2.*3 of 3 online nodes on the current epoch'
SEC2=$(grep -o 'meshd://[^ ]*' "$LOG/rotate1.log" | head -1 | awk -F/ '{print $5}')
ok "the new secret is not in any status output" bash -c "[ -n '$SEC2' ] && ! { for n in a b c; do ip netns exec $P-\$n '$MESHD' status --dir '$WORK/nodes/'\$n; done; } | grep -qF -- '$SEC2'"
ok "... nor in any daemon log" bash -c "! grep -qF -- '$SEC2' '$LOG/a.log' '$LOG/b.log' '$LOG/c.log' '$LOG/lighthouse.log'"
wait "$ROT_PING"
SENT=$(awk '/packets transmitted/ { print $1 }' "$LOG/rotation-ping.log")
GOT=$(awk '/packets transmitted/ { print $4 }' "$LOG/rotation-ping.log")
echo "pings across the rotation and the end of the grace: $GOT of $SENT"
ok "pings from A to B went on through the rotation and the end of the grace ($GOT of $SENT answered)" test "${SENT:-0}" -gt 0 -a "$((${GOT:-0} * 100 / ${SENT:-1}))" -ge 80
for n in a b c; do
  ok "after the grace $n no longer lists a previous secret" no_previous "$n"
  ok "... and its mesh.secrets file holds no previous secret" bash -c "! grep -q '^previous' '$WORK/nodes/$n/secrets/mesh.secrets'"
done
ok "the lighthouse's file holds no previous secret either" bash -c "! grep -q '^previous' '$WORK/lh/secrets/mesh.secrets'"
ok "A and B are still direct" direct_to a b

info "phase 7: revoke B (plain \`meshd revoke\`, no rotation): revocation alone cuts it off"
"$MESHD" revoke b --dir "$WORK/lh" >"$LOG/revoke.log" 2>&1
ok "revoke b succeeded" test $? -eq 0
ok "... and rotated nothing (no join string was printed)" bash -c "! grep -q 'meshd://' '$LOG/revoke.log'"
ok "... the lighthouse's mesh secret is still epoch 2" bash -c "grep -q '^epoch = 2' '$WORK/lh/secrets/mesh.secrets'"
eventually_fails "after revoking B, A can no longer ping B" 45 has_ping a "$B_IP"
ok "A can still ping C" has_ping a "$C_IP"
ok "A still reaches the LAN through C" has_ping a "$LAN_HOST"
for n in a c; do
  ok "$n is still on epoch 2 (nothing rotated)" status_has "$n" '^mesh secret: epoch 2$'
done
# B is stopped here: D, below, runs in its namespace and the two would share the
# mesh network's connected route (B's mesh0 and D's mesh1 both own 10.77.0.0/24)
stop_node b

# ---------------------------------------------------------------------------
# phase 7b: revoke and rotate together, with a grace period: the revoked node
# is cut off by the revocation DURING the grace and gets nothing after it
# ---------------------------------------------------------------------------
info "phase 7b: D, a machine behind NAT2 (it takes B's place in B's namespace), enrolled to be revoked with --rotate-secret"
JOIN_NOW=$("$MESHD" lighthouse join-string --dir "$WORK/lh")
ip netns exec "$P-b" "$MESHD" join "$JOIN_NOW" --name d --dir "$WORK/nodes/d" --poll-ms 500 >"$LOG/join-d.log" 2>&1 &
JOIN_D=$!
eventually "request from d is pending" 20 has_pending d
code=$(pending_code d)
"$MESHD" approve d --code "$code" --dir "$WORK/lh" >"$LOG/approve-d.log" 2>&1
ok "approve d succeeded" test $? -eq 0
wait "$JOIN_D"; ok "join of d completed (on epoch 2, with the lighthouse's current join string)" test $? -eq 0
D_IP=$(mesh_ip d)
mkdir -p "$WORK/run/d"
D_CFG=$WORK/nodes/d/config.toml
sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/d\"|; s|^refresh_secs = .*|refresh_secs = 5|; s|^interface = .*|interface = \"mesh1\"|; s|^route_table = .*|route_table = 51901|; s|^fwmark = .*|fwmark = 51901|; s|^rule_priority = .*|rule_priority = 200|" "$D_CFG"
NS[d]=b
start_node d
eventually "d is connected" 30 lh_up d
ok "d is on epoch 2" status_has d '^mesh secret: epoch 2$'
eventually "A pings D (the victim is a working node)" 40 has_ping a "$D_IP"

"$MESHD" revoke d --rotate-secret --grace 30s --dir "$WORK/lh" >"$LOG/revoke-rotate.log" 2>&1
ok "revoke d --rotate-secret --grace 30s succeeded" test $? -eq 0
ok "... and printed the new join string (epoch 3)" grep -Eq 'meshd://[^ ]*/3(\?tcp=443)?$' "$LOG/revoke-rotate.log"
eventually_fails "DURING the grace, A can no longer ping D (cut off by the revocation: the old secret still works)" 25 has_ping a "$D_IP"
for n in a c; do
  eventually "$n is on epoch 3" 15 status_has "$n" '^mesh secret: epoch 3$'
done
ok "A and C still talk" has_ping a "$C_IP"
ok "D, revoked, was not given the new secret: still epoch 2" status_has d '^mesh secret: epoch 2$'
ok "D's secrets file still holds epoch 2" bash -c "grep -q '^epoch = 2' '$WORK/nodes/d/secrets/mesh.secrets'"
eventually "the grace ends (A drops its previous secret)" 60 no_previous a

info "phase 7b: after the grace the lighthouse sends nothing back to the revoked D"
ROT_PCAP=$WORK/rotation.pcap
ip netns exec "$P-inet" tcpdump -i any -nn -U -s 0 -w "$ROT_PCAP" udp port 51820 >"$LOG/tcpdump-rotation.log" 2>&1 &
ROT_TCPDUMP=$!
EXTRA_PIDS+=($ROT_TCPDUMP)
eventually "tcpdump is capturing for the rotation check" 10 grep -q "listening on" "$LOG/tcpdump-rotation.log"
sleep 20
kill -TERM "$ROT_TCPDUMP" 2>/dev/null; wait "$ROT_TCPDUMP" 2>/dev/null
FROM_B=$(tcpdump -nn -r "$ROT_PCAP" 'udp and src host 198.51.100.6 and dst host 203.0.113.1' 2>/dev/null | wc -l)
TO_B=$(tcpdump -nn -r "$ROT_PCAP" 'udp and src host 203.0.113.1 and dst host 198.51.100.6' 2>/dev/null | wc -l)
echo "capture after the grace: $FROM_B datagrams from D (behind NAT2) to the lighthouse, $TO_B back"
ok "D kept sending to the lighthouse during the capture ($FROM_B datagrams; the check is not vacuous)" test "$FROM_B" -gt 0
ok "the lighthouse sent nothing at all back to it ($TO_B datagrams)" test "$TO_B" -eq 0
ok "D is still on epoch 2 (it was never given the new secret)" status_has d '^mesh secret: epoch 2$'
kill -TERM "${PID[d]}"
exits_with d 0 30; ok "d exits cleanly on SIGTERM" test "${EXIT_RC:-1}" -eq 0
ok "stopping d removed its interface and rule: B's namespace is as before" bash -c "! ip -n $P-b link show mesh1 >/dev/null 2>&1 && ! ip netns exec $P-b ip -4 rule show | grep -q '^201:'"
ok "... routes and rules of B's namespace are as before the test" bash -c "[ \"\$(ip -n $P-b route show)\" = \"\$(cat '$WORK/routes.b.before')\" ]"
ok "A and C still talk" has_ping a "$C_IP"
ok "A still reaches the LAN through C" has_ping a "$LAN_HOST"

info "phase 7b: A is down while the secret rotates twice; it cannot come back until meshd rekey"
stop_node a
CERT_SUM=$(sha256sum "$WORK/nodes/a/node.cert" "$WORK/nodes/a/node.key" | awk '{print $1}' | tr -d '\n')
"$MESHD" lighthouse rotate-secret --grace 1h --dir "$WORK/lh" >"$LOG/rotate2.log" 2>&1
ok "rotate-secret --grace 1h (epoch 4)" grep -Eq 'meshd://[^ ]*/4(\?tcp=443)?$' "$LOG/rotate2.log"
"$MESHD" lighthouse rotate-secret --grace 0 --dir "$WORK/lh" >"$LOG/rotate3-refused.log" 2>&1
ok "rotating again inside the 1 h grace is refused" test $? -ne 0
"$MESHD" lighthouse rotate-secret --grace 0 --force --dir "$WORK/lh" >"$LOG/rotate3.log" 2>&1
ok "... and goes through with --force (epoch 5, no grace)" grep -Eq 'meshd://[^ ]*/5(\?tcp=443)?$' "$LOG/rotate3.log"
# the lighthouse keeps answering the previous key for a few seconds after a
# --grace 0 rotation (the bridge that lets the copies of the new secret reach
# nodes that have not switched): a node that came back inside it would be
# heard, and told. Wait for it to end.
sleep 10
start_node a
sleep 12
ok "A (epoch 3 only) gets no answer: it is not connected to the lighthouse" bash -c "! grep -q '^lighthouse: .* up' '$WORK/run/a/status'"
ok "... and the log does not claim a connection" bash -c "! tail -n +$((${LOGMARK[a]} + 1)) $LOG/a.log | grep -q 'connected to lighthouse'"
ok "A is still on epoch 3" status_has a '^mesh secret: epoch 3$'
eventually "the lighthouse is on epoch 5 and has not heard from A: C is its only online node" 60 lh_stat 'mesh secret: epoch 5.*1 of 1 online nodes on the current epoch'
JOIN5=$("$MESHD" lighthouse join-string --dir "$WORK/lh")
# a join string whose epoch was edited by hand (500 instead of 5): offline it is
# refused (the jump is capped), and nothing changes
JOIN5BASE=${JOIN5%%\?tcp=*}; JOIN5TAIL=${JOIN5#"$JOIN5BASE"}   # the "?tcp=443" suffix, if any
EDITED5="${JOIN5BASE%/5}/500$JOIN5TAIL"
ip netns exec "$P-a" "$MESHD" rekey --offline "$EDITED5" --dir "$WORK/nodes/a" >"$LOG/rekey-offline-refused.log" 2>&1
ok "rekey --offline refuses a join string whose epoch is far ahead" test $? -ne 0
ok "... saying why" grep -qi 'epoch' "$LOG/rekey-offline-refused.log"
ok "A is still on epoch 3 after the refusal" status_has a '^mesh secret: epoch 3$'
# online (the default), inside A's namespace, with the same edited string: the
# lighthouse is asked, and the epoch it sends (5) is the one installed
ip netns exec "$P-a" "$MESHD" rekey "$EDITED5" --dir "$WORK/nodes/a" >"$LOG/rekey-a.log" 2>&1
ok "meshd rekey (online) on A succeeded" test $? -eq 0
ok "... installing the lighthouse's epoch 5, not the 500 of the string" bash -c "grep -q '^epoch = 5' '$WORK/nodes/a/secrets/mesh.secrets'"
ok "... without the --offline warning" bash -c "! grep -q -- '--offline' '$LOG/rekey-a.log'"
ok "A's key and certificate are untouched" bash -c "[ \"\$(sha256sum '$WORK/nodes/a/node.cert' '$WORK/nodes/a/node.key' | awk '{print \$1}' | tr -d '\n')\" = '$CERT_SUM' ]"
ok "rekey needed no approval (no request from a is pending)" no_pending a
eventually "A reconnects by itself, without a restart" 30 lh_up a
eventually "A is on epoch 5" 15 status_has a '^mesh secret: epoch 5$'
eventually "A pings C again" 30 has_ping a "$C_IP"
eventually "A reaches the LAN through C again" 20 has_ping a "$LAN_HOST"
foreign=$("$MESHD" lighthouse init --dir "$WORK/lh-other" --network 10.99.0.0/24 --endpoint "$LH_IP:51820" 2>&1 | grep -o 'meshd://[^ ]*' | head -1)
"$MESHD" rekey "$foreign" --dir "$WORK/nodes/a" >"$LOG/rekey-foreign.log" 2>&1
ok "rekey refuses a join string of another mesh" test $? -ne 0
ok "... saying so" grep -q 'another mesh' "$LOG/rekey-foreign.log"
for n in a b c; do
  ok "$n keeps its mesh secrets only in secrets/ (no file left in the old places)" bash -c "[ ! -e '$WORK/nodes/$n/mesh.secrets' ] && [ ! -e '$WORK/nodes/$n/mesh.secret' ]"
done
ok "the lighthouse directory keeps them there too" bash -c "[ ! -e '$WORK/lh/mesh.secrets' ] && [ ! -e '$WORK/lh/mesh.secret' ] && [ \"\$(stat -c %a '$WORK/lh/secrets')\" = 700 ] && [ \"\$(stat -c %a '$WORK/lh/secrets/mesh.secrets')\" = 600 ]"

# ---------------------------------------------------------------------------
# phase 8: shutdown leaves nothing behind
# ---------------------------------------------------------------------------
info "phase 8: shutdown"
stop_node a
stop_node c    # (B was stopped in phase 7)
ok "no nft table 'ip meshd-mesh0' on C" bash -c "! ip netns exec $P-c nft list table ip meshd-mesh0"
# (not "as before": listing iptables rules with iptables-nft creates its empty
# base tables, which is not ours to undo)
ok "C's nft ruleset has no meshd table or tagged rule" bash -c "! ip netns exec $P-c nft list ruleset | grep -q meshd"
ok "C's ip_forward is back to 0" test "$(c_ip_forward)" = 0
for n in a b c; do
  ok "no meshd nft table, tagged iptables rule, policy rule or fwmark rule is left in $n" bash -c "! ip netns exec $P-$n nft list ruleset | grep -q meshd && ! (ip netns exec $P-$n iptables -S; ip netns exec $P-$n iptables -t nat -S; ip netns exec $P-$n iptables -t mangle -S) 2>/dev/null | grep -Eq -- '--comment \"?meshd' && ! ip netns exec $P-$n ip -4 rule show | grep -q fwmark"
  ok "src_valid_mark is back to 0 in $n" test "$(svm_of $n)" = 0
done

echo
echo "$PASSES passed, $FAILS failed"
if ((FAILS > 0)); then dump_logs; exit 1; fi
exit 0
