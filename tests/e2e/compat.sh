#!/usr/bin/env bash
# Released meshd against this build, as real programs in network namespaces.
# Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/compat.sh
#
# Needs: iproute2, nftables, ping, curl, python3, faketime, sha256sum and tar.
# The released programs are downloaded from the release page (fixed SHA-256
# below) into COMPAT_CACHE (default target/compat). `compat.sh fetch` only
# downloads them and needs no root.
#
#     compat.sh [0.8.0] [0.9.0]      the releases to run against (default: both)
#
#        10.1.0.0/24             198.51.100.0/30 x3           192.168.50.0/24
#   A ---------- NAT1 -------+
#                             |
#   B ---------- NAT2 -------+---- INTERNET ---- C ----------- LAN (.7)
#                                 lighthouse 203.0.113.1       (C: subnet router
#   D (joins and is revoked) -----web target  203.0.113.80      and exit node)
#
# For each release, a mesh that the release set up and enrolled:
# 1 the four mixes (old lighthouse + new computers, new lighthouse + old
#   computers, old and new computers beside each other both ways), each with:
#   direct paths, names, the subnet route, packet loss, A through the exit
#   node C, A through the relay only, B over the TCP fallback (its router
#   drops all UDP) and through the exit node;
# 2 join over UDP and over TCP, old computer at new lighthouse and the other
#   way round, revocation, and a new mesh of this build with old computers;
# 3 rotation of the mesh secret, and `rekey`, with mixed versions;
# 4 upgrade in place, computer by computer, lighthouse first, back again, and
#   lighthouse last, with traffic running;
# 5 renewal (0.9.0; 0.8.0 has none): started first, judged last, as a computer
#   asks for its new certificate 10 minutes after its start.
# At the end every log and `meshd status` is searched for lines that would
# worry a user.
#
# The released programs run as root. A network namespace keeps them off the
# machine's network, not off its files: what stands between them and the machine
# is that the archive's SHA-256 is checked each time before it is unpacked.
#
# Prints PASS/FAIL per assertion; exits non-zero if any failed. KEEP=1 keeps
# the working directory (state and logs). What a release cannot do is said
# (SKIP) and counted; 0.8.0 alone lacks something, and a part left out for any
# other release fails. On a kernel without IPv6 the IPv6 rules cannot be looked
# at: that fails too, unless COMPAT_NO_IPV6=1 says that it is so here.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
CACHE=${COMPAT_CACHE:-$HERE/../../target/compat}
RELEASES=https://github.com/alrawi/meshd/releases/download

# SHA-256 of the released Linux archives
declare -A SHA=(
  [0.8.0/x86_64]=40a07925b52e5874575fe2d099eb758c91e6883ffe2e79d4d6eadd9f4bca8ff7
  [0.8.0/aarch64]=acc86b04f0310288c02f79c4e1f697d1fb0dbe09264e989318b4629a9e966266
  [0.9.0/x86_64]=46f4cf3ed1ecece20148911c51453423384d96f547ee996ec5a9fd0bbbeddc9a
  [0.9.0/aarch64]=72071803c4eb150b889cdb3c7fb2b9eea0a88ed6a89f943814214ea36187c413
)
ARCH=$(uname -m)

released() { echo "$CACHE/meshd-v$1-$ARCH-unknown-linux-musl/meshd"; }
fetch() { # version: the archive with the right checksum, unpacked
  local v=$1 name sum
  name=meshd-v$v-$ARCH-unknown-linux-musl
  sum=${SHA[$v/$ARCH]:-}
  [ -n "$sum" ] || { echo "no checksum for meshd $v on $ARCH" >&2; return 1; }
  mkdir -p "$CACHE" || return 1
  if ! echo "$sum  $CACHE/$name.tar.gz" | sha256sum -c --status 2>/dev/null; then
    echo "downloading $name.tar.gz"
    curl -fsSL --retry 5 --retry-delay 5 -o "$CACHE/$name.tar.gz" "$RELEASES/v$v/$name.tar.gz" || return 1
    echo "$sum  $CACHE/$name.tar.gz" | sha256sum -c --status ||
      { echo "$name.tar.gz: wrong SHA-256" >&2; return 1; }
  fi
  # (always unpacked again: only the archive is checked)
  rm -rf "${CACHE:?}/$name"
  tar -xzf "$CACHE/$name.tar.gz" -C "$CACHE" "$name/meshd"
}

FETCH_ONLY=0
[ "${1:-}" = fetch ] && { FETCH_ONLY=1; shift; }
OLDS=("$@")
[ ${#OLDS[@]} -gt 0 ] || OLDS=(0.8.0 0.9.0)
for v in "${OLDS[@]}"; do
  fetch "$v" || { echo "cannot get meshd $v" >&2; exit 2; }
done
[ "$FETCH_ONLY" = 1 ] && exit 0

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip nft ping curl python3 awk faketime sha256sum; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

P=mc                       # namespace name prefix
LH_IP=203.0.113.1
WEB_IP=203.0.113.80
LAN_HOST=192.168.50.7
SPACES="inet nat1 nat2 a b c lan d r1 r2 wl"

WORK=$(mktemp -d /tmp/meshd-compat.XXXXXX)
LOG=$WORK/log
mkdir -p "$LOG" "$WORK/run"
NETNS_ETC_NEW=0; [ -e /etc/netns ] || NETNS_ETC_NEW=1
declare -A PID VER MARK
EXTRA_PIDS=()
PASSES=0
FAILS=0
SKIPS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
skipped() { echo "SKIP: $*"; SKIPS=$((SKIPS + 1)); }
# What only some releases can do. Nothing else may be left out.
skip() {
  if [ "$OLD" = 0.8.0 ]; then skipped "$@"; else fail "$* (left out, which is right for 0.8.0 only)"; fi
}
info() { echo "---- [$SECONDS s] $*"; }
nsx() { local ns=$1; shift; ip netns exec "$P-$ns" "$@"; }

ok() { # desc cmd...
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi
}
eventually() { # desc seconds cmd...     passes once the command succeeds
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 0.3
  done
  fail "$d (gave up after ${t}s)"; return 1
}

cleanup() {
  local rc=$? pid n f
  trap '' INT TERM HUP; trap - EXIT
  for pid in "${PID[@]}" "${EXTRA_PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for pid in "${PID[@]}" "${EXTRA_PIDS[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  for n in $SPACES; do ip netns del "$P-$n" 2>/dev/null; rm -rf "/etc/netns/$P-$n"; done
  [ "$NETNS_ETC_NEW" = 1 ] && rmdir /etc/netns 2>/dev/null
  if [ "$FAILS" != 0 ] || [ "$rc" != 0 ]; then
    echo "================ logs ================"
    for f in "$LOG"/*.log "$WORK"/run/*/status; do [ -f "$f" ] && { echo "----- $f"; tail -n 60 "$f"; }; done
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------
for n in $SPACES; do
  for pid in $(ip netns pids "$P-$n" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null; done
  ip netns del "$P-$n" 2>/dev/null
  ip netns add "$P-$n" || { echo "cannot create namespaces (need root and iproute2)" >&2; exit 2; }
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$n" && cp /etc/hosts "/etc/netns/$P-$n/hosts"
  ip -n "$P-$n" link set lo up
  nsx "$n" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward; echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 2 > /proc/sys/net/ipv4/conf/default/rp_filter'
done
link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" type veth peer name "$5" || exit 2
  ip link set "$2" netns "$P-$1"
  ip link set "$5" netns "$P-$4"
  ip -n "$P-$1" addr add "$3" dev "$2"; ip -n "$P-$1" link set "$2" up
  ip -n "$P-$4" addr add "$6" dev "$5"; ip -n "$P-$4" link set "$5" up
}
link inet i-n1 198.51.100.1/30 nat1 n1-i 198.51.100.2/30
link inet i-n2 198.51.100.5/30 nat2 n2-i 198.51.100.6/30
link inet i-c  198.51.100.9/30 c    c-i  198.51.100.10/30
link inet i-d  198.51.100.13/30 d   d-i  198.51.100.14/30
link inet i-r1 198.51.100.17/30 r1  r1-i 198.51.100.18/30
link inet i-r2 198.51.100.21/30 r2  r2-i 198.51.100.22/30
link nat1 n1-a 10.1.0.1/24     a    a-n1 10.1.0.2/24
link nat2 n2-b 10.2.0.1/24     b    b-n2 10.2.0.2/24
link c    c-lan 192.168.50.1/24 lan lan-c "$LAN_HOST/24"
ip -n "$P-inet" addr add "$LH_IP/32" dev lo
ip -n "$P-inet" addr add "$WEB_IP/32" dev lo
for n in inet nat1 nat2; do nsx "$n" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'; done
ip -n "$P-nat1" route add default via 198.51.100.1
ip -n "$P-nat2" route add default via 198.51.100.5
ip -n "$P-a" route add default via 10.1.0.1
ip -n "$P-b" route add default via 10.2.0.1
ip -n "$P-c" route add default via 198.51.100.9
ip -n "$P-d" route add default via 198.51.100.13
ip -n "$P-r1" route add default via 198.51.100.17
ip -n "$P-r2" route add default via 198.51.100.21
ip -n "$P-lan" route add default via 192.168.50.1
for pair in "nat1 n1-i" "nat2 n2-i"; do
  # shellcheck disable=SC2086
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
set --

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
http.server.HTTPServer(("'$WEB_IP'", 8080), H).serve_forever()
'
ip netns exec "$P-inet" python3 -c "$WEB_PY" >"$WORK/web.out" 2>&1 &
EXTRA_PIDS+=($!)

# all UDP of B (at its router) or of D (at the internet) is dropped
udp_block_b() {
  nsx nat2 nft -f - <<'NFT'
table ip udpblock {
  chain forward {
    type filter hook forward priority filter; policy accept;
    meta l4proto udp drop
  }
}
NFT
}
udp_unblock_b() { nsx nat2 nft delete table ip udpblock; }
udp_block_d() {
  nsx inet nft -f - <<'NFT'
table ip udpblock {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "i-d" meta l4proto udp drop
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "i-d" meta l4proto udp drop
  }
}
NFT
}
udp_unblock_d() { nsx inet nft delete table ip udpblock; }

# ---------------------------------------------------------------------------
# meshd: which version runs where
# ---------------------------------------------------------------------------
OLD=""                      # the release under test
bin() { if [ "$1" = new ]; then echo "$MESHD"; else released "$OLD"; fi; }
label() { if [ "$1" = new ]; then echo new; else echo "$OLD"; fi; }
M=""                        # the directory of the mesh in use
LHDIR=""

stop() { # node...: SIGTERM, a clean exit expected
  local n pid rc
  for n in "$@"; do
    pid=${PID[$n]:-}
    [ -n "$pid" ] || continue
    kill -TERM "$pid" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid"; fail "$n (${VER[$n]}) exits within 10 s of SIGTERM"
    fi
    wait "$pid" 2>/dev/null; rc=$?
    [ "$rc" = 0 ] || fail "$n ($(label "${VER[$n]}")) exited with status $rc"
    unset "PID[$n]"
  done
}
lighthouse() { # old|new [state-dir]
  stop lh
  VER[lh]=$1
  ip netns exec "$P-inet" "$(bin "$1")" lighthouse run --dir "${2:-$LHDIR}" --listen "$LH_IP:51820" \
    >>"$WORK/lh.out" 2>>"$LOG/$OLD-lh-$(label "$1").log" &
  PID[lh]=$!
}
# The TCP connections the lighthouse has accepted since it started, from the
# statistics it prints on SIGUSR1 (to standard output, which is kept apart from
# the logs that are searched: the counters' names would worry that search).
tcp_accepted() {
  local had
  had=$(grep -c '^ *tcp: ' "$WORK/lh.out")
  kill -USR1 "${PID[lh]}"
  for _ in $(seq 50); do
    [ "$(grep -c '^ *tcp: ' "$WORK/lh.out")" -gt "$had" ] && break
    sleep 0.1
  done
  sed -n 's/^ *tcp: .*; accepted \([0-9]*\),.*/\1/p' "$WORK/lh.out" | tail -n 1
}
up() { # node old|new [args...]
  local n=$1 v=$2; shift 2
  stop "$n"
  VER[$n]=$v
  rm -f "$WORK/run/$n/status"
  MARK[$n]=$LOG/$OLD-$n-$(label "$v").log
  ip netns exec "$P-$n" "$(bin "$v")" up --dir "$M/$n" --tcp-fallback-secs 3 "$@" >>"${MARK[$n]}" 2>&1 &
  PID[$n]=$!
}
# old|new command...: in the internet's namespace, where its lighthouse is
ctl() { local v=$1; shift; nsx inet "$(bin "$v")" "$@"; }
status_of() { nsx "$1" "$(bin "${VER[$1]}")" status --dir "$M/$1" 2>/dev/null; }
status_has() { status_of "$1" | grep -q -- "$2"; }
peer_path() { status_of "$1" | awk -v p="$2" '$1 == p { print $3 }'; }
ip_of() { grep -o 'is [0-9.]* on the mesh' "$M/join-$1.log" | awk '{print $2}'; }
ping_ip() { nsx "$1" ping -c1 -W1 "$2"; }
reach() { nsx "$1" ping -c1 -W1 "${IP[$2]}"; }
direct() { reach "$1" "$2" >/dev/null 2>&1; [ "$(peer_path "$1" "$2")" = direct ]; }
relayed() { reach "$1" "$2" >/dev/null 2>&1; [ "$(peer_path "$1" "$2")" = relayed ]; }
sees() { [ "$(nsx "$1" curl -s --max-time 3 "http://$WEB_IP:8080/")" = "$2" ]; }
lh_up() {
  grep -q "^pid: ${PID[$1]:-none}\$" "$WORK/run/$1/status" 2>/dev/null &&
    grep -q '^lighthouse: .* up' "$WORK/run/$1/status" 2>/dev/null
}

# packet loss: 200 pings, one every 20 ms
loss_of() { # from address
  local got
  got=$(nsx "$1" ping -q -i 0.02 -c 200 -W2 "$2" 2>/dev/null | awk '/packets transmitted/ { print $4 }')
  echo $((200 - ${got:-0}))
}
no_loss() { # desc from address
  local lost
  lost=$(loss_of "$2" "$3")
  echo "  loss: $1: $lost of 200"
  if [ "$lost" = 0 ]; then pass "no loss: $1"; else fail "no loss: $1 ($lost of 200 lost)"; fi
}

typeset -A IP
join() { # mesh-dir join-string name namespace old|new [approve options...]
  local dir=$1 string=$2 name=$3 ns=$4 v=$5; shift 5
  local code="" j log=$dir/join-$name.log
  ip netns exec "$P-$ns" "$(bin "$v")" join "$string" --name "$name" --dir "$dir/$name" --poll-ms 300 --timeout-secs 90 >"$log" 2>&1 &
  j=$!
  EXTRA_PIDS+=("$j")
  for _ in $(seq 100); do
    code=$(ctl "${VER[lh]}" pending --dir "$LHDIR" 2>/dev/null | awk -v n="$name" '$1 == n { print $3 }')
    [ -n "$code" ] && break
    sleep 0.3
  done
  ctl "${VER[lh]}" approve "$name" --code "$code" "$@" --dir "$LHDIR" >>"$LOG/$OLD-cli.log" 2>&1
  if wait "$j"; then
    pass "join of $name ($(label "$v")) at the $(label "${VER[lh]}") lighthouse"
  else
    fail "join of $name ($(label "$v")) at the $(label "${VER[lh]}") lighthouse"; cat "$log"
  fi
  cat "$log" >>"$LOG/$OLD-join-$(label "$v").log"
  mkdir -p "$WORK/run/$name"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/$name\"|" "$dir/$name/config.toml"
  IP[$name]=$(ip_of "$name" 2>/dev/null || true)
  [ -n "${IP[$name]}" ] || IP[$name]=$(grep -o 'is [0-9.]* on the mesh' "$log" | awk '{print $2}')
}

# ---------------------------------------------------------------------------
# 5 renewal, part one: two small meshes of their own
# ---------------------------------------------------------------------------
# The certificates must be due, so they are made in the past, by this build
# under faketime (the released programs are static: faketime cannot reach
# them). The released lighthouse and computer then run on those files.
renew_mesh() { # nr ns lighthouse(old|new) computer(old|new)
  local nr=$1 ns=$2 lv=$3 cv=$4 port=$((51830 + $1)) dir=$WORK/renew$1 string code=""
  faketime -f -3600d "$MESHD" lighthouse init --dir "$dir/lh" --network "10.8$nr.0.0/24" --endpoint "$LH_IP:$port" >"$dir.init" 2>&1
  string=$(grep -o 'meshd://[^ ]*' "$dir.init" | head -1)
  ip netns exec "$P-inet" "$(bin "$lv")" lighthouse run --dir "$dir/lh" --listen "$LH_IP:$port" >>"$LOG/$OLD-renew$nr-lh.log" 2>&1 &
  PID[renew-lh$nr]=$!; VER[renew-lh$nr]=$lv
  ip netns exec "$P-$ns" "$(bin "$cv")" join "$string" --name "r$nr" --dir "$dir/node" --poll-ms 300 --timeout-secs 90 >"$LOG/$OLD-renew$nr-join.log" 2>&1 &
  local j=$!
  EXTRA_PIDS+=("$j")
  for _ in $(seq 100); do
    code=$("$MESHD" pending --dir "$dir/lh" 2>/dev/null | awk -v n="r$nr" '$1 == n { print $3 }')
    [ -n "$code" ] && break
    sleep 0.3
  done
  faketime -f -720d "$MESHD" approve "r$nr" --code "$code" --dir "$dir/lh" >>"$LOG/$OLD-cli.log" 2>&1
  ok "renewal mesh $nr: the $(label "$cv") computer has a certificate with 10 days left" wait "$j"
  mkdir -p "$WORK/run/r$nr"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run/r$nr\"|" "$dir/node/config.toml"
  cp "$dir/node/node.cert" "$dir/node.cert.old"
  ip netns exec "$P-$ns" "$(bin "$cv")" up --dir "$dir/node" >>"$LOG/$OLD-renew$nr-node.log" 2>&1 &
  PID[renew-node$nr]=$!; VER[renew-node$nr]=$cv
  eventually "renewal mesh $nr: the lighthouse ($(label "$lv")) noted it as due" 30 test -f "$dir/lh/pending/r$nr.renew"
  ok "renewal mesh $nr: lighthouse renew ($(label "$lv"))" bash -c "ip netns exec $P-inet '$(bin "$lv")' lighthouse renew --dir '$dir/lh' >>'$LOG/$OLD-cli.log' 2>&1"
  RENEW_START=$SECONDS
}
renew_judge() { # nr computer(old|new)
  local nr=$1 cv=$2 dir=$WORK/renew$1
  eventually "renewal mesh $nr: the $(label "$cv") computer took its new certificate by itself" \
    $((660 - (SECONDS - RENEW_START) > 5 ? 660 - (SECONDS - RENEW_START) : 5)) \
    bash -c "! cmp -s '$dir/node/node.cert' '$dir/node.cert.old'"
  ok "renewal mesh $nr: and it says so" grep -q 'certificate has been renewed' "$LOG/$OLD-renew$nr-node.log"
  stop "renew-node$nr" "renew-lh$nr"
}

# ---------------------------------------------------------------------------
# a mesh set up and enrolled by the release
# ---------------------------------------------------------------------------
new_mesh() { # dir old|new(who sets it up)
  M=$1; LHDIR=$M/lh
  mkdir -p "$M"
  ctl "$2" lighthouse init --dir "$LHDIR" --network 10.77.0.0/24 --endpoint "$LH_IP:51820" --tcp-port 443 >"$M/init.out" 2>&1
  JOIN=$(grep -o 'meshd://[^ ]*' "$M/init.out" | head -1)
  [ -n "$JOIN" ] || { cat "$M/init.out"; fail "lighthouse init ($(label "$2"))"; exit 1; }
}
enroll_abc() { # join-string old|new
  join "$M" "$1" a a "$2"
  join "$M" "$1" b b "$2"
  join "$M" "$1" c c "$2" --routes 192.168.50.0/24 --exit
}
all_up() { # lh a b c
  lighthouse "$1"
  local n v
  for n in a b c; do
    case $n in a) v=$2;; b) v=$3;; c) v=$4;; esac
    up "$n" "$v"
  done
  for n in a b c; do eventually "$n ($(label "${VER[$n]}")) is connected to the lighthouse ($(label "${VER[lh]}"))" 40 lh_up "$n"; done
}

# The .mesh names came with 0.9.0: a computer on 0.8.0 writes none. The
# computer that asks is the one that matters. On a failure the hosts file it
# looked in goes into the output.
names() { # node(asking) node(asked for)
  if [ "${VER[$1]}" = old ] && [ "$OLD" = 0.8.0 ]; then
    skip "names: $1 asks for $2.mesh: $1 runs $OLD, which has no names"
    return
  fi
  eventually "names: $1 ($(label "${VER[$1]}")) pings $2.mesh" 20 ping_ip "$1" "$2.mesh" ||
    { echo "--- the hosts file of $1:"; nsx "$1" cat /etc/hosts; }
}

battery() { # lh a b c
  local lv=$1 av=$2 bv=$3 cv=$4 m
  m="lighthouse $(label "$lv"), a $(label "$av"), b $(label "$bv"), c $(label "$cv")"
  info "$OLD mix: $m"
  stop a b c
  all_up "$lv" "$av" "$bv" "$cv"
  eventually "a reaches b" 30 reach a b
  eventually "b reaches a" 30 reach b a
  eventually "a shows b direct" 40 direct a b
  eventually "b shows a direct" 40 direct b a
  names a b
  names b c
  eventually "subnet route: a reaches the LAN host through c" 30 ping_ip a "$LAN_HOST"
  no_loss "a -> b direct ($m)" a "${IP[b]}"
  no_loss "b -> the LAN host through c ($m)" b "$LAN_HOST"

  ok "without the exit node the web target sees a's router" sees a 198.51.100.2
  up a "$av" --exit-node c
  eventually "a ($(label "$av")) goes out through the exit node c ($(label "$cv"))" 40 sees a 198.51.100.10
  eventually "status says the exit is active" 10 status_has a '^exit: ACTIVE'
  no_loss "a -> web target through the exit ($m)" a "$WEB_IP"

  up a "$av" --relay-only
  eventually "relay only: a reaches b" 40 reach a b
  eventually "relay only: b reaches a" 40 reach b a
  eventually "relay only: a shows b relayed" 20 relayed a b
  no_loss "a -> b through the relay ($m)" a "${IP[b]}"
  no_loss "b -> a through the relay ($m)" b "${IP[a]}"
  up a "$av"

  stop b
  udp_block_b
  up b "$bv" --exit-node c
  eventually "TCP: b is connected over tcp" 60 status_has b '^lighthouse: .* up (tcp)'
  eventually "TCP: b reaches a" 40 reach b a
  eventually "TCP: a reaches b" 40 reach a b
  eventually "TCP: b shows a relayed" 30 relayed b a
  eventually "TCP: b reaches the LAN host" 30 ping_ip b "$LAN_HOST"
  eventually "TCP: b goes out through the exit node" 40 sees b 198.51.100.10
  no_loss "b -> a over TCP ($m)" b "${IP[a]}"
  keep_status
  stop b
  udp_unblock_b
}

# What `meshd status` says now, kept for the check of the logs at the end.
keep_status() {
  local n
  for n in a b c; do
    [ -n "${PID[$n]:-}" ] && status_of "$n" >>"$LOG/$OLD-status-$(label "${VER[$n]}").log"
  done
}

# ---------------------------------------------------------------------------
# 6 nothing in any log that would worry a user
# ---------------------------------------------------------------------------
WORRY='warn|error|panic|fail|invalid|refus|reject|unknown|unrecogni|mismatch|cannot|could not|corrupt|denied|bad |lost|silent|unsupported|ignor|drop|expired|revoked|not active|skipp|gave up|timed out|closed|unreachable|too (old|new|long|large)'
# Lines that match and are as they should be. The releases print every one of
# them among themselves too.
EXPECTED=(
  # the script restarts the lighthouse, or cuts UDP
  'lighthouse silent; reconnecting'
  # an exit client's first moments, before it has heard of its exit node
  'EXIT NODE NOT ACTIVE \(c is unavailable'
  # a router or exit node stopped while packets go through it
  'device write failed: device closed'
  # after a rotation of the mesh secret
  'the previous mesh secret has expired and is no longer accepted'
  'the previous one is still accepted until'
  # where the machine has IPv6: this build refuses it beside an exit node
  'IPv6 beyond the local networks is refused while the exit node is in use'
  'ipv6: refused while the exit node is in use'
  # status: counters (the script restarts computers and rotates the secret,
  # which drops packets). Replayed or refused datagrams would be a fault.
  'revocation list: version'
  'packets: sent [0-9]+ received [0-9]+ dropped [0-9]+$'
  'obfuscation: [0-9]+ datagrams without a valid tag dropped, [0-9]+ stale, 0 replayed, 0 refused \(replay cache full\)$'
  # the answers to the commands that revoke and rotate
  'Revoked [^ ]+; revocation list is now version'
  'WARNING: --grace 0: the previous secret is not accepted any more'
  'The lighthouse daemon is running: it sends the new secret'
)
worrying() { # file...: the lines a user would worry about
  local expected
  expected=$(IFS='|'; echo "${EXPECTED[*]}")
  grep -HEi -- "$WORRY" "$@" | grep -Ev -- ":($expected)|:meshd: .*($expected)"
}
check_logs() {
  local found="$WORK/worrying" f logs=()
  # (not the revoked computer's: it is meant to be cut off)
  for f in "$LOG"/*.log; do
    case $f in *-d-revoked.log) ;; *) logs+=("$f") ;; esac
  done
  # control: a line that the released program really prints on a fault
  nsx inet "$(released "${OLDS[0]}")" status --dir "$WORK/nothing-here" >"$WORK/control.out" 2>&1
  ok "logs: control: the check sees a real error message" worrying "$WORK/control.out"
  worrying "${logs[@]}" >"$found"
  if [ -s "$found" ]; then
    fail "logs: $(wc -l <"$found") lines that would worry a user (${#logs[@]} logs)"
    sed "s|^$LOG/||" "$found" | sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -40
  else
    pass "logs: nothing worrying in ${#logs[@]} logs"
  fi
}

# ---------------------------------------------------------------------------
# 2 join and revocation
# ---------------------------------------------------------------------------
join_revoke() { # lighthouse(old|new) d(old|new) a b
  local lv=$1 dv=$2 av=$3 bv=$4 m
  m="lighthouse $(label "$lv"), d $(label "$dv"), a $(label "$av"), b $(label "$bv")"
  info "$OLD join and revocation: $m"
  stop a b c d
  all_up "$lv" "$av" "$bv" "$lv"
  local jstr
  jstr=$(ctl "$lv" lighthouse join-string --dir "$LHDIR" | grep -o 'meshd://[^ ]*' | head -1)
  # first over TCP (no UDP gets through), then, with a new directory, over UDP
  local t0 t1 t2
  t0=$(tcp_accepted)
  udp_block_d
  join "$M" "$jstr" "d-tcp-$dv" d "$dv"
  t1=$(tcp_accepted)
  ok "... it joined over TCP: the lighthouse accepted a connection ($t0 -> $t1)" test "$t1" -gt "$t0"
  udp_unblock_d
  ctl "$lv" revoke "d-tcp-$dv" --dir "$LHDIR" >>"$LOG/$OLD-cli.log" 2>&1
  t1=$(tcp_accepted)
  join "$M" "$jstr" "d-$dv-at-$lv" d "$dv"
  t2=$(tcp_accepted)
  ok "... control: a join over UDP makes none ($t1 -> $t2)" test "$t2" = "$t1"
  victim=d-$dv-at-$lv      # (not local: `gone` reads it inside `eventually`)
  VER[d]=$dv
  ip netns exec "$P-d" "$(bin "$dv")" up --dir "$M/$victim" >>"$LOG/$OLD-d-revoked.log" 2>&1 &
  PID[d]=$!
  eventually "a reaches d" 40 reach a "$victim"
  eventually "b reaches d" 40 reach b "$victim"
  listed() { ctl "$1" list --dir "$LHDIR" | grep -q "^$victim "; }
  ok "list shows d before it is revoked" listed "$lv"
  ok "revoke d" bash -c "ip netns exec $P-inet '$(bin "$lv")' revoke '$victim' --dir '$LHDIR' >>'$LOG/$OLD-cli.log' 2>&1"
  gone() { ! reach "$1" "$victim"; }
  eventually "revocation: a ($(label "$av")) drops d" 40 gone a
  eventually "revocation: b ($(label "$bv")) drops d" 40 gone b
  sleep 3
  ok "revocation: and it stays so" gone a
  eventually "revocation: a still reaches b" 20 reach a b
  not_listed() { ! listed "$lv"; }
  ok "list no longer shows d" not_listed
  keep_status
  stop d
}

# ---------------------------------------------------------------------------
# 3 rotation of the mesh secret
# ---------------------------------------------------------------------------
epoch_of() { sed -n 's/^epoch = //p' "$1/secrets/mesh.secrets" | head -1; }
rotation() { # lighthouse a b c
  local lv=$1 av=$2 bv=$3 cv=$4 m epoch n ping t lost late
  m="lighthouse $(label "$lv"), a $(label "$av"), b $(label "$bv"), c $(label "$cv")"
  info "$OLD rotation of the mesh secret: $m"
  stop a b c
  all_up "$lv" "$av" "$bv" "$cv"
  eventually "a shows b direct" 40 direct a b
  epoch=$(($(epoch_of "$LHDIR") + 1))
  nsx a ping -n -D -i 0.1 -c 150 -W2 "${IP[b]}" >"$WORK/rot.ping" 2>&1 &
  ping=$!
  EXTRA_PIDS+=("$ping")
  sleep 2
  t=$(now)
  ok "rotate-secret --grace 8s" bash -c "ip netns exec $P-inet '$(bin "$lv")' lighthouse rotate-secret --grace 8s --dir '$LHDIR' >>'$LOG/$OLD-cli.log' 2>&1"
  for n in a b c; do
    eventually "$n ($(label "${VER[$n]}")) picked up epoch $epoch without a restart" 20 status_has "$n" "^mesh secret: epoch $epoch\$"
  done
  wait "$ping"
  # The computers hear of the new secret up to a second apart, and until both
  # have it they cannot read each other (so do the releases among themselves).
  # Nothing may be lost after that, the end of the grace included.
  read -r lost late < <(awk -v t="$t" '
    /bytes from/ { split($0, x, "icmp_seq="); split(x[2], y, " "); got[y[1] + 0] = 1
      at[y[1] + 0] = substr($1, 2, length($1) - 2) }
    END { last = t
      for (s = 1; s <= 150; s++)
        if (got[s]) last = at[s]
        else { lost++; if (last - t > 2.5) late++ }
      printf "%d %d\n", lost, late }' "$WORK/rot.ping")
  echo "  loss: across rotation and end of grace, a -> b ($m): $lost of 150, $late of them later than 2.5 s"
  ok "at most 15 of 150 lost at the change of the secret" test "$lost" -le 15
  ok "none lost after it, nor at the end of the grace" test "$late" = 0
  for n in a b c; do
    ok "after the grace $n holds no previous secret" bash -c "! grep -q '^previous' '$M/$n/secrets/mesh.secrets'"
  done
  no_loss "a -> b after the rotation ($m)" a "${IP[b]}"

  # a computer that missed two rotations: rekey
  stop a
  ctl "$lv" lighthouse rotate-secret --grace 1h --dir "$LHDIR" >>"$LOG/$OLD-cli.log" 2>&1
  epoch=$(epoch_of "$LHDIR")
  for n in b c; do
    eventually "$n ($(label "${VER[$n]}")) holds the middle secret, epoch $epoch" 20 status_has "$n" "^mesh secret: epoch $epoch\$"
  done
  # a released lighthouse goes by the key it last heard a computer under, so it
  # must hear each one under the middle secret before that one is dropped
  [ "$lv" = new ] || sleep 12
  ok "rotate-secret --grace 0 --force" bash -c "ip netns exec $P-inet '$(bin "$lv")' lighthouse rotate-secret --grace 0 --force --dir '$LHDIR' >>'$LOG/$OLD-cli.log' 2>&1"
  epoch=$(epoch_of "$LHDIR")
  for n in b c; do
    eventually "$n ($(label "${VER[$n]}")) picked up epoch $epoch, the change right after the other" 20 status_has "$n" "^mesh secret: epoch $epoch\$"
  done
  sleep 10   # (the lighthouse still answers the previous secret for a moment)
  local jstr
  jstr=$(ctl "$lv" lighthouse join-string --dir "$LHDIR" | grep -o 'meshd://[^ ]*' | head -1)
  ok "rekey of a ($(label "$av")) at the $(label "$lv") lighthouse" \
    bash -c "ip netns exec $P-a '$(bin "$av")' rekey '$jstr' --dir '$M/a' >>'$LOG/$OLD-cli.log' 2>&1"
  ok "... it has the lighthouse's epoch" test "$(epoch_of "$M/a")" = "$(epoch_of "$LHDIR")"
  up a "$av"
  eventually "a reaches b again" 40 reach a b
  keep_status
}

# ---------------------------------------------------------------------------
# 4 upgrade in place
# ---------------------------------------------------------------------------
# Two streams of pings run all the while, one reply every 100 ms: A to B
# (direct) and A to the LAN host behind C. After each step the longest silence
# of each stream since that step began is what the step cost.
now() { date +%s.%N; }
ago2() { date -d "-2 seconds" +%s.%N; }
stream() { # file from address
  ip netns exec "$P-$2" ping -D -n -i 0.1 "$3" >"$1" 2>&1 &
  EXTRA_PIDS+=($!)
  STREAMS+=($!)
}
gap() { # file since: the longest time without a reply from then to now, in ms
  awk -v from="$2" -v to="$(now)" '
    /bytes from/ { t = substr($1, 2, length($1) - 2) + 0
      if (t < from) next
      if (!last) last = from
      if (t - last > max) max = t - last
      last = t }
    END { if (!last) last = from; if (to - last > max) max = to - last
      printf "%d\n", max * 1000 }' "$1"
}
QUIET=500     # ms: with one reply every 100 ms, longer means packets were lost
step() { # desc ab-limit-ms lan-limit-ms command...
  local d=$1 abmax=$2 lanmax=$3 t ab lan; shift 3
  t=$(now)
  "$@"
  eventually "upgrade: $d: connected" 40 lh_up a
  # until both streams have answered again for two seconds
  local end=$((SECONDS + 45))
  while ((SECONDS < end)); do
    sleep 2
    [ "$(gap "$WORK/ab.ping" "$(ago2)")" -lt "$QUIET" ] &&
      [ "$(gap "$WORK/lan.ping" "$(ago2)")" -lt "$QUIET" ] && break
  done
  ab=$(gap "$WORK/ab.ping" "$t"); lan=$(gap "$WORK/lan.ping" "$t")
  echo "  upgrade: $d: longest silence a -> b $ab ms, a -> LAN $lan ms"
  ok "upgrade: $d: a -> b silent for at most $abmax ms ($ab)" test "$ab" -le "$abmax"
  ok "upgrade: $d: a -> LAN silent for at most $lanmax ms ($lan)" test "$lan" -le "$lanmax"
  eventually "upgrade: $d: a goes out through the exit node" 30 sees a 198.51.100.10
}
# (the other ends of a stream are not touched: nothing may be lost)
NONE=$QUIET
BACK=8000     # ms: an end of the stream is restarted
connections() { grep -c 'connected to lighthouse' "${MARK[$1]}"; }
more_connections() { [ "$(connections "$1")" -gt "$2" ]; }
# A computer notices only after half a minute of silence that the lighthouse
# was restarted. Another computer restarted within that time is out of its
# reach until then (with the release alone too), so each has to be back first.
swap_lighthouse() { # old|new
  local n
  local -A before
  for n in a b c; do before[$n]=$(connections "$n"); done
  lighthouse "$1"
  for n in a b c; do
    eventually "$n is back at the $(label "$1") lighthouse" 60 more_connections "$n" "${before[$n]}"
  done
}
swap() { # node old|new
  case $1 in
    lh) swap_lighthouse "$2" ;;
    a) up a "$2" --exit-node c ;;
    *) up "$1" "$2" ;;
  esac
}
upgrade() {
  info "$OLD upgrade in place"
  stop a b c d
  lighthouse old
  up c old; up b old; up a old --exit-node c
  eventually "a reaches b" 40 reach a b
  eventually "a shows b direct" 40 direct a b
  eventually "a reaches the LAN host" 40 ping_ip a "$LAN_HOST"
  eventually "a goes out through the exit node" 40 sees a 198.51.100.10
  STREAMS=()
  stream "$WORK/ab.ping" a "${IP[b]}"
  stream "$WORK/lan.ping" a "$LAN_HOST"
  sleep 3
  # control: the measure does see a loss
  local t; t=$(now)
  nsx nat1 nft add table ip ctl
  nsx nat1 nft add chain ip ctl f '{ type filter hook forward priority -10; }'
  nsx nat1 nft add rule ip ctl f drop
  sleep 2
  nsx nat1 nft delete table ip ctl
  sleep 2
  local g; g=$(gap "$WORK/ab.ping" "$t")
  ok "upgrade: control: 2 s of dropped packets show as silence ($g ms)" test "$g" -ge 1500
  t=$(now); sleep 3; g=$(gap "$WORK/ab.ping" "$t")
  ok "upgrade: control: left alone, the streams have no silence ($g ms)" test "$g" -lt "$QUIET"

  local n
  # lighthouse first
  step "lighthouse to new" $NONE $NONE swap lh new
  step "c to new" $NONE $BACK swap c new
  step "a to new" $BACK $BACK swap a new
  step "b to new" $BACK $NONE swap b new
  # and back: the release reads what this build wrote
  step "b back to $OLD" $BACK $NONE swap b old
  step "a back to $OLD" $BACK $BACK swap a old
  step "c back to $OLD" $NONE $BACK swap c old
  step "lighthouse back to $OLD" $NONE $NONE swap lh old
  # lighthouse last
  step "c to new (lighthouse last)" $NONE $BACK swap c new
  step "a to new (lighthouse last)" $BACK $BACK swap a new
  step "b to new (lighthouse last)" $BACK $NONE swap b new
  step "lighthouse to new (last)" $NONE $NONE swap lh new
  kill -TERM "${STREAMS[@]}" 2>/dev/null
  keep_status

  # what this build wrote, read by the release
  ok "upgrade: $OLD lists what the new lighthouse wrote" bash -c "ip netns exec $P-inet '$(bin old)' list --dir '$LHDIR' | grep -q '^c '"
  ok "upgrade: $OLD gives the same join string" test "$(ctl old lighthouse join-string --dir "$LHDIR" | grep -o 'meshd://[^ ]*')" = "$(ctl new lighthouse join-string --dir "$LHDIR" | grep -o 'meshd://[^ ]*')"
  for n in a b c; do
    eventually "upgrade: $OLD reads the status file of the new $n" 20 bash -c "ip netns exec $P-$n '$(bin old)' status --dir '$M/$n' | grep -q '^lighthouse: .* up'"
  done

  # killed, and the other version finds what it left
  kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
  # (new in this build: IPv6 is refused while the exit node is in use, and the
  # refusal stays after a kill until meshd removes it)
  if [ "$HAVE_V6" = 0 ]; then
    if [ "${COMPAT_NO_IPV6:-0}" = 1 ]; then
      skipped "$OLD: IPv6 rules when going back (no IPv6 support here)"
    else
      fail "$OLD: IPv6 rules when going back: no IPv6 support here (COMPAT_NO_IPV6=1 accepts that)"
    fi
  fi
  [ "$HAVE_V6" = 0 ] || ok "control: the killed new a left its two IPv6 rules" test "$(rules6)" = 2
  up a old --exit-node c
  eventually "kill -9 of the new a, then $OLD: connected" 40 lh_up a
  eventually "... and out through the exit node" 40 sees a 198.51.100.10
  stop a
  # The release knows nothing of this build's rule for the known computers, nor
  # of its refusal of IPv6: a known limit of going back after a crash. A start
  # and stop of this build, its remove-device, or a reboot removes them.
  echo "  NOTE: IPv4 rules left after $OLD started and stopped: $(rules4)"
  ok "... after stopping it that one rule of meshd's is left, and no other (known)" only_the_members_rule
  ok "... and no interface" bash -c "! ip -n $P-a link show mesh0 >/dev/null 2>&1"
  if [ "$HAVE_V6" = 1 ]; then
    echo "  NOTE: IPv6 rules left after $OLD started and stopped: $(rules6)"
    ok "... $OLD leaves the IPv6 rules of the killed new a in place (known)" test "$(rules6)" = 2
  fi
  # it does no harm: with it left behind, a member, the exit and a local network
  # inside the mesh range are reached
  ip netns add "$P-wl" && ip -n "$P-wl" link set lo up
  ip -n "$P-a" link add v-w type veth peer name eth0 netns "$P-wl"
  ip -n "$P-a" addr add 10.77.0.201/29 dev v-w
  ip -n "$P-a" link set v-w up
  ip -n "$P-wl" addr add 10.77.0.200/29 dev eth0
  ip -n "$P-wl" link set eth0 up
  up a old --exit-node c
  eventually "with the rule left behind, $OLD reaches a member" 40 reach a b
  eventually "... and the exit" 40 sees a 198.51.100.10
  # (a local network inside the mesh range: whatever $OLD does with it, it does
  # the same without the rule)
  sleep 6
  local with without
  with=$(lan_as_seen)
  ok "... with the rule there all along" test "$(rules4 | grep -c '^5099:')" = 1
  ip -n "$P-a" rule del priority 5099
  sleep 6
  without=$(lan_as_seen)
  echo "  NOTE: the local network under $OLD with the rule: $with; without: $without"
  ok "... and a local network inside the mesh range is reached as without it" test "$with" = "$without"
  stop a
  ip netns del "$P-wl"
  ip -n "$P-a" link del v-w 2>/dev/null
  up a new
  eventually "... this build starts" 40 lh_up a
  stop a
  ok "... and after its stop no policy rule of meshd is left" test -z "$(rules4)"
  [ "$HAVE_V6" = 0 ] || ok "... nor an IPv6 one" test "$(rules6)" = 0
  # the same, removed without a start: with the release's clean stop there is
  # no record of the killed run
  up a new --exit-node c
  eventually "new a again" 40 lh_up a
  eventually "... and out through the exit node" 40 sees a 198.51.100.10
  kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
  up a old --exit-node c
  eventually "kill -9 of the new a again, then $OLD" 40 lh_up a
  stop a
  ok "... the rule is left again" only_the_members_rule
  ok "remove-device of this build" nsx a "$(bin new)" remove-device --dir "$M/a"
  ok "... removes it" test -z "$(rules4)"
  [ "$HAVE_V6" = 0 ] || ok "... and the IPv6 ones" test "$(rules6)" = 0
  up a old --exit-node c
  eventually "$OLD a again" 40 lh_up a
  kill -KILL "${PID[a]}"; wait "${PID[a]}" 2>/dev/null; unset 'PID[a]'
  up a new --exit-node c
  eventually "kill -9 of the $OLD a, then the new one: connected" 40 lh_up a
  eventually "... and out through the exit node" 40 sees a 198.51.100.10
  stop a
  ok "... after stopping it no policy rule of meshd is left" bash -c "! ip netns exec $P-a ip -4 rule show | grep -Eq 'fwmark 0xcabc|51900'"
}

# a's IPv4 policy rules of meshd, and whether all of them are the one for the
# known computers (mesh 10.77.0.0/24, the default table and mark)
rules4() { nsx a ip -4 rule show | grep -E 'fwmark 0xcabc|51900'; }
only_the_members_rule() {
  local left
  left=$(rules4)
  [ "$(grep -c . <<<"$left")" = 1 ] &&
    grep -Eq '^5099:[[:space:]]+not from all to 10\.77\.0\.0/24 fwmark 0xcabc lookup 51900 suppress_prefixlength 0 *$' <<<"$left"
}
lan_as_seen() {
  local answers=no
  ping_ip a 10.77.0.200 >/dev/null 2>&1 && answers=yes
  echo "$(nsx a ip -4 route get 10.77.0.200 | head -1 | grep -o 'dev [^ ]*'), answers: $answers"
}
# a's IPv6 policy rules of meshd (none on a kernel without IPv6)
rules6() { nsx a ip -6 rule show 2>/dev/null | grep -Ec '^319(00|02):'; }
HAVE_V6=0; [ -e /proc/net/if_inet6 ] && HAVE_V6=1

# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
for OLD in "${OLDS[@]}"; do
  info "meshd $OLD against $($MESHD --version)"
  ok "the released program is $OLD" bash -c "[ \"\$(ip netns exec $P-inet '$(released "$OLD")' --version)\" = 'meshd $OLD' ]"
  RENEWAL=0
  if [ "$OLD" != 0.8.0 ]; then
    RENEWAL=1
    renew_mesh 1 r1 new old
    renew_mesh 2 r2 old new
  else
    skip "$OLD: renewal: it has none"
  fi

  new_mesh "$WORK/$OLD" old
  VER[lh]=old
  lighthouse old
  enroll_abc "$JOIN" old
  battery old new new new
  battery new old old old
  battery new new old old
  battery old old new new
  join_revoke new old old new
  join_revoke old new new old
  rotation new old new old
  rotation old new old new
  upgrade

  # a mesh that this build sets up, with computers of the release
  info "$OLD: a mesh of this build with computers of $OLD"
  stop a b c d lh
  new_mesh "$WORK/$OLD-fresh" new
  lighthouse new
  VER[lh]=new
  enroll_abc "$JOIN" old
  all_up new old old old
  eventually "a reaches b" 40 reach a b
  eventually "a shows b direct" 40 direct a b
  names a c
  stop a b c lh

  if [ "$RENEWAL" = 1 ]; then
    info "$OLD: renewal, the computers' own requests"
    renew_judge 1 old
    renew_judge 2 new
  fi
done

info "the logs"
check_logs

echo
echo "$PASSES passed, $FAILS failed, $SKIPS skipped"
[ "$FAILS" = 0 ]
