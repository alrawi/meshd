#!/usr/bin/env bash
# End-to-end test of remembered computers with network namespaces. Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/away.sh
#
# Needs: iproute2 and ping. Two computers that can reach each other directly
# meet through the lighthouse. Then the lighthouse is stopped and both computers
# are restarted: they find each other from peers.cache.
#
#   A ---- router with the lighthouse ---- B
#
# KEEP=1 keeps the working directory (state and logs).
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=ma                       # namespace name prefix
LH_IP=198.51.100.1

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip ping; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-away.XXXXXX)
declare -A PID
PASSES=0
FAILS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }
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
    sleep 1
  done
  fail "$d (gave up after ${t}s)"; return 1
}

cleanup() {
  local rc=$? n ns f
  trap '' INT TERM HUP; trap - EXIT
  for n in "${!PID[@]}"; do kill -TERM "${PID[$n]}" 2>/dev/null; done
  sleep 1
  for n in "${!PID[@]}"; do kill -KILL "${PID[$n]}" 2>/dev/null; done
  for ns in lh a b; do ip netns del "$P-$ns" 2>/dev/null; rm -rf "/etc/netns/$P-$ns"; done
  if [ "$FAILS" != 0 ]; then
    for f in "$WORK"/*.log "$WORK"/run-*/status; do [ -f "$f" ] && { echo "----- $f"; tail -n 40 "$f"; }; done
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

for ns in lh a b; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces (need root and iproute2)" >&2; exit 2; }
  ip -n "$P-$ns" link set lo up
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$ns" && cp /etc/hosts "/etc/netns/$P-$ns/hosts"
done
join_link() { # computer third-octet
  ip link add "$1-lh" type veth peer name "lh-$1" || exit 2
  ip link set "$1-lh" netns "$P-$1"
  ip link set "lh-$1" netns "$P-lh"
  ip -n "$P-$1" addr add "10.$2.0.2/24" dev "$1-lh"; ip -n "$P-$1" link set "$1-lh" up
  ip -n "$P-lh" addr add "10.$2.0.1/24" dev "lh-$1"; ip -n "$P-lh" link set "lh-$1" up
  ip -n "$P-$1" route add default via "10.$2.0.1"
}
join_link a 1
join_link b 2
ip -n "$P-lh" addr add "$LH_IP/32" dev lo
nsx lh sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'

LH=$WORK/lh
info "a lighthouse and two computers"
"$MESHD" lighthouse init --dir "$LH" --network 10.77.0.0/24 --endpoint "$LH_IP:51820" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
[ -n "$JOIN" ] || { cat "$WORK/init.out"; fail "lighthouse init"; exit 1; }
start_lighthouse() {
  ip netns exec "$P-lh" "$MESHD" lighthouse run --dir "$LH" --listen "$LH_IP:51820" >>"$WORK/lighthouse.log" 2>&1 &
  PID[lh]=$!
}
start_lighthouse
for n in a b; do
  ip netns exec "$P-$n" "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/$n" --poll-ms 500 >"$WORK/join-$n.log" 2>&1 &
  PID[join-$n]=$!
done
code() { "$MESHD" pending --dir "$LH" | awk -v n="$1" '$1 == n { print $3 }'; }
has_pending() { [ -n "$(code "$1")" ]; }
for n in a b; do
  eventually "the request of $n is pending" 20 has_pending "$n"
  ok "approved" "$MESHD" approve "$n" --code "$(code "$n")" --dir "$LH"
  eventually "$n has its certificate" 20 test -f "$WORK/$n/node.cert"
  mkdir -p "$WORK/run-$n"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run-$n\"|" "$WORK/$n/config.toml"
  grep -q '^runtime_dir' "$WORK/$n/config.toml" || printf 'runtime_dir = "%s"\n' "$WORK/run-$n" >>"$WORK/$n/config.toml"
done
up() {
  ip netns exec "$P-$1" "$MESHD" up --dir "$WORK/$1" >>"$WORK/$1.log" 2>&1 &
  PID[$1]=$!
}
down() { kill -TERM "${PID[$1]}" 2>/dev/null; wait "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }
up a; up b
ip_of() { grep -o 'is 10\.77\.0\.[0-9]*' "$WORK/join-$1.log" | awk '{print $2}'; }
A=$(ip_of a); B=$(ip_of b)
a_to_b() { nsx a ping -c1 -W1 "$B"; }
b_to_a() { nsx b ping -c1 -W1 "$A"; }
direct() { grep -E "^  $2 .* direct " "$WORK/run-$1/status"; }
eventually "a reaches b" 30 a_to_b
eventually "directly" 30 direct a b
eventually "and b knows a directly" 30 direct b a

info "names"
eventually "a.mesh and b.mesh are in the hosts file of a" 10 nsx a grep -q "^$B.b\.mesh$" /etc/hosts
ok "ping by name" nsx a ping -c1 -W2 b.mesh
ok "its own name too" nsx a ping -c1 -W2 a.mesh
ok "the other lines are as they were" bash -c "sed '/^# meshd mesh0 begin/,/^# meshd mesh0 end/d' '/etc/netns/$P-a/hosts' | cmp -s - /etc/hosts"

info "the lighthouse goes away; both computers restart"
down lh
down a; down b
ok "a clean stop takes the names out again" cmp -s "/etc/netns/$P-a/hosts" /etc/hosts
ok "peers.cache is kept, for root only" bash -c "[ \"\$(stat -c %a '$WORK/a/peers.cache')\" = 600 ]"
up a; up b
eventually "a reaches b again" 15 a_to_b
eventually "b reaches a" 5 b_to_a
ok "the names are there without the lighthouse" nsx a ping -c1 -W2 b.mesh
shows_remembered() { grep -E "^  b .*\(remembered\)" "$WORK/run-a/status"; }
eventually "meshd status says b is remembered" 10 shows_remembered

info "the lighthouse comes back"
start_lighthouse
listed() { grep -q '^lighthouse: .* up (udp)' "$WORK/run-a/status" && ! grep -q '(remembered)' "$WORK/run-a/status"; }
eventually "its list counts again" 30 listed
eventually "ping still works" 10 a_to_b

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
