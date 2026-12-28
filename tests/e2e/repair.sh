#!/usr/bin/env bash
# End-to-end test of `repair` with network namespaces and the kernel's own TCP.
# Run as root:
#
#     cargo build --release && sudo -E env "PATH=$PATH" MESHD=target/release/meshd tests/e2e/repair.sh
#
# Needs: iproute2 (ip, tc), ping and python3, and a kernel with netem: without it the
# script says so and ends well, except in CI (CI set), where that is a failure.
# Takes about two minutes.
#
#   A ---- access link ---- router with the lighthouse ---------- B
#
# The access link of A is a slow one (20 Mbit/s down, 8 up, 35 ms each way);
# first without loss, then losing 2 % in bursts. A downloads from B through the
# mesh, with `repair` off on both and on at A alone (B follows). Checked: with
# loss, on is at least 3 times off; without, at least 95 % of it.
#
# EMULATOR=/path/to/badlink uses that program for the access link instead of
# netem (arguments: ns1 if1 ns2 if2 up down outage seed; a direction is
# "mbit,delay_ms,queue_ms,loss,burst"; it says "ready" when the interfaces are
# there). KEEP=1 keeps the working directory (state and logs).
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
EMULATOR=${EMULATOR:-}
P=mr                       # namespace name prefix
LH_IP=198.51.100.1
SECONDS_EACH=${SECONDS_EACH:-25}

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip tc ping python3 awk; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-repair.XXXXXX)
PIDS=()
NODES=()
PASSES=0
FAILS=0

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }
nsx() { local ns=$1; shift; ip netns exec "$P-$ns" "$@"; }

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
  local rc=$? pid ns f
  trap '' INT TERM HUP; trap - EXIT
  for pid in "${PIDS[@]}" "${NODES[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for pid in "${PIDS[@]}" "${NODES[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  for ns in a mid b; do ip netns del "$P-$ns" 2>/dev/null; rm -rf "/etc/netns/$P-$ns"; done
  if [ "$FAILS" != 0 ] || [ "$rc" != 0 ]; then
    for f in "$WORK"/*.log "$WORK"/run-?/status; do
      [ -f "$f" ] && { echo "----- $f"; tail -n 40 "$f"; }
    done
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

for ns in a mid b; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces" >&2; exit 2; }
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$ns" && cp /etc/hosts "/etc/netns/$P-$ns/hosts"
  ip -n "$P-$ns" link set lo up
done
if [ -z "$EMULATOR" ] && ! nsx a tc qdisc add dev lo root netem delay 1ms 2>"$WORK/netem.err"; then
  echo "SKIP: this kernel has no netem ($(head -n1 "$WORK/netem.err"))"
  [ -z "${CI:-}" ] || { echo "FAIL: CI must run this test"; exit 1; }
  exit 0
fi
nsx a tc qdisc del dev lo root 2>/dev/null

veth() { # ns1 if1 ns2 if2
  ip link add "$2" type veth peer name "$4" || exit 2
  ip link set "$2" netns "$P-$1"
  ip link set "$4" netns "$P-$3"
}
address() { # ns if addr
  ip -n "$P-$1" addr add "$3" dev "$2"; ip -n "$P-$1" link set "$2" up
}

# The access link, without loss or with it. netem's limit counts what it is
# delaying too: what is in flight on the wire and 200 ms of queue.
access_link() { # loss: 0 or 1
  if [ -n "$EMULATOR" ]; then
    local l=0,1
    [ "$1" = 1 ] && l=0.02,3
    [ -n "${LINK_PID:-}" ] && { kill -TERM "$LINK_PID" 2>/dev/null; wait "$LINK_PID" 2>/dev/null; }
    "$EMULATOR" "$P-a" a-m "$P-mid" m-a "8,35,200,$l" "20,35,200,$l" 0,0 1 >"$WORK/link.log" 2>&1 &
    LINK_PID=$!
    PIDS+=("$LINK_PID")
    for _ in $(seq 50); do grep -q ready "$WORK/link.log" && break; sleep 0.1; done
    address a a-m 10.1.0.2/24
    address mid m-a 10.1.0.1/24
    ip -n "$P-a" route replace default via 10.1.0.1
  else
    # (2 % lost, in bursts of 3 on average)
    local loss=()
    [ "$1" = 1 ] && loss=(loss gemodel 0.68% 33.3%)
    nsx a tc qdisc replace dev a-m root netem delay 35ms rate 8mbit limit 170 "${loss[@]}" || exit 2
    nsx mid tc qdisc replace dev m-a root netem delay 35ms rate 20mbit limit 420 "${loss[@]}" || exit 2
  fi
}

info "building the topology"
if [ -z "$EMULATOR" ]; then
  veth a a-m mid m-a
  address a a-m 10.1.0.2/24
  address mid m-a 10.1.0.1/24
  ip -n "$P-a" route add default via 10.1.0.1
fi
veth b b-m mid m-b
address b b-m 10.2.0.2/24
address mid m-b 10.2.0.1/24
address mid lo "$LH_IP/32"
ip -n "$P-b" route add default via 10.2.0.1
nsx mid sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
access_link 0

info "lighthouse and two nodes"
"$MESHD" lighthouse init --dir "$WORK/lh" --network 10.77.0.0/24 --endpoint "$LH_IP:51820" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
[ -n "$JOIN" ] || { cat "$WORK/init.out"; fail "lighthouse init"; exit 1; }
ip netns exec "$P-mid" "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LH_IP:51820" >"$WORK/lighthouse.log" 2>&1 &
PIDS+=($!)

pending_code() { "$MESHD" pending --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $3 }'; }
has_pending() { [ -n "$(pending_code "$1")" ]; }
for n in a b; do
  ip netns exec "$P-$n" "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/$n" --poll-ms 500 >"$WORK/join-$n.log" 2>&1 &
  joinpid=$!; PIDS+=("$joinpid")
  eventually "request from $n is pending" 30 has_pending "$n" || exit 1
  "$MESHD" approve "$n" --code "$(pending_code "$n")" --dir "$WORK/lh" >/dev/null 2>&1
  if wait "$joinpid"; then pass "join of $n"; else fail "join of $n"; exit 1; fi
  mkdir -p "$WORK/run-$n"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run-$n\"|" "$WORK/$n/config.toml"
done
mesh_ip() { grep -o 'is [0-9.]* on the mesh' "$WORK/join-$1.log" | awk '{print $2}'; }
A_IP=$(mesh_ip a); B_IP=$(mesh_ip b)

stop_nodes() {
  for pid in "${NODES[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  for pid in "${NODES[@]}"; do wait "$pid" 2>/dev/null; done
  NODES=()
}
start_nodes() { # repair: "on" (A on, B as it comes) or "off" (both)
  local n
  for n in a b; do
    sed -i '/^repair = /d' "$WORK/$n/config.toml"
    [ "$1" = off ] && sed -i '1i repair = "off"' "$WORK/$n/config.toml"
    [ "$1$n" = ona ] && sed -i '1i repair = "on"' "$WORK/$n/config.toml"
    ip netns exec "$P-$n" "$MESHD" up --dir "$WORK/$n" >"$WORK/$n-$1.log" 2>&1 &
    NODES+=($!)
  done
}
# (the path is made by traffic)
direct() {
  nsx a ping -c1 -W1 "$B_IP" >/dev/null 2>&1
  "$MESHD" status --dir "$WORK/a" 2>/dev/null | grep -q "^  b .* direct "
}

# What A receives from B over TCP in the mesh, in Mbit/s.
download() {
  cat >"$WORK/send.py" <<'PY'
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
# CUBIC, which takes a loss for a full queue and is what repairing is for; a BBR
# sender hardly slows down for 2 % loss to begin with (accepted sockets inherit)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"cubic")
s.bind((sys.argv[1], 5001))
s.listen(1)
print("ready", flush=True)
s.settimeout(30)
c, _ = s.accept()
block = bytes(65536)
try:
    while True:
        c.sendall(block)
except OSError:
    pass
PY
  cat >"$WORK/receive.py" <<'PY'
import socket, sys, time
s = socket.create_connection((sys.argv[1], 5001), timeout=30)
s.settimeout(5)
got, start = 0, time.monotonic()
while time.monotonic() - start < float(sys.argv[2]):
    try:
        d = s.recv(65536)
    except TimeoutError:
        continue
    if not d:
        break
    got += len(d)
print("%.2f" % (got * 8 / (time.monotonic() - start) / 1e6))
PY
  ip netns exec "$P-b" python3 -I "$WORK/send.py" "$B_IP" >"$WORK/send.log" 2>&1 &
  local server=$!
  for _ in $(seq 100); do grep -q ready "$WORK/send.log" && break; sleep 0.1; done
  nsx a timeout $((SECONDS_EACH + 40)) python3 -I "$WORK/receive.py" "$B_IP" "$SECONDS_EACH"
  kill "$server" 2>/dev/null
  wait "$server" 2>/dev/null
}

declare -A MBIT
for loss in 0 1; do
  for repair in off on; do
    stop_nodes
    # one run must not start with what TCP learned in the one before
    for ns in a b; do nsx "$ns" ip tcp_metrics flush >/dev/null 2>&1; done
    access_link "$loss"
    start_nodes "$repair"
    eventually "loss $loss, repair $repair: A has a direct path to B" 60 direct || exit 1
    MBIT[$loss$repair]=$(download)
    echo "loss $loss, repair $repair: ${MBIT[$loss$repair]:-nothing} Mbit/s"
    sleep 1
    line=$("$MESHD" status --dir "$WORK/a" 2>/dev/null | grep '^    repair: ')
    echo "status of A:${line:- (no repair line)}"
    case "$repair:$line" in
      off:) pass "switched off, the status says nothing of repair" ;;
      off:*) fail "switched off, the status says: $line" ;;
      on:*"asked for by this computer"*) pass "the status has a repair line" ;;
      *) fail "no repair line in the status" ;;
    esac
  done
done

at_least() { # desc on off factor
  if awk -v on="$2" -v off="$3" -v k="$4" 'BEGIN { exit !(off > 0 && on >= k * off) }'; then
    pass "$1: $2 Mbit/s with repair, $3 without"
  else
    fail "$1: $2 Mbit/s with repair, $3 without (wanted $4 times)"
  fi
}
at_least "a lossy link, at least 3 times" "${MBIT[1on]}" "${MBIT[1off]}" 3
at_least "a clean link, at least 95 %" "${MBIT[0on]}" "${MBIT[0off]}" 0.95

echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
