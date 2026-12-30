# What the macOS end-to-end scripts share (sourced, not run): the lighthouse,
# the computers, the checks, and putting the machine back.
#
# The real `meshd up` and a real lighthouse run on this machine. The other
# computers are tests/macos/player.rs: the engine with a virtual device, which
# answers ping, DNS and TCP from user space and can send its own. The computers
# meet on the address of the default interface, so meshd's socket is bound to
# it (IP_BOUND_IF) as in real use; the lighthouse has an address of its own.
#
# The scripts also run on Linux (a trial without a Mac, in a network namespace
# with a default route).

MESHD=${MESHD:-$HERE/../../target/debug/meshd}
PLAYER=${PLAYER:-$(dirname "$MESHD")/examples/player}
PORT=${PORT:-41830}
TCPPORT=$((PORT + 1))
ECHOPORT=$((PORT + 2))
OS=$(uname -s)

if [ "$(id -u)" != 0 ]; then echo "run as root (sudo)" >&2; exit 2; fi
if [ ! -x "$MESHD" ] || [ ! -x "$PLAYER" ]; then
  echo "need $MESHD and $PLAYER (cargo build && cargo build --example player)" >&2; exit 2
fi

# ---- what differs between the two systems -----------------------------------
if [ "$OS" = Darwin ]; then
  DEFAULT_IF=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2 }')
  IP=$(ipconfig getifaddr "$DEFAULT_IF" 2>/dev/null)
  ping1() { ping -c1 -t2 "$@"; }
  route_iface() { route -n get "$1" 2>/dev/null | awk '/interface:/ { print $2 }'; }
  flush_names() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null; }
  links() { ifconfig -l; }
  add_address() { ifconfig "$DEFAULT_IF" alias "$1" 255.255.255.255; }
  del_address() { ifconfig "$DEFAULT_IF" -alias "$1"; }
else
  DEFAULT_IF=$(ip -4 route show default | awk '{ print $5; exit }')
  IP=$(ip -4 -o addr show dev "$DEFAULT_IF" | awk '{ sub("/.*", "", $4); print $4; exit }')
  ping1() { ping -c1 -W2 "$@"; }
  route_iface() { ip -4 route get "$1" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }
  flush_names() { :; }
  links() { ip -o link | awk -F': ' '{ print $2 }'; }
  add_address() { ip addr add "$1/32" dev "$DEFAULT_IF"; }
  del_address() { ip addr del "$1/32" dev "$DEFAULT_IF"; }
fi
if [ -z "$IP" ]; then echo "no address on a default interface" >&2; exit 2; fi
# The lighthouse has an address of its own on this machine: meshd takes no
# computer's endpoint on the lighthouse's address.
LHIP=${LHIP:-198.18.77.1}

if [ "$OS" = Darwin ]; then
  PF_TEST=com.apple/meshd-test
  PF_TOKEN=""
  pf_load() { # rules
    echo "$1" | pfctl -a "$PF_TEST" -f - >/dev/null 2>&1 || return 1
    [ -n "$PF_TOKEN" ] || PF_TOKEN=$(pfctl -E 2>&1 | sed -n 's/^Token : *//p')
  }
  unfilter() {
    pfctl -a "$PF_TEST" -F all >/dev/null 2>&1
    [ -n "$PF_TOKEN" ] && pfctl -X "$PF_TOKEN" >/dev/null 2>&1
    PF_TOKEN=""
    dnctl -q flush 2>/dev/null
  }
  # no UDP to or from this port
  block_udp_port() {
    pf_load "block drop quick proto udp from any to any port = $1"
  }
  # this share (0.05) of the datagrams to and from this port is lost
  lose_udp_port() { # port share
    dnctl pipe 1 config plr "$2" &&
      pf_load "dummynet in quick proto udp from any to any port = $1 pipe 1"
  }
else
  nft_load() { nft -f - <<NFT
table ip meshd-test {
  chain input { type filter hook input priority -10; policy accept; $1; }
}
NFT
  }
  unfilter() { nft delete table ip meshd-test 2>/dev/null; }
  block_udp_port() { nft_load "udp dport $1 drop; udp sport $1 drop"; }
  lose_udp_port() {
    local n; n=$(awk -v s="$2" 'BEGIN { printf "%d", s * 1000 }')
    nft_load "udp dport $1 numgen random mod 1000 < $n drop; udp sport $1 numgen random mod 1000 < $n drop"
  }
fi

# Another network and back (the default route moves to a second interface), and
# another VPN: a second tunnel that takes routes.
VPN_IF=""
VPN_PID=""
NET2=""
REAL_GW=""
if [ "$OS" = Darwin ]; then
  REAL_GW=$(route -n get default 2>/dev/null | awk '/gateway:/ { print $2 }')
  route_snapshot() {
    netstat -rn -f inet | awk '$1 == "default" || $1 ~ /^(0|128\.0|128)\/1$/ || $1 ~ /^10\.(77|99)/ || $4 ~ /^utun/ { print $1, $2, $3, $4 }' | sort
  }
  other_network() {
    ifconfig feth7 create && ifconfig feth8 create && ifconfig feth7 peer feth8 &&
      ifconfig feth7 inet 10.200.0.1/24 up && ifconfig feth8 up || return 1
    NET2=1
    route -n delete default >/dev/null && route -n add default 10.200.0.2 >/dev/null
  }
  first_network() {
    [ -n "$NET2" ] || return 0
    route -n delete default >/dev/null 2>&1
    route -n add default "$REAL_GW" >/dev/null 2>&1
    ifconfig feth7 destroy; ifconfig feth8 destroy
    NET2=""
  }
  vpn_up() {
    : >"$WORK/vpn.log"
    python3 -I "$HERE/macos_utun.py" >"$WORK/vpn.log" 2>&1 &
    VPN_PID=$!
    for _ in $(seq 1 50); do
      VPN_IF=$(head -1 "$WORK/vpn.log")
      case "$VPN_IF" in utun*) return 0 ;; esac
      sleep 0.1
    done
    return 1
  }
  vpn_takes() { # network
    route -n delete -net "$1" >/dev/null 2>&1
    route -n add -net "$1" -interface "$VPN_IF" >/dev/null
  }
  vpn_gives() { route -n delete -net "$1" -interface "$VPN_IF" >/dev/null 2>&1; }
  vpn_takes_default() { route -n delete default >/dev/null && route -n add default -interface "$VPN_IF" >/dev/null; }
  vpn_gives_default() { route -n delete default >/dev/null 2>&1; route -n add default "$REAL_GW" >/dev/null; }
else
  REAL_GW=$(ip -4 route show default | awk '{ print $3; exit }')
  route_snapshot() { ip -4 route show table main | sed 's/ *$//' | sort; }
  other_network() {
    ip link add meshd-net2 type veth peer name meshd-net2p && ip link set meshd-net2p up && ip addr add 10.200.0.1/24 dev meshd-net2 &&
      ip link set meshd-net2 up || return 1
    NET2=1
    ip route replace default via 10.200.0.2 dev meshd-net2
  }
  first_network() {
    [ -n "$NET2" ] || return 0
    ip route replace default via "$REAL_GW" dev "$DEFAULT_IF"
    ip link del meshd-net2
    NET2=""
  }
  vpn_up() {
    VPN_IF=meshd-vpn
    ip link add "$VPN_IF" type veth peer name "${VPN_IF}p" && ip link set "${VPN_IF}p" up &&
      ip addr add 10.66.66.1/32 dev "$VPN_IF" && ip link set "$VPN_IF" up && VPN_PID=link
  }
  vpn_takes() { ip route replace "$1" dev "$VPN_IF"; }
  vpn_gives() { ip route del "$1" dev "$VPN_IF" 2>/dev/null; }
  vpn_takes_default() { ip route replace default dev "$VPN_IF"; }
  vpn_gives_default() { ip route replace default via "$REAL_GW" dev "$DEFAULT_IF"; }
fi
vpn_down() {
  [ -n "$VPN_PID" ] || return 0
  if [ "$OS" = Darwin ]; then kill "$VPN_PID" 2>/dev/null; wait "$VPN_PID" 2>/dev/null
  else ip link del "$VPN_IF"; fi
  VPN_PID=""
}

WORK=$(mktemp -d /tmp/meshd-peers.XXXXXX)
PASSES=0
FAILS=0
LH_PID=""
UP_PID=""
ECHO_PID=""
WATCHDOG=""
CAPTURES=""
PLAYER_PIDS=()
PLAYERS=()
BASE_ROUTES=""
PREV_FWD=""

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
info() { echo "---- $*"; }
eventually() { # desc seconds cmd...
  local d=$1 t=$2; shift 2
  local start=$SECONDS
  while ((SECONDS <= start + t)); do
    if "$@" >/dev/null 2>&1; then pass "$d ($((SECONDS - start)) s)"; return 0; fi
    sleep 0.5
  done
  fail "$d (gave up after ${t}s)"; return 1
}
stop_after() { [ "${STOP_AFTER:-}" != "$1" ] || { echo "stopping after $1"; finish; }; }

dump() {
  echo
  echo "================ diagnostics ================"
  local f
  for f in "$WORK"/*.log; do [ -f "$f" ] && { echo "----- $f"; tail -n 40 "$f"; }; done
  echo "----- status"; cat "$WORK/run/status" 2>&1
  if [ "$OS" = Darwin ]; then
    echo "----- routes"; netstat -rn -f inet 2>&1 | head -40
    echo "----- pf"; pfctl -a com.apple/meshd -s nat 2>&1; pfctl -a com.apple/meshd -s rules 2>&1
  else
    echo "----- routes"; ip route show table all 2>&1 | head -40
  fi
}

finish() {
  if ((FAILS > 0)); then dump; fi
  echo
  echo "$PASSES passed, $FAILS failed"
  ((FAILS == 0)) && exit 0
  exit 1
}

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  [ -n "$UP_PID" ] && kill -TERM "$UP_PID" 2>/dev/null
  [ -n "$LH_PID" ] && kill -TERM "$LH_PID" 2>/dev/null
  [ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null
  [ ${#PLAYER_PIDS[@]} -gt 0 ] && kill "${PLAYER_PIDS[@]}" 2>/dev/null
  [ -n "$CAPTURES" ] && kill $CAPTURES 2>/dev/null
  disarm_watchdog
  first_network
  vpn_down
  if [ -n "$UP_PID" ]; then
    for _ in $(seq 1 30); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 1; done
    kill -KILL "$UP_PID" 2>/dev/null
  fi
  if grep -q '# meshd-peers$' /etc/hosts; then
    cp /etc/hosts "$WORK/hosts.now"
    grep -v '# meshd-peers$' "$WORK/hosts.now" >/etc/hosts
  fi
  del_address "$LHIP" 2>/dev/null
  unfilter
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# while an exit node is on, this machine is cut off from the internet
arm_watchdog() { # seconds
  ( sleep "$1" || exit 0
    echo "WATCHDOG: taking meshd out" >>"$WORK/watchdog.log"
    pkill -KILL -f "$MESHD up --dir $WORK/nodes/mac"
    if [ "$OS" = Darwin ]; then
      route -n delete -net 0.0.0.0/1; route -n delete -net 128.0.0.0/1
      route -n delete -ifscope "$DEFAULT_IF" -net default
      route -n delete default; route -n add default "$REAL_GW"
    else
      ip route replace default via "$REAL_GW" dev "$DEFAULT_IF"
    fi ) >/dev/null 2>&1 &
  WATCHDOG=$!
}
disarm_watchdog() {
  [ -n "$WATCHDOG" ] || return 0
  pkill -P "$WATCHDOG" 2>/dev/null; kill "$WATCHDOG" 2>/dev/null; wait "$WATCHDOG" 2>/dev/null
  WATCHDOG=""
  if [ -s "$WORK/watchdog.log" ]; then fail "the watchdog had to step in"; : >"$WORK/watchdog.log"; fi
}

# ---- lighthouse, computers --------------------------------------------------
JOIN=""
init_mesh() { # [endpoint] [command-prefix...]
  local at=${1:-$LHIP:$PORT}; [ $# -gt 0 ] && shift
  add_address "$LHIP" || { fail "an address for the lighthouse"; finish; }
  "$@" "$MESHD" lighthouse init --dir "$WORK/lh" --network 10.77.0.0/24 --endpoint "$at" >"$WORK/init.out" 2>&1
  JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
  if [ -z "$JOIN" ]; then cat "$WORK/init.out"; fail "lighthouse init printed a join string"; finish; fi
}

start_lighthouse() {
  "$MESHD" lighthouse run --dir "$WORK/lh" --listen "$LHIP:$PORT" --listen-tcp "$LHIP:$TCPPORT" >>"$WORK/lighthouse.log" 2>&1 &
  LH_PID=$!
  eventually "the lighthouse is listening" 10 grep -q "listening on" "$WORK/lighthouse.log"
}

ADDR=""
mesh_ip() { "$MESHD" list --dir "$WORK/lh" | awk -v n="$1" '$1 == n' | grep -o '10\.77\.0\.[0-9]*' | head -1; }
enroll() { # name approve-args...
  local name=$1; shift
  "$MESHD" join "$JOIN" --name "$name" --dir "$WORK/nodes/$name" --poll-ms 300 >"$WORK/join-$name.log" 2>&1 &
  local pid=$! code=""
  for _ in $(seq 1 100); do
    code=$("$MESHD" pending --dir "$WORK/lh" | awk -v n="$name" '$1 == n { print $3 }')
    [ -n "$code" ] && break
    sleep 0.2
  done
  ${APPROVE_AS:-} "$MESHD" approve "$name" --code "$code" --dir "$WORK/lh" "$@" >"$WORK/approve-$name.log" 2>&1
  if ! wait "$pid"; then cat "$WORK/join-$name.log" "$WORK/approve-$name.log"; fail "$name enrolled"; finish; fi
}
configure() { # name line...: put settings at the top of a config.toml
  local f="$WORK/nodes/$1/config.toml" line; shift
  for line in "$@"; do
    { echo "$line"; grep -v "^${line%% *} *=" "$f"; } >"$f.new"
    mv "$f.new" "$f"
  done
}

start_player() { # name
  "$PLAYER" "$WORK/nodes/$1" "$IP" >>"$WORK/player-$1.log" 2>&1 &
  PLAYER_PIDS+=($!)
  PLAYERS+=("$1")
}
stop_player() { # name
  local i
  for i in "${!PLAYERS[@]}"; do
    if [ "${PLAYERS[$i]}" = "$1" ]; then
      kill "${PLAYER_PIDS[$i]}" 2>/dev/null; wait "${PLAYER_PIDS[$i]}" 2>/dev/null
      unset "PLAYERS[$i]" "PLAYER_PIDS[$i]"
    fi
  done
}
# what a played computer sends by itself
probes() { # name line...
  local f="$WORK/nodes/$1/probes"; shift
  : >"$f"
  local l
  for l in "$@"; do echo "$l" >>"$f"; done
}
forget() { : >"$WORK/player-$1.log"; }
heard() { grep -q -- "$2" "$WORK/player-$1.log"; }

start_up() { # [args...]
  rm -f "$WORK/run/status"
  : >"$WORK/up.log"
  "$MESHD" up --dir "$WORK/nodes/mac" "$@" >>"$WORK/up.log" 2>&1 &
  UP_PID=$!
}
stop_up() {
  [ -n "$UP_PID" ] || return 0
  kill -TERM "$UP_PID"
  for _ in $(seq 1 30); do kill -0 "$UP_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$UP_PID" 2>/dev/null; then
    kill -KILL "$UP_PID"; fail "meshd up exits within 30 s of SIGTERM"
  fi
  wait "$UP_PID" 2>/dev/null
  UP_PID=""
}
kill_up() { kill -KILL "$UP_PID"; wait "$UP_PID" 2>/dev/null; UP_PID=""; }
is_up() { grep -q " is up as " "$WORK/up.log"; }
status() { "$MESHD" status --dir "${NODE_DIR:-$WORK/nodes/mac}" 2>/dev/null; }
status_has() { status | grep -q -- "$1"; }
lighthouse_up() {
  grep -q "^pid: $UP_PID\$" "$WORK/run/status" 2>/dev/null && grep -q '^lighthouse: .* up' "$WORK/run/status"
}
peer_path() { status | awk -v p="$1" '$1 == p { print $3 }'; }
path_is() { [ "$(peer_path "$1")" = "$2" ]; }
lighthouse_away() { ! status | grep -q '^lighthouse: .* up'; }

# TCP to ADDR PORT: one line out, the echo back (the player says who it is and
# which source it saw)
tcp_echo() { # addr port
  python3 -I -c '
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)
s.settimeout(3)
s.sendall(b"hello\n")
got = b""
while not got.endswith(b"hello\n"):
    d = s.recv(2000)
    if not d:
        sys.exit(1)
    got += d
print(got.decode().strip())
' "$@"
}
echo_from() { # addr port name source
  [ "$(tcp_echo "$1" "$2")" = "$3 saw $4: hello" ]
}
dns_to() { # server: one query for example.com, any answer
  python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect((sys.argv[1], 53))
s.send(b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01")
a = s.recv(2000)
sys.exit(0 if a[:2] == b"\x12\x34" and a[6:8] != b"\0\0" else 1)
' "$1"
}

