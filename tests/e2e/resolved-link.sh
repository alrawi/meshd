#!/usr/bin/env bash
# systemd-resolved asks a link's own name server by that link, past an exit
# node. meshd says so in its status, and INSTALL.md says what to set against
# it. This runs both ends and a resolved of its own, and looks at where each
# question comes from. Run as root:
#
#     cargo build && sudo tests/e2e/resolved-link.sh
#
# Needs: iproute2, unshare, dbus-daemon and systemd-resolved (or RESOLVED and
# RESOLVECTL, to take them from somewhere else). Nothing of this computer's
# network or resolver is touched: everything is in namespaces that end with
# the script (net and mount; /run is one of its own).
#
#   resolved, computer A ---- veth ---- lighthouse, computer B (the exit node),
#                                       name servers .53 (the link's), .54
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
RESOLVED=${RESOLVED:-/usr/lib/systemd/systemd-resolved}
RESOLVECTL=${RESOLVECTL:-$(command -v resolvectl)}

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
if [ ! -x "$RESOLVED" ] || [ ! -x "$RESOLVECTL" ] || ! command -v dbus-daemon >/dev/null; then
  echo "SKIP: no systemd-resolved or no dbus-daemon here"
  exit 0
fi
if [ -z "${Y9_INSIDE:-}" ]; then
  exec unshare --mount --net --propagation private env Y9_INSIDE=1 \
    MESHD="$MESHD" RESOLVED="$RESOLVED" RESOLVECTL="$RESOLVECTL" "$BASH" "$HERE/resolved-link.sh"
fi

die() { echo "FAIL: cannot set up: $*" >&2; exit 1; }
# (before anything is mounted over: the binaries may be below /tmp or /run)
mount -t tmpfs tmpfs /run || die "a /run of its own"
mount -t sysfs sysfs /sys || die "a /sys of its own"
ip link set lo up

WORK=$(mktemp -d /tmp/meshd-y9.XXXXXX) || die "a work directory"
PIDS=()
PASSES=0
FAILS=0
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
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
  local rc=$? pid f
  trap '' INT TERM HUP; trap - EXIT
  for pid in "${PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for pid in "${PIDS[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  if [ "$FAILS" != 0 ]; then
    for f in "$WORK"/*.log "$WORK"/run-a/status "$WORK"/asked*; do
      [ -f "$f" ] && { echo "----- $f"; tail -n 40 "$f"; }
    done
    echo "----- resolvectl status"; timeout 10 "$RESOLVECTL" status 2>&1 | head -40
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

# the files that resolved and meshd read and write, copies of this script's own
for f in /etc/hosts /etc/passwd /etc/group; do
  cp "$f" "$WORK/${f##*/}" && mount --bind "$WORK/${f##*/}" "$f" || die "a copy of $f"
done
getent passwd systemd-resolve >/dev/null || {
  echo 'systemd-resolve:x:989:989::/:/usr/sbin/nologin' >>"$WORK/passwd"
  echo 'systemd-resolve:x:989:' >>"$WORK/group"
}
[ ! -e /etc/systemd/resolved.conf ] || mount --bind /dev/null /etc/systemd/resolved.conf
[ ! -d /etc/systemd/resolved.conf.d ] || mount -t tmpfs tmpfs /etc/systemd/resolved.conf.d
mkdir -p /run/dbus /run/systemd/resolve /run/systemd/resolved.conf.d
# (user and group by name or number: `chown user:` leaves the group as it is
# with the coreutils of some systems, and resolved then refuses the directory)
chown "$(id -u systemd-resolve):$(id -g systemd-resolve)" /run/systemd/resolve || die "resolved's directory"
RESOLV=$(readlink -f /etc/resolv.conf)
case "$RESOLV" in
  /run/*) mkdir -p "${RESOLV%/*}"; echo 'nameserver 127.0.0.53' >"$RESOLV" ;;
  *)
    echo 'nameserver 127.0.0.53' >"$WORK/resolv.conf"
    mount --bind "$WORK/resolv.conf" "$RESOLV" || die "resolv.conf" ;;
esac

# ---- the other end: a namespace of its own behind a veth
ip netns add far || die namespace
far() { ip netns exec far "$@"; }
ip link add y9-h type veth peer name eth0 netns far || die veth
ip addr add 198.51.100.2/30 dev y9-h && ip link set y9-h up || die "the link"
ip route add default via 198.51.100.1 || die "the default route"
ip -n far link set lo up
ip -n far addr add 198.51.100.1/30 dev eth0
ip -n far link set eth0 up
ip -n far addr add 198.51.100.53/32 dev lo
ip -n far addr add 198.51.100.54/32 dev lo
# (an uplink for the exit node)
ip -n far link add up0 type veth peer name up1 || die "uplink"
ip -n far addr add 203.0.113.2/30 dev up0
ip -n far link set up1 up
ip -n far link set up0 up
ip -n far route add default via 203.0.113.1

# answers every A query with 192.0.2.7 and writes down who asked
cat >"$WORK/server.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 53))
while True:
    q, who = s.recvfrom(4096)
    end = 12
    while q[end]:
        end += q[end] + 1
    name, kind, end = q[12:end + 1], q[end + 2], end + 5
    open(sys.argv[2], "a").write(who[0] + "\n")
    a = kind == 1
    r = q[:2] + b"\x81\x80\x00\x01" + bytes([0, a, 0, 0, 0, 0]) + q[12:end]
    if a:
        r += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x07"
    s.sendto(r, who)
PY
for n in 53 54; do
  : >"$WORK/asked$n"
  ip netns exec far python3 -I "$WORK/server.py" "198.51.100.$n" "$WORK/asked$n" >"$WORK/server$n.log" 2>&1 &
  PIDS+=($!)
done

# ---- the mesh
"$MESHD" lighthouse init --dir "$WORK/lh" --network 10.77.0.0/24 --endpoint 198.51.100.1:51820 >"$WORK/init.log" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.log" | head -1)
[ -n "$JOIN" ] || { fail "lighthouse init"; exit 1; }
ip netns exec far "$MESHD" lighthouse run --dir "$WORK/lh" --listen 198.51.100.1:51820 >"$WORK/lighthouse.log" 2>&1 &
PIDS+=($!)
code() { "$MESHD" pending --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $3 }'; }
pending() { [ -n "$(code "$1")" ]; }
for n in a b; do
  "$MESHD" join "$JOIN" --name "$n" --dir "$WORK/$n" --poll-ms 500 >"$WORK/join-$n.log" 2>&1 &
  PIDS+=($!)
  eventually "the request of $n is pending" 30 pending "$n"
  extra=(); [ "$n" = b ] && extra=(--exit)
  ok "approve $n" "$MESHD" approve "$n" --code "$(code "$n")" "${extra[@]}" --dir "$WORK/lh"
  eventually "$n has its certificate" 30 test -f "$WORK/$n/node.cert"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run-$n\"|; s|^refresh_secs = .*|refresh_secs = 5|" "$WORK/$n/config.toml"
  grep -q '^runtime_dir' "$WORK/$n/config.toml" || printf 'runtime_dir = "%s"\n' "$WORK/run-$n" >>"$WORK/$n/config.toml"
  mkdir -p "$WORK/run-$n"
done
ip netns exec far "$MESHD" up --dir "$WORK/b" >"$WORK/b.log" 2>&1 &
PIDS+=($!)

# ---- resolved, and A with B as its exit
cat >"$WORK/dbus.conf" <<'XML'
<busconfig>
  <type>system</type>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
  </policy>
</busconfig>
XML
dbus-daemon --config-file="$WORK/dbus.conf" --nofork >"$WORK/dbus.log" 2>&1 &
PIDS+=($!)
eventually "the bus is there" 10 test -S /run/dbus/system_bus_socket
RESOLVED_PID=""
start_resolved() {
  if [ -n "$RESOLVED_PID" ]; then kill "$RESOLVED_PID"; wait "$RESOLVED_PID" 2>/dev/null; fi
  "$RESOLVED" >>"$WORK/resolved.log" 2>&1 &
  RESOLVED_PID=$!
  PIDS+=("$RESOLVED_PID")
  eventually "resolved answers" 20 timeout 5 "$RESOLVECTL" status || {
    cat "$WORK/resolved.log" >&2
    die "systemd-resolved does not answer"
  }
}
start_resolved

"$MESHD" up --dir "$WORK/a" --exit-node b >"$WORK/a.log" 2>&1 &
PIDS+=($!)
says() { grep -q -- "$1" "$WORK/run-a/status"; }
says_not() { [ -f "$WORK/run-a/status" ] && ! says "$1"; }
WARNING='systemd-resolved asks these name servers by their link'
eventually "A's exit is active" 60 says '^exit: ACTIVE'
eventually "a question through the tunnel reaches .54" 30 ping -c1 -W2 198.51.100.54
ok "no name server on the link: nothing is said" says_not "$WARNING"

# ---- a public name server on the link, as DHCP gives one
"$RESOLVECTL" dns y9-h 198.51.100.53 || die "resolvectl dns"
asked() { timeout 20 "$RESOLVECTL" query --cache=no -4 "$1" 2>&1 | grep -q 192.0.2.7; }
ok "resolved answers from the link's server" asked one.y9.test
ok "the question went by the link, past the exit" grep -qx 198.51.100.2 "$WORK/asked53"
eventually "the status names the server and the link" 20 says "$WARNING.*198.51.100.53 on y9-h"
ok "and does not say that all traffic goes through the exit" says_not 'all IPv4 traffic goes through'
ok "the log says it once" test "$(grep -c "$WARNING" "$WORK/a.log")" = 1

# ---- what INSTALL.md says to set against it
printf '[Resolve]\nDNS=198.51.100.54\nDomains=~.\n' >/run/systemd/resolved.conf.d/exit.conf
start_resolved
"$RESOLVECTL" dns y9-h 198.51.100.53 || die "resolvectl dns"
: >"$WORK/asked53"; : >"$WORK/asked54"
ok "resolved answers with the global server set" asked two.y9.test
ok "the question went into the tunnel (it came from a mesh address)" grep -q '^10\.77\.0\.' "$WORK/asked54"
ok "nothing came by the link" bash -c "! grep -qx 198.51.100.2 '$WORK/asked54' && [ ! -s '$WORK/asked53' ]"
eventually "the warning is gone" 20 says_not "$WARNING"

echo "resolved-link: $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
