#!/usr/bin/env bash
# The lighthouse service under a real systemd, as the wizard installed it with
# a UDP and a TCP port below 1024 (UDP_PORT, TCP_PORT; 443 both): it starts and listens, a computer enrolls through it and has
# its certificate renewed, and from inside the service neither the system bus,
# nor any socket of systemd, nor other processes, nor ca.key can be reached. Run as
# root on a machine that may be changed (a CI runner or container) after
#
#     sh install.sh ... --role lighthouse --endpoint 127.0.0.1:$UDP_PORT --tcp-port $TCP_PORT --yes
#
# Needs: iproute2, python3, faketime, nsenter and setpriv.
set -u

UNIT=meshd-lighthouse
UDP_PORT=${UDP_PORT:-443}
TCP_PORT=${TCP_PORT:-443}
LH=/var/lib/meshd
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
for t in meshd ss python3 faketime nsenter setpriv busctl systemctl; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-box.XXXXXX)
NODE=$WORK/node
PASSES=0
FAILS=0
JOINPID=""
UPPID=""
STANDPID=""
STANDDIR=""
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
no() { local d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi; }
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
  [ -z "$UPPID" ] || kill "$UPPID" 2>/dev/null
  [ -z "$JOINPID" ] || kill "$JOINPID" 2>/dev/null
  [ -z "$STANDPID" ] || kill "$STANDPID" 2>/dev/null
  [ -z "$STANDDIR" ] || rm -rf "$STANDDIR"
  if [ "$FAILS" != 0 ]; then
    echo "--- the service"; journalctl -u "$UNIT" -u meshd-renew -n 60 --no-pager
    echo "--- the computer"; cat "$WORK/join.log" "$WORK/up.log" 2>/dev/null
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# A container manager that keeps its socket outside /run, where this machine
# has none: a stand-in, there before the service starts.
if [ ! -e /var/lib/incus ]; then
  mkdir /var/lib/incus && STANDDIR=/var/lib/incus
  python3 -I -c 'import socket,time
s=socket.socket(socket.AF_UNIX); s.bind("/var/lib/incus/unix.socket"); s.listen(8); time.sleep(3600)' &
  STANDPID=$!
  eventually "(control) the stand-in listens" 10 test -S /var/lib/incus/unix.socket
  systemctl restart "$UNIT"
  eventually "the service is up again" 20 systemctl is-active "$UNIT"
  sleep 2
fi

echo "---- it runs and listens"
ok "the service is active" systemctl is-active "$UNIT"
PID=$(systemctl show -p MainPID --value "$UNIT")
[ "${PID:-0}" -gt 1 ] || { fail "it has a process"; exit 1; }
ok "it listens on UDP $UDP_PORT" bash -c "ss -ulnp | grep -E '[:.]$UDP_PORT[[:space:]].*pid=$PID,'"
ok "it listens on TCP $TCP_PORT" bash -c "ss -tlnp | grep -E '[:.]$TCP_PORT[[:space:]].*pid=$PID,'"
ok "it has a system call filter" grep -q '^Seccomp:[[:space:]]*2' "/proc/$PID/status"
systemctl show -p ProtectProc -p InaccessiblePaths "$UNIT"

echo "---- what it cannot reach"
# in the service's own mount namespace, with no more than its capability; each
# probe has a control outside, or it would pass for any reason at all
box() { nsenter -t "$PID" -m setpriv --bounding-set=-all,+net_bind_service --inh-caps=-all --no-new-privs "$@"; }
ok "(control) the box itself runs a command" box true
connect() { # who... -- socket
  "$@" python3 -I -c 'import socket,sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])' "$SOCK"
}
for SOCK in /run/dbus/system_bus_socket /run/systemd/private; do
  ok "(control) $SOCK answers outside" connect env
  no "$SOCK cannot be reached from inside" connect box
done
# whatever else listens under /run (systemd, container daemons, snapd): none of
# it is there inside, but what stands in the resolver's directories
sockets() { # prints the sockets under /run outside those directories
  find /run/ -type s ! -path '/run/systemd/resolve/*' ! -path '/run/NetworkManager/*' \
    ! -path '/run/resolvconf/*' ! -path '/run/connman/*' ! -path '/run/netconfig/*'
}
ok "(control) /run has sockets outside" test -n "$(sockets)"
ok "(control) find runs inside" box find /run/ -maxdepth 0
ok "and none of them is there inside" test -z "$(box bash -c "$(declare -f sockets); sockets" 2>&1)"
# (BOX_NEEDS names sockets that this machine is known to have)
for SOCK in ${BOX_NEEDS:-}; do
  ok "(control) $SOCK is there outside" test -S "$SOCK"
done
for SOCK in /run/docker.sock /var/run/docker.sock /run/containerd/containerd.sock /run/snapd.socket /run/podman/podman.sock \
  /var/snap/lxd/common/lxd/unix.socket /var/lib/lxd/unix.socket /var/lib/incus/unix.socket; do
  [ -S "$SOCK" ] || continue
  ok "(control) $SOCK answers outside" connect env
  no "$SOCK cannot be reached from inside" connect box
done
echo "--- unix sockets listening outside /run (abstract ones, @..., are not hidden by any mount)"
ss -lxpH | awk '$5 !~ "^(/var)?/run/" { print $5, $NF }'
echo "---"
ok "(control) /etc/resolv.conf names a server outside" grep -q "^nameserver" /etc/resolv.conf
ok "and inside" box grep -q "^nameserver" /etc/resolv.conf
ok "(control) the bus lists its names outside" busctl list
no "not from inside" box busctl list
ok "(control) systemctl works outside" systemctl show -p Version
no "not from inside" box systemctl show -p Version
ok "(control) ca.key is read outside" cat "$LH/ca.key"
no "ca.key cannot be read from inside" box cat "$LH/ca.key"
ok "(control) process 1 is seen outside" cat /proc/1/cmdline
if [ "$(systemctl show -p ProtectProc --value "$UNIT")" = default ] && systemd-detect-virt -cq; then
  # an LXC image may switch this off for every service, by a drop-in of its own
  echo "NOTE: this container's image turns ProtectProc off; processes stay visible here:"
  systemctl cat "$UNIT" | grep -E '^# /|^ProtectProc'
else
  ok "the setting is in force" test "$(systemctl show -p ProtectProc --value "$UNIT")" = ptraceable
  no "it is not seen from inside" box cat /proc/1/cmdline
  ok "(control) its own process entry is read inside" box cat /proc/self/status
fi
no "nor ca.key by way of its root directory" box cat "/proc/1/root$LH/ca.key"

# the daily renewal reads ca.key and has fewer capabilities than the daemon;
# it is held at the CA lock while it is looked at
exec 9>>"$LH/ca.lock"
flock 9
systemctl start --no-block meshd-renew.service
eventually "a renewal is running" 10 bash -c 'grep -qx meshd "/proc/$(systemctl show -p MainPID --value meshd-renew)/comm"'
RPID=$(systemctl show -p MainPID --value meshd-renew)
sleep 1
ok "(control) ca.key is read outside through the renewal" cat "/proc/$RPID/root$LH/ca.key"
no "not from inside" box cat "/proc/$RPID/root$LH/ca.key"
exec 9>&-
eventually "and the renewal ends" 70 bash -c '[ "$(systemctl show -p ActiveState --value meshd-renew)" = inactive ]'

echo "---- a computer enrolls and is renewed"
JOIN=$(meshd lighthouse join-string | grep -o 'meshd://[^[:space:]]*')
meshd join "$JOIN" --name box --dir "$NODE" --poll-ms 300 --timeout-secs 90 >"$WORK/join.log" 2>&1 &
JOINPID=$!
code() { meshd pending | awk '$1 == "box" { print $3 }'; }
eventually "the request reaches the lighthouse" 30 bash -c "meshd pending | grep -q '^box '"
# one day of life, signed 17 hours ago: it is due for renewal now
ok "approved" faketime -f -17h meshd approve box --code "$(code)" --days 1
ok "the computer joined" wait "$JOINPID"
JOINPID=""
cp "$NODE/node.cert" "$WORK/first.cert"
meshd up --dir "$NODE" >"$WORK/up.log" 2>&1 &
UPPID=$!
eventually "the service notes that a renewal is wanted" 60 test -e "$LH/pending/box.renew"
ok "the renewal runs" systemctl start meshd-renew.service
ok "and has signed the computer's anew" bash -c "journalctl -u meshd-renew --no-pager | grep -q 'box: renewed'"
# (a running computer asks for it by itself only 10 minutes after its start,
# as tests/e2e/renew.sh notes; joining again fetches it, with no approval)
kill "$UPPID"; wait "$UPPID" 2>/dev/null
UPPID=""
ok "it joins again through the service" timeout 30 meshd join "$JOIN" --name box --dir "$NODE" --poll-ms 500
ok "and has the renewed certificate" bash -c "! cmp -s '$NODE/node.cert' '$WORK/first.cert'"
ok "the service is still active" systemctl is-active "$UNIT"
ok "what it says reaches the journal" bash -c "journalctl _SYSTEMD_UNIT=$UNIT.service -q -o cat --no-pager | grep -q ."
meshd revoke box >/dev/null 2>&1

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
