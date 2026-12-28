#!/usr/bin/env bash
# End-to-end test of backup, restore and a lighthouse that moves, with network
# namespaces. Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/move.sh
#
# Needs: iproute2, ping and python3. Two computers know their lighthouse by
# name. It is backed up and goes away for good; the backup is restored at
# another address behind the same name. Later it moves to another port.
#
# KEEP=1 keeps the working directory (state and logs).
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=mb                       # namespace name prefix
LH_IP=198.51.100.1
NEW_IP=198.51.100.2
NAME=lighthouse.test

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip ping python3; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-move.XXXXXX)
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
ip -n "$P-lh" addr add "$NEW_IP/32" dev lo
nsx lh sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'

# the name points at the old server, in every namespace
point_name() { # address
  local ns file rest
  for ns in lh a b; do
    # (written in place: the running programs have this very file)
    file="/etc/netns/$P-$ns/hosts"
    rest=$(grep -v " $NAME\$" "$file")
    printf '%s\n%s %s\n' "$rest" "$1" "$NAME" >"$file"
  done
}
point_name "$LH_IP"

LH=$WORK/lh
NEW=$WORK/new
info "a lighthouse with a name and two computers"
"$MESHD" lighthouse init --dir "$LH" --network 10.77.0.0/24 --endpoint "$NAME:51820" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
[ -n "$JOIN" ] || { cat "$WORK/init.out"; fail "lighthouse init"; exit 1; }
start_lighthouse() { # dir listen
  ip netns exec "$P-lh" "$MESHD" lighthouse run --dir "$1" --listen "$2" >>"$WORK/lighthouse.log" 2>&1 &
  PID[lh]=$!
}
start_lighthouse "$LH" "$LH_IP:51820"
code() { "$MESHD" pending --dir "$1" | awk -v n="$2" '$1 == n { print $3 }'; }
has_pending() { [ -n "$(code "$1" "$2")" ]; }
enroll() { # state-dir join-string computer namespace
  ip netns exec "$P-$4" "$MESHD" join "$2" --name "$3" --dir "$WORK/$3" --poll-ms 500 >"$WORK/join-$3.log" 2>&1 &
  PID[join-$3]=$!
  eventually "the request of $3 is pending" 20 has_pending "$1" "$3"
  ok "approved $3" "$MESHD" approve "$3" --code "$(code "$1" "$3")" --dir "$1"
  eventually "$3 has its certificate" 20 test -f "$WORK/$3/node.cert"
  mkdir -p "$WORK/run-$3"
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run-$3\"|" "$WORK/$3/config.toml"
  grep -q '^runtime_dir' "$WORK/$3/config.toml" || printf 'runtime_dir = "%s"\n' "$WORK/run-$3" >>"$WORK/$3/config.toml"
}
enroll "$LH" "$JOIN" a a
enroll "$LH" "$JOIN" b b
up() {
  ip netns exec "$P-$1" "$MESHD" up --dir "$WORK/$1" >>"$WORK/$1.log" 2>&1 &
  PID[$1]=$!
}
down() { kill -TERM "${PID[$1]}" 2>/dev/null; wait "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }
up a; up b
ip_of() { grep -o 'is 10\.77\.0\.[0-9]*' "$WORK/join-$1.log" | awk '{print $2}'; }
A=$(ip_of a); B=$(ip_of b)
a_to_b() { nsx a ping -c1 -W1 "$B"; }
eventually "a reaches b" 30 a_to_b

info "backup, asked for on a terminal"
# (the password is typed into a pseudo-terminal, twice)
typed() { # password command...
  python3 - "$@" <<'PY'
import os, pty, sys
password, command = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.execv(command[0], command)
out = b""
asked = 0
while True:
    try:
        got = os.read(fd, 1000)
    except OSError:
        break
    if not got:
        break
    out += got
    while out.count(b": ") > asked and asked < 2 and (b"backup: " in out if asked == 0 else b"again: " in out):
        os.write(fd, password.encode() + b"\n")
        asked += 1
sys.stdout.write(out.decode())
if password.encode() in out:
    sys.exit("the password was shown")
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY
}
PASSWORD="correct horse battery"
ok "backup" typed "$PASSWORD" "$MESHD" lighthouse backup "$WORK/mesh.backup" --dir "$LH"
ok "the file is private" bash -c "[ \"\$(stat -c %a '$WORK/mesh.backup')\" = 600 ]"
echo "$PASSWORD" >"$WORK/pw"

info "after the backup: one more computer, and it is revoked"
"$MESHD" lighthouse join-string --dir "$LH" | grep -o 'meshd://[^ ]*' >"$WORK/join.txt"
enroll "$LH" "$JOIN" c lh
serial_of() { "$MESHD" list --dir "$1" | awk -v n="$2" '$1 == n { print $4 }'; }
C_SERIAL=$(serial_of "$LH" c)
ok "revoke c" "$MESHD" revoke c --dir "$LH"
has_crl() { grep -q '^crl: version 1' "$WORK/run-a/status" || [ -f "$WORK/a/crl" ]; }
eventually "a has the revocation list" 15 has_crl

info "the lighthouse is gone; the backup is restored on another server"
down lh
mv "$LH" "$WORK/lost"
ok "restore" "$MESHD" lighthouse restore "$WORK/mesh.backup" --dir "$NEW" --password-file "$WORK/pw"
ok "the same CA" cmp -s "$NEW/ca.pub" "$WORK/lost/ca.pub"
start_lighthouse "$NEW" "$NEW_IP:51820"
point_name "$NEW_IP"
back() { grep -q "^lighthouse: $NAME:51820 .*$NEW_IP.* up" "$WORK/run-$1/status" || grep -q "^lighthouse: .*$NEW_IP.* up" "$WORK/run-$1/status"; }
eventually "a comes back by itself" 120 back a
eventually "b comes back by itself" 120 back b
eventually "ping still works" 20 a_to_b
NEW_JOIN=$("$MESHD" lighthouse join-string --dir "$NEW" | grep -o 'meshd://[^ ]*')
enroll "$NEW" "$NEW_JOIN" d lh
ok "no serial is used twice" bash -c "[ '$(serial_of "$NEW" d)' -gt '$C_SERIAL' ]"
up_d_reaches_a() { grep -q '^  d ' "$WORK/run-a/status"; }
ok "revoke b on the restored lighthouse" "$MESHD" revoke b --dir "$NEW"
cut_off() { ! nsx a ping -c1 -W1 "$B"; }
eventually "a takes the new list and drops b" 30 cut_off

info "it moves to another port: 51820 to 443"
ok "new join strings" "$MESHD" lighthouse endpoint "$NAME:443" --dir "$NEW"
ok "they give it" bash -c "'$MESHD' lighthouse join-string --dir '$NEW' | grep -q '@\?$NAME:443/'"
down lh
start_lighthouse "$NEW" "$NEW_IP:443"
down a
ok "a wrong address is not taken" bash -c "! ip netns exec '$P-a' '$MESHD' lighthouse-address '$NAME:444' --timeout 5 --dir '$WORK/a'"
ok "and the old one stays" grep -q "^lighthouse = \"$NAME:51820\"" "$WORK/a/config.toml"
ok "the right one is" ip netns exec "$P-a" "$MESHD" lighthouse-address "$NAME:443" --dir "$WORK/a"
ok "and written" grep -q "^lighthouse = \"$NAME:443\"" "$WORK/a/config.toml"
: >"$WORK/run-a/status"
up a
eventually "a is connected at the new port" 30 grep -q "^lighthouse: .* up (udp)" "$WORK/run-a/status"

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
