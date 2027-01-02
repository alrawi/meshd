#!/usr/bin/env bash
# meshd in REAL unprivileged LXC containers without /dev/net/tun: the wizard
# installs it, systemd runs it, two containers reach each other, and it comes
# back after a reboot. Run as root on an Ubuntu 24.04 machine that may be
# changed (a CI runner): it installs lxc and starts containers.
#
#     cargo build --release && sudo tests/e2e/lxc.sh
#
# The binary is run in an Ubuntu 24.04 container, so build it on 24.04.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
MESHD=${MESHD:-$REPO/target/release/meshd}
HOST_IP=10.0.3.1       # lxcbr0, where the lighthouse listens
C1=meshd-c1
C2=meshd-c2

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -x "$MESHD" ] || { echo "no meshd binary at $MESHD" >&2; exit 2; }

WORK=$(mktemp -d /tmp/meshd-lxc.XXXXXX)
PASSES=0
FAILS=0
LH=""
APPROVER=""
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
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
# run a shell command inside container $1
in_ct() {
  local c=$1; shift
  lxc-attach -n "$c" --clear-env -- env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root sh -c "$*"
}

cleanup() {
  local rc=$? c
  if ((rc != 0)); then
    for c in $C1 $C2; do
      echo "----- journal of $c"; in_ct "$c" 'journalctl -u meshd -n 60 --no-pager' 2>&1
      echo "----- status of $c"; in_ct "$c" 'meshd status' 2>&1
    done
    echo "----- lighthouse"; tail -n 40 "$WORK/lighthouse.log"
  fi
  [ -z "$APPROVER" ] || kill "$APPROVER" 2>/dev/null
  [ -z "$LH" ] || kill "$LH" 2>/dev/null
  for c in $C1 $C2 meshd-c3; do
    lxc-stop -n "$c" -k >/dev/null 2>&1
    lxc-destroy -n "$c" >/dev/null 2>&1
  done
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

info "lxc"
if ! command -v lxc-create >/dev/null; then
  apt-get update -qq && apt-get install -y -qq lxc lxc-templates uidmap >/dev/null || die "cannot install lxc"
fi
grep -q '^root:100000:' /etc/subuid || echo 'root:100000:65536' >>/etc/subuid
grep -q '^root:100000:' /etc/subgid || echo 'root:100000:65536' >>/etc/subgid
systemctl start lxc-net || die "lxc-net does not start"
ip -4 addr show lxcbr0 | grep -q "$HOST_IP" || die "lxcbr0 does not have $HOST_IP"
# Docker on the runner drops forwarded packets; the containers need the
# bridge (and, to install a missing tool, the internet)
if iptables -S DOCKER-USER >/dev/null 2>&1; then
  iptables -I DOCKER-USER -i lxcbr0 -j ACCEPT
  iptables -I DOCKER-USER -o lxcbr0 -j ACCEPT
fi
chmod 755 /var/lib/lxc
cat >"$WORK/lxc.conf" <<CONF
lxc.include = /etc/lxc/default.conf
lxc.idmap = u 0 100000 65536
lxc.idmap = g 0 100000 65536
lxc.apparmor.profile = generated
lxc.apparmor.allow_nesting = 1
CONF

booted() { in_ct "$1" 'systemctl is-system-running' 2>/dev/null | grep -Eq 'running|degraded'; }
has_addr() { in_ct "$1" 'ip -4 addr show eth0' 2>/dev/null | grep -q 'inet 10\.0\.3\.'; }

for c in $C1 $C2; do
  lxc-create -n "$c" -f "$WORK/lxc.conf" -t download -- -d ubuntu -r noble -a amd64 >"$WORK/create-$c.log" 2>&1 ||
    { cat "$WORK/create-$c.log"; die "cannot create the unprivileged container $c"; }
  lxc-start -n "$c" -l debug -o "$WORK/start-$c.log" ||
    { tail -n 40 "$WORK/start-$c.log"; die "cannot start $c"; }
  eventually "$c boots systemd" 90 booted "$c" || die "$c did not boot"
  eventually "$c has an address" 60 has_addr "$c" || die "$c has no network"
  ok "$c is unprivileged (its root is uid 100000 on the host)" \
    bash -c "lxc-attach -n $c -- cat /proc/self/uid_map | awk '{exit !(\$2 == 100000)}'"
  ok "$c has no /dev/net/tun" in_ct "$c" '! test -e /dev/net/tun'
  in_ct "$c" 'command -v ip && command -v ping && command -v python3' >/dev/null 2>&1 ||
    in_ct "$c" 'apt-get update -qq && apt-get install -y -qq iproute2 iputils-ping python3' >/dev/null ||
    die "cannot get ip, ping and python3 into $c"
  # the program and what the wizard needs
  tar -C "$REPO" -cf - install.sh packaging | lxc-attach -n "$c" -- tar -C /root -xf - || die "copy"
  lxc-attach -n "$c" -- sh -c 'cat >/root/meshd && chmod 755 /root/meshd' <"$MESHD" || die "copy"
done

info "lighthouse on the host"
"$MESHD" lighthouse init --dir "$WORK/lh" --network 10.77.0.0/24 --endpoint "$HOST_IP:51820" >"$WORK/init.out" 2>&1 ||
  die "lighthouse init"
"$MESHD" lighthouse run --dir "$WORK/lh" --listen "0.0.0.0:51820" >"$WORK/lighthouse.log" 2>&1 &
LH=$!
( while :; do
    "$MESHD" pending --dir "$WORK/lh" 2>/dev/null | awk '$2 == "code" { print $1, $3 }' | while read -r n code; do
      "$MESHD" approve "$n" --code "$code" --dir "$WORK/lh" >/dev/null 2>&1
    done
    sleep 1
  done ) &
APPROVER=$!
JOIN=$("$MESHD" lighthouse join-string --dir "$WORK/lh" | grep -o 'meshd://[^[:space:]]*')

info "the wizard, in each container"
for c in $C1 $C2; do
  printf '%s\n' "$JOIN" | lxc-attach -n "$c" -- sh -c 'umask 077; cat >/root/join.txt'
  in_ct "$c" "cd /root && sh install.sh --binary /root/meshd --packaging /root/packaging --role node \
    --join-string-file /root/join.txt --name ${c#meshd-} --yes" >"$WORK/install-$c.log" 2>&1
  rc=$?
  cat "$WORK/install-$c.log"
  ok "$c: the wizard succeeds (exit $rc)" test "$rc" = 0
  ok "$c: it says it uses a veth pair" grep -q 'use a veth pair instead' "$WORK/install-$c.log"
  ok "$c: and ends RUNNING" grep -q 'RUNNING' "$WORK/install-$c.log"
done

ip_of() { "$MESHD" list --dir "$WORK/lh" | awk -v n="$1" '$1 == n { print $2 }'; }
IP1=$(ip_of c1); IP2=$(ip_of c2)
[ -n "$IP1" ] && [ -n "$IP2" ] || die "the containers did not join"

serve_cmd="python3 -I -c 'import http.server as h,functools; h.ThreadingHTTPServer((\"0.0.0.0\",7000),functools.partial(h.SimpleHTTPRequestHandler,directory=\"/root/www\")).serve_forever()'"
start_server() {
  in_ct "$1" "mkdir -p /root/www && head -c 10000000 /dev/urandom >/root/www/blob &&
    systemd-run --quiet --unit=meshd-test-web $serve_cmd"
}
tcp_check() { # from to to_ip
  local want got
  want=$(in_ct "$2" 'sha256sum </root/www/blob') || return 1
  got=$(in_ct "$1" "python3 -I -c 'import urllib.request as u,hashlib; print(hashlib.sha256(u.urlopen(\"http://$3:7000/blob\",timeout=30).read()).hexdigest()+\"  -\")'") || return 1
  [ "$want" = "$got" ]
}
mesh_checks() { # label
  local c
  for c in $C1 $C2; do
    ok "[$1] $c: the service is active under systemd" in_ct "$c" 'systemctl is-active meshd'
    eventually "[$1] $c: status shows the veth pair" 30 in_ct "$c" 'meshd status | grep -q "^device: veth pair mesh0 + mesh0p"'
  done
  eventually "[$1] c1 pings c2" 90 in_ct "$C1" "ping -c1 -W2 $IP2"
  eventually "[$1] c2 pings c1" 30 in_ct "$C2" "ping -c1 -W2 $IP1"
  ok "[$1] full-MTU ping" in_ct "$C1" "ping -c3 -W2 -M do -s 1272 $IP2"
  start_server $C1; start_server $C2; sleep 2
  ok "[$1] TCP 10 MB c2 -> c1, hash matches" tcp_check $C1 $C2 "$IP2"
  ok "[$1] TCP 10 MB c1 -> c2, hash matches" tcp_check $C2 $C1 "$IP1"
}

# the PATH a person gets: a login shell, and sudo's own
for c in $C1 $C2; do
  ok "$c: 'meshd status' is found from a login shell" in_ct "$c" 'env -i su - root -c "meshd status"'
  in_ct "$c" 'command -v sudo' >/dev/null 2>&1 &&
    ok "$c: and under sudo" in_ct "$c" 'env -i /usr/bin/sudo meshd status'
done

info "the mesh"
mesh_checks first

info "kill -9: systemd restarts meshd, which replaces the leftover pair"
in_ct "$C1" 'systemctl kill -s KILL meshd'
eventually "c1: meshd removed the leftover" 30 in_ct "$C1" 'journalctl -u meshd --no-pager | grep -q "removed the veth pair mesh0"'
eventually "c1: pings c2 again" 90 in_ct "$C1" "ping -c1 -W2 $IP2"

info "reboot both containers"
for c in $C1 $C2; do
  lxc-stop -n "$c" || die "cannot stop $c"
  lxc-start -n "$c" || die "cannot start $c"
  eventually "$c boots again" 90 booted "$c"
  eventually "$c has an address again" 60 has_addr "$c"
done
mesh_checks "after reboot"

info "no interface possible: systemd does not restart meshd"
in_ct "$C2" 'sed -i "1i device = \"tun\"" /etc/meshd/config.toml && systemctl restart meshd' >/dev/null 2>&1
sleep 12
ok "c2: the unit has failed" in_ct "$C2" 'systemctl is-failed meshd'
ok "c2: with exit status 78" in_ct "$C2" '[ "$(systemctl show -p ExecMainStatus --value meshd)" = 78 ]'
ok "c2: and was not restarted" in_ct "$C2" '[ "$(systemctl show -p NRestarts --value meshd)" = 0 ]'
ok "c2: the log gives the Proxmox command" in_ct "$C2" 'journalctl -u meshd --no-pager | grep -q "pct set <CTID> --dev0 /dev/net/tun"'

info "the lighthouse service's limits, in an unprivileged container"
C3=meshd-c3
lxc-create -n "$C3" -f "$WORK/lxc.conf" -t download -- -d ubuntu -r noble -a amd64 >"$WORK/create-$C3.log" 2>&1 ||
  { cat "$WORK/create-$C3.log"; die "cannot create $C3"; }
lxc-start -n "$C3" || die "cannot start $C3"
eventually "$C3 boots systemd" 90 booted "$C3" || die "$C3 did not boot"
eventually "$C3 has an address" 60 has_addr "$C3" || die "$C3 has no network"
in_ct "$C3" 'apt-get update -qq && apt-get install -y -qq iproute2 python3 faketime' >/dev/null ||
  die "cannot get ip, python3 and faketime into $C3"
tar -C "$REPO" -cf - install.sh packaging tests/e2e/service-box.sh | lxc-attach -n "$C3" -- tar -C /root -xf - || die "copy"
lxc-attach -n "$C3" -- sh -c 'cat >/root/meshd && chmod 755 /root/meshd' <"$MESHD" || die "copy"
in_ct "$C3" 'cd /root && sh install.sh --binary /root/meshd --packaging /root/packaging --role lighthouse \
  --endpoint 127.0.0.1:443 --tcp-port 443 --yes' >"$WORK/install-$C3.log" 2>&1
rc=$?
cat "$WORK/install-$C3.log"
ok "$C3: the wizard sets up a lighthouse (exit $rc)" test "$rc" = 0
if in_ct "$C3" 'cd /root && tests/e2e/service-box.sh'; then pass "$C3: the service works and is boxed in"
else fail "$C3: service-box.sh (above)"; fi

echo
echo "$PASSES passed, $FAILS failed"
((FAILS == 0))
