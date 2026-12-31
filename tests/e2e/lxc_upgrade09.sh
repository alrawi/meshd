#!/usr/bin/env bash
# shellcheck disable=SC2016 # commands for the containers: expanded there
# The upgrade from the published 0.9.0 to this build, with the documented
# command and nobody at the keyboard to answer anything: the lighthouse's
# service file, which this build changes, is replaced without a question. A
# lighthouse and two computers in unprivileged Ubuntu 24.04 containers without
# /dev/net/tun, installed by 0.9.0's own installer; this build is offered by a
# local server as the latest release. The mesh is checked at every step, and at
# the end what the new service can reach (service-box.sh is for port 443, so
# here the two things that matter: the bus and ca.key).
#
#     cargo build --release && sudo tests/e2e/lxc_upgrade09.sh lighthouse-first|nodes-first
set -u
ORDER=${1:-lighthouse-first}
case "$ORDER" in lighthouse-first | nodes-first) ;; *) echo "lighthouse-first or nodes-first" >&2; exit 2 ;; esac
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
MESHD=${MESHD:-$REPO/target/release/meshd}
[ -x "$MESHD" ] || { echo "no meshd binary at $MESHD" >&2; exit 2; }
# shellcheck source=tests/e2e/lxc_lib.sh
. "$HERE/lxc_lib.sh"

LH=meshd-u9-lh
N1=meshd-u9-n1
N2=meshd-u9-n2
FROM=0.9.0
GITHUB=https://raw.githubusercontent.com/alrawi/meshd/v$FROM/install.sh

info "a release server with this build as the latest"
VER=$("$MESHD" --version | awk '{print $2}')
[ "$VER" != $FROM ] || die "this build is $FROM"
NAME=meshd-v$VER-x86_64-unknown-linux-musl
mkdir -p "$WORK/srv/dl/v$VER" "$WORK/srv/raw/main" "$WORK/pkg/$NAME"
cp "$MESHD" "$WORK/pkg/$NAME/meshd"
cp -R "$REPO/packaging" "$REPO/install.sh" "$WORK/pkg/$NAME/"
tar -C "$WORK/pkg" -czf "$WORK/srv/dl/v$VER/$NAME.tar.gz" "$NAME"
(cd "$WORK/srv/dl/v$VER" && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256")
echo "v$VER" >"$WORK/srv/latest"
cp "$REPO/install.sh" "$WORK/srv/raw/main/install.sh"

info "containers"
lxc_setup
for c in $LH $N1 $N2; do new_ct $c curl ca-certificates iproute2 iputils-ping python3; done
python3 -I "$REPO/tests/install/fake_release.py" "$WORK/srv" "$WORK/port" "$HOST_IP" &
# shellcheck disable=SC2034 # (stopped by lxc_lib.sh's cleanup)
SERVERS=$!
sleep 2
BASE=http://$HOST_IP:$(cat "$WORK/port")

info "$FROM, installed by its own installer"
old() { in_ct "$1" "curl -fsSL $GITHUB | sh -s -- --version v$FROM $2"; }
old $LH "--role lighthouse --endpoint $(ct_ip $LH) --tcp-port 443 --yes" >"$WORK/old-lh.log" 2>&1 || cat "$WORK/old-lh.log"
runs() { in_ct "$1" "[ \"\$(meshd --version)\" = \"meshd $2\" ] && systemctl is-active $3"; }
ok "the lighthouse runs $FROM" runs $LH $FROM meshd-lighthouse
approver $LH
JOIN=$(in_ct $LH 'meshd lighthouse join-string' | grep -o 'meshd://[^[:space:]]*')
for c in $N1 $N2; do
  printf '%s\n' "$JOIN" | lxc-attach -n "$c" -- sh -c 'umask 077; cat >/root/join.txt'
  old "$c" "--role node --join-string-file /root/join.txt --name ${c##*-} --yes" >"$WORK/old-$c.log" 2>&1 || cat "$WORK/old-$c.log"
  ok "$c runs $FROM" runs "$c" $FROM meshd
done
IP1=$(ip_of $LH n1)
IP2=$(ip_of $LH n2)
mesh_checks() { # label
  local c
  ok "[$1] the lighthouse service is active" in_ct $LH 'systemctl is-active meshd-lighthouse'
  for c in $N1 $N2; do
    eventually "[$1] $c: the lighthouse is up" 90 status_has "$c" '^lighthouse: .* up \('
  done
  eventually "[$1] n2 pings n1" 90 in_ct $N2 "ping -c1 -W2 $IP1"
  eventually "[$1] n1 pings n2" 30 in_ct $N1 "ping -c1 -W2 $IP2"
}
mesh_checks "all $FROM"

# the documented command; no terminal, so a question would get its default and
# show in the log
upgrade() { # container
  in_ct "$1" "curl -fsSL $BASE/raw/main/install.sh | MESHD_BASE_URL=$BASE MESHD_RAW_BASE=$BASE/raw MESHD_TTY=/nonexistent sh -s -- --upgrade" >"$WORK/upgrade-$1.log" 2>&1
  local rc=$?
  cat "$WORK/upgrade-$1.log"
  ok "$1: --upgrade succeeds (exit $rc)" test "$rc" = 0
  ok "$1: asked nothing" bash -c "! grep -Eq '\[(Y/n|y/N)\]|is different from the one' '$WORK/upgrade-$1.log'"
}
upgrade_lighthouse() {
  upgrade $LH
  ok "the lighthouse runs $VER" runs $LH "$VER" meshd-lighthouse
  ok "its old service file was known for what it is" grep -q 'is as an older release wrote it' "$WORK/upgrade-$LH.log"
  ok "and the new one is in place" in_ct $LH 'grep -q "^ProtectProc=ptraceable" /etc/systemd/system/meshd-lighthouse.service'
}
upgrade_computer() {
  upgrade "$1"
  ok "$1 runs $VER" runs "$1" "$VER" meshd
}

if [ "$ORDER" = lighthouse-first ]; then
  upgrade_lighthouse
  mesh_checks "lighthouse $VER, computers $FROM"
  upgrade_computer $N1
  mesh_checks "one computer upgraded"
  upgrade_computer $N2
  mesh_checks "all upgraded"
else
  upgrade_computer $N1
  mesh_checks "one computer upgraded, lighthouse $FROM"
  upgrade_computer $N2
  mesh_checks "computers $VER, lighthouse $FROM"
  upgrade_lighthouse
  mesh_checks "all upgraded"
fi

info "what the upgraded service can reach"
box() { in_ct $LH "nsenter -t \$(systemctl show -p MainPID --value meshd-lighthouse) -m setpriv --bounding-set=-all,+net_bind_service --inh-caps=-all --no-new-privs $1"; }
ok "(control) a command runs in the service's namespace" box true
ok "(control) the bus answers outside" in_ct $LH 'busctl list'
if box 'busctl list' >/dev/null 2>&1; then fail "the bus answers from inside"; else pass "the bus does not answer inside"; fi
ok "(control) ca.key is read outside" in_ct $LH 'cat /var/lib/meshd/ca.key'
if box 'cat /var/lib/meshd/ca.key' >/dev/null 2>&1; then fail "ca.key is read from inside"; else pass "ca.key cannot be read from inside"; fi

summary
