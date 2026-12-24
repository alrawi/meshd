#!/usr/bin/env bash
# shellcheck disable=SC2016 # commands for the containers: expanded there
# The upgrade from the published 0.6.0, with the documented commands.
# The lighthouse (beside a website served by caddy.service) and two computers,
# one of them an exit node, in unprivileged Ubuntu 24.04 containers without
# /dev/net/tun, so over veth. All three are installed as 0.6.0 by that
# release's own installer, then upgraded to this build, which a local server
# offers as the latest release: the one difference in the commands is where
# they download from. The mesh, exit node included, is checked at every step;
# at the end one computer goes back to 0.6.0.
#
#     cargo build --release && sudo tests/e2e/lxc_upgrade.sh lighthouse-first|nodes-first
set -u
ORDER=${1:-lighthouse-first}
case "$ORDER" in lighthouse-first | nodes-first) ;; *) echo "lighthouse-first or nodes-first" >&2; exit 2 ;; esac
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
MESHD=${MESHD:-$REPO/target/release/meshd}
[ -x "$MESHD" ] || { echo "no meshd binary at $MESHD" >&2; exit 2; }
# shellcheck source=tests/e2e/lxc_lib.sh
. "$HERE/lxc_lib.sh"

LH=meshd-up-lh
N1=meshd-up-n1 # the exit node
N2=meshd-up-n2 # uses it
GITHUB=https://raw.githubusercontent.com/alrawi/meshd/v0.6.0/install.sh
# an address beyond the containers' own network, served by the host: what is
# seen there tells whose connection the traffic left by
FAR=198.51.100.7

info "a release server with this build as the latest"
VER=$("$MESHD" --version | awk '{print $2}')
[ "$VER" != 0.6.0 ] || die "this build is 0.6.0"
NAME=meshd-v$VER-x86_64-unknown-linux-musl
mkdir -p "$WORK/srv/dl/v$VER" "$WORK/srv/raw/main" "$WORK/pkg/$NAME" "$WORK/far"
cp "$MESHD" "$WORK/pkg/$NAME/meshd"
cp -R "$REPO/packaging" "$WORK/pkg/$NAME/packaging"
tar -C "$WORK/pkg" -czf "$WORK/srv/dl/v$VER/$NAME.tar.gz" "$NAME"
(cd "$WORK/srv/dl/v$VER" && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256")
echo "v$VER" >"$WORK/srv/latest"
cp "$REPO/install.sh" "$WORK/srv/raw/main/install.sh"

info "containers"
lxc_setup
new_ct $LH caddy curl ca-certificates iproute2 python3
new_ct $N1 curl ca-certificates iproute2 iputils-ping nftables python3
new_ct $N2 curl ca-certificates iproute2 iputils-ping nftables python3 sudo
python3 -I "$REPO/tests/install/fake_release.py" "$WORK/srv" "$WORK/port" "$HOST_IP" &
SERVERS=$!
ip addr add $FAR/32 dev lxcbr0 2>/dev/null
cat >"$WORK/far/whoami.py" <<'PY'
import http.server as h
class H(h.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
h.ThreadingHTTPServer(("198.51.100.7", 7001), H).serve_forever()
PY
python3 -I "$WORK/far/whoami.py" &
SERVERS="$SERVERS $!"
sleep 2
BASE=http://$HOST_IP:$(cat "$WORK/port")
for c in $LH $N1 $N2; do put "$c" "$REPO/tests/install/pty_run.py" /root/pty_run.py; done

info "0.6.0, installed by its own installer"
website $LH
old() { in_ct "$1" "curl -fsSL $GITHUB | sh -s -- --version v0.6.0 $2"; }
old $LH "--role lighthouse --endpoint $(ct_ip $LH) --yes" >"$WORK/old-lh.log" 2>&1 || cat "$WORK/old-lh.log"
ok "the lighthouse runs 0.6.0" in_ct $LH '[ "$(meshd --version)" = "meshd 0.6.0" ] && systemctl is-active meshd-lighthouse'
approver $LH n1
JOIN=$(in_ct $LH 'meshd lighthouse join-string' | grep -o 'meshd://[^[:space:]]*')
for c in $N1 $N2; do
  printf '%s\n' "$JOIN" | lxc-attach -n "$c" -- sh -c 'umask 077; cat >/root/join.txt'
  resolves "$c" "$(ct_ip $LH)"
  old "$c" "--role node --join-string-file /root/join.txt --name ${c##*-} --yes" >"$WORK/old-$c.log" 2>&1 || cat "$WORK/old-$c.log"
  ok "$c runs 0.6.0" in_ct "$c" '[ "$(meshd --version)" = "meshd 0.6.0" ] && systemctl is-active meshd'
  ok "$c uses a veth pair" status_has "$c" '^device: veth pair'
done
in_ct $N2 'sed -i "1i exit_node = \"n1\"" /etc/meshd/config.toml && systemctl restart meshd' || die "exit node"
IP1=$(ip_of $LH n1)
IP2=$(ip_of $LH n2)

through_exit() { [ "$(in_ct $N2 "curl -s --max-time 5 http://$FAR:7001/")" = "$(ct_ip $N1)" ]; }
mesh_checks() { # label
  local c
  ok "[$1] the lighthouse service is active" in_ct $LH 'systemctl is-active meshd-lighthouse'
  for c in $N1 $N2; do
    eventually "[$1] $c: the lighthouse is up" 90 status_has "$c" '^lighthouse: .* up \('
  done
  eventually "[$1] n2 pings n1" 90 in_ct $N2 "ping -c1 -W2 $IP1"
  eventually "[$1] n1 pings n2" 30 in_ct $N1 "ping -c1 -W2 $IP2"
  eventually "[$1] n2's traffic leaves by the exit node" 60 through_exit
  ok "[$1] the website answers" site_ok $LH
}
mesh_checks "all 0.6.0"

# the documented commands, at a terminal, pressing Enter where asked
documented() { # container args step...
  local c=$1 args=$2; shift 2
  : >"$WORK/steps"
  local s
  for s in "$@"; do printf '%s\t\n' "$s" >>"$WORK/steps"; done
  put "$c" "$WORK/steps" /root/steps
  in_ct "$c" "PTY_TIMEOUT=240 python3 -I /root/pty_run.py /root/owner.log /root/steps -- sh -c 'curl -fsSL $BASE/raw/main/install.sh | MESHD_BASE_URL=$BASE MESHD_RAW_BASE=$BASE/raw sh -s -- $args'"
  local rc=$?
  in_ct "$c" 'cat /root/owner.log'
  ok "$c: $args succeeds, with $# question(s) (exit $rc)" test "$rc" = 0
  ok "$c: now runs $VER" in_ct "$c" "[ \"\$(meshd --version)\" = \"meshd $VER\" ]"
}
upgrade_lighthouse() {
  documented $LH "--web $SITE" "Continue?"
  ok "the lighthouse is active" in_ct $LH 'systemctl is-active meshd-lighthouse'
}

if [ "$ORDER" = lighthouse-first ]; then
  upgrade_lighthouse
  mesh_checks "lighthouse $VER, computers 0.6.0"
  documented $N1 --upgrade
  mesh_checks "exit node upgraded"
  documented $N2 --upgrade
  mesh_checks "all upgraded"
else
  documented $N1 --upgrade
  mesh_checks "exit node upgraded, lighthouse 0.6.0"
  documented $N2 --upgrade
  mesh_checks "computers $VER, lighthouse 0.6.0"
  upgrade_lighthouse
  mesh_checks "all upgraded"
fi
for c in $N1 $N2; do
  eventually "$c has the address" 120 in_ct "$c" "grep -q '^lighthouse_web = \"$SITE/' /etc/meshd/config.toml"
  eventually "$c says it has not tried it" 30 status_has "$c" "^https fallback: address known, not tried yet \($SITE\)"
done

# The commands INSTALL.md gives for this, taken from it and run as they stand,
# one after another, while 0.7 is running with the address.
info "back to 0.6.0 on a computer that has the address"
awk '/<!-- back-linux -->/{m=1; next} m && /^ *```/{ if (in_) exit; in_=1; next } in_ { sub(/^ */, ""); print }' \
  "$REPO/docs/INSTALL.md" >"$WORK/back.sh"
cat "$WORK/back.sh"
[ "$(wc -l <"$WORK/back.sh")" = 4 ] || die "INSTALL.md: the commands for going back are not there"
# (the first installs 0.6.0, which the line in config.toml keeps from starting)
in_ct $N2 "$(sed -n 1p "$WORK/back.sh")" >"$WORK/down.log" 2>&1
cat "$WORK/down.log"
# nothing after this means anything unless the old program really is there
if [ "$(in_ct $N2 'meshd --version')" = "meshd 0.6.0" ]; then
  pass "n2 has 0.6.0 again"
  sleep 10
  ok "0.6.0 does not start with lighthouse_web in config.toml" in_ct $N2 '! systemctl is-active meshd'
  ok "and says why" in_ct $N2 'journalctl -u meshd -n 20 --no-pager | grep -q lighthouse_web'
  while IFS= read -r line; do
    ok "documented: $line" in_ct $N2 "$line"
  done < <(sed 1d "$WORK/back.sh")
  eventually "then it runs" 60 in_ct $N2 'systemctl is-active meshd'
  sleep 10
  ok "and stays so" in_ct $N2 'systemctl is-active meshd && ! grep -q "^lighthouse_web" /etc/meshd/config.toml'
  ok "and it is still 0.6.0" in_ct $N2 '[ "$(meshd --version)" = "meshd 0.6.0" ]'
  mesh_checks "n2 back on 0.6.0"
else
  fail "n2 has 0.6.0 again (the rest of going back is skipped)"
fi

summary
