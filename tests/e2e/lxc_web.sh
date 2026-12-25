#!/usr/bin/env bash
# shellcheck disable=SC2016 # commands for the containers: expanded there
# `meshd-setup --web` on real systems: the lighthouse in an unprivileged Ubuntu
# 24.04 container with systemd and Ubuntu's own caddy.service, two computers in
# containers without /dev/net/tun. Turned on; a computer with UDP cut gets
# through by HTTPS; everything comes back after a reboot; turned off; and a
# reload that really fails leaves the website up and the files as they were.
# Needs a DEBUG build (only that can be told to trust Caddy's own authority):
#
#     cargo build && sudo tests/e2e/lxc_web.sh
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
MESHD=${MESHD:-$REPO/target/debug/meshd}
[ -x "$MESHD" ] || { echo "no meshd binary at $MESHD" >&2; exit 2; }
# shellcheck source=tests/e2e/lxc_lib.sh
. "$HERE/lxc_lib.sh"

LH=meshd-web-lh
N1=meshd-web-n1
N2=meshd-web-n2
CADDYFILE=/etc/caddy/Caddyfile

info "containers"
lxc_setup
new_ct $LH caddy curl ca-certificates iproute2
new_ct $N1 iproute2 iputils-ping iptables
new_ct $N2 iproute2 iputils-ping
strip -o "$WORK/meshd" "$MESHD" || die "strip"
for c in $LH $N1 $N2; do
  tar -C "$REPO" -cf - install.sh packaging | lxc-attach -n "$c" -- tar -C /root -xf - || die "copy"
  put "$c" "$WORK/meshd" /root/meshd 755
done
setup() { in_ct "$1" "cd /root && sh install.sh --binary /root/meshd --packaging /root/packaging $2"; }

info "the website, and then the mesh"
website $LH
ok "the website answers" site_ok $LH
setup $LH "--role lighthouse --endpoint $(ct_ip $LH):51820 --yes" >"$WORK/lh.log" 2>&1
ok "the lighthouse is set up" grep -q RUNNING "$WORK/lh.log"
approver $LH
JOIN=$(in_ct $LH 'meshd lighthouse join-string' | grep -o 'meshd://[^[:space:]]*')
for c in $N1 $N2; do
  printf '%s\n' "$JOIN" | lxc-attach -n "$c" -- sh -c 'umask 077; cat >/root/join.txt'
  setup "$c" "--role node --join-string-file /root/join.txt --name ${c##*-} --yes" >"$WORK/$c.log" 2>&1
  ok "$c joined and runs" grep -q RUNNING "$WORK/$c.log"
  resolves "$c" "$(ct_ip $LH)"
  # only for this test: the node trusts the authority of the test's Caddy
  put "$c" "$WORK/root.pem" /etc/meshd/test-root.pem
  in_ct "$c" 'mkdir -p /etc/systemd/system/meshd.service.d &&
    x=$(sed -n "s/^ExecStart=\([^ ]*\) /\1 --https-test-root \/etc\/meshd\/test-root.pem /p" /etc/systemd/system/meshd.service) &&
    printf "[Service]\nExecStart=\nExecStart=%s\n" "$x" >/etc/systemd/system/meshd.service.d/test.conf &&
    systemctl daemon-reload && systemctl restart meshd' || die "$c: cannot add the test root"
done
IP2=$(ip_of $LH n2)
eventually "n1 pings n2" 90 in_ct $N1 "ping -c1 -W2 $IP2"

info "--web"
in_ct $LH "cp $CADDYFILE /root/Caddyfile.before"
setup $LH "--web $SITE --yes" >"$WORK/web.log" 2>&1
rc=$?
cat "$WORK/web.log"
ok "--web succeeds (exit $rc)" test "$rc" = 0
ok "two lines were added" in_ct $LH "[ \"\$(diff /root/Caddyfile.before $CADDYFILE | grep -c '^>')\" = 2 ]"
ok "the website answers" site_ok $LH
ok "caddy.service is active" in_ct $LH 'systemctl is-active caddy'
for c in $N1 $N2; do
  eventually "$c has the address" 60 in_ct "$c" "grep -q '^lighthouse_web = \"$SITE/' /etc/meshd/config.toml"
done

info "n1's network drops UDP"
cut_udp() { in_ct $N1 'iptables -I OUTPUT -o eth0 -p udp -j DROP && iptables -I INPUT -i eth0 -p udp -j DROP'; }
cut_udp || die "iptables"
eventually "n1 is through by HTTPS" 120 status_has $N1 '^lighthouse: .* up \(https\)'
eventually "n1 says it works" 30 status_has $N1 "^https fallback: ready \($SITE\)"
eventually "n1 pings n2" 60 in_ct $N1 "ping -c1 -W2 $IP2"

info "reboot all three"
reboot_cts
cut_udp || die "iptables"
eventually "the website is back" 60 site_ok $LH
ok "caddy.service is active" in_ct $LH 'systemctl is-active caddy'
ok "the lighthouse is active" in_ct $LH 'systemctl is-active meshd-lighthouse'
eventually "n1 is back by HTTPS" 150 status_has $N1 '^lighthouse: .* up \(https\)'
eventually "n1 pings n2" 90 in_ct $N1 "ping -c1 -W2 $IP2"

info "--web off"
in_ct $N1 'iptables -F'
eventually "n1 pings n2 with UDP back" 90 in_ct $N1 "ping -c1 -W2 $IP2"
setup $LH "--web off --yes" >"$WORK/off.log" 2>&1
rc=$?
cat "$WORK/off.log"
ok "--web off succeeds (exit $rc)" test "$rc" = 0
ok "the Caddyfile is as it was, byte for byte" in_ct $LH "cmp $CADDYFILE /root/Caddyfile.before"
ok "the website answers" site_ok $LH
for c in $N1 $N2; do
  eventually "$c forgot the address" 90 in_ct "$c" '! grep -q "^lighthouse_web" /etc/meshd/config.toml'
done
eventually "n1 pings n2" 90 in_ct $N1 "ping -c1 -W2 $IP2"

info "a reload that really fails (Caddy's admin endpoint is off)"
in_ct $LH "sed -i '1i {\n\tadmin off\n}' $CADDYFILE && systemctl restart caddy" || die "cannot turn the admin endpoint off"
ok "systemctl reload fails here" in_ct $LH '! systemctl reload caddy'
eventually "the website answers" 30 site_ok $LH
in_ct $LH "cp $CADDYFILE /root/Caddyfile.f && cp /var/lib/meshd/mesh.toml /root/mesh.f && cp /etc/systemd/system/meshd-lighthouse.service /root/unit.f"
setup $LH "--web $SITE --yes" >"$WORK/fail.log" 2>&1
rc=$?
cat "$WORK/fail.log"
ok "--web fails (exit $rc)" test "$rc" != 0
ok "it says Caddy did not accept the file" grep -q 'Caddy did not accept' "$WORK/fail.log"
ok "it says everything is as before" grep -q 'everything is as it was before' "$WORK/fail.log"
ok "Caddyfile byte-identical" in_ct $LH "cmp $CADDYFILE /root/Caddyfile.f"
ok "mesh.toml byte-identical" in_ct $LH 'cmp /var/lib/meshd/mesh.toml /root/mesh.f'
ok "service file byte-identical" in_ct $LH 'cmp /etc/systemd/system/meshd-lighthouse.service /root/unit.f'
ok "the website answers" site_ok $LH
eventually "n1 pings n2" 60 in_ct $N1 "ping -c1 -W2 $IP2"

summary
