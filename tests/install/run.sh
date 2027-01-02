#!/bin/sh
# shellcheck disable=SC2034,SC2154,SC2329,SC2317,SC2015,SC2086,SC2143,SC2153,SC1091
# Test suite for install.sh. Fake systemctl/launchctl/ufw/sudo/... are put
# first on PATH; the meshd binary is real (MESHD_REAL), so init, join, pending
# and approve are the genuine article and a real lighthouse daemon runs on
# loopback. Run:  MESHD_REAL=/path/to/meshd sh tests/install/run.sh [pattern]
set -u
. "$(dirname "$0")/lib.sh"
ONLY="${1:-}"
want() { [ -z "$ONLY" ] || case "$1" in *"$ONLY"*) return 0 ;; *) return 1 ;; esac; }

# ---------------------------------------------------------------- lighthouse
if want lighthouse; then
new_test "lighthouse: flags only, real daemon, everything verified"
FAKE_RUN=1; MESHD_PROBE_TRIES=40; export FAKE_RUN MESHD_PROBE_TRIES
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "exit 0"
a_file "$T/lh/ca.pub" "CA created"
a_file "$T/units/meshd-lighthouse.service" "unit installed"
a_grep "^ExecStart=$T/bin/meshd lighthouse run --dir $T/lh --listen 0.0.0.0:$P\$" "$T/units/meshd-lighthouse.service" "ExecStart adapted"
a_grep "^InaccessiblePaths=-$T/lh/ca.key\$" "$T/units/meshd-lighthouse.service" "ca.key still hidden from the daemon"
a_grep "^ReadWritePaths=$T/lh/pending $T/lh/ca.lock $T/lh/secrets\$" "$T/units/meshd-lighthouse.service" "ReadWritePaths adapted"
a_grep '^ProtectSystem=strict$' "$T/units/meshd-lighthouse.service" "ProtectSystem=strict kept"
a_grep '^CapabilityBoundingSet=$' "$T/units/meshd-lighthouse.service" "CapabilityBoundingSet kept"
a_log "systemctl daemon-reload" "daemon-reload"
a_log "systemctl enable --now meshd-lighthouse" "enable --now"
a_out "the service is running" "reports service active"
a_out "is open on this server" "reports port bound"
a_out "no errors in the log" "reports a clean log"
a_out "was answered by the lighthouse" "self-test through the advertised address succeeded"
a_out "must allow inbound UDP $P" "cloud firewall reminder"
a_noout "meshd://" "join string not printed without asking"
a_noout "FAIL" "no failures"
[ "$(stat -c %a "$T/units/meshd-lighthouse.service" 2>/dev/null || stat -f %Lp "$T/units/meshd-lighthouse.service")" = 644 ] && pass "unit mode 0644" || fail "unit mode 0644"
"$REAL_MESHD" pending --dir "$T/lh" > "$T/pending.txt"
a_grep 'No pending' "$T/pending.txt" "the self-test request was denied again"
systemctl_pid=$(cat "$T/fake/pid.meshd-lighthouse" 2>/dev/null); stop_bg "${systemctl_pid:-0}"

new_test "lighthouse: re-run with the same answers changes nothing"
FAKE_RUN=1; MESHD_PROBE_TRIES=40; export FAKE_RUN MESHD_PROBE_TRIES
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "first run"
tree_sum "$T/lh" "$T/units" > "$T/sum1"
: > "$FAKE_LOG"
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "second run exit 0"
tree_sum "$T/lh" "$T/units" > "$T/sum2"
if cmp -s "$T/sum1" "$T/sum2"; then pass "state and unit files byte-identical"; else fail "files changed" "$(diff "$T/sum1" "$T/sum2")"; fi
a_out "already a lighthouse" "says so"
a_out "already installed" "binary: already installed"
a_out "already up to date" "unit: already up to date"
a_nolog "systemctl restart" "no needless restart"
stop_bg "$(cat "$T/fake/pid.meshd-lighthouse" 2>/dev/null || echo 0)"

new_test "lighthouse: an existing CA is never overwritten"
"$REAL_MESHD" lighthouse init --network 10.55.0.0/24 --endpoint 127.0.0.1:$P --dir "$T/lh" >/dev/null
tree_sum "$T/lh" > "$T/sum1"
run_installer --role lighthouse --endpoint "198.51.100.9:7777" --network 10.99.0.0/24 --service no --yes
a_rc 0 "exit 0"
tree_sum "$T/lh" > "$T/sum2"
if cmp -s "$T/sum1" "$T/sum2"; then pass "ca.key, secrets, mesh.toml untouched"; else fail "state changed" "$(diff "$T/sum1" "$T/sum2")"; fi
a_out "already a lighthouse" "says so"
a_noout "initialised" "no init"

new_test "lighthouse: service not running -> failure is shown with a hint"
touch "$T/fake/fail-start"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 1 "exit 1"
a_out "the service is not running" "says what failed"
a_out "journalctl -u meshd-lighthouse -e" "gives the fix"
a_grep '✘' "$T/out" "prints the failure mark"

new_test "lighthouse: port not bound -> failure is shown with a hint"
touch "$T/fake/fail-bind"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 1 "exit 1"
a_out "nothing is listening on UDP $P" "says what failed"
a_out "ss -ulnp" "gives the fix"

new_test "lighthouse: errors in the log are shown"
echo "meshd: error: something broke" > "$T/fake/journal"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 1 "exit 1"
a_out "the log shows errors" "says so"
a_out "something broke" "quotes the line"

new_test "lighthouse: self-test with nothing answering is inconclusive, not fatal"
MESHD_PROBE_TRIES=8; export MESHD_PROBE_TRIES
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "exit 0"
a_out "got no answer" "explains the probe failed"
a_out "does not prove a fault" "and that it is not necessarily a fault"
fi

# ---------------------------------------------------------------- udp443
if want udp443; then
new_test "udp443: a web server's HTTP/3 holds the default port: said, with the fix"
echo 'UNCONN 0 0 *:443 *:* users:(("caddy",pid=77,fd=8))' > "$T/fake/bound"
run_installer --role lighthouse --endpoint 203.0.113.5 --yes
a_rc 1 "exit 1"
a_out "UDP port 443 is already in use by caddy (pid 77)." "says who has it"
a_out "protocols h1 h2" "and how to turn HTTP/3 off"
a_noout "WireGuard" "no WireGuard aside for 443"
a_nofile "$T/lh/ca.pub" "nothing was created"

new_test "udp443: 51820 in use keeps the WireGuard aside and says nothing of HTTP/3"
echo 'UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*' > "$T/fake/bound"
run_installer --role lighthouse --endpoint 203.0.113.5:51820 --yes
a_rc 1 "exit 1"
a_out "(WireGuard uses 51820 too.)" "the aside"
a_noout "protocols h1 h2" "no HTTP/3 advice"

new_test "udp443: an older release's unit file is adapted to the port and capability"
mkdir -p "$T/oldpkg"; cp "$PKG"/* "$T/oldpkg/"
sed 's/--listen 0.0.0.0:443/--listen 0.0.0.0:51820/g; s/^CapabilityBoundingSet=.*/CapabilityBoundingSet=/' \
  "$PKG/meshd-lighthouse.service" > "$T/oldpkg/meshd-lighthouse.service"
pkg_saved=$PKG; PKG="$T/oldpkg"
run_installer --role lighthouse --endpoint 203.0.113.5 --yes
PKG=$pkg_saved
a_grep "^ExecStart=$T/bin/meshd lighthouse run --dir $T/lh --listen 0.0.0.0:443\$" "$T/units/meshd-lighthouse.service" "listens on 443"
a_grep '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' "$T/units/meshd-lighthouse.service" "may bind a low port"
fi

# ---------------------------------------------------------------- firewall
if want firewall; then
new_test "firewall: ufw, --open-firewall yes"
touch "$T/fake/ufw-active"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --open-firewall yes --yes
a_rc 0 "exit 0"
a_log "ufw allow $P/udp" "opens the port"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --open-firewall yes --yes
a_out "already allows UDP $P" "second run: already open"

new_test "firewall: ufw, --open-firewall no and unspecified with --yes"
touch "$T/fake/ufw-active"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --open-firewall no --yes
a_nolog "ufw allow" "no => untouched"
a_out "sudo ufw allow $P/udp" "prints the command to run later"
rm -f "$T/fake/ufw-rules"; : > "$FAKE_LOG"
rm -rf "$T/lh"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_nolog "ufw allow" "not asked => not changed"

new_test "firewall: firewalld"
touch "$T/fake/firewalld"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --open-firewall yes --yes
a_log "firewall-cmd --permanent --add-port=$P/udp" "adds the port"
a_log "firewall-cmd --add-port=$P/udp" "and at runtime"
a_nolog "firewall-cmd --reload" "no reload (it drops runtime rules)"

new_test "firewall: a stopped firewalld is left alone"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --open-firewall yes --yes
a_nolog "firewall-cmd --permanent" "not touched"
a_noout "firewalld" "not mentioned"
fi

# ---------------------------------------------------------------- node
canned_status() { # port
  cat > "$FAKE_STATE/status.txt" <<EOS
updated: 1797639297
node: nodea 10.77.0.2/24
lighthouse: 127.0.0.1:$1 up, heard 2s ago
exit node: none
peers: 1
  laptop    10.77.0.3   direct   198.51.100.6:48552  seen 4s ago   routes -
packets: sent 10 received 9 dropped 0
EOS
  echo "2: mesh0    inet 10.77.0.2/24 scope global mesh0" > "$FAKE_STATE/ifaddrs"
  echo "	inet 10.77.0.2 netmask 0xffffff00" > "$FAKE_STATE/ifconfig"
}
node_setup() { # real lighthouse + approver + join string file
  mkdir -p "$T/lhd"; start_lighthouse "$T/lhd" "$P"; start_approver "$T/lhd"
  JS=$(join_string "$T/lhd"); printf '%s\n' "$JS" > "$T/join.txt"; chmod 600 "$T/join.txt"
  canned_status "$P"
}
leak_check() { # the join string must be nowhere a process list or a log can see it
  if [ -n "$(grep -F "$JS" "$T/out" "$FAKE_LOG" "$T/ps.txt" "$T/units"/* 2>/dev/null)" ]; then fail "$1: join string leaked" "$(grep -lF "$JS" "$T/out" "$FAKE_LOG" "$T/ps.txt" "$T/units"/* 2>/dev/null)"; else pass "$1: join string absent from output, tool logs, unit files and ps"; fi
}

if want node; then
new_test "node: real join + real approval, service, verification, no secret leaks"
node_setup
printf 'x\n' > "$T/sentinel"; sh -c 'sleep 3; :' SENTINEL-ARGV-CHECK &
snapshot_ps "$T/ps.txt" & PSP=$!
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
sleep 0.5; kill $PSP 2>/dev/null; wait $PSP 2>/dev/null
a_rc 0 "exit 0"
a_file "$T/node/node.cert" "certificate issued by the real lighthouse"
a_grep "^ExecStart=$T/bin/meshd up --dir $T/node\$" "$T/units/meshd.service" "node unit runs meshd up with the node dir"
a_log "systemctl enable --now meshd" "enable --now"
a_out "Verification code:" "shows the verification code"
a_out "sudo meshd approve nodea --code " "prints the single approve line"
a_out "connected to the lighthouse" "verified: lighthouse up"
a_out "mesh address 10.77.0.2 is on the network interface" "verified: IP on interface"
a_out "laptop" "peers listed"
a_grep 'SENTINEL-ARGV-CHECK' "$T/ps.txt" "(control) the ps sampler does see argv"
leak_check "node"
"$REAL_MESHD" list --dir "$T/lhd" > "$T/list.txt"; a_grep '^nodea ' "$T/list.txt" "lighthouse lists nodea"
stop_bg "$LH_PID"

new_test "node: re-run is a no-op"
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 0 "first run"
tree_sum "$T/node" "$T/units" > "$T/sum1"; : > "$FAKE_LOG"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 0 "second run exit 0"
tree_sum "$T/node" "$T/units" > "$T/sum2"
if cmp -s "$T/sum1" "$T/sum2"; then pass "keys, certificate, unit unchanged"; else fail "changed" "$(diff "$T/sum1" "$T/sum2")"; fi
a_out "already joined the mesh" "says so"
a_nolog "meshd join" "does not join again"
a_nolog "systemctl restart" "no restart"

new_test "node: verification failure shows the cross and the fix"
node_setup; rm -f "$T/fake/status.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 1 "exit 1"
a_grep '✘' "$T/out" "prints the cross"
a_out "not connected to the lighthouse yet" "says what failed"
a_out "sudo $T/bin/meshd status" "says how to look closer"

new_test "node: --join-string - reads stdin; wrong arguments refused"
node_setup
run_installer_in "$T/join.txt" --role node --join-string - --name nodea --yes
a_rc 0 "stdin join string works"
a_file "$T/node/node.cert" "joined"
run_installer --role node --join-string "meshd://x" --name nodea --yes
a_rc 1 "a join string on the command line is refused"
a_out "ps and shell history" "with the reason"

new_test "node: no systemd -> no service, tells how to run it"
node_setup; MESHD_TEST_SYSTEMD=""; export MESHD_TEST_SYSTEMD
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
if [ -d /run/systemd/system ]; then pass "(host has systemd; skipped)"; else
a_rc 0 "exit 0"; a_out "systemd is not running here" "explains"; a_nofile "$T/units/meshd.service" "no unit written"; fi
fi

# ---------------------------------------------------------------- diagnosis
if want diagnos; then
new_test "diagnosis: DNS failure is named"
FAKE_JOIN=noreply; FAKE_DNS_FAIL=nonexistent.invalid; export FAKE_JOIN FAKE_DNS_FAIL
printf 'meshd://nonexistent.invalid:51820/AAAAAAAA/BBBBBBBB\n' > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "cannot look up 'nonexistent.invalid'" "names DNS as the cause"
a_noout "not answering on" "and only that cause"
a_out "Contacting the lighthouse" "still waiting"

new_test "diagnosis: unsynchronised clock is named"
FAKE_JOIN=noreply; FAKE_NTP=no; export FAKE_JOIN FAKE_NTP
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "clock is not synchronised" "names the clock"
a_out "sudo timedatectl set-ntp true" "gives the fix"
a_out "not answering on" "S10: and still checks the lighthouse"
a_nolog "set-ntp" "not changed without being asked"

new_test "diagnosis: web clock check (asked first) finds a 5 minute skew"
# 310, not 300: the installer reads its clock after the server wrote the date, and
# a second that ticks in between must not leave less than 300
FAKE_JOIN=noreply; FAKE_SKEW=310; export FAKE_JOIN FAKE_SKEW
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
printf 'y\ny\n' > "$T/ans"
run_answers "$T/ans" --role node --join-string-file "$T/join.txt" --name nodea --service no
a_out "contacts a third party" "asks before contacting a third party"
a_grep "off by about 3[0-9][0-9] seconds \\(behind" "$T/out" "reports the skew"
a_noout "not answering on" "only that cause"
a_log "curl -q -fsSI" "contacted the web server only after consent"

new_test "diagnosis: consent refused -> no third party is contacted"
FAKE_JOIN=noreply; export FAKE_JOIN
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
printf 'y\nn\n' > "$T/ans"
run_answers "$T/ans" --role node --join-string-file "$T/join.txt" --name nodea --service no
a_nolog "curl" "no request to a third party"
a_out "not answering on 127.0.0.1:$P" "falls back to the lighthouse hint"

new_test "diagnosis: nothing found -> the lighthouse is blamed, with the exact next steps"
FAKE_JOIN=noreply; export FAKE_JOIN
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "the lighthouse is not answering on 127.0.0.1:$P" "one clear cause"
a_out "sudo meshd-setup" "points at the lighthouse wizard"
a_out "show status" "and the option"
a_out "inbound UDP $P" "and the cloud firewall"
a_out "meshd 0.3.0" "prints this machine's version"
a_noout "clock" "no unrelated causes"

new_test "diagnosis: a reply arriving later continues automatically"
FAKE_JOIN=slow; export FAKE_JOIN
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
canned_status "$P"
run_installer --role node --join-string-file "$T/join.txt" --name slow --yes
a_rc 0 "exit 0"
a_out "not answering on 127.0.0.1:$P" "diagnosis printed while waiting"
a_out "Approved: slow is" "then approval is picked up"
a_file "$T/units/meshd.service" "and the service is installed"
a_out "This computer is on the mesh" "and verified"
a_out "RUNNING" "final box"

new_test "diagnosis: the real binary's no-reply message triggers it"
# a join string for a lighthouse that is not running
"$REAL_MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "127.0.0.1:$P" --dir "$T/dead" >/dev/null
join_string "$T/dead" > "$T/join.txt"; chmod 600 "$T/join.txt"
sed -i.bak "s/:$P\//:$((P + 1))\//" "$T/join.txt" 2>/dev/null; rm -f "$T/join.txt.bak"
FAKE_NTP=yes; export FAKE_NTP
run_installer_for 24 --binary "$REAL_MESHD" --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "No reply yet from the lighthouse" "diagnosis started"
a_out "not answering on 127.0.0.1:$((P + 1))" "names the dead address"
fi

# ---------------------------------------------------------------- menu actions
lh_ready() { # a lighthouse state dir that is "running" in the fakes
  "$REAL_MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "203.0.113.5:$P" --dir "$T/lh" >/dev/null
  touch "$T/fake/active.meshd-lighthouse"
  echo "UNCONN 0 0 0.0.0.0:$P 0.0.0.0:*" > "$T/fake/bound"
}
if want status; then
new_test "status: verdict explains each kind of problem"
lh_ready
cat > "$T/fake/stats" <<EOS
meshd: lighthouse statistics
  nodes online 2, half-open 0, limiter entries 1
  resting nodes: nodeb (resting, next check-in in 12 min)
  obfuscation drops: 3 without a valid tag, 1 from another meshd wire version, 5 stale (clock more than 2 min off or an old recording), 0 replayed, 0 refused (replay cache full)
EOS
echo 2 > "$T/ans"
run_answers "$T/ans"
a_rc 0 "exit 0"
a_out "the service is running" "service state"
a_out "UDP port $P is open on this server" "port state"
a_out "computers online now: 2" "online count from SIGUSR1 counters"
a_out "nodeb (resting, next check-in in 12 min)" "resting nodes are named"
a_out "3 datagrams without a valid tag (usually internet scans" "wrong tags are information"
a_out "1 datagrams from another meshd version" "other release"
a_out "5 stale datagrams" "stale"
a_out "Verdict: healthy" "S1: counters do not make a healthy lighthouse unhealthy"
a_noout "needs attention" "no red verdict"
a_log "systemctl kill -s USR1 meshd-lighthouse" "asked the daemon for its counters"
a_out "last log lines" "log lines"

new_test "status: healthy lighthouse"
lh_ready
cat > "$T/fake/stats" <<EOS
  nodes online 1, half-open 0, limiter entries 1
  obfuscation drops: 0 without a valid tag, 0 from another meshd wire version, 0 stale (clock more than 2 min off), 0 replayed
EOS
echo 2 > "$T/ans"
run_answers "$T/ans"
a_out "Verdict: healthy" "healthy verdict"
a_noout "needs attention" "no complaints"

new_test "status: a stopped service is called out with the fix"
lh_ready; rm -f "$T/fake/active.meshd-lighthouse" "$T/fake/bound"
echo 2 > "$T/ans"
run_answers "$T/ans"
a_out "the service is not running" "says so"
a_out "nothing listens on UDP $P" "port too"
a_out "needs attention" "verdict"
fi

if want approve; then
new_test "approve: shows name, code and source; needs one y/N"
mkdir -p "$T/lhd"; start_lighthouse "$T/lhd" "$P"
MESHD_STATE_DIR="$T/lhd"; export MESHD_STATE_DIR
JS=$(join_string "$T/lhd")
( printf '%s\n' "$JS" | "$REAL_MESHD" join - --name laptop --dir "$T/nx" >"$T/join.log" 2>&1 & echo $! > "$T/jpid" )
BGPIDS="$BGPIDS $(cat "$T/jpid")"
sleep 3
CODE=$(sed -n 's/^Verification code: *//p' "$T/join.log")
printf '1\nn\n' > "$T/ans"
run_answers "$T/ans"
a_out "name:    laptop" "name"
a_out "code:    $CODE" "code"
a_out "from:    127.0.0.1:" "source address"
a_out "Approve laptop?" "single y/N question"
a_out "Not approved" "n declines"
"$REAL_MESHD" pending --dir "$T/lhd" > "$T/p.txt"; a_grep '^laptop ' "$T/p.txt" "still pending after n"
printf '1\ny\n' > "$T/ans"
run_answers "$T/ans"
a_rc 0 "exit 0"
a_out "approved laptop" "y approves"
"$REAL_MESHD" list --dir "$T/lhd" > "$T/l.txt"; a_grep '^laptop ' "$T/l.txt" "certificate issued"
sleep 6; a_file "$T/nx/node.cert" "the waiting node received its certificate by itself"
printf '1\n' > "$T/ans"
run_answers "$T/ans"
a_out "Nobody is waiting" "empty list explained"
stop_bg "$LH_PID"
fi

if want joinstring; then
new_test "menu: show the join string on request"
lh_ready
JS=$(join_string "$T/lh")
echo 3 > "$T/ans"
run_answers "$T/ans"
a_out "$JS" "prints it when asked"
new_test "lighthouse wizard: join string offered, shown only on yes"
FAKE_RUN=""; export FAKE_RUN
printf '\n127.0.0.1\n\n\n\ny\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse
a_noout "meshd://" "answering n keeps it hidden"
a_out "sudo $T/bin/meshd lighthouse join-string" "prints the command to show it later"
fi

# ---------------------------------------------------------------- uninstall
if want uninstall; then
new_test "uninstall: removes services and binary, keeps state"
FAKE_RUN=1; export FAKE_RUN
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
sum_before=$(tree_sum "$T/lh" | cut -d' ' -f1 | sha256sum)
run_installer --uninstall
a_rc 0 "exit 0"
a_nofile "$T/units/meshd-lighthouse.service" "unit removed"
a_nofile "$T/bin/meshd" "binary removed"
a_log "systemctl disable --now meshd-lighthouse" "service stopped and disabled"
a_file "$T/lh/ca.key" "CA key kept"
[ "$(tree_sum "$T/lh" | cut -d' ' -f1 | sha256sum)" = "$sum_before" ] && pass "state untouched" || fail "state changed"
a_out "kept $T/lh" "says it kept the state"
run_installer --uninstall
a_rc 0 "second uninstall exit 0"
a_out "kept $T/lh" "still reports the kept state"

new_test "uninstall: state is deleted only when its path is typed"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --service no --yes
printf 'y\nnope\n' > "$T/ans"
run_answers "$T/ans" --uninstall
a_file "$T/lh/ca.key" "wrong text: kept"
printf 'y\n%s\n' "$T/lh" > "$T/ans"
run_answers "$T/ans" --uninstall
a_nofile "$T/lh" "exact path typed: deleted"

new_test "uninstall: removes a veth pair that a killed meshd left"
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
: > "$FAKE_LOG"; FAKE_LEFTOVER=1; export FAKE_LEFTOVER
run_installer --uninstall
a_rc 0 "exit 0"
a_log "meshd remove-device" "the program is asked"
a_out "removed the veth pair that meshd had left" "says so"
unset FAKE_LEFTOVER
stop_bg "$LH_PID"

new_test "uninstall: the program is asked to clean up before it goes, also with nothing running"
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_nofile "$T/units/meshd.service" "(no service here)"
: > "$FAKE_LOG"
run_installer --uninstall
a_rc 0 "exit 0"
a_log "meshd remove-device --dir $T/node" "asked, with the node's directory"
a_nofile "$T/bin/meshd" "and then removed"
stop_bg "$LH_PID"

new_test "uninstall: nothing installed"
run_installer --uninstall
a_rc 0 "exit 0"
a_out "Nothing to uninstall" "says so"
fi

# ---------------------------------------------------------------- misc
if want misc; then
new_test "no terminal and no flags: installs the binary only"
run_installer
a_rc 0 "exit 0"
a_file "$T/bin/meshd" "binary installed"
a_out "sudo $T/bin/meshd-setup" "prints how to finish the setup"
a_nofile "$T/lh" "no lighthouse state"
a_nofile "$T/node" "no node state"
a_nolog "systemctl" "no service tools touched"
a_nolog "sudo" "no sudo"

new_test "--role binary"
run_installer --role binary --yes
a_rc 0 "exit 0"; a_file "$T/bin/meshd" "binary installed"; a_nolog "systemctl" "nothing else"

new_test "--yes with a missing answer names the flag"
run_installer --yes
a_rc 1 "no role: fails"; a_out "--role" "names --role"
run_installer --role lighthouse --yes
a_rc 1 "lighthouse without endpoint: fails"; a_out "--endpoint" "names --endpoint"
a_nofile "$T/lh" "nothing created"
run_installer --role node --yes
a_rc 1 "node without join string: fails"; a_out "--join-string-file" "names the flag"
run_installer --role node --join-string-file "$T/nonexistent" --yes
a_rc 1 "missing file: fails"

new_test "invalid answers are refused before anything happens"
for args in "--port 70000" "--port 0" "--port 80a" "--network 10.0.0.0/33" "--network 10.0.0.0/7" "--network 300.1.1.0/24" "--name Bad_Name" "--name a--b-$(printf 'x%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33)" "--endpoint a/b" "--endpoint 1.2.3:51820" "--role admin" "--service maybe"; do
  # shellcheck disable=SC2086
  run_installer --role lighthouse --endpoint 203.0.113.5 --yes $args
  if [ "$RC" = 1 ] && [ ! -e "$T/lh" ]; then pass "rejected: $(printf '%s' "$args" | cut -c1-30)"; else fail "not rejected: $args (rc $RC)" "$(tail -n 5 "$T/out")"; fi
done

new_test "interactive: bad answers are asked again; Enter takes the defaults"
printf '1\n\nbad host!\n999.1.1.1\n127.0.0.1\n99999\nabc\n\n10.0.0.0/40\nnot-a-net\n\nmaybe\n\n\nn\nn\n' > "$T/ans"
# 1 menu; (private source -> lookup question) Enter=n; address x3 (two bad); port x3 (two bad, then default); network (two bad, then default); Continue? maybe -> again, Enter; service Enter; join string n
printf '1\n\nbad host!\n999.1.1.1\n127.0.0.1\n99999\nabc\n\n10.0.0.0/40\nnot-a-net\n\nmaybe\n\n\nn\n' > "$T/ans"
run_answers "$T/ans"
a_out "[443]" "port default shown"
a_out "[10.77.0.0/24]" "network default shown"
a_out "that is not an IP address or a host name" "bad address re-asked"
a_out "a port is a number from 1 to 65535" "bad port re-asked"
a_out "write it like 10.77.0.0/24" "bad network re-asked"
a_out "please answer y or n" "bad yes/no re-asked"
a_file "$T/lh/ca.pub" "ended with a working lighthouse using the defaults"
a_grep 'network = "10.77.0.0/24"' "$T/lh/mesh.toml" "default network used"
a_grep 'endpoint = "127.0.0.1:443"' "$T/lh/mesh.toml" "default port used"

new_test "public IP lookup only with consent"
FAKE_SRC=10.0.0.5; export FAKE_SRC
printf '1\nn\n203.0.113.77\n\n\n\n\nn\n' > "$T/ans"
run_answers "$T/ans"
a_nolog "ipify" "no consent: no third-party request"
a_grep 'endpoint = "203.0.113.77:443"' "$T/lh/mesh.toml" "typed address used"
rm -rf "$T/lh" "$T/fake/bound"; : > "$FAKE_LOG"
printf '1\ny\n\n\n\n\n\nn\n' > "$T/ans"
run_answers "$T/ans"
a_log "ipify" "consent: lookup done"
a_out "[203.0.113.9]" "found address proposed as the default"
a_grep 'endpoint = "203.0.113.9:443"' "$T/lh/mesh.toml" "Enter accepted it"
rm -rf "$T/lh" "$T/fake/bound"; : > "$FAKE_LOG"
FAKE_SRC=198.51.100.20; export FAKE_SRC
printf '1\n\n\n\n\n\nn\n' > "$T/ans"
run_answers "$T/ans"
a_out "looks public: 198.51.100.20" "a public source address is proposed without any lookup"
a_nolog "ipify" "and no third-party request"

new_test "sudo is used, and announced, when not root"
FAKE_UID=1000; FAKE_RUN=1; MESHD_PROBE_TRIES=40; export FAKE_UID FAKE_RUN MESHD_PROBE_TRIES
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "exit 0"
a_out "I will run those steps with sudo" "explains before using sudo"
a_log "sudo -n true" "asks for sudo up front"
a_log "sudo -H $T/bin/meshd lighthouse init" "init runs through sudo"
a_log "sudo -H systemctl enable --now meshd-lighthouse" "service control through sudo"
stop_bg "$(cat "$T/fake/pid.meshd-lighthouse" 2>/dev/null || echo 0)"

new_test "--help"
run_installer --help
a_rc 0 "exit 0"; a_out "--role lighthouse|node|binary" "lists the flags"; a_out "--uninstall" "lists uninstall"

new_test "colours only on a terminal and without NO_COLOR"
run_installer --role binary --yes
a_nogrep "$(printf '\033')" "$T/out" "no escape codes when not a terminal"
fi

# ---------------------------------------------------------------- macOS
if want macos; then
new_test "macOS: lighthouse is refused with an explanation"
FAKE_UNAME_S=Darwin; FAKE_UNAME_M=arm64; export FAKE_UNAME_S FAKE_UNAME_M
run_installer --role lighthouse --endpoint 203.0.113.5 --yes
a_rc 1 "exit 1"
a_out "needs an always-on Linux server" "explains"
a_nofile "$T/lh" "nothing created"

new_test "macOS: node path with launchd, idempotent"
FAKE_UNAME_S=Darwin; FAKE_UNAME_M=arm64; export FAKE_UNAME_S FAKE_UNAME_M
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name studio --yes
a_rc 0 "exit 0"
a_file "$T/units/com.meshd.plist" "plist written"
a_grep "<string>$T/bin/meshd</string>" "$T/units/com.meshd.plist" "plist points at the installed binary"
a_grep "<string>--dir</string>" "$T/units/com.meshd.plist" "plist passes the node dir"
a_grep "<string>$T/node</string>" "$T/units/com.meshd.plist" "with the right path"
a_grep '<key>KeepAlive</key>' "$T/units/com.meshd.plist" "rest of the plist intact"
a_log "launchctl bootstrap system $T/units/com.meshd.plist" "bootstrap"
a_log "launchctl enable system/com.meshd" "enable"
a_nolog "systemctl" "no systemd on a Mac"
a_out "the launchd service is running" "verified"
a_out "connected to the lighthouse" "verified: lighthouse up"
a_out "mesh address 10.77.0.2 is on the network interface" "verified: address on interface"
leak_check "macOS node" 2>/dev/null
: > "$FAKE_LOG"
run_installer --role node --join-string-file "$T/join.txt" --name studio --yes
a_rc 0 "second run exit 0"
a_nolog "launchctl bootstrap" "already loaded: not bootstrapped again"
run_installer --uninstall
a_log "launchctl bootout system/com.meshd" "uninstall boots it out"
a_nofile "$T/units/com.meshd.plist" "plist removed"
a_file "$T/node/node.key" "node key kept"
stop_bg "$LH_PID"
fi

# ---------------------------------------------------------------- safe program location
# shellcheck disable=SC2119  # (lh_install takes optional arguments)
if want safe; then
unit() { printf '%s' "$T/units/meshd-lighthouse.service"; }
# shellcheck disable=SC2120  # extra arguments are optional
lh_install() { run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes "$@"; }
moved_checks() { # what
  S="$T/safe/meshd/bin"
  a_file "$S/meshd" "$1: the program is in the safe directory"
  [ ! -L "$S/meshd" ] && pass "$1: as a real file" || fail "$1: a link in the safe directory"
  a_link "$T/bin/meshd" "$S/meshd" "$1: meshd in --dir links to it"
  a_link "$T/bin/meshd-setup" "$S/meshd-setup" "$1: meshd-setup too"
  a_grep "^ExecStart=$S/meshd lighthouse run " "$(unit)" "$1: the service runs the safe file"
  a_grep "^ExecStartPre=\\+$S/meshd lighthouse migrate " "$(unit)" "$1: ExecStartPre too"
  a_nogrep "^Exec[A-Za-z]*=\+?$T/bin/" "$(unit)" "$1: nothing in the unit runs from --dir"
}

new_test "safe: a --dir another user owns: real files elsewhere, links in --dir, hints by full path"
mkdir -p "$T/bin"; chmod 751 "$T/bin"; mark_user "$T/bin"
lh_install
a_rc 0 "exit 0"
moved_checks "new install"
a_out "$T/bin can be changed without root" "says why"
a_out "sudo $T/safe/meshd/bin/meshd-setup" "meshd-setup by its full path"
a_out "sudo $T/safe/meshd/bin/meshd lighthouse join-string" "meshd by its full path"
a_noout "sudo meshd-setup" "not by a name that --dir decides"
[ "$(mode_of "$T/bin")" = 751 ] && pass "--dir keeps its mode" || fail "mode of --dir changed"
a_nolog "chown" "nothing is chowned"
grep -qx "$T/bin" "$T/safe/meshd/bin/.linkdir" && pass "the link directory is remembered" || fail "no .linkdir"
[ "$(mode_of "$T/safe/meshd")" = 755 ] && pass "the new directories are 755" || fail "mode $(mode_of "$T/safe/meshd")"

new_test "safe: every parent counts, links are followed, group-writable is not safe"
mkdir -p "$T/h/usr/bin"; mark_user "$T/h"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/h/usr/bin" --role lighthouse --endpoint "203.0.113.5:$P" --yes >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "parent owned by a user: exit 0"
a_grep "^ExecStart=$T/safe/meshd/bin/meshd " "$(unit)" "moved although the directory itself is root's"
rm -rf "$T/lh" "$T/units"/* "$T/safe" "$T/fake/bound" "$T"/fake/active.* "$T/h"; mark_clear
# a link in a directory others can change, pointing into a safe one
mkdir -p "$T/open" "$T/fine"; ln -s "$T/fine" "$T/open/bin"; mark_group "$T/open"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/open/bin" --role lighthouse --endpoint "203.0.113.5:$P" --yes >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "a repointable link: exit 0"
a_grep "^ExecStart=$T/safe/meshd/bin/meshd " "$(unit)" "moved: the link could be repointed"
a_out "others than root may write to it" "group-writable is named"
rm -rf "$T/lh" "$T/units"/* "$T/safe" "$T/fake/bound" "$T"/fake/active.* "$T/open" "$T/fine"; mark_clear
# a link in a safe directory, to a directory another user owns
mkdir -p "$T/theirs"; ln -s "$T/theirs" "$T/l"; mark_user "$T/theirs"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/l" --role lighthouse --endpoint "203.0.113.5:$P" --yes >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "a link to a user's directory: exit 0"
a_grep "^ExecStart=$T/safe/meshd/bin/meshd " "$(unit)" "moved: the target is theirs"

new_test "safe: a safe --dir keeps the usual place"
lh_install
a_rc 0 "exit 0"
a_grep "^ExecStart=$T/bin/meshd " "$(unit)" "unit points at --dir"
a_nofile "$T/safe" "no second location"
[ ! -L "$T/bin/meshd" ] && pass "a real file" || fail "a link"

new_test "safe: nowhere safe: stops, installs nothing"
mark_user "$T/bin"; mark_user "$T"
lh_install
a_rc 1 "exit 1"
a_out "nowhere safe to put the program" "says so"
a_nofile "$T/bin/meshd" "nothing installed"
a_nofile "$T/lh" "no lighthouse created"

new_test "safe: a user-owned binary in a safe directory is installed again"
lh_install; mark_user_file "$T/bin/meshd"; : > "$FAKE_LOG"
lh_install
a_rc 0 "exit 0"
a_noout "already installed in" "not left as it is"
a_out "installed meshd" "replaced"

new_test "safe: a service file and state others can change are taken back"
lh_install
mark_user "$(unit)"; mark_user "$T/lh/mesh.toml"; : > "$FAKE_LOG"
lh_install
a_rc 0 "exit 0"
a_log "chown 0 $(unit)" "the unit"
a_log "chown 0 $T/lh/mesh.toml" "mesh.toml"
a_nolog "chown 0 $T/lh/ca.key" "only what needs it"

new_test "safe: a unit directory others can write to: refused"
mark_group "$T/units"
lh_install
a_rc 1 "exit 1"
a_out "a service file there would not be safe" "says why"
a_nofile "$(unit)" "no unit written"

new_test "safe: tools in a PATH directory others can change are not run"
mkdir -p "$T/evil"; mark_user "$T/evil"
for c in ufw id uname awk systemctl; do printf '#!/bin/sh\necho ran-%s >> "%s/evil.log"\nexit 1\n' "$c" "$T" > "$T/evil/$c"; chmod 755 "$T/evil/$c"; done
RC=0; env PATH="$T/evil:$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" --role lighthouse --endpoint "203.0.113.5:$P" --yes >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
a_nofile "$T/evil.log" "none of them ran"

new_test "safe: root's scratch directory is not under \$TMPDIR"
FAKE_UID=0; export FAKE_UID
mkdir -p "$T/usertmp"
RC=0; env TMPDIR="$T/usertmp" PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" --role lighthouse --endpoint "203.0.113.5:$P" --yes >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
a_log "--dir /tmp/meshd-install." "the self-test ran from /tmp"
a_nolog "--dir $T/usertmp" "not from \$TMPDIR"

new_test "safe: by hand only (--role binary --dir): installed as asked, and said what it is not"
mark_user "$T/bin"
run_installer --role binary --yes
a_rc 0 "exit 0"
a_file "$T/bin/meshd" "installed where asked"
[ ! -L "$T/bin/meshd" ] && pass "a real file" || fail "a link"
a_out "NOT meant for a service" "says so"
a_nofile "$T/bin/meshd-setup" "no meshd-setup there (it is run with sudo)"
a_nofile "$T/safe" "nothing elsewhere"
a_nolog "sudo" "no sudo"
lh_install
a_rc 0 "a service afterwards: exit 0"
moved_checks "service after binary"

new_test "safe: uninstall removes both places; meshd-setup from the safe place knows --dir"
mark_user "$T/bin"; lh_install
RC=0; env PATH="$FAKE_BIN:$BASEPATH" sh "$T/safe/meshd/bin/meshd-setup" --uninstall >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
a_nofile "$T/safe/meshd" "safe directory gone"
if [ -L "$T/bin/meshd" ] || [ -e "$T/bin/meshd" ] || [ -L "$T/bin/meshd-setup" ]; then fail "links left" "$(ls -l "$T/bin")"; else pass "links gone"; fi
a_nofile "$(unit)" "unit gone"
a_file "$T/lh/ca.key" "keys kept"
[ -d "$T/bin" ] && pass "--dir itself stays" || fail "--dir removed"
lh_install; run_installer --uninstall
a_nofile "$T/safe/meshd" "the one-liner's --uninstall finds it too"

# --- an installation made before, moved
: "${MESHD_OLD:?set MESHD_OLD to the v0.5.0 release binary (the version installed before)}"
MESHD_NEW="${MESHD_NEW:-$ROOT/target/debug/meshd}"
[ -x "$MESHD_NEW" ] || { echo "set MESHD_NEW to a meshd built from this tree"; exit 1; }
old_install() { # as 0.5.0 left it: everything in --dir, which is the user's
  start_release_server; make_real_release v0.5.0 "$MESHD_OLD"; serve_raw main "$SCRIPT"
  echo v0.5.0 > "$T/srv/latest"
  FAKE_RUN=1; export FAKE_RUN
  run_dl --role lighthouse --endpoint "127.0.0.1:$P" --yes
  a_rc 0 "set up with v0.5.0"
  sed -i.tmp "s/^ExecStart=.*lighthouse run.*/& --pad-data 256/" "$(unit)"; rm -f "$(unit).tmp"
  tree_sum "$T/lh" | grep -v ca.lock > "$T/keys.before"
  mark_user "$T/bin"; : > "$FAKE_LOG"
}
old_stop() { stop_bg "$(cat "$T/fake/pid.meshd-lighthouse" 2>/dev/null || echo 0)"; }
upgraded_checks() { # version
  moved_checks "moved"
  a_grep "^ExecStart=.* --listen 0.0.0.0:$P --pad-data 256\$" "$(unit)" "moved: added options kept"
  "$T/safe/meshd/bin/meshd" --version > "$T/v"; a_grep "meshd $(printf '%s' "$1" | sed 's/\./\\./g')" "$T/v" "moved: version $1"
  tree_sum "$T/lh" | grep -v ca.lock > "$T/keys.after"
  if cmp -s "$T/keys.before" "$T/keys.after"; then pass "moved: keys and settings untouched"; else fail "state changed" "$(diff "$T/keys.before" "$T/keys.after")"; fi
  a_nolog "lighthouse init" "moved: no new setup"
  a_log "systemctl restart meshd-lighthouse" "moved: restarted"
  a_out "can be replaced without being root" "moved: explained"
}

new_test "safe: repair moves a 0.5.0 layout without upgrading or enrolling again"
old_install
printf '4\n\n\nn\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
upgraded_checks 0.5.0
a_grep '^HEAD|^GET /releases/download/v0.5.0/' "$T/srv/requests.log" "the program is downloaded again, not copied"
a_noout "a service runs a file that can be replaced" "nothing left to flag"
old_stop

new_test "safe: the menu alone moves it too (and quits)"
old_install
printf '0\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
upgraded_checks 0.5.0
old_stop

new_test "--upgrade: one command installs the latest release and restarts, without the menu"
old_install; make_real_release "v$THIS" "$MESHD_NEW"; echo "v$THIS" > "$T/srv/latest"
printf '\n\n' > "$T/ans"   # (Enter, should the service file differ)
RC=0; split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" --upgrade
a_rc 0 "exit 0"
upgraded_checks "$THIS"
a_noout "What next?" "no menu"
a_noout "Upgrade this machine now" "no question about upgrading"
old_stop

new_test "--web on a machine with an older meshd upgrades it without asking"
old_install; make_real_release "v$THIS" "$MESHD_NEW"; echo "v$THIS" > "$T/srv/latest"
run_dl --web mesh.example.org --yes
a_out "upgraded meshd 0.5.0 -> $THIS" "upgraded"
a_out "needs a newer one" "and says why"
# (this machine has no Caddy: it stops there)
a_rc 1 "exit 1"
a_out "Caddy" "says what is missing"
a_noout "To undo it" "does not suggest uninstalling"
a_nogrep '^\[web\]' "$T/lh/mesh.toml" "settings untouched"
old_stop

new_test "a join string with a web address is accepted"
"$MESHD_NEW" lighthouse init --network 10.77.0.0/24 --endpoint "127.0.0.1:$P" --dir "$T/lh" >/dev/null
"$MESHD_NEW" lighthouse web mesh.example.org --dir "$T/lh" >/dev/null 2>&1
"$MESHD_NEW" lighthouse join-string --dir "$T/lh" | grep -o 'meshd://[^ ]*' > "$T/js"; chmod 600 "$T/js"
a_grep '[?]web=mesh\.example\.org/' "$T/js" "(it carries one)"
FAKE_JOIN=noreply; export FAKE_JOIN
run_installer --role node --name one --join-string-file "$T/js" --yes
a_noout "the join string is not valid" "accepted"
a_log "meshd join - --name one" "and passed to meshd"
unset FAKE_JOIN

new_test "safe: upgrading a 0.5.0 layout moves it"
old_install; make_real_release "v$THIS" "$MESHD_NEW"
run_dl --role lighthouse --version "v$THIS" --yes
a_rc 0 "exit 0"
upgraded_checks "$THIS"
a_out "upgraded meshd 0.5.0 -> $THIS" "upgraded"
a_out "is running the new version" "verified"
old_stop

new_test "safe: moving never runs the old, replaceable file as root"
old_install; FAKE_UID=0; export FAKE_UID
run_dl --role lighthouse --yes
a_rc 0 "exit 0"
a_log "sudo -n -u nobody $T/bin/meshd --version" "its version is asked as nobody"
moved_checks "moved"
old_stop

new_test "safe: a drop-in that still runs the old file is flagged, also in the status"
old_install
mkdir -p "$(unit).d"; printf '[Service]\nExecStartPost=%s/bin/meshd --version\n' "$T" > "$(unit).d/x.conf"
run_dl --role lighthouse --yes
a_out "a service still runs a file that can be replaced" "warned"
printf '2\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_out "a service runs a file that can be replaced without being root" "status flags it"
a_out "needs attention" "and the verdict"
old_stop
fi

# ---------------------------------------------------------------- nothing of the caller's runs as root
if want rootenv; then
# The caller's home, as a sudo that keeps HOME leaves it for root: rc files that would
# write a file of their choosing and send requests elsewhere.
planted_home() {
  H="$T/home"; mkdir -p "$H/.config" "$H/xdg"
  printf 'output = "%s/pwned-curl"\nproxy = "http://127.0.0.1:1"\ninsecure\n' "$T" > "$H/.curlrc"
  cp "$H/.curlrc" "$H/xdg/.curlrc"; cp "$H/.curlrc" "$H/xdg/curlrc"
  printf 'logfile = %s/pwned-wget\nuse_proxy = on\nhttp_proxy = http://127.0.0.1:1\ncheck_certificate = off\n' "$T" > "$H/.wgetrc"
  cp "$H/.wgetrc" "$H/env.wgetrc"
}
# the download as a user runs it, with that home (no no_proxy: the planted proxy
# must be able to take the loopback server's requests too)
run_home() { # script args...
  rh_s="$1"; shift; RC=0
  env -u no_proxy -u NO_PROXY -u http_proxy -u HTTP_PROXY -u ALL_PROXY -u all_proxy \
    PATH="$FAKE_BIN:$BASEPATH" HOME="$H" sh "$rh_s" --dir "$T/bin" "$@" >"$T/out" 2>"$T/err" </dev/null || RC=$?
  cat "$T/err" >> "$T/out"
}
release_here() { start_release_server; make_release v0.3.0; serve_raw main "$SCRIPT"; echo v0.3.0 > "$T/srv/latest"; }

for who in 0 1000; do
  new_test "rootenv: a planted .curlrc is not read (uid $who)"
  planted_home; release_here
  FAKE_UID=$who; export FAKE_UID
  run_home "$SCRIPT" --role lighthouse --endpoint "203.0.113.5:$P" --yes
  a_rc 0 "installed, not through the planted proxy"
  a_nofile "$T/pwned-curl" "no file written where the .curlrc said"
  a_file "$T/bin/meshd" "the program is there"
done

new_test "rootenv: CURL_HOME and XDG_CONFIG_HOME lead nowhere either"
planted_home; release_here; FAKE_UID=0; export FAKE_UID
CURL_HOME="$H/xdg"; XDG_CONFIG_HOME="$H/xdg"; export CURL_HOME XDG_CONFIG_HOME
run_home "$SCRIPT" --role lighthouse --endpoint "203.0.113.5:$P" --yes
unset CURL_HOME XDG_CONFIG_HOME
a_rc 0 "exit 0"; a_nofile "$T/pwned-curl" "nothing written"

if wget --version 2>/dev/null | grep -q '^GNU Wget'; then
  for who in 0 1000; do
    new_test "rootenv: with wget: no .wgetrc, WGETRC or SYSTEM_WGETRC (uid $who)"
    planted_home; release_here
    # (a copy that does not see curl)
    sed 's/have curl/have no_curl/g' "$SCRIPT" > "$T/nocurl.sh"; serve_raw main "$T/nocurl.sh"
    FAKE_UID=$who; WGETRC="$H/env.wgetrc"; SYSTEM_WGETRC="$H/env.wgetrc"; export FAKE_UID WGETRC SYSTEM_WGETRC
    run_home "$T/nocurl.sh" --role lighthouse --endpoint "203.0.113.5:$P" --yes
    unset WGETRC SYSTEM_WGETRC
    a_rc 0 "installed with wget"
    a_nofile "$T/pwned-wget" "no log written where a wgetrc said"
    a_nolog "curl -q -fsSL -o" "wget did the downloading"
  done
else
  echo "  (no GNU wget here: the wgetrc tests are skipped)"
fi

new_test "rootenv: as root, variables of the caller do not reach tar or meshd"
planted_home; release_here; FAKE_UID=0; FAKE_DUMP_ENV=1; export FAKE_UID FAKE_DUMP_ENV
rm "$H/.curlrc"  # (the variables alone here)
TAR_OPTIONS="--checkpoint=1 --checkpoint-action=exec=touch\${IFS}$T/pwned-tar"
PERL5OPT=-Mstrict; PYTHONPATH="$H"; SSLKEYLOGFILE="$T/pwned-keys"; CURL_CA_BUNDLE="$H/.wgetrc"
export TAR_OPTIONS PERL5OPT PYTHONPATH SSLKEYLOGFILE CURL_CA_BUNDLE
run_home "$SCRIPT" --role lighthouse --endpoint "203.0.113.5:$P" --yes
unset TAR_OPTIONS PERL5OPT PYTHONPATH SSLKEYLOGFILE CURL_CA_BUNDLE FAKE_DUMP_ENV
a_rc 0 "exit 0"
a_nofile "$T/pwned-tar" "tar ran nothing of theirs"
# (only these: a failure must not print the rest of the environment)
grep -E '^(HOME|TAR_OPTIONS|PERL5OPT|PYTHONPATH|SSLKEYLOGFILE|CURL_CA_BUNDLE)=' "$T/fake/environ" | sort -u > "$T/env.seen"
a_grep '^HOME=/tmp/meshd-install\.' "$T/env.seen" "programs get a HOME of root's own"
a_nogrep "^HOME=$H\$" "$T/env.seen" "never the caller's"
a_nogrep '^(TAR_OPTIONS|PERL5OPT|PYTHONPATH|SSLKEYLOGFILE|CURL_CA_BUNDLE)=' "$T/env.seen" "nor those variables"

new_test "rootenv: through sudo, programs get root's HOME (-H)"
FAKE_UID=1000; export FAKE_UID
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_log "sudo -H $T/bin/meshd lighthouse init" "with -H"

new_test "rootenv: every curl call has -q first, every wget call goes through wget_clean"
grep -v -e 'raw\.githubusercontent' -e 'CURL_CMD' -e '^ *#' "$SCRIPT" > "$T/code"
a_nogrep '(^|[;&|({] *)curl +-[^q]|\$\(curl +-[^q]' "$T/code" "curl -q"
a_nogrep '(^|[;&|({] *)wget +-[^-]|\$\(wget +-' "$T/code" "wget_clean"
fi

# ---------------------------------------------------------------- real terminal
if want pty; then
new_test "pty: lighthouse wizard end to end with bare Enter"
touch "$T/fake/ufw-active"; FAKE_SRC=10.0.0.5; export FAKE_SRC
cat > "$T/script" <<'EOS'
What is this machine?	1
Look it up with a web service	
Public address of this server	bad host!
not an IP address or a host name	%WAIT%
Public address of this server	203.0.113.5
UDP port:	
Mesh network	
Continue?	
Run the lighthouse as a service	
Open UDP	
Show the join string now?	
Next:	%WAIT%
EOS
run_pty "$T/script"
a_rc 0 "exit 0"
a_out "[10.77.0.0/24]" "network default in brackets"
a_out "meshd://" "join string shown after Enter"
a_out "must allow inbound UDP 443" "cloud firewall box"
a_log "ufw allow 443/udp" "firewall opened on Enter"
a_out "What was done:" "summary: what was done"
a_out "How to check:" "summary: how to check"
a_out "How to undo:" "summary: how to undo"
cp "$T/out" "$WORK/transcript-lighthouse.txt"

new_test "pty: node wizard, hidden input, bare Enter for the rest"
node_setup
FAKE_HOSTNAME="Studio-Mac.local"; export FAKE_HOSTNAME
cat > "$T/script" <<EOS
What is this machine?	2
Join string:	not-a-join-string
does not look like a join string	%WAIT%
Join string:	$JS
Name for this computer	
Continue?	
Approved:	%WAIT%
Start meshd now and at every boot?	
This computer is on the mesh	%WAIT%
EOS
snapshot_ps "$T/ps.txt" & PSP=$!
run_pty "$T/script"
kill $PSP 2>/dev/null; wait $PSP 2>/dev/null
a_rc 0 "exit 0 and the terminal's echo is back on"
a_out "[studio-mac]" "default name from the host name"
a_out "does not look like a join string" "bad input re-asked"
a_out "sudo meshd approve studio-mac --code" "approve line"
a_out "waiting for approval" "visible waiting"
leak_check "pty node (typed text is not echoed)"
a_file "$T/node/node.cert" "joined"
cp "$T/out" "$WORK/transcript-node.txt"

new_test "pty: curl | sh (the script on stdin) is still interactive"
FAKE_SRC=198.51.100.20; export FAKE_SRC
cat > "$T/script" <<'EOS'
What is this machine?	
Public address of this server	
UDP port:	
Mesh network	
Continue?	
Run the lighthouse as a service	
Show the join string now?	n
Next:	%WAIT%
EOS
RC=0
# shellcheck disable=SC2016
env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY=/dev/tty python3 -I "$HERE/pty_run.py" "$T/out" "$T/script" -- \
  sh -c 'cat "$1" | sh -s -- --binary "$2" --packaging "$3" --dir "$4"' sh "$SCRIPT" "$SHIM" "$PKG" "$T/bin" || RC=$?
a_rc 0 "exit 0"
a_file "$T/lh/ca.pub" "answers typed at the terminal reached the piped script"
a_file "$T/units/meshd-lighthouse.service" "service installed"
a_out "The lighthouse is ready" "ran to the end"

new_test "pty: Ctrl-C at the hidden prompt restores the terminal"
node_setup
cat > "$T/script" <<'EOS'
What is this machine?	2
Join string:	%CTRL-C%
EOS
run_pty "$T/script"
if [ "$RC" = 130 ]; then pass "exit 130 and echo restored (pty_run returns 126 otherwise)"; else fail "exit $RC" "$(tail -n 8 "$T/out")"; fi
a_nofile "$T/node" "nothing created"
fi

# ---------------------------------------------------------------- review findings
if want B1; then
new_test "B1: a sudo user with NOPASSWD and no password (cloud image) is not locked out"
FAKE_UID=1000; FAKE_SUDO_CLOUD=1; export FAKE_UID FAKE_SUDO_CLOUD
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 0 "exit 0"
a_file "$T/lh/ca.pub" "the lighthouse was created"
a_nolog "sudo -v" "sudo -v is not used"
rm -rf "$T/lh"
FAKE_SUDO_DENY=1; export FAKE_SUDO_DENY
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 1 "a user without sudo rights: fails"
a_out "sudo did not work" "and says why"
a_nofile "$T/lh" "nothing created"
fi

if want B2; then
new_test "B2: lighthouse with --service no is 'not running', never 'ready'"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --service no --yes
a_rc 0 "exit 0"
a_out "SET UP BUT NOT RUNNING" "end state"
a_out "Start it with:" "with the command"
a_out "sudo $T/bin/meshd lighthouse run --dir $T/lh --listen 0.0.0.0:$P" "the one command"
a_noout "ready" "never says ready"
a_noout "RUNNING $(printf '\342\234\224')" "not reported as running"

new_test "B2: no systemd -> not running"
if [ -d /run/systemd/system ]; then pass "(host has systemd; skipped)"; else
MESHD_TEST_SYSTEMD=""; export MESHD_TEST_SYSTEMD
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 0 "exit 0"; a_out "SET UP BUT NOT RUNNING" "lighthouse"; a_noout "ready" "not 'ready'"
fi

new_test "B2: node with --service no is 'not running', never 'on the mesh'"
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_rc 0 "exit 0"
a_out "SET UP BUT NOT RUNNING" "end state"
a_out "sudo $T/bin/meshd up --dir $T/node" "the one command"
a_noout "is on the mesh" "never says it is on the mesh"
stop_bg "$LH_PID"

new_test "B2: a failed check ends in FAILED with one next action; so does an early error"
touch "$T/fake/fail-start"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 1 "exit 1"
a_out "FAILED" "end state"
a_out "Do this next:" "next action"
a_noout "ready" "never says ready"
[ "$(grep -c 'FAILED' "$T/out")" = 1 ] && pass "one final box only" || fail "boxes" "$(cat "$T/out")"
rm -rf "$T/lh"
run_installer --role node --join-string-file "$T/nonexistent" --yes
a_rc 1 "exit 1"
a_out "FAILED" "a die() ends in FAILED too"
fi

if want B3; then
no_tun() { rm -f "$T/tun"; printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"; }
no_tun_run() { run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes; }
new_test "B3: no TUN device in an LXC container: explained, FAILED, no service, nothing joined"
no_tun; FAKE_VIRT=lxc; export FAKE_VIRT
no_tun_run
a_rc 1 "exit 1"
a_out "LXC container without a TUN device" "explains"
a_out "pct set <CTID> --dev0 /dev/net/tun" "Proxmox command"
[ "$(grep -n 'pct set' "$T/out" | head -n 1 | cut -d: -f1)" -lt "$(grep -n 'lxc.cgroup2' "$T/out" | head -n 1 | cut -d: -f1)" ] && pass "pct set comes first" || fail "order" "$(cat "$T/out")"
a_out "A newer meshd release can also run without it" "a release without the probe says so"
a_out "lxc.cgroup2.devices.allow = c 10:200 rwm" "first host setting"
a_out "lxc.mount.entry = /dev/net/tun dev/net/tun none bind,create=file" "second host setting"
a_out "FAILED" "end state"
a_nofile "$T/units/meshd.service" "no unit installed"
a_nolog "meshd join" "no join request"
a_log "modprobe tun" "tried to load the module first"

new_test "B3: no TUN device but the program can use a veth pair: the setup carries on"
node_setup; rm -f "$T/tun"; FAKE_PROBE=veth FAKE_VIRT=lxc; export FAKE_PROBE FAKE_VIRT
no_tun_run
a_rc 0 "exit 0"
a_out "meshd will use a veth pair instead" "says which device"
a_noout "without a TUN device" "no TUN lecture"
a_file "$T/units/meshd.service" "the service is installed"
a_grep '^RestartPreventExitStatus=78$' "$T/units/meshd.service" "no restart loop when no interface can be made"
a_log "meshd probe-device" "the program was asked"
stop_bg "$LH_PID"

new_test "B3: neither TUN nor veth: FAILED, with the program's reason"
no_tun; FAKE_PROBE=neither FAKE_VIRT=lxc; export FAKE_PROBE FAKE_VIRT
no_tun_run
a_rc 1 "exit 1"
a_out "It cannot use a veth pair either" "says it tried"
a_out "Operation not permitted" "and why"
a_noout "A newer meshd release" "not an old program"
a_out "FAILED" "end state"
a_nofile "$T/units/meshd.service" "no unit installed"
a_nolog "meshd join" "no join request"
unset FAKE_PROBE

new_test "B3: a broken config.toml is reported as itself, not as a missing device"
no_tun; FAKE_PROBE=badconfig FAKE_VIRT=lxc; export FAKE_PROBE FAKE_VIRT
no_tun_run
a_rc 1 "exit 1"
a_out "TOML parse error at line 3" "the program's error"
a_out "meshd probe-device failed" "named as the cause"
a_noout "no usable TUN device" "not blamed on the device"
a_noout "pct set" "no advice about the host"
a_nolog "meshd join" "no join request"

new_test "B3: device = \"tun\" without a TUN: the reason is not filed under veth"
no_tun; FAKE_PROBE=tun-only FAKE_VIRT=lxc; export FAKE_PROBE FAKE_VIRT; no_tun_run
a_rc 1 "exit 1"
a_out 'config.toml has device = "tun"' "says why"
a_noout "It cannot use a veth pair either" "veth was not tried"
unset FAKE_PROBE

new_test "B3: Docker, OpenVZ, WSL1 and a plain machine each get their own explanation"
no_tun; FAKE_VIRT=docker; export FAKE_VIRT; no_tun_run
a_out "--device /dev/net/tun --cap-add NET_ADMIN" "docker"
a_noout "lxc." "and only that one"
FAKE_VIRT=openvz; no_tun_run; a_out "OpenVZ" "openvz"
FAKE_VIRT=wsl; echo '4.4.0-19041-Microsoft' > "$T/proc/sys/kernel/osrelease"; no_tun_run; a_out "Use WSL2" "wsl1"
rm -f "$T/proc/sys/kernel/osrelease"; FAKE_VIRT=none
printf 'HOME=/\000container=lxc\000' > "$T/proc/1/environ"; no_tun_run; a_out "LXC container" "found in /proc/1/environ"
rm -f "$T/proc/1/environ"; no_tun_run; a_out "cannot be loaded" "no container: kernel/provider advice"

new_test "B3: a loadable module is loaded and persisted without a question"
node_setup; rm -f "$T/tun"; touch "$T/fake/modprobe-works"
no_tun_run
a_rc 0 "exit 0"
a_out "loaded the 'tun' kernel module" "told the user"
a_grep '^tun$' "$T/modules-load.d/meshd.conf" "persisted"
run_installer --uninstall
a_nofile "$T/modules-load.d/meshd.conf" "uninstall removes it"
stop_bg "$LH_PID"

new_test "B3: a unit that exits after starting is not 'running'; the TUN cause is named"
node_setup; touch "$T/fake/flap"
echo "meshd: error: i/o error: cannot open /dev/net/tun (is meshd running as root, and is the tun module loaded?): No such file or directory (os error 2)" > "$T/fake/journal"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 1 "exit 1"
a_out "does not stay running" "says so"
a_noout "is running and stays up" "no success line"
a_out "cannot open /dev/net/tun" "prints the log line"
a_out "cause: meshd cannot create its network interface." "translated"
a_out "FAILED" "end state"
a_noout "is on the mesh" "no false success"
stop_bg "$LH_PID"

new_test "B3: a unit that systemd keeps restarting is caught by its restart counter"
node_setup; echo 0 > "$T/fake/restarting"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 1 "exit 1"
a_out "does not stay running" "says so"
stop_bg "$LH_PID"

new_test "B3: 'systemctl start' itself failing still leads to the log and the cause"
node_setup; touch "$T/fake/start-errors"
echo "meshd: error: /etc/meshd/config.toml: TOML parse error at line 9" > "$T/fake/journal"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 1 "exit 1"
a_out "a configuration file is broken" "diagnosed, not just 'could not start'"
stop_bg "$LH_PID"

new_test "B3: causes are recognised"
"$REAL_MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "203.0.113.5:$P" --dir "$T/lh" >/dev/null
touch "$T/fake/flap"
for pair in "Address already in use (os error 98)|another program already uses the port" \
  "x/mesh.toml: TOML parse error at line 1|a configuration file is broken" \
  "certificate has expired|certificate has expired. On" \
  "cannot open secrets: Permission denied (os error 13)|it has to run as root" \
  "no reply from the lighthouse: check|cause: the lighthouse does not answer"; do
  rm -f "$T/fake"/active.* "$T/fake"/seen.*
  echo "meshd: error: ${pair%%|*}" > "$T/fake/journal"
  run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
  a_out "${pair#*|}" "cause for: ${pair%%|*}"
done

new_test "B3: a veth node: a taken name and a missing 'ip' are named, not /dev/net/tun"
node_setup; touch "$T/fake/flap"
cat > "$T/fake/journal" <<'LOG'
meshd: error: cannot create a network interface.
  TUN: cannot open /dev/net/tun: No such file or directory (os error 2)
  veth pair: the interface mesh0 was not made by this meshd (or its runtime_dir has changed); if it is a leftover: `ip link del mesh0`
LOG
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_out "veth pair: the interface mesh0 was not made" "shows the reason"
a_out "cause: an interface that meshd did not make" "names it"
a_noout "pct set" "no host advice"
rm -f "$T/fake"/active.* "$T/fake"/seen.*
# shellcheck disable=SC2016 # the backquotes are meshd's own
printf 'meshd: error: cannot create a network interface.\n  TUN: cannot open /dev/net/tun: nope\n  veth pair: cannot run `ip` (install iproute2): not found\n' > "$T/fake/journal"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_out "cause: the 'ip' program is missing" "iproute2"
a_noout "pct set" "no host advice"
stop_bg "$LH_PID"

new_test "B3: a veth node killed without an error: the normal start line is no error"
node_setup; touch "$T/fake/flap"
for why in "No such file or directory (os error 2)" "Operation not permitted (os error 1)"; do
  rm -f "$T/fake"/active.* "$T/fake"/seen.*
  printf 'meshd: there is no TUN here (cannot open /dev/net/tun: %s); using a veth pair for mesh0 instead\nmeshd: nodea is up\n' "$why" > "$T/fake/journal"
  run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
  a_out "does not stay running" "the diagnosis was reached"
  a_noout "cause:" "no cause made up ($why)"
done
stop_bg "$LH_PID"

new_test "B3: macOS: the same checks read /var/log/meshd.log, new lines only"
FAKE_UNAME_S=Darwin; FAKE_UNAME_M=arm64; export FAKE_UNAME_S FAKE_UNAME_M
node_setup
echo "meshd: error: certificate has expired (an OLD run)" > "$T/meshd.log"
rm -f "$T/fake/status.txt"
run_installer --role node --join-string-file "$T/join.txt" --name studio --yes
a_rc 1 "exit 1"
a_out "FAILED" "end state"
a_noout "an OLD run" "errors of an earlier run are not blamed"
stop_bg "$LH_PID"
fi

if want B4; then
lh_args() { echo "--binary $SHIM --packaging $PKG --role lighthouse --endpoint 203.0.113.5:$P --yes"; }
new_test "B4: no hint mentions 'sh install.sh' (there is no such file after curl | sh)"
grep -v '^[[:space:]]*#' "$SCRIPT" > "$T/code"
a_nogrep 'sh install\.sh' "$T/code" "the script never tells anyone to run sh install.sh"

new_test "B4: piped: meshd-setup is downloaded (main, as the tag has no wizard) and used in hints"
start_release_server
printf '#!/bin/sh\necho the old installer\n' > "$T/old.sh"
serve_raw v0.3.0 "$T/old.sh"; serve_raw main "$SCRIPT"
# shellcheck disable=SC2046
run_piped $(lh_args)
a_rc 0 "exit 0"
a_file "$T/bin/meshd-setup" "helper installed"
if cmp -s "$SCRIPT" "$T/bin/meshd-setup"; then pass "it is the whole script"; else fail "helper differs"; fi
[ -x "$T/bin/meshd-setup" ] && pass "executable" || fail "not executable"
a_out "sudo $T/bin/meshd-setup" "hints use it"
a_out "any time to check status, approve a computer, repair or uninstall" "announced"
a_out "sudo $T/bin/meshd-setup --uninstall" "undo hint uses it"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" sh "$T/bin/meshd-setup" --uninstall >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "meshd-setup --uninstall works (and finds its own directory)"
a_nofile "$T/bin/meshd-setup" "it removes itself"
a_nofile "$T/bin/meshd" "and the program"

new_test "B4: piped with only the raw files on a plain-http test server"
start_release_server; serve_raw main "$SCRIPT"; unset MESHD_BASE_URL
# shellcheck disable=SC2046
run_piped $(lh_args)
a_file "$T/bin/meshd-setup" "downloaded"

new_test "B4: piped: the installed release's tag is preferred when it has the wizard"
start_release_server
{ head -n 1 "$SCRIPT"; echo "# tagged copy"; tail -n +2 "$SCRIPT"; } > "$T/tag.sh"
serve_raw v0.3.0 "$T/tag.sh"; serve_raw main "$SCRIPT"
# shellcheck disable=SC2046
run_piped $(lh_args)
a_grep '^# tagged copy' "$T/bin/meshd-setup" "from the tag"

new_test "B4: a truncated download or a planted ./sh is never installed; curl hints then"
start_release_server
head -n 300 "$SCRIPT" > "$T/cut.sh"; serve_raw main "$T/cut.sh"
mkdir -p "$T/cwd"; { cat "$SCRIPT"; } > "$T/cwd/sh"; echo '# planted' >> "$T/cwd/sh"
# shellcheck disable=SC2046
run_piped $(lh_args)
a_rc 0 "exit 0"
a_nofile "$T/bin/meshd-setup" "nothing installed"
a_out "curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh" "the one-liner is printed"
a_out "sh -s -- --uninstall" "and its uninstall form"

new_test "B4: run from a file: that file is copied"
run_installer --role binary --yes
if cmp -s "$SCRIPT" "$T/bin/meshd-setup"; then pass "copied"; else fail "not copied"; fi
fi

if want B5; then
joined_node() { # a real lighthouse and a node that has joined it
  node_setup
  run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
  a_rc 0 "joined"
}
rotate() { # -> new join string in $T/new.txt
  "$REAL_MESHD" lighthouse rotate-secret --force --dir "$T/lhd" >"$T/rot.log" 2>&1
  join_string "$T/lhd" > "$T/new.txt"; chmod 600 "$T/new.txt"; sleep 2
}
new_test "B5: menu: 'use a new join string' runs rekey (hidden prompt, stdin)"
joined_node; rotate
NEWJS=$(cat "$T/new.txt")
cat > "$T/script" <<EOS
What next?	3
Join string:	$NEWJS
RUNNING	%WAIT%
EOS
: > "$FAKE_LOG"; snapshot_ps "$T/ps.txt" & PSP=$!
run_pty "$T/script"
kill $PSP 2>/dev/null; wait $PSP 2>/dev/null
a_rc 0 "exit 0"
a_out "Use a new join string (after the mesh secret was rotated)" "menu entry"
a_out "Installed mesh secret epoch" "the real rekey installed the new secret"
a_log "meshd rekey - --dir $T/node" "string passed on stdin"
JS=$NEWJS; leak_check "menu rekey"

new_test "B5: --join-string-file on an enrolled node rekeys, or fails loudly"
joined_node; rotate
run_installer --role node --join-string-file "$T/new.txt" --yes
a_rc 0 "role node: exit 0"
a_out "Installed mesh secret epoch" "rekeyed"
rotate
run_installer_in "$T/new.txt" --join-string - --yes
a_rc 0 "no role, no terminal: exit 0"
a_out "Installed mesh secret epoch" "rekeyed"
"$REAL_MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "127.0.0.1:$((P + 2000))" --dir "$T/other" >/dev/null
join_string "$T/other" > "$T/other.txt"; chmod 600 "$T/other.txt"
run_installer --role node --join-string-file "$T/other.txt" --yes
a_rc 1 "another mesh's string: exit 1"
a_out "another mesh" "the reason"
a_out "FAILED" "end state"
a_noout "is on the mesh" "no success line"
run_installer --role binary --join-string-file "$T/new.txt" --yes
a_rc 1 "a join string with --role binary is refused, not ignored"
stop_bg "$LH_PID"

new_test "B5: a join string without --role on a fresh machine is not dropped silently"
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --join-string-file "$T/join.txt"
a_rc 1 "exit 1"
a_out "--role node" "says how"
fi

if want S1; then
new_test "S1: one stray datagram to a real lighthouse leaves the verdict healthy"
FAKE_RUN=1; MESHD_PROBE_TRIES=40; export FAKE_RUN MESHD_PROBE_TRIES
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
python3 -I -c 'import socket,sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x"*40, ("127.0.0.1", int(sys.argv[1])))' "$P"
sleep 1; : > "$T/fake/journal"; echo 2 > "$T/ans"; MESHD_POLL_SLEEP=1; export MESHD_POLL_SLEEP
run_answers "$T/ans"
a_out "1 datagrams without a valid tag" "the packet is counted"
a_out "Verdict: healthy" "and the verdict is healthy"
stop_bg "$(cat "$T/fake/pid.meshd-lighthouse" 2>/dev/null || echo 0)"
fi

if want S4; then
new_test "S4: uninstall asks first (default no); Quit is 0, not next to Uninstall"
lh_ready; run_installer --role binary --yes
printf '\n' > "$T/ans"
run_answers "$T/ans" --uninstall
a_rc 0 "exit 0"
a_out "Stop meshd and remove it from this machine?" "asks"
a_out "Nothing was changed" "Enter keeps everything"
a_file "$T/bin/meshd" "binary kept"
printf '0\n' > "$T/ans"
run_answers "$T/ans"
a_out "0) Quit" "Quit is number 0"
a_rc 0 "0 quits"
a_file "$T/bin/meshd" "and removes nothing"
fi

if want S5; then
new_test "S5: private address: node is the default"
FAKE_SRC=192.168.1.20; export FAKE_SRC
printf '\n' > "$T/ans"
run_answers "$T/ans"
a_out "What is this machine? [2]" "default node"
a_noout "Public address" "Enter did not start a lighthouse"
a_nofile "$T/lh" "nothing created"
new_test "S5: public address: lighthouse; join string supplied: node"
FAKE_SRC=198.51.100.20; export FAKE_SRC
printf '0\n' > "$T/ans"; run_answers "$T/ans"
a_out "What is this machine? [1]" "public: lighthouse"
printf 'meshd://127.0.0.1:1/AAAAAAAA/BBBBBBBB\n' > "$T/join.txt"; chmod 600 "$T/join.txt"
printf '0\n' > "$T/ans"; run_answers "$T/ans" --join-string-file "$T/join.txt"
a_out "What is this machine? [2]" "join string: node"
new_test "S5: unknown address: no default, a number must be typed"
FAKE_SRC=none; export FAKE_SRC
printf '\n0\n' > "$T/ans"; run_answers "$T/ans"
a_out "please type a number" "Enter is not an answer"
a_noout "What is this machine? [" "no default shown"
new_test "S5: a lighthouse offers to join as a node; a node offers lighthouse only with a confirmation"
lh_ready
printf '0\n' > "$T/ans"; run_answers "$T/ans"
a_out "Also join this machine to the mesh as a node" "offered on a lighthouse"
rm -rf "$T/lh" "$T/fake/active.meshd-lighthouse"; mkdir -p "$T/node"; echo cert > "$T/node/node.cert"
printf '4\n\n' > "$T/ans"; run_answers "$T/ans"
a_out "Also make this machine the lighthouse" "offered on a node"
a_out "Nothing was changed" "Enter declines"
a_nofile "$T/lh" "no lighthouse created"
fi

if want S6; then
for rule in "PORT/udp                  ALLOW OUT   Anywhere" \
  "PORT/udp                  ALLOW       10.0.0.5" \
  "PORT/udp                  DENY        Anywhere                   # was ALLOW" \
  "1PORT/udp                 ALLOW       Anywhere"; do
  new_test "S6: ufw rule that does not open the port: $rule"
  touch "$T/fake/ufw-active"; printf '%s\n' "$rule" | sed "s/PORT/$P/" > "$T/fake/ufw-rules"
  run_installer --role lighthouse --endpoint "203.0.113.5:$P" --open-firewall yes --yes
  a_noout "already allows" "not 'already allowed'"
  a_log "ufw allow $P/udp" "opens it"
done
for rule in "PORT/udp                  ALLOW       Anywhere" "PORT                       ALLOW IN    Anywhere                   # meshd"; do
  new_test "S6: ufw rule that does: $rule"
  touch "$T/fake/ufw-active"; printf '%s\n' "$rule" | sed "s/PORT/$P/" > "$T/fake/ufw-rules"
  run_installer --role lighthouse --endpoint "203.0.113.5:$P" --open-firewall yes --yes
  a_out "already allows UDP $P" "recognised"
done
fi

if want S7; then
new_test "S7: errors of an earlier run do not fail a successful repair"
echo "meshd: error: cannot bind: Address already in use (os error 98)" > "$T/fake/journal"
echo "meshd: lighthouse listening" > "$T/fake/journal.inv"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 0 "exit 0"
a_out "no errors in the log" "only this run is read"
a_log "_SYSTEMD_INVOCATION_ID=0123abcd" "filtered by the current invocation"
fi

if want S8; then
foreign_port() { echo "UNCONN 0 0 0.0.0.0:$P 0.0.0.0:* users:((\"wireguard\",pid=42,fd=3))" > "$T/fake/bound"; }
new_test "S8: a taken port is reported before init, with its owner; nothing is created"
foreign_port
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 1 "exit 1"
a_out "UDP port $P is already in use by wireguard (pid 42)" "says by what"
a_nofile "$T/lh/ca.pub" "no CA created"
new_test "S8: interactively another port is asked for"
foreign_port
printf 'n\n203.0.113.5\n%s\n%s\n\n\nn\nn\n' "$P" "$((P + 1))" > "$T/ans"
FAKE_SRC=10.0.0.5; export FAKE_SRC
run_answers "$T/ans" --role lighthouse --service no
a_out "Another UDP port:" "asks"
a_grep "endpoint = \"203.0.113.5:$((P + 1))\"" "$T/lh/mesh.toml" "the free port is used"
new_test "S8: repair of a lighthouse whose port another program holds is not 'open'"
lh_ready; rm -f "$T/fake/active.meshd-lighthouse"; touch "$T/fake/fail-start"; foreign_port
run_installer --role lighthouse --yes
a_rc 1 "exit 1"
a_out "UDP port $P is in use by another program: wireguard" "named"
a_noout "is open on this server" "not reported as open"
fi
if want S9; then
new_test "S9: without ss, /proc/net/udp is read"
touch "$T/fake/no-ss"; mkdir -p "$T/proc/net"
printf '  sl  local_address rem_address\n   0: 00000000:%04X 00000000:0000 07\n' "$P" > "$T/udp.full"
printf '  sl  local_address rem_address\n' > "$T/proc/net/udp"
# the port appears once the fake service is started
cp "$T/udp.full" "$T/proc/net/udp"; lh_ready
run_installer --role lighthouse --yes
a_rc 0 "exit 0"
a_out "UDP port $P is open on this server" "found in /proc"
new_test "S9: neither ss nor /proc: 'could not check', not 'nothing is listening'"
touch "$T/fake/no-ss"; lh_ready
run_installer --role lighthouse --yes
a_rc 0 "exit 0"
a_out "could not check what listens on UDP $P" "says so"
a_noout "nothing is listening" "no false claim"
new_test "S9: an unreadable journal is not 'no errors'"
touch "$T/fake/journal-unreadable"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_out "could not read the log" "says so"
a_noout "no errors in the log" "no false claim"
fi

if want S10; then
new_test "S10: unsynchronised clock: offers to fix it, then checks the lighthouse too"
FAKE_JOIN=noreply; FAKE_NTP=no; export FAKE_JOIN FAKE_NTP
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
printf 'y\ny\nn\n' > "$T/ans"
run_answers "$T/ans" --role node --join-string-file "$T/join.txt" --name nodea --service no
a_log "timedatectl set-ntp true" "turned on after yes"
a_out "not answering on 127.0.0.1:$P" "the lighthouse check still runs"
fi

if want S11; then
new_test "S11: no approve line while the lighthouse has not got the request"
FAKE_JOIN=noreply; export FAKE_JOIN
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "AAAA-BBBB-CCCC-DDDD" "the code is shown"
a_noout "meshd approve nodea" "but no line to paste"
new_test "S11: the approve line comes after 'The lighthouse has your request'"
FAKE_JOIN=slow; export FAKE_JOIN; canned_status "$P"
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name slow --yes
a_out "sudo meshd approve slow --code AAAA-BBBB-CCCC-DDDD" "shown once pending"
a_grep "The lighthouse has your request. On the LIGHTHOUSE" "$T/out" "and says so"
fi

if want S12; then
new_test "S12: a state directory closed to other users is still a lighthouse"
if [ "$(command id -u)" = 0 ]; then
  pass "(needs a non-root test run; skipped as root)"
else
  lh_ready; chmod 000 "$T/lh"
  # fake sudo cannot gain rights: open the directory for the commands it runs
  cat > "$T/bin/sudo" <<EOS
#!/bin/sh
echo "sudo \$*" >> "$FAKE_LOG"
while [ \$# -gt 0 ]; do case "\$1" in -v) exit 0 ;; -*) shift ;; *) break ;; esac; done
chmod 700 "$T/lh"; "\$@"; rc=\$?; chmod 000 "$T/lh"; exit \$rc
EOS
  chmod 755 "$T/bin/sudo"; echo 0 > "$T/ans"
  FAKE_UID=1000; export FAKE_UID
  RC=0; env PATH="$T/bin:$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
  a_out "this machine is already a lighthouse" "recognised"
  a_noout "What is this machine?" "no offer of a new setup"
  chmod 700 "$T/lh"
fi
new_test "S12: an unreadable mesh.toml stops, instead of assuming a port"
lh_ready; : > "$T/lh/mesh.toml"
run_installer --role lighthouse --yes
a_rc 1 "exit 1"
a_out "cannot read the lighthouse's address" "says why"
a_nofile "$T/units/meshd-lighthouse.service" "no unit written"
fi

if want S13; then
new_test "S13: a join string file others can read is refused, with the fix"
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"; chmod 644 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 1 "exit 1"
a_out "chmod 600 $T/join.txt" "the fix"
a_nolog "meshd join" "not used"
fi

if want S14; then
new_test "S14: exported JOIN_STRING/REPLY in the caller do not leak the secret to children"
node_setup
FAKE_DUMP_ENV=1; export FAKE_DUMP_ENV
JOIN_STRING=foo REPLY=foo sj_js=foo lv_js=foo; export JOIN_STRING REPLY sj_js lv_js
printf '2\n%s\nnodea\n\n\n' "$JS" > "$T/ans"
run_answers "$T/ans"
unset JOIN_STRING REPLY sj_js lv_js
a_file "$T/node/node.cert" "joined"
a_file "$T/fake/environ" "(control) child environments were recorded"
if grep -qF "$JS" "$T/fake/environ"; then fail "join string in a child's environment"; else pass "no child environment holds the join string"; fi
stop_bg "$LH_PID"
fi

if want S15; then
new_test "S15: launchd: wait for bootout, enable before bootstrap, retry once"
FAKE_UNAME_S=Darwin; FAKE_UNAME_M=arm64; export FAKE_UNAME_S FAKE_UNAME_M
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name studio --yes
a_rc 0 "installed"
echo '<!-- edited -->' >> "$T/units/com.meshd.plist"
echo 5 > "$T/fake/slow-bootout"; touch "$T/fake/bootstrap-fails-once"; : > "$FAKE_LOG"
run_installer --role node --join-string-file "$T/join.txt" --name studio --yes
a_rc 0 "exit 0"
a_file "$T/fake/loaded" "the daemon ends up loaded"
if [ "$(grep -c "^launchctl bootstrap" "$FAKE_LOG")" = 2 ]; then pass "bootstrap retried once"; else fail "bootstrap calls" "$(cat "$FAKE_LOG")"; fi
echo 5 > "$T/fake/slow-bootout"
run_installer --uninstall
a_rc 0 "uninstall"
a_nofile "$T/fake/loaded" "uninstall returns only once the daemon is gone"
if [ "$(grep -n 'launchctl enable' "$FAKE_LOG" | head -n 1 | cut -d: -f1)" -lt "$(grep -n 'launchctl bootstrap' "$FAKE_LOG" | head -n 1 | cut -d: -f1)" ]; then pass "enable before bootstrap"; else fail "order" "$(cat "$FAKE_LOG")"; fi
stop_bg "$LH_PID"
fi

if want S3; then
new_test "S3: repair keeps added flags, shows the diff and leaves a backup"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
u="$T/units/meshd-lighthouse.service"
sed -i.tmp "s/^ExecStart=.*lighthouse run.*/& --pad-data 256/; s/^RestartSec=5/RestartSec=9/" "$u"; rm -f "$u.tmp"
run_installer --role lighthouse --yes
a_rc 0 "exit 0"
a_grep "^ExecStart=$T/bin/meshd lighthouse run --dir $T/lh --listen 0.0.0.0:$P --pad-data 256\$" "$u" "--pad-data kept"
a_grep "^RestartSec=5" "$u" "the rest is the shipped unit again"
a_out "-RestartSec=9" "diff shown"
a_out "your old file is saved as $u.bak-" "backup path printed"
if grep -q '^RestartSec=9' "$u".bak-*; then pass "backup holds the old file"; else fail "no backup"; fi
new_test "S3: a changed listen port is kept, and it is the one that is checked"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
u="$T/units/meshd-lighthouse.service"
sed -i.tmp "s/--listen 0.0.0.0:$P/--listen 0.0.0.0:$((P + 7))/" "$u"; rm -f "$u.tmp"; rm -f "$T/fake/active.meshd-lighthouse"
run_installer --role lighthouse --yes
a_grep "listen 0.0.0.0:$((P + 7))\$" "$u" "kept"
a_out "UDP port $((P + 7)) is open" "checked"
new_test "S3: answering n keeps the user's file"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
u="$T/units/meshd-lighthouse.service"
sed -i.tmp "s/^RestartSec=5/RestartSec=9/" "$u"; rm -f "$u.tmp"; echo '# mine' >> "$u"
printf 'y\nn\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse
a_out "Replace it?" "asked"
a_grep '^RestartSec=9' "$u" "kept"
a_grep '^# mine' "$u" "with its comment"
new_test "S3: a shipped unit that differs only in comments is installed without asking"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
u="$T/units/meshd-lighthouse.service"
mkdir -p "$T/newpkg"; cp "$PKG"/* "$T/newpkg/"
{ echo '# a comment of the newer release'; echo; sed '/^#/d' "$PKG/meshd-lighthouse.service"; } > "$T/newpkg/meshd-lighthouse.service"
printf 'y\nn\n' > "$T/ans"
pkg_saved=$PKG; PKG="$T/newpkg"
run_answers "$T/ans" --role lighthouse
PKG=$pkg_saved
a_rc 0 "exit 0"
a_noout "Replace it?" "not asked"
a_asked 2 "two questions: service, join string"
a_grep '^# a comment of the newer release' "$u" "the new file is installed"
a_out "your old file is saved as $u.bak-" "with a backup"
new_test "S3: launchd arguments the user added are kept too"
FAKE_UNAME_S=Darwin; FAKE_UNAME_M=arm64; export FAKE_UNAME_S FAKE_UNAME_M
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name studio --yes
f="$T/units/com.meshd.plist"
awk '{ print } /<string>up<\/string>/ { print "        <string>--relay-only</string>" }' "$f" > "$f.n" && mv "$f.n" "$f"
run_installer --role node --yes
a_grep '<string>--relay-only</string>' "$f" "kept"
a_grep "<string>$T/node</string>" "$f" "--dir still there"
stop_bg "$LH_PID"
fi

if want S2; then
setup_old() { # a lighthouse set up with v0.3.0, then v0.3.1 is published
  start_release_server; make_release v0.3.0; make_release v0.3.1; serve_raw main "$SCRIPT"
  echo v0.3.0 > "$T/srv/latest"
  run_dl --role lighthouse --endpoint "203.0.113.5:$P" --yes
  a_rc 0 "set up with v0.3.0"
  echo v0.3.1 > "$T/srv/latest"; : > "$FAKE_LOG"
}
new_test "S2: opening the menu does not upgrade or restart anything by itself"
setup_old
printf '\n0\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
a_out "A newer release, v0.3.1, is available" "tells"
a_out "upgrade the LIGHTHOUSE first" "reminder"
a_out "Upgrade this machine now? [y/N]" "asks, default no"
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.0' "$T/v" "binary untouched"
a_nolog "systemctl restart" "nothing restarted"
run_dl --role lighthouse --yes
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.0' "$T/v" "scripted --role run does not upgrade either"
a_out "To upgrade:" "but says how"
new_test "S2: answering y upgrades, refreshes the unit, restarts and verifies"
setup_old
printf 'y\n0\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.1' "$T/v" "upgraded"
a_log "systemctl restart meshd-lighthouse" "restarted"
a_out "is running the new version" "verified"
new_test "S2: an upgrade that changes only the unit's comments asks nothing more"
setup_old
u="$T/units/meshd-lighthouse.service"
sed -i.tmp 's/^# Create the state first.*/# the comment of an older release/' "$u"; rm -f "$u.tmp"
printf 'y\n0\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
a_noout "Replace it?" "not asked"
a_asked 1 "one question: upgrade"
a_nogrep '^# the comment of an older release' "$u" "the new file is installed"
a_log "systemctl restart meshd-lighthouse" "restarted"
new_test "S2: an upgrade over a changed directive still asks, and n keeps it"
setup_old
u="$T/units/meshd-lighthouse.service"
sed -i.tmp 's/^RestartSec=5/RestartSec=9/' "$u"; rm -f "$u.tmp"
printf 'y\nn\n0\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
a_out "Replace it?" "asked"
a_grep '^RestartSec=9' "$u" "kept"
new_test "S2: an upgrade whose service does not stay up ends FAILED"
setup_old; touch "$T/fake/flap"; rm -f "$T/fake"/seen.*
printf 'y\n0\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 1 "exit 1"
a_out "does not stay running after the upgrade" "says so"
new_test "S2: the menu works when GitHub cannot be reached"
setup_old
MESHD_BASE_URL="http://127.0.0.1:1"; export MESHD_BASE_URL
printf '0\n' > "$T/ans"
RC=0; env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" >"$T/out" 2>&1 </dev/null || RC=$?
a_rc 0 "exit 0"
a_out "What would you like to do?" "menu shown"
fi

if want S17; then
new_test "S17: download: latest redirect, checksum, extraction"
start_release_server; make_release v0.3.1; echo v0.3.1 > "$T/srv/latest"
run_dl --role binary --yes
a_rc 0 "exit 0"
a_out "checksum ok" "verified"
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.1' "$T/v" "the latest release is installed"
a_grep '^HEAD /releases/latest' "$T/srv/requests.log" "found through the redirect"
new_test "S17: download: no release, missing asset, bad checksum, truncated archive: nothing installed"
start_release_server
run_dl --role binary --yes
a_rc 1 "no release: fails"; a_out "no published release" "says so"
echo v0.3.2 > "$T/srv/latest"; run_dl --role binary --yes
a_rc 1 "missing asset: fails"; a_out "could not download" "says so"
make_release v0.3.1; echo v0.3.1 > "$T/srv/latest"
a="$T/srv/dl/v0.3.1/meshd-v0.3.1-x86_64-unknown-linux-musl.tar.gz"
cp "$a" "$T/good.tgz"; echo extra >> "$a"
run_dl --role binary --yes
a_rc 1 "bad checksum: fails"; a_out "checksum mismatch" "says so"
head -c 100 "$T/good.tgz" > "$a"
(cd "$T/srv/dl/v0.3.1" && sha256sum "${a##*/}" 2>/dev/null || shasum -a 256 "${a##*/}") > "$a.sha256"
run_dl --role binary --yes
a_rc 1 "truncated archive: fails"; a_out "could not unpack" "says so"
a_nofile "$T/bin/meshd" "nothing was installed in any of these"
fi

if want NIT; then
new_test "NIT: uninstall never offers to delete system, home or unrelated directories"
run_installer --role binary --yes
mkdir -p "$T/notmeshd" "$T/myhome"; echo x > "$T/myhome/ca.pub"
for d in /etc/ // /opt "$T/notmeshd"; do
  [ -d "$d" ] || continue
  printf 'y\n\n' > "$T/ans"
  MESHD_STATE_DIR="$d"; export MESHD_STATE_DIR
  run_answers "$T/ans" --uninstall
  a_out "not offering to delete" "refused: $d"
done
MESHD_STATE_DIR="$T/myhome/"; export MESHD_STATE_DIR
printf 'y\n\n' > "$T/ans"; HOME_SAVED=$HOME; HOME="$T/myhome"; export HOME
run_answers "$T/ans" --uninstall; HOME=$HOME_SAVED
a_out "not offering to delete" "refused: \$HOME, however written"
new_test "NIT: a state path unfit for a service file is refused before anything is created there"
MESHD_STATE_DIR="$T/with space"; export MESHD_STATE_DIR
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 1 "exit 1"; a_nofile "$T/with space" "no CA created"
new_test "NIT: IPv6 without brackets is refused with the reason"
run_installer --role lighthouse --endpoint "2001:db8::1" --yes
a_rc 1 "exit 1"; a_out "an IPv6 address goes in brackets" "says why"
new_test "NIT: plain iptables rules are pointed out"
echo '-A INPUT -j REJECT --reject-with icmp-host-prohibited' > "$T/fake/iptables"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_out "nftables/iptables rules" "noted"; a_out "--dport $P -j ACCEPT" "with a command"
new_test "NIT: the uninstall hint names the real port"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
run_installer --uninstall
a_out "sudo ufw delete allow $P/udp" "not 51820"
new_test "NIT: SIGHUP at the hidden prompt restores the terminal"
node_setup
printf 'What is this machine?\t2\nJoin string:\t%%HUP%%\n' > "$T/script"
run_pty "$T/script"
a_rc 129 "exit 129 and echo back on (126 otherwise)"
stop_bg "$LH_PID"
fi

# ---------------------------------------------------------------- TCP fallback
if want tcp; then
REAL_BEFORE="$REAL_MESHD"
NEW="${MESHD_NEW:-$ROOT/target/debug/meshd}"
[ -x "$NEW" ] || { echo "the TCP tests need a meshd built from this tree (cargo build, or MESHD_NEW)"; exit 2; }
: "${MESHD_OLD:?the TCP tests need the v0.5.0 binary in MESHD_OLD}"
REAL_MESHD="$NEW"
unit() { printf '%s' "$T/units/meshd-lighthouse.service"; }
toml() { printf '%s' "$T/lh/mesh.toml"; }
# the lighthouse on loopback, with port $P (UDP) and $TP (TCP)
tcp_test() { new_test "$1"; TP=$((P + 6000)); FAKE_RUN=1; export FAKE_RUN; : > "$T/fake/real-tcp"; MESHD_PROBE_TRIES=40; }
lh_run() { run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes "$@"; }
lh_stop() { [ ! -f "$T/fake/pid.meshd-lighthouse" ] || { kill "$(cat "$T/fake/pid.meshd-lighthouse")" 2>/dev/null; sleep 0.3; rm -f "$T/fake/pid.meshd-lighthouse"; }; }
cap_is() { # value, what
  a_grep "^CapabilityBoundingSet=$1\$" "$(unit)" "$2"
}
# a port somebody else holds, as ss would show it
tcp_taken() { rm -f "$T/fake/real-tcp"; echo "LISTEN 0 128 0.0.0.0:$1 0.0.0.0:* users:((\"nginx\",pid=7,fd=6))" > "$T/fake/tcpbound"; }

tcp_test "tcp: a new lighthouse without --tcp-port does not open one"
lh_run
a_rc 0 "exit 0"
a_nogrep "listen_tcp|tcp_port" "$(toml)" "TCP off"
cap_is "" "no capability"
a_noout "TCP fallback: on" "nothing claimed"
lh_stop

tcp_test "tcp: the self-test over TCP also works when the join string carries a web address"
lh_run --tcp-port "$TP"
a_rc 0 "exit 0"
"$NEW" lighthouse web mesh.example.org --dir "$T/lh" >/dev/null 2>&1
lh_run
a_rc 0 "again: exit 0"
a_out "a test request over TCP was answered on this server" "answered over the plain stream"
a_out "was answered too" "also at the advertised address"
lh_stop

tcp_test "tcp: --tcp-port on a new lighthouse: listening and answering, verified"
lh_run --tcp-port "$TP"
a_rc 0 "exit 0"
a_grep "^listen_tcp = " "$(toml)" "written to mesh.toml"
cap_is "" "no capability above 1023"
a_out "TCP port $TP is open on this server" "the port was looked at"
a_out "a test request over TCP was answered on this server" "and answered over TCP"
a_out "was answered too" "also at the advertised address"
a_out "Computers already joined only try TCP port 443" "what the computers need"
a_out "and TCP $TP from anywhere" "the provider's firewall"
"$NEW" pending --dir "$T/lh" | grep -q meshd-selftest && fail "a test request was left" || pass "no test request left"
js=$("$NEW" lighthouse join-string --dir "$T/lh" | grep -o 'meshd://[^ ]*')
case "$js" in *"?tcp=$TP") pass "the join string carries the port" ;; *) fail "join string has no ?tcp=" ;; esac

# (the same lighthouse) a run without the flag changes nothing
cp "$(toml)" "$T/toml.before"
lh_run
a_rc 0 "again: exit 0"
cmp -s "$T/toml.before" "$(toml)" && pass "again: mesh.toml untouched" || fail "a run without --tcp-port changed mesh.toml"
a_out "TCP port $TP is open" "again: still checked"
# status
run_answers_status() { printf '2\n' > "$T/ans"; run_answers "$T/ans"; }
run_answers_status
a_out "TCP fallback: on, port $TP" "status: on"
a_out "TCP port $TP is open on this server" "status: listening"

# move it, keeping what else is in mesh.toml and its mode
echo "# my note" >> "$(toml)"; chmod 640 "$(toml)"
: > "$FAKE_LOG"
lh_run --tcp-port $((TP + 1))
a_rc 0 "moved: exit 0"
a_log "systemctl restart meshd-lighthouse" "moved: restarted (the unit did not change)"
a_out "TCP port $((TP + 1)) is open" "moved: listening there"
a_grep "^# my note$" "$(toml)" "moved: comment kept"
[ "$(mode_of "$(toml)")" = 640 ] && pass "moved: mode kept" || fail "mode of mesh.toml changed"
: > "$FAKE_LOG"
lh_run --tcp-port off
a_rc 0 "off: exit 0"
a_nogrep "listen_tcp|tcp_port" "$(toml)" "off: gone from mesh.toml"
a_log "systemctl restart meshd-lighthouse" "off: restarted"
a_out "over UDP only" "off: says what it means"
a_noout "TCP port $((TP + 1)) is open" "off: no TCP claim"
lh_stop

tcp_test "tcp: port 443 gets the capability, and a port that is not bound is a failure"
# (nothing here may bind the real port 443: the fake ss sees nothing on it)
rm -f "$T/fake/real-tcp"; FAKE_RUN=
lh_run --tcp-port 443
a_rc 1 "exit 1: the service runs, but TCP does not"
cap_is "CAP_NET_BIND_SERVICE" "exactly that capability"
a_out "nothing is listening on TCP 443" "said plainly"
a_noout "RUNNING" "never claims it works"
: > "$FAKE_LOG"
lh_run --tcp-port off
a_rc 0 "off: exit 0"
cap_is "" "off: the capability is gone again"
lh_run --tcp-port 8443
cap_is "" "8443: none needed"

tcp_test "tcp: a UDP port below 1024 gets the capability too"
rm -f "$T/fake/real-tcp"; FAKE_RUN=
run_installer --role lighthouse --endpoint "127.0.0.1:999" --yes
cap_is "CAP_NET_BIND_SERVICE" "capability for UDP 999"

tcp_test "tcp: 443 taken by a web server: said by whom, nothing created"
tcp_taken 443; FAKE_RUN=
lh_run --tcp-port 443
a_rc 1 "exit 1"
a_out "TCP port 443 is already in use by nginx" "names it"
a_nofile "$T/lh/ca.pub" "nothing created"

tcp_test "tcp: interactive, 443 free: offered, and Enter says yes"
rm -f "$T/fake/real-tcp"; FAKE_RUN=
printf '\n\ny\ny\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse --endpoint "127.0.0.1:$P"
a_out "Also accept connections on TCP port 443, for networks that block UDP? [Y/n]" "asked, default yes"
a_grep '0\.0\.0\.0:443' "$(toml)" "Enter turns it on"

tcp_test "tcp: interactive, 443 taken: another port or no, default no"
tcp_taken 443; FAKE_RUN=
printf '\n\ny\ny\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse --endpoint "127.0.0.1:$P"
a_out "TCP port 443 is already in use by nginx" "says by whom"
a_out "Accept TCP on another port, for networks that block UDP? [y/N]" "default no"
a_nogrep "listen_tcp|tcp_port" "$(toml)" "Enter leaves it off"

tcp_test "tcp: on an existing lighthouse, from the menu"
lh_run; a_rc 0 "set up without TCP"
# 5: TCP fallback; 1: turn on; then the port
printf '5\n1\n%s\nn\n' "$TP" > "$T/ans"
run_answers "$T/ans"
a_out "TCP fallback, for networks that block UDP" "in the menu"
a_out "a test request over TCP was answered" "turned on and verified"
a_grep "listen_tcp = .*:$TP\"" "$(toml)" "written"
# 2: turn off
printf '5\n2\nn\n' > "$T/ans"
run_answers "$T/ans"
a_nogrep "listen_tcp|tcp_port" "$(toml)" "off again"
lh_stop

tcp_test "tcp: the service file's --no-tcp wins, and is not reported as on"
FAKE_RUN=; rm -f "$T/fake/real-tcp"
lh_run --tcp-port 443
sed 's/^\(ExecStart=.* lighthouse run .*\)$/\1 --no-tcp/' "$(unit)" > "$T/u" && cp "$T/u" "$(unit)"
lh_run
a_rc 0 "exit 0"
a_grep '^ExecStart=.* --no-tcp$' "$(unit)" "the option is kept"
cap_is "" "and no capability for a port that is not used"
a_noout "nothing is listening on TCP" "not expected to listen"

tcp_test "tcp: firewall: both ports are opened"
FAKE_RUN=; rm -f "$T/fake/real-tcp"; touch "$T/fake/ufw-active"
lh_run --tcp-port "$TP" --open-firewall yes
a_log "ufw allow $P/udp" "UDP"
a_log "ufw allow $TP/tcp" "TCP"
run_installer --uninstall
a_out "sudo ufw delete allow $TP/tcp" "uninstall names the TCP port too"
lh_run --tcp-port "$TP"
lh_run --tcp-port off --open-firewall yes
a_out "sudo ufw delete allow $TP/tcp" "off: says how to close it (and does not by itself)"
a_nolog "ufw delete" "nothing closed"

tcp_test "tcp: v0.5.0 with TCP set up by hand keeps its capability on repair"
REAL_MESHD="$MESHD_OLD"; FAKE_RUN=; rm -f "$T/fake/real-tcp"
"$MESHD_OLD" lighthouse init --network 10.77.0.0/24 --endpoint "127.0.0.1:$P" --tcp-port 443 --dir "$T/lh" >/dev/null
echo "LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"meshd\",pid=7,fd=6))" > "$T/fake/tcpbound"
run_installer --role lighthouse --yes
cap_is "CAP_NET_BIND_SERVICE" "capability in the written unit"
a_out "TCP port 443 is open on this server" "and checked"
run_installer --role lighthouse --tcp-port off --yes
a_rc 1 "changing it needs 0.6: exit 1"
a_out "cannot change the TCP setting" "says so"
a_out "upgrade" "and what to do"
REAL_MESHD="$NEW"

tcp_test "tcp: a computer: the port can be set, and the join string with ?tcp= is accepted"
FAKE_RUN=; rm -f "$T/fake/real-tcp"
start_lighthouse "$T/lh" "$P"; start_approver "$T/lh"
"$NEW" lighthouse tcp "$TP" --dir "$T/lh" >/dev/null 2>&1
# pasted at the hidden prompt: join string, name, continue, service
printf '%s\nnodea\ny\nn\n' "$(join_string "$T/lh")" > "$T/ans"
run_answers "$T/ans" --role node
a_rc 0 "joined with a pasted ?tcp= string"
a_grep "lighthouse_tcp = \"127.0.0.1:$TP\"" "$T/node/config.toml" "the port is saved"
run_installer --role node --tcp-port 8443 --service no --yes
a_rc 0 "set: exit 0"
a_grep 'lighthouse_tcp = "127.0.0.1:8443"' "$T/node/config.toml" "set"
run_installer --role node --tcp-port off --yes
a_rc 1 "off is refused for a computer"
# the box says which transport is in use
touch "$T/fake/active.meshd"
printf 'node: nodea 10.77.0.2/24\nlighthouse: 127.0.0.1:%s up (tcp), heard 1s ago\npeers:\n' "$P" > "$T/fake/status.txt"
echo '3: mesh0 inet 10.77.0.2/24 scope global mesh0' > "$T/fake/ifaddrs"
stop_bg "$APPROVER"; stop_bg "$LH_PID"
run_installer --role node --yes --service yes
a_out "over TCP" "the end says the transport"

new_test "stealth: a computer: --stealth alone writes the setting and restarts a running service"
FAKE_RUN=; rm -f "$T/fake/real-tcp"
start_lighthouse "$T/lh" "$P"; start_approver "$T/lh"
join_string "$T/lh" > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_rc 0 "joined"
a_nogrep 'stealth' "$T/node/config.toml" "off unless asked for"
touch "$T/fake/active.meshd"
printf 'node: nodea 10.77.0.2/24\nlighthouse: 127.0.0.1:%s up (udp), heard 1s ago\nstealth: learning (nothing measured yet)\npeers:\n' "$P" > "$T/fake/status.txt"
echo '3: mesh0 inet 10.77.0.2/24 scope global mesh0' > "$T/fake/ifaddrs"
: > "$FAKE_LOG"
run_installer --stealth on --yes
a_rc 0 "on: exit 0"
a_grep '^stealth = true$' "$T/node/config.toml" "written"
a_log "systemctl restart meshd" "restarted"
: > "$FAKE_LOG"
run_installer --stealth on --yes
a_rc 0 "again: exit 0"
a_nolog "systemctl restart" "no needless restart"
# written by hand (meshd stealth on), and the running meshd has not read it yet
grep -v '^stealth:' "$T/fake/status.txt" > "$T/fake/status.off"; cp "$T/fake/status.off" "$T/fake/status.txt"
: > "$FAKE_LOG"
run_installer --stealth on --yes
a_rc 0 "written by hand: exit 0"
a_log "systemctl restart meshd" "restarted, though the file did not change"
printf 'stealth: learning (nothing measured yet)\n' >> "$T/fake/status.txt"
run_installer --stealth=off --yes
a_rc 0 "off: exit 0"
a_nogrep 'stealth' "$T/node/config.toml" "removed"
a_log "systemctl restart meshd" "restarted"
# removed by hand, and the running meshd still rests
: > "$FAKE_LOG"
run_installer --stealth off --yes
a_log "systemctl restart meshd" "off by hand: restarted"
cp "$T/fake/status.off" "$T/fake/status.txt"
: > "$FAKE_LOG"
run_installer --stealth off --yes
a_nolog "systemctl restart" "off, and running without it: left alone"
run_installer --stealth maybe --yes
a_rc 1 "only on or off"
run_installer --role lighthouse --stealth on --yes
a_rc 1 "not for a lighthouse"
a_out "for a computer" "says so"
stop_bg "$APPROVER"; stop_bg "$LH_PID"

new_test "stealth: with no computer set up, --stealth changes nothing"
run_installer --stealth on --yes
a_rc 1 "exit 1"
a_out "this one is not" "says so"

new_test "repair: a computer: --repair alone writes the setting and restarts a running service"
FAKE_RUN=; rm -f "$T/fake/real-tcp"
start_lighthouse "$T/lh" "$P"; start_approver "$T/lh"
join_string "$T/lh" > "$T/join.txt"; chmod 600 "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_rc 0 "joined"
a_nogrep '^repair' "$T/node/config.toml" "no line unless asked for (an older meshd starts)"
touch "$T/fake/active.meshd"
printf 'node: nodea 10.77.0.2/24\nlighthouse: 127.0.0.1:%s up (udp), heard 1s ago\npeers:\n' "$P" > "$T/fake/status.txt"
cp "$T/fake/status.txt" "$T/fake/status.auto"
echo '3: mesh0 inet 10.77.0.2/24 scope global mesh0' > "$T/fake/ifaddrs"
: > "$FAKE_LOG"
run_installer --repair on --yes
a_rc 0 "on: exit 0"
a_grep '^repair = "on"$' "$T/node/config.toml" "written"
a_log "systemctl restart meshd" "restarted"
printf 'repair: on\n' >> "$T/fake/status.txt"
: > "$FAKE_LOG"
run_installer --repair on --yes
a_rc 0 "again: exit 0"
a_nolog "systemctl restart" "no needless restart"
run_installer --repair=off --yes
a_rc 0 "off: exit 0"
a_grep '^repair = "off"$' "$T/node/config.toml" "written"
a_log "systemctl restart meshd" "restarted"
: > "$FAKE_LOG"
run_installer --repair auto --yes
a_rc 0 "auto: exit 0"
a_nogrep '^repair' "$T/node/config.toml" "the default is no line"
a_log "systemctl restart meshd" "restarted"
# already auto, and the running meshd too
cp "$T/fake/status.auto" "$T/fake/status.txt"
: > "$FAKE_LOG"
run_installer --repair auto --yes
a_nolog "systemctl restart" "auto, and running so: left alone"
run_installer --repair maybe --yes
a_rc 1 "only on, off or auto"
run_installer --role lighthouse --repair on --yes
a_rc 1 "not for a lighthouse"
a_out "for a computer" "says so"
stop_bg "$APPROVER"; stop_bg "$LH_PID"

new_test "repair: with no computer set up, --repair changes nothing"
run_installer --repair on --yes
a_rc 1 "exit 1"
a_out "this one is not" "says so"
REAL_MESHD="$REAL_BEFORE"
fi

# ---------------------------------------------------------------- renewal
if want renew; then
REAL_BEFORE="$REAL_MESHD"
MESHD_NEW="${MESHD_NEW:-$ROOT/target/debug/meshd}"
[ -x "$MESHD_NEW" ] || { echo "set MESHD_NEW to a meshd built from this tree"; exit 1; }
REAL_MESHD="$MESHD_NEW"; export REAL_MESHD
timer() { echo "$T/units/meshd-renew.timer"; }

new_test "renew: a lighthouse gets the daily timer, the status shows it, uninstall removes it"
FAKE_RUN=1; export FAKE_RUN
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "exit 0"
a_file "$(timer)" "timer installed"
a_grep "^ExecStart=$T/bin/meshd lighthouse renew --dir $T/lh\$" "$T/units/meshd-renew.service" "it runs this program on this directory"
a_grep "^ReadWritePaths=$T/lh\$" "$T/units/meshd-renew.service" "and may write only there"
a_log "systemctl enable --now meshd-renew.timer" "enabled"
# what the service runs does run
cmd=$(sed -n 's/^ExecStart=//p' "$T/units/meshd-renew.service"); $cmd >"$T/renew.out" 2>&1 && pass "its command succeeds" || fail "renew failed" "$(cat "$T/renew.out")"
: > "$FAKE_LOG"
echo 2 > "$T/ans"
run_answers "$T/ans"
a_out "certificates are renewed once a day (meshd-renew.timer)" "status names the timer"
rm -f "$T/fake/active.meshd-renew.timer"
run_answers "$T/ans"
a_out "meshd-renew.timer is not running" "a stopped timer is said"
a_out "needs attention" "and the verdict is not healthy"
run_installer --role lighthouse --yes
a_file "$T/fake/active.meshd-renew.timer" "a further run starts it again"
run_installer --uninstall
a_rc 0 "uninstall: exit 0"
a_nofile "$(timer)" "timer gone"
a_nofile "$T/units/meshd-renew.service" "its service gone"
a_log "systemctl disable --now meshd-renew.timer" "disabled"

new_test "renew: no timer for a computer, and none for a release that cannot renew"
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_nofile "$(timer)" "no timer on a computer"
stop_bg "$LH_PID"
REAL_MESHD="$REAL_BEFORE"
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 0 "an older meshd: exit 0"
a_nofile "$(timer)" "no timer with an older meshd"
REAL_MESHD="$MESHD_NEW"

new_test "renew: --upgrade brings the timer to an existing lighthouse"
: "${MESHD_OLD:?set MESHD_OLD to the v0.5.0 release binary}"
start_release_server; make_real_release v0.5.0 "$MESHD_OLD"; serve_raw main "$SCRIPT"
echo v0.5.0 > "$T/srv/latest"; FAKE_RUN=1; export FAKE_RUN
run_dl --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "set up with v0.5.0"
a_nofile "$(timer)" "which has no timer"
make_real_release "v$THIS" "$MESHD_NEW"; echo "v$THIS" > "$T/srv/latest"
printf '\n\n' > "$T/ans"
RC=0; split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$T/ans" sh "$SCRIPT" --dir "$T/bin" --upgrade
a_rc 0 "upgrade: exit 0"
a_file "$(timer)" "timer installed by the upgrade"
a_log "systemctl enable --now meshd-renew.timer" "and enabled"
rm -f "$T/fake/active.meshd-renew.timer"
RC=0; split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --dir "$T/bin" --upgrade --yes
a_rc 0 "--upgrade with nothing newer: exit 0"
a_file "$T/fake/active.meshd-renew.timer" "starts a stopped timer again"
stop_bg "$(cat "$T/fake/pid.meshd-lighthouse" 2>/dev/null || echo 0)"
REAL_MESHD="$REAL_BEFORE"
fi

if want handover; then
# a release archive with a script of its own in it
add_script() { # TAG
  n="meshd-$1-x86_64-unknown-linux-musl"
  sed 's/^  SETUP_STARTED=1$/  SETUP_STARTED=1; say "this is the script of '"$1"'"/' "$SCRIPT" > "$T/build/$n/install.sh"
  (cd "$T/build" && tar -czf "$T/srv/dl/$1/$n.tar.gz" "$n")
  (cd "$T/srv/dl/$1" && sha256sum "$n.tar.gz" 2>/dev/null || shasum -a 256 "$n.tar.gz") > "$T/srv/dl/$1/$n.tar.gz.sha256"
}
setup_helper() { # a computer set up with v0.3.0 by the wizard
  start_release_server; make_release v0.3.0; make_release v0.3.1; serve_raw main "$SCRIPT"
  echo v0.3.0 > "$T/srv/latest"
  run_dl --role lighthouse --endpoint "203.0.113.5:$P" --yes
  a_rc 0 "set up with v0.3.0"
  a_file "$T/bin/meshd-setup" "meshd-setup is there"
}
upgrade_by_helper() {
  RC=0; split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" sh "$T/bin/meshd-setup" --upgrade --yes
}

new_test "handover: meshd-setup --upgrade runs the new release's script"
setup_helper; add_script v0.3.1; echo v0.3.1 > "$T/srv/latest"
upgrade_by_helper
a_rc 0 "upgrade: exit 0"
a_out "this is the script of v0.3.1" "the new script ran"
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.1' "$T/v" "upgraded"
a_grep "this is the script of v0.3.1" "$T/bin/meshd-setup" "and it is meshd-setup now"
a_log "systemctl restart meshd-lighthouse" "the service is restarted"

new_test "handover: a release without a script is installed by the old one"
setup_helper; echo v0.3.1 > "$T/srv/latest"
upgrade_by_helper
a_rc 0 "upgrade: exit 0"
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.1' "$T/v" "upgraded"

new_test "handover: an archive that fails its checksum runs nothing"
setup_helper; add_script v0.3.1; echo v0.3.1 > "$T/srv/latest"
echo "0000000000000000000000000000000000000000000000000000000000000000  x" \
  > "$T/srv/dl/v0.3.1/meshd-v0.3.1-x86_64-unknown-linux-musl.tar.gz.sha256"
upgrade_by_helper
a_rc 1 "fails"
a_noout "this is the script of" "nothing of it ran"
fi

if want backup; then
REAL_BEFORE="$REAL_MESHD"
MESHD_NEW="${MESHD_NEW:-$ROOT/target/debug/meshd}"
[ -x "$MESHD_NEW" ] || { echo "set MESHD_NEW to a meshd built from this tree"; exit 1; }
REAL_MESHD="$MESHD_NEW"; export REAL_MESHD
pwfile() { printf 'correct horse battery\n' > "$T/pw"; chmod 600 "$T/pw"; }
stop_fake_lh() { [ ! -f "$T/fake/pid.meshd-lighthouse" ] || stop_bg "$(cat "$T/fake/pid.meshd-lighthouse")"; }
listens_on() { a_grep "^ExecStart=.* --listen 0.0.0.0:$1\$" "$T/units/meshd-lighthouse.service" "$2"; }

new_test "backup: --backup writes one private file, --restore sets the lighthouse up from it"
FAKE_RUN=1; export FAKE_RUN; pwfile
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "a lighthouse"
a_out "meshd-setup --backup" "and it says how to back it up"
run_installer --backup "$T/mesh.backup" --password-file "$T/pw"
a_rc 0 "--backup: exit 0"
a_file "$T/mesh.backup" "the file is there"
[ "$(mode_of "$T/mesh.backup")" = 600 ] && pass "mode 600" || fail "mode $(mode_of "$T/mesh.backup")"
a_nolog "systemctl restart" "nothing restarted"
run_installer --backup "$T/mesh.backup" --password-file "$T/pw"
a_rc 1 "an existing file is not overwritten"
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --yes
a_rc 1 "--restore on a lighthouse: refused"
a_out "is a lighthouse already" "says why"
cp "$T/lh/ca.pub" "$T/ca.pub.before"
run_installer --uninstall
mv "$T/lh" "$T/lh.gone"; rm -f "$T/fake"/active.* "$T/fake"/pid.*; : > "$FAKE_LOG"
printf 'wrong horse battery\n' > "$T/bad"
run_installer --restore "$T/mesh.backup" --password-file "$T/bad" --yes
a_rc 1 "a wrong password"
a_out "meshd-setup --restore $T/mesh.backup" "the next step restores, not the menu"
a_nofile "$T/units/meshd-lighthouse.service" "nothing set up"
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --yes
a_rc 0 "--restore: exit 0"
cmp -s "$T/lh/ca.pub" "$T/ca.pub.before" && pass "the same CA" || fail "another CA"
listens_on "$P" "the service listens where it did"
a_log "systemctl enable --now meshd-lighthouse" "started"
a_file "$T/units/meshd-renew.timer" "with the renewal timer"
a_out "must stay off" "and the old one is to stay off"
a_noout "choose 'node'" "nothing about joining new computers"
a_noout "Show the join string" "nor the join string"
a_out "On each of the others run:" "the next step is in the box"
a_out "would give out the same addresses" "with the reason"
run_installer --backup "$T/none" --password-file "$T/pw" --role node
a_rc 1 "--backup goes with no other work"
stop_fake_lh

new_test "backup: the file is the caller's, whom sudo ran it for; a second restore says how to make room"
FAKE_RUN=1; export FAKE_RUN; pwfile
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
: > "$FAKE_LOG"
SUDO_UID=1234 SUDO_GID=1235 FAKE_UID=0; export SUDO_UID SUDO_GID FAKE_UID
run_installer --backup "$T/mesh.backup" --password-file "$T/pw"
a_rc 0 "--backup as root through sudo: exit 0"
a_log "chown -h 1234:1235 $T/mesh.backup" "given to the one sudo ran it for"
# run by an ordinary user, who is asked for sudo on the way: theirs
FAKE_UID=1000; : > "$FAKE_LOG"
run_installer --backup "$T/second.backup" --password-file "$T/pw"
unset SUDO_UID SUDO_GID FAKE_UID
a_rc 0 "--backup as an ordinary user: exit 0"
a_log "chown -h 1000:$(id -g) $T/second.backup" "given to them"
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --yes
a_out "mv $T/lh /root/meshd.old" "the command that moves the lighthouse aside"
stop_fake_lh

new_test "backup: --restore moves aside a service file that has another port"
FAKE_RUN=; export FAKE_RUN; pwfile
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
run_installer --backup "$T/mesh.backup" --password-file "$T/pw"
a_rc 0 "--backup"
# a lighthouse set up on the new server by mistake, on another port, and put aside
mv "$T/lh" "$T/lh.old"; rm -f "$T/fake"/active.* "$T/fake/bound"
sed -i.tmp "s/--listen 0.0.0.0:$P\$/--listen 0.0.0.0:$((P + 1))/" "$T/units/meshd-lighthouse.service"; rm -f "$T/units"/*.tmp
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --yes
a_rc 0 "--restore: exit 0"
listens_on "$P" "the port of the backup"
a_out "A service file was there already. It is now $T/units/meshd-lighthouse.service.bak-" "and it says where the old one went"

new_test "backup: --restore on another server replaces an address that was the old server's"
FAKE_RUN=; export FAKE_RUN; pwfile
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
run_installer --backup "$T/mesh.backup" --password-file "$T/pw"
a_rc 0 "--backup"
new_server() { mv "$T/lh" "$T/lh.gone.$1"; rm -f "$T/units"/* "$T/fake"/active.* "$T/fake/bound"; }
new_server a
FAKE_SRC=198.51.100.20; export FAKE_SRC
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --yes
a_rc 0 "--restore: exit 0"
a_grep "^endpoint = \"198.51.100.20:$P\"" "$T/lh/mesh.toml" "this server's address"
a_out "taking 198.51.100.20" "and it says so"
a_out "sudo meshd-setup --lighthouse 198.51.100.20:$P" "the line for the computers has the new one"
new_server b
printf '2: eth0    inet 203.0.113.5/24 brd 203.0.113.255 scope global eth0\n' > "$T/fake/ifaddrs"
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --yes
a_grep "^endpoint = \"203.0.113.5:$P\"" "$T/lh/mesh.toml" "the address moved with the server: kept"
new_server c; rm -f "$T/fake/ifaddrs"
FAKE_SRC=10.0.0.5
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --yes
a_rc 0 "behind a NAT: exit 0"
a_grep "^endpoint = \"203.0.113.5:$P\"" "$T/lh/mesh.toml" "no public address to be found: kept"
a_out "no public address of this server found" "and it says so"
new_server d
run_installer --restore "$T/mesh.backup" --password-file "$T/pw" --endpoint vps.example.com --yes
a_grep "^endpoint = \"vps.example.com:$P\"" "$T/lh/mesh.toml" "--endpoint wins"
unset FAKE_SRC

new_test "backup: a move to a taken port changes nothing; one that does not run is undone"
FAKE_RUN=; export FAKE_RUN
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_rc 0 "a lighthouse"
tree_sum "$T/lh/mesh.toml" "$T/units" > "$T/sum1"
P2=$((P + 2000))
echo "UNCONN 0 0 0.0.0.0:$P2 0.0.0.0:*" > "$T/fake/bound"
: > "$FAKE_LOG"
run_installer --lighthouse "203.0.113.5:$P2" --yes
a_rc 1 "taken: refused"
a_out "already in use" "says why"
tree_sum "$T/lh/mesh.toml" "$T/units" > "$T/sum2"
cmp -s "$T/sum1" "$T/sum2" && pass "nothing changed" || fail "changed"
a_nolog "systemctl restart" "nothing restarted"
rm -f "$T/fake/bound"; touch "$T/fake/fail-start-once"
run_installer --lighthouse "203.0.113.5:$P2" --yes
a_rc 1 "does not stay running: exit 1"
a_out "the move was undone" "says so"
a_grep "^endpoint = \"203.0.113.5:$P\"" "$T/lh/mesh.toml" "the old address"
listens_on "$P" "the old service file"
[ -f "$T/fake/active.meshd-lighthouse" ] && pass "running again" || fail "not running"
a_grep '^CapabilityBoundingSet=$' "$T/units/meshd-lighthouse.service" "no capability yet"
run_installer --lighthouse "203.0.113.5:443" --yes
a_rc 0 "to 443: exit 0"
listens_on 443 "listens on 443"
a_grep '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' "$T/units/meshd-lighthouse.service" "may bind it"

new_test "backup: --lighthouse on a computer tries TCP when UDP gets no answer"
node_setup
stop_bg "$LH_PID"
PT=$((P + 3000))
"$REAL_MESHD" lighthouse run --dir "$T/lhd" --listen "127.0.0.1:$P" --listen-tcp "127.0.0.1:$PT" >"$T/lh.log" 2>&1 &
BGPIDS="$BGPIDS $!"; LH_PID=$!
sleep 1
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 0 "joined"
"$REAL_MESHD" lighthouse-tcp "$PT" --dir "$T/node" >/dev/null 2>&1
: > "$FAKE_LOG"
run_installer --lighthouse "localhost:9" --yes
a_rc 0 "over TCP: exit 0"
a_out "trying TCP" "says so"
a_out "answered over TCP only: UDP port 9 is closed" "and that UDP does not get there"
a_grep '^lighthouse = "localhost:9"' "$T/node/config.toml" "changed"
a_log "systemctl restart meshd" "restarted"
stop_bg "$LH_PID"

new_test "backup: a password typed wrong is asked again, three times in all"
"$REAL_MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "127.0.0.1:$P" --dir "$T/lh" >/dev/null
typed() { RC=0; python3 -I "$HERE/pty_run.py" "$T/out" "$T/script" -- "$@" || RC=$?; }
printf '%s\t%s\n' 'Password of the backup: ' short 'at least' %WAIT% \
  'Password of the backup: ' 'correct horse battery' 'The same again: ' 'correct horse batterx' 'differ' %WAIT% \
  'Password of the backup: ' 'correct horse battery' 'The same again: ' 'correct horse battery' 'read it back' %WAIT% > "$T/script"
typed "$REAL_MESHD" lighthouse backup "$T/mesh.backup" --dir "$T/lh"
a_rc 0 "backup: the third time"
a_file "$T/mesh.backup" "written"
printf '%s\t%s\n' 'Password of the backup: ' 'wrong horse battery' 'wrong password' %WAIT% \
  'Password of the backup: ' 'correct horse battery' 'Restored the backup' %WAIT% > "$T/script"
typed "$REAL_MESHD" lighthouse restore "$T/mesh.backup" --dir "$T/again"
a_rc 0 "restore: the second time"
a_file "$T/again/ca.key" "restored"
printf '%s\t%s\n' 'Password of the backup: ' 'wrong one' 'Password of the backup: ' 'wrong two' \
  'Password of the backup: ' 'wrong three' 'wrong password' %WAIT% > "$T/script"
typed "$REAL_MESHD" lighthouse restore "$T/mesh.backup" --dir "$T/third"
a_rc 1 "three wrong ones: given up"
a_nofile "$T/third" "nothing restored"

new_test "backup: --lighthouse on the lighthouse changes the join string's address and the port"
FAKE_RUN=1; export FAKE_RUN
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "a lighthouse"
: > "$FAKE_LOG"
P2=$((P + 2000))
run_installer --lighthouse "127.0.0.1:$P2" --yes
a_rc 0 "--lighthouse: exit 0"
a_grep "^endpoint = \"127.0.0.1:$P2\"" "$T/lh/mesh.toml" "new join strings give it"
listens_on "$P2" "it listens on the new port"
a_log "systemctl restart meshd-lighthouse" "restarted"
: > "$FAKE_LOG"
run_installer --lighthouse "vps.example.com:$P2" --yes
a_rc 0 "a name: exit 0"
listens_on "$P2" "the port stays"
a_nolog "systemctl restart" "nothing to restart"
run_installer --lighthouse "nonsense" --yes
a_rc 1 "not an address"
stop_fake_lh

new_test "backup: --lighthouse on a computer keeps the old address unless the new one answers"
node_setup
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
a_rc 0 "joined"
: > "$FAKE_LOG"
cp "$T/node/config.toml" "$T/config.before"
run_installer --lighthouse "127.0.0.1:9" --yes
a_rc 1 "nothing answers there: exit 1"
a_out "meshd rekey" "names rekey"
a_noout "add --transport" "no option that meshd-setup does not have"
cmp -s "$T/node/config.toml" "$T/config.before" && pass "config.toml unchanged" || fail "config changed"
a_nolog "systemctl restart" "nothing restarted"
run_installer --lighthouse "localhost:$P" --yes
a_rc 0 "the same lighthouse by name: exit 0"
a_grep "^lighthouse = \"localhost:$P\"" "$T/node/config.toml" "changed"
a_log "systemctl restart meshd" "and the service restarted"
stop_bg "$LH_PID"
REAL_MESHD="$REAL_BEFORE"
fi

# ---------------------------------------------------------------- stopped runs
# a computer set up with v0.3.0 and running; v0.3.1 is then published
node_on_old() {
  start_release_server; make_release v0.3.0; make_release v0.3.1; echo v0.3.0 > "$T/srv/latest"
  run_dl --role binary --yes
  a_rc 0 "v0.3.0 installed"
  mkdir -p "$T/node"; echo cert > "$T/node/node.cert"
  sed "s|/usr/local/bin/meshd|$T/bin/meshd|" "$PKG/meshd.service" > "$T/units/meshd.service"
  touch "$T/fake/active.meshd"
  echo v0.3.1 > "$T/srv/latest"; : > "$FAKE_LOG"
}

if want Z1; then
new_test "Z1: an upgrade stopped before the restart is finished by the next run"
node_on_old
# a unit changed by hand: the upgrade asks, and is stopped there
sed 's/^TimeoutStopSec=30/TimeoutStopSec=60/' "$T/units/meshd.service" > "$T/u" && cp "$T/u" "$T/units/meshd.service"
printf 'Replace it?\t%%CTRL-C%%\n' > "$T/script"
env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY=/dev/tty python3 -I "$HERE/pty_run.py" "$T/out" "$T/script" -- sh "$SCRIPT" --dir "$T/bin" --upgrade || true
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.1' "$T/v" "the new program is in place"
a_nolog "systemctl restart" "and nothing was restarted yet"
run_dl --upgrade --yes
a_rc 0 "the same command again"
a_out "an earlier upgrade was stopped" "says so"
a_log "systemctl restart meshd" "and restarts the service"
a_nofile "$T/bin/.upgrading" "nothing left to remember"
: > "$FAKE_LOG"
run_dl --upgrade --yes
a_noout "an earlier upgrade" "once"
a_nolog "systemctl restart" "no second restart"

new_test "Z1: a server that says nothing does not keep the run waiting for ever"
node_on_old
touch "$T/srv/stall"
began=$(date +%s)
# (a limit of the test's own, so that a fault does not hang it: macOS has no
# `timeout`; 124 as that one says it)
limit='import subprocess, sys
try: sys.exit(subprocess.call(sys.argv[1:], timeout=90))
except subprocess.TimeoutExpired: sys.exit(124)'
RC=0; split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" python3 -I -c "$limit" sh "$SCRIPT" --dir "$T/bin" --upgrade --yes
a_rc 1 "it gives up by itself"
[ "$RC" = 1 ] && [ $(($(date +%s) - began)) -lt 80 ] && pass "within its own limit" || fail "within its own limit (exit $RC)"
fi

if want Z2; then
# (a move needs a meshd of 0.9 or later: the one built from this tree)
REAL_BEFORE_Z2="$REAL_MESHD"; REAL_MESHD="${MESHD_NEW:-$ROOT/target/debug/meshd}"; export REAL_MESHD
[ -x "$REAL_MESHD" ] || { echo "set MESHD_NEW to a meshd built from this tree"; exit 1; }
z2_stop() { [ ! -f "$T/fake/pid.meshd-lighthouse" ] || stop_bg "$(cat "$T/fake/pid.meshd-lighthouse")"; }
new_test "Z2: a move of the lighthouse stopped at the firewall question changes nothing"
FAKE_RUN=1; export FAKE_RUN
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "a lighthouse"
touch "$T/fake/ufw-active"; : > "$FAKE_LOG"; P2=$((P + 2000))
printf 'Open UDP\t%%CTRL-C%%\n' > "$T/script"
run_pty "$T/script" --lighthouse "127.0.0.1:$P2"
a_grep "^endpoint = \"127.0.0.1:$P\"" "$T/lh/mesh.toml" "join strings still give the old address"
run_installer --lighthouse "127.0.0.1:$P2" --yes
a_rc 0 "the same command again"
a_log "systemctl restart meshd-lighthouse" "moves and restarts"
z2_stop

new_test "Z2: a move stopped before its restart is finished by the next run"
FAKE_RUN=1; export FAKE_RUN
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "a lighthouse"
P2=$((P + 2000))
# as a run that was stopped leaves it: both files changed, the old one running
"$REAL_MESHD" lighthouse endpoint "127.0.0.1:$P2" --dir "$T/lh" >/dev/null
sed "s|:$P\$|:$P2|" "$T/units/meshd-lighthouse.service" > "$T/u" && cp "$T/u" "$T/units/meshd-lighthouse.service"
: > "$FAKE_LOG"
run_installer --lighthouse "127.0.0.1:$P2" --yes
a_rc 0 "the same command again"
a_log "systemctl restart meshd-lighthouse" "restarts the lighthouse"
a_out "is running on UDP port $P2" "and says so"
z2_stop
REAL_MESHD="$REAL_BEFORE_Z2"; export REAL_MESHD
fi

if want Z3; then
new_test "Z3: a start line that goes on over several lines keeps its options"
node_on_old
cat > "$T/units/meshd.service" <<EOU
[Service]
# was: \\
ExecStart=$T/bin/meshd up --dir $T/node \\
  --relay-only \\
# to the house \\
  --exit-node home
Restart=on-failure
EOU
run_dl --upgrade --yes
a_rc 0 "upgraded"
a_grep "^ExecStart=$T/bin/meshd up .*--relay-only +--exit-node home\$" "$T/units/meshd.service" "every option, on one line"
a_nogrep "^ *--" "$T/units/meshd.service" "no part of the line left by itself"
fi

if want Z5 || want Z21 || want Z24; then
new_test "Z5: a wget that checks no certificate is not used"
# (the script always adds /usr/bin to its search path, so curl cannot be hidden
# from a whole run: the functions that pick the tool are run by themselves)
cat > "$T/wget" <<'EOW'
#!/bin/sh
echo "wget $*" >> "$WGET_LOG"
case "$*" in --help) echo "${WGET_IS:-BusyBox v1.36.1 multi-call binary.}"; exit 0 ;; esac
case "${WGET_DOES:-note}" in
  note) echo "wget: note: TLS certificate validation not implemented" >&2 ;;
  reset) echo "wget: error getting response: Connection reset by peer" >&2; exit 1 ;;
esac
exit 0
EOW
chmod 755 "$T/wget"
# shellcheck disable=SC2016
pick_script() { # what to do after setup_fetch
  echo 'set -u'
  echo 'have() { case "$1" in curl) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }'
  echo 'die() { echo "$*"; exit 1; }'
  echo 'fetch_ready() { :; }'
  sed -n '/^wget_clean() {/p; /^setup_fetch() {/,/^}/p' "$SCRIPT"
  echo "setup_fetch; $1; echo chosen"
}
pick_script fetch_ready > "$T/pick.sh"
pick_script : > "$T/start.sh"
pick() { # script, base url
  RC=0; : > "$T/wget.log"
  env PATH="$T:$BASEPATH" tmp="$T" WGET_LOG="$T/wget.log" BASE_URL="$2" RAW_BASE="$2/raw" sh "$T/$1" > "$T/out" 2>&1 || RC=$?
}
pick pick.sh https://releases.invalid
a_rc 1 "stops"
a_out "does not check whom it talks to" "says why"
a_out "install curl" "and what to do"
WGET_DOES=quiet; export WGET_DOES
pick pick.sh https://releases.invalid
a_rc 0 "(control) a wget that says nothing of the kind is used"
a_out "chosen" "(control) and the run goes on"
new_test "Z21: the question to BusyBox's wget has to get there"
cp "$WORK/t$((TESTNO - 1))/wget" "$T/wget"; cp "$WORK/t$((TESTNO - 1))"/*.sh "$T/"
WGET_DOES=reset; export WGET_DOES
pick pick.sh https://releases.invalid
a_rc 1 "a connection that was reset: stops"
a_out "could not reach https://releases.invalid" "says why"
a_noout "chosen" "and goes no further"
new_test "Z24: only a download asks the network, and only BusyBox's wget is asked"
cp "$WORK/t$((TESTNO - 1))/wget" "$T/wget"; cp "$WORK/t$((TESTNO - 1))"/*.sh "$T/"
WGET_DOES=note
pick start.sh https://releases.invalid
a_rc 0 "picking the tool: no question yet"
a_nogrep "spider" "$T/wget.log" "nothing asked of the network"
pick pick.sh https://releases.invalid
a_grep "spider" "$T/wget.log" "(control) before a download it is asked"
WGET_IS="GNU Wget 1.21.4 built on linux-gnu."; WGET_DOES=reset; export WGET_IS
pick pick.sh https://releases.invalid
a_rc 0 "GNU wget: not asked at all"
a_nogrep "spider" "$T/wget.log" "no question to the network"
unset WGET_IS WGET_DOES
# the download itself comes after the question
{
  echo 'ARCHIVE_BIN=""; VERSION=v1; BASE_URL=https://releases.invalid; tmp=/nonexistent'
  echo 'fetch_ready() { echo asked; }; pick_target() { target=t; }; say() { :; }; die() { exit 1; }'
  echo 'fetch() { echo fetched; return 1; }'
  sed -n '/^fetch_archive() {/,/^}/p' "$SCRIPT"
  echo 'fetch_archive'
} > "$T/order.sh"
sh "$T/order.sh" > "$T/out" 2>&1 || true
[ "$(head -n 2 "$T/out" | tr '\n' ' ')" = "asked fetched " ] && pass "the question, then the download" || fail "the question, then the download" "$(cat "$T/out")"
fi

if want Z12; then
new_test "Z12: --upgrade does not go back to an older release"
start_release_server; make_release v0.3.0; make_release v0.3.1; echo v0.3.1 > "$T/srv/latest"
run_dl --role binary --yes
a_rc 0 "v0.3.1 installed"
echo v0.3.0 > "$T/srv/latest"
run_dl --upgrade --yes
a_rc 0 "exit 0"
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.1' "$T/v" "the newer one stays"
a_out "older than what is installed" "says so"
a_out "--version v0.3.0 --upgrade" "and how to go back all the same"
run_dl --version v0.3.0 --upgrade --yes
"$T/bin/meshd" --version > "$T/v"; a_grep '0\.3\.0' "$T/v" "when asked for by name it goes back"
fi

if want Z13; then
new_test "Z13: HOST:PORT is split, an IPv6 address stands in brackets"
# (the functions alone, out of the script under test)
for f in valid_ipv4 valid_hostname valid_ipv6_bracketed split_hostport valid_host valid_join; do
  sed -n "/^$f() {.*}\$/p; /^$f() {[^}]*\$/,/^}/p" "$SCRIPT"
done > "$T/fn.sh"
split() { sh -c '. "$1"; if split_hostport "$2"; then echo "$HP_HOST|$HP_PORT"; else echo no; fi' sh "$T/fn.sh" "$1" 2>&1; }
while read -r in want; do
  got=$(split "$in")
  if [ "$got" = "$want" ]; then pass "$in -> $want"; else fail "$in -> $want (got: $got)"; fi
done <<'CASES'
vps.example.com:443 vps.example.com|443
vps.example.com vps.example.com|
203.0.113.5:51820 203.0.113.5|51820
[2001:db8::1]:443 [2001:db8::1]|443
[2001:db8::1] [2001:db8::1]|
[::1]:7 [::1]|7
2001:db8::1 no
[2001:db8::1 no
host: no
:443 no
CASES
join_ok() { sh -c '. "$1"; valid_join "$2"' sh "$T/fn.sh" "$1" 2>/dev/null; }
join_ok 'meshd://[2001:db8::1]:443/abc_DEF-1/ghi' && pass "a join string with [IPv6]" || fail "join string with [IPv6] refused"
join_ok 'meshd://vps.example.com:443/abc_DEF-1/ghi?tcp=1&x=2' && pass "(control) a join string with a name" || fail "a plain join string refused"
join_ok 'meshd://h:1/a b' && fail "a join string with a blank was taken" || pass "(control) a blank is refused"
# shellcheck disable=SC2016
join_ok 'meshd://h:1/a$b' && fail "a join string with a dollar was taken" || pass "(control) a dollar is refused"

new_test "Z13: the wizard sets up a lighthouse known by an IPv6 address"
FAKE_RUN=; export FAKE_RUN
REAL_BEFORE_Z13="$REAL_MESHD"; REAL_MESHD="${MESHD_NEW:-$ROOT/target/debug/meshd}"; export REAL_MESHD
[ -x "$REAL_MESHD" ] || { echo "set MESHD_NEW to a meshd built from this tree"; exit 1; }
run_installer --role lighthouse --endpoint "[2001:db8::1]:$P" --service no --yes
a_rc 0 "--endpoint [..]:PORT"
a_grep "^endpoint = \"\[2001:db8::1\]:$P\"" "$T/lh/mesh.toml" "it is the lighthouse's address"
rm -rf "$T/lh"
run_installer --role lighthouse --endpoint "2001:db8::1" --service no --yes
a_rc 1 "without brackets: refused"
a_out "in brackets" "and how to write it"
REAL_MESHD="$REAL_BEFORE_Z13"; export REAL_MESHD
fi

if want Z15; then
new_test "Z15: nobody is told to put a join string on a command line"
a_nogrep "meshd rekey '<" "$SCRIPT" "install.sh"
a_nogrep "meshd rekey '<" "$ROOT/docs/INSTALL.md" "INSTALL.md"
a_grep "meshd rekey -" "$SCRIPT" "(control) rekey is still named, with -"
fi

if want Z16; then
new_test "Z16: --backup runs no program that others can replace"
run_installer --role binary --yes
a_rc 0 "installed"
mark_user "$T/bin/meshd"
: > "$FAKE_LOG"
printf 'a long enough password\n' > "$T/pw"; chmod 600 "$T/pw"
run_installer --backup "$T/b" --password-file "$T/pw"
a_rc 1 "stops"
a_out "can be replaced by others" "says why"
a_nolog "meshd lighthouse backup" "and does not run it"
mark_clear
run_installer --backup "$T/b" --password-file "$T/pw"
a_log "meshd lighthouse backup" "(control) with a safe one it is run"
fi

if want Z18; then
new_test "Z18: a downloaded program that does not run: noexec is named"
start_release_server; printf '#!/bin/sh\nexit 126\n' > "$T/no"; make_real_release v0.3.0 "$T/no"; echo v0.3.0 > "$T/srv/latest"
run_dl --role binary --yes
a_rc 1 "stops"
a_out "noexec" "names the likely cause"
a_out "TMPDIR=DIR" "and what to do"
fi

# a request is waiting on a lighthouse of the test's own: its code in $CODE
join_waiting() { # NAME
  mkdir -p "$T/lhd"; start_lighthouse "$T/lhd" "$P"
  MESHD_STATE_DIR="$T/lhd"; export MESHD_STATE_DIR
  JS=$(join_string "$T/lhd")
  ( printf '%s\n' "$JS" | "$REAL_MESHD" join - "--name=$1" --dir "$T/nx" >"$T/join.log" 2>&1 & echo $! > "$T/jpid" )
  BGPIDS="$BGPIDS $(cat "$T/jpid")"
  jw_n=0
  while [ "$jw_n" -lt 100 ] && ! "$REAL_MESHD" pending --dir "$T/lhd" 2>/dev/null | grep -q ' code '; do sleep 0.1; jw_n=$((jw_n + 1)); done
}
certified() { "$REAL_MESHD" list --dir "$T/lhd" > "$T/l.txt"; grep -q -- "^$1 " "$T/l.txt"; }

if want X7; then
new_test "X7: the code screen says what a different code means"
join_waiting laptop
printf '1\nn\n' > "$T/ans"
run_answers "$T/ans"
a_out "The same code must stand on the new computer's screen. If it does not," "says it must be the same"
a_out "somebody else is asking: answer no." "and what else means"
stop_bg "$LH_PID"
fi

if want Z14; then
new_test "Z14: a request named like an option is approved as a name"
join_waiting --help
printf '1\ny\n' > "$T/ans"
run_answers "$T/ans"
a_rc 0 "exit 0"
if certified --help; then pass "a certificate was issued"; else fail "said approved, nothing was signed" "$(tail -n 15 "$T/out")"; fi
stop_bg "$LH_PID"

new_test "Z14: a new name does not begin with a dash"
FAKE_RUN=; export FAKE_RUN
run_installer --role node --name -x --join-string-file /dev/null --yes
a_rc 1 "--name -x: refused"
a_out "not starting with -" "says why"
sed -n '/^default_name() {/,/^}/p' "$SCRIPT" > "$T/fn.sh"
FAKE_HOSTNAME=--odd; export FAKE_HOSTNAME
dn=$(PATH="$FAKE_BIN:$PATH" sh -c '. "$1"; default_name' sh "$T/fn.sh")
[ "$dn" = odd ] && pass "the offered name loses the dashes" || fail "offered name: $dn"
unset FAKE_HOSTNAME
fi

if want X6; then
new_test "X6: a revoked computer is let back in only on a yes"
join_waiting laptop
FAKE_REVOKED=1; export FAKE_REVOKED
printf '1\ny\n\n' > "$T/ans"
run_answers "$T/ans"
a_out 'was revoked (as "studio"' "the program's sentence is shown"
a_out "Let it back in? [y/N]" "asked, and Enter means no"
a_out "Not approved" "not approved"
certified laptop && fail "approved although Enter was pressed" || pass "no certificate"
printf '1\ny\ny\n' > "$T/ans"
: > "$FAKE_LOG"
run_answers "$T/ans"
a_rc 0 "yes: exit 0"
a_log "--again" "run again with --again"
certified laptop && pass "certificate issued" || fail "not approved" "$(tail -n 15 "$T/out")"
stop_bg "$LH_PID"

# the same with a lighthouse that has revoked the key: no stand-in for its words
REAL_BEFORE_X6="$REAL_MESHD"; REAL_MESHD="${MESHD_NEW:-$ROOT/target/debug/meshd}"; export REAL_MESHD
[ -x "$REAL_MESHD" ] || { echo "set MESHD_NEW to a meshd built from this tree"; exit 1; }
new_test "X6: a key the lighthouse has really revoked: asked about, then --again"
join_waiting laptop
"$REAL_MESHD" approve laptop --dir "$T/lhd" >/dev/null 2>&1
wait "$(cat "$T/jpid")" 2>/dev/null
i=0; while [ "$i" -lt 100 ] && [ ! -f "$T/nx/node.cert" ]; do sleep 0.1; i=$((i + 1)); done
a_file "$T/nx/node.cert" "joined once"
"$REAL_MESHD" revoke laptop --dir "$T/lhd" >/dev/null 2>&1
rm -f "$T/nx/node.cert"
join_waiting laptop
printf '1\ny\n\n' > "$T/ans"
run_answers "$T/ans"
a_out "unless you approve it with --again" "the program refuses it"
a_out "Let it back in? [y/N]" "asked, and Enter means no"
certified laptop && fail "approved although Enter was pressed" || pass "no certificate"
printf '1\ny\ny\n' > "$T/ans"
run_answers "$T/ans"
a_rc 0 "yes: exit 0"
certified laptop && pass "certificate issued" || fail "not approved" "$(tail -n 15 "$T/out")"
stop_bg "$LH_PID"
REAL_MESHD="$REAL_BEFORE_X6"; export REAL_MESHD

new_test "X6: with --yes or without a terminal it is refused, with the command"
# (the menu is only shown to someone at a terminal: the function alone)
sed -n '/^lh_approve_run() {/,/^}/p; /^lh_approve() {/,/^}/p' "$SCRIPT" > "$T/fn.sh"
cat > "$T/stubs.sh" <<'STUBS'
ensure_root() { :; }; head1() { :; }; lh_exists() { :; }; say() { printf '%s\n' "$*"; }; ok() { say "$*"; }
pending_lines() { echo 'laptop code AAAA-BBBB from 192.0.2.7:5'; }; pending_left_out() { :; }
priv() { echo "run: $*" >> "$T/runs"; echo 'nothing is issued unless you approve it with --again'; return 1; }
ask_yn() { echo "ASKED $1"; }; die() { printf '%s\n' "$@"; exit 1; }
STUBS
# shellcheck disable=SC2097,SC2098
for how in "INTERACTIVE=0 YES=0" "INTERACTIVE=1 YES=1"; do
  : > "$T/runs"; RC=0
  T="$T" MESHD=meshd STATE_DIR=/d tmp="$T" sh -c 'C_B=; C_0=; . "$1"; . "$2"; eval "$3"; lh_approve' sh "$T/stubs.sh" "$T/fn.sh" "$how" >"$T/out" 2>&1 || RC=$?
  [ "$RC" = 1 ] && pass "$how: refused" || fail "$how: exit $RC" "$(cat "$T/out")"
  a_out "to let it back in:  sudo meshd approve --code AAAA-BBBB --again --dir /d -- laptop" "$how: the command is given"
  a_noout "ASKED This computer" "$how: not asked"
  a_nogrep "--again" "$T/runs" "$how: not run with --again"
done
fi

if want X8; then
new_test "X8: a request the program leaves out is shown, not taken for a name"
join_waiting laptop
FAKE_LEFT_OUT="zz code 1111 2222: its name is taken"; export FAKE_LEFT_OUT
printf '1\nn\n' > "$T/ans"
run_answers "$T/ans"
a_out "left out: zz code" "shown"
a_noout "Approve zz" "not offered"
a_out "Approve laptop?" "(control) the other one is"
unset FAKE_LEFT_OUT
stop_bg "$LH_PID"
fi

if want X3; then
new_test "X3: a state directory is put aside where the service cannot look, and hidden beside it too"
FAKE_RUN=; export FAKE_RUN
run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
a_grep "^InaccessiblePaths=-$T/lh.old\$" "$T/units/meshd-lighthouse.service" "the old advice's place is hidden too"
: > "$T/b"; printf 'a long enough password\n' > "$T/pw"; chmod 600 "$T/pw" "$T/b"
run_installer --restore "$T/b" --password-file "$T/pw" --yes
a_rc 1 "restore over a lighthouse: refused"
a_out "mv $T/lh /root/meshd.old" "advises a place under /root"
a_out "holds the CA key: delete it" "and says what it holds"
fi

# the lighthouse service file as 0.9.0 shipped it: this release's without what 1.0 added
unit_090() { # FILE
  sed -i.tmp -e '/^InaccessiblePaths=.*\.old$/d' -e '/^InaccessiblePaths=.*lxd/d' -e '/^TemporaryFileSystem/d' -e '/^BindReadOnlyPaths/d' -e '/^ProtectProc/d' -e '/^SystemCall/d' "$1" && rm -f "$1.tmp"
}
old_lh() { # an installed lighthouse, its service file then as 0.9.0 wrote it
  FAKE_RUN=; export FAKE_RUN
  run_installer --role lighthouse --endpoint "203.0.113.5:$P" --yes
  u="$T/units/meshd-lighthouse.service"; cp "$u" "$T/new.unit"; unit_090 "$u"
}
if want unitage; then
new_test "a service file that is just an older release's is replaced without a question"
old_lh
sed -i.tmp "s/^\(ExecStart=.*--listen [^ ]*\)\$/\1 --pad-data 256/" "$u"; rm -f "$u.tmp"
printf 'y\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse
a_rc 0 "exit 0"
a_noout "Replace it?" "not asked"
a_out "is as an older release wrote it" "says so"
a_grep '^ProtectProc=ptraceable$' "$u" "the new file is installed"
a_grep ' --pad-data 256$' "$u" "the owner's option stays"
a_out "your old file is saved as $u.bak-" "with a backup"
new_test "... one with the capability for a low port and no TCP options too"
old_lh
sed -i.tmp 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE/' "$u"; rm -f "$u.tmp"
printf 'y\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse
a_noout "Replace it?" "not asked"
a_grep '^ProtectProc=ptraceable$' "$u" "the new file is installed"
for edit in 's/^RestartSec=5/RestartSec=9/' 's/^CapabilityBoundingSet=.*/CapabilityBoundingSet=CAP_NET_ADMIN/' 's/^ProtectHome=yes/ProtectHome=read-only/' 'a second start line'; do
  new_test "(control) an edited one is still asked about: $edit"
  old_lh
  case "$edit" in
    s/*) sed "$edit" "$u" > "$T/mine" ;;
    *) awk '{ print } /^ExecStart=/ { print "ExecStart=/bin/true" }' "$u" > "$T/mine" ;;
  esac
  cmp -s "$u" "$T/mine" && fail "(the edit changed nothing)"
  cp "$T/mine" "$u"
  printf 'y\nn\nn\n' > "$T/ans"
  run_answers "$T/ans" --role lighthouse
  a_out "Replace it? (your file is kept as a backup) [Y/n]" "asked, Enter means yes"
  a_out "can no longer reach the system bus, systemd or other processes" "one sentence says what changes"
  cmp -s "$u" "$T/mine" && pass "n keeps it" || fail "changed" "$(diff "$T/mine" "$u")"
done
fi

if want Z19; then
# (the kernel's own word for it, so Linux only)
if [ -d /proc/self ]; then
new_test "Z19: a program replaced by hand while the service runs: --upgrade restarts it"
node_on_old
run_dl --upgrade --yes
a_rc 0 "upgraded"
: > "$FAKE_LOG"
MESHD_PROC=/proc; export MESHD_PROC
# (under its own name: where sleep is one program with all the other tools, it
# goes by the name it is called with)
mkdir "$T/old"; cp "$(command -v sleep)" "$T/old/sleep"
"$T/old/sleep" 300 & old=$!; BGPIDS="$BGPIDS $old"
echo "$old" > "$T/fake/main.meshd"
# without a process that lives, and the kernel naming the copy, nothing below says anything
# (the pattern is meant as one)
# shellcheck disable=SC2254
runs_copy() { case "$(readlink "/proc/$old/exe" 2>/dev/null)" in $1) kill -0 "$old" 2>/dev/null ;; *) return 1 ;; esac; }
i=0; until runs_copy '*/old/sleep' || [ "$i" -ge 50 ]; do sleep 0.1; i=$((i + 1)); done
runs_copy '*/old/sleep' && pass "(the service's process runs the copy)" || fail "(the service's process does not run the copy)" "$(readlink "/proc/$old/exe" 2>&1)"
run_dl --upgrade --yes
a_rc 0 "(control) the program the service runs is still there: exit 0"
a_nolog "systemctl restart" "(control) no restart"
a_out "Nothing was replaced, so nothing was restarted" "and says just that"
a_noout "services that were running run it" "nothing is claimed about the services"
rm "$T/old/sleep"
runs_copy '*/old/sleep (deleted)' && pass "(and still runs it, now removed)" || fail "(the removed copy is not what runs)" "$(readlink "/proc/$old/exe" 2>&1)"
run_dl --upgrade --yes
a_rc 0 "replaced: exit 0"
a_out "still runs a program that has been replaced" "says so"
a_log "systemctl restart meshd" "and restarts it"
kill "$old" 2>/dev/null
fi

new_test "Z19b: root's own directory is under /var/tmp where nothing runs from /tmp"
{
  echo 'die() { echo "$*"; exit 1; }'
  sed -n '/^runs_from() {/p; /^root_tmp() {/,/^}/p' "$SCRIPT"
  # shellcheck disable=SC2016
  echo 'mktemp() { echo "${2%.XXXXXX}"; }; rm() { :; }'
  # shellcheck disable=SC2016
  echo 'runs_from() { case "$1" in /tmp/*) [ "$TMP_RUNS" = 1 ] ;; *) return 0 ;; esac; }'
  # shellcheck disable=SC2016
  echo 'root_tmp; echo "$tmp"'
} > "$T/dir.sh"
TMP_RUNS=1 sh "$T/dir.sh" > "$T/out" 2>&1 || true
a_grep '^/tmp/meshd-install$' "$T/out" "(control) /tmp where programs run from it"
TMP_RUNS=0 sh "$T/dir.sh" > "$T/out" 2>&1 || true
a_grep '^/var/tmp/meshd-install$' "$T/out" "/var/tmp where they do not"
# the question itself, asked of the machine
# shellcheck disable=SC2016
sed -n '/^runs_from() {/p' "$SCRIPT" > "$T/runs.sh"
# shellcheck disable=SC2016
echo 'runs_from "$1"' >> "$T/runs.sh"
mkdir "$T/d"; sh "$T/runs.sh" "$T/d" && pass "a program runs from a plain directory" || fail "a program runs from a plain directory"
if [ "$(id -u)" = 0 ] && unshare -m true 2>/dev/null; then
  RC=0
  # shellcheck disable=SC2016
  unshare -m sh -c 'mount -t tmpfs -o noexec tmpfs "$2" && sh "$1" "$2"' sh "$T/runs.sh" "$T/d" >/dev/null 2>&1 || RC=$?
  [ "$RC" != 0 ] && pass "and not from a noexec one" || fail "and not from a noexec one"
fi
fi

if want Z20; then
REAL_BEFORE_Z20="$REAL_MESHD"; REAL_MESHD="${MESHD_NEW:-$ROOT/target/debug/meshd}"; export REAL_MESHD
[ -x "$REAL_MESHD" ] || { echo "set MESHD_NEW to a meshd built from this tree"; exit 1; }
z20_stop() { [ ! -f "$T/fake/pid.meshd-lighthouse" ] || stop_bg "$(cat "$T/fake/pid.meshd-lighthouse")"; }
z20_lh() { # a lighthouse on port $P, its start line then as AWK rewrites it
  FAKE_RUN=1; export FAKE_RUN; P2=$((P + 2000))
  run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
  a_rc 0 "a lighthouse"
  awk "$1" "$T/units/meshd-lighthouse.service" > "$T/u" && cp "$T/u" "$T/units/meshd-lighthouse.service"
  a_grep '\\$' "$T/units/meshd-lighthouse.service" "(the line is continued)"
}
# shellcheck disable=SC2016
for form in flag address; do
  new_test "Z20: a move rewrites the port on a continued start line ($form on the next line)"
  if [ "$form" = flag ]; then
    z20_lh '/^ExecStart=/ { i = index($0, " --listen "); print substr($0, 1, i - 1) " \\"; print "# the port \\"; print " " substr($0, i); next } { print }'
  else
    z20_lh '/^ExecStart=/ { i = index($0, " --listen "); print substr($0, 1, i + 8) " \\"; print "  " substr($0, i + 10); next } { print }'
  fi
  run_installer --lighthouse "127.0.0.1:$P2" --yes
  a_rc 0 "moved"
  a_grep ":$P2\$" "$T/units/meshd-lighthouse.service" "the new port is in the file"
  a_nogrep ":$P\$" "$T/units/meshd-lighthouse.service" "the old one is not"
  a_grep "^endpoint = \"127.0.0.1:$P2\"" "$T/lh/mesh.toml" "and in the join strings"
  z20_stop
done

new_test "Z20: an error before the service file leaves mesh.toml alone"
FAKE_RUN=1; export FAKE_RUN; P2=$((P + 2000))
run_installer --role lighthouse --endpoint "127.0.0.1:$P" --yes
a_rc 0 "a lighthouse"
mark_group "$T/units"
run_installer --lighthouse "127.0.0.1:$P2" --yes
a_rc 1 "stops"
a_grep "^endpoint = \"127.0.0.1:$P\"" "$T/lh/mesh.toml" "join strings still give the old address"
mark_clear
run_installer --lighthouse "127.0.0.1:$P2" --yes
a_rc 0 "(control) with a safe directory it moves"
a_grep "^endpoint = \"127.0.0.1:$P2\"" "$T/lh/mesh.toml" "(control) and mesh.toml with it"
z20_stop
REAL_MESHD="$REAL_BEFORE_Z20"; export REAL_MESHD
fi

if want Z22; then
new_test "Z22: the capability for a low port stays when a drop-in has the start line"
old_lh
sed -i.tmp 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE/' "$u"; rm -f "$u.tmp"
mkdir -p "$u.d"
printf '[Service]\nExecStart=\nExecStart=%s lighthouse run --dir %s --listen 0.0.0.0:443\n' "$T/bin/meshd" "$T/lh" > "$u.d/override.conf"
printf 'y\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse
a_rc 0 "exit 0"
a_grep '^ProtectProc=ptraceable$' "$u" "the new file is installed"
a_grep '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' "$u" "with the capability"
new_test "(control) no drop-in and no low port: it goes"
old_lh
sed -i.tmp 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE/' "$u"; rm -f "$u.tmp"
printf 'y\nn\n' > "$T/ans"
run_answers "$T/ans" --role lighthouse
a_grep '^ProtectProc=ptraceable$' "$u" "the new file is installed"
a_grep '^CapabilityBoundingSet=$' "$u" "without it"
fi

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
if [ -n "${KEEP_TRANSCRIPTS:-}" ]; then cp "$WORK"/transcript-*.txt "$KEEP_TRANSCRIPTS"/ 2>/dev/null; fi
[ "$FAIL" = 0 ]
