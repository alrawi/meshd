#!/bin/sh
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
a_log "firewall-cmd --reload" "reloads"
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
printf 'x\n' > "$T/sentinel"; ( sleep 2 SENTINEL-ARGV-CHECK ) 2>/dev/null &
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
mkdir -p "$T/nosd"; ln -sf "$FAKE_BIN/meshd-shim" "$T/nosd/x"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --yes
if [ -d /run/systemd/system ]; then pass "(host has systemd; skipped)"; else
a_rc 0 "exit 0"; a_out "systemd is not running here" "explains"; a_nofile "$T/units/meshd.service" "no unit written"; fi
fi

# ---------------------------------------------------------------- diagnosis
if want diagnos; then
new_test "diagnosis: DNS failure is named"
FAKE_JOIN=noreply; FAKE_DNS_FAIL=nonexistent.invalid; export FAKE_JOIN FAKE_DNS_FAIL
printf 'meshd://nonexistent.invalid:51820/AAAAAAAA/BBBBBBBB\n' > "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "cannot look up 'nonexistent.invalid'" "names DNS as the cause"
a_noout "not answering on" "and only that cause"
a_out "waiting for approval" "still waiting"

new_test "diagnosis: unsynchronised clock is named"
FAKE_JOIN=noreply; FAKE_NTP=no; export FAKE_JOIN FAKE_NTP
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "clock is not synchronised" "names the clock"
a_out "sudo timedatectl set-ntp true" "gives the fix"
a_noout "not answering on" "only that cause"

new_test "diagnosis: web clock check (asked first) finds a 5 minute skew"
FAKE_JOIN=noreply; FAKE_SKEW=300; export FAKE_JOIN FAKE_SKEW
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"
printf 'y\ny\n' > "$T/ans"
run_answers "$T/ans" --role node --join-string-file "$T/join.txt" --name nodea --service no
a_out "contacts a third party" "asks before contacting a third party"
a_grep "off by about 3[0-9][0-9] seconds \\(behind" "$T/out" "reports the skew"
a_noout "not answering on" "only that cause"
a_log "curl -fsSI" "contacted the web server only after consent"

new_test "diagnosis: consent refused -> no third party is contacted"
FAKE_JOIN=noreply; export FAKE_JOIN
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"
printf 'y\nn\n' > "$T/ans"
run_answers "$T/ans" --role node --join-string-file "$T/join.txt" --name nodea --service no
a_nolog "curl" "no request to a third party"
a_out "not answering on 127.0.0.1:$P" "falls back to the lighthouse hint"

new_test "diagnosis: nothing found -> the lighthouse is blamed, with the exact next steps"
FAKE_JOIN=noreply; export FAKE_JOIN
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"
run_installer --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "the lighthouse is not answering on 127.0.0.1:$P" "one clear cause"
a_out "sudo sh install.sh" "points at the lighthouse wizard"
a_out "show status" "and the option"
a_out "inbound UDP $P" "and the cloud firewall"
a_out "meshd 0.3.0" "prints this machine's version"
a_noout "clock" "no unrelated causes"

new_test "diagnosis: a reply arriving later continues automatically"
FAKE_JOIN=slow; export FAKE_JOIN
printf 'meshd://127.0.0.1:%s/AAAAAAAA/BBBBBBBB\n' "$P" > "$T/join.txt"
canned_status "$P"
run_installer --role node --join-string-file "$T/join.txt" --name slow --yes
a_rc 0 "exit 0"
a_out "not answering on 127.0.0.1:$P" "diagnosis printed while waiting"
a_out "approved: Approved: slow" "then approval is picked up"
a_file "$T/units/meshd.service" "and the service is installed"
a_out "This computer is on the mesh" "and verified"

new_test "diagnosis: the real binary's no-reply message triggers it"
# a join string for a lighthouse that is not running
"$REAL_MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "127.0.0.1:$P" --dir "$T/dead" >/dev/null
join_string "$T/dead" > "$T/join.txt"
sed -i.bak "s/:$P\//:$((P + 1))\//" "$T/join.txt" 2>/dev/null; rm -f "$T/join.txt.bak"
FAKE_NTP=yes; export FAKE_NTP
run_installer_for 24 --binary "$REAL_MESHD" --role node --join-string-file "$T/join.txt" --name nodea --service no --yes
a_out "No reply yet from the lighthouse" "diagnosis started"
a_out "not answering on 127.0.0.1:$((P + 1))" "names the dead address"
fi
