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
FAKE_RUN=1; export FAKE_RUN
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
FAKE_RUN=1; export FAKE_RUN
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
