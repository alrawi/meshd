#!/bin/sh
# shellcheck disable=SC2034,SC2154,SC2329,SC2317,SC2015,SC2086,SC2143,SC2153,SC1091
# meshd-setup --web against a real Caddy: the Caddyfile edit, the checks and the
# rollback. Only systemctl is faked (see fakes/systemctl); Caddy, curl, meshd
# and the lighthouse are real. It listens on TCP 443, so it puts itself into a
# network and mount namespace of its own. Needs root and caddy in PATH:
#   sudo env MESHD_REAL=target/debug/meshd sh tests/install/web.sh
set -u
if [ "${MESHD_WEB_NS:-}" != 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "run this as root (it makes a network namespace)"; exit 2; }
  command -v caddy >/dev/null 2>&1 || { echo "caddy is not in PATH"; exit 2; }
  mkdir -p /var/www
  MESHD_WEB_NS=1; export MESHD_WEB_NS
  exec unshare -n -m sh "$0" "$@"
fi
ip link set lo up
mount -t tmpfs none /var/www
. "$(dirname "$0")/lib.sh"

# the site of the tests: one site block, as a hand-written Caddyfile has it
SITE=mesh.example.org
mkdir -p /var/www/example
echo "<h1>the website</h1>" > /var/www/example/index.html
# (the certificate comes from Caddy's own authority: there is no internet here)
GLOBAL='{
	local_certs
	skip_install_trust
}
'
SITE_BLOCK="$SITE {
	root * /var/www/example
	encode gzip
	file_server
}"

# only systemctl and journalctl are stood in for
WEBFAKES="$WORK/fakes"
mkdir -p "$WEBFAKES" "$WORK/bin"
cp "$HERE/fakes/systemctl" "$HERE/fakes/journalctl" "$WEBFAKES/"
ln -s "$(command -v caddy)" "$WORK/bin/caddy"
FAKE_BIN_ALL="$WEBFAKES:$WORK/bin"

web_test() { # name
  stop_all
  new_test "$1"
  FAKE_RUN=1; export FAKE_RUN
  MESHD_LS="$HERE/fakes/ls-owner"
  MESHD_CADDYFILE="$T/caddy/Caddyfile"; export MESHD_CADDYFILE
  mkdir -p "$T/caddy"
  # (a service has its own environment: what Caddy keeps does not follow the caller's)
  CADDY_DATA="$WORK/caddydata"; export CADDY_DATA
  MESHD_WEB_CACERT="$WORK/caddydata/caddy/pki/authorities/local/root.crt"; export MESHD_WEB_CACERT
  MESHD_WEB_WAIT=10; export MESHD_WEB_WAIT
  MESHD_POLL_SLEEP=0.2; export MESHD_POLL_SLEEP
  MESHD_WEB_SETTLE=3; export MESHD_WEB_SETTLE
}
stop_all() {
  [ -n "${T:-}" ] || return 0
  for sa_f in "$T"/fake/pid.*; do [ ! -f "$sa_f" ] || kill "$(cat "$sa_f")" 2>/dev/null; rm -f "$sa_f"; done
  sleep 0.3
}
trap 'stop_all; for p in $BGPIDS; do kill "$p" 2>/dev/null; done; rm -rf "$WORK"' EXIT

caddyfile() { printf '%s' "$1" > "$MESHD_CADDYFILE"; }
start_caddy() { "$WEBFAKES/systemctl" start caddy || fail "Caddy did not start" "$(cat "$T/fake/caddy.log")"; sleep 1; }
setup_cmd() { env PATH="$FAKE_BIN_ALL:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@"; }
web() { RC=0; split_run /dev/null env PATH="$FAKE_BIN_ALL:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@"; }
web_answers() { RC=0; wa_in="$1"; shift; split_run /dev/null env PATH="$FAKE_BIN_ALL:$BASEPATH" MESHD_TTY="$wa_in" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@"; }
lighthouse() { # extra flags of the installer
  web --role lighthouse --endpoint "127.0.0.1:$P" --yes "$@"
  [ "$RC" = 0 ] || fail "setting up the lighthouse failed" "$(cat "$T/out")"
}
# a lighthouse and a website, both running
both() { web_test "$1"; lighthouse; caddyfile "$GLOBAL$SITE_BLOCK
"; start_caddy; snapshot; }
snapshot() {
  cp "$MESHD_CADDYFILE" "$T/Caddyfile.before"
  cp "$T/lh/mesh.toml" "$T/mesh.toml.before"
  cp "$T/units/meshd-lighthouse.service" "$T/unit.before"
}
a_same() { # file copy what
  if cmp -s "$1" "$2"; then pass "$3"; else fail "$3" "$(diff "$2" "$1")"; fi
}
a_untouched() {
  a_same "$MESHD_CADDYFILE" "$T/Caddyfile.before" "Caddyfile as before"
  a_same "$T/lh/mesh.toml" "$T/mesh.toml.before" "mesh.toml as before"
  a_same "$T/units/meshd-lighthouse.service" "$T/unit.before" "unit as before"
}
code() { # path [curl args]
  c_p=$1; shift
  command curl -q -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 5 --cacert "$MESHD_WEB_CACERT" \
    --resolve "$SITE:443:127.0.0.1" "$@" "https://$SITE$c_p" 2>/dev/null || true
}
upgrade_code() {
  code "$1" --http1.1 --max-time 2 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=='
}
web_path() { sed -n 's/^path = "\(.*\)"/\1/p' "$T/lh/mesh.toml"; }
a_code() { if [ "$2" = "$1" ]; then pass "$3"; else fail "$3 (status $2, wanted $1)" "$(tail -n 20 "$T/out")"; fi; }
a_site() { a_code 200 "$(code /)" "the website answers 200"; }

# ---------------------------------------------------------------------------
both "on: one command adds two lines, checks them and announces the address"
web --web "$SITE" --yes
a_rc 0 "exit 0"
path=$(web_path)
diff "$T/Caddyfile.before" "$MESHD_CADDYFILE" | grep '^[<>]' > "$T/diff"
[ "$(grep -c '^>' "$T/diff")" = 2 ] && [ "$(grep -c '^<' "$T/diff")" = 0 ] && pass "two lines added, none changed" || fail "unexpected edit" "$(cat "$T/diff")"
a_grep "^> 	reverse_proxy $path 127\.0\.0\.1:9446\$" "$T/diff" "the path goes to meshd"
a_nogrep "announce" "$T/lh/mesh.toml" "announced"
a_site
a_code 101 "$(upgrade_code "$path")" "the secret path upgrades"
a_code 404 "$(code /nothing-here)" "another path is a 404"
a_code 404 "$(upgrade_code /nothing-here)" "also with upgrade headers"
a_out "HTTPS fallback is on" "says so"
a_noout "$path" "the secret path is not printed"
backup=
for f in "$MESHD_CADDYFILE".meshd-backup-*; do [ ! -f "$f" ] || backup=$f; done
a_same "${backup:-/nonexistent}" "$T/Caddyfile.before" "a copy of the old file is kept"

# (the same) again
snapshot; : > "$FAKE_LOG"
web --web "$SITE" --yes
a_rc 0 "again: exit 0"
a_untouched
a_nolog "systemctl restart" "again: nothing restarted"
a_nolog "systemctl reload" "again: nothing reloaded"

# (the same) status
web --role lighthouse --yes
a_rc 0 "repair run with web on"

# (the same) a new path: the web server gets it
"$REAL_MESHD" lighthouse web --new-path --dir "$T/lh" >/dev/null 2>&1
new=$(web_path)
web --web "$SITE" --yes
a_rc 0 "after --new-path: exit 0"
a_grep "reverse_proxy $new 127" "$MESHD_CADDYFILE" "the new path is in the Caddyfile"
a_nogrep "reverse_proxy $path " "$MESHD_CADDYFILE" "the old one is gone"
a_code 101 "$(upgrade_code "$new")" "and works"

# (the same) off
web --web off --yes
a_rc 0 "off: exit 0"
a_nogrep "reverse_proxy" "$MESHD_CADDYFILE" "off: the line is gone"
a_site

both "off: the Caddyfile is byte for byte as it was, also without a last newline"
printf '%s%s' "$GLOBAL" "$SITE_BLOCK" > "$MESHD_CADDYFILE"
"$WEBFAKES/systemctl" reload caddy
snapshot
web --web "$SITE" --yes
a_rc 0 "on"
path=$(web_path)
web --web off --yes
a_rc 0 "off"
a_same "$MESHD_CADDYFILE" "$T/Caddyfile.before" "Caddyfile as before, byte for byte"
a_code 404 "$(upgrade_code "$path")" "the path is gone"
a_site
a_grep '^off = true' "$T/lh/mesh.toml" "off in mesh.toml"
web --web off --yes
a_rc 0 "off twice"
a_out "already off" "says so"

both "the reload fails: everything is as before and the website serves"
echo 1 > "$T/fake/fail-reload"
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
a_site
a_out "Caddy did not accept" "says what failed"
a_out "as it was before" "says it was put back"
a_nolog "systemctl restart caddy" "no restart: the old configuration never stopped running"

both "every reload fails: the old file is back and the website serves"
echo 9 > "$T/fake/fail-reload"
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
a_site
a_nolog "systemctl restart caddy" "no restart while the website answers"

both "a check fails and the reload back fails: Caddy is restarted with the old file"
caddyfile "$GLOBAL$SITE {
	handle {
		root * /var/www/example
		file_server
	}
}
"
"$WEBFAKES/systemctl" reload caddy
snapshot
# the first reload (to the new file) works, the second (back) does not
touch "$T/fake/fail-second-reload"
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
a_site
a_log "systemctl restart caddy" "restarted"

both "a catch-all block swallows the path: the check sees it and puts it back"
caddyfile "$GLOBAL$SITE {
	handle {
		root * /var/www/example
		file_server
	}
}
"
"$WEBFAKES/systemctl" reload caddy
snapshot
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
a_site
a_out "did not reach meshd" "says which check failed"
a_out "did not reach meshd: got " "and what came back"

both "stopped half way (a dropped SSH session): put back"
touch "$T/fake/slow-reload"
env PATH="$FAKE_BIN_ALL:$BASEPATH" python3 -I -c 'import os,sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' \
  sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" --web "$SITE" --yes >"$T/out" 2>&1 </dev/null &
rf_pid=$!
n=0; while ! grep -q 'systemctl reload caddy' "$FAKE_LOG" && [ "$n" -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
/bin/kill -HUP -- "-$rf_pid" 2>/dev/null || kill -HUP "-$rf_pid" || fail "could not signal"
wait "$rf_pid" 2>/dev/null
grep -q "Putting everything back" "$T/out" && pass "it was interrupted and put back" || fail "not interrupted" "$(cat "$T/out")"
rm -f "$T/fake/slow-reload"
sleep 1
a_untouched
a_site

both "a Caddyfile that does not validate: nothing is changed"
printf 'garbage {\n\tno_such_directive\n}\n' >> "$MESHD_CADDYFILE"
snapshot
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
a_out "nothing was changed" "says so"
a_nolog "systemctl reload" "no reload"

both "a Caddyfile it cannot edit: the line is printed, and adding it by hand works"
caddyfile "{
	local_certs
	skip_install_trust
}
import $T/caddy/sites
"
printf '%s\n' "$SITE_BLOCK" > "$T/caddy/sites"
"$WEBFAKES/systemctl" reload caddy
snapshot
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
a_out "nothing was changed" "says so"
line=$(sed -n 's/^ *\(reverse_proxy \/[0-9a-f]* 127\.0\.0\.1:[0-9]*\)$/\1/p' "$T/out")
[ -n "$line" ] && pass "prints the line to add" || fail "no line" "$(cat "$T/out")"
printf '%s {\n\troot * /var/www/example\n\t%s\n\tencode gzip\n\tfile_server\n}\n' "$SITE" "$line" > "$T/caddy/sites"
"$WEBFAKES/systemctl" reload caddy
# the printed line is in an imported file, which the wizard does not read: it
# is told to put it where it can see it
printf '%s%s {\n\troot * /var/www/example\n\t%s\n\tencode gzip\n\tfile_server\n}\n' "$GLOBAL" "$SITE" "$line" > "$MESHD_CADDYFILE"
"$WEBFAKES/systemctl" reload caddy
cp "$MESHD_CADDYFILE" "$T/Caddyfile.hand"
p=${line#reverse_proxy }; p=${p%% *}
a_out "--path $p" "the command to run afterwards names the path"
web --web "$SITE" --path "$p" --yes
a_rc 0 "second run: exit 0"
a_same "$MESHD_CADDYFILE" "$T/Caddyfile.hand" "the hand-made file is not edited"
p=${line#reverse_proxy }; p=${p%% *}
[ "$(web_path)" = "$p" ] && pass "meshd took the path of the line" || fail "path not adopted"
a_code 101 "$(upgrade_code "$p")" "works"

both "the domain is not in the Caddyfile: nothing is changed"
web --web other.example.org --yes
a_rc 1 "exit 1"
a_untouched
a_out "other.example.org" "names the domain"

both "not a domain: refused"
for bad in 'a b.org' 'x.org;id' '../etc' 'nodot' '1.2.3.4' '-a.org' 'a.org:0' 'a.org:99999'; do
  web --web "$bad" --yes
  [ "$RC" != 0 ] || fail "accepted: $bad"
done
a_untouched
pass "all refused"

both "the question answered with n: nothing is changed"
printf 'n\n' > "$T/answers"
web_answers "$T/answers" --web "$SITE"
a_rc 0 "exit 0"
a_untouched
a_out "Nothing was changed" "says so"

both "the menu: turn it on and off"
# (9 entries or so: find the number of the website entry)
printf '0\n' > "$T/answers"
web_answers "$T/answers"
n=$(sed -n 's/^  \([0-9]*\)) HTTPS fallback.*/\1/p' "$T/out")
[ -n "$n" ] && pass "the menu has the entry" || fail "no menu entry" "$(cat "$T/out")"
printf '%s\n\n\n' "$n" > "$T/answers"   # enter takes the domain of the Caddyfile
web_answers "$T/answers"
a_rc 0 "on through the menu"
a_code 101 "$(upgrade_code "$(web_path)")" "works"
printf '%s\n2\n\n' "$n" > "$T/answers"
web_answers "$T/answers"
a_rc 0 "off through the menu"
a_same "$MESHD_CADDYFILE" "$T/Caddyfile.before" "Caddyfile as before"

both "it says which computers have the address and which need an upgrade"
"$REAL_MESHD" lighthouse join-string --dir "$T/lh" | grep -o 'meshd://[^ ]*' > "$T/js"
start_approver "$T/lh"
"$REAL_MESHD" join - --name laptop --transport udp --dir "$T/laptop" < "$T/js" > "$T/join.log" 2>&1 || fail "join failed" "$(cat "$T/join.log")"
kill "$APPROVER" 2>/dev/null
web --web "$SITE" --yes
a_rc 0 "on"
a_out "laptop" "names the computer"
a_out "--upgrade" "and the command to run there"

both "uninstall takes the line out again"
web --web "$SITE" --yes
a_rc 0 "on"
web --uninstall --yes
a_rc 0 "uninstall"
a_same "$MESHD_CADDYFILE" "$T/Caddyfile.before" "Caddyfile as before"
a_site

web_test "meshd holds 443: the plain listener is turned off and Caddy started"
lighthouse --tcp-port 443
caddyfile "$GLOBAL$SITE_BLOCK
"
snapshot
a_grep 'CAP_NET_BIND_SERVICE' "$T/units/meshd-lighthouse.service" "(it has the capability before)"
web --web "$SITE" --yes
a_rc 0 "exit 0"
a_nogrep '^listen_tcp|^tcp_port' "$T/lh/mesh.toml" "plain TCP off"
a_grep '^CapabilityBoundingSet=$' "$T/units/meshd-lighthouse.service" "the capability is gone"
a_out "older than 0.7.0" "says what that means"
a_site
a_code 101 "$(upgrade_code "$(web_path)")" "works"

web_test "meshd holds 443 and a check fails: meshd gets 443 back"
lighthouse --tcp-port 443
caddyfile "$GLOBAL$SITE {
	handle {
		file_server
	}
}
"
snapshot
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
sleep 1
ss -tln | grep -q ':443 ' && pass "meshd listens on 443 again" || fail "443 is not back" "$(ss -tln)"
[ ! -f "$T/fake/active.caddy" ] && pass "Caddy is stopped again, as before" || fail "Caddy left running"

web_test "no lighthouse here: says so"
caddyfile "$GLOBAL$SITE_BLOCK
"
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_out "is not the lighthouse" "says why"
a_nofile "$T/lh/mesh.toml" "nothing created"

web_test "no Caddy: says so and installs nothing"
lighthouse
snapshot_dir=$FAKE_BIN_ALL; FAKE_BIN_ALL="$WEBFAKES"
web --web "$SITE" --yes
FAKE_BIN_ALL=$snapshot_dir
a_rc 1 "exit 1"
a_out "Caddy" "names it"
a_nogrep '^\[web\]' "$T/lh/mesh.toml" "nothing changed"

a_node() { # name transport: joined, and running
  "$REAL_MESHD" lighthouse join-string --dir "$T/lh" | grep -o 'meshd://[^ ]*' > "$T/js"
  start_approver "$T/lh"
  "$REAL_MESHD" join - --name "$1" --transport "$2" --dir "$T/$1" < "$T/js" > "$T/$1.join" 2>&1 || fail "join failed" "$(cat "$T/$1.join")"
  kill "$APPROVER" 2>/dev/null
  sed -i "s|^runtime_dir = .*|runtime_dir = \"$T/run-$1\"|" "$T/$1/config.toml"
  "$REAL_MESHD" up --dir "$T/$1" > "$T/$1.log" 2>&1 & BGPIDS="$BGPIDS $!"
  an_pid=$!
  an_n=0
  until "$REAL_MESHD" status --dir "$T/$1" 2>/dev/null | grep -q "^lighthouse: .* up ($2)"; do
    an_n=$((an_n + 1)); [ "$an_n" -lt 100 ] || { fail "$1 is not up" "$(cat "$T/$1.log")"; break; }
    sleep 0.2
  done
}

web_test "a computer is connected over plain TCP on 443: not cut off without a yes"
lighthouse --tcp-port 443
caddyfile "$GLOBAL$SITE_BLOCK
"
a_node laptop tcp
snapshot
web --web "$SITE" --yes
a_rc 1 "with --yes: refused"
a_out "over meshd's plain TCP right now: laptop" "names the computer"
a_out "new join string" "says what it would need"
a_out "nothing was changed" "says so"
a_untouched
printf '\n' > "$T/answers"
web_answers "$T/answers" --web "$SITE"
a_rc 0 "Enter at the question: exit 0"
a_out "Nothing was changed" "the answer is no unless it is said"
a_untouched
printf 'y\n' > "$T/answers"
web_answers "$T/answers" --web "$SITE"
a_rc 0 "with a yes: on"
a_code 101 "$(upgrade_code "$(web_path)")" "works"
a_nogrep '^listen_tcp|^tcp_port' "$T/lh/mesh.toml" "plain TCP off"
a_noout "nothing else to do there" "no claim that the one on plain TCP gets the address"
a_out "on plain TCP until now: laptop" "it is told what it needs instead"
stop_all; kill "$an_pid" 2>/dev/null

both "somebody else's reverse_proxy line is left alone"
caddyfile "$GLOBAL$SITE {
	root * /var/www/example
	reverse_proxy /calendar-sync-webhook-endpoint 127.0.0.1:3000
	file_server
}
"
"$WEBFAKES/systemctl" reload caddy
snapshot
web --web "$SITE" --yes
a_rc 0 "exit 0"
a_grep 'reverse_proxy /calendar-sync-webhook-endpoint 127\.0\.0\.1:3000$' "$MESHD_CADDYFILE" "their line is still there"
a_grep "reverse_proxy $(web_path) 127\.0\.0\.1:9446\$" "$MESHD_CADDYFILE" "ours has its own path and port"
[ "$(web_path)" != /calendar-sync-webhook-endpoint ] && pass "their path was not taken" || fail "adopted"

both "--path names a line that is not there: nothing is changed"
web --web "$SITE" --path /abcdefghijklmnopqrstuvwxyz --yes
a_rc 1 "exit 1"
a_untouched

both "a new path, then a run that fails: the old path still works"
web --web "$SITE" --yes
a_rc 0 "on"
old=$(web_path)
"$REAL_MESHD" lighthouse web --new-path --dir "$T/lh" >/dev/null 2>&1
new=$(web_path)
a_code 101 "$(upgrade_code "$old")" "after --new-path the old one works"
"$WEBFAKES/systemctl" restart meshd-lighthouse
a_code 101 "$(upgrade_code "$old")" "also after a restart of the lighthouse"
snapshot
echo 1 > "$T/fake/fail-reload"
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_untouched
a_out "as it was before" "says it was put back"
a_code 101 "$(upgrade_code "$old")" "and the old path still works"
web --web "$SITE" --yes
a_rc 0 "the next run succeeds"
a_grep "reverse_proxy $new 127" "$MESHD_CADDYFILE" "the new path is in"
a_nogrep "reverse_proxy $old " "$MESHD_CADDYFILE" "the old one is out"
a_nogrep '^previous_path' "$T/lh/mesh.toml" "and forgotten"
a_code 101 "$(upgrade_code "$new")" "the new path works"

both "another domain: both lines until the address is out, then one"
two="$GLOBAL$SITE_BLOCK

other.example.org {
	root * /var/www/example
	file_server
}
"
caddyfile "$two"
"$WEBFAKES/systemctl" reload caddy
web --web "$SITE" --yes
a_rc 0 "on"
a_node desk udp
web --web other.example.org --yes
a_rc 0 "moved"
[ "$(grep -c reverse_proxy "$MESHD_CADDYFILE")" = 1 ] && pass "one line is left" || fail "lines" "$(cat "$MESHD_CADDYFILE")"
awk '/^other.example.org/{o=1} /reverse_proxy/{exit !o}' "$MESHD_CADDYFILE" && pass "in the new block" || fail "wrong block" "$(cat "$MESHD_CADDYFILE")"
a_grep '^lighthouse_web = "other.example.org/' "$T/desk/config.toml" "the computer has the new address"
kill "$an_pid" 2>/dev/null

both "off: says who has not heard"
web --web "$SITE" --yes
a_node desk udp
web --web off --yes
a_rc 0 "off"
a_noout "have not heard" "the connected one heard it"
a_nogrep '^lighthouse_web' "$T/desk/config.toml" "and forgot the address"
kill "$an_pid" 2>/dev/null

both "off with Caddy refusing the file: meshd is off, the line is named"
web --web "$SITE" --yes
a_rc 0 "on"
path=$(web_path)
printf 'garbage {\n\tno_such_directive\n}\n' >> "$MESHD_CADDYFILE"
cp "$MESHD_CADDYFILE" "$T/Caddyfile.broken"
web --web off --yes
a_rc 0 "off"
a_grep '^off = true' "$T/lh/mesh.toml" "meshd's side is off"
a_same "$MESHD_CADDYFILE" "$T/Caddyfile.broken" "the file is left alone"
a_out "reverse_proxy $path 127.0.0.1:9446" "and the line to delete is named"

both "off with Caddy removed: meshd is off"
web --web "$SITE" --yes
a_rc 0 "on"
snapshot_dir=$FAKE_BIN_ALL; FAKE_BIN_ALL="$WEBFAKES"
mv "$(command -v caddy)" "$WORK/caddy.aside"; snapshot_caddy=$(command -v caddy || true)
web --web off --yes
mv "$WORK/caddy.aside" /usr/bin/caddy
FAKE_BIN_ALL=$snapshot_dir
a_rc 0 "off"
a_grep '^off = true' "$T/lh/mesh.toml" "meshd's side is off"
a_out "Delete these lines" "says what is left to do"

both "a file that cannot be put back is said to be so, with the command"
touch "$T/fake/ro-on-reload"
echo 9 > "$T/fake/fail-reload"
web --web "$SITE" --yes
umount "$T/caddy" 2>/dev/null
a_rc 1 "exit 1"
a_noout "as it was before; your website" "no claim that all is restored"
a_out "could NOT put back $MESHD_CADDYFILE" "says which file"
cmd=$(sed -n 's/^ *\(sudo cp -p .*Caddyfile\).*/\1/p' "$T/out" | head -n 1)
[ -n "$cmd" ] && pass "gives the command" || fail "no command" "$(cat "$T/out")"
sh -c "${cmd#sudo }"
a_same "$MESHD_CADDYFILE" "$T/Caddyfile.before" "and the command restores it"

both "off: one that never had an address is not waited for"
web --web "$SITE" --yes
a_node desk udp
touch "$T/fake/never-had"
web --web off --yes
a_rc 0 "off"
a_out "never had an address" "says why it is left out"
a_noout "have not heard" "and asks nothing of it"
kill "$an_pid" 2>/dev/null

both "off with a reload that fails: says what is off, what is left, what to run"
web --web "$SITE" --yes
a_rc 0 "on"
echo 1 > "$T/fake/fail-reload"
web --web off --yes
a_rc 1 "exit 1"
a_grep '^off = true' "$T/lh/mesh.toml" "meshd's side is off"
a_grep "reverse_proxy $(web_path) " "$MESHD_CADDYFILE" "the line is still there"
a_out "meshd's side of the fallback is off; the line is still in" "says so"
a_out "meshd-setup --web off" "with the command"
a_noout "as it was before;" "no claim that nothing changed"
a_noout "everything is as" "nor that everything is as it was"
a_noout "uninstall   " "and no advice to uninstall"
web --web off --yes
a_rc 0 "the next run succeeds"
a_nogrep 'reverse_proxy' "$MESHD_CADDYFILE" "the line is gone"

both "a site block in an imported file: the line added there is accepted with --path"
printf '%s\n' "$SITE_BLOCK" > "$T/caddy/sites"
caddyfile "${GLOBAL}import $T/caddy/sites
"
"$WEBFAKES/systemctl" reload caddy
snapshot
web --web "$SITE" --yes
a_rc 1 "exit 1"
line=$(sed -n 's/^ *\(reverse_proxy \/[0-9a-f]* 127\.0\.0\.1:[0-9]*\)$/\1/p' "$T/out")
p=${line#reverse_proxy }; p=${p%% *}
web --web "$SITE" --path "$p" --yes
a_rc 1 "before the line is there: refused"
a_untouched
printf '%s {\n\troot * /var/www/example\n\t%s\n\tfile_server\n}\n' "$SITE" "$line" > "$T/caddy/sites"
"$WEBFAKES/systemctl" reload caddy
web --web "$SITE" --path "$p" --yes
a_rc 0 "with the line there: on"
a_same "$MESHD_CADDYFILE" "$T/Caddyfile.before" "the Caddyfile is not edited"
a_code 101 "$(upgrade_code "$p")" "works"
web --web "$SITE" --yes
a_rc 0 "and it can be checked again without --path"
web --web off --yes
a_rc 0 "off"
a_out "in a file that $MESHD_CADDYFILE imports, delete it there" "says where the line is left"

both "another path by hand: nodes are not told before it has been checked"
web --web "$SITE" --yes
a_rc 0 "on"
new=/abcdefghijklmnopqrstuvwxyz012345
sed -i "s|^\(\s*\)encode gzip|\1reverse_proxy $new 127.0.0.1:9446\n&|" "$MESHD_CADDYFILE"
"$WEBFAKES/systemctl" reload caddy
echo "$T/lh/mesh.toml" > "$T/fake/keep-at-reload"
web --web "$SITE" --path "$new" --yes
a_rc 0 "changed"
a_grep "^path = \"$new\"" "$T/fake/at-reload" "the new path was set"
a_grep '^announce = false' "$T/fake/at-reload" "and held"
a_nogrep '^announce = false' "$T/lh/mesh.toml" "announced once checked"

# as the service user, where it can read the file (everything above is in
# directories of root's own, which it cannot)
both "Caddy's file is validated as Caddy's user"
who=$(mktemp /tmp/meshd-who.XXXXXX); chmod 666 "$who"
rm "$WORK/bin/caddy"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1" != validate ] || id -un >> %s\nexec %s "$@"\n' "$who" "$(PATH=$BASEPATH command -v caddy)" > "$WORK/bin/caddy"
chmod 755 "$WORK/bin/caddy"
chmod 755 "$WORK" "$WORK/bin" "$T" "$T/caddy"; chmod 644 "$MESHD_CADDYFILE"
web --web "$SITE" --yes
a_rc 0 "on"
[ "$(sort -u "$who")" = caddy ] && pass "every validation ran as caddy" || fail "not as caddy" "$(cat "$who")"
rm -f "$who" "$WORK/bin/caddy"; ln -s "$(PATH=$BASEPATH command -v caddy)" "$WORK/bin/caddy"

# the owner's kind of file, taken from a path (to run against a real one)
if [ -n "${MESHD_WEB_CADDYFILE:-}" ]; then
  web_test "the given Caddyfile: $MESHD_WEB_CADDYFILE"
  lighthouse
  SITE=$(sed -n 's/^\([^ {]*\) *{.*/\1/p' "$MESHD_WEB_CADDYFILE" | head -n 1)
  root=$(sed -n 's/^[[:space:]]*root \* *//p' "$MESHD_WEB_CADDYFILE" | head -n 1)
  case "$root" in /var/www/*) mkdir -p "$root"; echo site > "$root/index.html" ;; esac
  { printf '%s' "$GLOBAL"; cat "$MESHD_WEB_CADDYFILE"; } > "$MESHD_CADDYFILE"
  start_caddy; snapshot
  a_site
  web --web "$SITE" --yes
  a_rc 0 "on"
  a_site
  a_code 101 "$(upgrade_code "$(web_path)")" "the secret path upgrades"
  a_code 404 "$(code /nothing-here)" "another path is a 404"
  web --web off --yes
  a_same "$MESHD_CADDYFILE" "$T/Caddyfile.before" "off: as before"
fi

# Somebody saves the Caddyfile while this runs: the wizard waits in places, and
# what they wrote must still be there afterwards.
owners_line='# written by the owner meanwhile'
edit_on_reload() { printf 'printf "%%s\\n" "%s" >> "%s"\n' "$owners_line" "$MESHD_CADDYFILE" > "$T/fake/on-reload"; }

both "an edit while the wizard waits at its question is kept"
mkfifo "$T/answers"
exec 9<>"$T/answers"
env PATH="$FAKE_BIN_ALL:$BASEPATH" MESHD_TTY="$T/answers" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" --web "$SITE" >"$T/out" 2>&1 </dev/null &
asking=$!
i=0; until grep -q 'Continue?' "$T/out" || [ "$i" -gt 300 ]; do sleep 0.1; i=$((i + 1)); done
a_out "Continue?" "it asks"
printf '%s\n' "$owners_line" >> "$MESHD_CADDYFILE"
echo y >&9
RC=0; wait "$asking" || RC=$?
exec 9>&-
a_rc 1 "exit 1: it does not write over the edit"
a_grep "$owners_line" "$MESHD_CADDYFILE" "the owner's line is still there"
a_nogrep "reverse_proxy" "$MESHD_CADDYFILE" "and nothing was added"
a_out "was changed" "says why"

both "an edit before a rollback is kept"
edit_on_reload
echo 1 > "$T/fake/fail-reload"
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_grep "$owners_line" "$MESHD_CADDYFILE" "the owner's line is still there"
a_out "changed by somebody else" "says so"
a_noout "everything is as it was before" "and does not claim that all is as before"

both "a rollback while the owner is half way through an edit leaves the website running"
a_site
# during the checks the lighthouse dies, and the owner then saves a file that is not finished
# shellcheck disable=SC2016
printf 'kill -9 $(cat "%s")\n(sleep 1; printf "other.example.org {\\n\\troot * /var/www/other\\n" >> "%s") >/dev/null 2>&1 &\n' \
  "$T/fake/pid.meshd-lighthouse" "$MESHD_CADDYFILE" > "$T/fake/on-reload"
web --web "$SITE" --yes
a_rc 1 "exit 1"
a_grep "other.example.org {" "$MESHD_CADDYFILE" "the owner's edit is still there"
a_out "Caddy does not accept that file as it is now" "says so"
sleep 1
a_site

both "an edit during the later waits is kept: the old line stays for now"
web --web "$SITE" --yes
a_rc 0 "on"
"$REAL_MESHD" lighthouse web --new-path --dir "$T/lh" >/dev/null 2>&1
edit_on_reload
web --web "$SITE" --yes
a_rc 0 "the new path: exit 0"
a_grep "$owners_line" "$MESHD_CADDYFILE" "the owner's line is still there"
a_out "was changed meanwhile" "says so"
a_grep "reverse_proxy $(web_path) 127" "$MESHD_CADDYFILE" "the new path is in"

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
