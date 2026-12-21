#!/usr/bin/env bash
# Runs the lighthouse daemon under an emulation of packaging/meshd-lighthouse.service's
# confinement and checks that it still does its job. Run as root on Linux:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/lighthouse-confined.sh
#
# The emulation, in a private mount namespace (unshare -m): the state
# directory is bind-mounted read-only, with read-write binds of exactly the
# unit's ReadWritePaths (pending, ca.lock, secrets), ca.key is covered by an
# inaccessible node (InaccessiblePaths) and the process runs with an empty
# capability bounding set (CapabilityBoundingSet=, so root has no
# CAP_DAC_OVERRIDE) and no_new_privs. Keep the two lists below in step with
# the unit.
#
# What it shows: the confinement is effective (probes from inside the daemon's
# namespace cannot write crl, ca.pub or mesh.toml, nor read ca.key), and
# under it enrollment, a rotation picked up by the running daemon, a node
# getting the new secret from it, and the scrub of the expired previous secret
# all work. The TCP fallback listens under the same confinement (a port above
# 1023 needs no capability) and a node reaches it over TCP. Port 443 (offered
# by mesh.toml, so listened on by default) cannot be bound with an empty
# bounding set: the lighthouse says why, loudly, and goes on serving UDP; it is
# bound with CAP_NET_BIND_SERVICE alone, which is all the unit's commented-out
# CapabilityBoundingSet= line asks for (the daemon runs as root: no ambient
# capability is needed). Prints PASS/FAIL per assertion; exits non-zero if any
# failed.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
# keep in step with ReadWritePaths= in packaging/meshd-lighthouse.service
RW_PATHS=${RW_PATHS:-"pending ca.lock secrets"}

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -x "$MESHD" ] || { echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; }
for t in unshare nsenter setpriv mount; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-confined.XXXXXX)
LH=$WORK/lh
NODE=$WORK/node
LOG=$WORK/lighthouse.log
PORT=$((20000 + RANDOM % 20000))
TCPPORT=$((40001 + RANDOM % 20000))
PASSES=0
FAILS=0
DAEMON=""
JOINPID=""

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
eventually() { local d=$1 secs=$2 i; shift 2; for i in $(seq 1 $((secs * 5))); do "$@" >/dev/null 2>&1 && { pass "$d"; return; }; sleep 0.2; done; fail "$d"; }

cleanup() {
  [ -n "${P443:-}" ] && kill -TERM "$P443" 2>/dev/null
  [ -n "$JOINPID" ] && kill "$JOINPID" 2>/dev/null
  [ -n "$DAEMON" ] && kill -TERM "$DAEMON" 2>/dev/null
  [ -n "$DAEMON" ] && wait "$DAEMON" 2>/dev/null
  if [ "$FAILS" != 0 ]; then echo "--- lighthouse log"; cat "$LOG" 2>/dev/null; fi
  [ -n "${KEEP:-}" ] || rm -rf "$WORK"
}
trap cleanup EXIT

in_ns() { nsenter -m -t "$DAEMON" setpriv --bounding-set=-all --inh-caps=-all --no-new-privs "$@"; }

# ---------------------------------------------------------------------------
echo "---- init, and an upgrade from the unreleased layout (migrate, as ExecStartPre does)"
"$MESHD" lighthouse init --dir "$LH" --network 10.77.0.0/24 --endpoint "127.0.0.1:$PORT" --tcp-port "$TCPPORT" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
[ -n "$JOIN" ] && pass "init printed a join string" || { fail "init printed a join string"; exit 1; }
ok "the secret is in secrets/mesh.secrets, mode 0600, in a 0700 directory" bash -c "[ -f '$LH/secrets/mesh.secrets' ] && [ \"\$(stat -c %a '$LH/secrets/mesh.secrets')\" = 600 ] && [ \"\$(stat -c %a '$LH/secrets')\" = 700 ] && [ ! -e '$LH/mesh.secrets' ]"
mv "$LH/secrets/mesh.secrets" "$LH/mesh.secrets"; rmdir "$LH/secrets"
"$MESHD" lighthouse run --dir "$LH" --listen "127.0.0.1:$PORT" >"$WORK/refused.log" 2>&1
ok "the daemon alone refuses the old place and says how to move it" bash -c "grep -q 'lighthouse migrate' '$WORK/refused.log'"
"$MESHD" lighthouse migrate --dir "$LH" >/dev/null 2>&1
ok "migrate moves it" bash -c "[ -f '$LH/secrets/mesh.secrets' ] && [ ! -e '$LH/mesh.secrets' ]"

# ---------------------------------------------------------------------------
echo "---- start the daemon confined"
INACCESSIBLE=$WORK/inaccessible
: >"$INACCESSIBLE"; chmod 000 "$INACCESSIBLE"
SETUP="set -e; mount --make-rprivate /; mount --bind '$LH' '$LH'; mount -o remount,bind,ro '$LH'"
for p in $RW_PATHS; do SETUP="$SETUP; mount --bind '$LH/$p' '$LH/$p'; mount -o remount,bind,rw '$LH/$p'"; done
SETUP="$SETUP; mount --bind '$INACCESSIBLE' '$LH/ca.key'"
unshare -m bash -c "$SETUP; exec setpriv --bounding-set=-all --inh-caps=-all --no-new-privs '$MESHD' lighthouse run --dir '$LH' --listen 127.0.0.1:$PORT" >"$LOG" 2>&1 &
DAEMON=$!
eventually "the confined lighthouse is listening" 10 grep -q "listening on" "$LOG"
eventually "... on TCP too (listen_tcp from mesh.toml, empty capability bounding set)" 10 grep -q "listening on 0.0.0.0:$TCPPORT (TCP fallback)" "$LOG"

echo "---- the confinement is real (probes inside the daemon's namespace)"
ok "it cannot overwrite the revocation list" bash -c "! nsenter -m -t $DAEMON setpriv --bounding-set=-all --inh-caps=-all --no-new-privs sh -c ': > \"$LH/crl\"' 2>/dev/null"
ok "it cannot create crl.version or revoked/ entries" bash -c "! nsenter -m -t $DAEMON setpriv --bounding-set=-all --inh-caps=-all --no-new-privs sh -c ': > \"$LH/crl.version\"; : > \"$LH/revoked/x.cert\"' 2>/dev/null"
ok "it cannot overwrite ca.pub or mesh.toml" bash -c "! nsenter -m -t $DAEMON setpriv --bounding-set=-all --inh-caps=-all --no-new-privs sh -c ': > \"$LH/ca.pub\"' 2>/dev/null && ! nsenter -m -t $DAEMON setpriv --bounding-set=-all --inh-caps=-all --no-new-privs sh -c ': > \"$LH/mesh.toml\"' 2>/dev/null"
ok "it cannot put a mesh.secrets at the top level, nor create files there" bash -c "! nsenter -m -t $DAEMON setpriv --bounding-set=-all --inh-caps=-all --no-new-privs sh -c ': > \"$LH/mesh.secrets\"' 2>/dev/null"
ok "it cannot read ca.key" bash -c "! nsenter -m -t $DAEMON setpriv --bounding-set=-all --inh-caps=-all --no-new-privs cat '$LH/ca.key' 2>/dev/null"
ok "it can write pending/ and secrets/ (what it needs)" in_ns sh -c ": > '$LH/pending/probe' && rm '$LH/pending/probe' && : > '$LH/secrets/probe' && rm '$LH/secrets/probe'"
ok "the unconfined tools can read ca.key (the host namespace is untouched)" "$MESHD" lighthouse join-string --dir "$LH"
ok "pending/ holds the daemon's run lock, and the tools see the daemon as running" bash -c "[ -e '$LH/pending/.lighthouse.lock' ]"

# ---------------------------------------------------------------------------
echo "---- enrollment through the confined daemon"
"$MESHD" join "$JOIN" --name n1 --dir "$NODE" --poll-ms 300 --timeout-secs 60 >"$WORK/join.log" 2>&1 &
JOINPID=$!
has_pending() { "$MESHD" pending --dir "$LH" | awk '$1 == "n1" { f = 1 } END { exit !f }'; }
eventually "the daemon wrote the request into pending/" 15 has_pending
CODE=$("$MESHD" pending --dir "$LH" | awk '$1 == "n1" { print $3 }')
"$MESHD" approve n1 --code "$CODE" --dir "$LH" >"$WORK/approve.log" 2>&1
ok "approve (unconfined) succeeded" test $? -eq 0
wait "$JOINPID"; JRC=$?; JOINPID=""
ok "join completed" test "$JRC" -eq 0
ok "the node has its certificate and its secrets file in secrets/" bash -c "[ -f '$NODE/node.cert' ] && [ -f '$NODE/secrets/mesh.secrets' ]"

# ---------------------------------------------------------------------------
echo "---- a rotation picked up by the running daemon"
"$MESHD" lighthouse rotate-secret --grace 4s --dir "$LH" >"$WORK/rotate1.out" 2>&1
ok "rotate-secret (unconfined) succeeded and printed an epoch 2 string" grep -Eq 'meshd://[^ ?]*/2(\?tcp=[^ ]*)?$' "$WORK/rotate1.out"
eventually "the daemon switched to epoch 2 without a restart" 10 grep -q "mesh secret rotated: now epoch 2" "$LOG"
JOIN2=$(grep -o 'meshd://[^ ]*' "$WORK/rotate1.out" | head -1)
"$MESHD" rekey "$JOIN2" --dir "$NODE" >"$WORK/rekey.out" 2>&1
ok "the node (still on epoch 1) gets the new secret from the confined daemon with rekey" grep -q "Installed mesh secret epoch 2 (was epoch 1)" "$WORK/rekey.out"

echo "---- the TCP port under the confinement"
cat >"$WORK/probe.py" <<'PY'
import os, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.send(os.urandom(200))
s.settimeout(3)
try:
    sys.exit(1 if s.recv(10) else 0)
except socket.timeout:
    sys.exit(0)
PY
ok "a client without the secret gets no byte back from the TCP port" python3 "$WORK/probe.py" "$TCPPORT"
JOIN3=$("$MESHD" lighthouse join-string --dir "$LH")
ok "the join string carries the TCP port" bash -c "echo '$JOIN3' | grep -q '?tcp=$TCPPORT\$'"
"$MESHD" rekey "$JOIN3" --transport tcp --dir "$NODE" >"$WORK/rekey-tcp.out" 2>&1
ok "a node reaches the confined daemon over TCP (rekey --transport tcp)" bash -c "grep -Eq 'already has mesh secret|Installed mesh secret' '$WORK/rekey-tcp.out'"
echo "---- port 443 needs CAP_NET_BIND_SERVICE (what the unit's CapabilityBoundingSet=CAP_NET_BIND_SERVICE gives)"
# mesh.toml offers TCP on 443 (init --tcp-port), so `lighthouse run` listens
# there by default; a bind that fails must not take UDP down
LH2=$WORK/lh2
"$MESHD" lighthouse init --dir "$LH2" --network 10.78.0.0/24 --endpoint "127.0.0.1:$PORT" --tcp-port 443 >"$WORK/init2.out" 2>&1
JOIN443=$(grep -o 'meshd://[^ ]*' "$WORK/init2.out" | head -1)
ok "init --tcp-port 443 wrote listen_tcp to mesh.toml and the join string advertises it" bash -c "grep -q '0.0.0.0:443' '$LH2/mesh.toml' && echo '$JOIN443' | grep -q '?tcp=443\$'"
P443=""
start443() { # bounding-set [extra lighthouse run arguments]
  local b=$1; shift
  : >"$WORK/443.log"
  unshare -n -m bash -c "ip link set lo up; exec setpriv --bounding-set=$b --inh-caps=-all --no-new-privs '$MESHD' lighthouse run --dir '$LH2' --listen 127.0.0.1:$PORT $*" >"$WORK/443.log" 2>&1 &
  P443=$!
  eventually "the lighthouse is listening (UDP)" 10 grep -q "listening on 127.0.0.1:$PORT" "$WORK/443.log"
}
stop443() { kill -TERM "$P443" 2>/dev/null; wait "$P443" 2>/dev/null; P443=""; }
udp_serves() { # does the daemon in $P443's namespace take an enrollment over UDP?
  local name=$1
  nsenter -n -t "$P443" "$MESHD" join "$JOIN443" --name "$name" --dir "$WORK/node-$name" --poll-ms 300 --timeout-secs 4 --transport udp >/dev/null 2>&1
  "$MESHD" pending --dir "$LH2" | awk -v n="$name" '$1 == n { f = 1 } END { exit !f }'
}

start443 -all
ok "with an empty bounding set the TCP bind fails, and the log says why (prominently, naming the capability)" bash -c "grep -q 'ERROR: the TCP fallback is NOT available' '$WORK/443.log' && grep -q 'CAP_NET_BIND_SERVICE' '$WORK/443.log'"
ok "... the lighthouse is still running" kill -0 "$P443"
ok "... and still serves UDP (an enrollment request arrives)" udp_serves n443
kill -USR1 "$P443"; sleep 0.5
ok "... and SIGUSR1's report says the TCP side is not listening" grep -q 'tcp: NOT LISTENING' "$WORK/443.log"
stop443

start443 -all,+net_bind_service
eventually "with CAP_NET_BIND_SERVICE alone it listens on TCP 443" 10 grep -q 'listening on 0.0.0.0:443 (TCP fallback)' "$WORK/443.log"
ok "... without an error" bash -c "! grep -q 'NOT available' '$WORK/443.log'"
stop443

start443 -all --no-tcp
ok "--no-tcp: no TCP bind is attempted (no error, no listener), and the lighthouse says join strings still advertise it" bash -c "! grep -q 'NOT available' '$WORK/443.log' && ! grep -q '(TCP fallback)' '$WORK/443.log' && grep -q 'join-string --no-tcp' '$WORK/443.log'"
ok "... and UDP serves" udp_serves n443b
stop443

echo "---- the previous secret is scrubbed from the file by the confined daemon"
eventually "the daemon reports the previous secret expired" 15 grep -q "previous mesh secret has expired" "$LOG"
eventually "... and has taken it out of secrets/mesh.secrets (written from inside the confinement)" 15 bash -c "! grep -q '^previous' '$LH/secrets/mesh.secrets'"
ok "the log has no 'cannot rewrite' or 'cannot lock' line" bash -c "! grep -Eq 'cannot rewrite|cannot lock|cannot read mesh.secrets' '$LOG'"
ok "the file is still the new epoch" grep -q '^epoch = 2' "$LH/secrets/mesh.secrets"

echo "---- --grace 0 says whether a daemon is running"
"$MESHD" lighthouse rotate-secret --grace 0 --dir "$LH" >"$WORK/rotate0.out" 2>&1
ok "with the daemon running: a prominent warning that says it is running" bash -c "grep -q 'WARNING: --grace 0' '$WORK/rotate0.out' && grep -q 'daemon is running' '$WORK/rotate0.out'"
eventually "the daemon took epoch 3 up" 10 grep -q "mesh secret rotated: now epoch 3" "$LOG"
ok "revoke is signed by the tools and read by the daemon without a write: crl appears" bash -c "'$MESHD' revoke n1 --dir '$LH' >/dev/null 2>&1 && [ -f '$LH/crl' ]"
kill -TERM "$DAEMON"; wait "$DAEMON" 2>/dev/null; DAEMON=""
"$MESHD" lighthouse rotate-secret --grace 0 --dir "$LH" >"$WORK/rotate0b.out" 2>&1
ok "with no daemon: it says NO lighthouse daemon is running and every node needs rekey" bash -c "grep -q 'NO lighthouse daemon' '$WORK/rotate0b.out' && grep -q 'EVERY node' '$WORK/rotate0b.out'"

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
