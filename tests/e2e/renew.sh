#!/usr/bin/env bash
# End-to-end test of certificate renewal with network namespaces. Run as root:
#
#     cargo build && sudo -E env "PATH=$PATH" tests/e2e/renew.sh
#
# Needs: iproute2, ping and faketime. The lighthouse is set up 3600 days ago and
# the computer approved 720 days ago, so that the lighthouse's certificate has
# 50 days left and the computer's 10. The computer connects, `meshd lighthouse renew` is run as the timer would,
# and both certificates are replaced without a restart.
#
#   A ---- veth ---- lighthouse, and a second computer B beside it
#
# KEEP=1 keeps the working directory (state and logs).
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
P=mn                       # namespace name prefix
LH_IP=198.51.100.1

if [ "$(id -u)" != 0 ]; then echo "run as root" >&2; exit 2; fi
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
for t in ip ping faketime; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/meshd-renew.XXXXXX)
PIDS=()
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
  local rc=$? pid ns f
  trap '' INT TERM HUP; trap - EXIT
  for pid in "${PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  sleep 1
  for pid in "${PIDS[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  for ns in lh a; do ip netns del "$P-$ns" 2>/dev/null; rm -rf "/etc/netns/$P-$ns"; done
  if [ "$FAILS" != 0 ]; then
    for f in "$WORK"/*.log "$WORK"/run/status; do [ -f "$f" ] && { echo "----- $f"; tail -n 40 "$f"; }; done
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

for ns in lh a; do
  ip netns del "$P-$ns" 2>/dev/null
  ip netns add "$P-$ns" || { echo "cannot create namespaces (need root and iproute2)" >&2; exit 2; }
  ip -n "$P-$ns" link set lo up
  # (meshd writes the .mesh names into /etc/hosts: each namespace has its own)
  mkdir -p "/etc/netns/$P-$ns" && cp /etc/hosts "/etc/netns/$P-$ns/hosts"
done
ip link add a-lh type veth peer name lh-a || exit 2
ip link set a-lh netns "$P-a"
ip link set lh-a netns "$P-lh"
ip -n "$P-a" addr add 198.51.100.2/30 dev a-lh
ip -n "$P-a" link set a-lh up
ip -n "$P-lh" addr add "$LH_IP/30" dev lh-a
ip -n "$P-lh" link set lh-a up

LH=$WORK/lh
NODE=$WORK/node
ago() { local d=$1; shift; faketime -f "-${d}d" "$@"; }

info "a lighthouse set up 3600 days ago, a computer approved 720 days ago"
ago 3600 "$MESHD" lighthouse init --dir "$LH" --network 10.77.0.0/24 --endpoint "$LH_IP:51820" >"$WORK/init.out" 2>&1
JOIN=$(grep -o 'meshd://[^ ]*' "$WORK/init.out" | head -1)
[ -n "$JOIN" ] || { cat "$WORK/init.out"; fail "lighthouse init"; exit 1; }
ip netns exec "$P-lh" "$MESHD" lighthouse run --dir "$LH" --listen "$LH_IP:51820" >"$WORK/lighthouse.log" 2>&1 &
PIDS+=($!)
ip netns exec "$P-a" "$MESHD" join "$JOIN" --name a --dir "$NODE" --poll-ms 500 >"$WORK/join.log" 2>&1 &
PIDS+=($!)
code() { "$MESHD" pending --dir "$LH" | awk '$1 == "a" { print $3 }'; }
has_pending() { [ -n "$(code)" ]; }
eventually "the request is pending" 20 has_pending
ok "approved (720 days ago)" ago 720 "$MESHD" approve a --code "$(code)" --dir "$LH"
eventually "the computer has its certificate" 20 test -f "$NODE/node.cert"
listed() { "$MESHD" list --dir "$LH" | awk '$1 == "a"'; }
ok "it has 10 days left and says it was not renewed" bash -c "'$MESHD' list --dir '$LH' | grep -q 'NOT been renewed'"
before=$(listed)
cp "$NODE/node.cert" "$WORK/node.cert.old"
cp "$LH/lighthouse.cert" "$WORK/lighthouse.cert.old"
# b was approved today: nothing of it is due
ip netns exec "$P-lh" "$MESHD" join "$JOIN" --name b --dir "$WORK/b" --poll-ms 500 >"$WORK/join-b.log" 2>&1 &
PIDS+=($!)
codeb() { "$MESHD" pending --dir "$LH" | awk '$1 == "b" { print $3 }'; }
has_b() { [ -n "$(codeb)" ]; }
eventually "the second computer's request is pending" 20 has_b
ok "approved" "$MESHD" approve b --code "$(codeb)" --dir "$LH"
eventually "it has its certificate" 20 test -f "$WORK/b/node.cert"
sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run-b\"|" "$WORK/b/config.toml"
grep -q '^runtime_dir' "$WORK/b/config.toml" || printf 'runtime_dir = "%s"\n' "$WORK/run-b" >>"$WORK/b/config.toml"
mkdir -p "$WORK/run" "$WORK/run-b"
ip netns exec "$P-lh" "$MESHD" up --dir "$WORK/b" >"$WORK/b.log" 2>&1 &
PIDS+=($!)
sed -i "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$NODE/config.toml"
grep -q '^runtime_dir' "$NODE/config.toml" || printf 'runtime_dir = "%s"\n' "$WORK/run" >>"$NODE/config.toml"

info "the computer connects; the daily run renews"
ip netns exec "$P-a" "$MESHD" up --dir "$NODE" >"$WORK/node.log" 2>&1 &
NODE_PID=$!
PIDS+=("$NODE_PID")
ping_b() { nsx a ping -c1 -W2 10.77.0.3; }
eventually "a reaches b" 30 ping_b
eventually "the lighthouse noted it as due" 30 test -f "$LH/pending/a.renew"
ok "the dry run changes nothing" bash -c "'$MESHD' lighthouse renew --dir '$LH' --dry-run | grep -q '^a: would be renewed' && cmp -s '$NODE/node.cert' '$WORK/node.cert.old' && test -f '$LH/pending/a.renew'"
"$MESHD" lighthouse renew --dir "$LH" >"$WORK/renew.log" 2>&1 || fail "lighthouse renew failed"
ok "the computer's certificate is renewed" grep -q '^a: renewed' "$WORK/renew.log"
ok "and the lighthouse's own" grep -q '^lighthouse: renewed' "$WORK/renew.log"
ok "the old one is kept under superseded/" bash -c "ls '$LH'/superseded/a.*.cert"
ok "listed with a new serial and end" bash -c "[ \"\$('$MESHD' list --dir '$LH' | awk '\$1 == \"a\"')\" != '$before' ]"

eventually "the daemon took up its own new certificate" 90 grep -q 'its certificate has been renewed' "$WORK/lighthouse.log"
eventually "ping still works with the old certificate" 20 ping_b

# (a running computer asks by itself, 10 minutes after its start and then daily;
# tests/renew.rs covers that with a short timing)
info "join again: the renewed certificate, with no approval"
kill "$NODE_PID"
wait "$NODE_PID" 2>/dev/null || true
ok "join" ip netns exec "$P-a" timeout 30 "$MESHD" join "$JOIN" --name a --dir "$NODE" --poll-ms 500
ok "the new certificate is stored" bash -c "! cmp -s '$NODE/node.cert' '$WORK/node.cert.old'"
ip netns exec "$P-a" "$MESHD" up --dir "$NODE" >"$WORK/node.log" 2>&1 &
NODE_PID=$!
PIDS+=("$NODE_PID")
renewed_status() { grep -q '^certificate: valid until .*renews by itself' "$WORK/run/status"; }
eventually "meshd status says it renews by itself" 30 renewed_status
eventually "ping works with the new one" 30 ping_b

info "revoke covers both certificates of the name"
ok "revoked" "$MESHD" revoke a --dir "$LH"
ping_fails() { ! nsx a ping -c1 -W2 10.77.0.3; }
eventually "the computer is cut off" 30 ping_fails

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
