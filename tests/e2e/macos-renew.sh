#!/usr/bin/env bash
# Certificate renewal with `meshd up` on macOS (Linux: renew.sh). Run as root:
#
#     cargo build && cargo build --example player && sudo tests/e2e/macos-renew.sh
#
# Needs faketime (brew install libfaketime). The lighthouse is set up 3600 days
# ago and this computer approved 720 days ago, so that the lighthouse's
# certificate has 50 days left and the computer's 10. `meshd up` connects,
# `meshd lighthouse renew` is run as the timer would, and the traffic goes on.

set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PORT=${PORT:-41850}
DEADLINE=${DEADLINE:-200} # (15 s when all is well; the CI step has 5 min with brew)
# shellcheck source=tests/e2e/macos-lib.sh
. "$HERE/macos-lib.sh"

if ! command -v faketime >/dev/null; then fail "no faketime here: renewal cannot be checked"; finish; fi

init_mesh "" faketime -f -3600d
start_lighthouse
APPROVE_AS="faketime -f -720d" enroll mac
enroll peer
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/nodes/mac/config.toml"
PEER=$(mesh_ip peer)
CERT="$WORK/nodes/mac/node.cert"
listed() { "$MESHD" list --dir "$WORK/lh" | awk '$1 == "mac"'; }
ok "this computer has 10 days left" bash -c "'$MESHD' list --dir '$WORK/lh' | grep -q 'NOT been renewed'"
before=$(listed)
cp "$CERT" "$WORK/node.cert.old"
start_player peer

info "the computer connects; the daily run renews"
start_up
eventually "a peer is reached" 30 ping1 "$PEER"
eventually "the lighthouse noted this computer as due" 30 test -f "$WORK/lh/pending/mac.renew"
"$MESHD" lighthouse renew --dir "$WORK/lh" >"$WORK/renew.log" 2>&1 || fail "lighthouse renew failed"
ok "the computer's certificate is renewed" grep -q '^mac: renewed' "$WORK/renew.log"
ok "and the lighthouse's own" grep -q '^lighthouse: renewed' "$WORK/renew.log"
ok "listed with a new serial and end" test "$(listed)" != "$before"
eventually "the lighthouse daemon took up its new certificate" 90 grep -q 'its certificate has been renewed' "$WORK/lighthouse.log"
eventually "the peer is still reached with the old certificate" 20 ping1 "$PEER"

# (a running computer asks by itself, 10 minutes after its start and then daily;
# tests/renew.rs covers that with a short timing)
info "join again: the renewed certificate, with no approval"
stop_up
ok "join" "$MESHD" join "$JOIN" --name mac --dir "$WORK/nodes/mac" --poll-ms 300 --timeout-secs 30
ok "the new certificate is stored" bash -c "! cmp -s '$CERT' '$WORK/node.cert.old'"
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/nodes/mac/config.toml"
start_up
eventually "status says it renews by itself" 30 status_has '^certificate: valid until .*renews by itself'
eventually "the peer is reached with the new one" 30 ping1 "$PEER"
stop_up
finish
