#!/usr/bin/env bash
# Temporary: what takes the default route away after a change of network and back.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$HERE/macos-lib.sh"
mkdir -p "$WORK/bin"
for tool in route ifconfig; do
  cat >"$WORK/bin/$tool" <<SH
#!/bin/sh
echo "\$(date +%T) pid \$\$ parent \$(ps -o comm= -p \$PPID | tr -d '\n') : $tool \$*" >>"$WORK/calls"
exec $(command -v $tool) "\$@"
SH
  chmod +x "$WORK/bin/$tool"
done
export PATH="$WORK/bin:$PATH"
init_mesh
start_lighthouse
enroll mac
enroll peer
sed -i.bak "s|^runtime_dir = .*|runtime_dir = \"$WORK/run\"|" "$WORK/nodes/mac/config.toml"
PEER=$(mesh_ip peer)
start_player peer

def() { /sbin/route -n get default 2>&1 | awk '/gateway:/ {g=$2} /interface:/ {i=$2} /not in table/ {g="NONE"} END {print g, i}'; }
step() { echo "== $(date +%T) $1; default: $(def)"; }
watch() { # seconds: say every change of the default
  local last="" now end=$((SECONDS + $1))
  while ((SECONDS < end)); do
    now=$(def); [ "$now" = "$last" ] || { step "seen"; last=$now; }
    sleep 0.2
  done
}
run() { # name with-meshd seconds-on-the-other-network
  echo; echo "################ $1"
  : >"$WORK/calls"
  /sbin/route -n monitor 2>&1 | python3 -I -u -c 'import sys,time
for l in sys.stdin: print(time.strftime("%T"), l, end="", flush=True)' >"$WORK/mon" &
  local mon=$!
  step "start"
  if [ "$2" = yes ]; then start_up; eventually "meshd is up" 20 lighthouse_up; step "meshd up"; fi
  other_network; step "on the other network"
  watch "$3"; step "before going back"
  first_network; step "first_network done"
  watch 10
  if [ "$2" = yes ]; then stop_up; step "meshd stopped"; watch 10; fi
  vpn_up; step "second tunnel up"; watch 5; vpn_down; step "second tunnel down"; watch 3
  pkill -f "route -n monitor"; wait "$mon" 2>/dev/null
  echo "-- calls of route (not get) and ifconfig"; grep -v -e ' route -n get' -e 'ifconfig -l' -e ' inet$' "$WORK/calls"
  echo "-- route monitor: messages about the default route"
  python3 -I - "$WORK/mon" <<'PY'
import re, sys
blocks, cur = [], []
for line in open(sys.argv[1]):
    if re.match(r"\S+ got message", line):
        blocks.append(cur); cur = []
    cur.append(line.rstrip())
blocks.append(cur)
for b in blocks:
    t = "\n".join(b)
    # a route message whose destination is 0.0.0.0 / default, and interfaces going
    m = re.search(r"sockaddrs: <[^>]*DST[^>]*>\n\S+ (.*)", t)
    if ("RTM_DELETE" in t or "RTM_ADD" in t or "RTM_CHANGE" in t) and m and m.group(1).split()[0] in ("default", "0.0.0.0"):
        print(t)
    elif "RTM_IFANNOUNCE" in t:
        print(t.split("\n")[0], " ".join(t.split("\n")[1:2]))
PY
  echo "-- long-lived processes"; ps -axo pid,comm | grep -E 'configd|mDNS|meshd|IPMonitor'
  restore_default; step "restored"
  sleep 3
}
run "A: no meshd, 1 s on the other network" no 1
run "B: no meshd, 60 s on the other network" no 60
run "C: meshd up, 60 s on the other network" yes 60
run "D: meshd up, 1 s on the other network" yes 1
finish
