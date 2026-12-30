#!/usr/bin/env bash
# Temporary: what does this runner's macOS do?
set -x
DIF=$(route -n get default | awk '/interface:/ { print $2 }')
GW=$(route -n get default | awk '/gateway:/ { print $2 }')
IP=$(ipconfig getifaddr "$DIF")
sw_vers
echo "if=$DIF gw=$GW ip=$IP"
ifconfig "$DIF" alias 198.18.77.1 255.255.255.255
ifconfig feth7 create; ifconfig feth8 create; ifconfig feth7 peer feth8
ifconfig feth7 inet 10.200.0.1/24 up; ifconfig feth8 up
cat >/tmp/bound.py <<'PY'
import socket, sys
iface, dst = sys.argv[1], sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("0.0.0.0", 0)); srv.settimeout(2)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(2)
c.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(iface))  # IP_BOUND_IF
try:
    c.sendto(b"x", (dst, srv.getsockname()[1]))
    d, f = srv.recvfrom(9); print(iface, dst, "arrived from", f)
    srv.sendto(b"y", f); c.recvfrom(9); print(iface, dst, "answer came back")
except OSError as e:
    print(iface, dst, "FAILED", e)
PY
for d in "$IP" 198.18.77.1; do python3 -I /tmp/bound.py "$DIF" "$d"; python3 -I /tmp/bound.py feth7 "$d"; done
# with the default route on feth7, as after a change of network
route -n delete default; route -n add default 10.200.0.2
for d in "$IP" 198.18.77.1; do python3 -I /tmp/bound.py feth7 "$d"; done
route -n add -ifscope feth7 -net default 10.200.0.2
for d in "$IP" 198.18.77.1; do python3 -I /tmp/bound.py feth7 "$d"; done
route -n delete -ifscope feth7 -net default
route -n delete default; route -n add default "$GW"
ifconfig feth7 destroy; ifconfig feth8 destroy
# loss with dummynet
cat >/tmp/loss.py <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("198.18.77.1", 45555)); s.settimeout(1)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(200):
    c.sendto(b"x" * 100, ("198.18.77.1", 45555)); time.sleep(0.002)
n = 0
try:
    while True: s.recv(200); n += 1
except OSError: pass
print("received", n, "of 200")
PY
python3 -I /tmp/loss.py
pfctl -sa 2>/dev/null | grep -i -e dummynet -e skip
dnctl pipe 1 config plr 0.2
printf 'dummynet in quick proto udp from any to any port 45555 pipe 1\n' | pfctl -a com.apple/meshd-test -f -
pfctl -E
pfctl -a com.apple/meshd-test -s dummynet
python3 -I /tmp/loss.py
pfctl -a com.apple/meshd-test -F all
# a block, for the TCP fallback
printf 'block drop quick proto udp from any to any port 45555\n' | pfctl -a com.apple/meshd-test -f -
python3 -I /tmp/loss.py
pfctl -a com.apple/meshd-test -F all
dnctl -q flush
ifconfig "$DIF" -alias 198.18.77.1
# libfaketime, for the renewal test
sudo -u "${SUDO_USER:-runner}" HOMEBREW_NO_AUTO_UPDATE=1 brew install libfaketime 2>&1 | tail -3
ls "$(sudo -u "${SUDO_USER:-runner}" brew --prefix libfaketime)/lib/faketime/"
which faketime; faketime -f '-3600d' "$(dirname "$0")/../../target/debug/meshd" lighthouse init --dir /tmp/ft --network 10.77.0.0/24 --endpoint 198.18.77.1:1 2>&1 | head -5
"$(dirname "$0")/../../target/debug/meshd" list --dir /tmp/ft
ls -l /tmp/ft; rm -rf /tmp/ft
