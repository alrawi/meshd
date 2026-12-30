"""macOS: a second tunnel, as another VPN has one. Prints the name of the
utun, then drops whatever is routed into it, until killed.
"""

import socket
import subprocess
import sys

# PF_SYSTEM, SYSPROTO_CONTROL; connecting makes the next free utunN
tun = socket.socket(32, socket.SOCK_DGRAM, 2)
tun.connect("com.apple.net.utun_control")
name = tun.getsockopt(2, 2, 32).split(b"\0")[0].decode()
subprocess.run(["ifconfig", name, "inet", "10.66.66.1", "10.66.66.2", "up"], check=True)
print(name, flush=True)
while True:
    if not tun.recv(65536):
        sys.exit(0)
