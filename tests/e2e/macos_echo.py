"""A control for the macOS tests: does a datagram from a socket bound to the
uplink (IP_BOUND_IF, as meshd's is) reach this address of the machine, and
does the answer come back?

    python3 macos_echo.py <interface> <address>
"""

import socket
import sys

iface, address = sys.argv[1], sys.argv[2]
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((address, 0))
server.settimeout(2)
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.settimeout(2)
if sys.platform == "darwin":
    client.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(iface))
client.sendto(b"x", (address, server.getsockname()[1]))
data, source = server.recvfrom(9)
server.sendto(data, source)
client.recvfrom(9)
print(f"{address}: there and back, seen from {source[0]}")
