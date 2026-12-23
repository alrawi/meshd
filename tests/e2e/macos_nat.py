"""macOS: send a DNS query with a mesh source address into the kernel through
a utun of our own, and wait for the answer to come back out of it.

    sudo python3 macos_nat.py <mesh source address> <dns server>

It gets an answer only if the machine forwards the packet and NATs it (meshd's
`nat on <egress> from <mesh net>` rule). Exit status 0: answered.
"""

import os
import select
import socket
import struct
import subprocess
import sys


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def main(src, dst):
    # PF_SYSTEM, SYSPROTO_CONTROL; connecting makes the next free utunN
    tun = socket.socket(32, socket.SOCK_DGRAM, 2)
    tun.connect("com.apple.net.utun_control")
    name = tun.getsockopt(2, 2, 32).split(b"\0")[0].decode()
    subprocess.run(["ifconfig", name, "inet", "10.66.66.1", "10.66.66.2", "up"], check=True)
    # answers for the mesh address come back here, not into meshd's utun
    subprocess.run(["route", "-n", "add", "-host", src, "-interface", name], check=True)
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 40000, 53, 8 + len(query), 0) + query
    addrs = socket.inet_aton(src) + socket.inet_aton(dst)
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
    head = head[:10] + struct.pack("!H", checksum(head + addrs))
    packet = struct.pack("!I", socket.AF_INET) + head + addrs + udp
    for _ in range(5):
        tun.send(packet)
        while select.select([tun], [], [], 2)[0]:
            got = tun.recv(2048)[4:]
            if (
                len(got) > 28
                and got[0] >> 4 == 4
                and got[9] == 17
                and got[12:16] == socket.inet_aton(dst)
                and got[16:20] == socket.inet_aton(src)
            ):
                print(f"answer of {len(got)} bytes from {dst} on {name}")
                return 0
    print(f"no answer from {dst} on {name}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
