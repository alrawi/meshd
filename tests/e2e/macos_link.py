# Does a packet that comes in on another interface reach a socket bound to
# ADDRESS? A frame is written into one end of a feth pair (by BPF), so that it
# arrives on the other, addressed to that end's MAC address and to ADDRESS,
# from SOURCE. Prints "reached" or "not reached".
#
#   macos_link.py SEND_IF DST_MAC SRC_MAC ADDRESS SOURCE
import fcntl
import os
import socket
import struct
import sys

BIOCSETIF = 0x8020426C
BIOCSHDRCMPLT = 0x80044275
PORT = 5141


def checksum(data):
    data += b"\0" * (len(data) % 2)
    n = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while n >> 16:
        n = (n >> 16) + (n & 0xFFFF)
    return ~n & 0xFFFF


def mac(text):
    return bytes(int(part, 16) for part in text.split(":"))


def packet(src, dst, data):
    v6 = ":" in dst
    family = socket.AF_INET6 if v6 else socket.AF_INET
    s, d = socket.inet_pton(family, src), socket.inet_pton(family, dst)
    udp = struct.pack("!4H", 40000, PORT, 8 + len(data), 0) + data
    if v6:
        pseudo = s + d + struct.pack("!I3xB", len(udp), 17)
        udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
        return 0x86DD, struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + s + d + udp
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + s + d
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return 0x0800, ip + udp


def open_bpf(interface):
    for n in range(256):
        try:
            fd = os.open("/dev/bpf%d" % n, os.O_RDWR)
        except OSError:
            continue
        fcntl.ioctl(fd, BIOCSETIF, struct.pack("16s16x", interface.encode()))
        fcntl.ioctl(fd, BIOCSHDRCMPLT, struct.pack("I", 1))
        return fd
    raise SystemExit("no free /dev/bpf")


def main(interface, dst_mac, src_mac, address, source):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    listener = socket.socket(family, socket.SOCK_DGRAM)
    listener.bind((address, PORT))
    listener.settimeout(1)
    ethertype, ip = packet(source, address, b"over the link")
    frame = mac(dst_mac) + mac(src_mac) + struct.pack("!H", ethertype) + ip
    bpf = open_bpf(interface)
    for _ in range(3):
        os.write(bpf, frame)
        try:
            listener.recv(100)
        except socket.timeout:
            continue
        print("reached")
        return
    print("not reached")


if __name__ == "__main__":
    main(*sys.argv[1:])
