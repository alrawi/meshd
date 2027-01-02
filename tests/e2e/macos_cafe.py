# The other computers of a local network, played on one end of a feth pair:
# for each ADDRESS it answers ARP and ping, by BPF (the system has no address
# there), and writes "echo ADDRESS" for every ping it answers.
#
#   macos_cafe.py INTERFACE MAC ADDRESS...
import fcntl
import os
import socket
import struct
import sys

# (python3 -I looks for no module beside the script: ours is there)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from macos_link import checksum, mac, open_bpf  # noqa: E402

BIOCGBLEN = 0x40044266
BIOCIMMEDIATE = 0x80044270
BIOCSSEESENT = 0x80044277


def answer(frame, own, addresses):
    peer, kind = frame[6:12], frame[12:14]
    body = frame[14:]
    if kind == b"\x08\x06" and len(body) >= 28 and body[6:8] == b"\x00\x01":
        target = body[24:28]
        if target in addresses:
            reply = body[:6] + b"\x00\x02" + own + target + body[8:18]
            return peer + own + kind + reply
    if kind == b"\x08\x00" and len(body) >= 28 and body[9] == 1:
        size = (body[0] & 15) * 4
        total = struct.unpack("!H", body[2:4])[0]
        source, target, icmp = body[12:16], body[16:20], body[size:total]
        if target in addresses and icmp[0] == 8:
            icmp = b"\x00\x00\x00\x00" + icmp[4:]
            icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
            ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(icmp), 1, 0, 64, 1, 0)
            ip += target + source
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
            print("echo %s" % socket.inet_ntoa(target), flush=True)
            return peer + own + kind + ip + icmp
    return None


def main(interface, own, *addresses):
    addresses = {socket.inet_aton(a) for a in addresses}
    bpf = open_bpf(interface)
    fcntl.ioctl(bpf, BIOCIMMEDIATE, struct.pack("I", 1))
    fcntl.ioctl(bpf, BIOCSSEESENT, struct.pack("I", 0))
    size = struct.unpack("I", fcntl.ioctl(bpf, BIOCGBLEN, b"\0\0\0\0"))[0]
    print("ready", flush=True)
    while True:
        data = os.read(bpf, size)
        at = 0
        while at + 18 <= len(data):
            # struct bpf_hdr: a time, the two lengths, the header's length
            caplen, _, hdrlen = struct.unpack_from("=IIH", data, at + 8)
            reply = answer(data[at + hdrlen : at + hdrlen + caplen], mac(own), addresses)
            if reply:
                os.write(bpf, reply)
            at += (hdrlen + caplen + 3) & ~3


if __name__ == "__main__":
    main(*sys.argv[1:])
