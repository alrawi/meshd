"""macos-oldconn.sh: a connection from outside with a large window (scale 7),
on the far end of a feth pair, that takes in what the machine sends.

  macos_bulk.py serve PORT BYTES
  macos_bulk.py IF OWN_MAC CARD_MAC FROM TO PORT BYTES
"""

import fcntl
import os
import select
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from macos_link import checksum, mac, open_bpf  # noqa: E402


def serve(port, count):
    """Accepts, and sends COUNT bytes to whoever says GIVE."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(4)

    def give(c):
        seen = b""
        while b"GIVE" not in seen:
            d = c.recv(100)
            if not d:
                return
            seen += d
        c.sendall(b"x" * count)
        c.settimeout(150)
        try:
            c.recv(100)
        except OSError:
            pass

    while True:
        threading.Thread(target=give, args=(s.accept()[0],), daemon=True).start()


if sys.argv[1] == "serve":
    serve(int(sys.argv[2]), int(sys.argv[3]))

iface, own, card = sys.argv[1], mac(sys.argv[2]), mac(sys.argv[3])
src, dst = socket.inet_aton(sys.argv[4]), socket.inet_aton(sys.argv[5])
dport, want = int(sys.argv[6]), int(sys.argv[7])
bpf = open_bpf(iface)
try:
    fcntl.ioctl(bpf, 0xC0044266, struct.pack("I", 1 << 20))  # a large buffer
except OSError:
    pass
fcntl.ioctl(bpf, 0x80044270, struct.pack("I", 1))
fcntl.ioctl(bpf, 0x80044277, struct.pack("I", 0))
size = struct.unpack("I", fcntl.ioctl(bpf, 0x40044266, b"\0\0\0\0"))[0]
sport = 20000 + int(time.time()) % 30000


def send(seq, ack, flags, data=b"", options=b"", window=501):
    head = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                       (20 + len(options)) // 4 << 4, flags, window, 0, 0) + options
    seg = head + data
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(seg))
    seg = seg[:16] + struct.pack("!H", checksum(pseudo + seg) or 0xFFFF) + seg[18:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(seg), 1, 0, 64, 6, 0) + src + dst
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    os.write(bpf, card + own + b"\x08\x00" + ip + seg)


# MSS 1460, SACK permitted, window scale 7
OPTS = b"\x02\x04\x05\xb4" + b"\x04\x02" + b"\x01\x03\x03\x07" + b"\x01\x01"
seq, rcv, got, up = 7001, 0, 0, False
start = last = time.time()
send(7000, 0, 2, options=OPTS)
while time.time() - start < 150 and got < want:
    if select.select([bpf], [], [], 0.2)[0]:
        data = os.read(bpf, size)
        at = 0
        while at + 18 <= len(data):
            caplen, _, hdrlen = struct.unpack_from("=IIH", data, at + 8)
            f = data[at + hdrlen : at + hdrlen + caplen]
            at += (hdrlen + caplen + 3) & ~3
            # the machine asks for the way there: the far end or a gateway
            if f[12:14] == b"\x08\x06" and f[20:22] == b"\x00\x01" and f[38:42] != dst:
                os.write(bpf, f[6:12] + own + b"\x08\x06" + f[14:20] + b"\x00\x02" + own + f[38:42] + f[22:32])
                continue
            if f[12:14] != b"\x08\x00" or f[23] != 6 or f[26:30] != dst or f[30:34] != src:
                continue
            ihl = (f[14] & 15) * 4
            total = struct.unpack("!H", f[16:18])[0]
            t = f[14 + ihl : 14 + total]
            sp, dp, s, a = struct.unpack("!HHII", t[:12])
            if sp != dport or dp != sport:
                continue
            off, flags = (t[12] >> 4) * 4, t[13]
            body = t[off:]
            if flags & 4:
                print("reset after", got)
                sys.exit(1)
            if flags & 2:
                rcv, up = s + 1, True
                send(seq, rcv, 16)
                send(seq, rcv, 24, b"GIVE\n")
                seq += 5
                continue
            if body:
                if s == rcv & 0xFFFFFFFF:
                    rcv += len(body)
                    got += len(body)
                    last = time.time()
                send(seq, rcv, 16)
    elif not up:
        send(7000, 0, 2, options=OPTS)
    elif time.time() - last > 0.5:
        send(seq - 5, rcv, 24, b"GIVE\n") if got == 0 else send(seq, rcv, 16)
print("received %d of %d bytes in %.1f s" % (got, want, time.time() - start))
sys.exit(0 if got >= want else 1)
