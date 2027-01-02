"""macOS trial: the gateway of a played network, on one end of a feth pair, by
BPF. It answers ARP and neighbour discovery for ADDRESS..., accepts TCP
connections to any address, echoes TCP and UDP, opens connections to the
machine when told to, and writes down every packet that comes out of the card.

  played.py IF OWN_MAC CARD_MAC COMMANDS ADDRESS...

RELAY=ADDR,ADDR in the environment: UDP to these goes on to 127.0.0.1:4433 and
the answers come back (a real server behind the played network).
"""

import fcntl
import os
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e"))
from macos_link import checksum, mac, open_bpf  # noqa: E402

BIOCGBLEN, BIOCIMMEDIATE, BIOCSSEESENT = 0x40044266, 0x80044270, 0x80044277
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
V4, V6 = socket.AF_INET, socket.AF_INET6

iface, own, card, commands = sys.argv[1], mac(sys.argv[2]), mac(sys.argv[3]), sys.argv[4]
mine = [socket.inet_pton(V6 if ":" in a else V4, a) for a in sys.argv[5:]]
bpf = open_bpf(iface)
fcntl.ioctl(bpf, BIOCIMMEDIATE, struct.pack("I", 1))
fcntl.ioctl(bpf, BIOCSSEESENT, struct.pack("I", 0))
size = struct.unpack("I", fcntl.ioctl(bpf, BIOCGBLEN, b"\0\0\0\0"))[0]


def log(*words):
    print("%.3f" % time.time(), *words, flush=True)


def text(a):
    return socket.inet_ntop(V6 if len(a) == 16 else V4, a)


def frame(kind, body):
    os.write(bpf, card + own + struct.pack("!H", kind) + body)


def send(src, dst, proto, segment):
    """An IP packet from src to dst; the segment's checksum is filled in."""
    at = 16 if proto == 6 else 6
    if len(src) == 16:
        pseudo = src + dst + struct.pack("!I3xB", len(segment), proto)
    else:
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(segment))
    sum_ = checksum(pseudo + segment) or 0xFFFF
    segment = segment[:at] + struct.pack("!H", sum_) + segment[at + 2 :]
    if len(src) == 16:
        frame(0x86DD, struct.pack("!IHBB", 6 << 28, len(segment), proto, 64) + src + dst + segment)
    else:
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(segment), 1, 0, 64, proto, 0) + src + dst
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        frame(0x0800, ip + segment)


def tcp(src, sport, dst, dport, seq, ack, flags, data=b""):
    head = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0)
    send(src, dst, 6, head + data)


relayed = {socket.inet_pton(V6 if ":" in a else V4, a) for a in os.environ.get("RELAY", "").split(",") if a}
relays = {}  # socket -> (far, far port, near, near port)
by_flow = {}
conns = {}  # (far, far port, near, near port) -> state; far is the machine


def on_tcp(src, dst, seg):
    sport, dport, seq, ack = struct.unpack("!HHII", seg[:12])
    off, flags = (seg[12] >> 4) * 4, seg[13]
    data = seg[off:]
    log("rx tcp", text(src), sport, text(dst), dport, "flags=%d" % flags, "len=%d" % len(data),
        repr(data[:40].split(b"\r")[0].split(b"\n")[0]))
    key = (src, sport, dst, dport)
    c = conns.get(key)
    if flags & RST:
        conns.pop(key, None)
        return
    if flags & SYN and not flags & ACK:
        conns[key] = {"snd": 1001, "rcv": seq + 1, "push": None}
        tcp(dst, dport, src, sport, 1000, seq + 1, SYN | ACK)
        return
    if c is None:
        return
    if flags & SYN:  # the answer to a connection of ours
        c["rcv"] = seq + 1
        c["up"] = True
        tcp(dst, dport, src, sport, c["snd"], c["rcv"], ACK)
        log("inbound", c["name"], "connected")
        return
    fin = 1 if flags & FIN else 0
    if not data and not fin:
        return
    if seq != c["rcv"] & 0xFFFFFFFF:
        tcp(dst, dport, src, sport, c["snd"], c["rcv"], ACK)
        return
    c["rcv"] += len(data) + fin
    if "name" in c:  # what the machine sends on a connection of ours
        out = b""
    elif data.startswith(b"GET "):
        out = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\nok\n"
    elif data.startswith(b"idle"):
        c["push"] = time.time() + 2
        out = b""
    else:
        out = data
    tcp(dst, dport, src, sport, c["snd"], c["rcv"], ACK | (PSH if out else 0) | (FIN if fin else 0), out)
    c["snd"] += len(out) + fin


def on_ip(src, dst, proto, seg):
    if proto == 6 and len(seg) >= 20:
        on_tcp(src, dst, seg)
    elif proto == 17 and len(seg) >= 8:
        sport, dport = struct.unpack("!HH", seg[:4])
        data = seg[8:]
        log("rx udp", text(src), sport, text(dst), dport, "len=%d" % len(data), repr(data[:40].rstrip()))
        if dst in relayed:
            flow = (src, sport, dst, dport)
            if flow not in by_flow:
                by_flow[flow] = socket.socket(V4, socket.SOCK_DGRAM)
                by_flow[flow].connect(("127.0.0.1", 4433))
                relays[by_flow[flow]] = flow
            by_flow[flow].send(data)
        else:
            send(dst, src, 17, struct.pack("!4H", dport, sport, 8 + len(data), 0) + data)
    elif proto == 58 and len(seg) >= 24 and seg[0] == 135 and seg[8:24] in mine:
        target = seg[8:24]
        na = struct.pack("!BBHI", 136, 0, 0, 0x60000000) + target + b"\x02\x01" + own
        # (hop limit 255, or it is no neighbour advertisement)
        pseudo = target + src + struct.pack("!I3xB", len(na), 58)
        na = na[:2] + struct.pack("!H", checksum(pseudo + na)) + na[4:]
        frame(0x86DD, struct.pack("!IHBB", 6 << 28, len(na), 58, 255) + target + src + na)


def on_frame(f):
    kind, body = f[12:14], f[14:]
    if kind == b"\x08\x06" and len(body) >= 28 and body[6:8] == b"\x00\x01" and body[24:28] in mine:
        frame(0x0806, body[:6] + b"\x00\x02" + own + body[24:28] + body[8:18])
    elif kind == b"\x08\x00" and len(body) >= 20:
        head, total = (body[0] & 15) * 4, struct.unpack("!H", body[2:4])[0]
        on_ip(body[12:16], body[16:20], body[9], body[head:total])
    elif kind == b"\x86\xdd" and len(body) >= 40:
        n = struct.unpack("!H", body[4:6])[0]
        on_ip(body[8:24], body[24:40], body[6], body[40 : 40 + n])


done = 0
# (not the ports of an earlier run: the machine still knows those)
port = 20000 + int(time.time()) % 30000
log("ready")
while True:
    ready = select.select([bpf, *relays], [], [], 0.2)[0]
    for r in ready:
        if r != bpf:
            src, sport, dst, dport = relays[r]
            data = r.recv(65536)
            send(dst, src, 17, struct.pack("!4H", dport, sport, 8 + len(data), 0) + data)
    if bpf in ready:
        data = os.read(bpf, size)
        at = 0
        while at + 18 <= len(data):
            caplen, _, hdrlen = struct.unpack_from("=IIH", data, at + 8)
            on_frame(data[at + hdrlen : at + hdrlen + caplen])
            at += (hdrlen + caplen + 3) & ~3
    try:
        with open(commands) as fh:
            lines = fh.read().splitlines()
    except OSError:
        lines = []
    for line in lines[done:]:
        name, src, dst, dport = line.split()
        family = V6 if ":" in src else V4
        port += 1
        key = (socket.inet_pton(family, dst), int(dport), socket.inet_pton(family, src), port)
        conns[key] = {"snd": 5001, "rcv": 0, "push": None, "name": name, "next": time.time(), "n": 0}
        tcp(key[2], port, key[0], key[1], 5000, 0, SYN)
    done = max(done, len(lines))
    now = time.time()
    for (far, fport, near, nport), c in list(conns.items()):
        if c.get("up") and now >= c["next"]:
            c["next"] = now + 0.5
            c["n"] += 1
            out = b"%s %d\n" % (c["name"].encode(), c["n"])
            tcp(near, nport, far, fport, c["snd"], c["rcv"], PSH | ACK, out)
            c["snd"] += len(out)
        elif c["push"] and now >= c["push"]:
            c["push"] = now + 2
            tcp(near, nport, far, fport, c["snd"], c["rcv"], PSH | ACK, b"tick\n")
            c["snd"] += 5
