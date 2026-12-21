#!/usr/bin/env python3
"""Checks on a tcpdump capture of the lighthouse's UDP port (classic pcap).

    pcap_check.py FILE PORT count MIN
        at least MIN UDP datagrams to or from PORT were captured
    pcap_check.py FILE PORT random [MAX_SHARE]
        looks random: at least 50 distinct values at every payload offset
        0..15 (the nonce), 24..39 (the masked ts, length and type, and the
        start of the packet) and in each of the last 8 bytes (the tag); and
        no single datagram length is more than MAX_SHARE (default 0.05) of
        the datagrams
    pcap_check.py FILE PORT tcpstart MIN_CONNS
        the first 64 bytes sent to TCP port PORT, in each of at least
        MIN_CONNS connections, look random: no byte offset holds the same
        value in all of them, each prefix has at least 40 distinct byte
        values, no two connections start alike; and the lighthouse never
        sent a byte on a connection before the client's first data segment
        (capture order), nor on a connection whose client sent nothing
    pcap_check.py FILE PORT tcpsegments MIN_CONNS
        what a passive observer sees segment by segment (not the reassembled
        stream): in each of at least MIN_CONNS connections that carried data
        both ways, the first data segment of each direction is longer than
        24 bytes (never the bare nonce), and the first-segment sizes take at
        least 10 distinct values in each direction
    pcap_check.py selftest
        the `random` check must pass on synthetic obfuscated-looking traffic
        and FAIL on synthetic plain v1-style packets (fixed type byte, zero
        bytes, fixed lengths); run in CI so the check cannot go vacuous
    pcap_check.py FILE PORT buckets N MIN
        every UDP datagram to or from PORT has a payload whose length is a
        multiple of N, and at least MIN datagrams were captured in each
        direction (to PORT, from PORT); for a capture that holds DATA only
    pcap_check.py FILE PORT scan SCANPORT
        datagrams from SCANPORT reached PORT, and PORT never sent anything
        back to SCANPORT

Exit status 0 when the check holds; the reason is printed otherwise.
"""
import struct
import sys

LINK_HEADERS = {1: (14, 12), 113: (16, 14), 276: (20, 0), 101: (0, None), 12: (0, None)}


def datagrams(path, port):
    """Yield (sport, dport, payload) for IPv4/UDP packets using `port`."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        return
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        end = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        end = ">"
    else:
        sys.exit("not a classic pcap file (magic %08x)" % magic)
    link = struct.unpack(end + "I", data[20:24])[0]
    if link not in LINK_HEADERS:
        sys.exit("unsupported link type %d" % link)
    hdr, proto_off = LINK_HEADERS[link]
    pos = 24
    while pos + 16 <= len(data):
        incl = struct.unpack(end + "I", data[pos + 8 : pos + 12])[0]
        pkt = data[pos + 16 : pos + 16 + incl]
        pos += 16 + incl
        if len(pkt) < hdr + 20:
            continue
        if proto_off is not None:
            if struct.unpack(">H", pkt[proto_off : proto_off + 2])[0] != 0x0800:
                continue
        ip = pkt[hdr:]
        if ip[0] >> 4 != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 15) * 4
        # fragments other than the first have no UDP header
        if struct.unpack(">H", ip[6:8])[0] & 0x1FFF:
            continue
        udp = ip[ihl:]
        if len(udp) < 8:
            continue
        sport, dport, length = struct.unpack(">HHH", udp[:6])
        if port not in (sport, dport):
            continue
        yield sport, dport, udp[8:length]


def check_random(payloads, max_share=0.05):
    """Return None if `payloads` look like obfuscated meshd traffic, else why not."""
    payloads = [p for p in payloads if len(p) >= 48]
    if len(payloads) < 200:
        return "only %d datagrams of 48+ bytes" % len(payloads)
    spots = [("offset %d" % o, lambda p, o=o: p[o]) for o in list(range(16)) + list(range(24, 40))]
    spots += [("last byte -%d" % k, lambda p, k=k: p[-k]) for k in range(1, 9)]
    for name, get in spots:
        distinct = len({get(p) for p in payloads})
        if distinct < 50:
            return "%s takes only %d distinct values over %d datagrams" % (
                name, distinct, len(payloads))
    counts = {}
    for p in payloads:
        counts[len(p)] = counts.get(len(p), 0) + 1
    length, n = max(counts.items(), key=lambda kv: kv[1])
    if n > max_share * len(payloads):
        return "%d-byte datagrams are %.1f%% of %d (more than %.0f%%)" % (
            length, 100.0 * n / len(payloads), len(payloads), 100 * max_share)
    return None


def tcp_segments(path, port):
    """Yield (client, to_server, seq, flags, payload, index) for IPv4/TCP
    packets of `port`, in capture order (`index` counts them)."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        return
    magic = struct.unpack("<I", data[:4])[0]
    end = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    link = struct.unpack(end + "I", data[20:24])[0]
    if link not in LINK_HEADERS:
        sys.exit("unsupported link type %d" % link)
    hdr, proto_off = LINK_HEADERS[link]
    pos = 24
    index = 0
    while pos + 16 <= len(data):
        incl = struct.unpack(end + "I", data[pos + 8 : pos + 12])[0]
        pkt = data[pos + 16 : pos + 16 + incl]
        pos += 16 + incl
        if len(pkt) < hdr + 20:
            continue
        if proto_off is not None and struct.unpack(">H", pkt[proto_off : proto_off + 2])[0] != 0x0800:
            continue
        ip = pkt[hdr:]
        if ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 15) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        tcp = ip[ihl:total]
        if len(tcp) < 20:
            continue
        sport, dport, seq = struct.unpack(">HHI", tcp[:8])
        off = (tcp[12] >> 4) * 4
        flags = tcp[13]
        payload = tcp[off:]
        src = socket_ip(ip[12:16])
        dst = socket_ip(ip[16:20])
        index += 1
        if dport == port:
            yield (src, sport), True, seq, flags, payload, index
        elif sport == port:
            yield (dst, dport), False, seq, flags, payload, index


def socket_ip(b):
    return ".".join(str(x) for x in b)


def tcp_prefixes(path, port):
    """{client: connection}, a connection being a dict with `up` and `down`
    (the reassembled bytes each way), `first_up` and `first_down` (capture
    index of the first data segment each way, or None) and `up_first` and
    `down_first` (its payload length, or None)."""
    conns = {}
    for client, to_server, seq, flags, payload, index in tcp_segments(path, port):
        c = conns.setdefault(client, {
            "up": {}, "down": {}, "isn_up": None, "isn_down": None,
            "first_up": None, "first_down": None, "up_first": None, "down_first": None})
        side = "up" if to_server else "down"
        if flags & 2:  # SYN
            c["isn_" + side] = seq + 1
            continue
        if payload and c["isn_" + side] is not None:
            if c["first_" + side] is None:
                c["first_" + side] = index
                c[side + "_first"] = len(payload)
            c[side][seq - c["isn_" + side]] = payload
    out = {}
    for client, c in conns.items():
        def stream(d):
            buf = bytearray()
            for off in sorted(d):
                if off > len(buf):
                    break
                chunk = d[off]
                if off + len(chunk) > len(buf):
                    buf += chunk[len(buf) - off:]
            return bytes(buf)
        out[client] = {
            "up": stream(c["up"]), "down": stream(c["down"]),
            "first_up": c["first_up"], "first_down": c["first_down"],
            "up_first": c["up_first"], "down_first": c["down_first"],
        }
    return out


def conn(up, down, first_up=1, first_down=2, up_first=None, down_first=None):
    """A connection record as `tcp_prefixes` makes them (selftests)."""
    return {
        "up": up, "down": down,
        "first_up": first_up if up else None,
        "first_down": first_down if down else None,
        "up_first": up_first if up_first is not None else len(up),
        "down_first": down_first if down_first is not None else len(down),
    }


def check_tcpstart(prefixes, min_conns):
    """None if the starts of the connections look random, else why not."""
    ups = [c["up"][:64] for c in prefixes.values() if len(c["up"]) >= 64]
    if len(ups) < min_conns:
        return "only %d connections with 64 bytes from the client, wanted %d" % (len(ups), min_conns)
    for off in range(64):
        if len({p[off] for p in ups}) < min(len(ups), 3):
            return "offset %d holds the same value in all %d connections" % (off, len(ups))
    for p in ups:
        if len(set(p)) < 40:
            return "a connection starts with only %d distinct byte values in 64" % len(set(p))
    if len({p[:8] for p in ups}) != len(ups):
        return "two connections start with the same 8 bytes"
    for p in ups:
        if p[0] in (0x16, 0x17, 0x15) and p[1] == 3:
            return "a connection starts like a TLS record"
        if all(32 <= b < 127 for b in p[:16]):
            return "a connection starts with printable text"
    # the server speaks only after the client has: nothing from the server
    # before the client's first data segment, and nothing at all on a
    # connection whose client sent no data
    for client, c in prefixes.items():
        if c["first_down"] is None:
            continue
        if c["first_up"] is None:
            return "the server sent %d bytes to %s:%d and the client sent nothing" % (
                len(c["down"]), client[0], client[1])
        if c["first_down"] < c["first_up"]:
            return "the server sent a segment to %s:%d before the client's first segment" % client
    return None


def check_tcpsegments(prefixes, min_conns):
    """None if no connection opens with a bare 24-byte segment in either
    direction and the first-segment sizes vary, else why not."""
    both = {k: c for k, c in prefixes.items() if c["up_first"] and c["down_first"]}
    if len(both) < min_conns:
        return "only %d connections carried data both ways, wanted %d" % (len(both), min_conns)
    for client, c in both.items():
        for side, name in (("up_first", "client"), ("down_first", "server")):
            if c[side] <= 24:
                return "the %s's first segment to/from %s:%d is %d bytes (the bare nonce)" % (
                    name, client[0], client[1], c[side])
    for side, name in (("up_first", "client"), ("down_first", "server")):
        sizes = {c[side] for c in both.values()}
        if len(sizes) < min(10, len(both)):
            return "the %s's first segments take only %d distinct sizes over %d connections: %s" % (
                name, len(sizes), len(both), sorted(sizes))
    return None


def check_buckets(lens, n, need):
    """`lens` is (towards_port, length) per datagram. None if all are multiples of n."""
    for towards, name in ((True, "to"), (False, "from")):
        got = [l for t, l in lens if t == towards]
        if len(got) < need:
            return "only %d datagrams %s the port, wanted %d" % (len(got), name, need)
    off = {}
    for towards, l in lens:
        if l % n:
            off[(towards, l)] = off.get((towards, l), 0) + 1
    if off:
        worst = sorted(off.items(), key=lambda kv: -kv[1])[:5]
        return "%d datagrams are not a multiple of %d, e.g. %s (direction, length: count)" % (
            sum(off.values()), n, worst)
    return None


def selftest():
    import os
    import random

    rnd = random.Random(1)
    # obfuscated-looking: random bytes, lengths spread over a range
    good = [os.urandom(rnd.randint(60, 700)) for _ in range(1000)]
    why = check_random(good)
    if why:
        sys.exit("selftest: random-looking traffic was rejected: " + why)
    # un-obfuscated v1-style: type byte, small counters, zero padding, and
    # the 76-byte keepalive pair
    plain = []
    for i in range(1000):
        kind = rnd.choice([1, 2, 3, 4, 0x10, 0x11])
        body = bytearray(76)
        body[0] = kind
        body[1:5] = (i % 7).to_bytes(4, "big")
        body[5:13] = i.to_bytes(8, "big")
        plain.append(bytes(body))
    why = check_random(plain)
    if not why:
        sys.exit("selftest: plain v1-style packets passed the check")
    print("selftest: random-looking traffic passes; plain packets fail (%s)" % why)
    # each part of the check must catch its own kind of regression
    cases = {
        "nonce only random (mask off)": [os.urandom(24) + b"\x00" * 40 + b"\x01" * 8
                                         for _ in range(1000)],
        "random but fixed tag bytes": [os.urandom(rnd.randint(60, 700) - 8) + b"\x00" * 8
                                       for _ in range(1000)],
        "random but one length": [os.urandom(76) for _ in range(1000)],
    }
    for name, payloads in cases.items():
        if not check_random(payloads):
            sys.exit("selftest: the check missed: " + name)
    # the old keepalive alphabet (PING/PONG 76, REGISTER 69, PEER 206 bytes) is
    # caught even at a loose 20%
    alphabet = [os.urandom(rnd.choice([76, 76, 76, 76, 69, 206])) for _ in range(1000)]
    if not check_random(alphabet, 0.20):
        sys.exit("selftest: a three-length keepalive alphabet passed at 20%")
    print("selftest: ok (%d regressions caught)" % len(cases))
    # the bucket check passes on bucketed traffic and catches one stray length
    # or a silent direction
    padded = [(rnd.random() < 0.5, 256 * rnd.randint(1, 5)) for _ in range(2000)]
    if check_buckets(padded, 256, 100):
        sys.exit("selftest: bucketed traffic was rejected: " + check_buckets(padded, 256, 100))
    if not check_buckets(padded + [(True, 1404)], 256, 100):
        sys.exit("selftest: a 1404-byte datagram passed the bucket check")
    if not check_buckets([x for x in padded if x[0]], 256, 100):
        sys.exit("selftest: a capture with one direction only passed the bucket check")
    print("selftest: bucket check ok")
    # the TCP stream start check passes on random starts and catches a fixed
    # prefix (a TLS record header, a magic number) and a talkative server
    rnd_conns = {("1.2.3.%d" % i, 40000 + i): conn(os.urandom(200), os.urandom(100))
                 for i in range(20)}
    if check_tcpstart(rnd_conns, 10):
        sys.exit("selftest: random stream starts were rejected: " + check_tcpstart(rnd_conns, 10))
    tls = {k: conn(b"\x16\x03\x01" + os.urandom(197), c["down"]) for k, c in rnd_conns.items()}
    if not check_tcpstart(tls, 10):
        sys.exit("selftest: stream starts with a TLS header passed")
    fixed = {k: conn(c["up"][:7] + b"MESHD\x01\x00" + c["up"][14:], c["down"])
             for k, c in rnd_conns.items()}
    if not check_tcpstart(fixed, 10):
        sys.exit("selftest: stream starts with a fixed magic passed")
    talk = dict(rnd_conns)
    talk[("9.9.9.9", 1)] = conn(b"", b"hello")
    if not check_tcpstart(talk, 10):
        sys.exit("selftest: a server that spoke to a silent client passed")
    # ordering: a server whose first segment precedes the client's first
    # segment (it spoke after the nonce but before the first frame)
    early = dict(rnd_conns)
    early[("9.9.9.9", 2)] = conn(os.urandom(200), os.urandom(100), first_up=50, first_down=40)
    if not check_tcpstart(early, 10):
        sys.exit("selftest: a server that spoke before the client's first segment passed")
    print("selftest: tcp start check ok")
    # segment sizes: varying first segments pass; the bare nonce in either
    # direction, or one fixed size, fails
    varied = {("1.2.3.%d" % i, 40000 + i): conn(os.urandom(600), os.urandom(600),
                                                 up_first=500 + 13 * i, down_first=600 + 7 * i)
              for i in range(20)}
    if check_tcpsegments(varied, 20):
        sys.exit("selftest: varied first segments were rejected: " + check_tcpsegments(varied, 20))
    for side in ("up_first", "down_first"):
        lone = {k: dict(c) for k, c in varied.items()}
        lone[("1.2.3.0", 40000)][side] = 24
        if not check_tcpsegments(lone, 20):
            sys.exit("selftest: a lone 24-byte first segment (%s) passed" % side)
        fixed_sz = {k: dict(c, **{side: 540}) for k, c in varied.items()}
        if not check_tcpsegments(fixed_sz, 20):
            sys.exit("selftest: a fixed first-segment size (%s) passed" % side)
    print("selftest: tcp segment check ok")


def main():
    if sys.argv[1:] == ["selftest"]:
        return selftest()
    path, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    if mode == "tcpstart":
        pre = tcp_prefixes(path, port)
        why = check_tcpstart(pre, int(sys.argv[4]))
        if why:
            sys.exit(why)
        print("%d connections: the first 64 bytes of each look random" % len(pre))
        return
    if mode == "tcpsegments":
        pre = tcp_prefixes(path, port)
        why = check_tcpsegments(pre, int(sys.argv[4]))
        if why:
            sys.exit(why)
        both = [c for c in pre.values() if c["up_first"] and c["down_first"]]
        print("%d connections: first segments %d..%d bytes up (%d sizes), %d..%d down (%d sizes), "
              "none a bare 24-byte nonce" % (
                  len(both),
                  min(c["up_first"] for c in both), max(c["up_first"] for c in both),
                  len({c["up_first"] for c in both}),
                  min(c["down_first"] for c in both), max(c["down_first"] for c in both),
                  len({c["down_first"] for c in both})))
        return
    pkts = list(datagrams(path, port))
    if mode == "count":
        need = int(sys.argv[4])
        if len(pkts) < need:
            sys.exit("only %d datagrams captured, wanted %d" % (len(pkts), need))
        print("%d datagrams" % len(pkts))
    elif mode == "random":
        share = float(sys.argv[4]) if len(sys.argv) > 4 else 0.05
        why = check_random([p for _, _, p in pkts], share)
        if why:
            sys.exit(why)
        print("%d datagrams: nonce, masked header and tag bytes all vary; no dominant length"
              % len(pkts))
    elif mode == "buckets":
        n, need = int(sys.argv[4]), int(sys.argv[5])
        why = check_buckets([(d == port, len(p)) for _, d, p in pkts], n, need)
        if why:
            sys.exit(why)
        to_lh = [len(p) for _, d, p in pkts if d == port]
        from_lh = [len(p) for _, d, p in pkts if d != port]
        print("%d datagrams to the lighthouse (%d distinct lengths, max %d), %d from it (%d distinct, "
              "max %d): all multiples of %d" % (
                  len(to_lh), len(set(to_lh)), max(to_lh), len(from_lh), len(set(from_lh)),
                  max(from_lh), n))
    elif mode == "scan":
        scan = int(sys.argv[4])
        sent = [1 for s, d, _ in pkts if s == scan and d == port]
        back = [1 for s, d, _ in pkts if s == port and d == scan]
        if not sent:
            sys.exit("the scan's datagrams were not captured")
        if back:
            sys.exit("the lighthouse answered the scan with %d datagrams" % len(back))
        print("%d scan datagrams, no reply" % len(sent))
    else:
        sys.exit("unknown mode " + mode)


main()
