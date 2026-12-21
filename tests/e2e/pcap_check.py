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


def main():
    if sys.argv[1:] == ["selftest"]:
        return selftest()
    path, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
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
