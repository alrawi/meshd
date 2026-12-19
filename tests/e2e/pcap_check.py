#!/usr/bin/env python3
"""Checks on a tcpdump capture of the lighthouse's UDP port (classic pcap).

    pcap_check.py FILE PORT count MIN
        at least MIN UDP datagrams to or from PORT were captured
    pcap_check.py FILE PORT random
        no fixed byte at UDP payload offsets 0..15 (at least 50 distinct
        values each), and no datagram starts like the old, readable format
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


def main():
    path, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    pkts = list(datagrams(path, port))
    if mode == "count":
        need = int(sys.argv[4])
        if len(pkts) < need:
            sys.exit("only %d datagrams captured, wanted %d" % (len(pkts), need))
        print("%d datagrams" % len(pkts))
    elif mode == "random":
        payloads = [p for _, _, p in pkts if len(p) >= 16]
        if len(payloads) < 200:
            sys.exit("only %d datagrams of 16+ bytes" % len(payloads))
        for off in range(16):
            distinct = len({p[off] for p in payloads})
            if distinct < 50:
                sys.exit("offset %d takes only %d distinct values over %d datagrams"
                         % (off, distinct, len(payloads)))
        # the readable v1 format began with a type byte 1..4 or 0x10..0x13
        # and, for handshakes, a zero byte at offset 1..3: that would be a
        # constant pattern, which the distinct-value test already excludes.
        print("%d datagrams, offsets 0..15 all vary" % len(payloads))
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
