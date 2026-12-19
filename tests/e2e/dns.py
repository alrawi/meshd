#!/usr/bin/env python3
"""A one-name DNS server for netns.sh: answers every A query with ADDR and
prints one line per query (so the test can count them).

    dns.py BIND_ADDR ANSWER_ADDR
"""
import socket
import struct
import sys

bind, answer = sys.argv[1], socket.inet_aton(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((bind, 53))
while True:
    data, peer = s.recvfrom(512)
    if len(data) < 12:
        continue
    tid = struct.unpack(">H", data[:2])[0]
    i = 12
    while i < len(data) and data[i] != 0:
        i += data[i] + 1
    question = data[12 : i + 5]
    qtype = struct.unpack(">H", data[i + 1 : i + 3])[0]
    print("query type %d from %s" % (qtype, peer[0]), flush=True)
    if qtype == 1:
        reply = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0) + question
        reply += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + answer
    else:
        reply = struct.pack(">HHHHHH", tid, 0x8180, 1, 0, 0, 0) + question
    s.sendto(reply, peer)
