#!/usr/bin/env python3
"""The first inputs of each target, from tests/vectors/protocol.toml.

    python3 fuzz/seeds.py          writes fuzz/corpus/<target>/seed-*

Standard library only. What a target takes is said at its head
(fuzz_targets/<target>.rs).
"""

import hashlib
import pathlib
import struct
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
NOW = 1_800_000_000


def main():
    with open(HERE.parent / "tests/vectors/protocol.toml", "rb") as f:
        v = tomllib.load(f)
    h = bytes.fromhex
    seeds = {}

    def add(target, *inputs):
        seeds.setdefault(target, []).extend(inputs)

    packets = [h(v["handshake"][k]) for k in ("hs1", "hs2", "hs3")]
    packets += [h(v["enrollment"][k]) for k in ("request", "pending", "issued", "taken")]
    add("datagram", b"\0" + h(v["datagram"]["datagram"]))
    for p in packets:
        add("datagram", b"\1" + struct.pack(">IH", NOW, len(p)) + p + bytes(8))
        add("packet", p)
    add("enrollment", h(v["enrollment"]["request"]))
    certs = [h(v["certificates"][k]) for k in ("lighthouse", "alpha", "beta", "revoked")]
    add("certificate", *certs, h(v["refused"]["certificate_flag"]))
    crl = h(v["certificates"]["revocation_list"])
    add("crl", crl, h(v["refused"]["revocation_list_order"]))

    messages = []
    for name, section in v.items():
        if name.startswith(("message_", "longer_")):
            messages.append(h(section["plain"]))
            if "data_packet" in section:
                add("packet", h(section["data_packet"]))
    messages.append(h(v["repair_bitmap"]["plain"]))
    add("message", *messages, h(v["refused"]["relay_padding"]), h(v["refused"]["report_bitmap"]))
    for m in messages:
        if m[0] == 1:
            add("ip_packet", m[1:])

    # IPv6 as it goes inside the mesh, between the two computers of the target
    # (CA key of ones): extension headers, a length that lies either way, a
    # source that is not the sender's
    prefix = b"\xfd" + hashlib.blake2s(b"meshd-ula-v1" + b"\1" * 32).digest()[:5]
    a, x, other = (prefix + bytes(6) + bytes([10, 77, 0, n]) for n in (2, 3, 9))
    far = bytes.fromhex("20010db8000900000000000000000001")

    def six(src, dst, protocol=17, body=bytes(16), length=None):
        length = len(body) if length is None else length
        return struct.pack(">IHBB", 0x60000000, length, protocol, 64) + src + dst + body

    hop = bytes([17, 0, 1, 4, 0, 0, 0, 0])
    add("ip_packet", six(a, x), six(x, a), six(a, far), six(far, a), six(other, x), six(a, other))
    add("ip_packet", six(a, x, 0, hop + bytes(16)), six(a, x, 44, bytes(24)))
    add("ip_packet", six(a, x, length=17), six(a, x, length=0), six(a, x, length=0xFFFF))
    add("ip_packet", six(a, x)[:39])

    def record(message, step=1):
        return struct.pack(">BbH", 5, step, len(message)) + message

    by_type = {m[0]: m for m in messages}
    add("repair", record(by_type[26]) + record(by_type[27], 2) + record(by_type[28]))
    add("repair", record(by_type[26]) + record(h(v["repair_bitmap"]["plain"]), 3))

    # which message is read, then the message or the payload
    for which, p, head in ((0, packets[0], 5), (1, packets[1], 9), (2, packets[2], 5)):
        add("handshake", bytes([which]) + p[head:])
    add("handshake", b"\3" + certs[0], b"\4" + certs[1])

    joins = [s.encode() for s in v["join_strings"].values()]
    add("join_string", *joins, b"mesh.example.com/" + b"A" * 24, b"10.77.0.0/24", b"ABCD-1234-EF56-7890")
    secrets = v["mesh_secrets"]["file"].encode()
    add("config_text", b"\0" + secrets)
    add("config_text", b"\1lighthouse = \"vps.example.com:51820\"\nca_pubkey = \"AAAA\"\n"
        b"listen_port = 0\nrelay_only = true\nadvertise_routes = [\"192.168.7.0/24\"]\n")

    # what stopped CI once, and the shapes that allocate the most per byte
    add("join_string", b"meshd://meshuIV_TqoWE8YV10?tcp=8443&web=mesh.e" + b"." * 74
        + b"xample.com/" + b"A" * 24)
    # control characters in the address: the refusal escapes each of them
    add("join_string", b"meshd://a?web=" + b"\x01" * 297 + b"/" + b"A" * 24)
    add("join_string", b"meshd://a?web=" + b"\x7f" * 251 + b"/" + b"A" * 24)
    add("join_string", b"meshd://a?tcp=8443&web=" + b"a." * 150 + b"com/" + b"A" * 24)
    add("config_text", b"'r7vi0.3.r8.790.3.or8.790x0.3.r8.790.3.08= 5")
    nested = "{a=" * 78 + "1" + "}" * 78
    for which in range(4):
        add("config_text", bytes([which]) + f"a={nested}\n".encode())
        add("config_text", bytes([which]) + ("x=[" + ",".join([nested] * 25) + "]").encode())
    add("config_text", b"\1" + "".join(f"{k}.a.a.a.a.a.a.a.a=1\n" for k in "bcdefgh").encode())

    plain = h(v["backup"]["plain"])
    add("backup_plain", plain)
    add("backup_restore", b"\1" + plain, b"\0" + h(v["backup"]["file"]))
    # a directory that its owner may not read, which once stayed beside the
    # target, key and all (for a user other than root)
    closed = plain.replace(b"\x08expired/" + struct.pack(">H", 0o755), b"\x08expired/" + struct.pack(">H", 0o355))
    assert closed != plain
    add("backup_restore", b"\1" + closed)

    for side in ("client", "server"):
        add("tcp_framing", b"\4" + h(v["tcp"][side + "_stream"]))

    add("upgrade_request", v["https"]["request"].encode(), v["https"]["request_ipv6"].encode())
    add("upgrade_answer", v["https"]["response"].encode())

    name = b"".join(bytes([len(x)]) + x for x in b"lighthouse.example.com".split(b".")) + b"\0"
    reply = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0) + name + struct.pack(">HH", 1, 1)
    alias = b"\3vps\xc0\x17"
    reply += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(alias)) + alias
    reply += alias + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 1])
    add("dns", b"\0" + reply, b"\0nameserver 192.0.2.1\n  nameserver[0] : 2001:db8::1\n")

    for text in TOOL_OUTPUT:
        add("tool_output", text.encode())

    for target, inputs in seeds.items():
        out = HERE / "corpus" / target
        out.mkdir(parents=True, exist_ok=True)
        for i, data in enumerate(inputs):
            (out / f"seed-{i:03}").write_bytes(data)
    print(f"{sum(map(len, seeds.values()))} seeds for {len(seeds)} targets")


# As the tools print (the addresses are those of documentation).
TOOL_OUTPUT = [
    "default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100\n",
    "default via 192.0.2.1 dev eth0 metric 100\ndefault dev wg0 scope link\n",
    "0:\tfrom all lookup local\n5200:\tfrom all fwmark 0xcabc lookup main\n"
    "31900:\tfrom all lookup 51900\n32766:\tfrom all lookup main\n32000:\tfrom all blackhole\n",
    "default dev mesh0 scope link\nthrow 192.168.1.0/24\nblackhole default metric 1\n",
    "Routing tables\n\nInternet:\nDestination        Gateway            Flags        Netif Expire\n"
    "default            192.0.2.1          UGScg          en0\n"
    "default            link#17            UCSIg        utun3\n"
    "10.77/24           utun4              USc          utun4\n127                127.0.0.1          UCS   lo0\n",
    "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n"
    "  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,IFSCOPE>\n",
    "::/1               ::1                UGRSc        lo0\n",
    "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1300\n\tinet 10.77.0.2 --> 10.77.0.2 netmask 0xffffff00\n",
    "table ip meshd-mesh0 {\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat;\n"
    "\t\tip saddr 10.77.0.0/24 oifname != \"mesh0\" masquerade\n\t}\n}\n",
    "table ip meshd-mark-mesh0 {\n\tchain in {\n\t\tudp dport 51820 ct mark set meta mark\n\t}\n}\n",
    "-A FORWARD -i mesh0 -m comment --comment \"meshd mesh0\" -j ACCEPT\n",
    "pf enabled\nToken : 1234567890\n",
    "3: mesh0: <BROADCAST> mtu 1300\\    link/ether 02:4d:00:00:00:02 brd ff:ff:ff:ff:ff:ff\n",
]

if __name__ == "__main__":
    main()
