#!/usr/bin/env python3
"""Reads tests/vectors/protocol.toml with nothing but the standard library.

A second reader of docs/PROTOCOL.md: everything here is written from that
document and the standards it names, not from the Rust code. It exits 0 if
every vector is what the document says.

    python3 tests/vectors.py [--vectors FILE]
    python3 tests/vectors.py --files DIR     also writes the backup file, its
                                             password and the join strings to
                                             DIR, to try other programs on

The cryptography is written out in plain Python. It is slow, not safe against
timing, and only for test keys.
"""

import argparse
import base64
import hashlib
import hmac
import os
import socket
import struct
import sys

# ----- ChaCha20, HChaCha20, Poly1305 (RFC 8439) -----

SIGMA = b"expand 32-byte k"


def _rounds(st):
    def quarter(a, b, c, d):
        for x, y, z, n in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            st[x] = (st[x] + st[y]) & 0xFFFFFFFF
            v = st[z] ^ st[x]
            st[z] = ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    for _ in range(10):
        for q in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                  (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            quarter(*q)


def chacha20(key, counter, nonce12, data):
    out = bytearray()
    for block in range((len(data) + 63) // 64):
        start = struct.unpack("<16I", SIGMA + key + struct.pack("<I", counter + block) + nonce12)
        st = list(start)
        _rounds(st)
        pad = struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(st, start)))
        out += bytes(a ^ b for a, b in zip(data[block * 64:block * 64 + 64], pad))
    return bytes(out)


def xchacha20(key, nonce24, data):
    st = list(struct.unpack("<16I", SIGMA + key + nonce24[:16]))
    _rounds(st)
    subkey = struct.pack("<8I", *(st[0:4] + st[12:16]))
    return chacha20(subkey, 0, bytes(4) + nonce24[16:], data)


def poly1305(key, data):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(data), 16):
        acc = (acc + int.from_bytes(data[i:i + 16] + b"\x01", "little")) * r % ((1 << 130) - 5)
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def aead_tag(key, nonce, aad, ct):
    def pad(b):
        return b + bytes(-len(b) % 16)

    mac_data = pad(aad) + pad(ct) + struct.pack("<QQ", len(aad), len(ct))
    return poly1305(chacha20(key, 0, nonce, bytes(32)), mac_data)


def aead_seal(key, counter, aad, plain):
    """ChaCha20-Poly1305 with a Noise nonce."""
    nonce = bytes(4) + struct.pack("<Q", counter)
    ct = chacha20(key, 1, nonce, plain)
    return ct + aead_tag(key, nonce, aad, ct)


def aead_open(key, counter, aad, sealed):
    nonce = bytes(4) + struct.pack("<Q", counter)
    ct, tag = sealed[:-16], sealed[-16:]
    check(hmac.compare_digest(tag, aead_tag(key, nonce, aad, ct)), "ChaCha20-Poly1305 tag")
    return chacha20(key, 1, nonce, ct)


# ----- X25519 (RFC 7748) and Ed25519 verification (RFC 8032) -----

P = 2 ** 255 - 19


def x25519(private, u):
    k = int.from_bytes(private, "little")
    k = (k & ~7 & ((1 << 255) - 1)) | (1 << 254)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a, b * b, d * a, c * b
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public_of(private):
    return x25519(private, (9).to_bytes(32, "little"))


ED_D = -121665 * pow(121666, P - 2, P) % P
ED_L = 2 ** 252 + 27742317777372353535851937790883648493


def ed_add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    e = (y1 - x1) * (y2 - x2) % P
    f = (y1 + x1) * (y2 + x2) % P
    g = 2 * ED_D * t1 * t2 % P
    h = 2 * z1 * z2 % P
    u, v, w, s = f - e, h - g, h + g, f + e
    return (u * v % P, w * s % P, v * w % P, u * s % P)


def ed_mul(k, point):
    result = (0, 1, 1, 0)
    while k:
        if k & 1:
            result = ed_add(result, point)
        point = ed_add(point, point)
        k >>= 1
    return result


def ed_point(data):
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    check(y < P, "Ed25519 point encoding")
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    check((x * x - x2) % P == 0, "Ed25519 point")
    if x & 1 != sign:
        x = P - x
    return (x, y, 1, x * y % P)


def ed_encode(point):
    x, y, z, _ = point
    inv = pow(z, P - 2, P)
    x, y = x * inv % P, y * inv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed_base():
    y = 4 * pow(5, P - 2, P) % P
    return ed_point(y.to_bytes(32, "little"))


def ed_public(seed):
    a = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    a = (a & ~7 & ((1 << 254) - 1)) | (1 << 254)
    return ed_encode(ed_mul(a, ed_base()))


def ed_verify(public, message, signature):
    r, s = signature[:32], int.from_bytes(signature[32:], "little")
    if s >= ED_L:
        return False
    h = int.from_bytes(hashlib.sha512(r + public + message).digest(), "little") % ED_L
    x, y, z, t = ed_point(public)
    minus = ((P - x) % P, y, z, (P - t) % P)
    return ed_encode(ed_add(ed_mul(s, ed_base()), ed_mul(h, minus))) == r


# ----- AES-256-GCM, forward only, and scrypt (RFC 7914) -----


def _xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def _sbox():
    exp, log = [0] * 255, [0] * 256
    v = 1
    for i in range(255):
        exp[i], log[v] = v, i
        v ^= _xtime(v)
    box = []
    for a in range(256):
        b = exp[(255 - log[a]) % 255] if a else 0
        r = 0x63
        for n in range(5):
            r ^= ((b << n) | (b >> (8 - n))) & 0xFF
        box.append(r)
    return box


SBOX = _sbox()


def aes256_schedule(key):
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        t = list(words[i - 1])
        if i % 8 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - 8], t)])
    return [sum(words[i:i + 4], []) for i in range(0, 60, 4)]


def aes_block(schedule, block):
    s = [a ^ b for a, b in zip(block, schedule[0])]
    for n in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows
        if n < 14:  # MixColumns
            mixed = []
            for c in range(0, 16, 4):
                a = s[c:c + 4]
                total = a[0] ^ a[1] ^ a[2] ^ a[3]
                mixed += [a[i] ^ total ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = mixed
        s = [a ^ b for a, b in zip(s, schedule[n])]
    return bytes(s)


def gcm(key, nonce, aad, data):
    """Returns data XOR the key stream, and a function giving the tag of a ciphertext."""
    schedule = aes256_schedule(key)
    out = bytearray()
    for i in range(0, len(data), 16):
        pad = aes_block(schedule, nonce + struct.pack(">I", 2 + i // 16))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], pad))

    def tag(ct):
        h = int.from_bytes(aes_block(schedule, bytes(16)), "big")

        def mul(x):
            z, v = 0, h
            for bit in range(127, -1, -1):
                if (x >> bit) & 1:
                    z ^= v
                v = (v >> 1) ^ (0xE1 << 120 if v & 1 else 0)
            return z

        def pad(b):
            return b + bytes(-len(b) % 16)

        blocks = pad(aad) + pad(ct) + struct.pack(">QQ", 8 * len(aad), 8 * len(ct))
        y = 0
        for i in range(0, len(blocks), 16):
            y = mul(y ^ int.from_bytes(blocks[i:i + 16], "big"))
        first = aes_block(schedule, nonce + struct.pack(">I", 1))
        return bytes(a ^ b for a, b in zip(y.to_bytes(16, "big"), first))

    return bytes(out), tag


def scrypt(password, salt, n, r, p):
    def salsa(b):
        x = list(b)
        for _ in range(4):
            for a, c, d, e in ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11),
                               (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14)):
                for dst, s1, s2, k in ((c, a, e, 7), (d, c, a, 9), (e, d, c, 13), (a, e, d, 18)):
                    v = (x[s1] + x[s2]) & 0xFFFFFFFF
                    x[dst] ^= ((v << k) | (v >> (32 - k))) & 0xFFFFFFFF
        return [(i + j) & 0xFFFFFFFF for i, j in zip(x, b)]

    def block_mix(b):
        x, y = b[-16:], []
        for i in range(2 * r):
            x = salsa([a ^ c for a, c in zip(x, b[16 * i:16 * i + 16])])
            y.append(x)
        return sum(y[0::2] + y[1::2], [])

    whole = hashlib.pbkdf2_hmac("sha256", password, salt, 1, p * 128 * r)
    out = b""
    for i in range(p):
        x = list(struct.unpack("<%dI" % (32 * r), whole[128 * r * i:128 * r * (i + 1)]))
        v = []
        for _ in range(n):
            v.append(x)
            x = block_mix(x)
        for _ in range(n):
            x = block_mix([a ^ b for a, b in zip(x, v[x[16 * (2 * r - 1)] % n])])
        out += struct.pack("<%dI" % (32 * r), *x)
    return hashlib.pbkdf2_hmac("sha256", password, out, 1, 32)


# ----- the file -----


def check(ok, what):
    if not ok:
        raise AssertionError(what)


def same(got, want, what):
    if got != want:
        raise AssertionError("%s: got %r, the vectors say %r" % (what, got, want))


def load(path):
    """`[section]` and `key = "text"` lines only."""
    sections, current = {}, None
    with open(path, encoding="utf-8") as f:
        for line in f.read().split("\n"):
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                current = sections.setdefault(line[1:-1], {})
                continue
            key, _, value = line.partition(" = ")
            check(current is not None and value[:1] == '"' and value[-1:] == '"', "line " + line[:40])
            text, chars = [], iter(value[1:-1])
            for c in chars:
                if c == "\\":
                    c = next(chars)
                    c = {"r": "\r", "n": "\n"}.get(c, c)
                text.append(c)
            current[key] = "".join(text)
    return sections


# ----- section 2: the datagram -----


def mac(key, data):
    """BLAKE2s-MAC with a 32-byte output."""
    return hashlib.blake2s(data, key=key).digest()


def open_datagram(secret, d):
    check(38 <= len(d) <= 1472, "datagram length")
    check(hmac.compare_digest(mac(mac(secret, b"meshd-obfs-v4 k_tag"), d[:-8])[:8], d[-8:]),
          "datagram tag")
    plain = xchacha20(mac(secret, b"meshd-obfs-v4 k_mask"), d[:24], d[24:-8])
    ts, length = struct.unpack(">IH", plain[:6])
    check(0 < length <= len(plain) - 6, "datagram len field")
    return ts, plain[6:6 + length], plain[6 + length:]


# ----- section 4: Noise_XX_25519_ChaChaPoly_BLAKE2s -----


class Symmetric:
    def __init__(self):
        name = b"Noise_XX_25519_ChaChaPoly_BLAKE2s"
        self.h = hashlib.blake2s(name).digest() if len(name) > 32 else name.ljust(32, b"\0")
        self.ck, self.k, self.n = self.h, None, 0
        self.mix_hash(b"meshd-v4")

    def mix_hash(self, data):
        self.h = hashlib.blake2s(self.h + data).digest()

    def two_keys(self, ikm):
        def h(key, data):
            return hmac.new(key, data, hashlib.blake2s).digest()

        t = h(self.ck, ikm)
        first = h(t, b"\x01")
        return first, h(t, first + b"\x02")

    def mix_key(self, ikm):
        self.ck, self.k = self.two_keys(ikm)
        self.n = 0

    def seal(self, plain):
        out = plain if self.k is None else aead_seal(self.k, self.n, self.h, plain)
        self.n += 1
        self.mix_hash(out)
        return out


def noise_xx(initiator, e_init, responder, e_resp, payload2, payload3):
    """The three messages, and the keys initiator → responder and back."""
    st = Symmetric()
    e_i, e_r = public_of(e_init), public_of(e_resp)
    st.mix_hash(e_i)
    one = e_i + st.seal(b"")
    st.mix_hash(e_r)
    st.mix_key(x25519(e_resp, e_i))  # ee
    two = e_r + st.seal(public_of(responder))  # s
    st.mix_key(x25519(responder, e_i))  # es
    two += st.seal(payload2)
    three = st.seal(public_of(initiator))  # s
    st.mix_key(x25519(initiator, e_r))  # se
    three += st.seal(payload3)
    return (one, two, three), st.two_keys(b"")


# ----- section 12: certificates -----


def decode_cert(c, ca_public):
    version, kind, serial, n = struct.unpack(">BBQB", c[:11])
    check(version == 1 and kind in (0, 1) and 1 <= n <= 32, "certificate head")
    name = c[11:11 + n].decode("ascii")
    check(all(ch in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in name), "certificate name")
    o = 11 + n
    ip, prefix = socket.inet_ntoa(c[o:o + 4]), c[o + 4]
    key, flags = c[o + 5:o + 37], c[o + 37]
    not_before, not_after, count = struct.unpack(">QQB", c[o + 38:o + 55])
    o += 55
    routes = ["%s/%d" % (socket.inet_ntoa(c[i:i + 4]), c[i + 4]) for i in range(o, o + 5 * count, 5)]
    o += 5 * count
    check(len(c) == o + 64 and len(c) <= 322 and flags & ~1 == 0 and prefix <= 32, "certificate form")
    check(ed_verify(ca_public, b"meshd-cert-v1" + c[:o], c[o:]), "certificate signature of " + name)
    return {"kind": kind, "serial": serial, "name": name, "ip": ip, "prefix": prefix,
            "key": key, "exit": bool(flags & 1), "not_before": not_before,
            "not_after": not_after, "routes": routes}


def decode_crl(d, ca_public):
    version, count = struct.unpack(">QI", d[:12])
    check(len(d) == 76 + 8 * count, "revocation list length")
    serials = list(struct.unpack(">%dQ" % count, d[12:12 + 8 * count]))
    check(serials == sorted(set(serials)), "revocation list order")
    check(ed_verify(ca_public, b"meshd-crl-v1" + d[:-64], d[-64:]), "revocation list signature")
    return version, serials


# ----- section 6: messages -----


def endpoints4(b):
    return ",".join("%s:%d" % (socket.inet_ntoa(b[i:i + 4]), struct.unpack(">H", b[i + 4:i + 6])[0])
                    for i in range(0, len(b), 6))


def endpoints6(b):
    return ",".join("[%s]:%d" % (socket.inet_ntop(socket.AF_INET6, b[i:i + 16]),
                                 struct.unpack(">H", b[i + 16:i + 18])[0])
                    for i in range(0, len(b), 18))


NAMES = {0: "PING", 2: "PONG", 19: "REST_ACK", 20: "RING", 22: "PROBE_RING"}


def fields(m):
    """What a message says, in the one line that the vectors hold."""
    t, b = m[0], m[1:]
    if t in NAMES:
        check(len(m) == 9, "length of " + NAMES[t])
        return "%s nonce=%d" % (NAMES[t], struct.unpack(">Q", b)[0])
    if t == 1:
        check(len(b) >= 1, "IP")
        return "IP packet=" + b.hex()
    if t == 10:
        epoch, n = struct.unpack(">IB", b[:5])
        check(len(m) == 6 + 6 * n and n <= 32, "REGISTER")
        return "REGISTER epoch=%d endpoints=%s" % (epoch, endpoints4(b[5:]))
    if t == 11:
        n = b[0]
        check(n <= 32 and len(b) > 1 + 6 * n, "PEER")
        return "PEER endpoints=%s cert=%s" % (endpoints4(b[1:1 + 6 * n]), b[1 + 6 * n:].hex())
    if t == 12:
        ip, pad = socket.inet_ntoa(b[:4]), struct.unpack(">H", b[4:6])[0]
        length = len(m) - 7 - pad
        check(length >= 1 and b[6 + length:] == bytes(pad), "RELAY")
        return "RELAY ip=%s pad=%d inner=%s" % (ip, pad, b[6:6 + length].hex())
    if t == 13:
        return "CRL list=" + b.hex()
    if t == 14:
        check(len(m) == 3, "PAD_DATA")
        value = struct.unpack(">H", b)[0]
        check(value == 0 or 2 <= value <= 1472 or value == 0xFFFF, "PAD_DATA value")
        return "PAD_DATA value=%d" % value
    if t == 15:
        check(len(m) == 45, "SECRET")
        epoch, secret, until = struct.unpack(">I32sQ", b)
        check(epoch >= 1 and secret != bytes(32), "SECRET values")
        return "SECRET epoch=%d secret=%s previous_not_after=%d" % (epoch, secret.hex(), until)
    if t in (16, 17):
        check(len(b) <= 324, "WEB")
        return "%s address=%s" % ("WEB" if t == 16 else "WEB_ACK", b.decode("utf-8"))
    if t == 18:
        check(len(m) == 49, "REST")
        nonce, answers, ring_in, epoch, crl, nodes = struct.unpack(">QQIIQ16s", b)
        return "REST nonce=%d answers=%d ring_in=%d epoch=%d crl=%d nodes=%s" % (
            nonce, answers, ring_in, epoch, crl, nodes.hex())
    if t == 21:
        check(len(m) == 13, "REST_PROBE")
        return "REST_PROBE nonce=%d ring_in=%d" % struct.unpack(">QI", b)
    if t == 23:
        check(len(b) % 4 == 0 and len(b) <= 1200, "PEER_LIST")
        return "PEER_LIST ips=" + ",".join(socket.inet_ntoa(b[i:i + 4]) for i in range(0, len(b), 4))
    if t == 24:
        check(len(m) == 17, "PROBE_WAIT")
        return "PROBE_WAIT nonce=%d ask_in=%d about=%d" % struct.unpack(">QII", b)
    if t == 25:
        check(len(m) == 1, "PROBE_DONE")
        return "PROBE_DONE"
    if t == 26:
        flow, fseq = struct.unpack(">BH", b[:3])
        check(len(b) >= 4, "FLOW_IP")
        return "FLOW_IP flow=%d fseq=%d packet=%s" % (flow, fseq, b[3:].hex())
    if t == 27:
        base, span, kind, seed, hold = struct.unpack(">IBBHH", b[:10])
        check(1 <= span <= 240 and kind in (0, 1), "REPAIR head")
        o = 10
        members = list(range(span))
        if kind == 1:
            size = (span + 7) // 8
            bits = int.from_bytes(b[o:o + size], "little")
            members = [i for i in range(span) if (bits >> i) & 1]
            check(bits >> span == 0 and 0 < len(members) < span, "REPAIR bitmap")
            o += size
        symbol = b[o:]
        check(6 <= len(symbol) <= 1328, "REPAIR symbol")
        return "REPAIR base=%d span=%d members=%s seed=%d hold_ms=%d symbol=%s" % (
            base, span, ",".join(map(str, members)), seed, hold, symbol.hex())
    if t == 28:
        highest, received, silent, age, missing = struct.unpack(">QQQHQ", b[:34])
        bitmap = b[34:]
        check(highest < 2 ** 64 - 1 and max(received, silent, missing) <= highest + 1, "REPORT")
        check(len(bitmap) <= min(128, max(0, highest - missing + 7) // 8), "REPORT bitmap")
        return "REPORT highest=%d received=%d silent=%d age_ms=%d missing=%d bitmap=%s" % (
            highest, received, silent, age, missing, bitmap.hex())
    if t == 29:
        n = b[0]
        check(n <= 32 and len(b) >= 1 + 18 * n, "REGISTER6")  # more may follow
        return "REGISTER6 endpoints=" + endpoints6(b[1:1 + 18 * n])
    if t == 30:
        ip, n = socket.inet_ntoa(b[:4]), b[4]
        check(n <= 32 and len(b) >= 5 + 18 * n, "PEER6")  # more may follow
        return "PEER6 ip=%s endpoints=%s" % (ip, endpoints6(b[5:5 + 18 * n]))
    if t == 31:
        check(len(b) >= 4, "CAPS")  # more may follow
        return "CAPS flags=%d" % struct.unpack(">I", b[:4])[0]
    raise AssertionError("unknown message type %d" % t)


# ----- section 8: repair -----


def gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return r


def coefficient(seed, counter):
    x = (seed * 2654435761 ^ (counter & 0xFFFFFFFF) * 2246822519) & 0xFFFFFFFF
    x ^= x >> 15
    x = x * 2654435761 & 0xFFFFFFFF
    x ^= x >> 13
    return x % 255 + 1


# ----- section 13: join strings and mesh.secrets -----


def base64url(text):
    check(len(text) == 43, "length of a key in a join string")
    return base64.urlsafe_b64decode(text + "=")


def parse_join(s):
    check(s.startswith("meshd://"), "join string scheme")
    body, _, query = s[len("meshd://"):].partition("?")
    # (a `/` in the query belongs to the web address)
    parts = body.split("/")
    check(len(parts) in (3, 4), "join string parts")
    extra = dict(item.split("=", 1) for item in query.split("&")) if query else {}
    check(set(extra) <= {"tcp", "web"}, "join string query")
    return {"address": parts[0], "ca": base64url(parts[1]), "secret": base64url(parts[2]),
            "epoch": int(parts[3]) if len(parts) == 4 else 1, "extra": extra}


def parse_secrets(text):
    out = {}
    for line in text.split("\n"):
        if line and not line.startswith("#"):
            key, _, value = line.partition(" = ")
            out[key] = base64.b64decode(value.strip('"')) if value.startswith('"') else int(value)
    check(set(out) <= {"epoch", "current", "previous", "previous_not_after"}, "mesh.secrets keys")
    return out


# ----- section 14: the backup file -----


def open_backup(data, password):
    check(data[:9] == b"meshdbak\x01", "backup magic and version")
    log_n, r, p = data[9], data[10], data[11]
    check(10 <= log_n <= 17 and 1 <= r <= 8 and 1 <= p <= 4, "backup scrypt parameters")
    salt, nonce, head = data[12:28], data[28:40], data[:40]
    body, tag = data[40:-16], data[-16:]
    plain, tag_of = gcm(scrypt(password, salt, 1 << log_n, r, p), nonce, head, body)
    check(hmac.compare_digest(tag_of(body), tag), "backup tag")
    return plain


def entries(plain):
    created = struct.unpack(">Q", plain[:8])[0]
    out, o = {}, 8
    while o < len(plain):
        n = plain[o]
        name = plain[o + 1:o + 1 + n].decode("ascii")
        mode, length = struct.unpack(">HI", plain[o + 1 + n:o + 7 + n])
        o += 7 + n
        check(o + length <= len(plain), "backup entry " + name)
        check(name not in out, "backup entry twice: " + name)
        out[name] = (mode, plain[o:o + length])
        o += length
    return created, out


# ----- the checks -----


def read_hs1(packet):
    """What a responder takes: the type, an index and an ephemeral key alone."""
    check(len(packet) == 1 + 4 + 32 and packet[0] == 1, "HS1 with something in it")


def must_refuse(why, read):
    """The reading fails, and for the reason given."""
    try:
        read()
    except AssertionError as e:
        check(why in str(e), "refused for another reason: %s, not %s" % (e, why))
        return
    raise AssertionError("taken, though it must be refused: " + why)


def verify(v):
    h = bytes.fromhex
    k = v["keys"]
    now = int(k["time"])
    secret, ca_public = h(k["mesh_secret"]), h(k["ca_public"])
    same(ed_public(h(k["ca_seed"])), ca_public, "CA public key")
    private = {}
    for name in ("lighthouse", "alpha", "beta", "ephemeral_initiator", "ephemeral_responder"):
        private[name] = h(k[name + "_private"])
        same(public_of(private[name]), h(k[name + "_public"]), name + " public key")

    c = v["certificates"]
    certs = {n: decode_cert(h(c[n]), ca_public) for n in ("lighthouse", "alpha", "beta", "revoked")}
    version, serials = decode_crl(h(c["revocation_list"]), ca_public)
    same((version, serials), (1, [certs["revoked"]["serial"]]), "revocation list")
    for number, name in enumerate(("lighthouse", "alpha", "beta"), 1):
        cert = certs[name]
        same((cert["name"], cert["serial"], cert["ip"], cert["prefix"], cert["kind"]),
             (name, number, "10.77.0.%d" % number, 24, int(name == "lighthouse")), name)
        same(cert["key"], public_of(private[name]), name + " certificate key")
        check(cert["not_before"] <= now <= cert["not_after"], name + " validity")
    same((certs["alpha"]["exit"], certs["alpha"]["routes"]), (True, ["192.168.50.0/24"]), "alpha")
    digest = hashlib.sha256(b"alpha" + certs["alpha"]["key"]).hexdigest()[:16].upper()
    same("-".join(digest[i:i + 4] for i in range(0, 16, 4)), c["alpha_code"], "verification code")

    d = v["datagram"]
    for label in ("k_mask", "k_tag", "k_stream"):
        same(mac(secret, b"meshd-obfs-v4 " + label.encode()), h(d[label]), label)
    ts, packet, padding = open_datagram(secret, h(d["datagram"]))
    same((ts, packet, len(padding)), (now, h(d["packet"]), int(d["padding"])), "datagram")
    same(h(d["datagram"])[:24], h(d["nonce"]), "datagram nonce")
    same(packet, h(v["handshake"]["hs1"]), "the datagram carries HS1")
    k_for = mac(secret, b"meshd-obfs-v4 k_for")
    same(k_for, h(d["k_for"]), "k_for")
    for name, who in (("lighthouse", b"lighthouse"), ("alpha", bytes([10, 77, 0, 2]))):
        mark = mac(k_for, who)[:8]
        same(mark, h(d["mark_" + name]), "mark " + name)
        ts, again, padding = open_datagram(secret, h(d["datagram_for_" + name]))
        same((ts, again, padding[:8]), (now, packet, mark), "datagram for " + name)
        check(not any(padding[8:]), "the rest of the padding is zeros")

    # The handshake, made again from the private keys: byte for byte.
    messages, (to_responder, to_initiator) = noise_xx(
        private["alpha"], private["ephemeral_initiator"],
        private["lighthouse"], private["ephemeral_responder"],
        h(c["lighthouse"]), h(c["alpha"]))
    hs = v["handshake"]
    init_index = struct.pack(">I", 0x01020304)
    resp_index = struct.pack(">I", 0x0A0B0C0D)
    same(h(hs["hs1"]), b"\x01" + init_index + messages[0], "HS1")
    same(h(hs["hs2"]), b"\x02" + resp_index + init_index + messages[1], "HS2")
    same(h(hs["hs3"]), b"\x03" + resp_index + messages[2], "HS3")

    e = v["enrollment"]
    alpha_public = public_of(private["alpha"])
    same(h(e["request"]), b"\x10" + alpha_public + b"\x05alpha", "ENROLL_REQUEST")
    same(h(e["pending"]), b"\x11", "ENROLL_PENDING")
    same(h(e["issued"]), b"\x12" + h(c["alpha"]), "ENROLL_ISSUED")
    same(h(e["taken"]), b"\x13", "ENROLL_TAKEN")
    same(h(e["cover_frame"]), b"\xfe", "cover frame")

    plains = {}
    for section, m in v.items():
        if not section.startswith("message_"):
            continue
        number = int(section[len("message_"):])
        packet = h(m["data_packet"])
        kind, index, counter = struct.unpack(">BIQ", packet[:13])
        check(m["from"] in ("initiator", "responder"), section + " from")
        node = m["from"] == "initiator"
        same((kind, index, counter),
             (4, 0x0A0B0C0D if node else 0x01020304, int(m["counter"])), section + " header")
        plain = aead_open(to_responder if node else to_initiator, counter, b"", packet[13:])
        same(plain, h(m["plain"]), section + " inside its DATA packet")
        same(plain[0], number, section + " type byte")
        same(fields(plain), m["fields"], section)
        plains[number] = plain
    same(sorted(plains), [0, 1, 2] + list(range(10, 32)), "one of every message")

    for number in (29, 30, 31):
        longer = v["longer_%d" % number]
        plain = h(longer["plain"])
        same(plain, plains[number] + b"\xff\x00\x07", "longer %d" % number)
        same(fields(plain), longer["fields"], "longer %d: the rest is ignored" % number)
        same(longer["fields"], v["message_%d" % number]["fields"], "longer %d" % number)

    n = v["node_list"]
    same(endpoints4(plains[10][6:]), n["endpoints"], "the node's endpoints")
    cert = h(n["cert"])
    same(decode_cert(cert, ca_public)["ip"], n["mesh_ip"], "the node's mesh IP")
    second = h(n["second_cert"])
    same(decode_cert(second, ca_public)["ip"], n["second_mesh_ip"], "the second node's mesh IP")
    nodes = [(n["mesh_ip"], cert, n["endpoints"]),
             (n["second_mesh_ip"], second, n["second_endpoints"])]
    check(socket.inet_aton(nodes[0][0]) > socket.inet_aton(nodes[1][0]),
          "the file gives the higher mesh IP first, so that the order shows")
    listed = b""
    for ip, c_, endpoints in sorted(nodes, key=lambda node: socket.inet_aton(node[0])):
        eps = b"".join(socket.inet_aton(a) + struct.pack(">H", int(p))
                       for a, p in (x.split(":") for x in endpoints.split(",")))
        listed += struct.pack(">Q", len(c_)) + c_ + struct.pack(">Q", len(eps) // 6) + eps
    same(hashlib.sha256(listed).digest()[:16], h(n["digest"]), "node list digest")

    # the IPv6 mesh address
    a = v["ipv6_address"]
    digest = hashlib.blake2s(b"meshd-ula-v1" + h(v["keys"]["ca_public"])).digest()
    address = b"\xfd" + digest[:5] + bytes(6) + socket.inet_aton(a["mesh_ip"])
    same(socket.inet_pton(socket.AF_INET6, a["address"]), address, "IPv6 mesh address")

    r = v["repair"]
    seed = int(r["seed"])
    sent = int(r["sent_at_counter"])
    base, span = struct.unpack(">IB", plains[27][1:6])
    back = (sent - base) & 0xFFFFFFFF
    check(span <= back < 4096, "the counters the REPAIR covers")
    same((sent, sent - back, span), (102, 100, 2), "REPAIR counters")
    over = [100, 101]
    same(bytes(coefficient(seed, x) for x in over), h(r["coefficients"]), "coefficients")
    total = bytearray()
    for fseq, (counter, name) in enumerate(zip(over, ("packet_at_100", "packet_at_101"))):
        packet = h(r[name])
        symbol = struct.pack(">HBH", len(packet), 1, fseq) + packet
        total.extend(bytes(max(0, len(symbol) - len(total))))
        for i, b in enumerate(symbol):
            total[i] ^= gf_mul(coefficient(seed, counter), b)
    same(bytes(total), h(r["symbol"]), "repair symbol")
    same(plains[27][-len(total):], bytes(total), "the symbol in REPAIR")

    r, b = v["repair"], v["repair_bitmap"]
    plain = h(b["plain"])
    same(fields(plain), b["fields"], "repair_bitmap")
    base, span, kind = struct.unpack(">IBB", plain[1:7])
    same((base, span, kind, plain[11]), (100, 3, 1, 0b101), "REPAIR with a bitmap")
    same(int(b["sent_at_counter"]), 103, "REPAIR with a bitmap, its counter")
    same(bytes(coefficient(seed, x) for x in (100, 102)), h(b["coefficients"]), "coefficients")
    total = bytearray()
    for fseq, (counter, name) in enumerate(((100, "packet_at_100"), (102, "packet_at_101"))):
        packet = h(r[name])
        symbol = struct.pack(">HBH", len(packet), 1, fseq) + packet
        total.extend(bytes(max(0, len(symbol) - len(total))))
        for i, x in enumerate(symbol):
            total[i] ^= gf_mul(coefficient(seed, counter), x)
    same(plain[12:], bytes(total), "the symbol in REPAIR with a bitmap")

    refused = {name: h(value) for name, value in v["refused"].items()}
    bad = refused.pop("datagram_tag")
    open_datagram(secret, bad[:-1] + bytes([bad[-1] ^ 1]))  # the same, put right
    must_refuse("datagram tag", lambda: open_datagram(secret, bad))
    bad = refused.pop("hs1_payload")
    check(bad[:-1] == h(hs["hs1"]), "hs1_payload is HS1 and one byte")
    must_refuse("HS1", lambda: read_hs1(bad))
    read_hs1(bad[:-1])
    bad = refused.pop("certificate_flag")
    check(ed_verify(ca_public, b"meshd-cert-v1" + bad[:-64], bad[-64:]), "its signature is good")
    must_refuse("certificate form", lambda: decode_cert(bad, ca_public))
    bad = refused.pop("revocation_list_order")
    check(ed_verify(ca_public, b"meshd-crl-v1" + bad[:-64], bad[-64:]), "its signature is good")
    must_refuse("revocation list order", lambda: decode_crl(bad, ca_public))
    bad = refused.pop("relay_padding")
    fields(bad[:-1] + b"\0")
    must_refuse("RELAY", lambda: fields(bad))
    bad = refused.pop("report_bitmap")
    fields(bad[:-1])
    must_refuse("REPORT", lambda: fields(bad))
    same(refused, {}, "a refused case that is not checked")

    t = v["tcp"]
    k_stream = mac(secret, b"meshd-obfs-v4 k_stream")
    for side, way in (("client", b"c2s"), ("server", b"s2c")):
        stream = h(t[side + "_stream"])
        want = [h(t["%s_datagram_%d" % (side, i)]) for i in range(2)]
        masks = xchacha20(mac(k_stream, b"meshd-stream " + way), stream[:24], bytes(4))
        o = 24
        for i, datagram in enumerate(want):
            length = struct.unpack(">H", bytes(a ^ b for a, b in zip(stream[o:o + 2], masks[2 * i:])))[0]
            same(stream[o + 2:o + 2 + length], datagram, "%s frame %d" % (side, i))
            open_datagram(secret, datagram)
            o += 2 + length
        same(o, len(stream), side + " stream length")

    s = v["https"]
    lines = s["request"].split("\r\n")
    same(lines[0], "GET %s HTTP/1.1" % s["path"], "request line")
    check(s["request"].endswith("\r\n\r\n") and len(s["request"]) <= 8192, "request head")
    headers = dict(line.split(": ", 1) for line in lines[1:] if line)
    same((headers["Upgrade"], headers["Sec-WebSocket-Version"]), ("websocket", "13"), "upgrade")
    want = s["request"].replace("198.51.100.7", "2001:db8::7")
    same(s["request_ipv6"], want, "the request of a visitor on IPv6")
    for request, family, address in ((s["request"], socket.AF_INET, "198.51.100.7"),
                                     (s["request_ipv6"], socket.AF_INET6, "2001:db8::7")):
        named = [x for x in request.split("\r\n") if x.startswith("X-Forwarded-For: ")]
        same(socket.inet_pton(family, named[-1].split(",")[-1].split(": ")[-1]),
             socket.inet_pton(family, address), "X-Forwarded-For")
    accept = base64.b64encode(hashlib.sha1(
        (headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
    same(s["response"].split("\r\n"),
         ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade",
          "Sec-WebSocket-Accept: " + accept.decode(), "", ""], "the answer to the upgrade")

    j = v["join_strings"]
    want = {"ipv6": ("[2001:db8::1]:51820", 1, {}),
            "plain": ("mesh.example.com:51820", 1, {}),
            "epoch_tcp": ("203.0.113.5:51820", 2, {"tcp": "8443"}),
            "web": ("mesh.example.com:51820", 3,
                    {"tcp": "8443", "web": "mesh.example.com/" + "A" * 24})}
    for name, (address, epoch, extra) in want.items():
        got = parse_join(j[name])
        same((got["address"], got["epoch"], got["extra"]), (address, epoch, extra), "join " + name)
        same((got["ca"], got["secret"]), (ca_public, secret), "join %s keys" % name)

    m = v["mesh_secrets"]
    got = parse_secrets(m["file"])
    same((got["epoch"], got["current"], got["previous"]),
         (2, h(m["current"]), h(m["previous"])), "mesh.secrets")

    b = v["backup"]
    data = h(b["file"])
    same((data[12:28], data[28:40]), (h(b["salt"]), h(b["nonce"])), "backup salt and nonce")
    plain = open_backup(data, b["password"].encode())
    same(plain, h(b["plain"]), "backup contents")
    created, files = entries(plain)
    same(created, now, "backup time")
    same(files["ca.key"][1], base64.b64encode(h(k["ca_seed"])) + b"\n", "ca.key")
    same(files["issued/alpha.cert"], (0o644, h(c["alpha"])), "issued/alpha.cert")
    same(files["crl"][1], h(c["revocation_list"]), "crl")
    for name, (mode, _) in files.items():
        check(name.count("/") <= 1 and ".." not in name and not name.startswith("/"), name)
        check(mode & ~0o777 == 0, name + " mode")


def write_files(v, out):
    """For trying other programs: the backup, its password, the join strings."""
    os.makedirs(out, exist_ok=True)

    def put(name, data):
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)

    put("backup", bytes.fromhex(v["backup"]["file"]))
    put("password", v["backup"]["password"].encode() + b"\n")
    put("join-strings", "".join(s + "\n" for s in v["join_strings"].values()).encode())


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--vectors", default=os.path.join(here, "vectors", "protocol.toml"))
    parser.add_argument("--files", metavar="DIR")
    args = parser.parse_args()
    v = load(args.vectors)
    try:
        verify(v)
    except (AssertionError, KeyError, IndexError, ValueError, struct.error) as err:
        print("vectors: FAILED: %s: %s" % (type(err).__name__, err))
        return 1
    print("vectors: %d sections read, all as docs/PROTOCOL.md says" % len(v))
    if args.files:
        write_files(v, args.files)
    return 0


if __name__ == "__main__":
    sys.exit(main())
