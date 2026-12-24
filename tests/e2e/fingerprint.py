#!/usr/bin/env python3
"""Compare meshd's ClientHello and WebSocket request with Chrome's, field by field.

    fingerprint.py [--warn] CHROME WEB_HELLO
    fingerprint.py selftest

The request (the headers of the HTTPS fallback's upgrade, order included) is
read by a second server that completes the handshake with a certificate made on
the spot, which Chrome is told to accept.

CHROME is a Chrome or Chrome for Testing binary, WEB_HELLO the built
examples/web_hello. Both connect to a capture server on localhost that reads the
ClientHello and closes. Chrome is launched several times with fresh profiles, and
again with a profile it has used before (which may have field trials applied), and
every different ClientHello it sends is a variant. meshd must send one of them.

Exit 0: it does. Exit 1: the differences are listed. With --warn, differences and a
failed capture are GitHub warnings and the exit status is 0.
Chrome is run as it is installed, managed policies included.
"""

import json
import os
import pathlib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

DOMAIN = "mesh.example.org"
GREASE = {0x0A0A + 0x1010 * i for i in range(16)}
ECH = 0xFE0D
FRESH_PROFILES = 5
HELLOS_PER_LAUNCH = 8
WARM_SECONDS = 45


def name(v):
    return "GREASE" if v in GREASE else hex(v)


def words(b):
    return [name(struct.unpack(">H", b[i : i + 2])[0]) for i in range(0, len(b), 2)]


def parse(record, ech_lengths=None):
    """The fields of a ClientHello that do not change from connection to connection."""
    d = record
    p = 5
    if d[p] != 1:
        raise ValueError("not a ClientHello")
    p += 4
    version = d[p : p + 2].hex()
    p += 2 + 32
    session_id = d[p]
    p += 1 + session_id
    n = struct.unpack(">H", d[p : p + 2])[0]
    p += 2
    ciphers = words(d[p : p + n])
    p += n
    p += 1 + d[p]
    end = p + 2 + struct.unpack(">H", d[p : p + 2])[0]
    p += 2
    extensions = []
    size = len(d)
    while p < end:
        kind, length = struct.unpack(">HH", d[p : p + 4])
        b = d[p + 4 : p + 4 + length]
        p += 4 + length
        if kind in GREASE:
            extensions.append(("GREASE", length))
            continue
        if kind == 10 or kind == 13:
            value = words(b[2:])
        elif kind == 43:
            value = words(b[1:])
        elif kind == 51:
            value, q = [], 2
            while q < len(b):
                group, klen = struct.unpack(">HH", b[q : q + 4])
                value.append([name(group), klen])
                q += 4 + klen
        elif kind == 0:
            value = b[5:].decode("latin1")
        elif kind == ECH:
            # GREASE ECH: a random payload of one of several lengths.
            value = ["type", b[0]]
            size -= length
            if ech_lengths is not None:
                ech_lengths.add(length)
        else:
            value = b.hex()
        extensions.append((str(kind), value))
    return {
        "record version": d[1:3].hex(),
        "version": version,
        "session id length": session_id,
        "ciphers": ciphers,
        "extensions": dict(sorted(e for e in extensions if e[0] != "GREASE")),
        "GREASE extensions": sorted(v for k, v in extensions if k == "GREASE"),
        "size without the ECH payload": size,
    }


def capture(start_client, ech_lengths, count=HELLOS_PER_LAUNCH, seconds=45):
    """Up to `count` ClientHellos for DOMAIN that the client sends over ALPN http/1.1."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    server.settimeout(0.5)
    found = []

    def read(conn):
        conn.settimeout(5)
        data = b""
        try:
            while len(data) < 5 or len(data) < 5 + struct.unpack(">H", data[3:5])[0]:
                chunk = conn.recv(8192)
                if not chunk:
                    return
                data += chunk
            lengths = set()
            hello = parse(data[: 5 + struct.unpack(">H", data[3:5])[0]], lengths)
            ext = hello["extensions"]
            # a WebSocket offers http/1.1 only; a page load would offer h2 too
            if ext.get("0") == DOMAIN and ext.get("16") == "000908687474702f312e31":
                found.append(hello)
                ech_lengths.update(lengths)
        except (OSError, ValueError, IndexError, struct.error):
            pass
        finally:
            conn.close()

    client = start_client(server.getsockname()[1])
    deadline = time.monotonic() + seconds
    try:
        while len(found) < count and time.monotonic() < deadline:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                if client.poll() is not None and count == 1:
                    break
                continue
            thread = threading.Thread(target=read, args=(conn,), daemon=True)
            thread.start()
            thread.join(6)
    finally:
        client.kill()
        client.wait()
        server.close()
    return found[:count]


def request_server(start_client, scratch, seconds=45):
    """The lines of the WebSocket request the client sends over TLS, or none."""
    cert, key = f"{scratch}/cert.pem", f"{scratch}/key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
         "-keyout", key, "-out", cert, "-subj", f"/CN={DOMAIN}",
         "-addext", f"subjectAltName=DNS:{DOMAIN}"],
        check=True, capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["http/1.1"])
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    server.settimeout(0.5)
    client = start_client(server.getsockname()[1])
    deadline = time.monotonic() + seconds
    try:
        while time.monotonic() < deadline:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            try:
                conn.settimeout(5)
                with context.wrap_socket(conn, server_side=True) as tls:
                    data = b""
                    while b"\r\n\r\n" not in data and len(data) < 16384:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                if data.startswith(b"GET /x "):
                    return data.decode("latin-1").split("\r\n\r\n")[0].split("\r\n")
            except OSError:
                conn.close()
    finally:
        client.kill()
        client.wait()
        server.close()
    return []


def chrome_request(chrome, scratch):
    def start(port):
        page = pathlib.Path(scratch, "request.html")
        page.write_text(
            f'<script>new WebSocket("wss://{DOMAIN}:{port}/x");</script>'
        )
        return chrome_command(
            chrome,
            f"{scratch}/request-profile",
            "--ignore-certificate-errors",
            f"--host-resolver-rules=MAP {DOMAIN} 127.0.0.1",
            page.as_uri(),
        )

    return request_server(start, scratch)


def request_fields(lines):
    """The request without what differs from one connection to the next."""
    out = [lines[0]]
    for line in lines[1:]:
        name, _, value = line.partition(":")
        value = value.strip()
        # ours is the site's own page asking; the capture's is a local file
        if name in ("Host", "Origin", "Sec-WebSocket-Key"):
            value = "..."
        # only the headless mode the capture runs in says so
        out.append(f"{name}: {value.replace('HeadlessChrome/', 'Chrome/')}")
    return out


def request_differences(chrome, meshd):
    a, b = request_fields(chrome), request_fields(meshd)
    if a == b:
        return []
    names = [[line.partition(":")[0] for line in r[1:]] for r in (a, b)]
    out = []
    if names[0] != names[1]:
        out.append(f"request headers: Chrome {names[0]}, meshd {names[1]}")
    out += [f"request: Chrome sends {line!r}, meshd does not" for line in a if line not in b]
    return out


def chrome_command(chrome, profile, *arguments):
    return subprocess.Popen(
        [
            chrome,
            "--headless=new",
            "--no-proxy-server",
            "--no-first-run",
            f"--user-data-dir={profile}",
            "--remote-debugging-port=0",
            *arguments,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def chrome_hellos(chrome, profile, scratch, ech_lengths):
    def start(port):
        page = pathlib.Path(scratch, "page.html")
        page.write_text(
            "<script>setInterval(function () {"
            f'new WebSocket("wss://{DOMAIN}:{port}/x");'
            "}, 300);</script>"
        )
        return chrome_command(
            chrome,
            profile,
            f"--host-resolver-rules=MAP {DOMAIN} 127.0.0.1",
            page.as_uri(),
        )

    return capture(start, ech_lengths)


def warm(chrome, profile):
    """Let Chrome run as usual for a while, so that it can fetch its field trial seed."""
    client = chrome_command(chrome, profile, "about:blank")
    time.sleep(WARM_SECONDS)
    client.terminate()  # not kill: the profile has to be written out
    try:
        client.wait(20)
    except subprocess.TimeoutExpired:
        client.kill()
        client.wait()
    seeded = [str(p.name) for p in pathlib.Path(profile).glob("*Seed*")]
    state = pathlib.Path(profile, "Local State")
    if state.exists():
        keys = json.loads(state.read_text(errors="replace"))
        seeded += [k for k in keys if k.startswith("variations")]
    print("field trial data in the used profile:", ", ".join(sorted(seeded)) or "none seen")


def meshd_hellos(program, ech_lengths):
    hellos = []
    for _ in range(HELLOS_PER_LAUNCH):

        def start(port):
            return subprocess.Popen(
                [program, f"127.0.0.1:{port}", DOMAIN], stdout=subprocess.DEVNULL
            )

        hellos += capture(start, ech_lengths, count=1, seconds=10)
    return hellos


def variants(hellos):
    """The different hellos, in the order they were first seen."""
    out = []
    for hello in hellos:
        if hello not in out:
            out.append(hello)
    return out


def unmatched(chrome, meshd):
    """meshd's variants that are not among Chrome's."""
    theirs = variants(chrome)
    return [hello for hello in variants(meshd) if hello not in theirs]


def differences(chrome, meshd):
    out = []
    for field in chrome:
        a, b = chrome[field], meshd[field]
        if field == "extensions":
            for kind in sorted(set(a) | set(b), key=int):
                if a.get(kind) != b.get(kind):
                    out.append(
                        f"extension {kind}: Chrome {json.dumps(a.get(kind))}, "
                        f"meshd {json.dumps(b.get(kind))}"
                    )
        elif a != b:
            out.append(f"{field}: Chrome {json.dumps(a)}, meshd {json.dumps(b)}")
    return out


def selftest():
    """The comparison, on made-up hellos: it must pass and fail when it should."""
    base = {"ciphers": ["a"], "extensions": {"0": "x", "65037": ["type", 0]}, "size": 9}
    padded = dict(base, extensions=dict(base["extensions"], **{"4832": "0000"}), size=15)
    other = dict(base, ciphers=["b"])
    assert variants([base, dict(base), padded]) == [base, padded]
    assert unmatched([base], [base, base]) == []
    assert unmatched([base, padded], [padded]) == []
    assert unmatched([base, padded], [base]) == []
    assert unmatched([base], [padded]) == [padded]
    assert unmatched([base], [base, other]) == [other]
    request = ["GET /x HTTP/1.1", "Host: a:1", "User-Agent: HeadlessChrome/1", "Sec-WebSocket-Key: a"]
    ours = ["GET /x HTTP/1.1", "Host: b", "User-Agent: Chrome/1", "Sec-WebSocket-Key: b"]
    assert request_differences(request, ours) == []
    assert request_differences(request, ours[:1] + ours[:0:-1]) != []
    assert request_differences(request, ours[:2] + ["User-Agent: Chrome/2"] + ours[3:]) == [
        "request: Chrome sends 'User-Agent: Chrome/1', meshd does not"
    ]
    assert differences(base, padded) == [
        'extension 4832: Chrome null, meshd "0000"',
        "size: Chrome 9, meshd 15",
    ]
    print("fingerprint.py selftest passed")


def report(lines, warn):
    """Print the differences; in warning mode also where GitHub shows them."""
    for line in lines:
        print(("::warning::" if warn else "") + line)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("### meshd's ClientHello against Chrome's\n\n")
            f.writelines(f"- {line}\n" for line in lines)


def compare(chrome, program):
    """The lines saying how meshd differs from this Chrome; none when it does not."""
    version = subprocess.run(
        [chrome, "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    print(version)
    theirs, their_ech = [], set()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        for n in range(FRESH_PROFILES):
            got = chrome_hellos(chrome, f"{scratch}/fresh{n}", scratch, their_ech)
            print(f"fresh profile {n + 1}: {len(got)} hellos, {len(variants(got))} variants")
            theirs += got
        used = f"{scratch}/used"
        warm(chrome, used)
        for n in range(2):
            got = chrome_hellos(chrome, used, scratch, their_ech)
            print(f"used profile, launch {n + 2}: {len(got)} hellos, {len(variants(got))} variants")
            theirs += got
        request = chrome_request(chrome, scratch)
    mine = subprocess.run(
        [program, "--request", f"{DOMAIN}:443"], capture_output=True, text=True, check=True
    ).stdout.strip().splitlines()
    if mine:
        mine[0] = mine[0].replace(" /AAAAAAAAAAAAAAAAAAAAAA ", " /x ")
    our_ech = set()
    ours = meshd_hellos(program, our_ech)
    if len(theirs) < HELLOS_PER_LAUNCH or len(ours) < HELLOS_PER_LAUNCH:
        return [f"capture failed: {len(theirs)} hellos from {version}, {len(ours)} from meshd"]

    seen = variants(theirs)
    print(f"Chrome sent {len(seen)} different ClientHellos in {len(theirs)} connections")
    print("Chrome variant 1:", json.dumps(seen[0], sort_keys=True))
    for n, other in enumerate(seen[1:], 2):
        for line in differences(seen[0], other):
            print(f"variant {n} against variant 1: {line.replace(', meshd ', ', then ')}")
    print("ECH payload lengths: Chrome", sorted(their_ech), "meshd", sorted(our_ech))

    out = []
    if not request:
        out.append(f"capture failed: {version} sent no WebSocket request")
    else:
        print("Chrome's request:", request_fields(request))
        out += [f"{version}: {line}" for line in request_differences(request, mine)]
    for hello in unmatched(theirs, ours):
        closest = min(seen, key=lambda c: len(differences(c, hello)))
        out += [f"{version}: {line}" for line in differences(closest, hello)]
    # the payload's length is drawn at random from a few: only a new one is a difference
    if our_ech - their_ech and len(theirs) >= 4 * HELLOS_PER_LAUNCH:
        out.append(f"ECH payload length that Chrome never sent: {sorted(our_ech - their_ech)}")
    return out


def main():
    args = sys.argv[1:]
    if args == ["selftest"]:
        return selftest()
    warn = args[:1] == ["--warn"]
    chrome, program = args[1:] if warn else args
    try:
        found = compare(chrome, program)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        found = [f"the comparison could not run: {e}"]
    if not found:
        print("the ClientHellos and the requests agree")
        return
    report(found, warn)
    if not warn:
        sys.exit(1)


if __name__ == "__main__":
    main()
