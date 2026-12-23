#!/usr/bin/env python3
"""Compare meshd's ClientHello with Chrome's, field by field.

    fingerprint.py CHROME WEB_HELLO

CHROME is a Chrome or Chrome for Testing binary, WEB_HELLO the built
examples/web_hello. Both connect to a capture server on localhost that reads the
ClientHello and closes. Exit 0: they agree. Exit 1: the differences are listed.
Chrome is run as it is installed, managed policies included.
"""

import json
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

DOMAIN = "mesh.example.org"
GREASE = {0x0A0A + 0x1010 * i for i in range(16)}
ECH = 0xFE0D


def name(v):
    return "GREASE" if v in GREASE else hex(v)


def words(b):
    return [name(struct.unpack(">H", b[i : i + 2])[0]) for i in range(0, len(b), 2)]


def parse(record):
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


def capture(start_client, seconds=30):
    """The first ClientHello for DOMAIN that the client sends over ALPN http/1.1."""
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
            hello = parse(data[: 5 + struct.unpack(">H", data[3:5])[0]])
            ext = hello["extensions"]
            # a WebSocket offers http/1.1 only; a page load would offer h2 too
            if ext.get("0") == DOMAIN and ext.get("16") == "000908687474702f312e31":
                found.append(hello)
        except (OSError, ValueError, IndexError, struct.error):
            pass
        finally:
            conn.close()

    client = start_client(server.getsockname()[1])
    deadline = time.monotonic() + seconds
    try:
        while not found and time.monotonic() < deadline:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            thread = threading.Thread(target=read, args=(conn,), daemon=True)
            thread.start()
            thread.join(6)
    finally:
        client.kill()
        client.wait()
        server.close()
    if not found:
        sys.exit("no ClientHello was captured")
    return found[0]


def chrome_hello(chrome, scratch):
    def start(port):
        page = pathlib.Path(scratch, "page.html")
        page.write_text(
            "<script>setInterval(function () {"
            f'new WebSocket("wss://{DOMAIN}:{port}/x");'
            "}, 500);</script>"
        )
        return subprocess.Popen(
            [
                chrome,
                "--headless=new",
                "--no-proxy-server",
                "--no-first-run",
                f"--user-data-dir={scratch}/profile",
                f"--host-resolver-rules=MAP {DOMAIN} 127.0.0.1",
                "--remote-debugging-port=0",
                page.as_uri(),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    return capture(start)


def meshd_hello(program):
    def start(port):
        return subprocess.Popen([program, f"127.0.0.1:{port}", DOMAIN])

    return capture(start)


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


def main():
    chrome, program = sys.argv[1], sys.argv[2]
    version = subprocess.run(
        [chrome, "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    print(version)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        theirs = chrome_hello(chrome, scratch)
    ours = meshd_hello(program)
    print("Chrome's extensions:", ", ".join(theirs["extensions"]))
    print("meshd's extensions: ", ", ".join(ours["extensions"]))
    found = differences(theirs, ours)
    for line in found:
        print("DIFFERENT", line)
    if found:
        sys.exit(1)
    print("the ClientHellos agree")


if __name__ == "__main__":
    main()
