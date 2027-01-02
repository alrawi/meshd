"""macOS trial: a real QUIC library (aioquic) on both ends, sending all the time.

  quicpeer.py serve CERT KEY PORT
  quicpeer.py client NAME HOST IDLE_SECONDS [CARD]
"""

import asyncio
import select
import socket
import ssl
import sys
import time

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

ALPN = ["trial"]


def log(*words):
    print("%.3f" % time.time(), *words, flush=True)


class Server(QuicConnectionProtocol):
    def quic_event_received(self, event):
        if isinstance(event, events.StreamDataReceived):
            if not hasattr(self, "stream"):
                self.stream, self.name = event.stream_id, event.data.split()[0].decode()
                asyncio.ensure_future(self.tick())
        elif isinstance(event, events.ConnectionTerminated):
            log("server-side", getattr(self, "name", "?"), "terminated", repr(event.reason_phrase))
            self.gone = True

    async def tick(self):
        while not getattr(self, "gone", False):
            self._quic.send_stream_data(self.stream, b"tick\n")
            self.transmit()
            await asyncio.sleep(0.5)


async def run_server(cert, key, port):
    config = QuicConfiguration(is_client=False, alpn_protocols=ALPN, idle_timeout=600)
    config.load_cert_chain(cert, key)
    await serve("127.0.0.1", port, configuration=config, create_protocol=Server)
    log("server listening")
    await asyncio.Event().wait()


def client(name, host, idle, card=None):
    v6 = ":" in host
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    if card:
        # IP_BOUND_IF, IPV6_BOUND_IF (Darwin)
        s.setsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 125 if v6 else 25, socket.if_nametoindex(card))
    try:
        s.connect((host, 443))
    except OSError as e:
        return log(name, "connect-failed", e.strerror)
    s.setblocking(False)
    config = QuicConfiguration(is_client=True, alpn_protocols=ALPN, idle_timeout=idle, verify_mode=ssl.CERT_NONE)
    quic = QuicConnection(configuration=config)
    quic.connect((host, 443), now=time.monotonic())
    stream, n, due, up, heard, said = quic.get_next_available_stream_id(), 0, 0.0, False, None, set()

    def once(word):
        if word not in said:
            said.add(word)
            log(name, word)

    log(name, "opening from", s.getsockname()[0], s.getsockname()[1])
    while True:
        now = time.monotonic()
        if up and now >= due:
            n, due = n + 1, now + 0.5
            quic.send_stream_data(stream, b"%s %d\n" % (name.encode(), n))
        for data, _ in quic.datagrams_to_send(now=now):
            try:
                s.send(data)
            except OSError as e:
                once("send-error " + e.strerror)
        if select.select([s], [], [], 0.05)[0]:
            try:
                quic.receive_datagram(s.recv(65536), (host, 443), now=time.monotonic())
                heard = time.monotonic()
            except OSError as e:
                once("recv-error " + e.strerror)
        timer = quic.get_timer()
        if timer is not None and time.monotonic() >= timer:
            quic.handle_timer(now=time.monotonic())
        while (event := quic.next_event()) is not None:
            if isinstance(event, events.HandshakeCompleted):
                up = True
                log(name, "handshake done")
            elif isinstance(event, events.ConnectionTerminated):
                silent = time.monotonic() - heard if heard else -1
                return log(name, "DEAD", repr(event.reason_phrase), "after %.1f s of silence" % silent)


if sys.argv[1] == "serve":
    asyncio.run(run_server(sys.argv[2], sys.argv[3], int(sys.argv[4])))
else:
    client(sys.argv[2], sys.argv[3], float(sys.argv[4]), *sys.argv[5:])
