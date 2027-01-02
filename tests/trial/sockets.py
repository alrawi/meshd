"""macOS trial: programs of this machine. Each SPEC is a connection of its own,
opened at once and used every half second:

  sockets.py NAME,KIND,DST,PORT[,if=CARD][,from=SOURCEPORT] ...
  sockets.py serve PORT

KIND: tcp, udp, idle (a TCP connection that only reads after its first line).
"""

import errno
import socket
import sys
import threading
import time

IP_BOUND_IF, IPV6_BOUND_IF = 25, 125  # Darwin
lock = threading.Lock()


def log(*words):
    with lock:
        print("%.3f" % time.time(), *words, flush=True)


def why(e):
    return errno.errorcode.get(e.errno, type(e).__name__) if e.errno else type(e).__name__


def run(spec):
    name, kind, dst, port, *rest = spec.split(",")
    options = dict(o.split("=") for o in rest)
    v6 = ":" in dst
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    try:
        if "if" in options:
            level, option = (socket.IPPROTO_IPV6, IPV6_BOUND_IF) if v6 else (socket.IPPROTO_IP, IP_BOUND_IF)
            s.setsockopt(level, option, socket.if_nametoindex(options["if"]))
        if "from" in options:
            s.bind(("::" if v6 else "0.0.0.0", int(options["from"])))
        s.settimeout(3)
        s.connect((dst, int(port)))
    except OSError as e:
        log(name, "connect-failed", why(e))
        return
    log(name, "connected from", s.getsockname()[0], s.getsockname()[1])
    s.settimeout(0.5)
    n, said, answered = 0, set(), False
    while True:
        try:
            if kind != "idle" or n == 0:
                n += 1
                s.send(b"%s %d\n" % (("idle " + name if kind == "idle" else name).encode(), n))
            got = s.recv(2000)
            if not got:
                log(name, "closed by the other end")
                return
            if not answered:
                log(name, "answered")
                answered = True
            if kind != "idle":
                time.sleep(0.5)
        except socket.timeout:
            answered = False
        except OSError as e:
            if why(e) not in said:
                log(name, "error", why(e), "after", n, "sends")
                said.add(why(e))
            if kind != "udp":
                return
            answered = False
            time.sleep(0.5)


def serve(port):
    def echo(c, a):
        log("server accepted", a[0], a[1])
        try:
            while True:
                d = c.recv(2000)
                if not d:
                    break
                log("server got", d.split()[0].decode(), "from", a[0])
                c.send(d)
        except OSError as e:
            log("server error", why(e), "from", a[0], a[1])

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    log("server listening")
    while True:
        threading.Thread(target=echo, args=s.accept(), daemon=True).start()


if sys.argv[1] == "serve":
    serve(int(sys.argv[2]))
threads = [threading.Thread(target=run, args=(a,), daemon=True) for a in sys.argv[1:]]
for t in threads:
    t.start()
while True:
    time.sleep(1)
