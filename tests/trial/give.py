import socket
import sys
import threading

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen(4)


def serve(c, a):
    seen = b""
    while b"GIVE" not in seen:
        d = c.recv(100)
        if not d:
            return
        seen += d
    print("sending to", a, flush=True)
    c.sendall(b"x" * int(sys.argv[2]))
    print("all handed over", flush=True)
    c.settimeout(60)
    try:
        c.recv(100)
    except OSError:
        pass


while True:
    threading.Thread(target=serve, args=s.accept(), daemon=True).start()
