#!/usr/bin/env python3
"""A local stand-in for GitHub releases and raw files, for the download tests.

usage: fake_release.py ROOT PORTFILE [ADDRESS]   (default 127.0.0.1)

ROOT/latest holds the latest tag (absent: no release yet), ROOT/dl/TAG/NAME the
release assets, ROOT/raw/REF/install.sh the raw script. Requests are logged to
ROOT/requests.log.
"""
import http.server, os, socketserver, sys, time

root, portfile = sys.argv[1], sys.argv[2]


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        with open(os.path.join(root, "requests.log"), "a") as f:
            f.write("%s %s\n" % (self.command, self.path))

    def reply(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if ".." in p:
            return self.reply(404)
        if p == "/releases/latest":
            try:
                tag = open(os.path.join(root, "latest")).read().strip()
                return self.reply(302, headers=[("Location", "/releases/tag/" + tag)])
            except OSError:
                return self.reply(302, headers=[("Location", "/releases")])
        if p == "/releases" or p.startswith("/releases/tag/"):
            return self.reply(200, b"ok")
        # "stall": a download is taken and then nothing comes
        if p.startswith("/releases/download/") and os.path.exists(os.path.join(root, "stall")):
            time.sleep(120)
            return
        for prefix, sub in (("/releases/download/", "dl"), ("/raw/", "raw")):
            if p.startswith(prefix):
                try:
                    with open(os.path.join(root, sub, p[len(prefix):]), "rb") as f:
                        return self.reply(200, f.read())
                except OSError:
                    return self.reply(404)
        self.reply(404)

    do_HEAD = do_GET


class Server(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind calls socket.getfqdn(), a reverse DNS lookup
        # that can take many seconds on a macOS CI runner.
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]


srv = Server((sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1", 0), H)
with open(portfile + ".tmp", "w") as f:
    f.write(str(srv.server_address[1]))
os.rename(portfile + ".tmp", portfile)
srv.serve_forever()
