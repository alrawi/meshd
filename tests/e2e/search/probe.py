# For the time of a search only. Every 5 s: does a new TLS connection to GitHub
# work, does one held from the start, which way goes the default route, and what
# do the runner's own TCP connections look like. Appends to the file given.
import http.client, socket, ssl, subprocess, sys, time

out = open(sys.argv[1], "a", buffering=1)
ctx = ssl.create_default_context()
HOSTS = ["github.com", "broker.actions.githubusercontent.com"]
held = {h: None for h in HOSTS}
used = {h: 0.0 for h in HOSTS}


def now():
    return time.strftime("%H:%M:%S", time.gmtime())


def short(e):
    return "%s:%s" % (type(e).__name__, str(e)[:60])


def new(host):
    t = time.time()
    try:
        with socket.create_connection((host, 443), timeout=4) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return "ok %.1fs" % (time.time() - t)
    except Exception as e:
        return short(e)


def old(host):
    if time.time() - used[host] < 20:
        return "-"
    used[host] = time.time()
    first = held[host] is None
    try:
        if first:
            held[host] = http.client.HTTPSConnection(host, timeout=4, context=ctx)
        held[host].request("HEAD", "/robots.txt")
        held[host].getresponse().read()
        return "opened" if first else "ok"
    except Exception as e:
        held[host].close()
        held[host] = None
        return short(e)


def run(*a):
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=4).stdout
    except Exception as e:
        return short(e)


def route():
    f = dict(l.strip().split(": ", 1) for l in run("route", "-n", "get", "default").splitlines() if ": " in l)
    return "%s via %s" % (f.get("interface", "none"), f.get("gateway", "-"))


def runner_tcp():
    pids = [l.split()[0] for l in run("ps", "-axo", "pid,command").splitlines() if "Runner.Worker" in l or "Runner.Listener" in l]
    if not pids:
        return "no runner process seen"
    rows = []
    for l in run("netstat", "-anv", "-p", "tcp").splitlines():
        f = l.split()
        if len(f) > 9 and f[0].startswith("tcp") and any(p in f[6:12] or any(x.endswith(":" + p) for x in f) for p in pids):
            rows.append("%s>%s %s rq=%s sq=%s" % (f[3], f[4].rsplit(".", 1)[-1], f[5], f[1], f[2]))
    return "; ".join(sorted(rows)) or "none listed"


last = ""
while True:
    line = " | ".join("%s new %s, held %s" % (h.split(".")[0], new(h), old(h)) for h in HOSTS)
    conns = runner_tcp()
    out.write("%s %s | default %s\n" % (now(), line, route()))
    if conns != last:
        out.write("%s runner tcp: %s\n" % (now(), conns))
        last = conns
    time.sleep(5)
