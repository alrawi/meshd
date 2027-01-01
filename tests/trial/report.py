"""Table of one scenario: per connection and phase, how many packets with data
left the card for it, and what the program was told.

  report.py DIR NAME
"""

import glob
import os
import re
import sys

d, name = sys.argv[1], sys.argv[2]
marks = [(float(t), p) for t, p in (x.split(" ", 1) for x in open(os.path.join(d, "marks")).read().splitlines())]


def phase(t):
    at = -1
    for i, (start, _) in enumerate(marks):
        if t >= start:
            at = i
    return at


sent, told = {}, {}
for f in glob.glob(os.path.join(d, "player*.log")):
    for line in open(f, errors="replace"):
        m = re.match(r"([\d.]+) rx (tcp|udp) .*?len=(\d+) b['\"](?:idle |GET /)?([\w-]+)", line)
        if m and int(m[3]) and m[4] != "ok":
            row = sent.setdefault(m[4], {})
            row[phase(float(m[1]))] = row.get(phase(float(m[1])), 0) + 1
for f in glob.glob(os.path.join(d, "*.log")):
    if os.path.basename(f).startswith(("player", "server")):
        continue
    for line in open(f, errors="replace"):
        m = re.match(r"([\d.]+) ([\w-]+) (.*)", line.rstrip())
        if m and m[2] != "server" and not m[3].startswith(("answered", "connected", "viable")):
            t = float(m[1])
            p = max(phase(t), 0)
            told.setdefault(m[2], []).append("%s+%.1fs %s" % (marks[p][1], t - marks[p][0], m[3][:90]))
print("==== table", name)
print("phases:", " | ".join("%d=%s" % (i, p) for i, (_, p) in enumerate(marks[:-1])))
for n in sorted(set(sent) | set(told)):
    counts = " ".join("%3d" % sent.get(n, {}).get(i, 0) for i in range(len(marks) - 1))
    print("%-22s [%s]  %s" % (n, counts, "; ".join(told.get(n, [])[:5])))
