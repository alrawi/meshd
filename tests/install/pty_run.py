#!/usr/bin/env python3
"""Run a command on a real pseudo-terminal and answer its prompts.

usage: pty_run.py TRANSCRIPT SCRIPTFILE -- command [args...]

SCRIPTFILE has one step per line: EXPECT<TAB>ACTION. EXPECT is a substring to
wait for in the output (searched after the previous match); ACTION is the text
to send (a newline is appended), or one of the words %CTRL-C%, %HUP%, %WAIT%.
Lines starting with # are ignored. The transcript (ANSI stripped, CRs removed)
is written to TRANSCRIPT. Exit status: the child's, 124 on a timeout, 125 when
a prompt never appeared (the transcript says which), 126 when the terminal was
left with echo off after the child exited.
"""
import os, pty, re, select, signal, sys, termios, time

def main():
    transcript, script = sys.argv[1], sys.argv[2]
    cmd = sys.argv[sys.argv.index("--") + 1:]
    steps = []
    for line in open(script, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        exp, _, act = line.partition("\t")
        steps.append((exp, act))
    timeout = float(os.environ.get("PTY_TIMEOUT", "90"))
    pid, fd = pty.fork()
    if pid == 0:
        # a runner started in the background has SIGINT ignored, and a shell
        # cannot trap a signal that was ignored when it started
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        os.execvp(cmd[0], cmd)
    buf = b""
    pos = 0
    deadline = time.time() + timeout
    status = None
    missing = None
    def strip(b):
        t = b.decode("utf-8", "replace").replace("\r", "")
        return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", t)
    for exp, act in steps:
        while True:
            text = strip(buf)
            i = text.find(exp, pos) if exp else pos
            if i >= 0:
                pos = i + len(exp)
                break
            if time.time() > deadline:
                missing = exp; break
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    d = os.read(fd, 4096)
                except OSError:
                    d = b""
                if not d:
                    missing = exp; break
                buf += d
            else:
                done, st = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = st; missing = exp; break
        if missing is not None:
            break
        time.sleep(0.15)
        if act == "%HUP%":
            os.kill(pid, signal.SIGHUP)
            # dash runs the trap only once its `read` returns; bash (macOS
            # /bin/sh) runs it at once and is gone by then (EIO)
            time.sleep(0.3)
            try:
                os.write(fd, b"\n")
            except OSError:
                pass
        elif act == "%CTRL-C%":
            os.write(fd, b"\x03")
        elif act == "%WAIT%":
            pass
        else:
            os.write(fd, act.encode() + b"\n")
    # drain until exit
    echo_ok = True
    while status is None:
        if time.time() > deadline:
            os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0)
            open(transcript, "w").write(strip(buf) + "\n[pty_run: timeout]\n")
            return 124
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                d = os.read(fd, 4096)
            except OSError:
                d = b""
            if d:
                buf += d
                continue
        done, st = os.waitpid(pid, os.WNOHANG)
        if done:
            status = st
    # read what is left
    try:
        while True:
            r, _, _ = select.select([fd], [], [], 0.2)
            if not r: break
            d = os.read(fd, 4096)
            if not d: break
            buf += d
    except OSError:
        pass
    try:
        echo_ok = bool(termios.tcgetattr(fd)[3] & termios.ECHO)
    except termios.error:
        echo_ok = True
    out = strip(buf)
    if missing is not None:
        out += "\n[pty_run: prompt never appeared: %r]\n" % missing
    open(transcript, "w", encoding="utf-8").write(out)
    if missing is not None:
        return 125
    if not echo_ok:
        return 126
    return os.waitstatus_to_exitcode(status)

sys.exit(main())
