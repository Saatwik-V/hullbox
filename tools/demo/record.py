#!/usr/bin/env python3
"""Runs tools/demo/session.txt in a real shell on a pseudo-terminal and writes an
asciicast (v2) file: a header line, then [seconds, "o", text] events.

Usage: sudo python3 tools/demo/record.py OUT.cast [--hullbox PATH] [--cols 96 --rows 28]
Everything shown is the real output of the real commands: nothing is replayed or faked.
The typing is simulated only in its speed (the keys are sent to the shell one by one).
"""
import argparse, json, os, pty, select, struct, fcntl, termios, time, sys, subprocess

p = argparse.ArgumentParser()
p.add_argument("out")
p.add_argument("--session", default=os.path.join(os.path.dirname(__file__), "session.txt"))
p.add_argument("--hullbox", default="build/hullbox")
p.add_argument("--workdir", default=".")
p.add_argument("--cols", type=int, default=110)
p.add_argument("--rows", type=int, default=28)
p.add_argument("--key-delay", type=float, default=0.03)
a = p.parse_args()


def inside_cwd(path):
    """The files this tool reads and writes are the repository's own: refuse any other place."""
    full = os.path.realpath(path)
    root = os.path.realpath(os.getcwd())
    if full != root and not full.startswith(root + os.sep):
        sys.exit("refusing a path outside the current directory: %s" % path)
    return full


a.out = inside_cwd(a.out)
a.session = inside_cwd(a.session)
a.workdir = inside_cwd(a.workdir)
a.hullbox = inside_cwd(a.hullbox)

prompt = "\x1b[1;32mrunner\x1b[0m:\x1b[1;34mhullbox\x1b[0m# "
bindir = os.path.abspath(os.path.join(a.workdir, ".demo-bin"))
os.makedirs(bindir, exist_ok=True)
wrapper = os.path.join(bindir, "hullbox")
with open(wrapper, "w") as f:
    f.write('#!/bin/sh\nexec "%s" "$@"\n' % os.path.abspath(a.hullbox))
os.chmod(wrapper, 0o700)

steps = []
for line in open(a.session):
    line = line.rstrip("\n")
    if not line.strip() or (line.startswith("#") and not line.startswith("#!")):
        continue
    steps.append(line)

pid, fd = pty.fork()
if pid == 0:
    env = {"PATH": bindir + ":/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "TERM": "xterm-256color",
           "HOME": "/root", "PS1": "\\[\\e[1;32m\\]runner\\[\\e[0m\\]:\\[\\e[1;34m\\]hullbox\\[\\e[0m\\]# ",
           "LANG": "C.UTF-8"}
    for k in ("HULLBOX_ROOT",):
        if k in os.environ:
            env[k] = os.environ[k]
    os.chdir(a.workdir)
    os.execve("/bin/bash", ["bash", "--norc", "--noprofile", "-i"], env)

fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", a.rows, a.cols, 0, 0))
t0 = time.time()
events = []
buf = b""

def pump(timeout):
    """Read what the shell printed, for up to `timeout` seconds; True if the prompt is back."""
    global buf
    end = time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], max(0.0, min(0.05, end - time.time())))
        if r:
            try:
                data = os.read(fd, 65536)
            except OSError:
                return False
            if not data:
                return False
            events.append([round(time.time() - t0, 3), "o", data.decode("utf-8", "replace")])
            buf = (buf + data)[-200:]
    return True

def wait_prompt(limit):
    end = time.time() + limit
    while time.time() < end:
        pump(0.1)
        if buf.endswith(prompt.encode()):
            return True
    return False

assert wait_prompt(10), "no prompt"
for step in steps:
    pump(0.45)
    if step.startswith("#!"):
        text = "# " + step[2:].strip()
    else:
        text = step
    for ch in text:
        os.write(fd, ch.encode())
        pump(a.key_delay)
    pump(0.25)
    os.write(fd, b"\r")
    if not wait_prompt(90):
        print("timeout waiting for:", step, file=sys.stderr)
        break
pump(1.5)
os.write(fd, b"exit\r")
pump(0.5)

kernel = os.uname().release
header = {"version": 2, "width": a.cols, "height": a.rows, "timestamp": int(t0),
          "env": {"TERM": "xterm-256color"},
          "title": "Hullbox on %s (kernel %s)" % (os.environ.get("GITHUB_RUNNER_LABEL", "this machine"), kernel),
          "hullbox": {"kernel": kernel, "run": os.environ.get("GITHUB_RUN_ID", ""),
                      "commit": os.environ.get("GITHUB_SHA", "")}}
with open(a.out, "w") as f:
    f.write(json.dumps(header) + "\n")
    for e in events:
        f.write(json.dumps(e) + "\n")
print("recorded %d events, %.1f s" % (len(events), events[-1][0] if events else 0))
