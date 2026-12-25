#!/usr/bin/env python3
"""Drives `hullbox run -t` through a real pseudo-terminal and reports what the
program inside saw: that stdin is a tty, the window size, a resize, the exit code."""
import fcntl, os, pty, select, struct, sys, termios, time

hullbox = sys.argv[1]
pid, fd = pty.fork()
if pid == 0:
    os.execv(hullbox, [hullbox, "run", "-t", "--rm", "--no-limits", "--net", "none", "busybox", "/bin/sh"])


def winsize(rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def read(seconds=1.5):
    out, end = b"", time.time() + seconds
    while time.time() < end:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            out += data
    return out.decode(errors="replace")


def say(command, seconds=1.5):
    os.write(fd, command.encode() + b"\n")
    return read(seconds)


winsize(33, 101)
read(1.0)
first = say("tty; echo size $(stty size)")
print(first.replace("\r", ""))
winsize(50, 140)
time.sleep(0.5)
print(say("echo size $(stty size)").replace("\r", ""))
say("exit 3", 1.0)
_, status = os.waitpid(pid, 0)
print("exit", os.WEXITSTATUS(status))
