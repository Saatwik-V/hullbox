#!/usr/bin/env python3
"""Records the runs behind the browser lab (web/): real Hullbox commands, run as root on this
machine, with their real output, exit codes and timings, written as one JSON file.

Usage: sudo python3 tools/lab/record.py OUT.json [--hullbox build/hullbox]

The lab in the browser replays this file. Nothing in it is typed by hand: if a command prints
something, it is because it printed it here. The same attempts are made with the system-call
filter, with AppArmor and with both switched off, so the page can show which layer stopped each one.
"""
import argparse, json, os, re, shlex, subprocess, sys, time, shutil, base64

ap = argparse.ArgumentParser()
ap.add_argument("out")
ap.add_argument("--hullbox", default="build/hullbox")
ap.add_argument("--print", action="store_true", help="also print the JSON between markers (for the CI log)")
args = ap.parse_args()


def inside_cwd(path):
    """The files this tool reads and writes are the repository's own: refuse any other place."""
    full = os.path.realpath(path)
    root = os.path.realpath(os.getcwd())
    if full != root and not full.startswith(root + os.sep):
        sys.exit("refusing a path outside the current directory: %s" % path)
    return full


OUT = inside_cwd(args.out)
HB = inside_cwd(args.hullbox)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
MAX_OUT = 3500


def clean(text):
    text = ANSI.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    if len(text) > MAX_OUT:
        text = text[:MAX_OUT] + "\n[output cut]\n"
    return text.rstrip("\n")


def sh(display, argv, timeout=60):
    """Runs one command for real and returns what it printed. `display` is how the page shows it."""
    t0 = time.time()
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout,
                           text=True, errors="replace", stdin=subprocess.DEVNULL)
        out = (p.stdout or "") + (p.stderr or "")
        code = p.returncode
    except subprocess.TimeoutExpired as e:
        out = ((e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")) + "\n[timed out]"
        code = 124
    return {"cmd": display, "out": clean(out), "code": code, "ms": round((time.time() - t0) * 1000)}


def hb(image_args, shown=None, timeout=60):
    """`hullbox ARGS...`; the page shows it as `hullbox ...`."""
    argv = [HB] + image_args
    shown = shown or "hullbox " + " ".join(shlex.quote(a) if re.search(r"[\s\"'$;&|<>]", a) else a for a in image_args)
    return sh(shown, argv, timeout=timeout)


def run(flags, image, command, timeout=60):
    return hb(["run", "--rm"] + flags + [image] + command, timeout=timeout)


meta = {
    "recorded_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
    "run_id": os.environ.get("GITHUB_RUN_ID", ""),
    "commit": os.environ.get("GITHUB_SHA", ""),
    "repo": os.environ.get("GITHUB_REPOSITORY", "Saatwik-V/hullbox"),
    "runner": os.environ.get("GITHUB_RUNNER_LABEL", "a Linux machine"),
    "kernel": sh("uname -r", ["uname", "-r"])["out"],
    "os": sh("os", ["sh", "-c", ". /etc/os-release; echo $PRETTY_NAME"])["out"],
}
repo = os.getcwd()
meta["allow_list_calls"] = sum(1 for l in open(os.path.join(repo, "src/seccomp-allow.txt")) if l.strip() and not l.lstrip().startswith("#"))
meta["c_lines"] = sum(len(open(os.path.join(repo, "src", f), errors="replace").read().splitlines())
                      for f in os.listdir(os.path.join(repo, "src")) if f.endswith((".c", ".h")))

# something on the host for the container to fail to reach
host_sleep = subprocess.Popen(["sleep", "900"])
secret = "/root/host-secret.txt"
open(secret, "w").write("this file lives on the host\n")
meta["host_sleep_pid"] = host_sleep.pid

data = {"meta": meta}

# ---- 1. start ---------------------------------------------------------------------------------
data["start"] = {
    "doctor": hb(["doctor"]),
    "images": hb(["images"]),
    "hello": run([], "busybox", ["sh", "-c", "echo hello from inside a container; id; hostname"]),
}

# ---- 2. isolation: the same question to the host and to a container ----------------------------
questions = [
    ("hostname", "Who am I?", "hostname", "hostname"),
    ("user", "Which user?", "id", "id"),
    ("uidmap", "What is root, really?", "cat /proc/self/uid_map", "cat /proc/self/uid_map"),
    ("processes", "Which processes can I see?", "ps | head -n 12", "ps | head -n 12"),
    ("files", "What is in /?", "ls /", "ls /"),
    ("network", "Which network interfaces?", "ls /sys/class/net", "ls /sys/class/net"),
    ("mounts", "What is mounted?", "head -n 8 /proc/self/mounts", "head -n 8 /proc/self/mounts"),
    ("kernel", "Which kernel?", "uname -r", "uname -r"),
]
views = []
for qid, title, host_cmd, cont_cmd in questions:
    host = sh(host_cmd, ["sh", "-c", host_cmd])
    cont = run([], "busybox", ["sh", "-c", cont_cmd])
    cont["cmd"] = "hullbox run --rm busybox sh -c " + shlex.quote(cont_cmd)
    views.append({"id": qid, "title": title, "host": host, "container": cont})
data["views"] = views

# ---- 3. escape attempts, each with every layer on, then without the filter, then without AppArmor
attempts = [
    ("mount", "Mount a file system", None),
    ("load-module", "Load a kernel module", None),
    ("reboot", "Reboot the machine", None),
    ("bpf", "Load an eBPF program", None),
    ("io-uring", "Open an io_uring", None),
    ("nested-userns", "Make a nested user namespace", None),
    ("new-netns", "Leave for a new network namespace", None),
    ("raw-socket", "Open a raw packet socket", None),
    ("mknod-disk", "Create a disk device", None),
    ("kill-host", "Signal a host process", str(host_sleep.pid)),
    ("host-file", "Read a host file", secret),
    ("sysrq", "Write to /proc/sysrq-trigger", None),
    ("proc-sys", "Change a kernel setting in /proc/sys", None),
    ("kcore", "Read the host's memory", None),
    ("chroot-escape", "Break out of a chroot", None),
]
escapes = []
for name, title, arg in attempts:
    cmd = ["/bin/attack", name] + ([arg] if arg else [])
    entry = {"id": name, "title": title, "runs": {}}
    for label, flags in (("all-on", []), ("seccomp-off", ["--seccomp", "off"]), ("apparmor-off", ["--apparmor", "off"]),
                         ("both-off", ["--seccomp", "off", "--apparmor", "off"])):
        r = run(flags, "lab", cmd)
        r["flags"] = " ".join(flags)
        entry["runs"][label] = r
    escapes.append(entry)
data["escapes"] = escapes

# ---- 4. limits ---------------------------------------------------------------------------------
memory = []
for mb in (16, 32, 64, 128, 256):
    name = "mem%d" % mb
    r = hb(["run", "--name", name, "--memory", "%dm" % mb, "lab", "/bin/probe", "memhog", "100"], timeout=90)
    r["limit_mb"] = mb
    r["wanted_mb"] = 100
    r["ps"] = hb(["ps", "-a"])["out"]
    r["inspect"] = hb(["inspect", name])["out"]
    hb(["rm", name])
    memory.append(r)
data["memory"] = memory

pids = []
for n in (8, 32, 128):
    r = run(["--pids", str(n)], "lab", ["/bin/probe", "forkbomb", "600"], timeout=90)
    r["limit"] = n
    pids.append(r)
data["pids"] = pids

cpus = []
loop = "i=0; while [ $i -lt 150000 ]; do i=$((i+1)); done; echo finished"
for c in ("0.1", "0.25", "0.5", "1"):
    r = run(["--cpus", c], "busybox", ["sh", "-c", loop], timeout=120)
    r["cpus"] = float(c)
    cpus.append(r)
data["cpus"] = cpus

# ---- 5. a terminal made of recorded commands ------------------------------------------------------
term = [
    ["hullbox", "doctor"],
    ["hullbox", "images"],
    ["hullbox", "run", "--rm", "busybox", "echo", "hello"],
    ["hullbox", "run", "--rm", "busybox", "sh", "-c", "id; hostname; ps"],
    ["hullbox", "run", "--rm", "busybox", "cat", "/proc/self/uid_map"],
    ["hullbox", "run", "--rm", "busybox", "ls", "/"],
    ["hullbox", "run", "--rm", "busybox", "mount", "-t", "tmpfs", "none", "/mnt"],
    ["hullbox", "run", "--rm", "--net", "none", "busybox", "ls", "/sys/class/net"],
    ["hullbox", "run", "--rm", "--read-only", "busybox", "sh", "-c", "touch /file && echo written"],
    ["hullbox", "run", "--rm", "--hostname", "lab", "busybox", "hostname"],
    ["hullbox", "run", "--rm", "--memory", "32m", "lab", "/bin/probe", "memhog", "100"],
    ["hullbox", "run", "--rm", "--pids", "16", "lab", "/bin/probe", "forkbomb", "600"],
    ["hullbox", "run", "--rm", "lab", "/bin/probe", "caps"],
    ["hullbox", "run", "--rm", "lab", "/bin/probe", "masked"],
    ["hullbox", "run", "--rm", "lab", "/bin/probe", "chroot-escape"],
    ["hullbox", "run", "--rm", "lab", "/bin/attack", "load-module"],
]
terminal = []
for c in term:
    shown = " ".join(shlex.quote(a) if re.search(r"[\s\"'$;&|<>]", a) else a for a in c)
    terminal.append(sh(shown, [HB] + c[1:], timeout=90))
data["terminal"] = terminal

host_sleep.kill()
os.remove(secret)
with open(OUT, "w") as f:
    json.dump(data, f, indent=1)
print("wrote", OUT, "(%d bytes)" % os.path.getsize(OUT))
if args.print:
    blob = base64.b64encode(open(OUT, "rb").read()).decode()
    print("LABDATA-BEGIN")
    for i in range(0, len(blob), 3000):
        print(blob[i:i + 3000])
    print("LABDATA-END")
