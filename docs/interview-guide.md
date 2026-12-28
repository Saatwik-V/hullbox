# Explaining Hullbox in an interview

A guide for talking about this project, in the order a conversation tends to go. Nothing
here is meant to be recited: the point is to understand each answer well enough to
say it in your own words and survive the follow-up question.

## The 30-second version

> Hullbox is a small container runtime I wrote in C, directly on Linux system calls. It
> starts a program in its own namespaces, with a user-namespace mapping so root inside is
> an unprivileged user on the host, an overlay file system, a seccomp allow-list, cgroup v2
> limits, and its own bridge network with port forwarding. There's no daemon. I tested it
> properly: 109 unit tests under sanitizers, 184 end-to-end checks on a GitHub runner,
> seeded fuzzers for the parsers and the importer, and a 37-check suite inside an Ubuntu
> 24.04 VM (x86-64; the earlier 28 also ran on arm64 under emulation) for the limits that
> need a real cgroup v2 kernel.

## The 2-minute version

Start from *why*: "I'd built a minimal runtime for a course. I wanted to go through the
parts a minimal one skips, because those are the parts that make containers actually
safe." Then the four ideas:

1. **What it sees**: namespaces (mount, PID, UTS, IPC, network, cgroup, user).
2. **Who it is**: user namespace; container root is host uid 100000.
3. **What it may do**: dropped capabilities, `no_new_privs`, an allow-list seccomp filter.
4. **What it may use**: cgroup v2 memory, process and CPU limits.

Then one decision you are proud of, and one bug you found. (Pick from *Stories* below.)

## A 5-minute live demo

Have a VM ready with `busybox` and `noble` images imported. Narrate each step by what it
proves, not by the command.

```console
# 1. Root that isn't root
$ sudo hullbox run --rm busybox sh -c 'id; cat /proc/self/uid_map'
uid=0(root)  ...  0 100000 65536
$ sudo hullbox run -d --name look busybox sleep 300
$ ps -eo pid,uid,cmd | grep "sleep 300"            # uid 100000 on the host

# 2. It can't hurt the host
$ sudo hullbox exec look sh -c 'mount -t tmpfs none /mnt; unshare -n true'    # both refused
$ sudo hullbox run --rm probe /bin/probe uring                                # denied by seccomp
$ sudo hullbox run --rm --seccomp off probe /bin/probe uring                  # allowed: the filter is what blocks it

# 3. Limits
$ sudo hullbox run --rm --memory 32m probe /bin/probe memhog 200; sudo hullbox ps -a
  exited (137, out of memory)
$ sudo hullbox run --rm --pids 20 probe /bin/probe forkbomb 200               # stops at 18

# 4. Network
$ sudo hullbox run -d --name web -p 8080:80 busybox sh -c 'echo hi > /index.html; exec httpd -f -p 80 -h /'
$ curl http://127.0.0.1:8080/
$ sudo nft list table ip hullbox                                              # the port map

# 5. It cleans up after a crash
$ sudo kill -9 $(pgrep -f "hullbox run.*--name look")
$ ps -eo cmd | grep "sleep 300"                                               # gone
$ sudo hullbox ps -a                                                          # look: dead
```

## Draw this when asked how it works

```
 hullbox run ──► MONITOR (root on host; one poll() loop)
                   │  1 create cgroup, set limits
                   │  2 clone3(NEWUSER|NEWNS|NEWPID|NEWUTS|NEWIPC[|NEWNET], INTO_CGROUP)
                   │  3 write uid_map / gid_map, build veth + nft rules
                   │  4 open the gate ───────────────┐
                   ▼                                  ▼
            owns logs, state, cleanup        INIT = pid 1  (setres*id, overlay mount,
                                                   │         pivot_root, drop caps,
                                                   │         no_new_privs, seccomp)
                                                   ▼
                                             YOUR PROGRAM = pid 2
```

## Questions, and answers you can give

### Fundamentals

**What is a container, really?**
An ordinary process with a restricted view (namespaces), restricted identity (user
namespace), restricted powers (capabilities, seccomp) and restricted resources (cgroups).
The kernel has no "container" object.

**How is it different from a VM?**
A VM runs its own kernel on virtual hardware; a container shares the host kernel. So
containers start in milliseconds and cost almost nothing, but a kernel bug can cross the
boundary. That's why defence in depth (user namespace, seccomp, capabilities) matters.

**Namespaces vs cgroups?**
Namespaces limit what a process can *see*; cgroups limit what it can *use*. Different
kernel features, different jobs. Neither provides security on its own.

**Why a user namespace? Docker didn't do this by default for years.**
Without one, root in the container *is* root on the host, held back only by capabilities
and filters. Any hole is catastrophic. With one, root in the container is uid 100000: a
breakout gets an unprivileged user. The cost is that host files need `chown` to be
writable, and I accept that.

### Design choices

**Why no daemon?**
A daemon is a single point of failure and a long-lived root process that talks to
untrusted clients. Here the process that starts the container *is* its monitor, so
there's nothing to restart, and its lifetime matches the container's. The cost is that
`ps`, `stop` and `exec` rebuild state from files and pidfds. (Show: the monitor start time
is stored with its pid, so a recycled pid is never signalled.)

**Why an allow-list seccomp filter instead of a block-list?**
A block-list has to name every dangerous call and quietly allows every call the kernel
adds later (`io_uring`, `clone3`, `mount_setattr` were all new once). An allow-list fails
safe: new calls are denied until I review them. Numbers above 462 return ENOSYS so
programs fall back instead of crashing.

**EPERM vs ENOSYS vs KILL?**
EPERM for "known and refused": programs handle it. ENOSYS for "too new for me": libc
falls back to an older call (`clone3` → `clone`). KILL only for a wrong architecture,
which is never legitimate. Returning EPERM for `clone3` would have broken thread creation
in newer glibc.

**Why can't seccomp just filter `clone3`'s flags?**
They are in a struct passed by pointer, and BPF can only see the registers. So `clone3`
returns ENOSYS and libc uses `clone`, whose flags are in a register where I can check them.

**Why not libseccomp?**
No dependency, and I can explain every instruction. The cost is that I have to test it
properly, which I do, including a differential test: run the same probe with the filter on
and off, so a pass means *the filter* blocked it, not a missing capability.

**Why `pivot_root` and not `chroot`?**
`chroot` only changes where `/` resolves for path lookups; a process with `CAP_SYS_CHROOT`
can often get back out. `pivot_root` swaps the namespace's actual root and I then unmount
the old one, so there's no path back. There's a test that runs the classic escape.

**What is the PID 1 problem?**
In a PID namespace, PID 1 has special rules: signals with no handler are ignored, and it
inherits orphans and must reap them. An ordinary program doesn't do either, so `docker
stop` would hang and zombies would pile up. I keep a tiny init as PID 1 that forwards
signals and reaps, and run the program as PID 2.

**How does `-p 8080:80` work?**
nftables DNAT. A map from (tcp, host port) to (container ip, port). One rule in
`prerouting` for traffic from outside; one in `output` for the host's own `127.0.0.1`
(which needs `route_localnet`); masquerade for the way out. Removing a container deletes
just its entries.

**How do you enforce a memory limit?**
`memory.max` in the container's cgroup; the kernel checks every allocation, so the limit
can't be overshot between samples. `memory.oom.group=1` makes an OOM kill take the whole
container, and I read `memory.events` afterwards to report "out of memory" instead of just
"killed".

**Why start the container directly inside the cgroup?**
`CLONE_INTO_CGROUP`. If I created it and then moved it, there'd be a window where it ran
unlimited, and a fork bomb could use it.

**Why is there a "gate" pipe?**
So no container code runs before the monitor has written the uid mapping, set up the
network and recorded the pid. The child blocks on the pipe; one byte releases it.

**How do you get an error out of a child that is about to `exec`?**
A pipe marked close-on-exec. If setup fails, the child writes `{step, errno}`. If `exec`
succeeds, the kernel closes the pipe, so the parent reads end-of-file. Success needs no
message and failure can't be mistaken for success.

### Security

**An image has `/etc/resolv.conf` as a symlink to `/etc/shadow`. What happens?**
Hullbox is root and bind-mounts its own `resolv.conf` over that path. If I resolved the
path the normal way, the kernel would follow the link out of the image and I would mount
over a *host* file. So image paths go through `openat2(RESOLVE_IN_ROOT)`, which treats the
image root as `/`, and I mount onto the file descriptor (`/proc/self/fd/N`) rather than a
path, so it can't change between check and use (a TOCTOU defence). I have tests with
hostile images.

**What can escape this?**
A kernel bug in a call I allow, a file system or network-stack bug. It runs as root, the
AppArmor profile is small (files, capabilities, mount, signals; I tried network rules and
they were not enforced on the kernel I tested, so I don't claim them), there's no SELinux,
and containers can still reach the LAN and the internet through NAT. That's documented in
`docs/security.md`.

**Would you run untrusted customers' code in this?**
No. For that I'd want a hardware boundary (Firecracker, gVisor). This is for programs
I trust *mostly*, where I want a compromise to stay contained.

### Testing

**How do you know the filter blocks what you say it does?**
Each test runs twice: filter on (expect "denied") and `--seccomp off` (expect "allowed").
Without the second half a test could pass because the capability was dropped.

**How do you test cgroup limits when your CI has cgroup v1?**
I boot Ubuntu's own 6.8 kernel in QEMU with a minimal initramfs, and assert on real
behaviour: a 32 MB container allocating 200 MB is OOM-killed and reported; `--pids 20`
stops a fork bomb at 18; `--cpus 0.5` gets about half a core and is throttled. I ran it
for both x86-64 and arm64.

**What did the tests find?** See *Stories*.

## Stories (pick one or two)

**1. The parent-death signal that silently turned off.**
I wanted a killed monitor to take its container with it, so the container's init asks the
kernel for `SIGKILL` when its parent dies (`PR_SET_PDEATHSIG`). My test killed the monitor
with `kill -9` and then checked nothing was left. Something was. The cause: the kernel
*clears* that signal whenever a process changes credentials, and I set it just *before*
becoming root in the user namespace. One line moved fixed it. The lesson I'd tell: the
test existed because I'd listed "crash safety" as a requirement, not because I expected a
bug. Plenty of runtimes have this class of bug and never find it.

**2. `dup` wasn't on the allow-list.**
Everything passed on busybox. Then I imported a real Ubuntu root file system and `su`
died with "write error: Operation not permitted". A `strace` showed `dup(1)` returning
EPERM: one of ~300 calls, missing, and no test had used it. I added `dup` and `mknod`,
then wrote a probe that makes 69 everyday system calls (pipes, epoll, threads, fifos…)
and fails if any is refused, and checked it *fails against the old list*. A bug found
by real software becomes a regression test.

**3. Hard links shifted twice.**
Importing a real Ubuntu image failed: "gunzip is owned by 100000". `gzip` and `gunzip` are
one inode with two names, and my ownership shift ran once per *name*. Fix: remember
inodes already done. It only showed up with a real distribution, which is why I went and
imported one.

**4. A static buffer, and `nsenter` running itself.**
A helper returned a pointer into a shared buffer. Asking for two tool paths in one
expression (`nsenter ... ip -batch`) made `nsenter` try to run `nsenter`. I made it a
per-name cache, and also made tool errors surface the tool's own message instead of
"failed", because the debugging took too long without it.

## Honest limits (say them first; it builds trust)

* Needs root; containers share the host kernel; a small AppArmor profile and no SELinux;
  no egress filtering; plain tar images without signatures; no disk quotas.
* The *whole* integration suite has run on x86-64 only (a GitHub runner on the 7.0 Azure
  kernel, and my sandbox); on arm64 only the 28-check VM suite (emulated) has run so far.
  Nothing has run on bare metal.
* It has had one author and no external review.

## What I'd do next

Done since the first version: an AppArmor profile at `exec`, a per-container nftables
policy (containers cannot reach each other or host services unless `--link` or
`--allow-host`), and seeded fuzzers for the parsers and the importer.

1. In-process tar extraction with `openat2` instead of shelling out to `tar` as root.
2. `--cap-add` / `--cap-drop` and a per-container seccomp profile file.
3. Disk quotas.
4. Rootless mode (`newuidmap`, `slirp4netns`).
5. A coverage-guided fuzzer, and AppArmor network rules on a kernel that enforces them.

## Resume bullets (pick what's true for what you did)

* Built a Linux container runtime in C (~4,900 lines, no dependencies) using namespaces,
  `clone3`, overlayfs, `pivot_root`, cgroup v2, nftables and a hand-written seccomp-BPF
  allow-list; user-namespace mapping keeps container root unprivileged on the host.
* Designed tests that prove isolation rather than assume it: differential seccomp tests,
  hostile-image and tarball tests, crash-cleanup tests, and a QEMU harness that boots
  Ubuntu 24.04's kernel (x86-64, and arm64 under emulation) to verify resource limits
  (184 integration checks on CI, 37 in the VM, 109 sanitizer-checked unit tests, seeded fuzzers).
* Found and fixed kernel-interaction bugs (credential changes clearing the parent-death
  signal, missing syscall in the allow-list, hard-link ownership shift) by running real
  distribution root file systems.

## One-line answers for quick-fire rounds

| Question | Answer |
| --- | --- |
| Which syscall creates a namespace? | `clone`/`clone3` with `CLONE_NEW*`, or `unshare`; `setns` joins one. |
| What does `no_new_privs` do? | `execve` can never gain privilege (setuid, file caps); required for unprivileged seccomp. |
| What is `CAP_SYS_ADMIN`? | The "everything else" capability: mount, namespaces, many ioctls. Dropped here. |
| What does overlayfs do? | Stacks read-only lower directories under a writable upper; deletes are "whiteouts". |
| What is a veth pair? | Two virtual NICs wired back-to-back; one end in the container, one on the bridge. |
| Why `MS_PRIVATE` on all mounts? | Otherwise container mounts propagate to the host's mount namespace. |
| What is a pidfd? | A file descriptor that refers to one exact process, immune to pid reuse. |
| What's `signalfd` for? | Turn signals into readable events in the `poll()` loop: no handlers, no races. |
| What's the OOM score here? | cgroup OOM: `memory.max` hit → kernel kills inside the group (`oom.group=1`: all of it). |
