# How Hullbox works

This document follows one container from `hullbox run` to exit, then explains the
parts and the reasons for the main decisions. File names point into `src/`.

## What a container is

Linux has no "container" object. A container is an ordinary process that the kernel has
been asked to treat specially in four ways:

1. **What it can see** — namespaces give it its own view of mounts, process ids,
   hostname, IPC objects, network and cgroups.
2. **Who it is** — a user namespace maps its "root" to an unprivileged host user.
3. **What it may do** — capabilities, `no_new_privs` and a seccomp filter shrink its
   powers.
4. **What it may use** — a cgroup caps its memory, processes and CPU.

Everything else (images, `ps`, `exec`, networking glue) is bookkeeping around that.
Hullbox does the four things directly with system calls.

## The shape of the program

```
 you ── hullbox run ──► MONITOR (host, root) ──clone3──► INIT (pid 1 in the container)
                          │  poll() loop:                   │ forks
                          │  signals, output, deadlines     ▼
                          │                              YOUR PROGRAM (pid 2)
                          └─ owns: cgroup, veth, nft rules, log, state files
```

There is **no daemon**. The process you start is the monitor, or, with `-d`, a detached
copy of it. It stays alive for the life of the container, which is what lets it clean up
reliably: when the container ends, the monitor removes the cgroup, the virtual cable and
the port mappings, then writes the exit status. If the monitor is killed with `kill -9`,
the kernel kills the container too (see *Dying together*), and the next `ps` notices.

The other commands (`ps`, `stop`, `exec`, `logs`) never talk to the monitor. They read
the state files and use the kernel's own handles: a PID plus its start time identifies
the monitor, and `stop` signals it through a **pidfd**, so a recycled PID can never be
signalled by mistake.

## The life of `hullbox run`

### 1. Parse and prepare (`monitor.c`)

Options become a `struct run_opts`. The image is loaded, an id is generated (12 hex
characters from `getrandom`), the container directory is created under
`/var/lib/hullbox/containers/<id>`, and `meta` is written with status `created`. All
state is plain `key=value` text, written to a temp file and renamed so a reader never
sees half a file. Values are sanitised, so a command line containing a newline cannot
forge a `status=` line (there is a unit test for that).

### 2. The cgroup (`cgroup.c`)

If limits are on, Hullbox creates `/sys/fs/cgroup/hullbox/<id>` and writes
`pids.max`, `memory.max` (with `memory.oom.group=1` so an out-of-memory kill takes the
whole container, and `memory.swap.max=0` so the limit is honest), and `cpu.max`.

The container is then started **directly inside that cgroup** with `clone3`'s
`CLONE_INTO_CGROUP`. There is no moment where it runs unlimited, and no race between
"start" and "move into cgroup".

### 3. `clone3` and the gate (`container.c`)

One `clone3` call creates the child in new user, mount, PID, UTS and IPC namespaces
(plus network unless `--net host`). The child blocks on a **gate pipe**. Meanwhile the
monitor, which is still root on the host, does what the child cannot yet do for itself:

* writes the child's `uid_map` and `gid_map` (`0 100000 65536`),
* sets up the network from the outside (veth, IP address, port mappings),
* records the init pid in `meta`.

Only then does it write one byte into the gate. The gate means **no container code runs
before its limits, user mapping and network exist**.

The child learns about failure through a second pipe, the **report pipe**, marked
close-on-exec. If setup fails the child writes `{step, errno}` and the user sees
"container setup failed at: mount(overlay...): Permission denied". If `exec` succeeds,
the kernel closes the pipe silently — success needs no message. This is the standard
trick for getting an error out of a `fork`ed child.

### 4. Becoming root, safely

After the gate opens, the child calls `setgroups(0)`, `setresgid(0)`, `setresuid(0)`,
which in its user namespace make it root (host uid 100000). It then re-arms its
parent-death signal. **Order matters here:** a credential change makes the kernel clear
`PR_SET_PDEATHSIG`, so setting it before `setresuid` silently disables it. Hullbox got
this wrong at first; the test that kills the monitor with `kill -9` found it (see
*Bugs the tests found*).

### 5. The root file system (`rootfs.c`)

Inside its own mount namespace the child:

1. makes every mount private, so nothing it mounts is visible on the host;
2. mounts an **overlayfs**: the image's layers as read-only lower directories, a
   per-container `upper` directory for writes. The overlay is mounted inside the user
   namespace using the `userxattr` option, which stores overlay metadata in `user.*`
   attributes an unprivileged user may set;
3. bind-mounts the container's own `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf`
   and any volumes;
4. builds `/dev` from a tmpfs: `null`, `zero`, `full`, `random`, `urandom`, `tty` bound
   from the host, a **private devpts** (so the container's pseudo-terminals are its
   own), `/dev/shm`, and `/dev/ptmx` as a symlink to `pts/ptmx`;
5. mounts fresh `/proc` and a read-only `/sys`;
6. calls `pivot_root(".", ".")` and unmounts the old root with `MNT_DETACH`. This is
   stronger than `chroot`, which can be escaped; after `pivot_root` the old tree is
   gone from the namespace;
7. masks dangerous files: `/proc/kcore`, `keys`, `timer_list`, `sched_debug` and
   `latency_stats` are bound to `/dev/null`; `/proc/scsi` and `/sys/firmware` are
   covered with empty read-only tmpfs; `/proc/bus`, `fs`, `irq`, `sys` and `sysrq-trigger`
   are remounted read-only.

**The image is not trusted.** An image may contain `/etc -> /root` or
`/etc/resolv.conf -> /etc/shadow`. If Hullbox resolved `<root>/etc/resolv.conf` the normal
way, the kernel would follow the link out of the image onto the host and Hullbox, being
root, would bind-mount over a host file. So every path inside the image is opened with
`openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`, which treats the image root as the
top of the world, and the mount target is then addressed through the open descriptor
(`/proc/self/fd/N`) rather than by name, so it cannot change between the check and the use.
A symlink where Hullbox wants to bind a file is replaced. Tests build hostile images and
check the host directory stays untouched.

### 6. Privileges and the filter (`container.c`, `seccomp.c`)

Last, just before `exec`: capabilities are reduced to Docker's default 14 and the
**bounding set is dropped**, so even a setuid-root binary inside the container cannot
get more; `PR_SET_NO_NEW_PRIVS` is set (required for an unprivileged seccomp filter,
and it stops setuid escalation); the seccomp filter is loaded.

The filter is described in *The seccomp filter* below. Where the kernel has AppArmor,
the program is also put under a profile (*AppArmor* below) by writing `exec <profile>` to
`/proc/self/attr/apparmor/exec` just before the final `exec`; it takes effect on that exec.

### 7. Init and the program (`container.c`)

PID 1 in a container has two jobs the kernel gives it specially: signals sent to it are
ignored unless it installs handlers, and it inherits and must reap orphaned children. A
shell or a web server as PID 1 does neither. Hullbox keeps a **tiny init** as PID 1 and
runs your program as PID 2. The init uses `sigwaitinfo` to forward SIGTERM, SIGINT,
SIGHUP and friends to the program, and reaps zombies. `ps` shows it as
`hullbox-init <id>` (the process title is overwritten in place).

### 8. The monitor's loop (`monitor.c`)

A single-threaded `poll()` loop with a `signalfd` handles everything: the program's
output (written to the log, and echoed in the foreground), your stdin when there is a
terminal, `SIGCHLD`, `SIGTERM`, and timers for the stop grace period. One thread means no
locks and no races between the monitor's own handlers. When init exits, the monitor
reads `memory.events` to see whether the OOM killer was involved (reported as
`exited (137, out of memory)`), takes the final memory numbers, tears down network and
cgroup, and saves the exit code.

## Stopping

`hullbox stop` finds the monitor by pid **and start time**, opens a pidfd and sends
SIGTERM. The monitor tells init to forward SIGTERM to your program and starts a timer
(`--stop-timeout`, default 10s). On expiry it SIGKILLs init, which, being PID 1, takes
every process in the PID namespace with it. If the monitor itself does not exit within
the CLI's own wait (`stop -t`, default 15s) the CLI sends SIGUSR1 (immediate kill) and
finally SIGKILL.

## Dying together

If the monitor is `kill -9`'d, nothing in user space can clean up. The kernel does:

* init sets `PR_SET_PDEATHSIG` to SIGKILL, so it dies with the monitor, and killing PID 1
  of a PID namespace kills everything inside it;
* the cgroup and veth are left behind, but `ps` shows the container as `dead`, and
  `rm` cleans them up.

The exec helper uses the same mechanism, so an `exec`'d process does not outlive the
`hullbox exec` that started it.

## The pieces

### User namespace (`container.c`, `image.c`)

Container uid 0..65535 maps to host 100000..165535. Files in an image are owned by
`uid + 100000` on disk (`import` does the shift once), so the container sees them as its
own and the host sees them as belonging to nobody important. A process that breaks out of
the container is, on the host, an unprivileged user with no capabilities and no write
access to anything root owns.

The cost: a volume the host owns is not writable from inside unless you `chown` it to
the container's range. That is deliberate, not a limitation to hide. The importer shifts
each *inode* once, not each name, which matters because real root file systems are full of
hard links (`gzip`/`gunzip` is one) and shifting twice yields the wrong owner.

### The seccomp filter (`seccomp.c`, `src/seccomp-allow.txt`)

Hullbox uses an **allow-list**: a call not on the list returns `EPERM`. The list names 353 calls, of which 297 exist
on x86-64 (the rest are arm64-only or 32-bit variants). A
block-list has to name every dangerous call and silently allows every new kernel call;
an allow-list fails safe. The list lives in a plain text file that anyone can read and
review, and `tools/gen-allowlist.sh` turns it into a C include. A name marked `?` is
optional on architectures that lack it (x86 has `open`, arm64 does not), so the same
list builds for x86-64 and arm64.

The BPF program is built by hand, not with libseccomp, to avoid a dependency and to be
explainable line by line. Its shape:

1. wrong architecture (a 32-bit call on a 64-bit kernel, the x32 ABI) → kill;
2. syscall number 463 and above (newer than this list) → `ENOSYS`, so libc and runtimes
   fall back to older calls instead of crashing;
3. the hot calls, tested first, return allow after a few instructions;
4. special cases that need *argument* checks: `clone` with any namespace flag → `EPERM`
   (threads and fork still work); `clone3` → `ENOSYS` (its flags are in a struct BPF
   cannot read, so libc falls back to `clone`, which it can); `ioctl(TIOCSTI)` (pushing
   keystrokes into a terminal) → `EPERM`; `personality` allowed only for 5 harmless values;
5. everything else on the list → allow; anything not on it → `EPERM`.

The program is `32 + 2N` instructions for `N` allowed calls, with a build-time overflow
guard. The same filter is applied to `exec`'d processes.

### Capabilities (`container.c`)

The container keeps `CHOWN, DAC_OVERRIDE, FSETID, FOWNER, MKNOD, NET_RAW, SETGID, SETUID,
SETFCAP, SETPCAP, NET_BIND_SERVICE, SYS_CHROOT, KILL, AUDIT_WRITE`: the set Docker uses.
`CAP_SYS_ADMIN`, `NET_ADMIN`, `SYS_MODULE`, `SYS_PTRACE` and the rest are removed from the
bounding set. These are capabilities *inside the user namespace*; they act only on the
container's own resources.

### AppArmor (`apparmor.c`, `src/apparmor-profile.txt`)

The profile text is embedded at build time (`tools/gen-profile.sh`). Its name is
`hullbox-` plus a hash of the text, so a changed profile loads under a new name and never
mixes with an older one. `hullbox run` checks `/sys/module/apparmor/parameters/enabled`,
writes the profile under the state directory, loads it with `apparmor_parser -r` (under a
lock, so two starts do not race) and confirms in `/sys/kernel/security/apparmor/profiles`
that it is in enforce mode. Only then does it start the container. In `auto` mode, a
kernel without AppArmor is silent and a failed load is a warning; in `on` mode both are
errors (exit 125). The init shim stays unconfined on purpose: it must be able to signal
the program, and it runs no user code.

What it adds is checked, not assumed: the VM suite boots Ubuntu's own 6.8 kernel with
AppArmor on and asserts the label, that `exec` joins it, and a denied signal that is
allowed with `--apparmor off`.

### cgroup v2 (`cgroup.c`)

`memory.max`, `pids.max`, `cpu.max`; usage from `memory.current`, `memory.peak` and
`memory.events`; stopping a container uses `cgroup.kill`, which kills every process in the
group atomically, so a fork bomb cannot outrun the killer. Hullbox enables the `cpu`,
`memory` and `pids` controllers itself the first time it needs them. Inside the container,
`unshare(CLONE_NEWCGROUP)` makes the container's own cgroup the root of its view, so it
sees `0::/`, not the host's layout.

### Networking (`net.c`)

```
 container netns            host                                 outside
   eth0 10.88.0.2 ──veth── vhXXXXXXXX ──┐
                                        ├── hullbox0 10.88.0.1/24 ── NAT (masquerade) ── eth0
   eth0 10.88.0.3 ──veth── vhYYYYYYYY ──┘
```

* One **bridge** (`hullbox0`), created on first use, with the address 10.88.0.1/24.
* One **veth pair** per container: one end on the bridge, the other moved into the
  container's network namespace and renamed `eth0`.
* **Address allocation** under an exclusive `flock` on `net.lock`, recorded in `meta`,
  so ten parallel `run`s get ten different addresses (tested).
* The in-container side is configured with `ip -batch` run through
  `nsenter -t <init pid> -n`, so no code runs inside the container's namespaces.
* **nftables** (table `ip hullbox`): a `portmap` map from `(tcp, host port)` to
  `(container ip, container port)`; DNAT in `prerouting` for outside traffic and in
  `output` for the host's own `127.0.0.1` (which needs `route_localnet` on the bridge),
  and masquerade for outbound traffic. Removing a container deletes exactly its map entries.
* **Isolation** (tables `bridge hullbox_br` and `inet hullbox_fw`, loaded with the bridge).
  Frames between two containers are switched by the bridge and never reach the host's IP
  stack, so only a bridge-family rule can see them. `forward` drops any frame from one
  container port to another except the pairs in the `peers` set (`--link` adds both
  directions); `prerouting` drops a frame whose IP or ARP sender address is not the one in
  the `members` set for that port (a `ifname . ipv4_addr` row per container), so a
  container cannot impersonate the gateway or another container (ARP poisoning of the
  host). Traffic from a container to the host itself arrives on `hullbox0` and meets the
  `input` chain of the inet table: replies to connections the host started (this is how
  published ports and `localhost:PORT` work), a few ICMP and neighbour-discovery types,
  and the addresses in `hostok` (`--allow-host`) pass; the rest is dropped. Rows are added
  before the cable is plugged in and removed on detach; a pair is also purged when its
  address is handed out again, so a new container never inherits a dead one's access.
* **DNS**: `/etc/resolv.conf` copies the host's real servers from
  `/run/systemd/resolve/resolv.conf`. On Ubuntu `/etc/resolv.conf` points at a stub on
  `127.0.0.53`, an address that means something different inside a container's own
  network, so it is deliberately not copied.
* The tools (`ip`, `nft`, `nsenter`) are located in fixed system directories only, never
  through `$PATH`: this program runs as root and should not execute whatever an
  environment variable points at.
* If a step fails (a port already published, say) everything done so far is undone: no
  veth, no address, no map entry and no firewall row is left behind (tested).

### Terminals (`tty.c`, `exec.c`)

With `-t` the pseudo-terminal is created **inside the container**, from the container's
own devpts, so its `/dev/pts/N` numbering is the container's. The master file descriptor
is passed to the monitor over a Unix socket with `SCM_RIGHTS`. The monitor puts your
terminal into raw mode, copies bytes both ways, forwards `SIGWINCH` as a window-size
change, and restores your terminal on exit, even on a crash path.

### `exec` (`exec.c`)

The helper opens `/proc/<init>/ns/*` for user, mount, IPC, UTS, network, cgroup and PID
namespaces, writes `0` into the container's `cgroup.procs` to join its cgroup, and
`setns`es into each in a fixed order: **user first**, because the others are owned by it
and joining it is what grants the right to join them. It becomes the mapped root, forks
(the child is the first process actually *inside* the PID namespace), and applies the same
capability drop and seccomp filter as the container. A namespace the container *shares*
with the host (`--net host`, or no cgroup limits) is detected by inode and skipped, since
joining the host's namespace from inside a user namespace is refused.

### Images (`image.c`)

An image is a list of layer ids plus a default command. A layer is a directory of
files. `import` makes one layer; `commit` copies the container's `upper` directory (with
`cp -a`, preserving overlayfs whiteouts and extended attributes) into a new layer and adds
it on top; `rmi` deletes layers nothing else references and refuses if a container uses
the image. Layer ids are random, so layers cannot be guessed or collided.

## Decisions and trade-offs

| Decision | Why | Cost |
| --- | --- | --- |
| No daemon | Nothing to crash, secure or restart; the monitor's lifetime is the container's | `ps` and `stop` reconstruct state from files and pidfds |
| User namespace always on | Escape is not root on the host | Volumes need `chown`; some image tools that need real root do not work |
| Allow-list seccomp | Fails safe when the kernel grows new calls | Must be maintained; a missing call breaks programs (it did: see below) |
| Hand-written BPF | No dependency, fully explainable | More code to test; the tests include a differential check against `--seccomp off` |
| cgroup v2 only, no kernel module | Works on any Ubuntu 22.04+, no module to compile or load | No cgroup v1 hosts |
| Tiny init as PID 1 | Signal forwarding and zombie reaping that applications do not do | One extra process per container |
| `exec` joins namespaces itself | No daemon to ask | Must be careful about ordering and shared namespaces |
| nftables, not iptables | One atomic ruleset, a map for port forwarding | Needs `nft` installed (`doctor` says so). Next to Docker, where the iptables `FORWARD` policy is `DROP`, Hullbox adds two iptables accept rules for its bridge |
| Tools called by absolute path | Root must not run `$PATH` lookups | Breaks on unusual installs (`doctor` says so) |
| C, raw syscalls | Shows exactly what the kernel offers | More ceremony than Go or Rust |

## Bugs the tests found

Real defects, found by running the code rather than reading it. Each now has a test.

1. **Parent-death signal cleared by `setresuid`.** `kill -9` on the monitor left the
   container running with nobody to stop it. The kernel resets `PR_SET_PDEATHSIG` when
   credentials change; Hullbox set it before the change. Fixed by setting it again after.
   Caught by "the container does not outlive its monitor".
2. **`dup()` missing from the allow-list.** Debian's `su` died with "write error". No
   busybox-based test used it. Found by running a real Ubuntu root file system. Now there
   is a probe (`probe common`) that makes 69 everyday system calls and must see none
   refused, and it fails on the old list.
3. **Hard links shifted twice on import.** `gunzip` and `gzip` are one inode; the second
   visit added 100000 again. Importing an Ubuntu rootfs failed. Now one shift per inode.
4. **`exec` tried to join the host's cgroup namespace** when the container had none of
   its own, and was refused. Namespaces the container shares with the host are now skipped.
5. **A shared static buffer.** The helper that finds `ip`, `nft`, `nsenter` returned a
   pointer into one buffer; asking for two tools in one call made `nsenter` run itself.
   Now one slot per tool name. The tool's stderr is also captured so a failure says why.
6. **A blocking `signalfd`.** The event loop hung after the program exited. Fixed with
   `SFD_NONBLOCK`.
7. **A zombie counted as alive.** A killed monitor's zombie kept `ps` showing `running`
   until its parent reaped it. Process start time of a zombie is now treated as gone.
8. **Another firewall's default-drop forwarding.** Found by the first run on GitHub
   Actions, which has Docker installed: the outbound and NAT checks timed out. Docker sets
   the iptables `FORWARD` policy to `DROP`, and in nftables a drop in *any* table beats an
   accept in Hullbox's own, so no rule of mine could fix it. Hullbox now checks that policy
   on each start and, only when it is `DROP`, inserts two accept rules for its bridge
   (idempotently). It passed on my own VMs because nothing there set that policy, so the
   suite now sets it deliberately and fails against the old binary.
9. **Test-environment artefact, worth knowing:** `pivot_root` fails with `EINVAL` when `/`
   is an initramfs. The VM tests `switch_root` to a tmpfs first. Real systems are not
   affected.
