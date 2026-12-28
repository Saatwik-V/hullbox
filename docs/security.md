# Security model

Hullbox takes isolation seriously and is honest about where it stops. This document says
what each layer defends against, what it does not, and what you should and should not
run in a Hullbox container.

## The threat model

**Designed for:** running a program you do not fully trust, that may have bugs or be
partly hostile, on a machine you control, where you want a compromise of that program to
stay inside its container. Examples: a build job, a student's submission, a service with
a history of vulnerabilities.

**Not designed for:** running arbitrary code from strangers on a shared, valuable
machine; multi-tenant hosting. A shared kernel is a shared attack surface, and Hullbox
has had one author and no outside review. For that threat model use a hardware-virtualised
sandbox (gVisor, Firecracker, a VM).

## Layers, and what each one stops

| Layer | What it stops |
| --- | --- |
| **User namespace** (uid 0 in the container is 100000 on the host) | An escape from the container is an unprivileged host user. Cannot write to root-owned files, cannot signal host processes, cannot use host capabilities. The most important layer. |
| **Mount namespace + `pivot_root`** | The container cannot see or reach the host's files. Unlike `chroot`, `pivot_root` removes the old root entirely, so the classic "chroot, then `../..`" escape does not work (tested). |
| **PID namespace** | The container sees only its own processes, cannot signal host processes, and cannot read host `/proc/<pid>` entries. |
| **Network namespace** | A private network stack. With `--net none`, only loopback. |
| **Capabilities** (Docker's default 14, bounding set dropped) | No `CAP_SYS_ADMIN` (mount, namespaces), `CAP_NET_ADMIN` (firewall, interfaces), `CAP_SYS_MODULE` (kernel modules), `CAP_SYS_PTRACE`, and no way to regain them through a setuid binary. |
| **`no_new_privs`** | `execve` can never grant more privilege than the caller had (setuid, file capabilities). Also required for the filter. |
| **seccomp allow-list** | Everything the kernel exposes that a normal program does not need: mounting, namespaces, loading kernel code, `bpf`, `io_uring`, `perf_event_open`, `userfaultfd`, key management, changing the clock, `reboot`, `kexec`. Each of these has been the root of real container escapes; each is blocked, and tests prove the filter (not just the dropped capabilities) is what blocks `io_uring_setup`, `keyctl` and a nested `unshare`. |
| **AppArmor profile** (when the kernel has AppArmor, e.g. Ubuntu) | A second wall, applied to the program at `exec`: no `mount`/`umount`/`pivot_root`, no writes to `/proc/sys`, `/sys`, `sysrq-trigger`, `kcore`, `kmem`, `kmsg`, no access to `/sys/kernel/security` or `/sys/kernel/debug`, and no signalling or tracing outside the container's own program. Tested on a real Ubuntu 6.8 kernel (see `docs/testing.md`). |
| **Masked paths** | `/proc/kcore` (kernel memory), `/proc/keys`, `/proc/sysrq-trigger` (can reboot the host), `/proc/timer_list`, `/proc/sched_debug`, `/sys/firmware`, and read-only `/proc/sys`, `/proc/irq`, `/proc/bus`. |
| **cgroup v2** | One container using all memory, all process slots or all CPU (a fork bomb is stopped at `--pids`, an allocation loop is OOM-killed). |
| **Hostile-image defences** | An image whose `/etc` is a symlink to a host directory cannot make Hullbox write into the host: image paths are resolved inside the image root with `openat2(RESOLVE_IN_ROOT)`. A tarball with `..`, absolute paths, link-then-write, or ids that do not fit the user namespace is rejected on import. |
| **Name and id validation** | Container and image names become file system paths, so they must start with a letter or digit and contain only letters, digits, `_`, `.`, `-`. `../etc/passwd` is rejected before any file is opened (unit and integration tests). |
| **Fixed tool paths** | Hullbox is root. It runs `ip`, `nft`, `nsenter`, `tar`, `cp` only from `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`, never through `$PATH`, and never through a shell. |

## What this does *not* protect against

Be clear about these before depending on Hullbox for anything that matters.

1. **A kernel vulnerability.** The container shares the host kernel. A bug in any
   system call the filter allows, in a file system, or in the network stack can break out
   of every layer at once. The allow-list narrows the exposed surface (297 of the 373 system
   calls on x86-64, plus `clone`, `ioctl` and `personality` under argument checks) but
   cannot make it zero. This is the fundamental limit of container isolation.
2. **The AppArmor profile is small and only applies where AppArmor is on.** On a kernel
   without AppArmor (`hullbox doctor` says so) nothing is applied, and `--apparmor on`
   turns that into an error. There is no SELinux support. The profile is the shape of
   Docker's default one, not a copy of it, and it allows networking in full: network
   rules (for example denying raw packet sockets) were tried and **did not take effect on
   the Ubuntu 6.8.0-163 kernel I tested**, so they are not part of the profile and not
   claimed. The container's own init (a tiny PID 1 shim) runs unconfined; only the program
   is confined.
3. **Hullbox itself runs as root.** A bug in Hullbox (the monitor, the importer) is a
   bug in a root process. The code is small, uses bounded buffers and `openat2` for
   anything touching untrusted paths, and its parsing code runs under sanitizers in the
   tests. The importer and the option parser are covered by seeded fuzzers
   (`docs/testing.md`, section 8); that is not the same as an audit, and nobody else has
   audited it.
4. **Network isolation is default-deny between containers and towards host services, but
   open to the outside.** Containers on the bridge cannot reach each other (unless started
   with `--link`) or open connections to the host (unless `--allow-host`), and cannot send
   from an address that is not theirs. They can still reach every other machine your host
   can reach, including your LAN and cloud metadata addresses, through NAT. Use `--net none`
   when a program does not need a network. IPv6 is not routed; `--allow-host` covers IPv4
   only. The rules sit in the host's nftables, so anything that flushes them, or a firewall
   that accepts traffic before them, changes the picture.
5. **`ip_forward` is turned on host-wide** while Hullbox networking is in use, and is not
   switched back. Treat the machine as a router for the `10.88.0.0/24` range.
6. **Volumes are real host paths.** `-v /:/host` gives the container the host's root file
   system, subject only to ownership (a container root is uid 100000 and cannot write
   what real root owns, but can read anything world-readable). Do not mount sensitive
   directories.
7. **No image trust.** `import` unpacks a tar you give it. Nothing is verified, signed or
   scanned. Setuid binaries inside an image keep their bit but are owned by a mapped
   user, so they cannot escalate beyond the container.
8. **No limits on disk space, disk I/O or network bandwidth.** Only memory, process
   count and CPU. A container can fill the disk with its writable layer.
9. **Logs are plain text on disk,** capped at 64 MiB by default. Anything a program
   prints is stored.
10. **No rootless mode.** Hullbox needs real root to build the network and cgroups. (The
    container's own root is unprivileged, which is a different thing.)
11. **Timing and side channels** between containers on the same CPU are out of scope.

## Ubuntu 24.04 specifics

Ubuntu 23.10 and later restrict *unprivileged* user namespaces with AppArmor
(`kernel.apparmor_restrict_unprivileged_userns`). That does not affect Hullbox: it runs
as real root, which is not restricted. It also means a process *inside* a Hullbox
container cannot create a nested user namespace even without the seccomp filter
(Hullbox blocks it with the filter regardless, so the behaviour is the same on any
distribution).

## Reporting a problem

Open an issue on the repository. If it is a security problem, say so in the title and
leave out the details until a maintainer replies.

## Roadmap, in order of value

1. ~~An AppArmor profile applied at `exec`.~~ Done, with the limits in limit 2 above.
   Not done: network rules, which need a kernel where they are enforced.
2. Replace shelling out to `tar` and `cp` with in-process code that uses `openat2`, so
   the importer needs no external programs and no trust in their behaviour.
3. `--cap-add` / `--cap-drop`, and a per-container seccomp profile file.
4. ~~A per-container nftables policy to isolate containers from each other and from the
   host's services.~~ Done: see limit 4 above and `docs/design.md`. Not done: egress filtering
   (for example blocking the LAN or metadata addresses).
5. Disk quotas (project quotas or a size-limited tmpfs layer).
6. A rootless mode through `newuidmap` and `slirp4netns`.
7. ~~Fuzzing the importer and the option parser.~~ Done: seeded fuzzers run in CI (not
   coverage-guided; a coverage-guided fuzzer would be the next step).
