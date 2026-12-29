# Hullbox

A small Linux container runtime, written in C from raw system calls. No daemon, no
dependencies beyond libc, about 4,900 lines.

Hullbox does what `docker run` does at its core: it puts a program in its own
namespaces, behind its own root file system, inside resource limits and a system-call
filter, with its own network. It was built to understand that machinery, and to make the
hard parts correct rather than merely working.

```console
$ sudo hullbox run --rm noble sh -c 'id; cat /proc/self/uid_map; mount -t tmpfs none /mnt'
uid=0(root) gid=0(root) groups=0(root)
         0     100000      65536
mount: /mnt: permission denied.
```

Root inside the container is uid 100000 on the host. The program is `root` as far as it
can tell, and cannot mount anything, load anything or reach the host.

## Watch the walkthrough

https://github.com/user-attachments/assets/f486c296-680b-46f4-a8fe-c42e36d993a9

<sub>About 110 seconds: the problem, the approach, how it fits together, then proof from the test runs. That video was recorded earlier: the figures in it are from the earlier test runs (158 integration checks on a GitHub Actions runner, 28 in an Ubuntu VM). The current counts are in the table below.</sub>

## Watch it run for real

https://github.com/user-attachments/assets/1bbee043-f5de-4fc1-af7f-2fffc8710be3

<sub>About 50 seconds, recorded by CI on a GitHub Actions Ubuntu 24.04 runner: the commands in [tools/demo/session.txt](tools/demo/session.txt) run for real as root, and the output is rendered to video and to an [animated image](https://raw.githubusercontent.com/Saatwik-V/hullbox/demo-media/hullbox-demo.gif). It shows root inside a container mapped to host uid 100000, a published port, containers that cannot reach each other until linked, a blocked `mount`, and an out-of-memory kill. The [latest CI runs on `main`](https://github.com/Saatwik-V/hullbox/actions/workflows/ci.yml?query=branch%3Amain) show the 184 checks passing. Every push to `main` records a fresh one onto the [demo-media branch](https://github.com/Saatwik-V/hullbox/tree/demo-media), together with a note of the CI run that made it. Hullbox needs a real Linux kernel, so it cannot run inside a web page. The [lab](#try-the-lab-in-your-browser) below replays recordings like this one.</sub>

## Try the lab in your browser

**Live: [https://hullbox-lab.vercel.app](https://hullbox-lab.vercel.app)**

Hullbox cannot run inside a browser tab: it needs a real Linux kernel to create namespaces. So the lab does not pretend. CI runs the real binary on a GitHub Actions Ubuntu 24.04 runner, records every attempt, and the page replays those recordings. Each answer is a recorded run, not an emulation.

https://github.com/user-attachments/assets/35f9bb97-b4bd-4469-8e17-f818a50063fa

<sub>About 40 seconds, a screen recording of the live lab: open the container and its five walls, compare host and container, switch the seccomp filter and AppArmor off and watch attempts start to work, set limits and see the kernel kill the program, run commands in the terminal, then the proof section.</sub>

| Section | What you do | What is behind it |
| --- | --- | --- |
| Start | Click the five walls of the container | A recorded `hullbox run` and `doctor` |
| Isolation | Ask the host and the container the same 8 questions | Recorded output from both sides |
| Escape | Turn the seccomp filter and AppArmor on and off over 15 attempts | 4 real runs per attempt: both on, seccomp off, AppArmor off, both off |
| Limits | Move memory, process and CPU sliders | Recorded runs: killed at 64 MB or less, a fork bomb stopped by `--pids`, CPU time at each share |
| Terminal | Type commands | 96 recorded commands; an unknown command says so instead of being guessed |
| Proof | See where it all came from | The run id, commit, kernel and a link to the Actions run |

Some answers are not the comforting ones, and the lab shows them. A raw packet socket is granted in every setting because Docker's default allows it too. `io_uring` and a nested user namespace are only granted with the seccomp filter off.

<img src="docs/img/lab-3esc2.webp" width="100%" alt="The Escape section: two switches for the system-call filter and AppArmor, and 15 attempt cards, 12 of 15 stopped">

<img src="docs/img/lab-5term.webp" width="100%" alt="The Terminal section replaying recorded commands, including a refused rm -rf /">

How it is made: `tools/lab/attack.c` is the attempt program, `tools/lab/mkimage.sh` builds a small image with it, and `tools/lab/record.py` runs every attempt four ways and writes `lab.json`. The `lab-recording` job in CI does that on every push to `main`, and `web/` is plain HTML, CSS and JavaScript with no build step. `node --test web/tests/lab.test.mjs` and `node web/tests/compare.mjs` check that the page's numbers match the recording.

## What it does

| Area | What Hullbox does |
| --- | --- |
| **Isolation** | User, mount, PID, UTS, IPC, network and cgroup namespaces, created in one `clone3` call. |
| **User namespace** | Container root maps to an unprivileged host uid (100000, 65536 ids). Escaping the container gives you nothing on the host. |
| **Root file system** | Layered images through overlayfs, `pivot_root`, a private `/dev`, `/proc` and `/sys`, dangerous `/proc` and `/sys` paths masked. Image paths are resolved with `openat2(RESOLVE_IN_ROOT)` so a hostile symlink cannot point a mount at the host. |
| **System-call filter** | An *allow-list* seccomp filter (about 300 of the kernel's 373 calls on x86-64, readable in `src/seccomp-allow.txt`). Anything not listed fails with `EPERM`. Written as BPF by hand, no libseccomp. |
| **Privileges** | Docker's default 14 capabilities, bounding set dropped, `no_new_privs` set. |
| **Resource limits** | cgroup v2: `--memory`, `--pids`, `--cpus`. Out-of-memory kills are detected and reported. |
| **Networking** | A bridge (`hullbox0`) with one veth pair per container, NAT for outbound traffic, `-p host:container` port publishing through nftables. |
| **Terminal** | `-t` allocates a pseudo-terminal *inside* the container and relays it, with window-size changes. `exec -t` gives you a shell in a running container. |
| **Images** | `import` a tar or directory, `commit` a container's changes as a new layer, `images`, `rmi`. Shares layers between images. |
| **Lifecycle** | `run`, `exec`, `ps`, `logs -f`, `stop` (SIGTERM, then SIGKILL), `rm`, `inspect`, `doctor`. A tiny PID 1 forwards signals and reaps zombies. |

There is no daemon. `hullbox run` *is* the container's monitor; with `-d` it detaches a
copy of itself. State is plain files under `/var/lib/hullbox`.

## Quick start (Ubuntu 24.04)

```console
$ sudo apt update
$ sudo apt install build-essential iproute2 nftables busybox-static
$ git clone https://github.com/Saatwik-V/hullbox && cd hullbox
$ make
$ sudo ./build/hullbox doctor
```

`doctor` checks the kernel features Hullbox needs and says what is missing. Then:

```console
$ tools/mkimage-busybox.sh busybox.tar
$ sudo ./build/hullbox import busybox.tar busybox
$ sudo ./build/hullbox run --rm busybox echo hello
hello
```

A web server with limits and a published port:

```console
$ sudo ./build/hullbox run -d --name web -p 8080:80 --memory 64m --pids 100 --cpus 0.5 \
      busybox sh -c 'mkdir -p /www; echo "hello from hullbox" > /www/index.html; exec httpd -f -p 80 -h /www'
$ sudo ./build/hullbox ps
ID            NAME   IMAGE    STATUS    IP          MEMORY         COMMAND
0e32cbbe4a7b  web    busybox  running   10.88.0.2   604.0K / 64.0M sh -c mkdir -p /www; ...
$ curl http://127.0.0.1:8080/
hello from hullbox
$ sudo ./build/hullbox stop web && sudo ./build/hullbox rm web
```

A real distribution works as an image too (`debootstrap` output imports directly):

```console
$ sudo debootstrap --variant=minbase noble /tmp/noble http://archive.ubuntu.com/ubuntu
$ sudo tar --numeric-owner -C /tmp/noble -czf noble.tar.gz .
$ sudo ./build/hullbox import noble.tar.gz noble
$ sudo ./build/hullbox run -t --rm noble bash
```

More in [docs/usage.md](docs/usage.md).

## How it is tested

| Suite | What it covers | How to run |
| --- | --- | --- |
| Unit tests (109 checks, AddressSanitizer + UBSan) | Parsing of sizes, CPUs, ports; name and id validation (path traversal); atomic file writes; `rm_rf` not following symlinks or recursing past a depth cap; metadata round trip and injection; process start-time identity. | `make unit` |
| Integration (184 checks on the CI runner) | Every command, user-namespace mapping from the host's side, signals and stop timing, overlay isolation and whiteouts, commit, `--read-only`, seccomp *with the filter switched off as a control*, capabilities, masked paths, hostile images and tarballs, monitor crashes, log cap, parallel starts, a real pty, bridge networking, published ports, NAT, containers isolated from each other and from host services, `--link`, spoofed source addresses, the AppArmor profile. | `make test` |
| VM tests on a real Ubuntu 24.04 kernel (37 checks) | cgroup v2 limits (memory, pids, cpu), OOM reporting, cgroup cleanup, killed-monitor cleanup, and the AppArmor profile (label, exec joining, a denied signal). Run on x86-64 (37 checks) and, with the earlier 28, on **arm64** (Ubuntu 6.8 kernels, under QEMU). The whole integration suite also passes on the x86-64 Ubuntu 6.8 kernel. | `tests/vm/run.sh` |
| Fuzzing (seeded, sanitizers on) | The size, CPU, port and name parsers against a reference written from the documented grammar, the metadata and image files, the `run` option parser in forked children, and hostile or damaged archives fed to `import`. Found two real bugs (see [docs/testing.md](docs/testing.md)). | `make fuzz` |

How the tests were run, what each one proves, and how to run them on your own VM is in
[docs/testing.md](docs/testing.md).

## Documentation

| Document | Read it for |
| --- | --- |
| [docs/usage.md](docs/usage.md) | Every command and option, with examples and recipes. |
| [docs/design.md](docs/design.md) | How it works: the life of a container, the pieces, and the reasons behind each decision. |
| [docs/security.md](docs/security.md) | What each layer blocks, what it does not, and the threat model. |
| [docs/testing.md](docs/testing.md) | Testing on an Ubuntu 24.04 VM, step by step, and what was verified where. |
| [docs/interview-guide.md](docs/interview-guide.md) | A walkthrough for explaining the project: pitch, demo script, questions and answers, the bugs found and what they taught. |

## Limits worth knowing

Hullbox is a learning-grade runtime that takes security seriously, not a hardened
sandbox. In short: it must run as root, containers share the host kernel, the
AppArmor profile is small and applies only where the kernel has AppArmor (no SELinux),
containers can still reach your LAN and the internet through NAT, and images
are plain tar files with no registry or signatures. [docs/security.md](docs/security.md)
lists everything honestly, with the reasoning.

## Background and credit

The starting point was a university Operating Systems course project: a minimal
container runtime. Hullbox is a fresh implementation, with no code taken from that
project or from any other runtime. A classmate's project, MicroCrate, was a useful
point of comparison for what a minimal runtime covers; Hullbox focuses on the parts
a minimal runtime usually leaves out (user namespaces, networking, images, an allow-list
filter, terminals) and on testing them properly.

## License

MIT, see [LICENSE](LICENSE).
