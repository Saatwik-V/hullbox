# Building and testing Hullbox on Ubuntu 24.04

This is a step-by-step guide for a fresh Ubuntu 24.04 virtual machine. Every command
runs in the VM's terminal. It ends with what was verified, where, and what was not.

## 1. The VM

Anything that boots Ubuntu 24.04 works. Hullbox needs a real Linux kernel, so a
container or WSL1 is not enough.

| Your computer | Suggested VM |
| --- | --- |
| Apple-silicon Mac (M1 to M4) | UTM or Parallels, **Ubuntu Server 24.04 for ARM64**. The VM is arm64; that is fine, Hullbox builds and runs on both architectures. |
| Intel/AMD Windows or Linux | VirtualBox, VMware or Multipass, Ubuntu 24.04 amd64 |
| Anything | `multipass launch 24.04 --name hullbox --cpus 2 --memory 4G --disk 20G` |

2 CPUs, 4 GB of memory and 20 GB of disk are plenty. Log in and become a normal sudo user.

## 2. Install what is needed

```console
$ sudo apt update
$ sudo apt install -y build-essential git iproute2 nftables busybox-static curl python3 procps
```

| Package | Why |
| --- | --- |
| `build-essential` | the C compiler and `make` |
| `iproute2`, `nftables` | bridge networking (`ip`, `nft`); without them Hullbox still runs, with no network |
| `busybox-static` | to make the small test image |
| `curl`, `python3`, `procps` | used by the test suite |

## 3. Get the code and build

```console
$ git clone https://github.com/Saatwik-V/hullbox.git
$ cd hullbox
$ make
```

It should finish with no warnings. `make static` builds a fully static binary
(`build/hullbox-static`), useful for copying into another machine.

## 4. Check the machine

```console
$ sudo ./build/hullbox doctor
```

Expected on Ubuntu 24.04 (a default install has all of this):

```
  [ok] kernel                             6.8.0-xx-generic on aarch64
  [ok] running as root
  [ok] cgroup v2 (cpu, memory, pids)      resource limits available
  [ok] user namespaces
  [ok] overlayfs
  [ok] devpts
  [ok] user.* extended attributes         /var/lib/hullbox
  [ok] bridge networking                  ip, nft, nsenter, bridge module
  [ok] tar and cp (for import and commit)
  [ok] container uid range free           uids 100000-165535
```

Anything marked `WARN` or `FAIL` explains itself. The common ones:

| Message | Fix |
| --- | --- |
| `cgroup v2 ... not a cgroup v2 mount` | The machine uses cgroup v1. Ubuntu 22.04+ uses v2 by default. Old kernel parameters can force v1: remove `systemd.unified_cgroup_hierarchy=0` from the boot line. Hullbox still runs with `--no-limits`. |
| `bridge networking: 'ip' is not installed` | `sudo apt install iproute2 nftables` |
| `container uid range free ... a real user has an id in this range` | Some account has a uid between 100000 and 165535; change that account's uid or edit `USERNS_BASE` in `src/hullbox.h`. |
| `ufw: enabled` | Allow routed traffic from the bridge: `sudo ufw route allow in on hullbox0` and `sudo ufw allow in on hullbox0`. Without it containers get no outbound network. |
| `user.* extended attributes` fails | The file system under `/var/lib/hullbox` does not support user xattrs (some old tmpfs or network file systems). Use ext4 or xfs. |

## 5. Run the tests

```console
$ make unit         # unit tests under the sanitizers, needs no root
$ make test         # unit tests, then the full end-to-end suite (asks for sudo)
```

Expected end of the output:

```
109 passed, 0 failed                               <- unit tests
...
184 passed, 0 failed, 0 skipped                  <- integration (the CI runner's count)
```

`0 skipped` is what a default Ubuntu 24.04 install with the packages above gives. If
something is skipped, the line says why (for example `cgroup limit tests (no cgroup v2...)`).
Every failure prints what was expected and what happened.

The integration script uses its own temporary state directory, never your real
`/var/lib/hullbox`, and removes it when it finishes. `HB_KEEP=1 sudo tests/integration.sh`
keeps it for debugging; `HB_ONLY=network sudo tests/integration.sh` runs one section
(`basics`, `userns`, `process`, `lifecycle`, `filesystem`, `security`, `robustness`,
`tty`, `network`, `limits`).

## 6. Try it by hand

```console
$ tools/mkimage-busybox.sh busybox.tar
$ sudo ./build/hullbox import busybox.tar busybox
$ sudo ./build/hullbox run --rm busybox sh -c 'id; cat /proc/self/uid_map; hostname'
$ sudo ./build/hullbox run -d --name web -p 8080:80 --memory 64m busybox \
      sh -c 'mkdir -p /www; echo hi > /www/index.html; exec httpd -f -p 80 -h /www'
$ curl http://127.0.0.1:8080/
$ sudo ./build/hullbox ps
$ sudo ./build/hullbox exec -t web sh          # a shell inside; type exit to leave
$ sudo ./build/hullbox stop web && sudo ./build/hullbox rm web
```

The tests' own probe program shows what the filter blocks:

```console
$ make build/probe && tools/mkimage-probe.sh probe.tar
$ sudo ./build/hullbox import probe.tar probe
$ sudo ./build/hullbox run --rm probe /bin/probe uring                 # denied
$ sudo ./build/hullbox run --rm --seccomp off probe /bin/probe uring   # allowed: the filter did the blocking
```

See what the host sees:

```console
$ sudo ./build/hullbox run -d --name look busybox sleep 300
$ ps -eo pid,uid,cmd | grep -E "hullbox-init|sleep 300"     # uid 100000, not 0
$ sudo ./build/hullbox stop look && sudo ./build/hullbox rm look
```

## 7. The VM test on a stock Ubuntu kernel (optional)

If you want to check against the kernel Ubuntu 24.04 ships, without touching your own
machine, `tests/vm/run.sh` boots Ubuntu's 6.8 kernel in QEMU and runs the tests that need
cgroup v2 (memory, pids, CPU limits, OOM reporting, killed-monitor cleanup). It needs no
KVM and takes a few minutes:

```console
$ sudo apt install qemu-system-x86 zstd cpio busybox-static
$ make static build/probe
$ tests/vm/run.sh
```

It downloads the kernel with `apt-get download` into `~/.cache/hullbox-vm`; nothing is
installed on your machine. Expect `VMTEST RESULT: 37 passed, 0 failed`. (It is for an
x86-64 host. On an arm64 VM you do not need it: `make test` there already runs the
cgroup tests natively.)

## 8. Fuzzing

Two seeded fuzzers run in CI and by hand. Neither is coverage-guided (no libFuzzer), so
they find shallow bugs quickly rather than deep ones eventually; a run is reproducible
from its seed.

```console
$ make fuzz-parse                # parsers, state-file readers, `hullbox run` options; no root
$ make fuzz-parse FUZZ_SEED=7 FUZZ_ITERS=200000
$ sudo python3 tests/fuzz_import.py --seed 1 --cases 300     # hostile archives into `import`
```

`tests/fuzz_parse.c` mutates inputs for the size, cpu and port parsers, the name and id
validators, the two state-file readers and the whole `run` option parser (one forked
child per case), under AddressSanitizer and UBSan. The pure parsers are also compared
against a short reference written from their documented grammar.

`tests/fuzz_import.py` builds hostile and damaged archives (`..` and absolute paths,
symlinks and hard links into a canary directory, device nodes, setuid bits, huge ids,
trees deeper than `PATH_MAX`, truncated and bit-flipped archives, gzip and xz wrappers)
and checks that the importer never crashes or hangs, never touches the canary, leaves
every file of a successful import owned by an id in `100000-165535`, and leaves nothing
behind when it refuses. Archives that break a rule are kept in `fuzz-failures/`.

What it found: a failed import of a very deep archive left its half-unpacked layer on
disk (deletion went by path and stopped at `PATH_MAX`), and `parse_size` refused `64b`
although bytes are documented as valid. Both are fixed and covered by unit tests.

## 9. What was verified, where

Honesty matters more than a long list. This is what has actually been run.

| What | Where | Result |
| --- | --- | --- |
| Unit tests (109) | x86-64 Ubuntu 24.04 userland, kernel 6.18 | all pass |
| Integration suite, all sections except cgroup limits and AppArmor (163 checks) | same | all pass; the cgroup-limit and AppArmor checks skip there (that kernel has cgroup v1 and no AppArmor) |
| **VM suite (37 checks): memory, pids, CPU limits, OOM reporting, cgroup cleanup, isolation probes, killed-monitor, AppArmor (label, exec joins it, a denied signal)** | **Ubuntu 24.04 kernel 6.8.0-163 on x86-64, under QEMU** | all pass |
| The 28 checks that existed before the AppArmor ones | **Ubuntu 24.04 kernel 6.8.0-163 on arm64, under QEMU (emulated)** | all pass |
| **Whole integration suite (157 checks at the time, before the Docker-forwarding check was added)** with a full Ubuntu userland, including bridge networking, port publishing, NAT, the pty and all cgroup limits | **Ubuntu 24.04 kernel 6.8.0-163 on x86-64, under QEMU** | **157 passed, 0 failed, 0 skipped** |
| **Whole integration suite (184 checks)**, the same run as CI, including the AppArmor section (the runner's kernel has AppArmor) and the network isolation checks | **GitHub Actions, Ubuntu 24.04 runner, kernel 7.0.0-1020-azure, x86-64** | **184 passed, 0 failed, 0 skipped** (printed by the workflow as an annotation). Its first run, at 158 checks, failed two and found a real bug (design.md, bug 8) |
| A real distribution image (Ubuntu 24.04 `debootstrap`): bash, python, perl, apt, `useradd`, `su`, threads, sockets | x86-64 | works; this found two real bugs (see `docs/design.md`) |
| Cross-compile for aarch64, no warnings | x86-64 host | passes |

**Not verified:**

* The full *integration* suite has not run on arm64, only the 28-check VM suite (which
  covers isolation, the seccomp probes and all cgroup limits) under emulation. The code is
  architecture-independent and compiles with no warnings, but a run of step 5 on a real
  arm64 machine is the right confirmation, particularly for the networking checks.
* Nothing has run on bare metal. Kernels covered: Ubuntu 6.8, a 6.18 sandbox and the
  7.0 Azure kernel on GitHub's runner. A GitHub-hosted runner is a virtual machine.
* The CI workflow runs on x86-64 only; arm64 is cross-compiled but not executed there.
* Performance has not been measured. Starting a container takes tens of milliseconds
  natively, but there are no benchmarks to quote.

## The browser lab

`web/` is a static page that replays real runs recorded by CI (`tools/lab/record.py` writes `lab.json`). Two checks keep it honest:

| Check | What it does |
| --- | --- |
| `node --test web/tests/lab.test.mjs` | 7 tests on the recording and the page logic: all 15 attempts present in all 4 runs, toggles pick the right run, limits pick the right run, unknown terminal commands are not guessed |
| `node web/tests/compare.mjs lab.json web/lab.json` | The recording CI just made must equal the copy the page ships with, so the page cannot drift from the evidence |

The page needs no kernel, which is why it can be hosted for free. It shows what the real binary did on one kernel (Ubuntu 24.04, 7.0.0-1018-aws at the time of writing), not what it would do on yours.
