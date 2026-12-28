# Using Hullbox

Hullbox needs root, because it creates namespaces, mounts file systems and manages
cgroups and network devices. Every example here assumes `sudo`.

Run `hullbox doctor` first on a new machine. It checks each kernel feature Hullbox
uses and tells you what to install or enable if something is missing.

## Containers

### `run`

```
hullbox run [options] IMAGE [COMMAND [ARG...]]
```

If you give no command, the image's default command runs (set with `import --cmd`,
`/bin/sh` otherwise).

| Option | Meaning |
| --- | --- |
| `-d`, `--detach` | Run in the background; prints the container id. Without it, `run` stays in the foreground, shows the output and exits with the program's exit code. |
| `-t`, `--tty` | Give the program a terminal (a pseudo-terminal created inside the container). Needed for interactive shells. Only valid when your own stdin and stdout are terminals, unless used with `-d`. |
| `-n`, `--name NAME` | A name to use instead of the id. Letters, digits, `_`, `.`, `-`; must start with a letter or digit; at most 63 characters. |
| `-e`, `--env KEY=VALUE` | Set an environment variable. Repeat for more. |
| `-p`, `--publish H:C` | Forward TCP port `H` on the host to port `C` in the container. Works from the host's `127.0.0.1`, from the host's own addresses and from other machines. |
| `-v`, `--volume H:C[:ro]` | Share a host directory or file. See *Volumes and ownership* below. |
| `-w`, `--workdir DIR` | Start in this directory. |
| `--hostname NAME` | The container's hostname (default: the container id). |
| `-m`, `--memory SIZE` | Memory limit: `64m`, `1g`, `512k`, or bytes. |
| `--pids N` | Limit on processes and threads (default 512). Stops fork bombs. |
| `--cpus N` | CPU limit: `0.5` is half a core, `2` is two cores. |
| `--net MODE` | `bridge` (default), `host` (share the host's network) or `none` (loopback only). |
| `--link NAME` | Let this container and the running container `NAME` talk to each other (both directions). Repeatable. Containers on the bridge cannot reach each other otherwise. `NAME` must already be running on the bridge network. |
| `--allow-host` | Let this container open connections to services on the host (for example `10.88.0.1:5432`). Without it, only replies to connections the host started, ping and neighbour discovery get through. IPv4 only. |
| `--read-only` | Make the root file system read-only. Volumes you mount stay as you asked. |
| `--rm` | Delete the container when it exits. |
| `--stop-timeout S` | Seconds to wait after SIGTERM before SIGKILL (default 10). |
| `--apparmor auto\|on\|off` | The AppArmor profile applied to the program. `auto` (default) uses it when the kernel has AppArmor and says nothing when it does not; `on` is an error when it cannot be applied; `off` runs unconfined. `hullbox exec` joins the container's profile. |
| `--seccomp on\|off` | The system-call filter. `off` exists for debugging and for tests that prove the filter is what blocks something. Leave it on. |
| `--no-limits` | Skip cgroups entirely, for hosts without cgroup v2. (Without this flag, a host that lacks cgroup v2 still runs the container, with a warning, unless you asked for `--memory`, `--pids` or `--cpus`, in which case it is an error.) |
| `--log-max SIZE` | Stop saving output after this much (default 64m), with a note in the log. |

Exit codes: the program's own code, `125` if the container could not start (the reason
is printed, and kept in `hullbox inspect`), `1` for a usage error.

If bridge networking is the default but `ip`, `nft` or `nsenter` are missing, Hullbox
warns and starts the container with no network. If you asked for it explicitly with
`--net bridge`, `-p`, `--link` or `--allow-host`, that is an error instead. The same goes
if the isolation rules (nftables `bridge` and `inet` tables) cannot be loaded: a container
is never started on the bridge without them. The same rule applies to limits.

### `exec`

```
hullbox exec [-t] [-e KEY=VALUE] [-w DIR] CONTAINER COMMAND [ARG...]
```

Run another program inside a running container, in the same namespaces, the same
cgroup, with the same capabilities and the same system-call filter. `-t` gives it a
terminal, so `hullbox exec -t web sh` is a shell inside a running container.

### `ps`, `logs`, `inspect`

```
hullbox ps [-a]                      running containers (-a: all)
hullbox logs [-f] [-n LINES] C       what the container printed; -f follows
hullbox inspect C                    everything known about it
```

`ps` shows the memory in use and the limit, the IP address, and a status:
`running`, `exited (N)`, `exited (137, out of memory)`, `failed` (it never started;
`inspect` says why) or `dead` (the monitor process was killed; the container has been
cleaned up by the kernel).

A container can be named by its id, its name, or any unique prefix of its id of at
least three characters.

### `stop`, `rm`

```
hullbox stop [-t SECONDS] C...       SIGTERM, then SIGKILL after the timeout
hullbox rm [-f] C...                 delete; -f stops a running one first
```

`stop` asks the container to stop: its init forwards SIGTERM to your program, and if the
program is still running after the timeout the whole container is killed. A program that
handles SIGTERM can shut down cleanly and exit with its own code; one that ignores it is
killed with SIGKILL (exit 137).

## Images

An image is a root file system. Hullbox does not download images; you bring a tar or a
directory.

```
hullbox import [--cmd PROGRAM] TAR-OR-DIRECTORY NAME
hullbox images
hullbox commit CONTAINER NEW-IMAGE      (the container must be stopped)
hullbox rmi IMAGE...                    (refused while a container uses it)
```

`import` unpacks the archive into a layer and shifts the ownership of every file by
100000, so that file owner `0` in the image is container-root on the host. This is done
once, so starting a container costs nothing. Archives are unpacked with GNU `tar`
(any compression it recognises) into a private directory; `tar` drops leading slashes
and refuses `..` members, and any `tar` error fails the import. A file owned by an id
above 65535 is rejected, because the container has no uid to map it to.

`commit` saves a stopped container's changes as a new layer on top of its image. The
new image shares the layers below, so it costs only the difference.

### Where to get a root file system

* **Busybox** (a few MB, for trying things): `tools/mkimage-busybox.sh busybox.tar`
* **Ubuntu**: `sudo debootstrap --variant=minbase noble /tmp/noble http://archive.ubuntu.com/ubuntu`,
  then `sudo tar --numeric-owner -C /tmp/noble -czf noble.tar.gz .`
* **Ubuntu Base**: the tarballs at <https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/>
  (pick the one for your CPU architecture).
* **From Docker**: `docker export $(docker create alpine) > alpine.tar`

The image must match the machine's CPU architecture: an amd64 root file system will not
run on an arm64 VM.

## Volumes and ownership

`-v /host/dir:/dir` makes a host directory visible in the container. Because root in the
container is uid 100000 on the host, a directory owned by real root is **not writable**
from inside:

```console
$ sudo hullbox run --rm -v /srv/data:/data busybox sh -c 'echo hi > /data/f'
sh: can't create /data/f: Permission denied
$ sudo chown 100000:100000 /srv/data        # give it to the container's root
$ sudo hullbox run --rm -v /srv/data:/data busybox sh -c 'echo hi > /data/f'
```

That is the user namespace doing its job: a container cannot write to anything the
host has not explicitly handed over. Use `:ro` when a container only needs to read.

## Recipes

**Limit a runaway program:**

```console
$ sudo hullbox run --rm --memory 32m probe /bin/probe memhog 200
$ sudo hullbox ps -a            # exited (137, out of memory)
```

**A shell in a running container:**

```console
$ sudo hullbox run -d --name box busybox sleep 3600
$ sudo hullbox exec -t box sh
```

**Two containers talking:**

```console
$ sudo hullbox run -d --name web busybox httpd -f -p 80 -h /www
$ sudo hullbox ps                       # note web's IP, e.g. 10.88.0.2
$ sudo hullbox run --rm busybox wget -q -O- http://10.88.0.2/
```

**Save your changes as an image:**

```console
$ sudo hullbox run --name build noble sh -c 'apt-get update && apt-get install -y curl'
$ sudo hullbox commit build noble-curl
$ sudo hullbox rm build
```

(This needs the container to reach the internet: the bridge's NAT handles that if the
host has a route out.)

## Where things live

```
/var/lib/hullbox/
  images/<name>/image              layer list and default command
  layers/<id>/                     unpacked file systems, shared between images
  containers/<id>/
      meta                         status, ports, limits, IP, exit code
      log                          what the program printed
      upper/ work/                 the container's writable layer
      hostname hosts resolv.conf   per-container /etc files
/sys/fs/cgroup/hullbox/<id>/       the container's cgroup, while it runs
```

Set `HULLBOX_ROOT` to use a different state directory (the tests do). Every directory
above it must be searchable by others (mode 711), because the container's root is an
unprivileged host user; Hullbox says so if this is the cause of a failure.
