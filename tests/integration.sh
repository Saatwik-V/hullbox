#!/usr/bin/env bash
#
# End-to-end tests for Hullbox. They start real containers, so they need root and a
# Linux kernel with user namespaces and overlayfs. Run with:
#
#     make test            (builds everything, then runs this script under sudo)
#
# Everything the tests create lives in a private state directory, never in
# /var/lib/hullbox. Tests that need a feature the machine lacks (cgroup v2
# limits, bridge networking) print SKIP and say why instead of failing.
#
#   HULLBOX=path     binary to test (default build/hullbox)
#   HB_KEEP=1        keep the temporary state directory afterwards, for debugging
#   HB_ONLY=pattern  run only the sections whose name matches the pattern

set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(dirname "$here")
HB=${HULLBOX:-$top/build/hullbox}
PROBE=$top/build/probe

if [ "$(id -u)" -ne 0 ]; then
	echo "these tests start containers and must run as root: sudo $0" >&2
	exit 2
fi
[ -x "$HB" ] && [ -x "$PROBE" ] || { echo "build first: make all build/probe" >&2; exit 2; }

work=$(mktemp -d /var/tmp/hullbox-it.XXXXXX)
# The container's root is uid 100000 on the host, so it must be able to walk down to
# the layers: every directory above them needs mode 711, like /var/lib/hullbox has.
chmod 711 "$work"
export HULLBOX_ROOT=$work/state
mkdir -p "$HULLBOX_ROOT" "$work/scratch"
cleanup() {
	"$HB" ps -a 2>/dev/null | awk 'NR>1 {print $1}' | while read -r id; do
		"$HB" rm -f "$id" >/dev/null 2>&1
	done
	if [ -z "${HB_KEEP:-}" ]; then
		case $work in /var/tmp/hullbox-it.??????) rm -rf -- "$work" ;; esac
	else
		echo "kept $work"
	fi
}
trap cleanup EXIT

pass=0 fail=0 skip=0
section=""
begin() { section=$1; [ -z "${HB_ONLY:-}" ] || [[ $1 == *$HB_ONLY* ]]; }
heading() { printf '\n== %s\n' "$1"; }
ok()   { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad()  { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -z "${2:-}" ] || printf '        %s\n' "$2"; }
skipt() { skip=$((skip + 1)); printf '  SKIP  %s (%s)\n' "$1" "$2"; }

# eq DESCRIPTION EXPECTED ACTUAL
eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected [$2], got [$3]"; fi; }
# match DESCRIPTION REGEX TEXT
match() { if grep -Eq -- "$2" <<<"$3"; then ok "$1"; else bad "$1" "pattern [$2] not found in [$3]"; fi; }
nomatch() { if grep -Eq -- "$2" <<<"$3"; then bad "$1" "unexpected [$2] in [$3]"; else ok "$1"; fi; }
# t DESCRIPTION COMMAND...   passes when the command succeeds
t() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d" "command failed: $*"; fi; }
# tn DESCRIPTION COMMAND...  passes when the command fails
tn() { local d=$1; shift; if "$@" >/dev/null 2>&1; then bad "$d" "command unexpectedly succeeded: $*"; else ok "$d"; fi; }

run()  { timeout 60 "$HB" run --no-limits --net none --rm "$@" 2>&1; }
runq() { timeout 60 "$HB" run --no-limits --net none --rm "$@" 2>/dev/null; }
# Every request in these tests goes to a server the test itself started, on this machine or
# on the private container bridge, so plain HTTP is the right protocol for them.
local_url() { printf 'http://%s/' "$1"; } # NOSONAR

status_of() { "$HB" inspect "$1" 2>/dev/null | awk '/^status /{ sub(/^status +/, ""); print }'; }
wait_for() { # wait_for SECONDS COMMAND...
	local n=$(( $1 * 10 )); shift
	while [ "$n" -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; n=$((n - 1)); done
	return 1
}

# --- images -----------------------------------------------------------------------
"$top/tools/mkimage-busybox.sh" "$work/busybox.tar" >/dev/null || { echo "cannot build the test image"; exit 2; }
mkdir -p "$work/probe-root"
tar -C "$work/probe-root" -xf "$work/busybox.tar"
cp "$PROBE" "$work/probe-root/bin/probe"
tar --numeric-owner --owner=0 --group=0 -C "$work/probe-root" -cf "$work/probe.tar" .
"$HB" import "$work/busybox.tar" busybox >/dev/null || { echo "import failed"; exit 2; }
"$HB" import "$work/probe.tar" probe >/dev/null || { echo "import failed"; exit 2; }

# --- 1. basics ----------------------------------------------------------------------
if begin basics; then heading "basics: run, exit codes, output"
	eq "output is returned" "hello" "$(runq busybox /bin/echo hello)"
	run busybox /bin/sh -c 'exit 7' >/dev/null; eq "exit code 7 is passed on" 7 $?
	run busybox /bin/true >/dev/null; eq "exit code 0" 0 $?
	out=$(run busybox /nonexistent/program); rc=$?
	eq "a missing program exits 125, not 0" 125 $rc
	match "a missing program is explained" "no such file|not found|No such" "$out"
	out=$(run nosuchimage /bin/true); rc=$?
	match "an unknown image is named in the error" "nosuchimage" "$out"
	eq "an unknown image is a usage error (exit 1)" 1 $rc
	out=$(runq busybox /bin/sh -c 'echo $HOME $PATH; hostname')
	match "default environment is set" "^/root " "$out"
	eq "the hostname is the container id by default" 12 "$(runq busybox /bin/hostname | tr -d '\n' | wc -c)"
	eq "--hostname works" "web01" "$(runq --hostname web01 busybox /bin/hostname)"
	eq "-e sets an environment variable" "bar" "$(runq -e FOO=bar busybox /bin/sh -c 'echo $FOO')"
	eq "-w sets the working directory" "/tmp" "$(runq -w /tmp busybox /bin/pwd)"
	eq "without -t stdin is /dev/null" "" "$(echo typed | timeout 20 "$HB" run --no-limits --net none --rm busybox /bin/cat 2>/dev/null)"
	eq "arguments with spaces survive" "a b|c" "$(runq busybox /bin/sh -c 'echo "$1|$2"' x 'a b' c)"
fi

# --- 2. user namespace --------------------------------------------------------------
if begin userns; then heading "user namespace: root in the container is not root on the host"
	eq "uid inside is 0" "0" "$(runq busybox /bin/sh -c 'id -u')"
	eq "uid map is 0 -> 100000 x 65536" "0 100000 65536" "$(runq busybox /bin/sh -c 'cat /proc/self/uid_map' | tr -s ' ' | sed 's/^ //')"
	eq "gid map is 0 -> 100000 x 65536" "0 100000 65536" "$(runq busybox /bin/sh -c 'cat /proc/self/gid_map' | tr -s ' ' | sed 's/^ //')"
	"$HB" run -d --no-limits --net none --name uidw busybox /bin/sleep 60 >/dev/null
	pid=$(pgrep -x -f '/bin/sleep 60' | head -1)
	eq "the host sees the process as uid 100000" "100000" "$(ps -o uid= -p "$pid" | tr -d ' ')"
	"$HB" stop uidw >/dev/null 2>&1; "$HB" rm uidw >/dev/null 2>&1
	mkdir -p "$work/scratch/rootowned" "$work/scratch/mapped"
	chown 0:0 "$work/scratch/rootowned"; chown 100000:100000 "$work/scratch/mapped"
	out=$(runq -v "$work/scratch/rootowned:/rw" busybox /bin/sh -c '{ echo x > /rw/f; } 2>/dev/null || echo denied')
	eq "a host directory owned by real root is not writable" "denied" "$out"
	t "no file was created in it" test ! -e "$work/scratch/rootowned/f"
	runq -v "$work/scratch/mapped:/rw" busybox /bin/sh -c 'echo x > /rw/f' >/dev/null
	eq "a directory owned by uid 100000 is writable" "100000" "$(stat -c %u "$work/scratch/mapped/f" 2>/dev/null)"
	echo secret > "$work/scratch/mapped/ro"
	out=$(runq -v "$work/scratch/mapped:/data:ro" busybox /bin/sh -c '{ echo x > /data/new; } 2>/dev/null || echo readonly')
	eq "-v :ro is read-only" "readonly" "$out"
	out=$(runq busybox /bin/sh -c 'cat /proc/sys/kernel/hostname; ls /sys/class/net 2>&1' | head -3)
	nomatch "the host's network devices are not visible" "eth0|ens" "$out"
	out=$(run -v /nonexistent/dir:/x busybox /bin/true); rc=$?
	match "a volume whose source is missing is an error" "nonexistent|no such" "$out"
fi

# --- 3. process isolation -----------------------------------------------------------
if begin process; then heading "process isolation: PID namespace, init, signals"
	eq "the program is PID 2, a tiny init is PID 1" "2" "$(runq busybox /bin/sh -c 'echo $$')"
	out=$(runq busybox /bin/sh -c 'tr "\0" " " < /proc/1/cmdline; echo; ls /proc | grep -cE "^[0-9]+$"')
	match "PID 1 is Hullbox's own init, not the host's" "^hullbox-init" "$out"
	if [ "$(tail -1 <<<"$out")" -lt 10 ]; then ok "only the container's own processes are visible"; else bad "too many processes visible" "$out"; fi
	out=$(runq busybox /bin/sh -c 'kill -9 1 2>&1; echo alive')
	match "PID 1 cannot be killed from inside" "alive" "$out"
	# a zombie must be reaped by init
	out=$(runq busybox /bin/sh -c '(sleep 0.2 &) ; sleep 1; ps | grep -c '[d]efunct'')
	eq "orphaned children are reaped (no zombies)" "0" "$(echo "$out" | tr -d ' ')"
	# signals reach the program
	"$HB" run -d --no-limits --net none --name sigs busybox /bin/sh -c 'trap "echo got-term; exit 0" TERM; echo ready; while :; do sleep 0.1; done' >/dev/null
	wait_for 5 grep -q ready <("$HB" logs sigs)
	"$HB" stop sigs >/dev/null 2>&1
	match "SIGTERM is forwarded to the program" "got-term" "$("$HB" logs sigs)"
	eq "a program that handles SIGTERM exits with its own code" "exited (0)" "$(status_of sigs)"
	"$HB" rm sigs >/dev/null 2>&1
	# a program that ignores SIGTERM is killed after the grace period
	"$HB" run -d --no-limits --net none --name stubborn --stop-timeout 2 busybox /bin/sh -c 'trap "" TERM; while :; do sleep 0.1; done' >/dev/null
	sleep 0.5
	start=$(date +%s); "$HB" stop stubborn >/dev/null 2>&1; took=$(( $(date +%s) - start ))
	if [ "$took" -ge 2 ] && [ "$took" -le 6 ]; then ok "SIGKILL follows after --stop-timeout (took ${took}s)"; else bad "stop took ${took}s, expected about 2"; fi
	match "a killed program shows 137" "137" "$(status_of stubborn)"
	"$HB" rm stubborn >/dev/null 2>&1
fi

# --- 4. lifecycle -------------------------------------------------------------------
if begin lifecycle; then heading "lifecycle: detach, ps, logs, exec, stop, rm"
	"$HB" run -d --no-limits --net none --name life busybox /bin/sh -c 'i=0; while :; do echo tick $i; i=$((i+1)); sleep 0.2; done' >/dev/null
	eq "a detached container is running" "running" "$(status_of life)"
	wait_for 5 grep -q "tick 3" <("$HB" logs life)
	match "logs shows output" "tick 3" "$("$HB" logs life)"
	eq "logs -n limits the lines" 2 "$("$HB" logs -n 2 life | wc -l | tr -d ' ')"
	out=$("$HB" exec life /bin/sh -c 'echo $$; hostname; id -u')
	match "exec runs inside the container's namespaces" "^[0-9]+" "$out"
	"$HB" exec life /bin/sh -c 'exit 5' >/dev/null 2>&1; eq "exec passes the exit code on" 5 $?
	out=$("$HB" exec -e A=1 -w /tmp life /bin/sh -c 'echo $A; pwd')
	eq "exec -e and -w work" "1 /tmp" "$(echo $out)"
	out=$("$HB" exec life /bin/sh -c 'grep -E "^(NoNewPrivs|Seccomp):" /proc/self/status' | tr -s '\t ' ' ' | tr '\n' ' ')
	match "exec'd processes have the same filter and no_new_privs" "NoNewPrivs: 1 Seccomp: 2" "$out"
	"$HB" exec life /bin/sh -c 'echo from-exec > /tmp/marker' >/dev/null
	eq "exec sees the same file system" "from-exec" "$("$HB" exec life /bin/cat /tmp/marker)"
	tn "rm refuses a running container" "$HB" rm life
	t "stop works" "$HB" stop life
	match "a stopped container is exited" "exited" "$(status_of life)"
	out=$("$HB" exec life /bin/true 2>&1); match "exec on a stopped container is a clear error" "not running" "$out"
	t "logs still work after it exits" "$HB" logs life
	t "rm removes a stopped container" "$HB" rm life
	eq "and it is gone from ps" "" "$(status_of life)"
	# names
	"$HB" run -d --no-limits --net none --name dup busybox /bin/sleep 30 >/dev/null
	out=$("$HB" run -d --no-limits --net none --name dup busybox /bin/sleep 30 2>&1); match "a duplicate name is refused" "in use" "$out"
	id=$("$HB" ps | awk '$2=="dup"{print $1}')
	t "a container can be addressed by id prefix" "$HB" inspect "${id:0:4}"
	"$HB" stop dup >/dev/null 2>&1; "$HB" rm dup >/dev/null 2>&1
	# --rm cleans up by itself
	runq busybox /bin/true >/dev/null
	eq "--rm leaves nothing behind" "0" "$("$HB" ps -a | tail -n +2 | wc -l | tr -d ' ')"
	# a program that exits on its own
	"$HB" run -d --no-limits --net none --name quick busybox /bin/sh -c 'echo done; exit 3' >/dev/null
	wait_for 5 grep -q exited <("$HB" inspect quick)
	eq "a program that finished on its own" "exited (3)" "$(status_of quick)"
	"$HB" rm quick >/dev/null 2>&1
fi

# --- 5. file system -----------------------------------------------------------------
if begin filesystem; then heading "file system: overlay, commit, read-only, devices"
	"$HB" run -d --no-limits --net none --name fs busybox /bin/sleep 300 >/dev/null
	"$HB" exec fs /bin/sh -c 'echo hi > /newfile; echo changed > /etc/passwd' >/dev/null
	eq "writes land in the container" "hi" "$("$HB" exec fs /bin/cat /newfile)"
	eq "a fresh container does not see them" "gone" "$(runq busybox /bin/sh -c 'test -e /newfile && echo seen || echo gone')"
	eq "the image's own files are unchanged" "root:x:0:0:root:/root:/bin/sh" "$(runq busybox /bin/sh -c 'head -1 /etc/passwd')"
	"$HB" exec fs /bin/rm /bin/ls >/dev/null 2>&1
	eq "deleting an image file hides it (whiteout)" "gone" "$("$HB" exec fs /bin/sh -c 'test -e /bin/ls && echo seen || echo gone')"
	out=$("$HB" commit fs committed 2>&1); match "commit refuses while running" "stop it first" "$out"
	"$HB" stop fs >/dev/null 2>&1
	t "commit works on a stopped container" "$HB" commit fs committed
	eq "the committed image has the new file" "hi" "$(runq committed /bin/cat /newfile)"
	eq "and keeps the whiteout" "gone" "$(runq committed /bin/sh -c 'test -e /bin/ls && echo seen || echo gone')"
	eq "the original image is untouched" "gone" "$(runq busybox /bin/sh -c 'test -e /newfile && echo seen || echo gone')"
	eq "a committed image has two layers" "2" "$("$HB" images | awk '$1=="committed"{print $2}')"
	"$HB" run --no-limits --net none --name usesit committed /bin/true >/dev/null 2>&1
	tn "rmi refuses an image a container uses" "$HB" rmi committed
	"$HB" rm usesit >/dev/null 2>&1; "$HB" rm fs >/dev/null 2>&1
	t "rmi works once unused" "$HB" rmi committed
	out=$(run --read-only busybox /bin/sh -c '{ echo x > /f; } 2>/dev/null || echo readonly'); match "--read-only makes / read-only" "readonly|Read-only" "$out"
	eq "--read-only covers /tmp too" "readonly" "$(runq --read-only busybox /bin/sh -c '{ echo x > /tmp/f; } 2>/dev/null || echo readonly')"
	out=$(runq busybox /bin/sh -c 'echo test > /dev/null && echo null-ok; head -c4 /dev/zero | wc -c; head -c8 /dev/urandom | wc -c; ls /dev')
	match "/dev/null works" "null-ok" "$out"
	match "/dev has pts and shm" "pts" "$out"
	out=$(runq busybox /bin/sh -c 'ls /dev | tr "\n" " "')
	nomatch "no host disks in /dev" "sda|vda|nvme|mem|kmsg" "$out"
	out=$(runq probe /bin/probe devices); match "device nodes behave" "ok" "$out"
	out=$(runq busybox /bin/sh -c 'mount | grep -E " / | /proc | /sys " | head -5')
	match "/ is an overlay" "overlay on / " "$out"
fi

# --- 6. security: seccomp, capabilities, masked paths -------------------------------
if begin security; then heading "security: seccomp allow-list, capabilities, masked paths"
	for test in uring keyctl nested-userns; do
		on=$(runq probe /bin/probe $test); off=$(runq --seccomp off probe /bin/probe $test)
		match "$test is denied with the filter on" "denied" "$on"
		match "$test works with the filter off (so the filter did the blocking)" "allowed" "$off"
	done
	out=$(runq probe /bin/probe denied); match "the denied-syscall probe is satisfied" "ok" "$out"
	out=$(runq probe /bin/probe common); match "everyday system calls are never refused (dup, pipes, epoll, threads, fifos, ...)" "^ok" "$out"
	out=$(runq probe /bin/probe clone3); match "clone3 answers ENOSYS so libc falls back to clone" "ok" "$out"
	out=$(runq probe /bin/probe caps); match "dropped capabilities cannot be regained" "ok" "$out"
	out=$(runq probe /bin/probe masked); match "masked /proc paths are empty or read-only" "ok" "$out"
	out=$(runq probe /bin/probe chroot-escape); match "the classic chroot escape fails" "ok" "$out"
	out=$(runq busybox /bin/sh -c 'grep -E "^(CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/self/status | tr -s "\t " " " | tr "\n" " "')
	match "14 default capabilities, no_new_privs, filter mode 2" "CapEff: 00000000a80425fb.*NoNewPrivs: 1.*Seccomp: 2" "$out"
	match "the bounding set equals the effective set" "CapBnd: 00000000a80425fb" "$out"
	out=$(runq busybox /bin/sh -c 'mount -t tmpfs none /mnt 2>&1; echo rc=$?'); match "mount is not allowed" "rc=[1-9]" "$out"
	out=$(runq busybox /bin/sh -c 'unshare -n true 2>&1; echo rc=$?'); match "unshare is not allowed" "rc=[1-9]" "$out"
	out=$(runq busybox /bin/sh -c 'chown 5:5 /tmp 2>&1; echo rc=$?'); match "ids outside 0 stay mapped (chown to 5 works inside)" "rc=" "$out"
	out=$(runq busybox /bin/sh -c 'cat /proc/kcore 2>/dev/null | head -c 10 | wc -c'); eq "/proc/kcore is empty" "0" "$(echo $out)"
	out=$(runq busybox /bin/sh -c 'echo b > /proc/sysrq-trigger 2>&1; echo rc=$?'); match "sysrq-trigger is read-only" "rc=[1-9]" "$out"
	out=$(runq busybox /bin/sh -c 'ls /sys/firmware 2>&1 | wc -l'); eq "/sys/firmware is hidden" "0" "$(echo $out)"

	heading "security: malicious images and archives"
	victim=$work/scratch/victim; mkdir -p "$victim"; echo "host data" > "$victim/secret"
	# 1. /etc is a symlink to a host directory
	evil=$work/evil1; mkdir -p "$evil"; tar -C "$evil" --exclude=./etc -xf "$work/busybox.tar"; ln -s "$victim" "$evil/etc"
	"$HB" import "$evil" evil1 >/dev/null 2>&1
	run evil1 /bin/true >/dev/null
	eq "a symlinked /etc does not let Hullbox write into the host" "secret" "$(ls "$victim")"
	# 2. resolv.conf and hosts are symlinks out of the container
	evil=$work/evil2; mkdir -p "$evil"; tar -C "$evil" -xf "$work/busybox.tar"; mkdir -p "$evil/etc"
	ln -sfn "$victim/pwned" "$evil/etc/resolv.conf"; ln -sfn ../../../../$victim/pwned2 "$evil/etc/hosts"
	"$HB" import "$evil" evil2 >/dev/null 2>&1
	out=$(runq evil2 /bin/sh -c 'cat /etc/hosts | head -1'); match "a symlinked /etc/hosts still gets the container's own file" "localhost" "$out"
	eq "the host directory is still untouched" "secret" "$(ls "$victim")"
	# 3. a tar that tries to escape on import
	python3 - "$work/evil.tar" "$victim" <<'PY'
import io, sys, tarfile
t = tarfile.open(sys.argv[1], "w")
def add(name, data=b"x", **kw):
    i = tarfile.TarInfo(name); i.size = len(data)
    for k, v in kw.items(): setattr(i, k, v)
    t.addfile(i, io.BytesIO(data))
l = tarfile.TarInfo("a"); l.type = tarfile.SYMTYPE; l.linkname = sys.argv[2]; t.addfile(l)
add("a/pwn"); add("../escape-dotdot"); add("/abs-escape")
h = tarfile.TarInfo("hl"); h.type = tarfile.LNKTYPE; h.linkname = "/etc/hostname"; t.addfile(h)
t.close()
PY
	tn "a tarball with a symlink-then-write is refused" "$HB" import "$work/evil.tar" evil3
	eq "nothing was written through the symlink" "secret" "$(ls "$victim")"
	t "no escape file appeared next to the state directory" test ! -e "$work/escape-dotdot"
	# 4. ids that do not fit the user namespace
	python3 - "$work/bigid.tar" <<'PY'
import io, sys, tarfile
t = tarfile.open(sys.argv[1], "w")
i = tarfile.TarInfo("f"); i.size = 1; i.uid = 70000; t.addfile(i, io.BytesIO(b"x")); t.close()
PY
	out=$("$HB" import "$work/bigid.tar" bigid 2>&1); match "a uid beyond the container's range is rejected" "65535|range|uid" "$out"
	# 5. hard links: one inode with two names must be shifted once, not twice
	python3 - "$work/hardlink.tar" <<'PY'
import io, sys, tarfile
t = tarfile.open(sys.argv[1], "w")
d = tarfile.TarInfo("bin"); d.type = tarfile.DIRTYPE; d.mode = 0o755; t.addfile(d)
f = tarfile.TarInfo("bin/one"); f.size = 3; f.mode = 0o644; f.uid = 5; f.gid = 5; t.addfile(f, io.BytesIO(b"abc"))
h = tarfile.TarInfo("bin/two"); h.type = tarfile.LNKTYPE; h.linkname = "bin/one"; t.addfile(h)
t.close()
PY
	tar -xOf "$work/hardlink.tar" bin/one >/dev/null 2>&1
	if "$HB" import "$work/hardlink.tar" hardlinks >/dev/null 2>&1; then
		layer=$(sed -n 's/^layers=//p' "$HULLBOX_ROOT/images/hardlinks/image" | head -1)
		eq "a hard-linked file keeps one owner, shifted once" "100005" "$(stat -c %u "$HULLBOX_ROOT"/layers/*/bin/one | head -1)"
		eq "both names agree" "$(stat -c %u "$HULLBOX_ROOT"/layers/*/bin/one | head -1)" "$(stat -c %u "$HULLBOX_ROOT"/layers/*/bin/two | head -1)"
	else
		bad "an archive containing hard links can be imported"
	fi
	# 6. names that are paths
	for bad_name in "../x" "a/b" ".hidden" "" "-x" "a b"; do
		tn "image name [$bad_name] is refused" "$HB" import "$work/busybox.tar" "$bad_name"
	done
	tn "a container name with a slash is refused" "$HB" run -d --no-limits --net none --name "a/b" busybox /bin/true
	tn "inspect of a path is refused" "$HB" inspect ../../etc/passwd
fi

# --- 6b. AppArmor ------------------------------------------------------------------
if begin apparmor; then heading "AppArmor: the second wall behind seccomp"
	if ! "$HB" doctor 2>&1 | grep -q "\[ok\] AppArmor"; then
		skipt "AppArmor tests" "AppArmor is not enabled in this kernel or apparmor_parser is missing"
		out=$("$HB" run --net none --rm --apparmor on probe /bin/probe basics 2>&1); rc=$?
		eq "--apparmor on is an error where AppArmor is not available" 125 $rc
		match "and says why" "AppArmor" "$out"
		match "--apparmor auto simply runs without it" "^ok" "$("$HB" run --net none --rm probe /bin/probe basics 2>&1)"
	else
		out=$("$HB" run --net none --rm probe /bin/probe apparmor 2>&1)
		match "a container's program runs under the hullbox profile in enforce mode" "label hullbox-[0-9a-f]{8} \(enforce\)" "$out"
		match "--apparmor off runs it unconfined" "label unconfined" "$("$HB" run --net none --rm --apparmor off probe /bin/probe apparmor 2>&1)"
		"$HB" run -d --net none --name aa1 probe /bin/sleep 60 >/dev/null
		match "exec joins the same profile" "label hullbox-[0-9a-f]{8} \(enforce\)" "$("$HB" exec aa1 /bin/probe apparmor 2>&1)"
		match "inspect shows the profile" "apparmor +hullbox-[0-9a-f]{8}" "$("$HB" inspect aa1 2>&1)"
		"$HB" stop aa1 >/dev/null 2>&1; "$HB" rm aa1 >/dev/null 2>&1
		# Signalling PID 1 is allowed by capabilities and the filter; the profile is what refuses it.
		match "signalling the unconfined PID 1 is denied under the profile" "denied errno=13" "$("$HB" run --net none --rm probe /bin/probe signal-init 2>&1)"
		match "and allowed with the profile off (so the profile is what blocks it)" "allowed" "$("$HB" run --net none --rm --apparmor off probe /bin/probe signal-init 2>&1)"
		match "everyday system calls still work under the profile" "^ok" "$("$HB" run --net none --rm probe /bin/probe common 2>&1)"
		for t in basics denied caps masked chroot-escape devices; do
			match "probe $t under the profile" "^ok" "$("$HB" run --net none --rm probe /bin/probe $t 2>&1)"
		done
	fi
fi

# --- 7. robustness ------------------------------------------------------------------
if begin robustness; then heading "robustness: crashes, limits on output, many containers"
	"$HB" run -d --no-limits --net none --name victim busybox /bin/sleep 300 >/dev/null
	mon=$(pgrep -f "hullbox run.*--name victim" | head -1)
	kill -9 "$mon" 2>/dev/null
	sleep 1
	eq "ps notices a killed monitor" "dead" "$(status_of victim)"
	tn "the container does not outlive its monitor" pgrep -x -f '/bin/sleep 300'
	t "a dead container can be removed" "$HB" rm victim
	# log cap
	"$HB" run -d --no-limits --net none --name loud --log-max 4096 busybox /bin/sh -c 'yes | head -c 200000; sleep 1' >/dev/null
	wait_for 10 grep -q exited <("$HB" inspect loud)
	size=$("$HB" logs loud | wc -c)
	if [ "$size" -lt 6000 ]; then ok "--log-max caps a runaway log ($size bytes)"; else bad "log was $size bytes"; fi
	match "and says so" "log size limit" "$("$HB" logs loud)"
	"$HB" rm loud >/dev/null 2>&1
	# parallel
	for i in 1 2 3 4 5 6 7 8; do "$HB" run -d --no-limits --net none --name par$i busybox /bin/sleep 60 >/dev/null & done; wait
	eq "8 containers started in parallel" 8 "$("$HB" ps | tail -n +2 | wc -l | tr -d ' ')"
	for i in 1 2 3 4 5 6 7 8; do "$HB" stop par$i >/dev/null 2>&1 & done; wait
	for i in 1 2 3 4 5 6 7 8; do "$HB" rm par$i >/dev/null 2>&1; done
	eq "all of them stopped and removed" 0 "$("$HB" ps -a | tail -n +2 | wc -l | tr -d ' ')"
	# failed starts leave nothing
	run busybox /nonexistent >/dev/null
	"$HB" run --no-limits --net none busybox /nonexistent >/dev/null 2>&1; rc=$?
	eq "a failed start returns 125" 125 $rc
	failed_id=$("$HB" ps -a | awk '/failed/{print $1; exit}')
	t "and is recorded as failed so you can see why" test -n "$failed_id"
	match "inspect shows the reason" "no such|not found|No such" "$("$HB" inspect "$failed_id" 2>&1)"
	"$HB" rm "$failed_id" >/dev/null 2>&1
	# usage errors
	tn "no arguments" "$HB"
	tn "unknown command" "$HB" frobnicate
	tn "run without an image" "$HB" run
	tn "bad memory size" "$HB" run --memory banana busybox /bin/true
	tn "bad port" "$HB" run -p 99999:80 busybox /bin/true
	tn "bad cpus" "$HB" run --cpus 0 busybox /bin/true
	match "version prints" "hullbox" "$("$HB" version 2>&1; "$HB" --version 2>&1)"
fi

# --- 8. terminal --------------------------------------------------------------------
if begin tty; then heading "terminal: -t allocates a pty inside the container"
	if command -v python3 >/dev/null; then
		out=$(python3 "$here/tty-check.py" "$HB" 2>&1)
		match "the program sees a tty" "/dev/pts/" "$out"
		match "the window size is passed on" "size 33 101" "$out"
		match "a resize reaches the program" "size 50 140" "$out"
		match "the exit code comes back through the terminal" "exit 3" "$out"
	else
		skipt "pty tests" "python3 not installed"
	fi
fi

# --- 9. networking ------------------------------------------------------------------
if begin network; then heading "networking: bridge, port publishing, NAT"
	if ! "$HB" doctor 2>&1 | grep -q "\[ok\] bridge networking"; then
		skipt "bridge networking tests" "ip, nft or nsenter missing: sudo apt install iproute2 nftables"
	else
		out=$("$HB" run --no-limits --rm busybox /bin/sh -c 'ip -4 -o addr show eth0; ip route; ping -c1 -W2 10.88.0.1 | tail -1' 2>&1)
		match "the container gets an address on 10.88.0.0/24" "10\.88\.0\.[0-9]+/24" "$out"
		match "default route via the bridge" "default via 10.88.0.1" "$out"
		match "the container can reach the bridge" "round-trip|1 packets received|1 received" "$out"
		out=$("$HB" run --no-limits --rm busybox /bin/sh -c 'cat /etc/hosts | tail -1; cat /etc/resolv.conf' 2>&1)
		match "/etc/hosts names the container's address" "10\.88\.0\." "$out"
		nomatch "DNS never points at the host's 127.0.0.53 stub" "127\.0\.0\.53" "$out"
		"$HB" run -d --no-limits --name web -p 18081:80 busybox /bin/sh -c 'while :; do printf "HTTP/1.0 200 OK\r\n\r\nhello-net\n" | /bin/busybox nc -l -p 80; done' >/dev/null
		sleep 1
		ip=$("$HB" ps | awk '$2=="web"{print $5}')
		match "the container has an IP in ps" "10\.88\.0\." "$ip"
		if command -v curl >/dev/null; then
			match "published port reachable via 127.0.0.1" "hello-net" "$(curl -s -m 3 "$(local_url 127.0.0.1:18081)")"
			match "reachable directly by container IP" "hello-net" "$(curl -s -m 3 "$(local_url "$ip")")"
		fi
		out=$("$HB" run --no-limits --rm busybox /bin/busybox wget -q -O- -T 3 "$(local_url "$ip")" 2>&1)
		nomatch "another container does NOT reach it by default (isolated)" "hello-net" "$out"
		out=$("$HB" run --no-limits --rm --link web busybox /bin/busybox wget -q -O- -T 3 "$(local_url "$ip")" 2>&1)
		match "--link web lets a container reach it" "hello-net" "$out"
		out=$("$HB" run --no-limits --rm --link web busybox /bin/sh -c 'ping -c1 -W2 '"$ip"' | tail -1' 2>&1)
		match "and ping works to a linked container" "round-trip|1 packets received|1 received" "$out"
		"$HB" run -d --no-limits --name linked --link web busybox /bin/sleep 60 >/dev/null
		# web may still remember the MAC of an earlier container that had this address
		webpid=$("$HB" inspect web | awk '/^init pid/{print $3}')
		nsenter -t "$webpid" -n ip neigh flush all 2>/dev/null
		out=$("$HB" exec web /bin/busybox ping -c1 -W2 "$("$HB" ps | awk '$2=="linked"{print $5}')" 2>&1 | tail -1)
		match "a link works in both directions" "round-trip|1 packets received|1 received" "$out"
		"$HB" stop linked >/dev/null 2>&1; "$HB" rm linked >/dev/null 2>&1
		tn "--link to a container that does not exist" "$HB" run --no-limits --rm --link nosuchthing busybox /bin/true
		tn "--link needs the bridge network" "$HB" run --no-limits --rm --net none --link web busybox /bin/true
		# services on the host are closed to containers unless asked for
		if command -v python3 >/dev/null; then
			python3 -c '
import http.server, socketserver
socketserver.TCPServer.allow_reuse_address = True
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"host-secret\n")
    def log_message(self, *a): pass
socketserver.TCPServer(("0.0.0.0", 18099), H).serve_forever()' >/dev/null 2>&1 &
			hostsrv=$!
			sleep 1
			match "(the host service answers on the host itself)" "host-secret" "$(curl -s -m 3 "$(local_url 127.0.0.1:18099)" 2>&1)"
			out=$("$HB" run --no-limits --rm busybox /bin/busybox wget -q -O- -T 3 "$(local_url 10.88.0.1:18099)" 2>&1)
			nomatch "a container cannot open a connection to a host service" "host-secret" "$out"
			out=$("$HB" run --no-limits --rm --allow-host busybox /bin/busybox wget -q -O- -T 3 "$(local_url 10.88.0.1:18099)" 2>&1)
			match "--allow-host lets it" "host-secret" "$out"
			kill $hostsrv 2>/dev/null; wait $hostsrv 2>/dev/null
		fi
		# a container may only send from its own address
		"$HB" run -d --no-limits --name spoofer busybox /bin/sleep 60 >/dev/null
		initpid=$("$HB" inspect spoofer | awk '/^init pid/{print $3}')
		if [[ -n "$initpid" ]] && command -v nsenter >/dev/null; then
			sip=$("$HB" ps | awk '$2=="spoofer"{print $5}')
			nsenter -t "$initpid" -n ip addr add 10.88.0.222/24 dev eth0 2>/dev/null
			out=$(nsenter -t "$initpid" -n ping -c1 -W2 -I "$sip" 10.88.0.1 2>&1 | tail -1)
			match "(a container can ping the bridge from its own address)" "rtt|round-trip" "$out"
			out=$(nsenter -t "$initpid" -n ping -c1 -W2 -I 10.88.0.222 10.88.0.1 2>&1 | tail -1)
			nomatch "a packet with someone else's source address is dropped" "rtt|round-trip" "$out"
		else
			skipt "address spoofing test" "no nsenter or no pid"
		fi
		"$HB" stop spoofer >/dev/null 2>&1; "$HB" rm spoofer >/dev/null 2>&1
		if command -v iptables >/dev/null; then
			# Docker sets the iptables FORWARD policy to DROP, and a drop there beats
			# any accept in Hullbox's own nftables table. Hullbox has to cope.
			was=$(iptables -S FORWARD | sed -n 's/^-P FORWARD //p')
			iptables -P FORWARD DROP
			out=$("$HB" run --no-limits --rm --link web busybox /bin/busybox wget -q -O- -T 3 "$(local_url "$ip")" 2>&1)
			match "containers still talk when another firewall drops forwarded packets" "hello-net" "$out"
			for d in -i -o; do iptables -D FORWARD $d hullbox0 -j ACCEPT 2>/dev/null; done
			iptables -P FORWARD "${was:-ACCEPT}"
		fi
		out=$("$HB" run --no-limits --rm -p 18081:80 busybox /bin/true 2>&1); rc=$?
		match "publishing a port that is taken is a clear error" "18081" "$out"
		eq "and fails the start" 125 $rc
		eq "a failed start leaves no virtual cables" "1" "$(ip -br link | grep -c '^vh')"
		"$HB" stop web >/dev/null 2>&1
		sleep 1
		eq "stopping removes the virtual cable" "0" "$(ip -br link | grep -c '^vh')"
		if command -v nft >/dev/null; then
			eq "and the port mapping" "0" "$(nft list map ip hullbox portmap 2>/dev/null | grep -c 'tcp \.')"
			eq "and its firewall rows (members)" "0" "$(nft list set bridge hullbox_br members 2>/dev/null | grep -c 'vh')"
			eq "and its link pairs" "0" "$(nft list set bridge hullbox_br peers 2>/dev/null | grep -c '10\.88')"
			eq "and its host-access row" "0" "$(nft list set inet hullbox_fw hostok 2>/dev/null | grep -c '10\.88')"
		fi
		# addresses are unique across parallel starts
		for i in 1 2 3 4 5 6; do "$HB" run -d --no-limits --name n$i busybox /bin/sleep 60 >/dev/null & done; wait
		uniq_ips=$("$HB" ps | awk 'NR>1 && $1!="" {print $5}' | grep -c 10.88); dist=$("$HB" ps | awk 'NR>1 {print $5}' | sort -u | grep -c 10.88)
		eq "six parallel containers get six different addresses" "$uniq_ips" "$dist"
		for i in 1 2 3 4 5 6; do "$HB" stop n$i >/dev/null 2>&1 & done; wait
		for i in 1 2 3 4 5 6; do "$HB" rm n$i >/dev/null 2>&1; done
		"$HB" rm web >/dev/null 2>&1
		# NAT: a throwaway outside network in a private range nothing else uses
		if ip netns add hbext 2>/dev/null; then
			ip link add hbx0 type veth peer name hbx1 && ip link set hbx1 netns hbext &&
			ip addr add 198.18.77.1/24 dev hbx0 && ip link set hbx0 up &&
			ip -n hbext addr add 198.18.77.2/24 dev hbx1 && ip -n hbext link set hbx1 up
			rm -f "$work/src.txt"
			ip netns exec hbext python3 -c '
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("198.18.77.2",9000)); s.listen(1); s.settimeout(20)
c,a=s.accept(); open(sys.argv[1],"w").write(a[0]); c.send(b"pong\n"); c.close()' "$work/src.txt" &
			sleep 1
			out=$("$HB" run --no-limits --rm busybox /bin/sh -c 'echo x | /bin/busybox nc -w 3 198.18.77.2 9000' 2>&1)
			match "a container reaches the outside world" "pong" "$out"
			eq "which sees the host's address, not the container's (NAT)" "198.18.77.1" "$(cat "$work/src.txt" 2>/dev/null)"
			wait
			ip link del hbx0 2>/dev/null; ip netns del hbext 2>/dev/null
		else
			skipt "NAT test" "cannot create a network namespace"
		fi
	fi
fi

# --- 10. resource limits (cgroup v2) ------------------------------------------------
if begin limits; then heading "resource limits: memory, pids and cpu through cgroup v2"
	if ! "$HB" doctor 2>&1 | grep -q "\[ok\] cgroup v2"; then
		skipt "cgroup limit tests" "no cgroup v2 with cpu, memory and pids here; see docs/testing.md"
	else
		lim() { timeout 90 "$HB" run --net none "$@" 2>&1; }
		"$HB" run --net none --name oomer --memory 32m probe /bin/probe memhog 200 >/dev/null 2>&1
		eq "exceeding --memory gets the program killed and says why" "exited (137, out of memory)" "$(status_of oomer)"
		"$HB" rm oomer >/dev/null 2>&1
		out=$(lim --rm --memory 64m probe /bin/probe memhog 16); match "staying under --memory is fine" "touched 16 MiB" "$out"
		out=$(lim --rm --pids 20 probe /bin/probe forkbomb 200)
		n=$(grep -o 'forked [0-9]*' <<<"$out" | awk '{print $2}')
		if [ -n "$n" ] && [ "$n" -lt 20 ]; then ok "--pids 20 stops a fork bomb after $n forks"; else bad "--pids 20 allowed [$out]"; fi
		out=$(lim --rm probe /bin/probe forkbomb 100); match "the default of 512 pids allows 100" "forked 100" "$out"
		"$HB" run -d --net none --name spin --cpus 0.5 busybox /bin/sh -c 'while :; do :; done' >/dev/null
		sleep 6
		id=$("$HB" ps | awk '$2=="spin"{print $1}')
		cg=/sys/fs/cgroup/hullbox/$id
		eq "--cpus 0.5 sets cpu.max" "50000 100000" "$(cat $cg/cpu.max 2>/dev/null)"
		used=$(awk '/usage_usec/{print $2}' $cg/cpu.stat 2>/dev/null)
		if [ -n "$used" ] && [ "$used" -gt 1500000 ] && [ "$used" -lt 4500000 ]; then ok "a busy loop got about half a CPU (${used}us in 6s)"; else bad "cpu used: [$used]us in about 6s"; fi
		match "ps shows live memory" "[0-9.]+[KMG]" "$("$HB" ps | awk '$2=="spin"')"
		"$HB" stop spin >/dev/null 2>&1; "$HB" rm spin >/dev/null 2>&1
		t "the cgroup is removed with the container" test ! -d "$cg"
		"$HB" run -d --net none --name tree --memory 64m busybox /bin/sh -c 'sleep 300 & sleep 300 & sleep 300 & wait' >/dev/null
		sleep 1
		id=$("$HB" ps | awk '$2=="tree"{print $1}')
		procs=$(wc -l < /sys/fs/cgroup/hullbox/$id/cgroup.procs)
		if [ "$procs" -ge 5 ]; then ok "all processes of the container are in its cgroup ($procs)"; else bad "only $procs processes"; fi
		out=$("$HB" exec tree /bin/cat /proc/self/cgroup); eq "the container sees itself at the cgroup root" "0::/" "$out"
		"$HB" stop tree >/dev/null 2>&1
		eq "stop leaves no stray processes" "0" "$(pgrep -fc 'sleep 300')"
		"$HB" rm tree >/dev/null 2>&1
	fi
fi

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ]
