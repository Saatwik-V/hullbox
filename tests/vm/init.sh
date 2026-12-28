#!/bin/sh
# Runs as PID 1 inside the test VM (see run.sh). Prints "PASS"/"FAIL" lines and a
# final "VMTEST RESULT: n passed, m failed" that run.sh checks.
export PATH=/bin:/usr/bin:/sbin

# pivot_root does not work when / is the initramfs itself, so move to a tmpfs first.
if [ ! -e /.stage2 ]; then
	mount -t proc proc /proc
	mkdir -p /newroot && mount -t tmpfs tmpfs /newroot
	for d in bin sbin usr lib lib64 mods images etc init; do cp -a /$d /newroot/ 2>/dev/null; done
	mkdir -p /newroot/proc /newroot/sys /newroot/dev /newroot/tmp /newroot/var/lib /newroot/run
	: > /newroot/.stage2
	exec switch_root /newroot /init
fi
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mkdir -p /dev/pts; mount -t devpts devpts /dev/pts
mount -t cgroup2 none /sys/fs/cgroup
mount -t securityfs none /sys/kernel/security 2>/dev/null
mount -t tmpfs tmpfs /tmp; mount -t tmpfs tmpfs /var/lib
mkdir -p /var/lib/hullbox
insmod /mods/overlay.ko 2>&1

# Nothing is prepared for Hullbox here: it enables the cgroup controllers itself.

H=/bin/hullbox
pass=0 fail=0
eq()  { if [ "$2" = "$3" ]; then pass=$((pass+1)); echo "PASS $1"; else fail=$((fail+1)); echo "FAIL $1: expected [$2] got [$3]"; fi; }
has() { if echo "$3" | grep -Eq -- "$2"; then pass=$((pass+1)); echo "PASS $1"; else fail=$((fail+1)); echo "FAIL $1: [$2] not in [$3]"; fi; }
inspect_status() { $H inspect "$1" 2>/dev/null | sed -n 's/^status  *//p'; }

echo "kernel $(uname -r), cgroup controllers: $(cat /sys/fs/cgroup/cgroup.controllers)"
has "doctor sees cgroup v2" "cgroup v2 \(cpu, memory, pids\)" "$($H doctor 2>&1)"
$H import /images/probe.tar probe >/dev/null

echo "-- isolation on this kernel"
eq "uid map" "0 100000 65536" "$($H run --net none --rm probe /bin/sh -c 'cat /proc/self/uid_map' | tr -s ' ' | sed 's/^ //')"
for t in uring keyctl nested-userns; do
	has "$t denied with the filter" "denied" "$($H run --net none --rm probe /bin/probe $t)"
	has "$t allowed with the filter off" "allowed" "$($H run --net none --rm --seccomp off probe /bin/probe $t)"
done
for t in denied clone3 caps masked chroot-escape devices; do
	has "probe $t" "^ok" "$($H run --net none --rm probe /bin/probe $t)"
done

echo "-- memory limit"
$H run --net none --name oom --memory 32m probe /bin/probe memhog 200 >/dev/null 2>&1
eq "program over its limit is killed and reported" "exited (137, out of memory)" "$(inspect_status oom)"
has "program under its limit succeeds" "touched 16 MiB" "$($H run --net none --rm --memory 64m probe /bin/probe memhog 16)"

echo "-- pids limit"
out=$($H run --net none --rm --pids 20 probe /bin/probe forkbomb 200)
n=$(echo "$out" | sed -n 's/^forked //p')
if [ -n "$n" ] && [ "$n" -lt 20 ]; then pass=$((pass+1)); echo "PASS --pids 20 stopped a fork bomb after $n forks"; else fail=$((fail+1)); echo "FAIL --pids 20: [$out]"; fi
has "default limit (512) allows 100" "forked 100" "$($H run --net none --rm probe /bin/probe forkbomb 100)"

echo "-- cpu limit"
$H run -d --net none --name spin --cpus 0.5 probe /bin/sh -c 'while :; do :; done' >/dev/null
sleep 6
id=$($H ps | sed -n 's/^\([0-9a-f]\{12\}\)  *spin .*/\1/p')
cg=/sys/fs/cgroup/hullbox/$id
eq "cpu.max" "50000 100000" "$(cat $cg/cpu.max)"
used=$(sed -n 's/^usage_usec //p' $cg/cpu.stat)
if [ "$used" -gt 1500000 ] && [ "$used" -lt 4500000 ]; then pass=$((pass+1)); echo "PASS 0.5 cpu busy loop used ${used}us in 6s"; else fail=$((fail+1)); echo "FAIL cpu usage ${used}us"; fi
has "throttled" "^[1-9]" "$(sed -n 's/^nr_throttled //p' $cg/cpu.stat)"
has "ps shows memory" "[0-9.]+[KMG]" "$($H ps | grep spin)"
$H stop spin >/dev/null 2>&1
eq "cgroup removed after stop" "gone" "$([ -d $cg ] && echo present || echo gone)"

echo "-- process tree and cleanup"
$H run -d --net none --name tree probe /bin/sh -c 'sleep 300 & sleep 300 & sleep 300 & wait' >/dev/null
sleep 1
id=$($H ps | sed -n 's/^\([0-9a-f]\{12\}\)  *tree .*/\1/p')
n=$(wc -l < /sys/fs/cgroup/hullbox/$id/cgroup.procs)
if [ "$n" -ge 5 ]; then pass=$((pass+1)); echo "PASS $n processes in the container's cgroup"; else fail=$((fail+1)); echo "FAIL only $n processes in cgroup"; fi
eq "container sees itself at the cgroup root" "0::/" "$($H exec tree /bin/cat /proc/self/cgroup)"
$H stop tree >/dev/null 2>&1
eq "stop leaves nothing running" "0" "$(ps | grep -c '[s]leep 300')"

echo "-- killed monitor does not leave a container behind"
$H run -d --net none --name orphan probe /bin/sleep 300 >/dev/null
mon=$(ps | sed -n 's/^ *\([0-9]*\) .*hullbox run.*--name orphan.*/\1/p' | head -1)
kill -9 $mon; sleep 1
eq "no sleep survives" "0" "$(ps | grep -c '[s]leep 300')"
eq "ps reports it dead" "dead" "$(inspect_status orphan)"

echo "-- AppArmor"
eq "the kernel has AppArmor enabled" "Y" "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)"
has "doctor sees it" "\[ok\] AppArmor" "$($H doctor 2>&1)"
has "a program runs under the hullbox profile (enforce)" "label hullbox-[0-9a-f]{8} \(enforce\)" "$($H run --net none --rm probe /bin/probe apparmor 2>&1)"
has "--apparmor off runs it unconfined" "label unconfined" "$($H run --net none --rm --apparmor off probe /bin/probe apparmor 2>&1)"
has "signalling the unconfined PID 1 is denied under the profile" "denied errno=13" "$($H run --net none --rm probe /bin/probe signal-init 2>&1)"
has "and allowed without it" "allowed" "$($H run --net none --rm --apparmor off probe /bin/probe signal-init 2>&1)"
has "everyday system calls still work under the profile" "^ok" "$($H run --net none --rm probe /bin/probe common 2>&1)"
$H run -d --net none --name aa1 probe /bin/sleep 300 >/dev/null
has "exec joins the profile" "label hullbox-[0-9a-f]{8} \(enforce\)" "$($H exec aa1 /bin/probe apparmor 2>&1)"
$H stop aa1 >/dev/null 2>&1
has "stop reaches a confined program" "exited" "$(inspect_status aa1)"

echo "VMTEST RESULT: $pass passed, $fail failed"
poweroff -f
