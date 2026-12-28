#!/usr/bin/env bash
#
# Boots a stock Ubuntu 24.04 kernel (6.8) in QEMU and runs the tests that need cgroup
# v2 and a real distribution kernel. Use it when your machine has no cgroup v2 (a
# container, WSL1, an old distro) or to check against the kernel Ubuntu 24.04 ships.
# It needs no KVM (QEMU emulates the CPU) and takes about two minutes.
#
#   sudo apt install qemu-system-x86 zstd cpio busybox-static
#   make static build/probe
#   tests/vm/run.sh
#
# The kernel is downloaded with `apt-get download` into a cache directory; nothing is
# installed on the machine.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
cache=${HB_VM_CACHE:-$HOME/.cache/hullbox-vm}
kver=${KVER:-}
for tool in qemu-system-x86_64 zstd cpio gzip dpkg-deb; do
	command -v "$tool" >/dev/null || { echo "missing $tool: sudo apt install qemu-system-x86 zstd cpio" >&2; exit 2; }
done
[ -x "$top/build/hullbox-static" ] && [ -x "$top/build/probe" ] || { echo "run: make static build/probe" >&2; exit 2; }

mkdir -p "$cache"
if [ -z "$kver" ]; then
	# linux-image-generic is only a pointer to the current numbered kernel package.
	kimg=$(apt-cache depends linux-image-generic 2>/dev/null | awk '/Depends: linux-image-[0-9]/{print $2; exit}')
else
	kimg=linux-image-$kver-generic
fi
[ -n "$kimg" ] || { echo "cannot work out the kernel package (is apt configured?)" >&2; exit 2; }
kmod=${kimg/linux-image/linux-modules}
(cd "$cache" && ls "${kimg}"_*.deb "${kmod}"_*.deb >/dev/null 2>&1 || apt-get download "$kimg" "$kmod")

# AppArmor's parser and its include files, fetched the same way and extracted into the
# temporary directory only; the VM test of the profile needs them.
(cd "$cache" && ls apparmor_*.deb libapparmor1_*.deb >/dev/null 2>&1 || apt-get download apparmor libapparmor1)

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/k"
for d in "$cache/${kimg}"_*.deb "$cache/${kmod}"_*.deb; do dpkg-deb -x "$d" "$tmp/k"; done
kernel=$(ls "$tmp"/k/boot/vmlinuz-*)
kdir=$(ls -d "$tmp"/k/lib/modules/*)

r=$tmp/root
mkdir -p "$r"/{bin,sbin,usr/bin,proc,sys,dev,tmp,var/lib,etc,lib,lib64,mods,images,run}
bb=$(command -v busybox) || { echo "install busybox-static" >&2; exit 2; }
cp "$bb" "$r/bin/busybox"
for a in sh mount umount mkdir ls cat echo sleep insmod grep sed awk poweroff head tail wc ps kill id date tr cut sort switch_root; do
	ln -sf busybox "$r/bin/$a"
done
# hullbox shells out to GNU tar and cp, so they travel with their libraries.
for b in tar cp; do
	cp "$(command -v $b)" "$r/usr/bin/"
	ldd "$(command -v $b)" | grep -o '/[^ ]*' | sort -u | while read -r l; do mkdir -p "$r$(dirname "$l")"; cp -L "$l" "$r$l"; done
done
aa=$tmp/aa; mkdir -p "$aa"
for d in "$cache"/apparmor_*.deb "$cache"/libapparmor1_*.deb; do dpkg-deb -x "$d" "$aa"; done
cp "$aa/sbin/apparmor_parser" "$r/sbin/"
LD_LIBRARY_PATH="$aa/usr/lib/x86_64-linux-gnu:$aa/lib/x86_64-linux-gnu" ldd "$aa/sbin/apparmor_parser" | grep -o '/[^ ]*' | sort -u | while read -r l; do
	mkdir -p "$r$(dirname "$l")"; cp -L "$l" "$r$l" 2>/dev/null || true
done
mkdir -p "$r/lib/x86_64-linux-gnu" "$r/usr/lib/x86_64-linux-gnu"
cp -L "$aa"/usr/lib/x86_64-linux-gnu/libapparmor.so.1 "$r/lib/x86_64-linux-gnu/" "$r/usr/lib/x86_64-linux-gnu/" 2>/dev/null || cp -L "$aa"/usr/lib/x86_64-linux-gnu/libapparmor.so.1 "$r/lib/x86_64-linux-gnu/"
mkdir -p "$r/etc/apparmor.d"; cp -a "$aa/etc/apparmor.d/abstractions" "$aa/etc/apparmor.d/tunables" "$aa/etc/apparmor.d/abi" "$r/etc/apparmor.d/"
cp "$top/build/hullbox-static" "$r/bin/hullbox"
cp "$top/build/probe" "$r/bin/probe"
cp "$here/init.sh" "$r/init"; chmod +x "$r/init"
zstd -dqf "$kdir"/kernel/fs/overlayfs/overlay.ko.zst -o "$r/mods/overlay.ko"

# the test image: busybox plus the probe program
"$top/tools/mkimage-busybox.sh" "$tmp/busybox.tar" >/dev/null
mkdir -p "$tmp/img"; tar -C "$tmp/img" -xf "$tmp/busybox.tar"; cp "$top/build/probe" "$tmp/img/bin/probe"
tar --numeric-owner --owner=0 --group=0 -C "$tmp/img" -cf "$r/images/probe.tar" .

(cd "$r" && find . | cpio -o -H newc 2>/dev/null | gzip -1 > "$tmp/initrd.gz")
echo "booting $(basename "$kernel") ..."
timeout "${HB_VM_TIMEOUT:-600}" qemu-system-x86_64 -m 1024 -smp 2 -nographic -no-reboot \
	-kernel "$kernel" -initrd "$tmp/initrd.gz" \
	-append "console=ttyS0 panic=-1 quiet loglevel=3 apparmor=1 security=apparmor rdinit=/init" | tee "$tmp/out.txt" | grep -E "^(kernel|--|PASS|FAIL|VMTEST)" || true
tail -1 < <(grep "VMTEST RESULT" "$tmp/out.txt") | grep -q " 0 failed" || { echo "VM tests failed or did not finish"; exit 1; }
