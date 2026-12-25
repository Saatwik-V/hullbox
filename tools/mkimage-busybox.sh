#!/bin/bash
# Builds a tiny root file system tarball from busybox-static.
#   sudo apt install busybox-static
#   tools/mkimage-busybox.sh busybox.tar
#   sudo hullbox import busybox.tar busybox
set -euo pipefail
out=${1:?usage: mkimage-busybox.sh OUTPUT.tar}
bb=${BUSYBOX:-$(command -v busybox || true)}
[ -n "$bb" ] || { echo "busybox not found: sudo apt install busybox-static" >&2; exit 1; }
if ldd "$bb" >/dev/null 2>&1; then
	echo "$bb is dynamically linked; install busybox-static" >&2
	exit 1
fi

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{bin,sbin,usr/bin,usr/sbin,proc,sys,dev,tmp,etc,root,run,var/tmp,home}
chmod 1777 "$root/tmp" "$root/var/tmp"
cp "$bb" "$root/bin/busybox"
# One symlink per applet, in the directory busybox says it belongs in.
"$bb" --list-full | while read -r applet; do
	[ "$applet" = bin/busybox ] && continue
	mkdir -p "$root/$(dirname "$applet")"
	ln -sf /bin/busybox "$root/$applet"
done
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n' > "$root/etc/passwd"
printf 'root:x:0:\nnobody:x:65534:\n' > "$root/etc/group"
tar --numeric-owner --owner=0 --group=0 -C "$root" -cf "$out" .
echo "wrote $out"
