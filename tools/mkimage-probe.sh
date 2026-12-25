#!/bin/bash
# Builds a test image: busybox plus the `probe` program the tests run inside containers.
#   make build/probe
#   tools/mkimage-probe.sh probe.tar
#   sudo hullbox import probe.tar probe
#   sudo hullbox run --rm probe /bin/probe uring        # denied by the seccomp filter
set -euo pipefail
out=${1:?usage: mkimage-probe.sh OUTPUT.tar}
here=$(cd "$(dirname "$0")" && pwd)
probe=$here/../build/probe
[ -x "$probe" ] || { echo "build it first: make build/probe" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
"$here/mkimage-busybox.sh" "$work/busybox.tar" >/dev/null
mkdir "$work/root"
tar -C "$work/root" -xf "$work/busybox.tar"
cp "$probe" "$work/root/bin/probe"
tar --numeric-owner --owner=0 --group=0 -C "$work/root" -cf "$out" .
echo "wrote $out"
