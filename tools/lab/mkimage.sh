#!/bin/bash
# Builds the image the browser lab uses: busybox plus the `probe` and `attack` programs.
#   make build/probe build/attack
#   tools/lab/mkimage.sh lab.tar
#   sudo hullbox import lab.tar lab
set -euo pipefail
out=${1:?usage: mkimage.sh OUTPUT.tar}
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../..
for p in probe attack; do [[ -x "$root/build/$p" ]] || { echo "build it first: make build/$p" >&2; exit 1; }; done
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
"$root/tools/mkimage-busybox.sh" "$work/busybox.tar" >/dev/null
mkdir "$work/root"
tar -C "$work/root" -xf "$work/busybox.tar"
cp "$root/build/probe" "$root/build/attack" "$work/root/bin/"
tar --numeric-owner --owner=0 --group=0 -C "$work/root" -cf "$out" .
echo "wrote $out"
