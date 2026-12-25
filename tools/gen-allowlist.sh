#!/bin/sh
# Turns src/seccomp-allow.txt into a C include file: one SYS_ number per line.
#   name   -> the build fails if the architecture has no such system call
#   ?name  -> skipped if it does not exist here
# Usage: gen-allowlist.sh src/seccomp-allow.txt > build/seccomp-allow.inc
set -eu
in=${1:?usage: gen-allowlist.sh <allow-list>}
echo "/* Generated from $(basename "$in") by tools/gen-allowlist.sh. Do not edit. */"
sed -e 's/#.*//' -e 's/[[:space:]]*$//' -e '/^$/d' "$in" | while read -r name; do
	case "$name" in
	\?*)
		n=${name#?}
		printf '#ifdef SYS_%s\n\tSYS_%s,\n#endif\n' "$n" "$n"
		;;
	*)
		printf '#ifndef SYS_%s\n#error "system call %s does not exist on this architecture; mark it optional with ?"\n#endif\n\tSYS_%s,\n' "$name" "$name" "$name"
		;;
	esac
done
