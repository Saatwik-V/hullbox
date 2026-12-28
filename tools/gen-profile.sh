#!/bin/sh
# Turns src/apparmor-profile.txt into a C include: the file as one string literal.
# Usage: gen-profile.sh src/apparmor-profile.txt > build/apparmor-profile.inc
set -eu
in=${1:?usage: gen-profile.sh <profile>}
echo "/* Generated from $(basename "$in") by tools/gen-profile.sh. Do not edit. */"
sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/"/' -e 's/$/\\n"/' "$in"
