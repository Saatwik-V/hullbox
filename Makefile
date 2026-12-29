CC      ?= cc
CFLAGS  ?= -O2 -g
WARN    := -std=gnu11 -Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes
SRC     := $(wildcard src/*.c)
HDR     := $(wildcard src/*.h)
SECINC  := build/seccomp-allow.inc
AAINC   := build/apparmor-profile.inc
INC     := $(SECINC) $(AAINC)
PREFIX  ?= /usr/local

all: build/hullbox

build:
	mkdir -p build

# The syscall allow-list is plain text; this turns it into a C include.
$(SECINC): src/seccomp-allow.txt tools/gen-allowlist.sh | build
	tools/gen-allowlist.sh src/seccomp-allow.txt > $@

# The AppArmor profile is plain text too, embedded as a string.
$(AAINC): src/apparmor-profile.txt tools/gen-profile.sh | build
	tools/gen-profile.sh src/apparmor-profile.txt > $@

build/hullbox: $(SRC) $(HDR) $(INC) | build
	$(CC) $(CFLAGS) $(WARN) $(LDFLAGS) -Ibuild -o $@ $(SRC)

# A statically linked build, handy for copying into a VM.
static: $(SRC) $(HDR) $(INC) | build
	$(CC) $(CFLAGS) $(WARN) -static -Ibuild -o build/hullbox-static $(SRC)

# Test helpers run *inside* containers, so they must not depend on shared libraries.
build/probe: tests/probe.c | build
	$(CC) $(CFLAGS) $(WARN) -static -o $@ $<

# The browser lab's attempts, run inside containers (tools/lab/).
build/attack: tools/lab/attack.c | build
	$(CC) $(CFLAGS) $(WARN) -static -o $@ $<

build/test_util: tests/test_util.c src/util.c src/state.c src/hullbox.h | build
	$(CC) -O1 -g $(WARN) -fsanitize=address,undefined -Isrc -o $@ tests/test_util.c src/util.c src/state.c

unit: build/test_util
	build/test_util

# A seeded fuzzer for the parsers and the `run` option parser (see tests/fuzz_parse.c).
FUZZ_SRC := $(filter-out src/main.c src/monitor.c,$(SRC))
build/fuzz_parse: tests/fuzz_parse.c $(SRC) $(HDR) $(INC) | build
	$(CC) -O1 -g $(WARN) -fsanitize=address,undefined -fno-sanitize-recover=undefined -Isrc -Ibuild -o $@ tests/fuzz_parse.c $(FUZZ_SRC)

FUZZ_SEED ?= 1
FUZZ_ITERS ?= 20000
fuzz-parse: build/fuzz_parse
	build/fuzz_parse $(FUZZ_SEED) $(FUZZ_ITERS)

# Hostile archives against `hullbox import` (needs root).
fuzz-import: build/hullbox
	sudo python3 tests/fuzz_import.py --seed $(FUZZ_SEED) --cases 300

fuzz: fuzz-parse fuzz-import

# Everything: unit tests, then the end-to-end suite (needs root; see docs/testing.md).
test: unit build/hullbox build/probe
	sudo tests/integration.sh

install: build/hullbox
	install -D -m 0755 build/hullbox $(DESTDIR)$(PREFIX)/bin/hullbox

clean:
	rm -rf build

.PHONY: all static unit test fuzz fuzz-parse fuzz-import install clean
