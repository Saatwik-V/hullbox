CC      ?= cc
CFLAGS  ?= -O2 -g
WARN    := -std=gnu11 -Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes
SRC     := $(wildcard src/*.c)
HDR     := $(wildcard src/*.h)
INC     := build/seccomp-allow.inc
PREFIX  ?= /usr/local

all: build/hullbox

build:
	mkdir -p build

# The syscall allow-list is plain text; this turns it into a C include.
$(INC): src/seccomp-allow.txt tools/gen-allowlist.sh | build
	tools/gen-allowlist.sh src/seccomp-allow.txt > $@

build/hullbox: $(SRC) $(HDR) $(INC) | build
	$(CC) $(CFLAGS) $(WARN) $(LDFLAGS) -Ibuild -o $@ $(SRC)

# A statically linked build, handy for copying into a VM.
static: $(SRC) $(HDR) $(INC) | build
	$(CC) $(CFLAGS) $(WARN) -static -Ibuild -o build/hullbox-static $(SRC)

# Test helpers run *inside* containers, so they must not depend on shared libraries.
build/probe: tests/probe.c | build
	$(CC) $(CFLAGS) $(WARN) -static -o $@ $<

build/test_util: tests/test_util.c src/util.c src/state.c src/hullbox.h | build
	$(CC) -O1 -g $(WARN) -fsanitize=address,undefined -Isrc -o $@ tests/test_util.c src/util.c src/state.c

unit: build/test_util
	build/test_util

# Everything: unit tests, then the end-to-end suite (needs root; see docs/testing.md).
test: unit build/hullbox build/probe
	sudo tests/integration.sh

install: build/hullbox
	install -D -m 0755 build/hullbox $(DESTDIR)$(PREFIX)/bin/hullbox

clean:
	rm -rf build

.PHONY: all static unit test install clean
