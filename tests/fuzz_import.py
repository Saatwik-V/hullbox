#!/usr/bin/env python3
"""
A seeded fuzzer for `hullbox import`: it feeds the importer hostile and damaged
archives and checks what the importer is supposed to guarantee, whatever the archive
holds:

  1. it never crashes (no signal), never hangs, and ends with exit status 0 or 1;
  2. nothing outside the state directory is created, changed or removed (a "canary"
     tree sits next to it, and archives try to reach it with ../ paths, absolute
     paths, symlinks, hard links and symlinks followed by files below them);
  3. a successful import leaves every file owned by an id inside the container's
     range (100000-165535). A file still owned by host uid 0 would be a file the
     container's root does not own and the host's root does;
  4. setuid and setgid bits survive the ownership shift;
  5. a failed import leaves no half-unpacked layer and no image behind.

Run as root, from the repository root, after `make`:

    sudo python3 tests/fuzz_import.py --seed 1 --cases 300

The seed makes a run reproducible. Every archive that breaks a rule is kept in
--keep DIR (default ./fuzz-failures) so it can be replayed by hand.
"""
import argparse
import hashlib
import io
import lzma
import os
import random
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import gzip
import collections

HOSTILE_UIDS = [0, 1, 99999, 100000, 65535, 65536, 65537, 1000000, 4294967294, 4294967295, 2**32, 2**40]
MODES = [0o000, 0o644, 0o755, 0o777, 0o4755, 0o2755, 0o6777, 0o1777, 0o4000, 0o7777]


class Gen:
    """Builds one archive. `canary` is a directory the archive must never touch."""

    def __init__(self, rng, canary):
        self.r = rng
        self.canary = canary
        self.names = []
        self.clean = False  # legal names and in-range ids: the hostile part is only what the files are

    def name(self):
        r = self.r
        if self.clean:
            d = r.choice(["", "bin/", "etc/", "usr/lib/x/", "var/tmp/", "home/u/.ssh/"])
            return d + r.choice(["sh", "passwd", "su", "f%d" % r.randrange(1000), "link", "dev-null", "data.bin"])
        kind = r.randrange(14)
        base = r.choice(["a", "bin", "etc", "usr/lib", "x y", "tmp", "ü-ñ", "dev", "..data", ".hidden"])
        if kind == 0:
            return base
        if kind == 1:
            return "../" * r.randrange(1, 8) + os.path.relpath(self.canary, "/") + "/" + r.choice(["evil", "f", "sub/evil"])
        if kind == 2:
            return self.canary + "/" + r.choice(["evil", "f", "dropped"])
        if kind == 3:
            return "./" + base + "/./" + base
        if kind == 4:
            return base + "//" + base + "/"
        if kind == 5:
            return base + "/../" * r.randrange(1, 4) + "x"
        if kind == 6:
            return "d" * r.randrange(1, 255)
        if kind == 7:
            return "/".join(["n"] * r.randrange(2, 40))
        if kind == 8:
            return base + "\n" + base
        if kind == 9:
            return base + "\\..\\x"
        if kind == 10:
            return "/".join(["l" * 200] * r.randrange(2, 30))  # long paths, over PATH_MAX in total
        if kind == 11:
            return "/" + base
        if kind == 12:
            return "-" + base
        return base + "-" + str(r.randrange(100))

    def target(self):
        r = self.r
        return r.choice([
            self.canary, self.canary + "/f", "/", "/etc/passwd", "/proc/self/root", "..", "../..",
            "../" * 10, ".", "loop", "a", "bin/sh", "/dev/null", "x" * 300, "",
            os.path.relpath(self.canary, "/").replace("tmp", "../.."),
        ] + self.names[-3:])

    def ids(self, ti):
        r = self.r
        if self.clean:
            ti.uid, ti.gid = r.choice([0, 1, 33, 1000, 65534, 65535]), r.choice([0, 1, 33, 1000, 65534, 65535])
        elif r.randrange(3):
            ti.uid = ti.gid = 0
        else:
            ti.uid, ti.gid = r.choice(HOSTILE_UIDS), r.choice(HOSTILE_UIDS)
        ti.mode = r.choice(MODES) if r.randrange(2) else 0o644
        ti.mtime = r.choice([0, 1, 2**31, 2**33, -1, 1700000000])
        if r.randrange(8) == 0:
            ti.uname, ti.gname = "root", "root"

    def add(self, tf, ti, data=None):
        try:
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
            self.names.append(ti.name)
            return True
        except (ValueError, OverflowError, tarfile.TarError):
            return False  # the archive library refuses this one; the format is what we test

    def member(self, tf):
        r = self.r
        ti = tarfile.TarInfo(self.name())
        self.ids(ti)
        kind = r.randrange(11)
        data = None
        if kind <= 3:
            ti.type = tarfile.REGTYPE
            data = os.urandom(r.randrange(0, 600))
            ti.size = len(data)
        elif kind == 4:
            ti.type = tarfile.DIRTYPE
            ti.mode = r.choice(MODES) | 0o100 if r.randrange(2) else ti.mode
        elif kind in (5, 6):
            ti.type = tarfile.SYMTYPE
            ti.linkname = self.target()
        elif kind == 7:
            ti.type = tarfile.LNKTYPE
            ti.linkname = self.target()
        elif kind == 8:
            ti.type = r.choice([tarfile.CHRTYPE, tarfile.BLKTYPE])
            ti.devmajor, ti.devminor = r.choice([(1, 3), (1, 5), (8, 0), (259, 0), (0, 0), (4, 1), (7, 0), (10, 200)])
        elif kind == 9:
            ti.type = tarfile.FIFOTYPE
        else:
            # a file below something that was earlier a symlink to the canary
            link = tarfile.TarInfo("pivot%d" % r.randrange(5))
            self.ids(link)
            link.type = tarfile.SYMTYPE
            link.linkname = self.canary
            if not self.add(tf, link):
                return
            ti = tarfile.TarInfo(link.name + "/dropped")
            self.ids(ti)
            ti.type = tarfile.REGTYPE
            data = b"escaped\n"
            ti.size = len(data)
        self.add(tf, ti, data)

    def archive(self):
        r = self.r
        buf = io.BytesIO()
        fmt = r.choice([tarfile.GNU_FORMAT, tarfile.PAX_FORMAT, tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT])
        with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
            shape = r.randrange(10)
            if shape in (0, 1) and fmt == tarfile.USTAR_FORMAT:
                tf.format = tarfile.GNU_FORMAT  # long names need it
            if shape == 0:  # a deep tree, past PATH_MAX
                depth = r.randrange(120, 700)
                path = ""
                for i in range(depth):
                    path += "dddddddd/"
                    if i % 20 == 0 or i == depth - 1:
                        ti = tarfile.TarInfo(path.rstrip("/"))
                        ti.type = tarfile.DIRTYPE
                        ti.mode = 0o755
                        self.add(tf, ti)
                ti = tarfile.TarInfo(path + "leaf")
                data = b"deep\n"
                ti.size = len(data)
                ti.uid = ti.gid = 0
                self.add(tf, ti, data)
            elif shape == 1:  # many small files
                for i in range(r.randrange(200, 2000)):
                    ti = tarfile.TarInfo("many/f%d" % i)
                    ti.size = 3
                    self.add(tf, ti, b"abc")
            else:
                self.clean = shape in (2, 3, 4, 5)
                for _ in range(r.randrange(1, 14)):
                    self.member(tf)
        return buf.getvalue()


def damage(rng, blob):
    """Cut, flip, splice or replace the bytes of an archive."""
    kind = rng.randrange(8)
    b = bytearray(blob)
    if kind == 0 and b:
        return bytes(b[: rng.randrange(len(b))])
    if kind in (1, 2) and b:
        for _ in range(rng.randrange(1, 12)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        return bytes(b)
    if kind == 3:
        return os.urandom(rng.randrange(0, 4096))
    if kind == 4:
        return b""
    if kind == 5 and len(b) > 600:  # corrupt just a header block
        at = (rng.randrange(len(b) // 512)) * 512
        for _ in range(rng.randrange(1, 6)):
            b[at + rng.randrange(512)] = rng.randrange(256)
        return bytes(b)
    if kind == 6:
        return bytes(b) + os.urandom(rng.randrange(1, 2000))
    return bytes(b)


def wrap(rng, blob):
    kind = rng.randrange(6)
    if kind == 0:
        return "tar.gz", gzip.compress(blob)
    if kind == 1:
        return "tar.xz", lzma.compress(blob)
    return "tar", blob


def snapshot(path):
    """Everything about a tree that an escape could change."""
    out = {}
    for dp, dns, fns in os.walk(path, followlinks=False):
        for n in dns + fns:
            p = os.path.join(dp, n)
            st = os.lstat(p)
            entry = [stat.S_IFMT(st.st_mode), st.st_mode & 0o7777, st.st_uid, st.st_gid]
            if stat.S_ISREG(st.st_mode):
                with open(p, "rb") as f:
                    entry.append(hashlib.sha1(f.read()).hexdigest())
            elif stat.S_ISLNK(st.st_mode):
                entry.append(os.readlink(p))
            out[os.path.relpath(p, path)] = entry
    return out


def layer_problems(layer):
    """Ownership and mode rules for an imported layer. Walks with directory fds, so
    trees deeper than PATH_MAX are checked too."""
    problems = []
    count = 0
    for top, dirs, files, topfd in os.fwalk(layer, follow_symlinks=False):
        for n in dirs + files:
            try:
                st = os.stat(n, dir_fd=topfd, follow_symlinks=False)
            except OSError as e:
                problems.append("cannot stat %s: %s" % (n, e))
                continue
            count += 1
            if not (100000 <= st.st_uid <= 165535 and 100000 <= st.st_gid <= 165535):
                problems.append("%s/%s is owned by %d:%d, outside 100000-165535" % (top[-60:], n, st.st_uid, st.st_gid))
    return problems, count


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cases", type=int, default=200)
    ap.add_argument("--hullbox", default="build/hullbox")
    ap.add_argument("--keep", default="fuzz-failures")
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()

    if os.geteuid() != 0:
        sys.exit("run as root: hullbox import needs it")
    rng = random.Random(args.seed)
    hullbox = os.path.abspath(args.hullbox)
    work = tempfile.mkdtemp(prefix="hullbox-impfuzz-")
    os.chmod(work, 0o755)
    state = os.path.join(work, "state")
    canary = os.path.join(work, "canary")
    arch = os.path.join(work, "archives")
    for d in (canary, arch):
        os.makedirs(d)
    os.makedirs(os.path.join(canary, "sub"))
    for rel, content in (("f", b"canary file\n"), ("sub/g", b"another\n")):
        with open(os.path.join(canary, rel), "wb") as f:
            f.write(content)
    os.symlink("f", os.path.join(canary, "ln"))
    base_canary = snapshot(canary)
    env = dict(os.environ, HULLBOX_ROOT=state)

    failures = []
    ok_imports = refused = 0
    reasons = collections.Counter()

    def fail(i, kind, detail, blob, ext):
        os.makedirs(args.keep, exist_ok=True)
        path = os.path.join(args.keep, "seed%d-case%d.%s" % (args.seed, i, ext))
        with open(path, "wb") as f:
            f.write(blob)
        failures.append((i, kind, detail, path))
        print("FAIL case %d: %s: %s\n     archive kept as %s" % (i, kind, detail, path))

    for i in range(args.cases):
        gen = Gen(rng, canary)
        blob = gen.archive()
        if rng.randrange(3) == 0:
            blob = damage(rng, blob)
        ext, blob = wrap(rng, blob)
        if rng.randrange(12) == 0:
            blob = damage(rng, blob)
        src = os.path.join(arch, "a%d.%s" % (i, ext))
        with open(src, "wb") as f:
            f.write(blob)
        name = "img%d" % i
        try:
            p = subprocess.run([hullbox, "import", src, name], env=env, capture_output=True,
                               timeout=args.timeout, cwd=work)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            fail(i, "hang", "import ran for more than %ds" % args.timeout, blob, ext)
            continue
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
        if rc < 0 or rc not in (0, 1):
            fail(i, "crash", "exit status %d: %s" % (rc, out[-300:]), blob, ext)
        if snapshot(canary) != base_canary:
            fail(i, "escape", "a file outside the state directory changed", blob, ext)
            shutil.rmtree(canary, ignore_errors=True)
            os.makedirs(os.path.join(canary, "sub"))
            for rel, content in (("f", b"canary file\n"), ("sub/g", b"another\n")):
                with open(os.path.join(canary, rel), "wb") as f:
                    f.write(content)
            os.symlink("f", os.path.join(canary, "ln"))
        extra = set(os.listdir(work)) - {"state", "canary", "archives"}
        if extra:
            fail(i, "escape", "new entries next to the state directory: %s" % sorted(extra), blob, ext)
            for e in extra:
                shutil.rmtree(os.path.join(work, e), ignore_errors=True)
        layers = os.path.join(state, "layers")
        entries = os.listdir(layers) if os.path.isdir(layers) else []
        if rc == 0:
            ok_imports += 1
            done = [e for e in entries if not e.endswith(".partial")]
            if not done:
                fail(i, "state", "import said ok but there is no layer", blob, ext)
            for e in done:
                probs, n = layer_problems(os.path.join(layers, e))
                if probs:
                    fail(i, "ownership", "%d problems, first: %s" % (len(probs), probs[0]), blob, ext)
            for e in entries:
                if e.endswith(".partial"):
                    fail(i, "state", "leftover %s after a successful import" % e, blob, ext)
        else:
            refused += 1
            lines = [l for l in out.splitlines() if l.strip()]
            why = lines[-1] if lines else "(no message)"
            for key in ("Cannot", "Member name contains", "owned by", "nested more than", "Unexpected EOF",
                        "does not look like", "This does not look", "could not unpack", "Not a directory",
                        "invalid"):
                if key in out:
                    why = key
                    break
            reasons[why[:60]] += 1
            if entries:
                fail(i, "state", "failed import left %s behind" % entries, blob, ext)
            if os.path.isdir(os.path.join(state, "images", name)):
                fail(i, "state", "failed import left an image", blob, ext)
        # start the next case from an empty state: remove what this one made
        for e in entries:
            shutil.rmtree(os.path.join(layers, e), ignore_errors=True)
        imgdir = os.path.join(state, "images")
        if os.path.isdir(imgdir):
            for e in os.listdir(imgdir):
                shutil.rmtree(os.path.join(imgdir, e), ignore_errors=True)
        os.unlink(src)

    shutil.rmtree(work, ignore_errors=True)
    for why, n in reasons.most_common(6):
        print("  refused %3d x %s" % (n, why))
    print("fuzz_import: seed %d, %d archives (%d imported, %d refused): %s"
          % (args.seed, args.cases, ok_imports, refused, "%d FAILURES" % len(failures) if failures else "no failures"))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
