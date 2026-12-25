/*
 * Building a container's root file system, inside its new mount namespace.
 *
 * The steps, in order:
 *
 *   1. Make every mount private, so nothing we mount appears on the host.
 *   2. Mount the overlay: the image's layers underneath (read-only), a private
 *      writable directory on top. Writes land on top and never touch the image.
 *   3. Bind-mount the container's own /etc/hosts, /etc/hostname, /etc/resolv.conf.
 *   4. Bind-mount any volumes the user asked for.
 *   5. Build /dev (a few device files, a private devpts, /dev/shm), then mount
 *      /proc and /sys.
 *   6. pivot_root: make the overlay the root, and throw away the old root.
 *   7. Hide or lock the dangerous files under /proc and /sys.
 *
 * One rule runs through all of it: the image is not trusted. It may contain a
 * symlink such as /etc -> /root. Resolving "<merged>/etc" the ordinary way would
 * follow that link out of the image, onto the real host, so every path inside
 * the image goes through openat2(RESOLVE_IN_ROOT), which treats the image's root
 * as the top of the world. Mount targets are then addressed through the
 * descriptor itself (/proc/self/fd/N), never through a path that could change
 * between the check and the use.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define REPORT_FD 3

_Noreturn void child_fail(const char *step)
{
	struct launch_error e = { .err = errno };

	snprintf(e.step, sizeof(e.step), "%s", step);
	if (write(REPORT_FD, &e, sizeof(e)) < 0)
		_exit(126);
	_exit(127);
}

#define TRY(call)                          \
	do {                               \
		if ((call) < 0)            \
			child_fail(#call); \
	} while (0)

static int open_in(int rootfd, const char *path, int flags, mode_t mode)
{
	struct open_how how = {
		.flags = (unsigned long long)(flags | O_CLOEXEC),
		.mode = mode,
		.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
	};

	return (int)syscall(SYS_openat2, rootfd, path, &how, sizeof(how));
}

/* Returns a descriptor for the directory `path` inside the image, creating any
 * missing directories on the way. Never leaves the image. */
static int ensure_dir(int rootfd, const char *path)
{
	char buf[PATH_MAX], prefix[PATH_MAX] = "";
	int fd = dup(rootfd);
	char *save = NULL;

	if (fd < 0)
		child_fail("dup root");
	snprintf(buf, sizeof(buf), "%s", path);
	for (char *comp = strtok_r(buf, "/", &save); comp; comp = strtok_r(NULL, "/", &save)) {
		size_t used = strlen(prefix);
		int next;

		snprintf(prefix + used, sizeof(prefix) - used, "%s%s", used ? "/" : "", comp);
		next = open_in(rootfd, prefix, O_PATH | O_DIRECTORY, 0);
		if (next < 0 && errno == ENOENT) {
			if (mkdirat(fd, comp, 0755) < 0 && errno != EEXIST)
				child_fail(prefix);
			next = open_in(rootfd, prefix, O_PATH | O_DIRECTORY, 0);
		}
		if (next < 0)
			child_fail(prefix);
		close(fd);
		fd = next;
	}
	return fd;
}

/* Returns an O_PATH descriptor for a file inside the image, creating it if
 * needed. A symlink in the way is replaced: the container's own file wins. */
static int ensure_file(int rootfd, const char *path)
{
	char buf[PATH_MAX], *slash, *base;
	struct stat st;
	int dir, fd;

	snprintf(buf, sizeof(buf), "%s", path);
	slash = strrchr(buf, '/');
	if (slash) {
		*slash = '\0';
		base = slash + 1;
		dir = ensure_dir(rootfd, buf);
	} else {
		base = buf;
		dir = dup(rootfd);
	}
	if (dir < 0)
		child_fail("dup dir");
	if (fstatat(dir, base, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode))
		unlinkat(dir, base, 0);
	fd = openat(dir, base, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644);
	if (fd >= 0)
		close(fd);
	else if (errno != EISDIR && errno != ELOOP)
		child_fail(path);
	fd = openat(dir, base, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		child_fail(path);
	close(dir);
	return fd;
}

static void fdpath(char *out, size_t n, int fd)
{
	snprintf(out, n, "/proc/self/fd/%d", fd);
}

static unsigned long inherited_flags(const char *path)
{
	struct statvfs sv;
	unsigned long f = 0;

	if (statvfs(path, &sv) < 0)
		return 0;
	/* A remount in a user namespace must keep the flags it inherited. */
	if (sv.f_flag & ST_NOSUID) f |= MS_NOSUID;
	if (sv.f_flag & ST_NODEV) f |= MS_NODEV;
	if (sv.f_flag & ST_NOEXEC) f |= MS_NOEXEC;
	if (sv.f_flag & ST_NOATIME) f |= MS_NOATIME;
	if (sv.f_flag & ST_NODIRATIME) f |= MS_NODIRATIME;
	if (sv.f_flag & ST_RELATIME) f |= MS_RELATIME;
	return f;
}

static void remount_ro(const char *path)
{
	TRY(mount(NULL, path, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | inherited_flags(path), NULL));
}

/* Mounts `src` (a host path or "/proc/self/fd/N") onto the descriptor `tfd`. */
static void bind_to(int tfd, const char *src, bool recursive, const char *what)
{
	char tgt[64];

	fdpath(tgt, sizeof(tgt), tfd);
	if (mount(src, tgt, NULL, MS_BIND | (recursive ? MS_REC : 0), NULL) < 0)
		child_fail(what);
}

static void fs_to(int tfd, const char *type, unsigned long flags, const char *data, const char *what)
{
	char tgt[64];

	fdpath(tgt, sizeof(tgt), tfd);
	if (mount(type, tgt, type, flags, data) < 0)
		child_fail(what);
}

static void bind_etc_file(int rootfd, const char *name, const char *cdir)
{
	char rel[64], src[PATH_MAX];
	int fd;

	snprintf(rel, sizeof(rel), "etc/%s", name);
	snprintf(src, sizeof(src), "%s/%s", cdir, name);
	fd = ensure_file(rootfd, rel);
	bind_to(fd, src, false, rel);
	close(fd);
}

static void mount_volume(int rootfd, const struct volume *v)
{
	struct stat st;
	char src[64], ctr[PATH_MAX], tgt[64];
	int sfd, tfd;

	/* Open the source once and mount from the descriptor, so the thing we
	 * checked is the thing we mount. The source is the user's own path. */
	sfd = open(v->host, O_PATH | O_CLOEXEC);
	if (sfd < 0)
		child_fail(v->host);
	if (fstat(sfd, &st) < 0)
		child_fail(v->host);
	snprintf(ctr, sizeof(ctr), "%s", v->ctr[0] == '/' ? v->ctr + 1 : v->ctr);
	tfd = S_ISDIR(st.st_mode) ? ensure_dir(rootfd, ctr) : ensure_file(rootfd, ctr);
	fdpath(src, sizeof(src), sfd);
	bind_to(tfd, src, true, v->ctr);
	close(tfd);
	if (v->ro) {
		tfd = open_in(rootfd, ctr, O_PATH, 0); /* now the mount, not what it covers */
		if (tfd < 0)
			child_fail(v->ctr);
		fdpath(tgt, sizeof(tgt), tfd);
		remount_ro(tgt);
		close(tfd);
	}
	close(sfd);
}

static void build_dev(int rootfd)
{
	static const char *const nodes[] = { "null", "zero", "full", "random", "urandom", "tty" };
	static const struct { const char *to, *from; } links[] = {
		{ "/proc/self/fd", "fd" }, { "/proc/self/fd/0", "stdin" },
		{ "/proc/self/fd/1", "stdout" }, { "/proc/self/fd/2", "stderr" },
		{ "pts/ptmx", "ptmx" },
	};
	int dev = ensure_dir(rootfd, "dev"), fd;

	fs_to(dev, "tmpfs", MS_NOSUID | MS_STRICTATIME, "mode=755,size=65536k", "dev tmpfs");
	close(dev);
	dev = open_in(rootfd, "dev", O_PATH | O_DIRECTORY, 0); /* the tmpfs, not what it covers */
	if (dev < 0)
		child_fail("dev");

	for (size_t i = 0; i < sizeof(nodes) / sizeof(*nodes); i++) {
		char host[64];

		/* A user namespace cannot create device files, so use the host's. */
		snprintf(host, sizeof(host), "/dev/%s", nodes[i]);
		fd = openat(dev, nodes[i], O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0666);
		if (fd < 0)
			child_fail(nodes[i]);
		close(fd);
		fd = openat(dev, nodes[i], O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0)
			child_fail(nodes[i]);
		bind_to(fd, host, false, nodes[i]);
		close(fd);
	}

	TRY(mkdirat(dev, "pts", 0755));
	fd = openat(dev, "pts", O_PATH | O_DIRECTORY | O_CLOEXEC);
	TRY(fd);
	fs_to(fd, "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620,gid=5",
	      "devpts");
	close(fd);

	TRY(mkdirat(dev, "shm", 01777));
	fd = openat(dev, "shm", O_PATH | O_DIRECTORY | O_CLOEXEC);
	TRY(fd);
	fs_to(fd, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777,size=65536k", "dev/shm");
	close(fd);

	for (size_t i = 0; i < sizeof(links) / sizeof(*links); i++)
		TRY(symlinkat(links[i].to, dev, links[i].from));
	close(dev);
}

static void mask_paths(void)
{
	static const char *const hidden_files[] = {
		"/proc/kcore", "/proc/keys", "/proc/timer_list", "/proc/sched_debug",
		"/proc/latency_stats",
	};
	static const char *const hidden_dirs[] = { "/proc/scsi", "/sys/firmware" };
	static const char *const read_only[] = {
		"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger",
	};

	/* Cover with /dev/null, or with an empty read-only directory. A path that
	 * does not exist on this kernel is simply skipped. */
	for (size_t i = 0; i < sizeof(hidden_files) / sizeof(*hidden_files); i++)
		if (mount("/dev/null", hidden_files[i], NULL, MS_BIND, NULL) < 0 && errno != ENOENT)
			child_fail(hidden_files[i]);
	for (size_t i = 0; i < sizeof(hidden_dirs) / sizeof(*hidden_dirs); i++)
		if (mount("tmpfs", hidden_dirs[i], "tmpfs",
			  MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4k,mode=000") < 0 &&
		    errno != ENOENT)
			child_fail(hidden_dirs[i]);
	for (size_t i = 0; i < sizeof(read_only) / sizeof(*read_only); i++) {
		if (mount(read_only[i], read_only[i], NULL, MS_BIND | MS_REC, NULL) < 0) {
			if (errno == ENOENT)
				continue;
			child_fail(read_only[i]);
		}
		remount_ro(read_only[i]);
	}
}

void rootfs_setup(const struct launch *l)
{
	const struct run_opts *o = l->o;
	char merged[300], upper[300], work[300], opts[4096];
	size_t used;
	int rootfd, fd;

	snprintf(merged, sizeof(merged), "%s/merged", l->cdir);
	snprintf(upper, sizeof(upper), "%s/upper", l->cdir);
	snprintf(work, sizeof(work), "%s/work", l->cdir);

	/* systemd marks / as shared; without this our mounts would copy back out. */
	TRY(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));

	/* The leftmost lower layer is the top one. */
	used = (size_t)snprintf(opts, sizeof(opts), "lowerdir=");
	for (int i = l->img->nlayers - 1; i >= 0; i--)
		used += (size_t)snprintf(opts + used, sizeof(opts) - used, "%s%s/layers/%s",
					 i == l->img->nlayers - 1 ? "" : ":", state_root(),
					 l->img->layers[i]);
	/* The kernel takes mount options in a single page. */
	if (used >= sizeof(opts) - 700) {
		errno = ENAMETOOLONG;
		child_fail("overlay options");
	}
	snprintf(opts + used, sizeof(opts) - used, ",upperdir=%s,workdir=%s,userxattr", upper, work);
	TRY(mount("overlay", merged, "overlay", 0, opts));

	rootfd = open(merged, O_PATH | O_DIRECTORY | O_CLOEXEC);
	TRY(rootfd);

	bind_etc_file(rootfd, "hostname", l->cdir);
	bind_etc_file(rootfd, "hosts", l->cdir);
	bind_etc_file(rootfd, "resolv.conf", l->cdir);
	for (int i = 0; i < o->nvols; i++)
		mount_volume(rootfd, &o->vols[i]);

	build_dev(rootfd);

	fd = ensure_dir(rootfd, "proc");
	fs_to(fd, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL, "mount /proc");
	close(fd);

	if (o->net != NET_HOST) {
		/* A sysfs mount needs a network namespace we own. Without /sys most
		 * programs still work, so a failure here is not fatal. */
		char tgt[64];

		fd = ensure_dir(rootfd, "sys");
		fdpath(tgt, sizeof(tgt), fd);
		if (mount("sysfs", tgt, "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
			fprintf(stderr, "hullbox: note: /sys not mounted: %s\n", strerror(errno));
		close(fd);
	}
	close(rootfd);

	TRY(chdir(merged));
	TRY(syscall(SYS_pivot_root, ".", ".")); /* the old root is now stacked on top */
	TRY(umount2(".", MNT_DETACH));          /* ...and gone */
	TRY(chdir("/"));

	mask_paths();
	if (o->readonly)
		remount_ro("/");
}
