/*
 * Resource limits through cgroup v2.
 *
 * One cgroup per container, under /sys/fs/cgroup/hullbox/<id>. The kernel checks
 * every allocation against memory.max, every fork against pids.max and every
 * scheduling period against cpu.max, so a limit can never be overshot between
 * two samples the way a polling monitor can.
 *
 * Needs the unified hierarchy mounted at /sys/fs/cgroup, which is the default on
 * Ubuntu 22.04 and later.
 */
#include "hullbox.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define CG_FS "/sys/fs/cgroup"
#define CG_ROOT CG_FS "/hullbox"

#define WHY(w, n, ...) do { if ((w) && (n)) snprintf((w), (n), __VA_ARGS__); } while (0)

static bool has_controller(const char *list, const char *name)
{
	size_t len = strlen(name);

	for (const char *p = list; p && *p; ) {
		while (*p == ' ')
			p++;
		if (!strncmp(p, name, len) && (p[len] == ' ' || p[len] == '\n' || p[len] == '\0'))
			return true;
		p = strchr(p, ' ');
	}
	return false;
}

int cg_available(char *why, size_t whylen)
{
	static const char *const need[] = { "cpu", "memory", "pids" };
	struct statfs fs;
	char *list;

	if (statfs(CG_FS, &fs) < 0 || fs.f_type != CGROUP2_SUPER_MAGIC) {
		WHY(why, whylen, "%s is not a cgroup v2 mount", CG_FS);
		return -1;
	}
	list = read_file(CG_FS "/cgroup.controllers");
	if (!list) {
		WHY(why, whylen, "cannot read %s", CG_FS "/cgroup.controllers");
		return -1;
	}
	for (size_t i = 0; i < sizeof(need) / sizeof(*need); i++)
		if (!has_controller(list, need[i])) {
			WHY(why, whylen, "the %s controller is not available", need[i]);
			free(list);
			return -1;
		}
	free(list);
	return 0;
}

static int put_at(int dir, const char *file, const char *value)
{
	int fd = openat(dir, file, O_WRONLY | O_CLOEXEC);
	ssize_t n;
	int err;

	if (fd < 0)
		return -1;
	n = write(fd, value, strlen(value));
	err = errno;
	close(fd);
	errno = err;
	return n < 0 ? -1 : 0;
}

/* A bare number, or the number after `key` in a file of "key value" lines. */
static uint64_t get_at(int dir, const char *file, const char *key)
{
	char buf[2048];
	ssize_t n;
	int fd = openat(dir, file, O_RDONLY | O_CLOEXEC);
	const char *at = buf;

	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';
	if (key) {
		size_t len = strlen(key);

		while (at && !(!strncmp(at, key, len) && at[len] == ' ')) {
			at = strchr(at, '\n');
			at = at ? at + 1 : NULL;
		}
		if (!at)
			return 0;
		at += len;
	}
	return strtoull(at, NULL, 10);
}

static int open_group(const char *id)
{
	char *path = xasprintf(CG_ROOT "/%s", id);
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	free(path);
	return fd;
}

static int ensure_root(char *why, size_t whylen)
{
	if (cg_available(why, whylen) < 0)
		return -1;
	/* Turn the controllers on for the children of the top-level group, then for
	 * ours. Already on is fine. */
	if (put_at(AT_FDCWD, CG_FS "/cgroup.subtree_control", "+cpu +memory +pids") < 0) {
		WHY(why, whylen, "cannot enable controllers: %s", strerror(errno));
		return -1;
	}
	if (mkdir(CG_ROOT, 0755) < 0 && errno != EEXIST) {
		WHY(why, whylen, "cannot create " CG_ROOT ": %s", strerror(errno));
		return -1;
	}
	if (put_at(AT_FDCWD, CG_ROOT "/cgroup.subtree_control", "+cpu +memory +pids") < 0) {
		WHY(why, whylen, "cannot enable controllers in " CG_ROOT ": %s", strerror(errno));
		return -1;
	}
	return 0;
}

int cg_create(const char *id, const struct limits *l, char *why, size_t whylen)
{
	char *path, value[64];
	int dir, bad = 0;

	if (ensure_root(why, whylen) < 0)
		return -1;
	path = xasprintf(CG_ROOT "/%s", id);
	if (mkdir(path, 0755) < 0 && errno != EEXIST) {
		WHY(why, whylen, "cannot create a cgroup: %s", strerror(errno));
		free(path);
		return -1;
	}
	dir = open_group(id);
	if (dir < 0) {
		WHY(why, whylen, "cannot open the cgroup: %s", strerror(errno));
		rmdir(path);
		free(path);
		return -1;
	}

	snprintf(value, sizeof(value), "%u", l->pids ? l->pids : DEFAULT_PIDS);
	bad |= put_at(dir, "pids.max", value) < 0;
	if (l->mem) {
		snprintf(value, sizeof(value), "%llu", (unsigned long long)l->mem);
		bad |= put_at(dir, "memory.max", value) < 0;
		/* Kill the whole group together, not one process at a time. */
		bad |= put_at(dir, "memory.oom.group", "1") < 0;
		/* Swap would let a container exceed its limit without being killed. */
		if (put_at(dir, "memory.swap.max", "0") < 0 && errno != ENOENT)
			bad = 1;
	}
	if (l->cpu_milli) {
		/* Microseconds of CPU time allowed in every 100 ms period. */
		snprintf(value, sizeof(value), "%u 100000", l->cpu_milli * 100);
		bad |= put_at(dir, "cpu.max", value) < 0;
	}
	if (bad) {
		WHY(why, whylen, "cannot apply the limits: %s", strerror(errno));
		close(dir);
		rmdir(path);
		free(path);
		return -1;
	}
	free(path);
	return dir;
}

void cg_usage(const char *id, uint64_t *current, uint64_t *peak, uint64_t *oom_kills)
{
	int dir = open_group(id);

	*current = *peak = *oom_kills = 0;
	if (dir < 0)
		return;
	*current = get_at(dir, "memory.current", NULL);
	*peak = get_at(dir, "memory.peak", NULL); /* Linux 5.19 and later */
	if (*peak < *current)
		*peak = *current;
	*oom_kills = get_at(dir, "memory.events", "oom_kill");
	close(dir);
}

void cg_kill(const char *id)
{
	int dir = open_group(id);
	char *procs;

	if (dir < 0)
		return;
	if (put_at(dir, "cgroup.kill", "1") == 0) {
		close(dir);
		return;
	}
	/* Older kernels: signal each process listed in the group. */
	close(dir);
	{
		char *path = xasprintf(CG_ROOT "/%s/cgroup.procs", id);

		procs = read_file(path);
		free(path);
	}
	if (procs) {
		for (char *p = procs; *p; ) {
			pid_t pid = (pid_t)strtol(p, &p, 10);

			if (pid > 1)
				kill(pid, SIGKILL);
			while (*p == '\n')
				p++;
		}
		free(procs);
	}
}

void cg_remove(const char *id)
{
	char *path = xasprintf(CG_ROOT "/%s", id);

	/* rmdir only works once the kernel has finished tearing the processes down. */
	for (int i = 0; i < 100; i++) {
		if (rmdir(path) == 0 || errno == ENOENT)
			break;
		sleep_ms(20);
	}
	free(path);
}
