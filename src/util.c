/* Small helpers: errors, files, parsing, running other programs. */
#include "hullbox.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

_Noreturn void die(const char *fmt, ...)
{
	va_list ap;

	fputs("hullbox: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

void warnx_(const char *fmt, ...)
{
	va_list ap;

	fputs("hullbox: warning: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

void *xmalloc(size_t n)
{
	void *p = calloc(1, n ? n : 1);

	if (!p)
		die("out of memory");
	return p;
}

char *xstrdup(const char *s)
{
	char *p = strdup(s);

	if (!p)
		die("out of memory");
	return p;
}

char *xasprintf(const char *fmt, ...)
{
	va_list ap;
	char *out;

	va_start(ap, fmt);
	if (vasprintf(&out, fmt, ap) < 0)
		die("out of memory");
	va_end(ap);
	return out;
}

const char *state_root(void)
{
	const char *env = getenv("HULLBOX_ROOT");

	/* Only for tests; an absolute path or nothing. */
	if (env && env[0] == '/')
		return env;
	return "/var/lib/hullbox";
}

int mkdir_p(const char *path, mode_t mode)
{
	char *copy = xstrdup(path);
	int rc = 0;

	for (char *p = copy + 1; *p && rc == 0; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		if (mkdir(copy, mode) < 0 && errno != EEXIST)
			rc = -1;
		*p = '/';
	}
	if (rc == 0 && mkdir(copy, mode) < 0 && errno != EEXIST)
		rc = -1;
	free(copy);
	return rc;
}

int write_file(const char *path, const char *data)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	size_t len = strlen(data);
	ssize_t n;
	int err;

	if (fd < 0)
		return -1;
	n = write(fd, data, len);
	err = errno;
	close(fd);
	errno = err;
	return n == (ssize_t)len ? 0 : -1;
}

int write_file_atomic(const char *path, const char *data, mode_t mode)
{
	char *tmp = xasprintf("%s.tmp.%d", path, getpid());
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, mode);
	size_t len = strlen(data);
	int rc = -1, err;

	if (fd >= 0) {
		rc = write(fd, data, len) == (ssize_t)len ? 0 : -1;
		err = errno;
		if (close(fd) < 0 && rc == 0) {
			rc = -1;
			err = errno;
		}
		if (rc == 0 && rename(tmp, path) < 0) {
			rc = -1;
			err = errno;
		}
		if (rc < 0) {
			unlink(tmp);
			errno = err;
		}
	}
	free(tmp);
	return rc;
}

char *read_file(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	size_t cap = 4096, len = 0;
	char *buf;

	if (fd < 0)
		return NULL;
	buf = xmalloc(cap);
	for (;;) {
		ssize_t n = read(fd, buf + len, cap - len - 1);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			close(fd);
			return NULL;
		}
		if (n == 0)
			break;
		len += (size_t)n;
		if (len + 1 >= cap) {
			cap *= 2;
			buf = realloc(buf, cap);
			if (!buf)
				die("out of memory");
		}
	}
	buf[len] = '\0';
	close(fd);
	return buf;
}

bool path_exists(const char *path)
{
	struct stat st;

	return lstat(path, &st) == 0;
}

/* Deletes a tree with GNU rm. A hostile image can hold a directory tree deeper than
 * PATH_MAX; deleting it by path (as nftw does) fails half way and leaves the rest on
 * the disk, but rm works relative to open directories and has no such limit. rm never
 * follows a symlink and, with --one-file-system, never leaves this file system. */
int rm_rf(const char *path)
{
	struct stat st;
	const char *rm = find_tool("rm");
	char *argv[] = { "rm", "-rf", "--one-file-system", "--", (char *)path, NULL };

	if (lstat(path, &st) < 0)
		return errno == ENOENT ? 0 : -1;
	if (!rm) {
		errno = ENOENT;
		return -1;
	}
	return run_tool(rm, argv, NULL, true) == 0 ? 0 : -1;
}

/* Walks a tree by directory file descriptors, never by path, so it works at any depth
 * that max_depth allows (a path-based walk such as nftw stops at PATH_MAX and, worse,
 * skips what lies beyond). Each directory holds one open descriptor while its children
 * are visited, so max_depth also bounds the descriptors used. */
static int walk_dir(int dfd, dev_t dev, int depth, int max_depth, walk_fn fn, void *ctx)
{
	int fd2 = fcntl(dfd, F_DUPFD_CLOEXEC, 3), rc = 0;
	DIR *d = fd2 < 0 ? NULL : fdopendir(fd2);
	struct dirent *e;

	if (!d) {
		if (fd2 >= 0)
			close(fd2);
		return -1;
	}
	while ((e = readdir(d))) {
		struct stat sb;
		int sub, r;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (fstatat(dfd, e->d_name, &sb, AT_SYMLINK_NOFOLLOW) < 0) {
			rc = -1;
			break;
		}
		if (S_ISDIR(sb.st_mode) && sb.st_dev != dev)
			continue; /* another file system mounted here: not part of the tree */
		if ((r = fn(dfd, e->d_name, &sb, ctx)) != 0) {
			rc = r;
			break;
		}
		if (!S_ISDIR(sb.st_mode))
			continue;
		if (depth >= max_depth) {
			errno = ELOOP;
			rc = -1;
			break;
		}
		sub = openat(dfd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (sub < 0) {
			rc = -1;
			break;
		}
		{
			struct stat now;

			/* what we opened must be what we looked at */
			if (fstat(sub, &now) < 0 || now.st_ino != sb.st_ino || now.st_dev != sb.st_dev) {
				close(sub);
				errno = EAGAIN;
				rc = -1;
				break;
			}
		}
		r = walk_dir(sub, dev, depth + 1, max_depth, fn, ctx);
		close(sub);
		if (r != 0) {
			rc = r;
			break;
		}
	}
	closedir(d);
	return rc;
}

int walk_tree(const char *top, walk_fn fn, void *ctx, int max_depth)
{
	struct stat sb;
	int fd = open(top, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), rc;

	if (fd < 0)
		return -1;
	if (fstat(fd, &sb) < 0) {
		close(fd);
		return -1;
	}
	rc = fn(fd, ".", &sb, ctx);
	if (rc == 0)
		rc = walk_dir(fd, sb.st_dev, 1, max_depth, fn, ctx);
	close(fd);
	return rc;
}

/* Best effort: the directory a walk callback is looking at, for messages. */
void walk_describe(int dfd, const char *name, char *out, size_t n)
{
	char link[64], dir[PATH_MAX];
	ssize_t len;

	snprintf(link, sizeof(link), "/proc/self/fd/%d", dfd);
	len = readlink(link, dir, sizeof(dir) - 1);
	if (len < 0)
		snprintf(out, n, "(a directory too deep to name)/%s", name);
	else {
		dir[len] = '\0';
		snprintf(out, n, "%s/%s", dir, strcmp(name, ".") ? name : "");
	}
}

int copy_tree(const char *from, const char *to)
{
	const char *cp = find_tool("cp");
	char *src = xasprintf("%s/.", from);
	char *argv[] = { "cp", "-a", "--", src, (char *)to, NULL };
	int rc;

	if (!cp)
		die("cannot find cp");
	rc = run_tool(cp, argv, NULL, false);
	free(src);
	return rc == 0 ? 0 : -1;
}

bool valid_name(const char *s)
{
	size_t n = s ? strlen(s) : 0;

	if (n == 0 || n >= NAME_MAX_LEN)
		return false;
	if (!isalnum((unsigned char)s[0]))
		return false;
	for (size_t i = 1; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_' && s[i] != '.' && s[i] != '-')
			return false;
	return true;
}

bool valid_id(const char *s)
{
	if (!s || strlen(s) != ID_LEN)
		return false;
	for (int i = 0; i < ID_LEN; i++)
		if (!isxdigit((unsigned char)s[i]) || isupper((unsigned char)s[i]))
			return false;
	return true;
}

void gen_id(char out[ID_LEN + 1])
{
	unsigned char b[ID_LEN / 2];

	if (getrandom(b, sizeof(b), 0) != (ssize_t)sizeof(b))
		die("cannot read random bytes");
	for (int i = 0; i < ID_LEN / 2; i++)
		snprintf(out + 2 * i, 3, "%02x", b[i]);
}

int parse_size(const char *s, uint64_t *out)
{
	char *end;
	unsigned long long v;
	uint64_t mult = 1;

	if (!s || !isdigit((unsigned char)*s))
		return -1;
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno)
		return -1;
	switch (tolower((unsigned char)*end)) {
	case '\0': break;
	case 'b': break; /* "64b": plain bytes with the optional b, handled below */
	case 'k': mult = 1ULL << 10; end++; break;
	case 'm': mult = 1ULL << 20; end++; break;
	case 'g': mult = 1ULL << 30; end++; break;
	default: return -1;
	}
	if (tolower((unsigned char)*end) == 'b')
		end++;
	if (*end || v == 0 || v > UINT64_MAX / mult)
		return -1;
	*out = v * mult;
	return 0;
}

int parse_cpus(const char *s, unsigned *milli)
{
	char *end;
	double v;

	if (!s || !isdigit((unsigned char)*s))
		return -1;
	errno = 0;
	v = strtod(s, &end);
	if (errno || *end || v < 0.01 || v > 1024)
		return -1;
	*milli = (unsigned)(v * 1000 + 0.5);
	return 0;
}

int parse_port(const char *s, int *host, int *ctr)
{
	char *end;
	long h, c;

	if (!s || !isdigit((unsigned char)*s))
		return -1;
	h = strtol(s, &end, 10);
	if (*end != ':' || !isdigit((unsigned char)end[1]))
		return -1;
	c = strtol(end + 1, &end, 10);
	if (*end || h < 1 || h > 65535 || c < 1 || c > 65535)
		return -1;
	*host = (int)h;
	*ctr = (int)c;
	return 0;
}

const char *find_tool(const char *name)
{
	static const char *const dirs[] = { "/usr/sbin", "/usr/bin", "/sbin", "/bin" };
	/* One slot per name, so two results can be held at once (nsenter and ip). */
	static struct { char name[32]; char path[PATH_MAX]; } cache[16];
	size_t slot;

	if (strchr(name, '/') || strlen(name) >= sizeof(cache[0].name))
		return NULL;
	for (slot = 0; slot < sizeof(cache) / sizeof(*cache) && cache[slot].name[0]; slot++)
		if (!strcmp(cache[slot].name, name))
			return cache[slot].path[0] ? cache[slot].path : NULL;
	if (slot == sizeof(cache) / sizeof(*cache))
		return NULL;
	/* Only fixed system directories, never $PATH: this program runs as root. */
	snprintf(cache[slot].name, sizeof(cache[slot].name), "%s", name);
	for (size_t i = 0; i < sizeof(dirs) / sizeof(*dirs); i++) {
		snprintf(cache[slot].path, sizeof(cache[slot].path), "%s/%s", dirs[i], name);
		if (access(cache[slot].path, X_OK) == 0)
			return cache[slot].path;
	}
	cache[slot].path[0] = '\0';
	return NULL;
}

char tool_error[256];

/* Runs a helper program with no shell. With quiet set, its output is dropped but
 * the first line of what it wrote to stderr is kept in tool_error, so a failure
 * can be reported with the tool's own reason instead of a bare "failed". */
int run_tool(const char *tool, char *const argv[], const char *input, bool quiet)
{
	int err[2] = { -1, -1 };

	static char *const env[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL };
	int in[2] = { -1, -1 };
	pid_t pid;
	int status;

	if (input && pipe2(in, O_CLOEXEC) < 0)
		return -1;
	tool_error[0] = '\0';
	if (quiet && pipe2(err, O_CLOEXEC) < 0)
		err[0] = err[1] = -1;
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int null = open("/dev/null", O_RDWR);
		sigset_t none;

		/* The caller may have blocked signals; the tool should not inherit that. */
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		if (in[0] >= 0)
			dup2(in[0], 0);
		else if (null >= 0)
			dup2(null, 0);
		if (quiet && null >= 0) {
			dup2(null, 1);
			dup2(err[1] >= 0 ? err[1] : null, 2);
		}
		execve(tool, argv, env);
		_exit(127);
	}
	if (err[1] >= 0)
		close(err[1]);
	if (in[0] >= 0) {
		close(in[0]);
		size_t len = strlen(input), off = 0;

		while (off < len) {
			ssize_t n = write(in[1], input + off, len - off);

			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				break;
			off += (size_t)n;
		}
		close(in[1]);
	}
	if (err[0] >= 0) {
		size_t used = 0;
		ssize_t n;
		char *nl;

		/* A tool may write its message in several pieces; read until it closes the pipe. */
		while ((n = read(err[0], tool_error + used, sizeof(tool_error) - 1 - used)) != 0) {
			if (n < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			used += (size_t)n;
			if (used >= sizeof(tool_error) - 1) {
				char junk[512];

				while (read(err[0], junk, sizeof(junk)) > 0)
					; /* keep draining so the tool never blocks on a full pipe */
				break;
			}
		}
		tool_error[used] = '\0';
		nl = strchr(tool_error, '\n');
		if (nl)
			*nl = '\0';
		close(err[0]);
	}
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return -1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Runs a helper program and keeps its standard output (truncated to len-1 bytes).
 * Returns the exit status, or -1 if it could not run. */
int run_tool_out(const char *tool, char *const argv[], char *out, size_t len)
{
	static char *const env[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL };
	int p[2], status;
	size_t used = 0;
	ssize_t n;
	pid_t pid;

	if (len == 0 || pipe2(p, O_CLOEXEC) < 0)
		return -1;
	out[0] = '\0';
	pid = fork();
	if (pid < 0) {
		close(p[0]);
		close(p[1]);
		return -1;
	}
	if (pid == 0) {
		int null = open("/dev/null", O_RDWR);
		sigset_t none;

		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		if (null >= 0) {
			dup2(null, 0);
			dup2(null, 2);
		}
		dup2(p[1], 1);
		execve(tool, argv, env);
		_exit(127);
	}
	close(p[1]);
	while ((n = read(p[0], out + used, len - 1 - used)) != 0) {
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		used += (size_t)n;
		if (used >= len - 1) {
			char junk[512];

			while (read(p[0], junk, sizeof(junk)) > 0)
				; /* drain, so the tool never blocks on a full pipe */
			break;
		}
	}
	out[used] = '\0';
	close(p[0]);
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return -1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

unsigned long long proc_starttime(pid_t pid)
{
	char path[64], *buf, *p;
	unsigned long long start = 0;

	if (pid <= 0)
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	buf = read_file(path);
	if (!buf)
		return 0;
	/* The command name is in parentheses and may contain spaces. */
	p = strrchr(buf, ')');
	if (p && (p[2] == 'Z' || p[2] == 'X')) {
		/* A zombie has already exited; it only waits for its parent to collect it. */
		free(buf);
		return 0;
	}
	if (p) {
		/* After ") " comes field 3. Starttime is field 22. */
		p += 2;
		for (int field = 3; field < 22 && p; field++) {
			p = strchr(p, ' ');
			if (p)
				p++;
		}
		if (p)
			start = strtoull(p, NULL, 10);
	}
	free(buf);
	return start;
}

void sleep_ms(unsigned ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };

	while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
		;
}

/* argv and the environment sit in one block of memory; ps reads the command line
 * from the start of it. A cloned process has its own copy, so rewriting it here
 * changes only this process. */
static char *argv_area;
static size_t argv_len;

void save_argv(int argc, char **argv)
{
	if (argc < 1)
		return;
	argv_area = argv[0];
	argv_len = strlen(argv[argc - 1]) + (size_t)(argv[argc - 1] - argv[0]);
}

void set_process_title(const char *title)
{
	if (!argv_area || !argv_len)
		return;
	memset(argv_area, 0, argv_len);
	snprintf(argv_area, argv_len, "%s", title);
	prctl(PR_SET_NAME, "hullbox-init", 0, 0, 0);
}
