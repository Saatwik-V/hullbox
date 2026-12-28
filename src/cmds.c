/* ps, logs, stop, rm, inspect: everything that works on containers that exist. */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void require_root(void)
{
	if (geteuid() != 0)
		die("hullbox must run as root; try: sudo hullbox ...");
}

static void human(uint64_t b, char *out, size_t n)
{
	if (b >= 1ULL << 30)
		snprintf(out, n, "%.1fG", (double)b / (1 << 30));
	else if (b >= 1ULL << 20)
		snprintf(out, n, "%.1fM", (double)b / (1 << 20));
	else if (b >= 1ULL << 10)
		snprintf(out, n, "%.1fK", (double)b / (1 << 10));
	else
		snprintf(out, n, "%lluB", (unsigned long long)b);
}

static bool is_running(const struct meta *m)
{
	return !strcmp(m->status, "running") && meta_alive(m);
}

/* The state in the meta file is only a claim. If the monitor has died, it was
 * never updated, so say "dead" instead of "running". */
static void status_text(const struct meta *m, char *out, size_t n)
{
	bool alive = meta_alive(m);

	if (!strcmp(m->status, "running"))
		snprintf(out, n, alive ? "running" : "dead");
	else if (!strcmp(m->status, "created"))
		snprintf(out, n, alive ? "starting" : "dead");
	else if (!strcmp(m->status, "exited"))
		snprintf(out, n, "exited (%d%s)", m->exit_code, m->oom_killed ? ", out of memory" : "");
	else
		snprintf(out, n, "%s", m->status);
}

int cmd_ps(int argc, char **argv)
{
	struct meta *all;
	bool show_all = false;
	int n;

	if (argc > 1 && (!strcmp(argv[1], "-a") || !strcmp(argv[1], "--all")))
		show_all = true;
	else if (argc > 1) {
		fputs("usage: hullbox ps [-a]\n", stderr);
		return 2;
	}
	require_root();
	state_init();
	n = meta_list(&all);
	printf("%-13s %-16s %-14s %-24s %-11s %-18s %s\n", "ID", "NAME", "IMAGE", "STATUS", "IP",
	       "MEMORY", "COMMAND");
	for (int i = 0; i < n; i++) {
		struct meta *m = &all[i];
		char st[48], mem[48] = "-", ip[16];

		if (!show_all && !is_running(m))
			continue;
		status_text(m, st, sizeof(st));
		if (is_running(m) && m->limits) {
			uint64_t cur, peak, oom;
			char a[16], b[16];

			cg_usage(m->id, &cur, &peak, &oom);
			human(cur, a, sizeof(a));
			if (m->mem_limit) {
				human(m->mem_limit, b, sizeof(b));
				snprintf(mem, sizeof(mem), "%s / %s", a, b);
			} else {
				snprintf(mem, sizeof(mem), "%s", a);
			}
		}
		snprintf(ip, sizeof(ip), "%s", m->ip[0] ? m->ip : (m->net == NET_HOST ? "host" : "-"));
		printf("%-13s %-16.16s %-14.14s %-24s %-11s %-18s %s\n", m->id, m->name, m->image,
		       st, ip, mem, m->cmd);
	}
	free(all);
	return 0;
}

int cmd_logs(int argc, char **argv)
{
	bool follow = false;
	long tail = -1;
	struct meta m;
	char *path, buf[65536];
	int fd, c;
	off_t pos = 0;

	while ((c = getopt(argc, argv, "+fn:")) != -1) {
		if (c == 'f')
			follow = true;
		else if (c == 'n') {
			char *end;

			tail = strtol(optarg, &end, 10);
			if (*end || tail < 0)
				die("bad line count '%s'", optarg);
		} else
			goto usage;
	}
	if (argc - optind != 1) {
usage:
		fputs("usage: hullbox logs [-f] [-n LINES] CONTAINER\n", stderr);
		return 2;
	}
	require_root();
	meta_resolve(argv[optind], &m);
	{
		char *cdir = container_dir(m.id);

		path = xasprintf("%s/log", cdir);
		free(cdir);
	}
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		die("no log for %s: %s", m.name, strerror(errno));

	if (tail >= 0) { /* only the last N lines: look at the last 256 KiB */
		struct stat st;
		off_t start = 0;
		ssize_t n;
		char *data;
		long lines = 0;
		size_t len;

		fstat(fd, &st);
		if (st.st_size > 256 * 1024)
			start = st.st_size - 256 * 1024;
		data = xmalloc((size_t)(st.st_size - start) + 1);
		n = pread(fd, data, (size_t)(st.st_size - start), start);
		len = n > 0 ? (size_t)n : 0;
		pos = start + (off_t)len;
		size_t from = len;

		for (size_t i = len; i > 0; i--) {
			if (data[i - 1] == '\n' && i != len && ++lines == tail)
				break;
			from = i - 1;
		}
		if (write(STDOUT_FILENO, data + from, len - from) < 0) {
			/* stdout closed */
		}
		free(data);
	}
	for (;;) {
		ssize_t n = pread(fd, buf, sizeof(buf), pos);

		if (n > 0) {
			if (write(STDOUT_FILENO, buf, (size_t)n) < 0)
				break;
			pos += n;
			continue;
		}
		if (!follow)
			break;
		meta_resolve(m.id, &m);
		if (!is_running(&m)) { /* one more look for output that arrived at the end */
			n = pread(fd, buf, sizeof(buf), pos);
			if (n > 0) {
				if (write(STDOUT_FILENO, buf, (size_t)n) < 0)
					break;
				pos += n;
				continue;
			}
			break;
		}
		sleep_ms(100);
	}
	close(fd);
	free(path);
	return 0;
}

/* Cleans up a container whose monitor has died without doing it. */
static void reap_dead(struct meta *m)
{
	if (m->limits) {
		uint64_t cur, peak, oom;

		cg_usage(m->id, &cur, &peak, &oom);
		m->peak_mem = peak;
		m->oom_killed = oom > 0;
		cg_kill(m->id);
		cg_remove(m->id);
	}
	net_detach(m);
	snprintf(m->status, sizeof(m->status), "exited");
	m->exit_code = 137;
	snprintf(m->error, sizeof(m->error), "the monitor process was lost; the container was cleaned up");
	m->finished = time(NULL);
	meta_save(m);
}

/* Asks the monitor to stop the container, politely and then firmly. Returns 0
 * once the container is gone. */
static int stop_container(struct meta *m, int wait_secs)
{
	int pidfd;

	if (!meta_alive(m)) {
		if (!strcmp(m->status, "running") || !strcmp(m->status, "created"))
			reap_dead(m);
		return 0;
	}
	pidfd = (int)syscall(SYS_pidfd_open, m->monitor_pid, 0);
	if (pidfd < 0)
		return 0; /* already gone */
	/* The descriptor now pins this exact process; check it is the right one. */
	if (proc_starttime(m->monitor_pid) != m->monitor_start) {
		close(pidfd);
		return 0;
	}
	syscall(SYS_pidfd_send_signal, pidfd, SIGTERM, NULL, 0);
	for (int step = 0; step < 2; step++) {
		struct pollfd p = { .fd = pidfd, .events = POLLIN };
		int r = poll(&p, 1, step == 0 ? wait_secs * 1000 : 5000);

		if (r > 0) {
			close(pidfd);
			return 0;
		}
		if (step == 0) /* the grace period ran out: ask for an immediate kill */
			syscall(SYS_pidfd_send_signal, pidfd, SIGUSR1, NULL, 0);
	}
	/* The monitor itself is stuck. Killing it takes the container with it. */
	syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0);
	{
		struct pollfd p = { .fd = pidfd, .events = POLLIN };

		poll(&p, 1, 3000);
	}
	close(pidfd);
	return 0;
}

int cmd_stop(int argc, char **argv)
{
	int wait_secs = 15, c, rc = 0;

	while ((c = getopt(argc, argv, "+t:")) != -1) {
		if (c == 't') {
			char *end;

			wait_secs = (int)strtol(optarg, &end, 10);
			if (*end || wait_secs < 0 || wait_secs > 3600)
				die("bad timeout '%s'", optarg);
		} else
			goto usage;
	}
	if (optind >= argc) {
usage:
		fputs("usage: hullbox stop [-t SECONDS] CONTAINER...\n"
		      "  Sends SIGTERM, then SIGKILL after the container's --stop-timeout (default 10s).\n"
		      "  -t sets how long this command waits before forcing it.\n", stderr);
		return 2;
	}
	require_root();
	for (int i = optind; i < argc; i++) {
		struct meta m;

		meta_resolve(argv[i], &m);
		stop_container(&m, wait_secs);
		meta_load(m.id, &m);
		if (!strcmp(m.status, "running") && meta_alive(&m)) {
			fprintf(stderr, "hullbox: %s did not stop\n", m.name);
			rc = 1;
		} else {
			puts(m.name);
		}
	}
	return rc;
}

int cmd_rm(int argc, char **argv)
{
	bool force = false;
	int c, rc = 0;

	while ((c = getopt(argc, argv, "+f")) != -1) {
		if (c == 'f')
			force = true;
		else
			goto usage;
	}
	if (optind >= argc) {
usage:
		fputs("usage: hullbox rm [-f] CONTAINER...\n"
		      "  -f  stop a running container first\n", stderr);
		return 2;
	}
	require_root();
	for (int i = optind; i < argc; i++) {
		struct meta m;
		char *dir;

		meta_resolve(argv[i], &m);
		if (is_running(&m)) {
			if (!force) {
				fprintf(stderr, "hullbox: %s is running; stop it first or use -f\n", m.name);
				rc = 1;
				continue;
			}
			stop_container(&m, 10);
			meta_load(m.id, &m);
			if (meta_alive(&m)) {
				fprintf(stderr, "hullbox: %s did not stop\n", m.name);
				rc = 1;
				continue;
			}
		}
		/* Anything a crashed monitor left behind. */
		if (m.limits) {
			cg_kill(m.id);
			cg_remove(m.id);
		}
		net_detach(&m);
		dir = container_dir(m.id);
		if (rm_rf(dir) < 0) {
			fprintf(stderr, "hullbox: could not remove %s: %s\n", dir, strerror(errno));
			rc = 1;
		} else {
			puts(m.name);
		}
		free(dir);
	}
	return rc;
}

static void print_time(const char *label, time_t t)
{
	char buf[64];
	struct tm tm;

	if (!t) {
		printf("%-12s -\n", label);
		return;
	}
	localtime_r(&t, &tm);
	strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
	printf("%-12s %s\n", label, buf);
}

int cmd_inspect(int argc, char **argv)
{
	struct meta m;
	char st[48], a[16], b[16];

	if (argc != 2) {
		fputs("usage: hullbox inspect CONTAINER\n", stderr);
		return 2;
	}
	require_root();
	meta_resolve(argv[1], &m);
	status_text(&m, st, sizeof(st));
	printf("%-12s %s\n", "id", m.id);
	printf("%-12s %s\n", "name", m.name);
	printf("%-12s %s\n", "image", m.image);
	printf("%-12s %s\n", "status", st);
	printf("%-12s %s\n", "command", m.cmd);
	print_time("created", m.created);
	print_time("started", m.started);
	print_time("finished", m.finished);
	if (m.init_pid && is_running(&m))
		printf("%-12s %d (host view; uid %u on the host, 0 inside)\n", "init pid", m.init_pid, USERNS_BASE);
	printf("%-12s %s\n", "apparmor", m.apparmor[0] ? m.apparmor : "none");
	printf("%-12s %s\n", "network", m.net == NET_HOST ? "host" : m.net == NET_BRIDGE ? "bridge" : "none");
	if (m.ip[0])
		printf("%-12s %s\n", "ip", m.ip);
	if (m.ports[0])
		printf("%-12s %s (host:container)\n", "ports", m.ports);
	printf("%-12s %s\n", "terminal", m.tty ? "yes" : "no");
	if (m.limits) {
		uint64_t cur = 0, peak = m.peak_mem, oom = 0, p2;

		if (m.mem_limit) {
			human(m.mem_limit, a, sizeof(a));
			printf("%-12s %s\n", "memory max", a);
		}
		printf("%-12s %u\n", "pids max", m.pids_limit);
		if (m.cpu_milli)
			printf("%-12s %.2f\n", "cpus", m.cpu_milli / 1000.0);
		if (is_running(&m)) {
			cg_usage(m.id, &cur, &p2, &oom);
			peak = p2;
			human(cur, a, sizeof(a));
			printf("%-12s %s\n", "memory now", a);
		}
		human(peak, b, sizeof(b));
		printf("%-12s %s\n", "memory peak", b);
	} else {
		printf("%-12s none (started without cgroups)\n", "limits");
	}
	if (m.oom_killed)
		printf("%-12s yes: the kernel killed it for exceeding its memory limit\n", "oom killed");
	if (!strcmp(m.status, "exited"))
		printf("%-12s %d\n", "exit code", m.exit_code);
	if (m.error[0])
		printf("%-12s %s\n", "error", m.error);
	return 0;
}
