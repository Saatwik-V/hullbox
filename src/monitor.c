/*
 * `hullbox run`, and the monitor process behind every container.
 *
 * There is no daemon. Each container has its own small monitor: the `hullbox run`
 * process itself (foreground), or a copy of it that detached (-d). The monitor
 * starts the container, copies its output to the log file, and cleans up after it
 * ends. If you `kill -9` a monitor, the container dies with it, and `hullbox rm`
 * sweeps up what is left. One thread, one poll() loop, no locks.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "container.h"

struct mon {
	struct meta m;
	struct run_opts *o;
	struct image img;
	char cdir[256];
	pid_t pid;                /* the container's init, as the host sees it */
	int cgfd;
	int out;                  /* pipe read end, or the pty master */
	int log;
	uint64_t logged;
	bool log_capped;
	bool foreground;
	bool raw;
	int ready_fd;             /* -d: tells the launching process how it went */
};

static void tell_ready(struct mon *M, const char *msg)
{
	if (M->ready_fd >= 0) {
		if (write(M->ready_fd, msg, strlen(msg)) < 0) {
			/* the launcher is gone; nothing to tell */
		}
		close(M->ready_fd);
		M->ready_fd = -1;
	}
}

static void fail_start(struct mon *M, const char *what, const char *detail)
{
	char msg[sizeof(((struct meta *)0)->error)];

	snprintf(msg, sizeof(msg), "%s%s%s", what, detail ? ": " : "", detail ? detail : "");
	snprintf(M->m.status, sizeof(M->m.status), "failed");
	snprintf(M->m.error, sizeof(M->m.error), "%s", msg);
	M->m.finished = time(NULL);
	meta_save(&M->m);
	if (M->ready_fd >= 0) {
		char line[sizeof(msg) + 16];

		snprintf(line, sizeof(line), "error: %s\n", msg);
		tell_ready(M, line);
	} else {
		fprintf(stderr, "hullbox: cannot start container: %s\n", msg);
	}
}

static int high_fd(int fd)
{
	int n = fcntl(fd, F_DUPFD_CLOEXEC, 10);

	close(fd);
	return n;
}

static void write_idmaps(pid_t pid)
{
	char path[64], map[64];

	snprintf(map, sizeof(map), "0 %u %u\n", USERNS_BASE, USERNS_COUNT);
	snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
	if (write_file(path, map) < 0)
		die("cannot write %s: %s", path, strerror(errno));
	snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
	if (write_file(path, map) < 0)
		die("cannot write %s: %s", path, strerror(errno));
}

static char *resolv_conf_text(enum net_mode net)
{
	static const char *const candidates[] = {
		"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf",
	};

	/* On Ubuntu, /etc/resolv.conf points at a stub on 127.0.0.53. That address
	 * is the host's loopback, which a container with its own network cannot
	 * reach. Prefer the real upstream list. */
	for (size_t i = 0; i < sizeof(candidates) / sizeof(*candidates); i++) {
		char *t = read_file(candidates[i]);

		if (t && strstr(t, "nameserver") && (net == NET_HOST || !strstr(t, "127.0.0."))) {
			return t;
		}
		free(t);
	}
	return xstrdup("nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
}

static void write_net_files(struct mon *M)
{
	char *path, *text;

	path = xasprintf("%s/hostname", M->cdir);
	text = xasprintf("%s\n", M->o->hostname);
	write_file_atomic(path, text, 0644);
	/* Owned by the container's root, so programs there can edit their own files. */
	if (chown(path, USERNS_BASE, USERNS_BASE) < 0)
		warnx_("cannot change the owner of %s: %s", path, strerror(errno));
	free(path);
	free(text);

	path = xasprintf("%s/hosts", M->cdir);
	text = xasprintf("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n%s\t%s\n",
			 M->m.ip[0] ? M->m.ip : "127.0.1.1", M->o->hostname);
	write_file_atomic(path, text, 0644);
	/* Owned by the container's root, so programs there can edit their own files. */
	if (chown(path, USERNS_BASE, USERNS_BASE) < 0)
		warnx_("cannot change the owner of %s: %s", path, strerror(errno));
	free(path);
	free(text);

	path = xasprintf("%s/resolv.conf", M->cdir);
	text = resolv_conf_text(M->o->net);
	write_file_atomic(path, text, 0644);
	/* Owned by the container's root, so programs there can edit their own files. */
	if (chown(path, USERNS_BASE, USERNS_BASE) < 0)
		warnx_("cannot change the owner of %s: %s", path, strerror(errno));
	free(path);
	free(text);
}

static void log_write(struct mon *M, const char *buf, size_t n)
{
	if (M->log < 0 || M->log_capped)
		return;
	if (M->o->log_max && M->logged + n > M->o->log_max) {
		static const char note[] = "\n[hullbox: log size limit reached, further output not saved]\n";

		if (write(M->log, note, sizeof(note) - 1) < 0) {
			/* the log is already unusable */
		}
		M->log_capped = true;
		return;
	}
	while (n) {
		ssize_t w = write(M->log, buf, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return;
		buf += w;
		n -= (size_t)w;
		M->logged += (uint64_t)w;
	}
}

static void stdout_write(const char *buf, size_t n)
{
	while (n) {
		ssize_t w = write(STDOUT_FILENO, buf, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return;
		buf += w;
		n -= (size_t)w;
	}
}

static int exit_code_of(int status)
{
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static void finish(struct mon *M, int status)
{
	uint64_t cur = 0, peak = 0, oom = 0;

	if (M->m.limits) {
		cg_usage(M->m.id, &cur, &peak, &oom);
		cg_kill(M->m.id);
		cg_remove(M->m.id);
	}
	net_detach(&M->m);
	M->m.peak_mem = peak;
	M->m.oom_killed = oom > 0;
	M->m.exit_code = exit_code_of(status);
	M->m.finished = time(NULL);
	snprintf(M->m.status, sizeof(M->m.status), "exited");
	meta_save(&M->m);
}

/* Runs until the container and its output are finished. Returns its wait status. */
static int event_loop(struct mon *M)
{
	sigset_t set;
	int sfd, status = 0;
	bool init_done = false, out_open = true, in_open = M->raw, killed = false;
	struct timespec deadline = { 0 }, drain_by = { 0 };
	bool have_deadline = false;
	char buf[65536];

	sigemptyset(&set);
	sigaddset(&set, SIGCHLD);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGHUP);
	sigaddset(&set, SIGQUIT);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGWINCH);
	sfd = signalfd(-1, &set, SFD_CLOEXEC | SFD_NONBLOCK);
	if (sfd < 0)
		die("signalfd: %s", strerror(errno));

	if (M->raw)
		tty_copy_winsize(M->out);

	for (;;) {
		struct pollfd p[3];
		int np = 0, timeout = -1, i_sig = -1, i_out = -1, i_in = -1;
		struct timespec now;

		if (init_done && !out_open)
			break;
		p[np] = (struct pollfd){ .fd = sfd, .events = POLLIN };
		i_sig = np++;
		if (out_open) {
			p[np] = (struct pollfd){ .fd = M->out, .events = POLLIN };
			i_out = np++;
		}
		if (in_open && !init_done) {
			p[np] = (struct pollfd){ .fd = STDIN_FILENO, .events = POLLIN };
			i_in = np++;
		}

		clock_gettime(CLOCK_MONOTONIC, &now);
		if (have_deadline && !init_done) {
			long ms = (deadline.tv_sec - now.tv_sec) * 1000 +
				  (deadline.tv_nsec - now.tv_nsec) / 1000000;

			timeout = ms < 0 ? 0 : (int)ms;
		}
		if (init_done) { /* init is gone: take what is left in the pipe, briefly */
			long ms = (drain_by.tv_sec - now.tv_sec) * 1000 +
				  (drain_by.tv_nsec - now.tv_nsec) / 1000000;

			timeout = ms < 0 ? 0 : (int)ms;
			if (timeout == 0)
				break;
		}

		if (poll(p, (nfds_t)np, timeout) < 0 && errno != EINTR)
			die("poll: %s", strerror(errno));

		if (have_deadline && !init_done && !killed) {
			clock_gettime(CLOCK_MONOTONIC, &now);
			if (now.tv_sec > deadline.tv_sec ||
			    (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
				kill(M->pid, SIGKILL); /* grace period over */
				killed = true;
			}
		}

		if (p[i_sig].revents & POLLIN) {
			struct signalfd_siginfo si;

			while (read(sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
				switch (si.ssi_signo) {
				case SIGCHLD:
					if (waitpid(M->pid, &status, WNOHANG) == M->pid) {
						init_done = true;
						clock_gettime(CLOCK_MONOTONIC, &drain_by);
						drain_by.tv_sec += 1;
					}
					break;
				case SIGWINCH:
					if (M->raw)
						tty_copy_winsize(M->out);
					break;
				case SIGUSR1: /* stop now */
					if (!init_done)
						kill(M->pid, SIGKILL);
					killed = true;
					break;
				case SIGTERM:
				case SIGHUP:
					if (init_done) {
						break;
					} else if (have_deadline && !killed) { /* second request: no more waiting */
						kill(M->pid, SIGKILL);
						killed = true;
					} else if (!have_deadline) {
						kill(M->pid, SIGTERM);
						clock_gettime(CLOCK_MONOTONIC, &deadline);
						deadline.tv_sec += M->o->stop_grace;
						have_deadline = true;
					}
					break;
				default: /* SIGINT, SIGQUIT: pass on, like a terminal would */
					if (!init_done)
						kill(M->pid, (int)si.ssi_signo);
					break;
				}
			}
		}
		if (i_out >= 0 && (p[i_out].revents & (POLLIN | POLLHUP | POLLERR))) {
			ssize_t n = read(M->out, buf, sizeof(buf));

			if (n > 0) {
				log_write(M, buf, (size_t)n);
				if (M->foreground)
					stdout_write(buf, (size_t)n);
			} else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
				out_open = false; /* EOF, or EIO when a pty's far end closes */
			}
		}
		if (i_in >= 0 && (p[i_in].revents & (POLLIN | POLLHUP))) {
			ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));

			if (n > 0) {
				if (write(M->out, buf, (size_t)n) < 0)
					in_open = false;
			} else if (n == 0) {
				in_open = false;
			}
		}
	}
	close(sfd);
	if (!init_done) {
		/* Output ended first: wait for init itself. */
		while (waitpid(M->pid, &status, 0) < 0 && errno == EINTR)
			;
	}
	return status;
}

static void unblock_defaults(void)
{
	sigset_t none;

	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);
}

/* Starts the container and runs it to the end. Returns the exit code, or
 * negative if it never started. */
static int monitor_main(struct mon *M)
{
	const struct run_opts *o = M->o;
	struct launch l = { 0 };
	char *envp[MAX_ENV + 8] = { 0 };
	char *default_argv[2] = { NULL, NULL };
	char why[200] = "";
	int gate[2], report[2], outp[2] = { -1, -1 }, sock[2] = { -1, -1 };
	struct launch_error err;
	sigset_t set;
	int nenv = 0, cgfd = -1;
	ssize_t got;

	/* Take over signals before anything can arrive. */
	signal(SIGPIPE, SIG_IGN);
	sigemptyset(&set);
	sigaddset(&set, SIGCHLD);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGHUP);
	sigaddset(&set, SIGQUIT);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGWINCH);
	sigprocmask(SIG_BLOCK, &set, NULL);

	M->m.monitor_pid = getpid();
	M->m.monitor_start = proc_starttime(getpid());
	meta_save(&M->m);

	if (M->m.net == NET_BRIDGE && net_alloc_ip(M->m.id, M->m.ip) < 0) {
		fail_start(M, "no free address on the bridge network", NULL);
		return -1;
	}
	write_net_files(M);

	if (M->m.limits) {
		cgfd = cg_create(M->m.id, &o->lim, why, sizeof(why));
		if (cgfd < 0) {
			fail_start(M, "cannot create the resource group", why);
			return -1;
		}
		cgfd = high_fd(cgfd);
	}

	if (pipe2(gate, O_CLOEXEC) < 0 || pipe2(report, O_CLOEXEC) < 0)
		die("pipe: %s", strerror(errno));
	if (o->tty) {
		if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sock) < 0)
			die("socketpair: %s", strerror(errno));
	} else if (pipe2(outp, O_CLOEXEC) < 0) {
		die("pipe: %s", strerror(errno));
	}
	gate[0] = high_fd(gate[0]);
	gate[1] = high_fd(gate[1]);
	report[0] = high_fd(report[0]);
	report[1] = high_fd(report[1]);
	if (o->tty) {
		sock[0] = high_fd(sock[0]);
		sock[1] = high_fd(sock[1]);
	} else {
		outp[0] = high_fd(outp[0]);
		outp[1] = high_fd(outp[1]);
	}

	/* The program and its environment. */
	make_default_env(envp, &nenv, MAX_ENV + 8, o->tty, o->hostname);
	for (int i = 0; i < o->nenv; i++)
		env_set(envp, &nenv, MAX_ENV + 8, o->env[i]);
	l.argv = o->argv;
	if (o->argc == 0) {
		default_argv[0] = M->img.cmd[0] ? M->img.cmd : "/bin/sh";
		l.argv = default_argv;
	}
	snprintf(M->m.cmd, sizeof(M->m.cmd), "%s", l.argv[0]);
	for (int i = 1; i < o->argc && strlen(M->m.cmd) < sizeof(M->m.cmd) - 2; i++) {
		strncat(M->m.cmd, " ", sizeof(M->m.cmd) - strlen(M->m.cmd) - 1);
		strncat(M->m.cmd, l.argv[i], sizeof(M->m.cmd) - strlen(M->m.cmd) - 1);
	}
	{ /* so `exec` can start programs with the same environment */
		char *path = xasprintf("%s/env", M->cdir), *text = xstrdup("");

		for (int i = 0; i < nenv; i++) {
			char *t = xasprintf("%s%s\n", text, envp[i]);

			free(text);
			text = t;
		}
		write_file_atomic(path, text, 0644);
		free(path);
		free(text);
	}

	M->m.apparmor[0] = '\0';
	if (o->apparmor) {
		char aaerr[200] = "";
		int aa = apparmor_prepare(M->m.apparmor, aaerr, sizeof(aaerr));

		if (aa != 0)
			M->m.apparmor[0] = '\0';
		if (aa < 0 || (aa > 0 && o->apparmor == 2)) {
			if (o->apparmor == 2) {
				fail_start(M, "cannot confine the container with AppArmor", aaerr);
				return -1;
			}
			warnx_("AppArmor is not applied: %s", aaerr);
		}
	}
	l.apparmor = M->m.apparmor[0] ? M->m.apparmor : NULL;

	l.o = o;
	l.img = &M->img;
	snprintf(l.cdir, sizeof(l.cdir), "%s", M->cdir);
	l.has_cgroup = cgfd >= 0;
	l.gate_fd = gate[0];
	l.report_fd = report[1];
	l.sock_fd = o->tty ? sock[1] : -1;
	l.out_fd = o->tty ? -1 : outp[1];
	l.envp = envp;

	M->pid = container_clone(&l, cgfd);
	if (M->pid < 0) {
		fail_start(M, "clone", strerror(errno));
		return -1;
	}
	close(gate[0]);
	close(report[1]);
	if (o->tty)
		close(sock[1]);
	else
		close(outp[1]);
	if (cgfd >= 0)
		close(cgfd);

	write_idmaps(M->pid);
	M->m.init_pid = M->pid;
	M->m.init_start = proc_starttime(M->pid);

	if (M->m.net == NET_BRIDGE) {
		if (net_attach(&M->m, M->pid, o) < 0) {
			kill(M->pid, SIGKILL);
			waitpid(M->pid, NULL, 0);
			fail_start(M, "network setup failed", M->m.error[0] ? M->m.error : NULL);
			if (M->m.limits) {
				cg_kill(M->m.id);
				cg_remove(M->m.id);
			}
			return -1;
		}
	}
	meta_save(&M->m);

	/* Open the gate: the container may now set itself up. No program runs
	 * before its limits and its network exist. */
	if (write(gate[1], "g", 1) != 1)
		die("gate: %s", strerror(errno));
	close(gate[1]);

	do
		got = read(report[0], &err, sizeof(err));
	while (got < 0 && errno == EINTR);
	close(report[0]);
	if (got > 0) { /* setup failed inside the container */
		char detail[200];

		waitpid(M->pid, NULL, 0);
		snprintf(detail, sizeof(detail), "%s: %s", err.step, strerror(err.err));
		/* The container's root is uid 100000 on the host, so every directory on the
		 * way to the layers must be searchable by "other". */
		if (err.err == EACCES && strstr(err.step, "overlay"))
			snprintf(detail + strlen(detail), sizeof(detail) - strlen(detail),
				 " (can uid %d reach %s? every parent directory needs mode 711)",
				 USERNS_BASE, state_root());
		fail_start(M, "container setup failed at", detail);
		if (M->m.limits) {
			cg_kill(M->m.id);
			cg_remove(M->m.id);
		}
		net_detach(&M->m);
		return -1;
	}

	if (o->tty) {
		M->out = fd_recv(sock[0]);
		close(sock[0]);
		if (M->out < 0)
			die("did not receive the terminal from the container");
	} else {
		M->out = outp[0];
	}

	snprintf(M->m.status, sizeof(M->m.status), "running");
	M->m.started = time(NULL);
	meta_save(&M->m);

	if (M->foreground && o->tty && tty_raw_enter() == 0)
		M->raw = true;
	tell_ready(M, "ok\n");
	{
		int status = event_loop(M);

		if (M->raw)
			tty_raw_leave();
		close(M->out);
		finish(M, status);
		unblock_defaults();
		return exit_code_of(status);
	}
}

/* ---- the command line ---- */

static void usage_run(void)
{
	fputs(
"usage: hullbox run [options] IMAGE [COMMAND [ARG...]]\n"
"\n"
"  -d, --detach            run in the background and print the container id\n"
"  -t, --tty               give the program a terminal (use with an interactive shell)\n"
"  -n, --name NAME         a name to use instead of the id\n"
"  -e, --env KEY=VALUE     set an environment variable (repeatable)\n"
"  -p, --publish H:C       forward host port H to container port C (TCP)\n"
"  -v, --volume H:C[:ro]   share a host directory or file (repeatable)\n"
"  -w, --workdir DIR       start in this directory\n"
"      --hostname NAME     hostname inside the container\n"
"  -m, --memory SIZE       memory limit, e.g. 64m, 1g\n"
"      --pids N            limit on processes and threads (default 512)\n"
"      --cpus N            CPU limit, e.g. 0.5 or 2\n"
"      --net MODE          bridge (default), host or none\n"
"      --link NAME         let this container and the running container NAME talk to each\n"
"                          other (repeatable); containers are isolated by default\n"
"      --allow-host        let this container open connections to services on the host\n"
"      --read-only         make the root file system read-only\n"
"      --rm                remove the container when it exits\n"
"      --stop-timeout S    seconds to wait after SIGTERM before SIGKILL (default 10)\n"
"      --seccomp on|off    system call filter (default on; off is for debugging)\n"
"      --apparmor MODE     auto (default: use it if the kernel has AppArmor), on or off\n"
"      --no-limits         skip cgroups (for hosts without cgroup v2)\n"
"      --log-max SIZE      stop saving output after this much (default 64m)\n",
	      stderr);
}

enum { O_HOSTNAME = 256, O_PIDS, O_CPUS, O_NET, O_RO, O_RM, O_STOPT, O_SECCOMP, O_NOLIM, O_LOGMAX, O_LINK, O_ALLOWHOST, O_APPARMOR };

static void parse_volume(struct run_opts *o, const char *arg)
{
	char *copy = xstrdup(arg), *c1, *c2;
	struct volume *v;

	if (o->nvols >= MAX_VOLUMES)
		die("too many -v options");
	v = &o->vols[o->nvols];
	c1 = strchr(copy, ':');
	if (!c1)
		die("bad volume '%s': expected HOST:CONTAINER[:ro]", arg);
	*c1++ = '\0';
	c2 = strchr(c1, ':');
	if (c2) {
		*c2++ = '\0';
		if (!strcmp(c2, "ro"))
			v->ro = true;
		else if (strcmp(c2, "rw"))
			die("bad volume option '%s': use ro or rw", c2);
	}
	if (copy[0] != '/' || c1[0] != '/')
		die("bad volume '%s': both paths must be absolute", arg);
	if (strlen(copy) >= PATH_MAX || strlen(c1) >= PATH_MAX)
		die("volume path too long");
	if (access(copy, F_OK) < 0)
		die("volume source %s: %s", copy, strerror(errno));
	snprintf(v->host, sizeof(v->host), "%s", copy);
	snprintf(v->ctr, sizeof(v->ctr), "%s", c1);
	o->nvols++;
	free(copy);
}

static void parse_run(int argc, char **argv, struct run_opts *o)
{
	static const struct option longs[] = {
		{ "detach", 0, 0, 'd' }, { "tty", 0, 0, 't' }, { "name", 1, 0, 'n' },
		{ "env", 1, 0, 'e' }, { "publish", 1, 0, 'p' }, { "volume", 1, 0, 'v' },
		{ "workdir", 1, 0, 'w' }, { "memory", 1, 0, 'm' }, { "help", 0, 0, 'h' },
		{ "hostname", 1, 0, O_HOSTNAME }, { "pids", 1, 0, O_PIDS }, { "cpus", 1, 0, O_CPUS },
		{ "net", 1, 0, O_NET }, { "read-only", 0, 0, O_RO }, { "rm", 0, 0, O_RM },
		{ "stop-timeout", 1, 0, O_STOPT }, { "seccomp", 1, 0, O_SECCOMP },
		{ "no-limits", 0, 0, O_NOLIM }, { "log-max", 1, 0, O_LOGMAX },
		{ "apparmor", 1, 0, O_APPARMOR }, { "link", 1, 0, O_LINK }, { "allow-host", 0, 0, O_ALLOWHOST }, { 0, 0, 0, 0 },
	};
	bool limits_asked = false;
	int c;

	o->seccomp = true;
	o->apparmor = 1;
	o->use_limits = true;
	o->net = NET_BRIDGE;
	o->stop_grace = DEFAULT_STOP_GRACE;
	o->log_max = DEFAULT_LOG_MAX;
	o->lim.pids = DEFAULT_PIDS;
	o->workdir[0] = '\0';

	/* The leading + stops at the first non-option, so the program's own
	 * options are never taken for ours. */
	while ((c = getopt_long(argc, argv, "+dtn:e:p:v:w:m:h", longs, NULL)) != -1) {
		switch (c) {
		case 'd': o->detach = true; break;
		case 't': o->tty = true; break;
		case 'n':
			if (!valid_name(optarg))
				die("invalid name '%s': use letters, digits, '_', '.', '-'", optarg);
			snprintf(o->name, sizeof(o->name), "%s", optarg);
			break;
		case 'e':
			if (strchr(optarg, '\n') || !strchr(optarg, '=') || optarg[0] == '=')
				die("bad -e '%s': expected KEY=VALUE on one line", optarg);
			if (o->nenv >= MAX_ENV)
				die("too many -e options");
			o->env[o->nenv++] = xstrdup(optarg);
			break;
		case 'p':
			if (o->nports >= MAX_PORTS)
				die("too many -p options");
			if (parse_port(optarg, &o->ports[o->nports].host, &o->ports[o->nports].ctr) < 0)
				die("bad port '%s': expected HOSTPORT:CONTAINERPORT", optarg);
			o->nports++;
			break;
		case 'v': parse_volume(o, optarg); break;
		case 'w':
			if (optarg[0] != '/' || strlen(optarg) >= PATH_MAX)
				die("bad workdir '%s': must be an absolute path", optarg);
			snprintf(o->workdir, sizeof(o->workdir), "%s", optarg);
			break;
		case 'm':
			if (parse_size(optarg, &o->lim.mem) < 0 || o->lim.mem < (1ULL << 20))
				die("bad memory size '%s': use e.g. 64m or 1g (at least 1m)", optarg);
			limits_asked = true;
			break;
		case O_HOSTNAME:
			if (!valid_name(optarg))
				die("invalid hostname '%s'", optarg);
			snprintf(o->hostname, sizeof(o->hostname), "%s", optarg);
			break;
		case O_PIDS: {
			char *end;
			long v = strtol(optarg, &end, 10);

			if (*end || v < 1 || v > 4194304)
				die("bad --pids '%s'", optarg);
			o->lim.pids = (unsigned)v;
			limits_asked = true;
			break;
		}
		case O_CPUS:
			if (parse_cpus(optarg, &o->lim.cpu_milli) < 0)
				die("bad --cpus '%s': use e.g. 0.5 or 2", optarg);
			limits_asked = true;
			break;
		case O_NET:
			if (!strcmp(optarg, "bridge")) o->net = NET_BRIDGE;
			else if (!strcmp(optarg, "host")) o->net = NET_HOST;
			else if (!strcmp(optarg, "none")) o->net = NET_NONE;
			else die("bad --net '%s': use bridge, host or none", optarg);
			o->net_explicit = true;
			break;
		case O_RO: o->readonly = true; break;
		case O_RM: o->rm_after = true; break;
		case O_STOPT: {
			char *end;
			long v = strtol(optarg, &end, 10);

			if (*end || v < 0 || v > 3600)
				die("bad --stop-timeout '%s'", optarg);
			o->stop_grace = (int)v;
			break;
		}
		case O_SECCOMP:
			if (!strcmp(optarg, "on")) o->seccomp = true;
			else if (!strcmp(optarg, "off")) o->seccomp = false;
			else die("bad --seccomp '%s': use on or off", optarg);
			break;
		case O_APPARMOR:
			if (!strcmp(optarg, "auto")) o->apparmor = 1;
			else if (!strcmp(optarg, "on")) o->apparmor = 2;
			else if (!strcmp(optarg, "off")) o->apparmor = 0;
			else die("bad --apparmor '%s': use auto, on or off", optarg);
			break;
		case O_NOLIM: o->use_limits = false; break;
		case O_LINK:
			if (!valid_name(optarg) && !valid_id(optarg))
				die("bad --link '%s': expected a container name or id", optarg);
			if (o->nlinks >= MAX_LINKS)
				die("too many --link options");
			o->links[o->nlinks++] = xstrdup(optarg);
			break;
		case O_ALLOWHOST: o->allow_host = true; break;
		case O_LOGMAX:
			if (parse_size(optarg, &o->log_max) < 0)
				die("bad --log-max '%s'", optarg);
			break;
		case 'h': usage_run(); exit(0);
		default: usage_run(); exit(2);
		}
	}
	if (optind >= argc) {
		usage_run();
		exit(2);
	}
	if (!valid_name(argv[optind]))
		die("invalid image name '%s'", argv[optind]);
	snprintf(o->image, sizeof(o->image), "%s", argv[optind]);
	/* Copy the program's arguments: the originals sit in the memory that the
	 * container's init later overwrites to rename itself. */
	o->argc = argc - optind - 1;
	o->argv = xmalloc(sizeof(char *) * (size_t)(o->argc + 1));
	for (int i = 0; i < o->argc; i++)
		o->argv[i] = xstrdup(argv[optind + 1 + i]);

	if (o->nports > 0) {
		if (o->net_explicit && o->net != NET_BRIDGE)
			die("-p needs --net bridge");
		o->net = NET_BRIDGE;
		o->net_explicit = true;
	}
	if (o->nlinks > 0 || o->allow_host) {
		if (o->net_explicit && o->net != NET_BRIDGE)
			die("--link and --allow-host need --net bridge");
		o->net = NET_BRIDGE;
		o->net_explicit = true;
	}
	if (limits_asked) {
		if (!o->use_limits)
			die("--no-limits cannot be combined with --memory, --pids or --cpus");
		o->limits_explicit = true;
	}
}

int cmd_run(int argc, char **argv)
{
	struct run_opts *o = xmalloc(sizeof(*o));
	struct mon *M = xmalloc(sizeof(*M));
	char why[200] = "";
	int ready[2] = { -1, -1 };

	parse_run(argc, argv, o);

	if (geteuid() != 0)
		die("hullbox must run as root; try: sudo hullbox run ...");
	if (o->tty && !o->detach && (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)))
		die("-t needs a terminal; run it from a terminal, or add -d");

	state_init();
	for (int i = 0; i < o->nlinks; i++) {
		struct meta peer;

		meta_resolve(o->links[i], &peer);
		if (!meta_alive(&peer) || peer.net != NET_BRIDGE || !peer.ip[0])
			die("cannot link to '%s': it is not a running container on the bridge network",
			    o->links[i]);
		snprintf(o->link_ip[i], sizeof(o->link_ip[i]), "%s", peer.ip);
	}
	M->o = o;
	if (image_load(o->image, &M->img) < 0)
		die("no such image: %s (see: hullbox images)", o->image);

	gen_id(M->m.id);
	if (o->name[0]) {
		if (name_in_use(o->name))
			die("the name '%s' is already in use", o->name);
	} else {
		snprintf(o->name, sizeof(o->name), "%s", M->m.id);
	}
	if (!o->hostname[0])
		snprintf(o->hostname, sizeof(o->hostname), "%.12s", M->m.id);

	if (o->use_limits && cg_available(why, sizeof(why)) < 0) {
		if (o->limits_explicit)
			die("cannot apply resource limits: %s (see: hullbox doctor)", why);
		warnx_("running without resource limits: %s", why);
		o->use_limits = false;
	}
	if (o->net == NET_BRIDGE && net_available(why, sizeof(why)) < 0) {
		if (o->net_explicit)
			die("cannot set up the bridge network: %s (see: hullbox doctor)", why);
		warnx_("running without a network: %s", why);
		o->net = NET_NONE;
	}

	snprintf(M->cdir, sizeof(M->cdir), "%s/containers/%s", state_root(), M->m.id);
	if (strlen(M->cdir) >= sizeof(M->cdir) - 20)
		die("state directory path is too long");
	{
		static const char *const sub[] = { "", "/upper", "/work", "/merged" };

		for (size_t i = 0; i < sizeof(sub) / sizeof(*sub); i++) {
			char *p = xasprintf("%s%s", M->cdir, sub[i]);

			if (mkdir(p, 0711) < 0)
				die("cannot create %s: %s", p, strerror(errno));
			/* The overlay is mounted by the container's mapped root, which must
			 * own the layer it writes to. */
			if (i == 1 || i == 2)
				if (chown(p, USERNS_BASE, USERNS_BASE) < 0)
					die("cannot chown %s: %s", p, strerror(errno));
			free(p);
		}
	}

	snprintf(M->m.name, sizeof(M->m.name), "%s", o->name);
	snprintf(M->m.image, sizeof(M->m.image), "%s", o->image);
	snprintf(M->m.status, sizeof(M->m.status), "created");
	M->m.created = time(NULL);
	M->m.tty = o->tty;
	M->m.detached = o->detach;
	M->m.limits = o->use_limits;
	M->m.seccomp = o->seccomp;
	M->m.net = o->net;
	M->m.mem_limit = o->lim.mem;
	M->m.pids_limit = o->lim.pids;
	M->m.cpu_milli = o->lim.cpu_milli;
	for (int i = 0; i < o->nports; i++) {
		char *t = xasprintf("%s%s%d:%d", M->m.ports, M->m.ports[0] ? "," : "",
				    o->ports[i].host, o->ports[i].ctr);

		snprintf(M->m.ports, sizeof(M->m.ports), "%s", t);
		free(t);
	}
	{
		char *p = xasprintf("%s/log", M->cdir);

		M->log = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
		free(p);
		if (M->log < 0)
			die("cannot create the log: %s", strerror(errno));
	}
	if (meta_save(&M->m) < 0)
		die("cannot save container state: %s", strerror(errno));

	M->foreground = !o->detach;
	M->ready_fd = -1;
	if (o->detach) {
		pid_t pid;

		if (pipe2(ready, O_CLOEXEC) < 0)
			die("pipe: %s", strerror(errno));
		fflush(NULL);
		pid = fork();
		if (pid < 0)
			die("fork: %s", strerror(errno));
		if (pid > 0) { /* the launching command: wait to hear how it went */
			char line[512] = "";
			ssize_t n;

			close(ready[1]);
			n = read(ready[0], line, sizeof(line) - 1);
			if (n >= 3 && !strncmp(line, "ok", 2)) {
				puts(M->m.id);
				return 0;
			}
			if (n > 0)
				fprintf(stderr, "hullbox: %s", line);
			else
				fprintf(stderr, "hullbox: the container monitor died during startup\n");
			return 1;
		}
		close(ready[0]);
		M->ready_fd = ready[1];
		setsid();
		{ /* the monitor has no terminal and no stdin */
			int null = open("/dev/null", O_RDWR);

			dup2(null, 0);
			dup2(null, 1);
			dup2(null, 2);
			if (null > 2)
				close(null);
		}
	}

	{
		int code = monitor_main(M);

		if (code < 0) {
			if (o->rm_after) {
				char *p = xasprintf("%s", M->cdir);

				rm_rf(p);
				free(p);
			}
			if (!M->foreground)
				_exit(1);
			return 125;
		}
		if (o->rm_after) {
			rm_rf(M->cdir);
		}
		if (!M->foreground)
			_exit(0);
		return code;
	}
}
