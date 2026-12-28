/*
 * `hullbox exec`: start another program inside a running container.
 *
 * Joining a PID namespace does not move the calling process; only its future
 * children land inside. So this takes two processes: a helper that joins all the
 * namespaces, and the helper's child, which is truly inside and runs the program.
 *
 * The new process gets exactly the container's restrictions: same user
 * namespace, same cgroup (so it counts against the same memory limit), same
 * capabilities, no_new_privs, and the same system call filter.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#define NNS 7

/* User first: the others are owned by it, and joining it is what gives us the
 * right to join them. */
static const struct { const char *file; int flag; } nsorder[NNS] = {
	{ "user", CLONE_NEWUSER }, { "mnt", CLONE_NEWNS }, { "ipc", CLONE_NEWIPC },
	{ "uts", CLONE_NEWUTS }, { "net", CLONE_NEWNET }, { "cgroup", CLONE_NEWCGROUP },
	{ "pid", CLONE_NEWPID },
};

#define TRY(call)                                                              \
	do {                                                                   \
		if ((call) < 0) {                                              \
			fprintf(stderr, "hullbox: exec: %s: %s\n", #call,      \
				strerror(errno));                              \
			_exit(126);                                            \
		}                                                              \
	} while (0)

static void load_env(const struct meta *m, char **envp, int *n, int max)
{
	char *cdir = container_dir(m->id), *path = xasprintf("%s/env", cdir);
	char *text = read_file(path), *save = NULL;

	free(cdir);
	free(path);
	if (!text)
		return;
	for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
		env_set(envp, n, max, line);
	free(text);
}

static void enter_and_run(const struct meta *m, int nsfd[NNS], int cgfd, bool tty, int sock,
			  const char *workdir, char **envp, char **argv)
{
	pid_t pid;
	int status;

	/* Same resource group as the container's own processes. */
	if (cgfd >= 0)
		TRY(write(cgfd, "0", 1) == 1 ? 0 : -1);
	for (int i = 0; i < NNS; i++)
		if (nsfd[i] >= 0) /* -1: the container shares this one with the host */
			TRY(setns(nsfd[i], nsorder[i].flag));
	/* Now root of the user namespace, but still carrying the host's uid. */
	TRY(setgroups(0, NULL));
	TRY(setresgid(0, 0, 0));
	TRY(setresuid(0, 0, 0));
	prctl(PR_SET_PDEATHSIG, SIGKILL); /* a credential change clears it */
	signal(SIGINT, SIG_IGN); /* the terminal's Ctrl-C is for the program, not us */

	pid = fork(); /* the first process that is really inside the PID namespace */
	TRY(pid);
	if (pid == 0) {
		int slave = -1;

		prctl(PR_SET_PDEATHSIG, SIGKILL);
		signal(SIGINT, SIG_DFL);
		if (tty) {
			char path[64];
			int master = pty_open(path, sizeof(path));

			TRY(master);
			TRY(fd_send(sock, master));
			close(master);
			slave = open(path, O_RDWR | O_NOCTTY);
			TRY(slave);
			TRY(setsid());
			TRY(ioctl(slave, TIOCSCTTY, 0));
			TRY(dup2(slave, 0));
			TRY(dup2(slave, 1));
			TRY(dup2(slave, 2));
			if (slave > 2)
				close(slave);
		}
		if (sock >= 0)
			close(sock);
		if (chdir(workdir[0] ? workdir : "/") < 0)
			TRY(-1);
		drop_privileges(m->seccomp, m->apparmor);
		find_and_exec(argv, envp);
		fprintf(stderr, "hullbox: exec: %s: %s\n", argv[0], strerror(errno));
		_exit(errno == ENOENT ? 127 : 126);
	}
	if (sock >= 0)
		close(sock);
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			_exit(126);
	_exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
}

/* Copies between the user's terminal and the pty until the program ends. */
static int relay(int master, pid_t helper)
{
	sigset_t set;
	int sfd, status = 0;
	bool in_open = true;
	char buf[65536];

	sigemptyset(&set);
	sigaddset(&set, SIGCHLD);
	sigaddset(&set, SIGWINCH);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGHUP);
	sigprocmask(SIG_BLOCK, &set, NULL);
	sfd = signalfd(-1, &set, SFD_CLOEXEC | SFD_NONBLOCK);
	tty_copy_winsize(master);

	for (;;) {
		struct pollfd p[3] = {
			{ .fd = sfd, .events = POLLIN },
			{ .fd = master, .events = POLLIN },
			{ .fd = in_open ? STDIN_FILENO : -1, .events = POLLIN },
		};
		bool done = false;

		if (poll(p, 3, -1) < 0 && errno != EINTR)
			break;
		if (p[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t n = read(master, buf, sizeof(buf));

			if (n > 0) {
				if (write(STDOUT_FILENO, buf, (size_t)n) < 0)
					break;
			} else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
				done = true; /* the program closed its terminal */
			}
		}
		if (p[2].revents & (POLLIN | POLLHUP)) {
			ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));

			if (n > 0) {
				if (write(master, buf, (size_t)n) < 0)
					in_open = false;
			} else if (n == 0) {
				in_open = false;
			}
		}
		if (p[0].revents & POLLIN) {
			struct signalfd_siginfo si;

			while (read(sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
				if (si.ssi_signo == SIGWINCH)
					tty_copy_winsize(master);
				else if (si.ssi_signo == SIGCHLD)
					done = true;
				else
					kill(helper, SIGKILL); /* the helper's death ends the program too */
			}
		}
		if (done)
			break;
	}
	while (waitpid(helper, &status, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

int cmd_exec(int argc, char **argv)
{
	static const struct option longs[] = {
		{ "tty", 0, 0, 't' }, { "env", 1, 0, 'e' }, { "workdir", 1, 0, 'w' }, { 0, 0, 0, 0 },
	};
	char *envp[MAX_ENV + 8] = { 0 };
	char workdir[PATH_MAX] = "";
	char *user_env[MAX_ENV];
	int nuser = 0, nenv = 0, nsfd[NNS], cgfd = -1, sock[2] = { -1, -1 }, c;
	bool tty = false;
	struct meta m;
	pid_t helper;

	while ((c = getopt_long(argc, argv, "+te:w:", longs, NULL)) != -1) {
		switch (c) {
		case 't': tty = true; break;
		case 'e':
			if (strchr(optarg, '\n') || !strchr(optarg, '=') || nuser >= MAX_ENV)
				die("bad -e '%s': expected KEY=VALUE on one line", optarg);
			user_env[nuser++] = optarg;
			break;
		case 'w':
			if (optarg[0] != '/' || strlen(optarg) >= PATH_MAX)
				die("bad workdir '%s': must be an absolute path", optarg);
			snprintf(workdir, sizeof(workdir), "%s", optarg);
			break;
		default: goto usage;
		}
	}
	if (argc - optind < 2) {
usage:
		fputs("usage: hullbox exec [-t] [-e KEY=VALUE] [-w DIR] CONTAINER COMMAND [ARG...]\n", stderr);
		return 2;
	}
	if (geteuid() != 0)
		die("hullbox must run as root; try: sudo hullbox exec ...");
	if (tty && (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)))
		die("-t needs a terminal");

	meta_resolve(argv[optind], &m);
	if (strcmp(m.status, "running") || !meta_alive(&m))
		die("container %s is not running", m.name);

	/* Open everything while we can still see the host's /proc. A process id can
	 * be reused, so confirm it is still the same process afterwards. */
	for (int i = 0; i < NNS; i++) {
		char path[64];

		snprintf(path, sizeof(path), "/proc/%d/ns/%s", m.init_pid, nsorder[i].file);
		nsfd[i] = open(path, O_RDONLY | O_CLOEXEC);
		if (nsfd[i] < 0)
			die("cannot open the container's %s namespace: %s", nsorder[i].file, strerror(errno));
		/* A namespace the container shares with the host (--net host, or no
		 * resource limits so no private cgroup view) is not joined: from inside
		 * the container's user namespace the host's would be refused. */
		{
			struct stat a, b;
			char mine[64];

			snprintf(mine, sizeof(mine), "/proc/self/ns/%s", nsorder[i].file);
			if (fstat(nsfd[i], &a) == 0 && stat(mine, &b) == 0 && a.st_ino == b.st_ino &&
			    a.st_dev == b.st_dev) {
				close(nsfd[i]);
				nsfd[i] = -1;
			}
		}
	}
	if (m.limits) {
		char path[128];

		snprintf(path, sizeof(path), "/sys/fs/cgroup/hullbox/%s/cgroup.procs", m.id);
		cgfd = open(path, O_WRONLY | O_CLOEXEC);
		if (cgfd < 0)
			die("cannot join the container's resource group: %s", strerror(errno));
	}
	if (proc_starttime(m.init_pid) != m.init_start)
		die("container %s has just stopped", m.name);

	make_default_env(envp, &nenv, MAX_ENV + 8, tty, m.id);
	load_env(&m, envp, &nenv, MAX_ENV + 8);
	if (tty) { /* the user's terminal type, not the one the container started with */
		const char *term = getenv("TERM");

		if (term && *term && strlen(term) < 40 && !strpbrk(term, "\n= "))
			{
				char *kv = xasprintf("TERM=%s", term);

				env_set(envp, &nenv, MAX_ENV + 8, kv);
				free(kv);
			}
	}
	for (int i = 0; i < nuser; i++)
		env_set(envp, &nenv, MAX_ENV + 8, user_env[i]);

	if (tty && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sock) < 0)
		die("socketpair: %s", strerror(errno));
	fflush(NULL);

	helper = fork();
	if (helper < 0)
		die("fork: %s", strerror(errno));
	if (helper == 0) {
		if (tty)
			close(sock[0]);
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		enter_and_run(&m, nsfd, cgfd, tty, sock[1], workdir, envp, argv + optind + 1);
	}
	for (int i = 0; i < NNS; i++)
		if (nsfd[i] >= 0)
			close(nsfd[i]);
	if (cgfd >= 0)
		close(cgfd);

	if (!tty) {
		int status;

		signal(SIGINT, SIG_IGN); /* let the program see it; we just wait */
		while (waitpid(helper, &status, 0) < 0)
			if (errno != EINTR)
				return 126;
		return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
	}
	{
		int master;

		close(sock[1]);
		master = fd_recv(sock[0]);
		close(sock[0]);
		if (master < 0) {
			int status;

			waitpid(helper, &status, 0);
			die("could not open a terminal inside the container");
		}
		tty_raw_enter();
		{
			int code = relay(master, helper);

			tty_raw_leave();
			return code;
		}
	}
}
