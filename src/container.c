/*
 * What happens inside a new container, from the moment it is cloned until the
 * user's program starts.
 *
 * The container's first process is created with clone3() into brand-new
 * namespaces. It is then PID 1 of the new PID namespace, and stays on as a tiny
 * init: it starts the user's program as its child, forwards signals to it and
 * collects orphaned processes. When the program ends, init exits, and the kernel
 * ends everything else in the namespace.
 *
 * User namespace: root inside the container (uid 0) is an ordinary unprivileged
 * user on the host (uid 100000). It has full powers over what the container
 * owns and none over anything else.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "container.h"

#define REPORT_FD 3
#define SOCK_FDNUM 4

#define TRY(call)                          \
	do {                               \
		if ((call) < 0)            \
			child_fail(#call); \
	} while (0)

/* Docker's default capability set. Inside a user namespace these are powers over
 * the container's own resources only. Everything else, including CAP_SYS_ADMIN,
 * CAP_NET_ADMIN and CAP_SYS_MODULE, is removed for good. */
static const uint64_t keep_caps =
	1ULL << CAP_CHOWN | 1ULL << CAP_DAC_OVERRIDE | 1ULL << CAP_FSETID |
	1ULL << CAP_FOWNER | 1ULL << CAP_MKNOD | 1ULL << CAP_NET_RAW |
	1ULL << CAP_SETGID | 1ULL << CAP_SETUID | 1ULL << CAP_SETFCAP |
	1ULL << CAP_SETPCAP | 1ULL << CAP_NET_BIND_SERVICE | 1ULL << CAP_SYS_CHROOT |
	1ULL << CAP_KILL | 1ULL << CAP_AUDIT_WRITE;

void drop_privileges(bool use_seccomp, const char *apparmor_profile)
{
	struct __user_cap_header_struct head = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct caps[2];

	/* The program is confined by AppArmor from its exec on; the profile name is only
	 * recorded here, and takes effect with the exec that follows. */
	if (apparmor_profile && apparmor_profile[0])
		TRY(apparmor_onexec(apparmor_profile));

	/* The bounding set caps what any later exec can gain, even by running a
	 * setuid program. */
	for (int c = 0; c < 64 && prctl(PR_CAPBSET_READ, c, 0, 0, 0) >= 0; c++)
		if (!(keep_caps & 1ULL << c))
			TRY(prctl(PR_CAPBSET_DROP, c, 0, 0, 0));

	for (int i = 0; i < 2; i++) {
		caps[i].effective = caps[i].permitted = (uint32_t)(keep_caps >> (32 * i));
		caps[i].inheritable = 0;
	}
	TRY(syscall(SYS_capset, &head, caps));
	prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);

	/* Required before a filter can be installed without privilege, and makes
	 * setuid binaries inside the container powerless. */
	TRY(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
	if (use_seccomp)
		TRY(seccomp_install());
}

/* ---- environment and exec ---- */

void env_set(char **envp, int *n, int max, const char *kv)
{
	const char *eq = strchr(kv, '=');
	size_t klen = eq ? (size_t)(eq - kv) : strlen(kv);

	for (int i = 0; i < *n; i++)
		if (!strncmp(envp[i], kv, klen) && envp[i][klen] == '=') {
			free(envp[i]);
			envp[i] = xstrdup(kv);
			return;
		}
	if (*n >= max - 1)
		die("too many environment variables");
	envp[(*n)++] = xstrdup(kv);
}

void make_default_env(char **envp, int *n, int max, bool tty, const char *hostname)
{
	const char *term = getenv("TERM");
	char *kv;

	env_set(envp, n, max, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
	env_set(envp, n, max, "HOME=/root");
	kv = xasprintf("HOSTNAME=%s", hostname);
	env_set(envp, n, max, kv);
	free(kv);
	/* Only pass a terminal type that is safe to put in an environment. */
	if (tty && term && *term && strlen(term) < 40 &&
	    strspn(term, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-") ==
		    strlen(term)) {
		kv = xasprintf("TERM=%s", term);
		env_set(envp, n, max, kv);
		free(kv);
	} else {
		env_set(envp, n, max, "TERM=dumb");
	}
}

/* execvp, but looking in the *container's* PATH, not ours. */
int find_and_exec(char *const argv[], char *const envp[])
{
	const char *path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
	int saved = ENOENT;

	if (strchr(argv[0], '/')) {
		execve(argv[0], argv, envp);
		return -1;
	}
	for (int i = 0; envp[i]; i++)
		if (!strncmp(envp[i], "PATH=", 5))
			path = envp[i] + 5;
	while (*path) {
		const char *end = strchr(path, ':');
		size_t len = end ? (size_t)(end - path) : strlen(path);
		char full[PATH_MAX];

		snprintf(full, sizeof(full), "%.*s/%s", (int)(len ? len : 1), len ? path : ".", argv[0]);
		execve(full, argv, envp);
		if (errno == EACCES)
			saved = EACCES;
		else if (errno != ENOENT && errno != ENOTDIR)
			return -1;
		path += len + (end ? 1 : 0);
	}
	errno = saved;
	return -1;
}

/* ---- the container's first process ---- */

static void bring_up_loopback(void)
{
	struct ifreq ifr = { 0 };
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	TRY(s);
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
	TRY(ioctl(s, SIOCGIFFLAGS, &ifr));
	ifr.ifr_flags |= IFF_UP;
	TRY(ioctl(s, SIOCSIFFLAGS, &ifr));
	close(s);
}

/* PID 1. The kernel gives it two special jobs: adopting orphans, and ending the
 * whole namespace when it exits. It also ignores any signal it has no handler
 * for, which is why the user's program is not PID 1 itself: a plain `stop` would
 * do nothing to it. Signals are blocked, so they wait here, and are passed on. */
_Noreturn static void run_init(pid_t main_pid, const sigset_t *all)
{
	for (;;) {
		siginfo_t si;
		int status;
		pid_t pid;
		int sig = sigwaitinfo(all, &si);

		if (sig > 0 && sig != SIGCHLD)
			kill(main_pid, sig);
		while ((pid = waitpid(-1, &status, WNOHANG)) > 0)
			if (pid == main_pid)
				_exit(WIFEXITED(status) ? WEXITSTATUS(status)
							: 128 + WTERMSIG(status));
	}
}

_Noreturn static void container_main(const struct launch *l)
{
	const struct run_opts *o = l->o;
	char slave_path[64] = "";
	sigset_t all, none;
	int null, slave = -1;
	pid_t pid;
	char go;

	{
		char title[64];

		snprintf(title, sizeof(title), "hullbox-init %.12s", l->cdir + strlen(l->cdir) - 12);
		set_process_title(title);
	}
	/* Die with the monitor. The read also covers the case where the monitor is
	 * already gone: the gate then closes without a byte. */
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	if (read(l->gate_fd, &go, 1) != 1)
		_exit(126);

	/* Fixed descriptors: 0, 1, 2 as usual, 3 for setup errors, 4 for the pty.
	 * Everything the monitor had open is closed. Sources are all above 4. */
	null = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (dup3(l->report_fd, REPORT_FD, O_CLOEXEC) < 0)
		_exit(126);
	TRY(null);
	if (l->sock_fd >= 0)
		TRY(dup3(l->sock_fd, SOCK_FDNUM, O_CLOEXEC));
	TRY(dup2(null, STDIN_FILENO));
	if (l->out_fd >= 0) {
		TRY(dup2(l->out_fd, STDOUT_FILENO));
		TRY(dup2(l->out_fd, STDERR_FILENO));
	}
	TRY(syscall(SYS_close_range, SOCK_FDNUM + 1, ~0U, 0));

	/* The parent has now written the id map. Until we become the mapped root,
	 * files are checked against a user the container has no name for. */
	TRY(setgroups(0, NULL));
	TRY(setresgid(0, 0, 0));
	TRY(setresuid(0, 0, 0));
	/* Changing credentials makes the kernel forget the parent-death signal set
	 * above, so it has to be set again, or a killed monitor leaves a container
	 * running with nobody to stop it. */
	prctl(PR_SET_PDEATHSIG, SIGKILL);

	TRY(setsid());
	TRY(sethostname(o->hostname, strlen(o->hostname)));
	/* Our cgroup becomes the root of the container's view of cgroups. */
	if (l->has_cgroup)
		TRY(unshare(CLONE_NEWCGROUP));
	if (o->net != NET_HOST)
		bring_up_loopback();

	rootfs_setup(l);

	if (o->tty) {
		int master = pty_open(slave_path, sizeof(slave_path));

		TRY(master);
		TRY(fd_send(SOCK_FDNUM, master));
		close(master);
		slave = open(slave_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
		TRY(slave);
	}

	drop_privileges(o->seccomp, l->apparmor);

	/* Block first: a blocked signal waits for sigwaitinfo, even for PID 1. */
	sigfillset(&all);
	sigprocmask(SIG_SETMASK, &all, NULL);

	pid = fork();
	TRY(pid);
	if (pid == 0) {
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		signal(SIGPIPE, SIG_DFL);
		if (o->tty) {
			TRY(setsid());
			TRY(ioctl(slave, TIOCSCTTY, 0));
			TRY(dup2(slave, 0));
			TRY(dup2(slave, 1));
			TRY(dup2(slave, 2));
		}
		if (o->workdir[0] && chdir(o->workdir) < 0)
			child_fail(o->workdir);
		find_and_exec(l->argv, l->envp);
		child_fail(l->argv[0]);
	}
	close(REPORT_FD); /* the program's copy closes on exec, which is the success signal */
	close(SOCK_FDNUM);
	if (slave >= 0)
		close(slave);
	run_init(pid, &all);
}

pid_t container_clone(const struct launch *l, int cgroup_fd)
{
	struct clone_args args = { 0 };
	pid_t pid;

	args.flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC;
	if (l->o->net != NET_HOST)
		args.flags |= CLONE_NEWNET;
	args.exit_signal = SIGCHLD;
	if (cgroup_fd >= 0) {
		args.flags |= CLONE_INTO_CGROUP; /* never runs outside its limits */
		args.cgroup = (uint64_t)cgroup_fd;
	}
	pid = (pid_t)syscall(SYS_clone3, &args, sizeof(args));
	if (pid == 0)
		container_main(l);
	return pid;
}
