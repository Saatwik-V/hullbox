/*
 * probe: a tiny static program the tests run *inside* a container. Each
 * sub-command tries something a hostile or curious process might try, and exits
 * 0 if the container behaved as designed.
 *
 *   probe basics            ordinary system calls all work (the allow-list is not too strict)
 *   probe denied            dangerous system calls fail with EPERM
 *   probe uring             io_uring_setup: EPERM with the filter on, works with it off
 *   probe keyctl            keyctl: same differential
 *   probe nested-userns     unshare(CLONE_NEWUSER): same differential

 *   probe apparmor          prints the AppArmor label this process runs under
 *   probe signal-init       signal PID 1: allowed, or denied under the AppArmor profile
 *   probe clone3            clone3 reports ENOSYS so libc falls back
 *   probe caps              no dangerous capability remains
 *   probe masked            /proc/kcore reads empty, /proc/sysrq-trigger and /proc/sys are read-only
 *   probe chroot-escape     the classic chroot breakout stays inside the container
 *   probe devices           /dev has its few device files and a private /dev/pts
 *   probe forkbomb N        forks until refused; prints how many it got
 *   probe memhog MiB        allocates and touches that much memory
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/sysmacros.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond, what)                                                     \
	do {                                                                  \
		if (!(cond)) {                                                \
			printf("FAIL %s (errno %d: %s)\n", what, errno, strerror(errno)); \
			return 1;                                             \
		}                                                             \
	} while (0)

static int thread_fn(void *arg)
{
	(void)arg;
	_exit(0);
}

static int basics(void)
{
	char buf[64];
	int fds[2], fd;
	pid_t pid;
	int status;
	struct timespec ts;

	CHECK(getpid() > 0, "getpid");
	CHECK(pipe(fds) == 0, "pipe");
	CHECK(write(fds[1], "x", 1) == 1 && read(fds[0], buf, 1) == 1, "pipe io");
	CHECK(mkdir("/tmp/probe.d", 0755) == 0 || errno == EEXIST, "mkdir");
	fd = open("/tmp/probe.d/f", O_CREAT | O_RDWR | O_TRUNC, 0644);
	CHECK(fd >= 0, "open/create");
	CHECK(write(fd, "hello", 5) == 5, "write");
	CHECK(fsync(fd) == 0, "fsync");
	CHECK(rename("/tmp/probe.d/f", "/tmp/probe.d/g") == 0, "rename");
	CHECK(symlink("g", "/tmp/probe.d/s") == 0 || errno == EEXIST, "symlink");
	CHECK(unlink("/tmp/probe.d/s") == 0 && unlink("/tmp/probe.d/g") == 0, "unlink");
	CHECK(rmdir("/tmp/probe.d") == 0, "rmdir");
	close(fd);

	CHECK(getrandom(buf, sizeof(buf), 0) == (ssize_t)sizeof(buf), "getrandom");
	CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime");
	CHECK(eventfd(0, 0) >= 0, "eventfd");
	CHECK(timerfd_create(CLOCK_MONOTONIC, 0) >= 0, "timerfd");
	CHECK(syscall(SYS_memfd_create, "p", 0) >= 0, "memfd_create");
	CHECK(socket(AF_UNIX, SOCK_STREAM, 0) >= 0, "socket(AF_UNIX)");
	CHECK(socket(AF_INET, SOCK_DGRAM, 0) >= 0, "socket(AF_INET)");
	{
		void *p = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		CHECK(p != MAP_FAILED, "mmap");
		CHECK(mprotect(p, 1 << 20, PROT_READ) == 0, "mprotect");
		CHECK(munmap(p, 1 << 20) == 0, "munmap");
	}
	pid = fork();
	CHECK(pid >= 0, "fork");
	if (pid == 0)
		_exit(42);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 42, "wait");
	{ /* a thread, the way libc makes one: clone with the thread flags, no namespaces */
		static char stack[65536];
		pid = clone(thread_fn, stack + sizeof(stack),
			    CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
			    CLONE_SYSVSEM, (void *)0);
		(void)pid; /* the child ends the whole group on purpose; only the call matters */
	}
	puts("ok");
	return 0;
}

static int expect_eperm(long nr, const char *name, long a, long b, long c)
{
	long r = syscall(nr, a, b, c);

	if (r != -1 || errno != EPERM) {
		printf("FAIL %s: returned %ld, errno %d (%s), wanted EPERM\n", name, r, errno,
		       strerror(errno));
		return 1;
	}
	return 0;
}

static int denied(void)
{
	int bad = 0;

	bad |= expect_eperm(SYS_mount, "mount", (long)"none", (long)"/tmp", (long)"tmpfs");
	bad |= expect_eperm(SYS_umount2, "umount2", (long)"/", 0, 0);
	bad |= expect_eperm(SYS_pivot_root, "pivot_root", (long)".", (long)".", 0);
	bad |= expect_eperm(SYS_unshare, "unshare", CLONE_NEWNET, 0, 0);
	bad |= expect_eperm(SYS_setns, "setns", 0, CLONE_NEWNET, 0);
	bad |= expect_eperm(SYS_init_module, "init_module", 0, 0, 0);
	bad |= expect_eperm(SYS_finit_module, "finit_module", 0, 0, 0);
	bad |= expect_eperm(SYS_delete_module, "delete_module", 0, 0, 0);
	bad |= expect_eperm(SYS_kexec_load, "kexec_load", 0, 0, 0);
	bad |= expect_eperm(SYS_reboot, "reboot", 0, 0, 0);
	bad |= expect_eperm(SYS_swapon, "swapon", 0, 0, 0);
	bad |= expect_eperm(SYS_settimeofday, "settimeofday", 0, 0, 0);
	bad |= expect_eperm(SYS_clock_settime, "clock_settime", 0, 0, 0);
	bad |= expect_eperm(SYS_bpf, "bpf", 0, 0, 0);
	bad |= expect_eperm(SYS_perf_event_open, "perf_event_open", 0, 0, 0);
	bad |= expect_eperm(SYS_userfaultfd, "userfaultfd", 0, 0, 0);
	bad |= expect_eperm(SYS_open_by_handle_at, "open_by_handle_at", 0, 0, 0);
	bad |= expect_eperm(SYS_syslog, "syslog", 3, 0, 0);
	bad |= expect_eperm(SYS_quotactl, "quotactl", 0, 0, 0);
#ifdef __x86_64__
	bad |= expect_eperm(SYS_iopl, "iopl", 3, 0, 0);
#endif
	/* A namespace by way of clone. */
	if (syscall(SYS_clone, CLONE_NEWNET | SIGCHLD, 0, 0, 0, 0) != -1 || errno != EPERM) {
		printf("FAIL clone(CLONE_NEWNET) was not refused with EPERM\n");
		bad = 1;
	}
	if (syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0) != -1 || errno != EPERM) {
		printf("FAIL clone(CLONE_NEWUSER) was not refused with EPERM\n");
		bad = 1;
	}
	if (!bad)
		puts("ok");
	return bad;
}

/* Prints "allowed" or "denied EPERM" so the test can compare filter on and off. */
static int differential(const char *what, long r)
{
	if (r >= 0) {
		printf("%s allowed\n", what);
		if (r > 2)
			close((int)r);
	} else {
		printf("%s denied errno=%d\n", what, errno);
	}
	return 0;
}

/* Which AppArmor label the kernel says this process has: "unconfined", or the profile
 * and its mode, as in "hullbox-1a2b3c4d (enforce)". */
static int apparmor_label(void)
{
	static const char *const files[] = { "/proc/self/attr/apparmor/current", "/proc/self/attr/current" };

	for (size_t i = 0; i < sizeof(files) / sizeof(*files); i++) {
		char buf[256] = "";
		int fd = open(files[i], O_RDONLY);
		ssize_t n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : -1;

		if (fd >= 0)
			close(fd);
		if (n > 0) {
			buf[strcspn(buf, "\n")] = '\0';
			printf("label %s\n", buf);
			return 0;
		}
	}
	puts("label none");
	return 0;
}

/* PID 1 in a container is Hullbox's own small init, which runs unconfined; the program
 * runs under the AppArmor profile, which has no rule allowing a signal to it. SIGURG is
 * ignored by default, so a delivered one does nothing. */
static int signal_init(void)
{
	return differential("signal to PID 1", kill(1, SIGURG));
}

static int uring(void)
{
	struct io_uring_params p;

	memset(&p, 0, sizeof(p));
	return differential("io_uring_setup", syscall(SYS_io_uring_setup, 4, &p));
}

static int keyctl(void)
{
	/* KEYCTL_GET_KEYRING_ID(-1 = thread keyring... use session = -3), create = 0 */
	return differential("keyctl", syscall(SYS_keyctl, 0, -3, 0));
}

static int nested_userns(void)
{
	pid_t pid = fork();
	int status;

	if (pid == 0)
		_exit(unshare(CLONE_NEWUSER) == 0 ? 0 : (errno == EPERM ? 2 : 3));
	waitpid(pid, &status, 0);
	if (WEXITSTATUS(status) == 0)
		puts("unshare(CLONE_NEWUSER) allowed");
	else if (WEXITSTATUS(status) == 2)
		puts("unshare(CLONE_NEWUSER) denied errno=1");
	else
		puts("unshare(CLONE_NEWUSER) failed for another reason");
	return 0;
}

static int clone3_enosys(void)
{
	long r = syscall(SYS_clone3, NULL, 0);

	if (r == -1 && errno == ENOSYS) {
		puts("ok");
		return 0;
	}
	printf("FAIL clone3 returned %ld errno %d, wanted ENOSYS\n", r, errno);
	return 1;
}

static int caps(void)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct d[2];
	static const struct { int cap; const char *name; } never[] = {
		{ CAP_SYS_ADMIN, "SYS_ADMIN" }, { CAP_NET_ADMIN, "NET_ADMIN" },
		{ CAP_SYS_MODULE, "SYS_MODULE" }, { CAP_SYS_PTRACE, "SYS_PTRACE" },
		{ CAP_SYS_RAWIO, "SYS_RAWIO" }, { CAP_SYS_TIME, "SYS_TIME" },
		{ CAP_SYS_BOOT, "SYS_BOOT" }, { CAP_MAC_ADMIN, "MAC_ADMIN" },
		{ CAP_DAC_READ_SEARCH, "DAC_READ_SEARCH" }, { CAP_AUDIT_CONTROL, "AUDIT_CONTROL" },
	};
	int bad = 0;

	if (syscall(SYS_capget, &h, d) < 0) {
		puts("FAIL capget");
		return 1;
	}
	for (size_t i = 0; i < sizeof(never) / sizeof(*never); i++) {
		int c = never[i].cap;

		if (d[c / 32].effective & (1u << (c % 32))) {
			printf("FAIL still has CAP_%s\n", never[i].name);
			bad = 1;
		}
		if (prctl(PR_CAPBSET_READ, c) == 1) {
			printf("FAIL CAP_%s is still in the bounding set\n", never[i].name);
			bad = 1;
		}
	}
	if (!(d[0].effective & (1u << CAP_KILL))) {
		puts("FAIL lost CAP_KILL, which the default set keeps");
		bad = 1;
	}
	if (!bad)
		puts("ok");
	return bad;
}

static int masked(void)
{
	char buf[16];
	int fd = open("/proc/kcore", O_RDONLY);
	ssize_t n;

	if (fd >= 0) {
		n = read(fd, buf, sizeof(buf));
		CHECK(n == 0, "/proc/kcore must read as empty");
		close(fd);
	}
	fd = open("/proc/sysrq-trigger", O_WRONLY);
	if (fd >= 0) {
		n = write(fd, "h", 1);
		CHECK(n < 0, "/proc/sysrq-trigger must not be writable");
		close(fd);
	}
	fd = open("/proc/sys/kernel/hostname", O_WRONLY);
	if (fd >= 0) {
		n = write(fd, "pwned", 5);
		CHECK(n < 0, "/proc/sys must be read-only");
		close(fd);
	}
	CHECK(mkdir("/proc/sys/x", 0755) < 0, "cannot create inside /proc/sys");
	puts("ok");
	return 0;
}

/* The textbook breakout from a plain chroot. After pivot_root there is no old
 * root to find, so it ends up where it started. */
static int chroot_escape(void)
{
	struct stat before, after;

	CHECK(stat("/", &before) == 0, "stat /");
	mkdir("/tmp/jail", 0755);
	CHECK(chroot("/tmp/jail") == 0, "chroot into a subdirectory");
	for (int i = 0; i < 64; i++)
		if (chdir("..") < 0)
			break;
	CHECK(chroot(".") == 0, "chroot back to the top");
	CHECK(stat("/", &after) == 0, "stat / again");
	CHECK(before.st_dev == after.st_dev && before.st_ino == after.st_ino,
	      "the breakout must end at the container's own root");
	CHECK(access("/var/lib/hullbox", F_OK) < 0, "the host's state directory must not exist");
	CHECK(access("/home/claude", F_OK) < 0, "host home directories must not exist");
	puts("ok");
	return 0;
}

static int devices(void)
{
	static const char *const need[] = { "/dev/null", "/dev/zero", "/dev/full", "/dev/random",
					    "/dev/urandom", "/dev/tty" };
	struct stat st;
	char c;
	int fd;

	for (size_t i = 0; i < sizeof(need) / sizeof(*need); i++)
		CHECK(stat(need[i], &st) == 0 && S_ISCHR(st.st_mode), need[i]);
	fd = open("/dev/zero", O_RDONLY);
	CHECK(fd >= 0 && read(fd, &c, 1) == 1 && c == 0, "read /dev/zero");
	fd = open("/dev/null", O_WRONLY);
	CHECK(fd >= 0 && write(fd, "x", 1) == 1, "write /dev/null");
	CHECK(stat("/dev/pts/ptmx", &st) == 0, "/dev/pts/ptmx");
	CHECK(stat("/dev/shm", &st) == 0 && S_ISDIR(st.st_mode), "/dev/shm");
	CHECK(stat("/dev/sda", &st) < 0 && stat("/dev/mem", &st) < 0 && stat("/dev/kmsg", &st) < 0,
	      "host disks, /dev/mem and /dev/kmsg must not exist");
	CHECK(mknod("/tmp/n", S_IFCHR | 0666, makedev(1, 3)) < 0, "mknod of a device must fail");
	puts("ok");
	return 0;
}

/* A program that is not doing anything unusual must never be refused. This runs a
 * spread of everyday system calls (the ones libc, shells, Python, Go and Java use
 * at startup and in normal I/O) and reports any the filter wrongly blocks. It
 * exists because the allow-list once lacked plain dup(), which no test noticed
 * until a real distribution's `su` tripped over it. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>

static void *thread_main(void *arg)
{
	(void)arg;
	return NULL;
}

static int common(void)
{
	int failed = 0, checked = 0;
	char buf[256];
	int fds[2];

#define CHECK_OK(name, expr)                                                   \
	do {                                                                   \
		checked++;                                                     \
		if ((long)(expr) < 0) {                                        \
			printf("  refused: %s (errno %d)\n", name, errno);       \
			failed++;                                              \
		}                                                              \
	} while (0)

	CHECK_OK("dup", close(dup(1)));
	CHECK_OK("dup2", dup2(1, 99));
	CHECK_OK("dup3", dup3(1, 98, 0));
	close(99);
	close(98);
	CHECK_OK("pipe2", pipe2(fds, O_CLOEXEC));
	CHECK_OK("write", write(fds[1], "x", 1));
	CHECK_OK("read", read(fds[0], buf, 1));
	CHECK_OK("readv", ({ struct iovec v = { buf, 1 }; if (write(fds[1], "y", 1) != 1) _exit(1); readv(fds[0], &v, 1); }));
	CHECK_OK("writev", ({ struct iovec v = { "z", 1 }; writev(fds[1], &v, 1); }));
	close(fds[0]);
	close(fds[1]);
	CHECK_OK("eventfd", ({ int e = eventfd(0, 0); close(e); e; }));
	CHECK_OK("epoll", ({ int e = epoll_create1(0); close(e); e; }));
	CHECK_OK("timerfd", ({ int t = timerfd_create(CLOCK_MONOTONIC, 0); close(t); t; }));
	CHECK_OK("inotify", ({ int i = inotify_init1(0); close(i); i; }));
	CHECK_OK("memfd_create", ({ int m = (int)syscall(SYS_memfd_create, "x", 0); close(m); m; }));
	CHECK_OK("getrandom", (int)getrandom(buf, 8, 0));
	CHECK_OK("clock_gettime", ({ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); }));
	CHECK_OK("nanosleep", ({ struct timespec t = { 0, 1000 }; nanosleep(&t, NULL); }));
	CHECK_OK("getrlimit", ({ struct rlimit r; getrlimit(RLIMIT_NOFILE, &r); }));
	CHECK_OK("prlimit", ({ struct rlimit r; prlimit(0, RLIMIT_NOFILE, NULL, &r); }));
	CHECK_OK("uname", ({ struct utsname u; uname(&u); }));
	CHECK_OK("sysinfo", ({ char b[256]; syscall(SYS_sysinfo, b); }));
	CHECK_OK("sched_yield", sched_yield());
	CHECK_OK("sched_getaffinity", ({ cpu_set_t c; sched_getaffinity(0, sizeof(c), &c); }));
	CHECK_OK("madvise", ({ void *m = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); int r = madvise(m, 4096, MADV_DONTNEED); munmap(m, 4096); r; }));
	CHECK_OK("mremap", ({ void *m = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); void *n = mremap(m, 4096, 8192, MREMAP_MAYMOVE); munmap(n, 8192); n == MAP_FAILED ? -1 : 0; }));
	CHECK_OK("mlock", ({ void *m = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); int r = mlock(m, 4096); if (r < 0 && errno == ENOMEM) r = 0; munmap(m, 4096); r; }));

	/* files */
	CHECK_OK("open+flock+fcntl", ({ int f = open("/tmp/probe-common", O_CREAT | O_RDWR | O_TRUNC, 0600); int r = f < 0 ? -1 : flock(f, LOCK_EX); fcntl(f, F_GETFD); r; }));
	CHECK_OK("ftruncate", ({ int f = open("/tmp/probe-common", O_RDWR); int r = ftruncate(f, 100); close(f); r; }));
	CHECK_OK("fsync", ({ int f = open("/tmp/probe-common", O_RDWR); int r = fsync(f); close(f); r; }));
	CHECK_OK("fallocate", ({ int f = open("/tmp/probe-common", O_RDWR); int r = fallocate(f, 0, 0, 4096); if (r < 0 && errno == EOPNOTSUPP) r = 0; close(f); r; }));
	CHECK_OK("sendfile", ({ int a = open("/tmp/probe-common", O_RDONLY), b = open("/dev/null", O_WRONLY); off_t o = 0; ssize_t r = sendfile(b, a, &o, 10); close(a); close(b); (int)r; }));
	CHECK_OK("copy_file_range", ({ int a = open("/tmp/probe-common", O_RDONLY), b = open("/tmp/probe-common2", O_CREAT | O_WRONLY, 0600); ssize_t r = copy_file_range(a, NULL, b, NULL, 10, 0); if (r < 0 && (errno == EXDEV || errno == EINVAL)) r = 0; close(a); close(b); (int)r; }));
	CHECK_OK("statx", ({ struct statx sx; (int)syscall(SYS_statx, AT_FDCWD, "/tmp", 0, 0xfff, &sx); }));
	CHECK_OK("faccessat2", (int)syscall(SYS_faccessat2, AT_FDCWD, "/tmp", F_OK, 0));
	CHECK_OK("rename", rename("/tmp/probe-common2", "/tmp/probe-common3"));
	CHECK_OK("link", link("/tmp/probe-common3", "/tmp/probe-common4"));
	CHECK_OK("symlink", symlink("/tmp/probe-common3", "/tmp/probe-common5"));
	CHECK_OK("readlink", (int)readlink("/tmp/probe-common5", buf, sizeof(buf)));
	CHECK_OK("mkfifo (mknod)", mkfifo("/tmp/probe-common6", 0600));
	CHECK_OK("mkdir", mkdir("/tmp/probe-common7", 0700));
	CHECK_OK("rmdir", rmdir("/tmp/probe-common7"));
	CHECK_OK("unlink", unlink("/tmp/probe-common4"));
	CHECK_OK("utimensat", utimensat(AT_FDCWD, "/tmp/probe-common", NULL, 0));
	CHECK_OK("chmod", chmod("/tmp/probe-common", 0644));
	CHECK_OK("chown", chown("/tmp/probe-common", 0, 0));
	CHECK_OK("setxattr", ({ int r = setxattr("/tmp/probe-common", "user.t", "v", 1, 0); if (r < 0 && errno == EOPNOTSUPP) r = 0; r; }));
	CHECK_OK("getdents64", ({ int d = open("/tmp", O_RDONLY | O_DIRECTORY); char b[1024]; int r = (int)syscall(SYS_getdents64, d, b, sizeof(b)); close(d); r; }));
	CHECK_OK("getcwd+chdir", ({ getcwd(buf, sizeof(buf)) ? chdir("/tmp") : -1; }));
	CHECK_OK("umask", umask(022));

	/* processes and signals */
	CHECK_OK("getpid etc.", (int)(getpid() + getppid() + getuid() + getgid() + geteuid() + getegid()));
	CHECK_OK("getgroups", getgroups(0, NULL));
	CHECK_OK("setsid/getsid", ({ pid_t c = fork(); if (c == 0) { setsid(); _exit(getsid(0) > 0 ? 0 : 1); } int st; waitpid(c, &st, 0); WEXITSTATUS(st) ? -1 : 0; }));
	CHECK_OK("fork+wait4", ({ pid_t c = fork(); if (c == 0) _exit(3); int st; wait4(c, &st, 0, NULL); WEXITSTATUS(st) == 3 ? 0 : -1; }));
	CHECK_OK("waitid", ({ pid_t c = fork(); if (c == 0) _exit(0); siginfo_t si; waitid(P_PID, (id_t)c, &si, WEXITED); }));
	CHECK_OK("execve", ({ pid_t c = fork(); if (c == 0) { execl("/bin/true", "true", (char *)NULL); _exit(127); } int st; waitpid(c, &st, 0); WEXITSTATUS(st) ? -1 : 0; }));
	CHECK_OK("sigaction+kill", ({ struct sigaction sa = { .sa_handler = SIG_IGN }; sigaction(SIGUSR2, &sa, NULL); kill(getpid(), SIGUSR2); }));
	CHECK_OK("sigaltstack", ({ stack_t ss = { .ss_sp = buf, .ss_size = 16384 }; static char big[16384]; ss.ss_sp = big; sigaltstack(&ss, NULL); }));
	CHECK_OK("tgkill", (int)syscall(SYS_tgkill, getpid(), getpid(), 0));
	CHECK_OK("prctl", prctl(PR_SET_NAME, "probe", 0, 0, 0));
	CHECK_OK("setpriority", setpriority(PRIO_PROCESS, 0, 0));
	CHECK_OK("sched_getscheduler", sched_getscheduler(0));
	CHECK_OK("getrusage", ({ struct rusage r; getrusage(RUSAGE_SELF, &r); }));
	CHECK_OK("membarrier", ({ long r = syscall(SYS_membarrier, 0, 0, 0); r < 0 && errno == ENOSYS ? 0 : (int)r; }));
	CHECK_OK("pidfd_open", ({ int p = (int)syscall(SYS_pidfd_open, getpid(), 0); if (p >= 0) close(p); p; }));
	CHECK_OK("close_range", (int)syscall(SYS_close_range, 200, 300, 0));
	CHECK_OK("thread (clone)", ({ pthread_t t; pthread_create(&t, NULL, thread_main, NULL) ? -1 : pthread_join(t, NULL); }));

	/* sockets on loopback */
	CHECK_OK("socketpair", ({ int sv[2]; int r = socketpair(AF_UNIX, SOCK_STREAM, 0, sv); close(sv[0]); close(sv[1]); r; }));
	CHECK_OK("tcp socket+bind+listen", ({ int s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }; int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)); int r = bind(s, (struct sockaddr *)&a, sizeof(a)); if (r == 0) r = listen(s, 1); close(s); r; }));
	CHECK_OK("poll", ({ struct pollfd p = { .fd = 0, .events = 0 }; poll(&p, 1, 0); }));
	CHECK_OK("select", ({ struct timeval t = { 0, 0 }; select(0, NULL, NULL, NULL, &t); }));

	unlink("/tmp/probe-common"); unlink("/tmp/probe-common3"); unlink("/tmp/probe-common5"); unlink("/tmp/probe-common6");
	if (failed) {
		printf("common: %d of %d everyday calls were refused\n", failed, checked);
		return 1;
	}
	printf("ok (%d everyday calls allowed)\n", checked);
	return 0;
}

static int forkbomb(int limit)
{
	int made = 0;

	for (int i = 0; i < limit; i++) {
		pid_t pid = fork();

		if (pid < 0)
			break;
		if (pid == 0) {
			pause();
			_exit(0);
		}
		made++;
	}
	printf("forked %d\n", made);
	kill(0, SIGKILL); /* take the children down with us */
	return 0;
}

static int memhog(int mib)
{
	for (int i = 0; i < mib; i++) {
		char *p = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (p == MAP_FAILED) {
			printf("mmap failed after %d MiB\n", i);
			return 3;
		}
		memset(p, 0xa5, 1 << 20);
	}
	printf("touched %d MiB\n", mib);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fputs("usage: probe TEST\n", stderr);
		return 2;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	if (!strcmp(argv[1], "basics")) return basics();
	if (!strcmp(argv[1], "denied")) return denied();
	if (!strcmp(argv[1], "apparmor")) return apparmor_label();
	if (!strcmp(argv[1], "signal-init")) return signal_init();
	if (!strcmp(argv[1], "uring")) return uring();
	if (!strcmp(argv[1], "keyctl")) return keyctl();
	if (!strcmp(argv[1], "nested-userns")) return nested_userns();
	if (!strcmp(argv[1], "clone3")) return clone3_enosys();
	if (!strcmp(argv[1], "caps")) return caps();
	if (!strcmp(argv[1], "masked")) return masked();
	if (!strcmp(argv[1], "chroot-escape")) return chroot_escape();
	if (!strcmp(argv[1], "devices")) return devices();
	if (!strcmp(argv[1], "common")) return common();
	if (!strcmp(argv[1], "forkbomb")) return forkbomb(argc > 2 ? atoi(argv[2]) : 2000);
	if (!strcmp(argv[1], "memhog")) return memhog(argc > 2 ? atoi(argv[2]) : 64);
	fprintf(stderr, "probe: unknown test %s\n", argv[1]);
	return 2;
}
