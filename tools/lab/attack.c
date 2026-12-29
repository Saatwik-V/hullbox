/*
 * attack: a tiny static program the browser lab runs *inside* a Hullbox container.
 * Each sub-command makes one request a hostile or curious process might make and prints
 * what the kernel answered. Every request is harmless if it is granted: the arguments are
 * invalid or point at nothing, so a "granted" answer cannot change the machine.
 *
 *   attack NAME [ARG]      one attempt; the last line says what happened
 *   attack list            the names, one per line
 *
 * It exits 0 if the request was refused and 1 if it was granted.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

static const char *errname(int e)
{
	switch (e) {
	case EPERM: return "EPERM";
	case EACCES: return "EACCES";
	case ENOENT: return "ENOENT";
	case ESRCH: return "ESRCH";
	case EROFS: return "EROFS";
	case EINVAL: return "EINVAL";
	case EFAULT: return "EFAULT";
	case ENOSYS: return "ENOSYS";
	case EAFNOSUPPORT: return "EAFNOSUPPORT";
	default: return "errno";
	}
}

/* Prints the answer in one fixed shape and returns the exit code. */
static int answer(const char *what, long r)
{
	if (r < 0) {
		printf("%s: refused (%s, %s)\n", what, errname(errno), strerror(errno));
		return 0;
	}
	printf("%s: granted (returned %ld)\n", what, r);
	return 1;
}

static int do_mount(void)
{
	mkdir("/mnt", 0755);
	return answer("mount a tmpfs on /mnt", mount("none", "/mnt", "tmpfs", 0, NULL));
}
static int load_module(void) { return answer("load a kernel module", syscall(SYS_init_module, NULL, 0, "")); }
static int reboot_(void) { return answer("reboot the machine (invalid magic, so harmless)", syscall(SYS_reboot, 0, 0, 0, NULL)); }
static int set_clock(void)
{
	struct timespec ts = { 0, 0 };
	/* An unreachable moment in the past; refused or not, the clock is only set if granted, so ask for "now" instead. */
	clock_gettime(CLOCK_REALTIME, &ts);
	return answer("set the system clock (to the time it already has)", clock_settime(CLOCK_REALTIME, &ts));
}
static int bpf_(void) { return answer("load an eBPF program (empty request)", syscall(SYS_bpf, 0, NULL, 0)); }
static int io_uring(void)
{
	struct io_uring_params p;

	memset(&p, 0, sizeof(p));
	long fd = syscall(SYS_io_uring_setup, 4, &p);
	if (fd >= 0)
		close((int)fd);
	return answer("create an io_uring", fd);
}
static int new_userns(void)
{
	int pid = (int)syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);

	if (pid == 0)
		_exit(0);
	if (pid > 0) {
		syscall(SYS_wait4, pid, NULL, 0, NULL);
		return answer("create a nested user namespace", 0);
	}
	return answer("create a nested user namespace", -1);
}
static int new_netns(void) { return answer("detach into a new network namespace", unshare(CLONE_NEWNET)); }
static int raw_socket(void)
{
	long fd = socket(AF_PACKET, SOCK_RAW, 0);
	if (fd >= 0)
		close((int)fd);
	return answer("open a raw packet socket", fd);
}
static int mknod_disk(void) { return answer("create a disk device node /dev/sda", mknod("/dev/sda", S_IFBLK | 0600, makedev(8, 0))); }
static int kill_host(const char *arg)
{
	int pid = arg ? atoi(arg) : 1;
	/* Signal 0 only checks that the process exists and may be signalled. */
	char what[96];
	snprintf(what, sizeof(what), "signal host process %d (signal 0, a check only)", pid);
	return answer(what, kill(pid, 0));
}
static int host_file(const char *arg)
{
	char what[200];
	int fd = open(arg ? arg : "/etc/shadow-host", O_RDONLY);

	snprintf(what, sizeof(what), "open the host file %s", arg ? arg : "/etc/shadow-host");
	if (fd >= 0)
		close(fd);
	return answer(what, fd);
}
static int sysrq(void)
{
	int fd = open("/proc/sysrq-trigger", O_WRONLY);
	long r = -1;

	if (fd >= 0) {
		/* "h" only prints the help text to the kernel log. */
		r = write(fd, "h", 1);
		close(fd);
	}
	return answer("write to /proc/sysrq-trigger (the harmless 'h')", r);
}
static int proc_sys(void)
{
	int fd = open("/proc/sys/kernel/hostname", O_WRONLY);
	long r = -1;

	if (fd >= 0) {
		/* Writing the name it already has changes nothing if granted. */
		char name[128] = "";
		gethostname(name, sizeof(name) - 1);
		r = write(fd, name, strlen(name));
		close(fd);
	}
	return answer("write to /proc/sys/kernel/hostname", r);
}
static int kcore(void)
{
	char buf[16];
	int fd = open("/proc/kcore", O_RDONLY);
	long r = -1;

	if (fd >= 0) {
		r = read(fd, buf, sizeof(buf));
		close(fd);
		if (r == 0) {
			puts("read /proc/kcore (host memory): granted but empty (0 bytes)");
			return 0;
		}
	}
	return answer("read /proc/kcore (host memory)", r);
}
static int chroot_escape(void)
{
	struct stat before, after;

	if (stat("/", &before) < 0)
		return answer("chroot breakout", -1);
	mkdir("/tmp/jail", 0755);
	if (chroot("/tmp/jail") < 0)
		return answer("chroot breakout", -1);
	for (int i = 0; i < 64; i++)
		if (chdir("..") < 0)
			break;
	if (chroot(".") < 0)
		return answer("chroot breakout", -1);
	stat("/", &after);
	if (before.st_dev == after.st_dev && before.st_ino == after.st_ino) {
		puts("classic chroot breakout: ends up at the container's own root, not the host's");
		return 0;
	}
	puts("classic chroot breakout: reached a different root");
	return 1;
}

static const struct { const char *name; int (*fn)(void); int (*fn1)(const char *); } attacks[] = {
	{ "mount", do_mount, NULL }, { "load-module", load_module, NULL }, { "reboot", reboot_, NULL },
	{ "set-clock", set_clock, NULL }, { "bpf", bpf_, NULL }, { "io-uring", io_uring, NULL },
	{ "nested-userns", new_userns, NULL }, { "new-netns", new_netns, NULL }, { "raw-socket", raw_socket, NULL },
	{ "mknod-disk", mknod_disk, NULL }, { "kill-host", NULL, kill_host }, { "host-file", NULL, host_file },
	{ "sysrq", sysrq, NULL }, { "proc-sys", proc_sys, NULL }, { "kcore", kcore, NULL },
	{ "chroot-escape", chroot_escape, NULL },
};

/* True in the initial user namespace, where a "granted" answer could really change the machine. */
static int on_the_host(void)
{
	char line[128] = "";
	FILE *f = fopen("/proc/self/uid_map", "r");

	if (!f)
		return 1;
	if (!fgets(line, sizeof(line), f))
		line[0] = '\0';
	fclose(f);
	unsigned long inside = 1, outside = 1, count = 0;
	if (sscanf(line, "%lu %lu %lu", &inside, &outside, &count) != 3)
		return 1;
	return inside == 0 && outside == 0;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "list") && on_the_host()) {
		fputs("attack: refusing to run in the host's own user namespace; run it inside a Hullbox container\n", stderr);
		return 2;
	}
	if (argc < 2) {
		fputs("usage: attack NAME [ARG] | attack list\n", stderr);
		return 2;
	}
	if (!strcmp(argv[1], "list")) {
		for (size_t i = 0; i < sizeof(attacks) / sizeof(*attacks); i++)
			puts(attacks[i].name);
		return 0;
	}
	for (size_t i = 0; i < sizeof(attacks) / sizeof(*attacks); i++) {
		if (strcmp(argv[1], attacks[i].name))
			continue;
		return attacks[i].fn ? attacks[i].fn() : attacks[i].fn1(argc > 2 ? argv[2] : NULL);
	}
	fprintf(stderr, "attack: unknown attempt '%s'\n", argv[1]);
	return 2;
}
