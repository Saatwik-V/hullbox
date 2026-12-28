/*
 * `hullbox doctor`: checks whether this machine can run containers, and says
 * what to fix when it cannot. Nothing here changes the system, except that the
 * network check briefly creates and removes one throwaway bridge.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static int fails, warns;

static void report(const char *level, const char *what, const char *detail)
{
	printf("  [%s] %-34s %s\n", level, what, detail ? detail : "");
	if (!strcmp(level, "FAIL"))
		fails++;
	else if (!strcmp(level, "WARN"))
		warns++;
}

static bool grep_file(const char *path, const char *needle)
{
	char *t = read_file(path);
	bool found = t && strstr(t, needle);

	free(t);
	return found;
}

static bool userns_works(void)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		return false;
	if (pid == 0)
		_exit(unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET) == 0 ? 0 : 1);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int cmd_doctor(int argc, char **argv)
{
	struct utsname u;
	char why[200], detail[200];
	int major = 0, minor = 0;

	(void)argc;
	(void)argv;
	puts("hullbox doctor\n");

	uname(&u);
	sscanf(u.release, "%d.%d", &major, &minor);
	snprintf(detail, sizeof(detail), "%s on %s", u.release, u.machine);
	if (major > 5 || (major == 5 && minor >= 14))
		report("ok", "kernel", detail);
	else if (major == 5 && minor >= 7)
		report("WARN", "kernel", "older than 5.14: stop falls back to signalling each process");
	else
		report("FAIL", "kernel", "needs 5.7 or newer (clone3 into a cgroup)");
	if (strcmp(u.machine, "x86_64") && strcmp(u.machine, "aarch64"))
		report("FAIL", "architecture", "only x86_64 and aarch64 are supported");

	if (geteuid() == 0)
		report("ok", "running as root", NULL);
	else
		report("FAIL", "running as root", "run with sudo");

	if (cg_available(why, sizeof(why)) == 0)
		report("ok", "cgroup v2 (cpu, memory, pids)", "resource limits available");
	else
		report("WARN", "cgroup v2", why);

	if (userns_works())
		report("ok", "user namespaces", NULL);
	else
		report("FAIL", "user namespaces", "kernel.unprivileged_userns / user.max_user_namespaces?");
	{
		char *v = read_file("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");

		if (v && atoi(v) == 1)
			report("ok", "AppArmor userns restriction", "on; Hullbox runs as root, so it is not affected");
		free(v);
	}

	if (grep_file("/proc/filesystems", "overlay"))
		report("ok", "overlayfs", NULL);
	else
		report("FAIL", "overlayfs", "try: sudo modprobe overlay");
	if (grep_file("/proc/filesystems", "devpts"))
		report("ok", "devpts", NULL);
	else
		report("FAIL", "devpts", NULL);

	{ /* overlay in a user namespace keeps its bookkeeping in user.* attributes */
		char *probe;
		int fd;

		state_init();
		probe = xasprintf("%s/.xattr-probe", state_root());
		fd = open(probe, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
		if (fd >= 0 && fsetxattr(fd, "user.hullbox", "1", 1, 0) == 0)
			report("ok", "user.* extended attributes", state_root());
		else
			report("FAIL", "user.* extended attributes",
			       "the file system under /var/lib/hullbox must support them (ext4, xfs, btrfs do)");
		if (fd >= 0)
			close(fd);
		unlink(probe);
		free(probe);
	}

	if (net_available(why, sizeof(why)) == 0) {
		const char *ip = find_tool("ip");
		char *add[] = { "ip", "link", "add", "hbdoctor0", "type", "bridge", NULL };
		char *del[] = { "ip", "link", "del", "hbdoctor0", NULL };

		if (geteuid() == 0 && run_tool(ip, add, NULL, true) == 0) {
			run_tool(ip, del, NULL, true);
			report("ok", "bridge networking", "ip, nft, nsenter, bridge module");
		} else if (geteuid() == 0) {
			report("WARN", "bridge networking", "cannot create a bridge; use --net none or --net host");
		} else {
			report("ok", "network tools installed", NULL);
		}
	} else {
		report("WARN", "bridge networking", why);
	}
	if (!apparmor_enabled())
		report("WARN", "AppArmor", "not enabled in this kernel: containers run without that second wall");
	else if (!find_tool("apparmor_parser"))
		report("WARN", "AppArmor", "apparmor_parser missing (sudo apt install apparmor): no profile can be loaded");
	else
		report("ok", "AppArmor", "enabled; containers are confined by a profile");
	if (find_tool("tar") && find_tool("cp"))
		report("ok", "tar and cp (for import and commit)", NULL);
	else
		report("FAIL", "tar and cp", "install tar and coreutils");

	{ /* the ids containers use on the host must not belong to real users */
		bool clash = false;
		FILE *f = fopen("/etc/passwd", "re");
		char *line = NULL;
		size_t cap = 0;

		/* Read the file directly: getpwent() would stop a static build from working. */
		while (f && getline(&line, &cap, f) > 0) {
			char *id = strchr(line, ':'); /* name:x:uid:... */

			id = id ? strchr(id + 1, ':') : NULL;
			if (id) {
				unsigned long uid = strtoul(id + 1, NULL, 10);

				if (uid >= USERNS_BASE && uid < USERNS_BASE + USERNS_COUNT)
					clash = true;
			}
		}
		free(line);
		if (f)
			fclose(f);
		snprintf(detail, sizeof(detail), "uids %u-%u", USERNS_BASE, USERNS_BASE + USERNS_COUNT - 1);
		if (clash)
			report("WARN", "container uid range free", "a real user has an id in this range");
		else
			report("ok", "container uid range free", detail);
	}
	{ /* a firewall that drops forwarded traffic blocks container networking */
		const char *nft = find_tool("nft");

		if (nft && geteuid() == 0 && grep_file("/etc/ufw/ufw.conf", "ENABLED=yes"))
			report("WARN", "ufw", "enabled: allow routed traffic with: sudo ufw route allow in on hullbox0");
	}

	printf("\n%s\n", fails ? "Not ready: fix the FAIL lines above."
			      : warns ? "Ready, with warnings."
				      : "Ready.");
	return fails ? 1 : 0;
}
