/*
 * AppArmor: a second wall behind the user namespace, the dropped capabilities and the
 * seccomp filter.
 *
 * The profile (src/apparmor-profile.txt) is loaded into the kernel once with
 * `apparmor_parser`, under a name that includes a hash of its text, so an edited
 * profile never mixes with an older copy. Each container's program is then started
 * *into* that profile: just before the final exec the child writes "exec <profile>"
 * to /proc/self/attr/apparmor/exec, and the kernel confines the program the moment it
 * is replaced. Everything before that (the mounts, the id maps) runs unconfined, as it
 * must, and nothing the container runs ever does.
 *
 * It only exists where the kernel has AppArmor (Ubuntu does; many distributions do not).
 * With `--apparmor auto`, the default, a host without it just runs without this wall;
 * `--apparmor on` makes that an error.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static const char profile_text[] =
#include "apparmor-profile.inc"
;

bool apparmor_enabled(void)
{
	char *v = read_file("/sys/module/apparmor/parameters/enabled");
	bool on = v && v[0] == 'Y';

	free(v);
	return on;
}

/* 8 hex digits of FNV-1a over the profile text. */
static void profile_name(char out[APPARMOR_NAME_LEN])
{
	uint32_t h = 2166136261u;

	for (const char *p = profile_text; *p; p++)
		h = (h ^ (unsigned char)*p) * 16777619u;
	snprintf(out, APPARMOR_NAME_LEN, "hullbox-%08x", h);
}

static bool is_loaded(const char *name)
{
	char *list = read_file("/sys/kernel/security/apparmor/profiles"), *save = NULL, *line;
	size_t n = strlen(name);
	bool found = false;

	if (!list)
		return false;
	for (line = strtok_r(list, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
		if (!strncmp(line, name, n) && !strcmp(line + n, " (enforce)"))
			found = true;
	free(list);
	return found;
}

/* Loads the profile if it is not loaded yet. Returns 0 and fills `name`; 1 if this kernel
 * has no AppArmor (nothing to report); -1 with `err` filled if it should work but does
 * not. Called by the monitor, as root, before the container starts. */
int apparmor_prepare(char name[APPARMOR_NAME_LEN], char *err, size_t errlen)
{
	const char *parser = find_tool("apparmor_parser");
	char *dir, *file, *lockpath, *text, *at;
	char *argv[] = { "apparmor_parser", "-r", NULL, NULL };
	size_t tl = strlen(profile_text), nl;
	int lock, rc = -1;

	name[0] = '\0';
	if (!apparmor_enabled()) {
		snprintf(err, errlen, "AppArmor is not enabled in this kernel");
		return 1;
	}
	profile_name(name);
	if (is_loaded(name))
		return 0;
	if (!parser) {
		snprintf(err, errlen, "apparmor_parser is not installed (try: sudo apt install apparmor)");
		return -1;
	}

	/* Fill in the profile's name: each "@NAME@" is 6 bytes and becomes at most 31. */
	nl = strlen(name);
	text = xmalloc(tl * 6 + 1);
	{
		char *out = text;
		const char *p = profile_text;

		while ((at = strstr(p, "@NAME@"))) {
			memcpy(out, p, (size_t)(at - p));
			out += at - p;
			memcpy(out, name, nl);
			out += nl;
			p = at + 6;
		}
		strcpy(out, p);
	}

	dir = xasprintf("%s/apparmor", state_root());
	file = xasprintf("%s/%s", dir, name);
	lockpath = xasprintf("%s/apparmor.lock", state_root());
	lock = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (lock >= 0)
		flock(lock, LOCK_EX); /* two containers starting at once load it once */
	if (is_loaded(name)) {
		rc = 0;
	} else if (mkdir_p(dir, 0755) < 0 || write_file_atomic(file, text, 0600) < 0) {
		snprintf(err, errlen, "cannot write the profile to %s: %s", dir, strerror(errno));
	} else {
		argv[2] = file;
		if (run_tool(parser, argv, NULL, true) != 0)
			snprintf(err, errlen, "apparmor_parser could not load the profile: %.150s",
				 tool_error[0] ? tool_error : "no message");
		else if (!is_loaded(name))
			snprintf(err, errlen, "the profile was accepted but is not listed as loaded");
		else
			rc = 0;
	}
	if (lock >= 0)
		close(lock);
	free(text);
	free(dir);
	free(file);
	free(lockpath);
	return rc;
}

/* In the container's own process, shortly before its program is executed. */
int apparmor_onexec(const char *name)
{
	static const char *const files[] = { "/proc/self/attr/apparmor/exec", "/proc/self/attr/exec" };
	char *cmd = xasprintf("exec %s", name);
	int saved = ENOENT, rc = -1;

	for (size_t i = 0; i < sizeof(files) / sizeof(*files) && rc < 0; i++) {
		int fd = open(files[i], O_WRONLY | O_CLOEXEC);

		if (fd < 0) {
			saved = errno;
			continue;
		}
		if (write(fd, cmd, strlen(cmd)) == (ssize_t)strlen(cmd))
			rc = 0;
		else
			saved = errno;
		close(fd);
	}
	free(cmd);
	errno = saved;
	return rc;
}
