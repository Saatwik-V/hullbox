/*
 * On-disk state. Everything lives under /var/lib/hullbox:
 *
 *   images/<name>/image       one image: its layers and default command
 *   layers/<id>/              one read-only layer, a plain directory tree
 *   containers/<id>/meta      one container's record, written as key=value lines
 *   containers/<id>/upper     what the container changed (overlay upper layer)
 *   containers/<id>/log       its output
 *
 * There is no database and no daemon. A container's state is these files plus
 * the monitor process that owns it.
 */
#include "hullbox.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

char *container_dir(const char *id)
{
	return xasprintf("%s/containers/%s", state_root(), id);
}

char *image_dir(const char *name)
{
	return xasprintf("%s/images/%s", state_root(), name);
}

char *layer_dir(const char *layer_id)
{
	return xasprintf("%s/layers/%s", state_root(), layer_id);
}

void state_init(void)
{
	static const char *const sub[] = { "images", "layers", "containers" };
	const char *root = state_root();

	/* Traverse-only for others: the container's mapped root must be able to
	 * walk down to its layers, but must not be able to list this directory. */
	if (mkdir_p(root, 0711) < 0)
		die("cannot create %s: %s", root, strerror(errno));
	chmod(root, 0711);
	for (size_t i = 0; i < sizeof(sub) / sizeof(*sub); i++) {
		char *p = xasprintf("%s/%s", root, sub[i]);

		if (mkdir_p(p, i == 2 ? 0711 : 0755) < 0)
			die("cannot create %s: %s", p, strerror(errno));
		free(p);
	}
}

static const char *net_name(enum net_mode m)
{
	return m == NET_HOST ? "host" : m == NET_BRIDGE ? "bridge" : "none";
}

static enum net_mode net_from(const char *s)
{
	return !strcmp(s, "host") ? NET_HOST : !strcmp(s, "bridge") ? NET_BRIDGE : NET_NONE;
}

int meta_save(const struct meta *m)
{
	char *dir = container_dir(m->id), *path, *text;
	char cmd[sizeof(m->cmd)];
	int rc;

	/* One value per line, so a newline in a value would forge another key. */
	snprintf(cmd, sizeof(cmd), "%s", m->cmd);
	for (char *p = cmd; *p; p++)
		if (*p == '\n' || *p == '\r')
			*p = ' ';
	path = xasprintf("%s/meta", dir);
	text = xasprintf(
		"id=%s\nname=%s\nimage=%s\nstatus=%s\nmonitor_pid=%d\nmonitor_start=%llu\n"
		"init_pid=%d\ninit_start=%llu\nexit_code=%d\noom_killed=%d\ntty=%d\n"
		"detached=%d\nlimits=%d\nseccomp=%d\napparmor=%s\nnet=%s\nip=%s\nports=%s\nmem_limit=%llu\n"
		"pids_limit=%u\ncpu_milli=%u\npeak_mem=%llu\ncreated=%lld\nstarted=%lld\n"
		"finished=%lld\ncmd=%s\nerror=%s\n",
		m->id, m->name, m->image, m->status, (int)m->monitor_pid, m->monitor_start,
		(int)m->init_pid, m->init_start, m->exit_code, m->oom_killed, m->tty,
		m->detached, m->limits, m->seccomp, m->apparmor, net_name(m->net), m->ip, m->ports,
		(unsigned long long)m->mem_limit, m->pids_limit, m->cpu_milli,
		(unsigned long long)m->peak_mem, (long long)m->created, (long long)m->started,
		(long long)m->finished, cmd, m->error);
	rc = write_file_atomic(path, text, 0600);
	free(text);
	free(path);
	free(dir);
	return rc;
}

static void set_str(char *dst, size_t n, const char *v)
{
	snprintf(dst, n, "%s", v);
}

int meta_load(const char *id, struct meta *m)
{
	char *dir, *path, *text, *line, *save = NULL;

	if (!valid_id(id))
		return -1;
	dir = container_dir(id);
	path = xasprintf("%s/meta", dir);
	text = read_file(path);
	free(path);
	free(dir);
	if (!text)
		return -1;
	memset(m, 0, sizeof(*m));
	for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *eq = strchr(line, '=');
		const char *k = line, *v;

		if (!eq)
			continue;
		*eq = '\0';
		v = eq + 1;
		if (!strcmp(k, "id")) set_str(m->id, sizeof(m->id), v);
		else if (!strcmp(k, "name")) set_str(m->name, sizeof(m->name), v);
		else if (!strcmp(k, "image")) set_str(m->image, sizeof(m->image), v);
		else if (!strcmp(k, "status")) set_str(m->status, sizeof(m->status), v);
		else if (!strcmp(k, "monitor_pid")) m->monitor_pid = atoi(v);
		else if (!strcmp(k, "monitor_start")) m->monitor_start = strtoull(v, NULL, 10);
		else if (!strcmp(k, "init_pid")) m->init_pid = atoi(v);
		else if (!strcmp(k, "init_start")) m->init_start = strtoull(v, NULL, 10);
		else if (!strcmp(k, "exit_code")) m->exit_code = atoi(v);
		else if (!strcmp(k, "oom_killed")) m->oom_killed = atoi(v);
		else if (!strcmp(k, "tty")) m->tty = atoi(v);
		else if (!strcmp(k, "detached")) m->detached = atoi(v);
		else if (!strcmp(k, "limits")) m->limits = atoi(v);
		else if (!strcmp(k, "seccomp")) m->seccomp = atoi(v);
		else if (!strcmp(k, "apparmor")) set_str(m->apparmor, sizeof(m->apparmor), v);
		else if (!strcmp(k, "net")) m->net = net_from(v);
		else if (!strcmp(k, "ip")) set_str(m->ip, sizeof(m->ip), v);
		else if (!strcmp(k, "ports")) set_str(m->ports, sizeof(m->ports), v);
		else if (!strcmp(k, "mem_limit")) m->mem_limit = strtoull(v, NULL, 10);
		else if (!strcmp(k, "pids_limit")) m->pids_limit = (unsigned)strtoul(v, NULL, 10);
		else if (!strcmp(k, "cpu_milli")) m->cpu_milli = (unsigned)strtoul(v, NULL, 10);
		else if (!strcmp(k, "peak_mem")) m->peak_mem = strtoull(v, NULL, 10);
		else if (!strcmp(k, "created")) m->created = (time_t)atoll(v);
		else if (!strcmp(k, "started")) m->started = (time_t)atoll(v);
		else if (!strcmp(k, "finished")) m->finished = (time_t)atoll(v);
		else if (!strcmp(k, "cmd")) set_str(m->cmd, sizeof(m->cmd), v);
		else if (!strcmp(k, "error")) set_str(m->error, sizeof(m->error), v);
	}
	free(text);
	return valid_id(m->id) ? 0 : -1;
}

int meta_list(struct meta **out)
{
	char *dir = xasprintf("%s/containers", state_root());
	DIR *d = opendir(dir);
	struct dirent *e;
	struct meta *arr = NULL;
	int n = 0, cap = 0;

	free(dir);
	*out = NULL;
	if (!d)
		return 0;
	while ((e = readdir(d))) {
		struct meta m;

		if (!valid_id(e->d_name) || meta_load(e->d_name, &m) < 0)
			continue;
		if (n == cap) {
			cap = cap ? cap * 2 : 16;
			arr = realloc(arr, (size_t)cap * sizeof(*arr));
			if (!arr)
				die("out of memory");
		}
		arr[n++] = m;
	}
	closedir(d);
	/* Oldest first, so the table reads like a history. */
	for (int i = 1; i < n; i++)
		for (int j = i; j > 0 && arr[j].created < arr[j - 1].created; j--) {
			struct meta t = arr[j];

			arr[j] = arr[j - 1];
			arr[j - 1] = t;
		}
	*out = arr;
	return n;
}

bool meta_alive(const struct meta *m)
{
	return m->monitor_pid > 0 && m->monitor_start != 0 &&
	       proc_starttime(m->monitor_pid) == m->monitor_start;
}

bool name_in_use(const char *name)
{
	struct meta *all;
	int n = meta_list(&all);
	bool used = false;

	for (int i = 0; i < n && !used; i++)
		used = !strcmp(all[i].name, name);
	free(all);
	return used;
}

void meta_resolve(const char *ref, struct meta *m)
{
	struct meta *all;
	int n = meta_list(&all), hit = -1, hits = 0;
	size_t len = strlen(ref);

	if (len == 0)
		die("empty container name or id");
	/* An exact name or id wins over a prefix. */
	for (int i = 0; i < n; i++)
		if (!strcmp(all[i].id, ref) || !strcmp(all[i].name, ref)) {
			*m = all[i];
			free(all);
			return;
		}
	if (len >= 3)
		for (int i = 0; i < n; i++)
			if (!strncmp(all[i].id, ref, len)) {
				hit = i;
				hits++;
			}
	if (hits == 1) {
		*m = all[hit];
		free(all);
		return;
	}
	free(all);
	if (hits > 1)
		die("'%s' matches more than one container; use more characters", ref);
	die("no such container: %s", ref);
}
