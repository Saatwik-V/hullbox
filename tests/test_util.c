/*
 * Unit tests for the helpers that parse user input and touch the file system.
 * Built with AddressSanitizer and UndefinedBehaviorSanitizer; needs no root.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int passed, failed;

#define CHECK(cond)                                                            \
	do {                                                                   \
		if (cond) {                                                    \
			passed++;                                              \
		} else {                                                       \
			failed++;                                              \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		}                                                              \
	} while (0)

static void test_sizes(void)
{
	uint64_t v;

	CHECK(parse_size("64m", &v) == 0 && v == 64ULL << 20);
	CHECK(parse_size("64M", &v) == 0 && v == 64ULL << 20);
	CHECK(parse_size("1g", &v) == 0 && v == 1ULL << 30);
	CHECK(parse_size("512k", &v) == 0 && v == 512ULL << 10);
	CHECK(parse_size("4096", &v) == 0 && v == 4096);
	CHECK(parse_size("64mb", &v) == 0 && v == 64ULL << 20);
	CHECK(parse_size("64b", &v) == 0 && v == 64);              /* found by the fuzzer: was refused */
	CHECK(parse_size("64bb", &v) < 0);
	CHECK(parse_size("0", &v) < 0);
	CHECK(parse_size("", &v) < 0);
	CHECK(parse_size("-5m", &v) < 0);
	CHECK(parse_size("12x", &v) < 0);
	CHECK(parse_size("m", &v) < 0);
	CHECK(parse_size("99999999999999999999", &v) < 0);          /* overflows 64 bits */
	CHECK(parse_size("18446744073709551615g", &v) < 0);         /* overflows on multiply */
	CHECK(parse_size("64 m", &v) < 0);
}

static void test_cpus(void)
{
	unsigned m;

	CHECK(parse_cpus("0.5", &m) == 0 && m == 500);
	CHECK(parse_cpus("2", &m) == 0 && m == 2000);
	CHECK(parse_cpus("0.25", &m) == 0 && m == 250);
	CHECK(parse_cpus("1.5", &m) == 0 && m == 1500);
	CHECK(parse_cpus("0", &m) < 0);
	CHECK(parse_cpus("0.001", &m) < 0);
	CHECK(parse_cpus("-1", &m) < 0);
	CHECK(parse_cpus("abc", &m) < 0);
	CHECK(parse_cpus("1e9", &m) < 0);
	CHECK(parse_cpus("nan", &m) < 0);
}

static void test_ports(void)
{
	int h, c;

	CHECK(parse_port("8080:80", &h, &c) == 0 && h == 8080 && c == 80);
	CHECK(parse_port("1:65535", &h, &c) == 0 && h == 1 && c == 65535);
	CHECK(parse_port("0:80", &h, &c) < 0);
	CHECK(parse_port("80:0", &h, &c) < 0);
	CHECK(parse_port("65536:80", &h, &c) < 0);
	CHECK(parse_port("80", &h, &c) < 0);
	CHECK(parse_port("80:", &h, &c) < 0);
	CHECK(parse_port(":80", &h, &c) < 0);
	CHECK(parse_port("80:80:80", &h, &c) < 0);
	CHECK(parse_port("a:80", &h, &c) < 0);
	CHECK(parse_port("80:80/udp", &h, &c) < 0);
}

static void test_names(void)
{
	/* Names become file system paths, so they are the first line of defence
	 * against path traversal. */
	CHECK(valid_name("web"));
	CHECK(valid_name("my-app_1.2"));
	CHECK(valid_name("A"));
	CHECK(!valid_name(""));
	CHECK(!valid_name("."));
	CHECK(!valid_name(".."));
	CHECK(!valid_name("../etc"));
	CHECK(!valid_name("a/b"));
	CHECK(!valid_name("-flag"));
	CHECK(!valid_name(".hidden"));
	CHECK(!valid_name("white space"));
	CHECK(!valid_name("new\nline"));
	CHECK(!valid_name("semi;colon"));
	CHECK(!valid_name("a$b"));
	CHECK(!valid_name(NULL));
	{
		char longname[NAME_MAX_LEN + 8];

		memset(longname, 'a', sizeof(longname) - 1);
		longname[sizeof(longname) - 1] = '\0';
		CHECK(!valid_name(longname));
	}
	CHECK(valid_id("0123456789ab"));
	CHECK(!valid_id("0123456789AB"));
	CHECK(!valid_id("0123456789a"));
	CHECK(!valid_id("0123456789abc"));
	CHECK(!valid_id("../../../etc/"));
	CHECK(!valid_id("0123456789ag"));

	char id[ID_LEN + 1], id2[ID_LEN + 1];

	gen_id(id);
	gen_id(id2);
	CHECK(valid_id(id) && valid_id(id2) && strcmp(id, id2) != 0);
}

static void test_files(const char *dir)
{
	char path[512];
	char *text;

	snprintf(path, sizeof(path), "%s/a/b/c", dir);
	CHECK(mkdir_p(path, 0755) == 0);
	CHECK(mkdir_p(path, 0755) == 0); /* again: fine */
	snprintf(path, sizeof(path), "%s/f", dir);
	CHECK(write_file_atomic(path, "one\n", 0600) == 0);
	CHECK(write_file_atomic(path, "two\n", 0600) == 0);
	text = read_file(path);
	CHECK(text && !strcmp(text, "two\n"));
	free(text);
	CHECK(read_file("/nonexistent/file") == NULL);

	/* A large file, to exercise the growing read buffer. */
	{
		char *big = malloc(200000);

		memset(big, 'x', 199999);
		big[199999] = '\0';
		snprintf(path, sizeof(path), "%s/big", dir);
		CHECK(write_file_atomic(path, big, 0600) == 0);
		text = read_file(path);
		CHECK(text && strlen(text) == 199999);
		free(text);
		free(big);
	}
}

/* rm_rf must never follow a symlink out of the tree it was asked to delete. */
static void test_rm_rf(const char *dir)
{
	char victim[512], keep[512], tree[512], link[512], deep[512];
	struct stat st;

	snprintf(victim, sizeof(victim), "%s/victim", dir);
	snprintf(keep, sizeof(keep), "%s/victim/precious", dir);
	snprintf(tree, sizeof(tree), "%s/tree", dir);
	snprintf(link, sizeof(link), "%s/tree/escape", dir);
	snprintf(deep, sizeof(deep), "%s/tree/d1/d2/d3", dir);

	mkdir(victim, 0755);
	CHECK(write_file_atomic(keep, "keep me", 0600) == 0);
	mkdir_p(deep, 0755);
	CHECK(symlink(victim, link) == 0);        /* a link to a directory outside */
	{
		char f[600];

		snprintf(f, sizeof(f), "%s/file", deep);
		write_file_atomic(f, "x", 0600);
	}
	CHECK(rm_rf(tree) == 0);
	CHECK(lstat(tree, &st) < 0 && errno == ENOENT);
	CHECK(lstat(keep, &st) == 0);            /* the target of the link survived */
	CHECK(rm_rf("/nonexistent/path") == 0);  /* nothing to do is not an error */
}

/* Builds a chain of `levels` directories one openat at a time (a path that long cannot
 * be passed to mkdir), with a file at the bottom. Returns the file's parent depth. */
static void make_deep(const char *top, int levels)
{
	int fd = open(top, O_RDONLY | O_DIRECTORY);

	for (int i = 0; i < levels && fd >= 0; i++) {
		int next;

		if (mkdirat(fd, "dddddddd", 0755) < 0) { close(fd); return; }
		next = openat(fd, "dddddddd", O_RDONLY | O_DIRECTORY);
		close(fd);
		fd = next;
	}
	if (fd >= 0) {
		int f = openat(fd, "leaf", O_WRONLY | O_CREAT, 0644);

		if (f >= 0)
			close(f);
		close(fd);
	}
}

struct walk_count { int entries, dirs, deepest_seen_leaf; };

static int count_cb(int dfd, const char *name, const struct stat *sb, void *ctx)
{
	struct walk_count *c = ctx;

	(void)dfd;
	c->entries++;
	if (S_ISDIR(sb->st_mode))
		c->dirs++;
	if (!strcmp(name, "leaf"))
		c->deepest_seen_leaf = 1;
	return 0;
}

static int stop_cb(int dfd, const char *name, const struct stat *sb, void *ctx)
{
	(void)dfd; (void)sb; (void)ctx;
	return strcmp(name, "stop") ? 0 : 7;
}

/* Trees deeper than PATH_MAX: found by the importer fuzzer, where a failed import of
 * such a tree left a half-unpacked layer behind because deletion worked by path. */
static void test_deep_tree(const char *dir)
{
	char deep[600], f[700];
	struct walk_count c = { 0 };
	struct stat st;

	snprintf(deep, sizeof(deep), "%s/deep", dir);
	mkdir(deep, 0755);
	make_deep(deep, 700); /* 700 * 9 bytes: about 6 KiB of path, over PATH_MAX (4096) */

	CHECK(walk_tree(deep, count_cb, &c, 1000) == 0);
	CHECK(c.dirs == 701 && c.entries == 702 && c.deepest_seen_leaf); /* every level, the leaf, the top */
	memset(&c, 0, sizeof(c));
	errno = 0;
	CHECK(walk_tree(deep, count_cb, &c, 100) < 0 && errno == ELOOP); /* too deep: refused, not skipped */

	CHECK(rm_rf(deep) == 0);
	CHECK(lstat(deep, &st) < 0 && errno == ENOENT);

	/* a callback can stop the walk and its value comes back */
	snprintf(deep, sizeof(deep), "%s/stoptree", dir);
	mkdir(deep, 0755);
	snprintf(f, sizeof(f), "%s/stop", deep);
	CHECK(write_file_atomic(f, "x", 0600) == 0);
	CHECK(walk_tree(deep, stop_cb, NULL, 10) == 7);
	/* a symlink to a directory is an entry, not a way out of the tree */
	snprintf(f, sizeof(f), "%s/lnk", deep);
	CHECK(symlink("/", f) == 0);
	memset(&c, 0, sizeof(c));
	CHECK(walk_tree(deep, count_cb, &c, 10) == 0 && c.dirs == 1 && c.entries == 3);
	CHECK(walk_tree("/nonexistent/x", count_cb, &c, 10) < 0);
	rm_rf(deep);
}

static void test_meta(const char *dir)
{
	struct meta m = { 0 }, back = { 0 };
	char *cdir;

	setenv("HULLBOX_ROOT", dir, 1);
	state_init();
	snprintf(m.id, sizeof(m.id), "0123456789ab");
	snprintf(m.name, sizeof(m.name), "web");
	snprintf(m.image, sizeof(m.image), "busybox");
	snprintf(m.status, sizeof(m.status), "running");
	snprintf(m.ip, sizeof(m.ip), "10.88.0.7");
	snprintf(m.ports, sizeof(m.ports), "8080:80,9090:90");
	/* An attacker-controlled command line must not be able to forge a field. */
	snprintf(m.cmd, sizeof(m.cmd), "echo hi\nstatus=exited\nexit_code=99");
	m.net = NET_BRIDGE;
	m.mem_limit = 64ULL << 20;
	m.pids_limit = 100;
	m.cpu_milli = 500;
	m.exit_code = 3;
	m.oom_killed = true;
	m.seccomp = true;
	m.created = 1700000000;

	cdir = container_dir(m.id);
	mkdir_p(cdir, 0711);
	CHECK(meta_save(&m) == 0);
	CHECK(meta_load("0123456789ab", &back) == 0);
	CHECK(!strcmp(back.name, "web") && !strcmp(back.image, "busybox"));
	CHECK(!strcmp(back.status, "running"));          /* not "exited": no forged line */
	CHECK(back.exit_code == 3);                      /* not 99 */
	CHECK(!strcmp(back.ip, "10.88.0.7") && !strcmp(back.ports, "8080:80,9090:90"));
	CHECK(back.net == NET_BRIDGE && back.mem_limit == 64ULL << 20);
	CHECK(back.pids_limit == 100 && back.cpu_milli == 500);
	CHECK(back.oom_killed && back.seccomp && back.created == 1700000000);
	CHECK(!strncmp(back.cmd, "echo hi status=exited", 21));

	CHECK(meta_load("../../etc/passwd", &back) < 0);  /* not an id: never opened */
	CHECK(meta_load("ffffffffffff", &back) < 0);      /* valid id, no such container */
	CHECK(name_in_use("web") && !name_in_use("db"));
	{
		struct meta *all;
		int n = meta_list(&all);

		CHECK(n == 1 && !strcmp(all[0].id, "0123456789ab"));
		free(all);
	}
	CHECK(!meta_alive(&m));                           /* no monitor was ever recorded */
	m.monitor_pid = getpid();
	m.monitor_start = proc_starttime(getpid());
	CHECK(m.monitor_start != 0 && meta_alive(&m));
	m.monitor_start += 1;                             /* same pid, different process */
	CHECK(!meta_alive(&m));
	free(cdir);
}

static void test_run_tool(void)
{
	char *argv_true[] = { "true", NULL };
	char *argv_false[] = { "false", NULL };
	char *argv_cat[] = { "cat", NULL };

	CHECK(find_tool("true") != NULL);
	CHECK(find_tool("definitely-not-a-real-tool") == NULL);
	CHECK(run_tool(find_tool("true"), argv_true, NULL, true) == 0);
	CHECK(run_tool(find_tool("false"), argv_false, NULL, true) == 1);
	CHECK(run_tool(find_tool("cat"), argv_cat, "some input\n", true) == 0);
	CHECK(run_tool("/nonexistent/tool", argv_true, NULL, true) == 127);
	CHECK(proc_starttime(getpid()) > 0);
	CHECK(proc_starttime(0x7ffffff0) == 0);
}

int main(void)
{
	char tmpl[] = "/tmp/hullbox-unit-XXXXXX";
	char *dir = mkdtemp(tmpl);

	if (!dir) {
		perror("mkdtemp");
		return 2;
	}
	test_sizes();
	test_cpus();
	test_ports();
	test_names();
	test_files(dir);
	test_rm_rf(dir);
	test_deep_tree(dir);
	test_meta(dir);
	test_run_tool();
	rm_rf(dir);
	printf("%d passed, %d failed\n", passed, failed);
	return failed ? 1 : 0;
}
