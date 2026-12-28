/*
 * Images: stacks of read-only layers.
 *
 * A layer is a plain directory. An image is an ordered list of layer ids plus a
 * default command. Running a container stacks the layers with overlayfs and puts
 * one private writable layer on top. `commit` turns that writable layer into a
 * new read-only layer, which gives you a new image that shares everything below
 * it with the old one.
 *
 * Ownership. Container root is host uid 100000, so every file in a layer must be
 * owned by (its in-container uid + 100000) for the container to see it as its
 * own. `import` does that shift once, so running a container costs nothing.
 *
 * Layer ids are random, not content hashes. That is simpler to explain, and it
 * means two imports of the same tar are two layers.
 */
#include "hullbox.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void gen_layer_id(char out[17])
{
	char a[ID_LEN + 1];

	gen_id(a);
	memcpy(out, a, 12);
	gen_id(a);
	memcpy(out + 12, a, 4);
	out[16] = '\0';
}

static bool valid_layer_id(const char *s)
{
	if (!s || strlen(s) != 16)
		return false;
	for (int i = 0; i < 16; i++)
		if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
			return false;
	return true;
}

int image_load(const char *name, struct image *img)
{
	char *dir, *path, *text, *line, *save = NULL;

	if (!valid_name(name))
		return -1;
	dir = image_dir(name);
	path = xasprintf("%s/image", dir);
	text = read_file(path);
	free(path);
	free(dir);
	if (!text)
		return -1;
	memset(img, 0, sizeof(*img));
	snprintf(img->name, sizeof(img->name), "%s", name);
	for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (!strncmp(line, "layer=", 6)) {
			if (img->nlayers >= MAX_LAYERS || !valid_layer_id(line + 6)) {
				free(text);
				return -1;
			}
			snprintf(img->layers[img->nlayers++], 17, "%s", line + 6);
		} else if (!strncmp(line, "cmd=", 4)) {
			snprintf(img->cmd, sizeof(img->cmd), "%s", line + 4);
		}
	}
	free(text);
	return img->nlayers > 0 ? 0 : -1;
}

static int image_save(const struct image *img)
{
	char *dir = image_dir(img->name), *path, *text = xstrdup(""), *t;
	int rc;

	if (mkdir_p(dir, 0755) < 0)
		die("cannot create %s: %s", dir, strerror(errno));
	for (int i = 0; i < img->nlayers; i++) {
		t = xasprintf("%slayer=%s\n", text, img->layers[i]);
		free(text);
		text = t;
	}
	t = xasprintf("%scmd=%s\n", text, img->cmd);
	free(text);
	text = t;
	path = xasprintf("%s/image", dir);
	rc = write_file_atomic(path, text, 0644);
	free(path);
	free(text);
	free(dir);
	return rc;
}

/* ---- shifting ownership into the user namespace ---- */

static bool shift_failed;

/* A file with several names (a hard link) is one inode: shifting it once per name
 * would add 100000 more than once. These are the inodes already done. Typical root
 * file systems have a few hundred, so a plain open-addressing table is plenty. */
struct seen_ino { dev_t dev; ino_t ino; bool used; };
static struct seen_ino *seen;
static size_t seen_cap, seen_len;

static bool seen_before(const struct stat *sb)
{
	size_t i;

	if (seen_len * 2 >= seen_cap) { /* grow, and re-insert everything */
		struct seen_ino *old = seen;
		size_t old_cap = seen_cap;

		seen_cap = seen_cap ? seen_cap * 2 : 1024;
		seen = xmalloc(seen_cap * sizeof(*seen));
		memset(seen, 0, seen_cap * sizeof(*seen));
		seen_len = 0;
		for (i = 0; i < old_cap; i++) {
			size_t j;

			if (!old[i].used)
				continue;
			for (j = (size_t)old[i].ino % seen_cap; seen[j].used; j = (j + 1) % seen_cap)
				;
			seen[j] = old[i];
			seen_len++;
		}
		free(old);
	}
	for (i = (size_t)sb->st_ino % seen_cap; seen[i].used; i = (i + 1) % seen_cap)
		if (seen[i].ino == sb->st_ino && seen[i].dev == sb->st_dev)
			return true;
	seen[i] = (struct seen_ino){ .dev = sb->st_dev, .ino = sb->st_ino, .used = true };
	seen_len++;
	return false;
}

/* A real root file system is a few dozen levels deep. Anything much deeper is not one,
 * and refusing it keeps the walk (one open descriptor per level) well inside the
 * descriptor limit. */
#define MAX_TREE_DEPTH 256

static int shift_cb(int dfd, const char *name, const struct stat *sb, void *ctx)
{
	char where[PATH_MAX + 300];

	(void)ctx;
	if (!S_ISDIR(sb->st_mode) && sb->st_nlink > 1 && seen_before(sb))
		return 0; /* another name for a file already shifted */
	if (sb->st_uid >= USERNS_COUNT || sb->st_gid >= USERNS_COUNT) {
		walk_describe(dfd, name, where, sizeof(where));
		fprintf(stderr, "hullbox: %s is owned by %u:%u, which has no counterpart in the "
				"container's id range 0-%u\n",
			where, sb->st_uid, sb->st_gid, USERNS_COUNT - 1);
		shift_failed = true;
		return 1;
	}
	if (fchownat(dfd, name, sb->st_uid + USERNS_BASE, sb->st_gid + USERNS_BASE,
		     AT_SYMLINK_NOFOLLOW) < 0) {
		walk_describe(dfd, name, where, sizeof(where));
		fprintf(stderr, "hullbox: chown %s: %s\n", where, strerror(errno));
		shift_failed = true;
		return 1;
	}
	/* chown clears setuid and setgid bits, so put them back. */
	if (!S_ISLNK(sb->st_mode) && (sb->st_mode & (S_ISUID | S_ISGID)))
		if (fchmodat(dfd, name, sb->st_mode & 07777, 0) < 0) {
			shift_failed = true;
			return 1;
		}
	return 0;
}

static int shift_ownership(const char *dir)
{
	int rc;

	shift_failed = false;
	free(seen);
	seen = NULL;
	seen_cap = seen_len = 0;
	rc = walk_tree(dir, shift_cb, NULL, MAX_TREE_DEPTH);
	if (rc < 0) {
		/* Not finishing the walk would leave files owned by the host's own ids. */
		if (errno == ELOOP)
			fprintf(stderr, "hullbox: the archive holds directories nested more than %d "
					"levels deep; a root file system is never that deep\n",
				MAX_TREE_DEPTH);
		else
			fprintf(stderr, "hullbox: cannot walk the unpacked files: %s\n", strerror(errno));
		shift_failed = true;
	}
	free(seen);
	seen = NULL;
	return shift_failed ? -1 : 0;
}

/* ---- commands ---- */

static void require_root(void)
{
	if (geteuid() != 0)
		die("hullbox must run as root; try: sudo hullbox ...");
}

int cmd_import(int argc, char **argv)
{
	static const struct option longs[] = { { "cmd", 1, 0, 'c' }, { 0, 0, 0, 0 } };
	const char *cmd = NULL, *src, *name;
	char id[17], *tmp, *final;
	struct image img = { 0 };
	struct stat st;
	int c;

	while ((c = getopt_long(argc, argv, "+c:", longs, NULL)) != -1) {
		if (c == 'c')
			cmd = optarg;
		else
			goto usage;
	}
	if (argc - optind != 2) {
usage:
		fputs("usage: hullbox import [--cmd PROGRAM] TAR-OR-DIRECTORY NAME\n"
		      "  Creates image NAME from a root file system tarball (.tar, .tar.gz, .tar.xz)\n"
		      "  or from a directory. Only import archives you trust.\n", stderr);
		return 2;
	}
	src = argv[optind];
	name = argv[optind + 1];
	require_root();
	if (!valid_name(name))
		die("invalid image name '%s': use letters, digits, '_', '.', '-'", name);
	state_init();
	{
		char *p = image_dir(name);
		bool exists = path_exists(p);

		free(p);
		if (exists)
			die("image '%s' already exists (remove it with: hullbox rmi %s)", name, name);
	}
	if (stat(src, &st) < 0)
		die("%s: %s", src, strerror(errno));

	gen_layer_id(id);
	final = layer_dir(id);
	tmp = xasprintf("%s.partial", final);
	if (mkdir_p(tmp, 0755) < 0)
		die("cannot create %s: %s", tmp, strerror(errno));

	if (S_ISDIR(st.st_mode)) {
		if (copy_tree(src, tmp) < 0) {
			rm_rf(tmp);
			die("cannot copy %s", src);
		}
	} else {
		const char *tar = find_tool("tar");
		char *targv[] = { "tar", "--numeric-owner", "-p", "-xf", (char *)src, "-C", tmp, NULL };

		if (!tar)
			die("cannot find tar");
		if (run_tool(tar, targv, NULL, false) != 0) {
			rm_rf(tmp);
			die("could not unpack %s", src);
		}
	}
	if (shift_ownership(tmp) < 0) {
		rm_rf(tmp);
		die("import failed");
	}
	if (rename(tmp, final) < 0) {
		rm_rf(tmp);
		die("cannot finish the import: %s", strerror(errno));
	}

	snprintf(img.name, sizeof(img.name), "%s", name);
	snprintf(img.layers[0], 17, "%s", id);
	img.nlayers = 1;
	if (cmd)
		snprintf(img.cmd, sizeof(img.cmd), "%s", cmd);
	else {
		char *sh = xasprintf("%s/bin/sh", final);

		snprintf(img.cmd, sizeof(img.cmd), "%s", path_exists(sh) ? "/bin/sh" : "");
		free(sh);
	}
	if (image_save(&img) < 0)
		die("cannot save the image: %s", strerror(errno));
	printf("imported %s (layer %s)\n", name, id);
	free(tmp);
	free(final);
	return 0;
}

static uint64_t tree_size;

static int size_cb(int dfd, const char *name, const struct stat *sb, void *ctx)
{
	(void)dfd;
	(void)name;
	(void)ctx;
	if (S_ISREG(sb->st_mode))
		tree_size += (uint64_t)sb->st_size;
	return 0;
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

/* Fills `names` with every image name. Caller frees each and the array. */
static int list_images(char ***names)
{
	char *dir = xasprintf("%s/images", state_root());
	char **arr = NULL;
	int n = 0, cap = 0;
	struct dirent *e;
	DIR *d = opendir(dir);

	free(dir);
	*names = NULL;
	if (!d)
		return 0;
	while ((e = readdir(d))) {
		struct image img;

		if (!valid_name(e->d_name) || image_load(e->d_name, &img) < 0)
			continue;
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			arr = realloc(arr, (size_t)cap * sizeof(*arr));
			if (!arr)
				die("out of memory");
		}
		arr[n++] = xstrdup(e->d_name);
	}
	closedir(d);
	for (int i = 1; i < n; i++)
		for (int j = i; j > 0 && strcmp(arr[j], arr[j - 1]) < 0; j--) {
			char *t = arr[j];

			arr[j] = arr[j - 1];
			arr[j - 1] = t;
		}
	*names = arr;
	return n;
}

int cmd_images(int argc, char **argv)
{
	char **names;
	int n;

	(void)argc;
	(void)argv;
	state_init();
	n = list_images(&names);
	printf("%-24s %-7s %-9s %s\n", "IMAGE", "LAYERS", "SIZE", "COMMAND");
	for (int i = 0; i < n; i++) {
		struct image img;
		char sz[16];

		if (image_load(names[i], &img) < 0)
			continue;
		tree_size = 0;
		for (int l = 0; l < img.nlayers; l++) {
			char *p = layer_dir(img.layers[l]);

			walk_tree(p, size_cb, NULL, MAX_TREE_DEPTH);
			free(p);
		}
		human(tree_size, sz, sizeof(sz));
		printf("%-24s %-7d %-9s %s\n", img.name, img.nlayers, sz, img.cmd[0] ? img.cmd : "-");
		free(names[i]);
	}
	free(names);
	return 0;
}

int cmd_rmi(int argc, char **argv)
{
	int rc = 0;

	if (argc < 2) {
		fputs("usage: hullbox rmi IMAGE...\n", stderr);
		return 2;
	}
	require_root();
	state_init();
	for (int a = 1; a < argc; a++) {
		struct image img;
		struct meta *all;
		int n = meta_list(&all);
		bool used = false;
		char *dir;

		if (image_load(argv[a], &img) < 0) {
			fprintf(stderr, "hullbox: no such image: %s\n", argv[a]);
			rc = 1;
			free(all);
			continue;
		}
		for (int i = 0; i < n; i++)
			if (!strcmp(all[i].image, img.name))
				used = true;
		free(all);
		if (used) {
			fprintf(stderr, "hullbox: image %s is used by a container (remove it first: hullbox ps -a)\n",
				img.name);
			rc = 1;
			continue;
		}
		dir = image_dir(img.name);
		rm_rf(dir);
		free(dir);

		/* Delete layers that no other image uses. */
		{
			char **others;
			int no = list_images(&others);

			for (int l = 0; l < img.nlayers; l++) {
				bool shared = false;

				for (int i = 0; i < no && !shared; i++) {
					struct image o;

					if (image_load(others[i], &o) == 0)
						for (int k = 0; k < o.nlayers; k++)
							if (!strcmp(o.layers[k], img.layers[l]))
								shared = true;
				}
				if (!shared) {
					char *p = layer_dir(img.layers[l]);

					rm_rf(p);
					free(p);
				}
			}
			for (int i = 0; i < no; i++)
				free(others[i]);
			free(others);
		}
		printf("removed %s\n", img.name);
	}
	return rc;
}

int cmd_commit(int argc, char **argv)
{
	struct meta m;
	struct image img, out;
	char id[17], *upper, *final, *tmp;
	const char *cp = find_tool("cp");

	if (argc != 3) {
		fputs("usage: hullbox commit CONTAINER NEW-IMAGE\n"
		      "  Saves the container's changes as a new image layer. The container must be stopped.\n",
		      stderr);
		return 2;
	}
	require_root();
	state_init();
	meta_resolve(argv[1], &m);
	if (!valid_name(argv[2]))
		die("invalid image name '%s'", argv[2]);
	if (meta_alive(&m) && !strcmp(m.status, "running"))
		die("container %s is running; stop it first so the snapshot is consistent", m.name);
	if (image_load(m.image, &img) < 0)
		die("the image %s no longer exists", m.image);
	{
		char *p = image_dir(argv[2]);
		bool exists = path_exists(p);

		free(p);
		if (exists)
			die("image '%s' already exists", argv[2]);
	}
	if (img.nlayers >= MAX_LAYERS)
		die("image already has the maximum of %d layers", MAX_LAYERS);
	if (!cp)
		die("cannot find cp");

	gen_layer_id(id);
	final = layer_dir(id);
	tmp = xasprintf("%s.partial", final);
	{
		char *cdir = container_dir(m.id);

		upper = xasprintf("%s/upper", cdir);
		free(cdir);
	}
	if (mkdir_p(tmp, 0755) < 0)
		die("cannot create %s: %s", tmp, strerror(errno));
	{
		/* -a keeps ownership, devices (overlay's deletion markers) and the
		 * extended attributes overlay uses to mark replaced directories. */
		char *src = xasprintf("%s/.", upper);
		char *cargv[] = { "cp", "-a", "--", src, tmp, NULL };
		int rc = run_tool(cp, cargv, NULL, false);

		free(src);
		if (rc != 0) {
			rm_rf(tmp);
			die("could not copy the container's changes");
		}
	}
	if (rename(tmp, final) < 0) {
		rm_rf(tmp);
		die("cannot finish the commit: %s", strerror(errno));
	}
	out = img;
	snprintf(out.name, sizeof(out.name), "%s", argv[2]);
	snprintf(out.layers[out.nlayers++], 17, "%s", id);
	if (image_save(&out) < 0)
		die("cannot save the image: %s", strerror(errno));
	printf("committed %s as %s (%d layers)\n", m.name, out.name, out.nlayers);
	free(upper);
	free(tmp);
	free(final);
	return 0;
}
