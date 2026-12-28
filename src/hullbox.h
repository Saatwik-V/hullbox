/*
 * Hullbox: a small container runtime for Linux, written in C.
 *
 * Shared declarations. Every module includes this header.
 */
#ifndef HULLBOX_H
#define HULLBOX_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#define HULLBOX_VERSION "1.0.0"

/* ---- limits and defaults ---- */

#define ID_LEN 12            /* hex characters in a container id */
#define NAME_MAX_LEN 64      /* container and image names */
#define MAX_LAYERS 32        /* overlay lower layers per image */
#define MAX_PORTS 16
#define MAX_VOLUMES 16
#define MAX_LINKS 8
#define APPARMOR_NAME_LEN 32
#define MAX_ENV 64
#define DEFAULT_PIDS 512
#define DEFAULT_STOP_GRACE 10
#define DEFAULT_LOG_MAX (64ULL << 20)

/* Container root is mapped to this host uid, 65536 ids long. */
#define USERNS_BASE 100000u
#define USERNS_COUNT 65536u

#define BRIDGE_NAME "hullbox0"
#define BRIDGE_CIDR "10.88.0.1/24"
#define BRIDGE_PREFIX "10.88.0."

/* ---- util.c ---- */

_Noreturn void die(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void warnx_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
char *xasprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void *xmalloc(size_t n);
char *xstrdup(const char *s);

const char *state_root(void);                 /* /var/lib/hullbox, or $HULLBOX_ROOT */
int mkdir_p(const char *path, mode_t mode);
int write_file(const char *path, const char *data);
int write_file_atomic(const char *path, const char *data, mode_t mode);
char *read_file(const char *path);            /* malloc'd; NULL on error */
int rm_rf(const char *path);                  /* never follows symlinks, any depth */
/* Visits every entry of a tree (the top first, as "."), by directory descriptor so the
 * depth is limited by max_depth, not by PATH_MAX. fn gets the open parent directory and
 * the entry's name; a non-zero return stops the walk and is returned. Returns -1 with
 * errno ELOOP if the tree is deeper than max_depth. Never follows symlinks. */
typedef int (*walk_fn)(int dirfd, const char *name, const struct stat *sb, void *ctx);
int walk_tree(const char *top, walk_fn fn, void *ctx, int max_depth);
void walk_describe(int dfd, const char *name, char *out, size_t n);
int copy_tree(const char *from, const char *to);
bool path_exists(const char *path);

bool valid_name(const char *s);               /* [A-Za-z0-9][A-Za-z0-9_.-]{0,62} */
bool valid_id(const char *s);                 /* 12 lowercase hex characters */
void gen_id(char out[ID_LEN + 1]);

int parse_size(const char *s, uint64_t *out); /* 64m, 1g, 512k, 4096 */
int parse_cpus(const char *s, unsigned *milli);
int parse_port(const char *s, int *host, int *ctr);

const char *find_tool(const char *name);      /* fixed system directories only */
/* Runs a tool without a shell. Returns its exit status, or -1. */
extern char tool_error[256]; /* first stderr line of the last quiet run_tool */
int run_tool(const char *tool, char *const argv[], const char *input, bool quiet);
int run_tool_out(const char *tool, char *const argv[], char *out, size_t len);

unsigned long long proc_starttime(pid_t pid); /* 0 if the process is gone */
void sleep_ms(unsigned ms);

/* Overwrites the process's visible command line, so `ps` shows what it really is. */
void set_process_title(const char *title);
void save_argv(int argc, char **argv);

/* ---- state.c ---- */

enum net_mode { NET_NONE, NET_HOST, NET_BRIDGE };

struct meta {
	char id[ID_LEN + 1];
	char name[NAME_MAX_LEN];
	char image[NAME_MAX_LEN];
	char status[16];              /* created, running, exited, failed */
	pid_t monitor_pid;
	unsigned long long monitor_start;
	pid_t init_pid;
	unsigned long long init_start;
	int exit_code;
	bool oom_killed;
	bool tty;
	bool detached;
	bool limits;                  /* a cgroup was created */
	bool seccomp;                 /* the system call filter is on (exec uses the same) */
	char apparmor[APPARMOR_NAME_LEN]; /* the AppArmor profile the program runs under, or empty */
	enum net_mode net;
	char ip[16];
	char ports[256];              /* "8080:80,9090:90" */
	uint64_t mem_limit;
	unsigned pids_limit;
	unsigned cpu_milli;
	uint64_t peak_mem;
	time_t created, started, finished;
	char cmd[512];
	char error[256];
};

char *container_dir(const char *id);
char *image_dir(const char *name);
char *layer_dir(const char *layer_id);
int meta_load(const char *id, struct meta *m);
int meta_save(const struct meta *m);
/* Finds a container by full id, id prefix or name. Dies if none or ambiguous. */
void meta_resolve(const char *ref, struct meta *m);
int meta_list(struct meta **out);           /* returns count; caller frees */
bool meta_alive(const struct meta *m);      /* is the monitor still running? */
bool name_in_use(const char *name);
void state_init(void);

/* ---- cgroup.c ---- */

struct limits {
	uint64_t mem;                 /* bytes, 0 = unlimited */
	unsigned pids;
	unsigned cpu_milli;           /* thousandths of a CPU, 0 = unlimited */
};

int cg_available(char *why, size_t whylen);
int cg_create(const char *id, const struct limits *l, char *why, size_t whylen); /* dir fd */
void cg_usage(const char *id, uint64_t *current, uint64_t *peak, uint64_t *oom_kills);
void cg_kill(const char *id);
void cg_remove(const char *id);

/* ---- seccomp.c ---- */

int seccomp_install(void);

/* ---- image.c ---- */

struct image {
	char name[NAME_MAX_LEN];
	char layers[MAX_LAYERS][17];  /* bottom first */
	int nlayers;
	char cmd[256];
};

int image_load(const char *name, struct image *img);
int cmd_import(int argc, char **argv);
int cmd_images(int argc, char **argv);
int cmd_rmi(int argc, char **argv);
int cmd_commit(int argc, char **argv);

/* ---- net.c ---- */

struct portmap { int host, ctr; };

int net_available(char *why, size_t whylen);
/* Gives the container (identified by its init pid) an address on the bridge. */
struct run_opts;
int net_attach(struct meta *m, pid_t init_pid, const struct run_opts *o);
void net_detach(const struct meta *m);
int net_alloc_ip(const char *id, char out[16]);

/* ---- apparmor.c ---- */

bool apparmor_enabled(void);
/* 0: loaded, name filled in. 1: this kernel has no AppArmor. -1: should work, does not. */
int apparmor_prepare(char name[APPARMOR_NAME_LEN], char *err, size_t errlen);
int apparmor_onexec(const char *name);

/* ---- tty.c ---- */

int tty_raw_enter(void);                       /* 0 if stdin is a terminal */
void tty_raw_leave(void);
void tty_copy_winsize(int master);             /* our terminal's size to the pty */
int fd_send(int sock, int fd);                 /* over a unix socket (SCM_RIGHTS) */
int fd_recv(int sock);
/* Opens a new pty inside the *current* mount namespace (the container's
 * /dev/pts). Returns the master; *slave_path gets the slave's name. */
int pty_open(char *slave_path, size_t n);

/* ---- container.c, rootfs.c ---- */

struct volume { char host[PATH_MAX]; char ctr[PATH_MAX]; bool ro; };

struct run_opts {
	char name[NAME_MAX_LEN];
	char image[NAME_MAX_LEN];
	char hostname[64];
	char workdir[PATH_MAX];
	bool detach, tty, rm_after, readonly, seccomp, use_limits;
	bool net_explicit, limits_explicit;   /* asked for, so failing is an error, not a warning */
	enum net_mode net;
	struct limits lim;
	struct portmap ports[MAX_PORTS];
	int nports;
	char *links[MAX_LINKS];               /* --link NAME: containers allowed to talk to this one */
	char link_ip[MAX_LINKS][16];         /* their addresses, filled in by cmd_run */
	int nlinks;
	bool allow_host;                      /* --allow-host: may open connections to the host */
	int apparmor;                         /* --apparmor: 0 off, 1 auto (default), 2 on */
	struct volume vols[MAX_VOLUMES];
	int nvols;
	char *env[MAX_ENV];
	int nenv;
	char **argv;
	int argc;
	int stop_grace;
	uint64_t log_max;
};

/* Everything the container's first process needs, passed across clone(). */
struct launch {
	const struct run_opts *o;
	const struct image *img;
	char cdir[256];               /* /var/lib/hullbox/containers/<id> */
	bool has_cgroup;
	int gate_fd;                  /* wait here until the parent has written the id maps */
	int report_fd;                /* setup errors go here; closed by a successful exec */
	int sock_fd;                  /* where the pty master goes, for -t */
	int out_fd;                   /* stdout and stderr */
	char **envp;
	char **argv;
	const char *apparmor;         /* profile to enter at exec, or NULL */
};

struct launch_error { char step[120]; int err; };

_Noreturn void child_fail(const char *step);
void rootfs_setup(const struct launch *l);       /* mounts, then pivot_root */
void drop_privileges(bool use_seccomp, const char *apparmor_profile);
void caps_for_program(void);
int find_and_exec(char *const argv[], char *const envp[]);
void env_set(char **envp, int *n, int max, const char *kv);
void make_default_env(char **envp, int *n, int max, bool tty, const char *hostname);

int cmd_run(int argc, char **argv);
int cmd_ps(int argc, char **argv);
int cmd_logs(int argc, char **argv);
int cmd_stop(int argc, char **argv);
int cmd_rm(int argc, char **argv);
int cmd_inspect(int argc, char **argv);

/* ---- exec.c ---- */

int cmd_exec(int argc, char **argv);

/* ---- doctor.c ---- */

int cmd_doctor(int argc, char **argv);

#endif
