/*
 * Hullbox: a small container runtime for Linux.
 *
 * One program, no daemon. Each subcommand lives in its own file:
 *   run         monitor.c    ps, logs, stop, rm, inspect   cmds.c
 *   exec        exec.c       import, images, rmi, commit   image.c
 *   doctor      doctor.c
 */
#include "hullbox.h"

#include <stdio.h>
#include <string.h>

static void usage(FILE *out)
{
	fputs(
"Hullbox " HULLBOX_VERSION " - a small container runtime for Linux\n"
"\n"
"usage: hullbox COMMAND [options]\n"
"\n"
"Containers\n"
"  run [options] IMAGE [CMD...]   start a container (see: hullbox run --help)\n"
"  exec [-t] CONTAINER CMD...     run another program inside a running container\n"
"  ps [-a]                        list containers (-a includes stopped ones)\n"
"  logs [-f] [-n N] CONTAINER     show what a container printed\n"
"  stop CONTAINER...              stop a container (SIGTERM, then SIGKILL)\n"
"  rm [-f] CONTAINER...           delete a container\n"
"  inspect CONTAINER              show everything known about a container\n"
"\n"
"Images\n"
"  import TAR|DIR NAME            create an image from a root file system\n"
"  images                         list images\n"
"  commit CONTAINER NEW-IMAGE     save a stopped container's changes as a new image\n"
"  rmi IMAGE...                   delete images\n"
"\n"
"System\n"
"  doctor                         check that this machine can run containers\n"
"  version                        print the version\n"
"\n"
"Hullbox must run as root (try sudo).\n", out);
}

int main(int argc, char **argv)
{
	const char *cmd;

	if (argc < 2) {
		usage(stderr);
		return 2;
	}
	save_argv(argc, argv);
	cmd = argv[1];
	argc--;
	argv++;
	if (!strcmp(cmd, "run")) return cmd_run(argc, argv);
	if (!strcmp(cmd, "exec")) return cmd_exec(argc, argv);
	if (!strcmp(cmd, "ps")) return cmd_ps(argc, argv);
	if (!strcmp(cmd, "logs")) return cmd_logs(argc, argv);
	if (!strcmp(cmd, "stop")) return cmd_stop(argc, argv);
	if (!strcmp(cmd, "rm")) return cmd_rm(argc, argv);
	if (!strcmp(cmd, "inspect")) return cmd_inspect(argc, argv);
	if (!strcmp(cmd, "import")) return cmd_import(argc, argv);
	if (!strcmp(cmd, "images")) return cmd_images(argc, argv);
	if (!strcmp(cmd, "rmi")) return cmd_rmi(argc, argv);
	if (!strcmp(cmd, "commit")) return cmd_commit(argc, argv);
	if (!strcmp(cmd, "doctor")) return cmd_doctor(argc, argv);
	if (!strcmp(cmd, "version") || !strcmp(cmd, "--version")) {
		puts("hullbox " HULLBOX_VERSION);
		return 0;
	}
	if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
		usage(stdout);
		return 0;
	}
	fprintf(stderr, "hullbox: unknown command '%s'\n\n", cmd);
	usage(stderr);
	return 2;
}
