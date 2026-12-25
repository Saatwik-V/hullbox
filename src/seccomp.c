/*
 * The system call filter: a small BPF program the kernel runs on every system
 * call a container makes.
 *
 * This is an allow-list. A call is permitted only if it appears in
 * seccomp-allow.txt; anything else fails with EPERM. A new kernel adds new calls
 * every release, and with an allow-list they start out blocked, which is the safe
 * direction. (A block-list does the opposite: every new call starts out allowed.)
 *
 * The filter does not stand alone. Capabilities are dropped and the container
 * runs in its own user namespace, so most dangerous calls would already fail.
 * This is the second lock on the same door.
 *
 * Four calls need more than a yes or no:
 *   clone       allowed, unless the flags ask for a new namespace
 *   clone3      "not implemented": its flags sit in memory, out of the filter's
 *               reach, so libc falls back to clone, whose flags we can check
 *   ioctl       allowed, except TIOCSTI (typing into another process's terminal)
 *   personality allowed only for the few values programs really use
 */
#include "hullbox.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#error "add this architecture's AUDIT_ARCH value"
#endif

/* Any call numbered at or above this is newer than the list. */
#define FIRST_UNKNOWN_SYSCALL 463

#define NAMESPACES (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | \
		    CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)

#define FIELD(f) ((unsigned)offsetof(struct seccomp_data, f)) /* low half: little endian */
#define LOAD(f) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, FIELD(f))
#define RET(what) BPF_STMT(BPF_RET | BPF_K, (what))
#define DENY(err) RET(SECCOMP_RET_ERRNO | (err))
#define ALLOW RET(SECCOMP_RET_ALLOW)
/* Jump forward `t` instructions if equal, `f` if not. 0 means the next one. */
#define JEQ(v, t, f) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (v), (t), (f))
#define JGE(v, t, f) BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (v), (t), (f))
#define JSET(v, t, f) BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (v), (t), (f))

static const int allowed[] = {
#include "seccomp-allow.inc"
};
#define NALLOWED (sizeof(allowed) / sizeof(*allowed))

/* Values Docker also allows: Linux, 32-bit Linux, "read the current value". */
static const unsigned personalities[] = { 0x0, 0x8, 0x20000, 0x20008, 0xffffffffu };
#define NPERS (sizeof(personalities) / sizeof(*personalities))

/* The program: 8 header + 5 clone + 5 ioctl + 13 personality + 2 per allowed
 * call + 1 final deny = 32 + 2N. A little slack on top. The kernel's own limit is
 * 4096. */
#define MAX_INSNS (40 + 2 * NALLOWED)

int seccomp_install(void)
{
	struct sock_filter code[MAX_INSNS];
	unsigned n = 0;

#define EMIT(x) (code[n++] = (struct sock_filter)x)

	/* The same number means a different call on a different architecture. */
	EMIT(LOAD(arch));
	EMIT(JEQ(ARCH, 1, 0));
	EMIT(RET(SECCOMP_RET_KILL_PROCESS));

	EMIT(LOAD(nr));
	/* Newer than this list, or the x32 ABI (bit 30 set on x86-64). */
	EMIT(JGE(FIRST_UNKNOWN_SYSCALL, 0, 1));
	EMIT(DENY(ENOSYS));
	/* clone3 hides its flags in memory. Make libc use clone instead. */
	EMIT(JEQ(SYS_clone3, 0, 1));
	EMIT(DENY(ENOSYS));

	/* clone: any flags except the ones that create a namespace. */
	EMIT(JEQ(SYS_clone, 0, 4));
	EMIT(LOAD(args[0]));
	EMIT(JSET(NAMESPACES, 0, 1));
	EMIT(DENY(EPERM));
	EMIT(ALLOW);

	/* ioctl: everything except TIOCSTI. */
	EMIT(JEQ(SYS_ioctl, 0, 4));
	EMIT(LOAD(args[1]));
	EMIT(JEQ(TIOCSTI, 0, 1));
	EMIT(DENY(EPERM));
	EMIT(ALLOW);

	/* personality: a short list of values. */
	EMIT(JEQ(SYS_personality, 0, (unsigned)(1 + 2 * NPERS + 1)));
	EMIT(LOAD(args[0]));
	for (unsigned i = 0; i < NPERS; i++) {
		EMIT(JEQ(personalities[i], 0, 1));
		EMIT(ALLOW);
	}
	EMIT(DENY(EPERM));

	/* The allow-list proper: for each call, "if it is this one, allow". */
	for (unsigned i = 0; i < NALLOWED; i++) {
		EMIT(JEQ((unsigned)allowed[i], 0, 1));
		EMIT(ALLOW);
	}
	EMIT(DENY(EPERM));

	if (n > MAX_INSNS) { /* cannot happen; guards against editing the code above */
		errno = E2BIG;
		return -1;
	}
	struct sock_fprog prog = { .len = (unsigned short)n, .filter = code };

	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
}
