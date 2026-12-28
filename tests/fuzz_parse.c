/*
 * A seeded fuzzer for everything Hullbox parses: the size, cpu and port parsers, the
 * name and id validators, the two state-file readers (container metadata and image
 * descriptions, which hold text a hostile image or a corrupted disk could shape) and
 * the whole `hullbox run` option parser.
 *
 * It is not coverage-guided (no libFuzzer here): it mutates a corpus of valid and
 * almost-valid inputs with a fixed seed, so a failure is reproducible with
 * `build/fuzz_parse SEED ITERATIONS`. Built with AddressSanitizer and
 * UndefinedBehaviorSanitizer, so an out-of-bounds read, a leak or a signed overflow
 * fails the run just like a wrong answer does.
 *
 * Two kinds of check:
 *   - the pure parsers are compared with a short independent reference written from
 *     their documented grammar, so a parser that accepts what it should refuse (or the
 *     reverse) is caught, not only one that crashes;
 *   - the option parser exits the process on bad input by design, so each case runs in
 *     a forked child; a clean exit (0, 1 or 2) is fine, any signal or sanitizer report
 *     is a bug.
 *
 * Needs no root. It includes monitor.c so it can reach the static parse_run.
 */
#include "../src/monitor.c"

#include <sanitizer/lsan_interface.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <ctype.h>
#include <time.h>

const char *__asan_default_options(void);
const char *__asan_default_options(void)
{
	return "exitcode=99:abort_on_error=0";
}

static uint64_t rng_state;
static unsigned long cases, bad;

static uint64_t rnd(void) /* xorshift64*: small, fast, and the same everywhere */
{
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	return rng_state * 0x2545F4914F6CDD1DULL;
}
static unsigned pick(unsigned n) { return (unsigned)(rnd() % n); }

#define FAIL(...)                                      \
	do {                                           \
		bad++;                                 \
		printf("FAIL (case %lu): ", cases);    \
		printf(__VA_ARGS__);                   \
		putchar('\n');                         \
	} while (0)

/* ---- mutation ---- */

static const char *const interesting[] = {
	"0", "1", "-1", "+1", "00", "0x10", "1e3", "1e999", "nan", "inf", ".", ":", "::", "k", "m",
	"g", "b", "mb", "kb", "GB", " ", "\t", "\n", "\r", "=", "/", "..", "../", "\xff", "\x80",
	"18446744073709551615", "18446744073709551616", "9223372036854775807",
	"9223372036854775808", "4294967295", "4294967296", "65535", "65536", "99999999999999999999",
	"%s", "%n", "$(id)", "`id`", "\"", "'", ";", "|", "*",
};
#define NINTERESTING (sizeof(interesting) / sizeof(*interesting))

/* Returns a new malloc'ed string derived from `seed`. */
static char *mutate(const char *seed)
{
	size_t cap = strlen(seed) + 64, len = strlen(seed);
	char *s = xmalloc(cap);
	int rounds = 1 + (int)pick(4);

	memcpy(s, seed, len + 1);
	while (rounds--) {
		switch (pick(8)) {
		case 0: /* flip one byte */
			if (len) s[pick((unsigned)len)] = (char)pick(256);
			break;
		case 1: /* insert a random byte */
		case 2: {
			size_t at = len ? pick((unsigned)len + 1) : 0;

			if (len + 2 > cap) { cap *= 2; s = realloc(s, cap); }
			memmove(s + at + 1, s + at, len - at + 1);
			s[at] = (char)(1 + pick(255));
			len++;
			break;
		}
		case 3: /* delete a byte */
			if (len) {
				size_t at = pick((unsigned)len);

				memmove(s + at, s + at + 1, len - at);
				len--;
			}
			break;
		case 4: /* insert an interesting token */
		case 5: {
			const char *t = interesting[pick(NINTERESTING)];
			size_t tl = strlen(t), at = len ? pick((unsigned)len + 1) : 0;

			while (len + tl + 1 > cap) { cap *= 2; s = realloc(s, cap); }
			memmove(s + at + tl, s + at, len - at + 1);
			memcpy(s + at, t, tl);
			len += tl;
			break;
		}
		case 6: /* truncate */
			if (len) { len = pick((unsigned)len); s[len] = '\0'; }
			break;
		case 7: { /* repeat the whole string, up to a few thousand bytes */
			unsigned times = 2 + pick(60);
			size_t nl = len * times;

			if (len && nl < 8192) {
				char *n = xmalloc(nl + 1);

				for (unsigned i = 0; i < times; i++) memcpy(n + i * len, s, len);
				n[nl] = '\0';
				free(s);
				s = n;
				len = nl;
				cap = nl + 1;
			}
			break;
		}
		}
	}
	return s;
}

/* ---- references written from the documented grammar ---- */

/* size: digits, optional k/m/g, optional b; non-zero; fits in 64 bits. */
static bool ref_size(const char *s, uint64_t *out)
{
	unsigned __int128 v = 0, mult = 1;
	const char *p = s;

	if (!isdigit((unsigned char)*p))
		return false;
	for (; isdigit((unsigned char)*p); p++) {
		v = v * 10 + (unsigned)(*p - '0');
		if (v > ((unsigned __int128)1 << 80)) v = (unsigned __int128)1 << 80; /* saturate */
	}
	switch (tolower((unsigned char)*p)) {
	case 'k': mult = 1ULL << 10; p++; break;
	case 'm': mult = 1ULL << 20; p++; break;
	case 'g': mult = 1ULL << 30; p++; break;
	}
	if (tolower((unsigned char)*p) == 'b' && *p) p++;
	if (*p || v == 0 || v * mult > UINT64_MAX)
		return false;
	*out = (uint64_t)(v * mult);
	return true;
}

/* port pair: digits ':' digits, each 1..65535. */
static bool ref_port(const char *s, int *h, int *c)
{
	const char *colon = strchr(s, ':');
	unsigned long long a = 0, b = 0;
	const char *p;

	if (!colon || colon == s || !colon[1])
		return false;
	for (p = s; p < colon; p++) {
		if (!isdigit((unsigned char)*p)) return false;
		a = a * 10 + (unsigned)(*p - '0');
		if (a > 1000000) a = 1000000;
	}
	for (p = colon + 1; *p; p++) {
		if (!isdigit((unsigned char)*p)) return false;
		b = b * 10 + (unsigned)(*p - '0');
		if (b > 1000000) b = 1000000;
	}
	if (a < 1 || a > 65535 || b < 1 || b > 65535)
		return false;
	*h = (int)a;
	*c = (int)b;
	return true;
}

static bool ref_name(const char *s)
{
	size_t n = strlen(s);

	if (n == 0 || n >= NAME_MAX_LEN || !isalnum((unsigned char)s[0]))
		return false;
	for (size_t i = 0; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_' && s[i] != '.' && s[i] != '-')
			return false;
	return true;
}

static void fuzz_pure(void)
{
	static const char *const seeds[] = {
		"64m", "1g", "512k", "4096", "64mb", "0.5", "2", "1.5", "8080:80", "1:65535",
		"web", "my-image_1.2", "0123456789ab", "abcdefabcdef", "a", "0", "65535:1",
		"0:80", "80:0", "1:1", "65536:80", "80:65536", "0k", "0.01", "1024", "1024.1", "1025",
		"-.5", "0.009",
	};
	const char *seed = seeds[pick(sizeof(seeds) / sizeof(*seeds))];
	char *s = mutate(seed);
	uint64_t v = 0, rv = 0;
	unsigned milli = 0;
	int h = 0, c = 0, rh = 0, rc = 0;
	bool got, want;

	/* embedded NULs cut the string for C; that is the input the parser sees */
	got = parse_size(s, &v) == 0;
	want = ref_size(s, &rv);
	if (got != want || (got && v != rv))
		FAIL("parse_size(\"%s\") = %d/%llu, reference %d/%llu", s, got, (unsigned long long)v,
		     want, (unsigned long long)rv);

	got = parse_port(s, &h, &c) == 0;
	want = ref_port(s, &rh, &rc);
	if (got != want || (got && (h != rh || c != rc)))
		FAIL("parse_port(\"%s\") = %d (%d,%d), reference %d (%d,%d)", s, got, h, c, want, rh, rc);

	if (parse_cpus(s, &milli) == 0 && (milli < 10 || milli > 1024000))
		FAIL("parse_cpus(\"%s\") accepted and gave %u millicpus", s, milli);

	if (valid_name(s) != ref_name(s))
		FAIL("valid_name(\"%s\") disagrees with the reference", s);
	if (valid_id(s)) {
		if (strlen(s) != ID_LEN)
			FAIL("valid_id accepted \"%s\"", s);
		for (int i = 0; i < ID_LEN; i++)
			if (!isxdigit((unsigned char)s[i]) || isupper((unsigned char)s[i]))
				FAIL("valid_id accepted \"%s\"", s);
	}
	/* The inputs the hullbox commands feed to find a container or an image by name must
	 * never be able to name a path: no '/', so no way out of the state directory. */
	if (valid_name(s) && (strchr(s, '/') || s[0] == '.' || s[0] == '-'))
		FAIL("valid_name accepted a path-like name \"%s\"", s);
	free(s);
}

/* ---- the two state-file readers ---- */

static char root[256];

static void put(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");

	if (!f) { perror(path); exit(2); }
	fputs(text, f);
	fclose(f);
}

static void fuzz_state_files(void)
{
	static const char *const meta_seeds[] = {
		"id=0123456789ab\nname=web\nimage=alpine\nstatus=running\nmonitor_pid=42\nnet=bridge\n"
		"ip=10.88.0.2\nports=8080:80\nmem_limit=67108864\npids_limit=512\ncpu_milli=500\n"
		"created=1700000000\ncmd=/bin/sh\nerror=\n",
		"id=0123456789ab\nexit_code=137\noom_killed=1\n",
	};
	static const char *const image_seeds[] = {
		"layer=0123456789abcdef\ncmd=/bin/sh\n",
		"layer=0123456789abcdef\nlayer=fedcba9876543210\n",
	};
	char path[600], dir[560];
	char *text;
	struct meta m;
	struct image img;

	snprintf(dir, sizeof(dir), "%s/containers/0123456789ab", root);
	mkdir(dir, 0755);
	snprintf(path, sizeof(path), "%s/meta", dir);
	text = mutate(meta_seeds[pick(2)]);
	put(path, text);
	free(text);
	memset(&m, 0xA5, sizeof(m));
	if (meta_load("0123456789ab", &m) == 0) {
		if (!valid_id(m.id))
			FAIL("meta_load succeeded with a bad id");
		if (strnlen(m.name, sizeof(m.name)) == sizeof(m.name) ||
		    strnlen(m.error, sizeof(m.error)) == sizeof(m.error) ||
		    strnlen(m.cmd, sizeof(m.cmd)) == sizeof(m.cmd))
			FAIL("meta_load left an unterminated string");
	}

	snprintf(dir, sizeof(dir), "%s/images/fz", root);
	mkdir(dir, 0755);
	snprintf(path, sizeof(path), "%s/image", dir);
	text = mutate(image_seeds[pick(2)]);
	put(path, text);
	free(text);
	memset(&img, 0xA5, sizeof(img));
	if (image_load("fz", &img) == 0) {
		if (img.nlayers < 1 || img.nlayers > MAX_LAYERS)
			FAIL("image_load gave %d layers", img.nlayers);
		for (int i = 0; i < img.nlayers; i++)
			for (int j = 0; j < 16; j++)
				if (!strchr("0123456789abcdef", img.layers[i][j]))
					FAIL("image_load accepted layer id \"%s\"", img.layers[i]);
	}
}

/* ---- the `hullbox run` option parser, one forked child per case ---- */

static const char *const tokens[] = {
	"-d", "-t", "-dt", "--rm", "--read-only", "--no-limits", "--detach", "--tty", "--help", "-h",
	"--net", "none", "bridge", "host", "bogus", "-m", "--memory", "64m", "1g", "0", "512k",
	"--pids", "512", "0", "99999999", "--cpus", "0.5", "2", "-1", "nan", "-p", "--publish",
	"8080:80", "0:80", "70000:1", "80", "-v", "--volume", "/tmp:/data", "/tmp:/data:ro",
	"/tmp:/data:rw", "/tmp:/data:zz", "tmp:/data", "/nonexistent:/x", ":", "-e", "--env",
	"A=b", "A=", "=b", "A", "A=b\nC=d", "-n", "--name", "web", "bad name", "-w", "--workdir", "/",
	"rel", "--hostname", "h1", "--seccomp", "on", "off", "--stop-timeout", "10", "3601",
	"--log-max", "1m", "--link", "other", "--allow-host", "--", "-x", "--bogus", "image", "alpine", "/bin/sh", "-c", "echo hi", "",
};
#define NTOKENS (sizeof(tokens) / sizeof(*tokens))

static void fuzz_run_options(void)
{
	char *argv[40];
	int argc = 0, n = 1 + (int)pick(14);
	pid_t pid;
	int status;

	argv[argc++] = xstrdup("run");
	for (int i = 0; i < n && argc < 38; i++) {
		const char *t = tokens[pick(NTOKENS)];

		argv[argc++] = pick(6) == 0 ? mutate(t) : xstrdup(t);
	}
	argv[argc] = NULL;

	fflush(stdout);
	pid = fork();
	if (pid < 0) { perror("fork"); exit(2); }
	if (pid == 0) {
		struct rlimit cpu = { 10, 10 };
		struct run_opts *o = xmalloc(sizeof(*o));
		int null = open("/dev/null", O_WRONLY);

		setrlimit(RLIMIT_CPU, &cpu);
		__lsan_disable(); /* parse_run keeps what it allocates; the process is short-lived */
		dup2(null, 1);
		dup2(null, 2);
		memset(o, 0, sizeof(*o));
		parse_run(argc, argv, o);
		_exit(77);
	}
	waitpid(pid, &status, 0);
	if (WIFSIGNALED(status) ||
	    (WIFEXITED(status) && WEXITSTATUS(status) != 77 && WEXITSTATUS(status) > 2)) {
		char line[1024] = "";

		for (int i = 0; i < argc; i++) {
			strncat(line, " [", sizeof(line) - strlen(line) - 1);
			strncat(line, argv[i], sizeof(line) - strlen(line) - 1);
			strncat(line, "]", sizeof(line) - strlen(line) - 1);
		}
		FAIL("run option parser %s %d on:%s", WIFSIGNALED(status) ? "died of signal" : "exited",
		     WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status), line);
	}
	for (int i = 0; i < argc; i++)
		free(argv[i]);
}

int main(int argc, char **argv)
{
	unsigned long seed = argc > 1 ? strtoul(argv[1], NULL, 0) : 1;
	unsigned long iters = argc > 2 ? strtoul(argv[2], NULL, 0) : 20000;
	unsigned long pure = 0, files = 0, opts = 0;
	char tmpl[] = "/tmp/hullbox-fuzz-XXXXXX";
	char sub[600];

	rng_state = seed * 0x9E3779B97F4A7C15ULL + 1;
	if (!mkdtemp(tmpl)) { perror("mkdtemp"); return 2; }
	snprintf(root, sizeof(root), "%s", tmpl);
	setenv("HULLBOX_ROOT", root, 1);
	state_init();

	for (unsigned long i = 0; i < iters; i++) {
		cases++;
		switch (pick(10)) {
		case 0: case 1: case 2: case 3: case 4: fuzz_pure(); pure++; break;
		case 5: case 6: fuzz_state_files(); files++; break;
		default: fuzz_run_options(); opts++; break;
		}
	}
	printf("fuzz_parse: seed %lu, %lu cases (%lu parsers, %lu state files, %lu option lines): %s\n",
	       seed, cases, pure, files, opts, bad ? "FAILURES" : "no failures");

	snprintf(sub, sizeof(sub), "%s/containers/0123456789ab/meta", root);
	unlink(sub);
	rm_rf(root);
	return bad ? 1 : 0;
}
