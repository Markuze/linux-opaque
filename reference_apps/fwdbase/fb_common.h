/* SPDX-License-Identifier: MIT */
/*
 * Shared helpers for the forwarding-baseline tools: socket setup with
 * explicit address and device binding, full reads and writes, and the
 * once-a-second reporter. Header-only; each tool is one translation unit.
 *
 * Report lines (stdout, flushed per line):
 *   tick t=<unix second> mode=<m> b0= b1= n0= n1= ut= st= vcs= ivcs= [x...]
 *     deltas over [t-1, t): bytes and operations per direction (0: toward
 *     the server, 1: back toward the client), process user and system CPU
 *     seconds, voluntary and involuntary context switches, tool counters.
 *   done mode=<m> ... the same fields as totals, plus tool-specific results.
 *   A tool counter is a delta in tick lines and a total in done lines, except
 *   a level (a bit set in fb_xlevel), which is printed as it is, signed, in both.
 */
#ifndef FB_COMMON_H
#define FB_COMMON_H

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FB_NX 12	/* tool counter slots: 8 to 11 are fb_uring uzc and uzcf's CQ overflow counters, no other tool names them */

struct fb_counters {
	_Atomic uint64_t bytes[2], ops[2];
	_Atomic uint64_t x[FB_NX];	/* tool counters, named by fb_xnames */
};

static const char *fb_xnames[FB_NX];
static unsigned fb_xlevel;	/* bit i set: x[i] is a level (printed as is), not a counter */

static inline void fb_add(_Atomic uint64_t *c, uint64_t v)
{
	atomic_fetch_add_explicit(c, v, memory_order_relaxed);
}

static inline void fb_set(_Atomic uint64_t *c, uint64_t v)
{
	atomic_store_explicit(c, v, memory_order_relaxed);
}

static inline uint64_t fb_get(_Atomic uint64_t *c)
{
	return atomic_load_explicit(c, memory_order_relaxed);
}

static inline uint64_t fb_mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Configuration evidence, not a success or close receipt. A source or middle
 * cannot observe receiver retention; no endpoint knows the runner's class. */
static inline void fb_object_contract(const char *role, const char *mode, size_t size,
				      unsigned int depth, const char *credit, const char *cutoff)
{
	printf("object_contract version=1 role=%s mode=%s object_policy=receiver "
	       "object_size_v=1 object_size=%zu retention_policy=%s depth=%u credit_definition=%s "
	       "source_cutoff_policy=%s run_class=unknown accounting_schema=receiver-v1\n",
	       role, mode, size, !strcmp(role, "sink") ? "receiver-completion" : "unknown",
	       depth, credit, cutoff);
	fflush(stdout);
}

#include "fb_receive.h"

/* A complete, reversible cgroup receipt, bounded so an unexpected procfs
 * result cannot exhaust a benchmark worker. Oversize or malformed evidence is
 * explicitly unknown, never a truncated identity that could compare equal. */
#define FB_ID_CGROUP_MAX (64u * 1024u)
#define FB_ID_CPU_LIST_MAX 4096u

static inline int fb_identity_ids(const char *p, uintmax_t ids[4])
{
	for (int i = 0; i < 4; i++) {
		char *end;

		while (isspace((unsigned char)*p)) p++;
		if (!isdigit((unsigned char)*p)) return -1;
		errno = 0;
		ids[i] = strtoumax(p, &end, 10);
		if (errno == ERANGE || ids[i] > UINT_MAX || (*end && !isspace((unsigned char)*end)))
			return -1;
		p = end;
	}
	while (isspace((unsigned char)*p)) p++;
	return *p ? -1 : 0;
}

/* The kernel's CPU list is a comma-separated, ascending set of CPU numbers
 * and inclusive ranges. Preserve it, including multi-CPU masks, but never
 * report a malformed or truncated list as an observed affinity. */
static inline int fb_identity_cpu_list(const char *p)
{
	uintmax_t previous = 0;
	int first = 1;

	for (;;) {
		uintmax_t start, end_cpu;
		char *end;

		if (!isdigit((unsigned char)*p) || (*p == '0' && isdigit((unsigned char)p[1]))) return -1;
		errno = 0;
		start = strtoumax(p, &end, 10);
		if (errno == ERANGE || start > INT_MAX || (!first && start <= previous)) return -1;
		p = end;
		end_cpu = start;
		if (*p == '-') {
			p++;
			if (!isdigit((unsigned char)*p) || (*p == '0' && isdigit((unsigned char)p[1]))) return -1;
			errno = 0;
			end_cpu = strtoumax(p, &end, 10);
			if (errno == ERANGE || end_cpu > INT_MAX || end_cpu <= start) return -1;
			p = end;
		}
		previous = end_cpu;
		first = 0;
		if (!*p) return 0;
		if (*p++ != ',') return -1;
	}
}

struct fb_identity_binding {
	char nonce[33], boot_id[37];
	uint64_t start_ticks;
};

static inline int fb_identity_hex(const char *s, size_t n)
{
	if (!s || strlen(s) != n) return -1;
	for (size_t i = 0; i < n; i++)
		if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return -1;
	return 0;
}

static inline int fb_identity_uuid(const char *s)
{
	if (!s || strlen(s) != 36) return -1;
	for (size_t i = 0; i < 36; i++) {
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (s[i] != '-') return -1;
		} else if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return -1;
	}
	return 0;
}

/* /proc/PID/stat field 2 is parenthesized and can contain spaces or ')'.
 * Start at the last close paren; field 22 is the process start tick. */
static inline int fb_identity_start_ticks(FILE *stat, uint64_t *ticks)
{
	char *line = NULL, *p, *end;
	size_t capacity = 0;
	ssize_t n;
	uintmax_t value;
	int rc = -1;

	if (!stat || !ticks) return -1;
	n = getline(&line, &capacity, stat);
	if (n <= 0 || n > 8192 || line[n - 1] != '\n' || ferror(stat)) goto out;
	p = strrchr(line, ')');
	if (!p || p[1] != ' ') goto out;
	p += 2;
	for (int field = 3; field < 22; field++) {
		while (*p == ' ') p++;
		if (!*p || *p == '\n') goto out;
		while (*p && *p != ' ' && *p != '\n') p++;
	}
	while (*p == ' ') p++;
	if (!isdigit((unsigned char)*p) || *p == '0') goto out;
	errno = 0;
	value = strtoumax(p, &end, 10);
	if (errno == ERANGE || end == p || (*end != ' ' && *end != '\n') || value > UINT64_MAX) goto out;
	*ticks = (uint64_t)value;
	rc = 0;
out:
	free(line);
	return rc;
}

static inline int fb_identity_binding_read(struct fb_identity_binding *b, const char *nonce,
					   FILE *stat, FILE *boot)
{
	char uuid[40];
	size_t n;

	if (!b || fb_identity_hex(nonce, 32) || !boot || !fgets(uuid, sizeof(uuid), boot)) return -1;
	n = strlen(uuid);
	if (n != 37 || uuid[36] != '\n' || fgetc(boot) != EOF || ferror(boot)) return -1;
	uuid[36] = 0;
	if (fb_identity_uuid(uuid) || fb_identity_start_ticks(stat, &b->start_ticks)) return -1;
	memcpy(b->nonce, nonce, sizeof(b->nonce));
	memcpy(b->boot_id, uuid, sizeof(b->boot_id));
	return 0;
}

static inline int fb_identity_snapshot(FILE *out, const char *mode, const char *phase,
				       FILE *status, FILE *cgroup, const struct rlimit *memlock,
				       uint64_t observed_ns, const struct fb_identity_binding *binding)
{
	uintmax_t uid[4], gid[4];
	char cap[33] = "", cpus[FB_ID_CPU_LIST_MAX + 1u] = "", *line = NULL, *group = NULL, extra;
	size_t capline = 0, n = 0;
	int seen_uid = 0, seen_gid = 0, seen_cap = 0, seen_cpus = 0, ok = 0;

	if (!status || !cgroup || !memlock || !observed_ns ||
	    (binding && (fb_identity_hex(binding->nonce, 32) || fb_identity_uuid(binding->boot_id) || !binding->start_ticks)))
		goto report;
	while (getline(&line, &capline, status) >= 0) {
		uintmax_t *ids = NULL;
		int *seen = NULL;

		if (!strncmp(line, "Uid:", 4)) { ids = uid; seen = &seen_uid; }
		else if (!strncmp(line, "Gid:", 4)) { ids = gid; seen = &seen_gid; }
		if (ids) {
			if ((*seen)++ || fb_identity_ids(line + 4, ids))
				goto report;
		} else if (!strncmp(line, "CapEff:", 7)) {
			if (seen_cap++ || sscanf(line + 7, " %32[0123456789abcdefABCDEF] %c", cap, &extra) != 1)
				goto report;
		} else if (!strncmp(line, "Cpus_allowed_list:", 18)) {
			const char *p = line + 18;
			size_t len;

			while (*p == ' ' || *p == '\t') p++;
			len = strspn(p, "0123456789,-");
			if (seen_cpus++ || !len || len > FB_ID_CPU_LIST_MAX || p[len] != '\n' || p[len + 1] != '\0')
				goto report;
			memcpy(cpus, p, len);
			cpus[len] = '\0';
			if (fb_identity_cpu_list(cpus)) goto report;
		}
	}
	if (ferror(status) || !feof(status) || seen_uid != 1 || seen_gid != 1 || seen_cap != 1 || seen_cpus != 1)
		goto report;
	group = malloc(FB_ID_CGROUP_MAX + 1u);
	if (!group)
		goto report;
	n = fread(group, 1, FB_ID_CGROUP_MAX + 1u, cgroup);
	if (ferror(cgroup) || !feof(cgroup) || !n || n > FB_ID_CGROUP_MAX || group[n - 1] != '\n' || memchr(group, '\0', n))
		goto report;
	ok = 1;
report:
	flockfile(out);
	fprintf(out, "identity phase=%s mode=%s status=%s", phase, mode, ok ? "ok" : "unknown");
	if (ok) {
		fprintf(out, " pid=%jd observed_monotonic_ns=%" PRIu64
			" uid=%ju,%ju,%ju,%ju gid=%ju,%ju,%ju,%ju cap_eff=%s memlock_soft=",
			(intmax_t)getpid(), observed_ns, uid[0], uid[1], uid[2], uid[3],
			gid[0], gid[1], gid[2], gid[3], cap);
		if (memlock->rlim_cur == RLIM_INFINITY) fputs("infinity", out);
		else fprintf(out, "%ju", (uintmax_t)memlock->rlim_cur);
		fputs(" memlock_hard=", out);
		if (memlock->rlim_max == RLIM_INFINITY) fputs("infinity", out);
		else fprintf(out, "%ju", (uintmax_t)memlock->rlim_max);
		fputs(" cgroup_hex=", out);
		for (size_t i = 0; i < n; i++) fprintf(out, "%02x", (unsigned char)group[i]);
		fprintf(out, " cpus_allowed_list=%s", cpus);
		if (binding)
			fprintf(out, " nonce=%s boot_id=%s start_ticks=%" PRIu64,
				binding->nonce, binding->boot_id, binding->start_ticks);
	}
	fputc('\n', out);
	fflush(out);
	funlockfile(out);
	free(group);
	free(line);
	return ok ? 0 : -1;
}

/* Called by the data-path worker itself at the sender-loop boundary.
 * Failure still emits one status=unknown line. */
static inline void fb_identity(const char *mode, const char *phase)
{
	/* /proc/self/status describes the thread-group leader even when the
	 * caller is another worker; affinity is a per-thread property. */
	FILE *status = fopen("/proc/thread-self/status", "r");
	FILE *cgroup = fopen("/proc/self/cgroup", "r");
	const char *nonce = getenv("FB_RUN_NONCE");
	FILE *stat = NULL, *boot = NULL;
	struct fb_identity_binding binding = {0};
	struct rlimit memlock;
	struct timespec ts;
	uint64_t ns = 0;
	int rc = getrlimit(RLIMIT_MEMLOCK, &memlock);

	if (nonce) {
		stat = fopen("/proc/self/stat", "r");
		boot = fopen("/proc/sys/kernel/random/boot_id", "r");
		if (fb_identity_binding_read(&binding, nonce, stat, boot)) rc = -1;
	}
	if (!clock_gettime(CLOCK_MONOTONIC, &ts))
		ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
	(void)fb_identity_snapshot(stdout, mode, phase, status, cgroup, rc ? NULL : &memlock, ns,
				   nonce ? &binding : NULL);
	if (status) fclose(status);
	if (cgroup) fclose(cgroup);
	if (stat) fclose(stat);
	if (boot) fclose(boot);
}

/* 0 on success, -2 on EOF before len bytes, -1 on error. */
static inline int fb_read_full(int fd, void *buf, size_t len)
{
	char *p = buf;

	while (len) {
		ssize_t n = recv(fd, p, len, 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -1;
		if (!n)
			return -2;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static inline int fb_write_full(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len) {
		ssize_t n = send(fd, p, len, MSG_NOSIGNAL);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static inline int fb_parse_addr(const char *s, struct sockaddr_in *a)
{
	char host[64];
	const char *colon = s ? strrchr(s, ':') : NULL;

	memset(a, 0, sizeof(*a));
	a->sin_family = AF_INET;
	if (!colon || (size_t)(colon - s) >= sizeof(host))
		return -1;
	memcpy(host, s, (size_t)(colon - s));
	host[colon - s] = 0;
	a->sin_port = htons((uint16_t)atoi(colon + 1));
	return inet_pton(AF_INET, host, &a->sin_addr) == 1 ? 0 : -1;
}

static inline int fb_bind_dev(int fd, const char *dev)
{
	if (!dev)
		return 0;
	return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev, (socklen_t)strlen(dev));
}

static inline void fb_nodelay(int fd)
{
	int one = 1;

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

/* Listen on addr (bound to dev), accept exactly one connection. */
static inline int fb_accept_one(const char *addr, const char *dev)
{
	struct sockaddr_in a;
	int one = 1, lfd, fd;

	if (fb_parse_addr(addr, &a)) {
		fprintf(stderr, "fb: bad address %s\n", addr ? addr : "(none)");
		return -1;
	}
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0 || setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    fb_bind_dev(lfd, dev) || bind(lfd, (struct sockaddr *)&a, sizeof(a)) ||
	    listen(lfd, 4)) {
		perror("fb: listen");
		return -1;
	}
	do
		fd = accept(lfd, NULL, NULL);
	while (fd < 0 && errno == EINTR);
	if (fd < 0)
		perror("fb: accept");
	else
		fb_nodelay(fd);
	close(lfd);
	return fd;
}

/* Connect to addr from bind_ip (port 0) on dev, with a caller-selected
 * number of attempts when the connection is refused. */
static inline int fb_connect_attempts(const char *addr, const char *bind_ip, const char *dev, int attempts)
{
	struct sockaddr_in a, b;

	if (fb_parse_addr(addr, &a)) {
		fprintf(stderr, "fb: bad address %s\n", addr ? addr : "(none)");
		return -1;
	}
	for (int tries = 0; tries < attempts; tries++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);

		if (fd < 0 || fb_bind_dev(fd, dev)) {
			perror("fb: socket");
			return -1;
		}
		if (bind_ip) {
			char spec[80];

			snprintf(spec, sizeof(spec), "%s:0", bind_ip);
			if (fb_parse_addr(spec, &b) || bind(fd, (struct sockaddr *)&b, sizeof(b))) {
				perror("fb: bind");
				return -1;
			}
		}
		if (!connect(fd, (struct sockaddr *)&a, sizeof(a))) {
			fb_nodelay(fd);
			return fd;
		}
		if (errno != ECONNREFUSED) {
			perror("fb: connect");
			return -1;
		}
		close(fd);
		if (tries + 1 < attempts)
			usleep(100000);
	}
	fprintf(stderr, "fb: connect %s: refused after %d attempt%s\n", addr, attempts, attempts == 1 ? "" : "s");
	return -1;
}

/* Existing endpoint modes wait for the listener while it starts. */
static inline int fb_connect(const char *addr, const char *bind_ip, const char *dev)
{
	return fb_connect_attempts(addr, bind_ip, dev, 100);
}

struct fb_usage {
	double ut, st;
	uint64_t vcs, ivcs;
};

static inline struct fb_usage fb_usage_now(void)
{
	struct rusage ru;

	getrusage(RUSAGE_SELF, &ru);
	return (struct fb_usage){
		.ut = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6,
		.st = ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6,
		.vcs = (uint64_t)ru.ru_nvcsw, .ivcs = (uint64_t)ru.ru_nivcsw,
	};
}

struct fb_snap {
	uint64_t b[2], n[2], x[FB_NX];
	struct fb_usage u;
};

static inline struct fb_snap fb_snap_now(struct fb_counters *ct)
{
	struct fb_snap s;

	for (int i = 0; i < 2; i++) {
		s.b[i] = fb_get(&ct->bytes[i]);
		s.n[i] = fb_get(&ct->ops[i]);
	}
	for (int i = 0; i < FB_NX; i++)
		s.x[i] = fb_get(&ct->x[i]);
	s.u = fb_usage_now();
	return s;
}

static inline void fb_print(const char *kind, long t, const char *mode,
		     const struct fb_snap *now, const struct fb_snap *prev)
{
	static const struct fb_snap zero;

	if (!prev)
		prev = &zero;
	printf("%s", kind);
	if (t)
		printf(" t=%ld", t);
	printf(" mode=%s b0=%llu b1=%llu n0=%llu n1=%llu ut=%.3f st=%.3f vcs=%llu ivcs=%llu",
	       mode, (unsigned long long)(now->b[0] - prev->b[0]),
	       (unsigned long long)(now->b[1] - prev->b[1]),
	       (unsigned long long)(now->n[0] - prev->n[0]),
	       (unsigned long long)(now->n[1] - prev->n[1]),
	       now->u.ut - prev->u.ut, now->u.st - prev->u.st,
	       (unsigned long long)(now->u.vcs - prev->u.vcs),
	       (unsigned long long)(now->u.ivcs - prev->u.ivcs));
	for (int i = 0; i < FB_NX; i++) {
		if (!fb_xnames[i])
			continue;
		if (fb_xlevel >> i & 1)
			printf(" %s=%lld", fb_xnames[i], (long long)now->x[i]);
		else
			printf(" %s=%llu", fb_xnames[i],
			       (unsigned long long)(now->x[i] - prev->x[i]));
	}
}

static struct {
	pthread_t t;
	const char *mode;
	struct fb_counters *ct;
	int running;
} fb_rep;

/* Sleeps to every whole wall-clock second; cancellable only while asleep. */
static inline void *fb_reporter(void *arg)
{
	struct fb_snap prev = fb_snap_now(fb_rep.ct), now;

	(void)arg;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
	for (;;) {
		struct timespec ts;

		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += 1;
		ts.tv_nsec = 0;
		pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
		while (clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &ts, NULL) == EINTR)
			;
		pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
		now = fb_snap_now(fb_rep.ct);
		/* Keep a complete tick together with worker-origin identity lines. */
		flockfile(stdout);
		fb_print("tick", (long)ts.tv_sec, fb_rep.mode, &now, &prev);
		printf("\n");
		fflush(stdout);
		funlockfile(stdout);
		prev = now;
	}
	return NULL;
}

static inline void fb_reporter_start(const char *mode, struct fb_counters *ct)
{
	fb_rep.mode = mode;
	fb_rep.ct = ct;
	fb_rep.running = !pthread_create(&fb_rep.t, NULL, fb_reporter, NULL);
}

static inline void fb_reporter_stop(void)
{
	if (!fb_rep.running)
		return;
	pthread_cancel(fb_rep.t);
	pthread_join(fb_rep.t, NULL);
	fb_rep.running = 0;
}

static inline void fb_done_snapshot(const char *mode, const struct fb_snap *now, const char *extra)
{
	fb_print("done", 0, mode, now, NULL);
	printf("%s\n", extra ? extra : "");
	fflush(stdout);
}

static inline void fb_done(const char *mode, struct fb_counters *ct, const char *extra)
{
	struct fb_snap now = fb_snap_now(ct);

	fb_done_snapshot(mode, &now, extra);
}

#endif
