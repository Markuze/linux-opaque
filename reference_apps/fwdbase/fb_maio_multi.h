/* SPDX-License-Identifier: MIT */
/* One MAIO owner and independent forked importing datapath processes. */
#ifndef FB_MAIO_MULTI_H
#define FB_MAIO_MULTI_H
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "maio.h"

enum { FM_MAX = 64 };
#ifndef FM_WAITPID
#define FM_WAITPID waitpid
#endif
#ifndef FM_KILL
#define FM_KILL kill
#endif
#ifndef FM_FORK
#define FM_FORK fork
#endif
#ifndef FM_CLOSE
#define FM_CLOSE close
#endif
#ifndef FM_TERM_GRACE_NSEC
#define FM_TERM_GRACE_NSEC 3000000000ULL
#endif
#ifndef FM_KILL_GRACE_NSEC
#define FM_KILL_GRACE_NSEC 3000000000ULL
#endif
struct fm_options { unsigned int workers; const char *cpus, *prefix; };
struct fm_plan {
	unsigned int n, cpus[FM_MAX];
	char listen[FM_MAX][80], connect[FM_MAX][80];
	char log[FM_MAX][4096];
};
struct fm_shared { pthread_mutex_t lock; bool poisoned; struct maio owner; };
static struct fm_shared *fm_shared;

/* One producer lock for the owner's inherited RQ mapping. Tail is read from
 * the published ring under the lock, never cached independently per child. */
static inline int fm_refill_many_checked(struct fm_shared *s, const void *items, size_t stride, unsigned int n,
				  int (*flush)(void *), void *arg, bool (*valid)(void *), void *valid_arg)
{
	struct maio *m = &s->owner;
	int rc = pthread_mutex_lock(&s->lock);
	if (rc == EOWNERDEAD) {
		s->poisoned = true;
		pthread_mutex_consistent(&s->lock);
		pthread_mutex_unlock(&s->lock);
		return -EOWNERDEAD;
	}
	if (rc) return -rc;
	if (s->poisoned) { pthread_mutex_unlock(&s->lock); return -EOWNERDEAD; }
	for (unsigned int i = 0; i < n; i++) {
		uint64_t off; uint32_t len, head, tail;
		struct io_uring_zcrx_rqe *e;
		if (valid && !valid(valid_arg)) { rc = -EBADR; break; }
		memcpy(&off, (const char *)items + i * stride, sizeof(off));
		memcpy(&len, (const char *)items + i * stride + sizeof(off), sizeof(len));
		tail = __atomic_load_n(m->rq_tail, __ATOMIC_RELAXED);
		head = __atomic_load_n(m->rq_head, __ATOMIC_ACQUIRE);
		if (tail - head >= m->rq_entries) {
			rc = flush(arg);
			if (rc < 0) break;
			head = __atomic_load_n(m->rq_head, __ATOMIC_ACQUIRE);
			if (tail - head >= m->rq_entries) { rc = -ENOSPC; break; }
		}
		if (valid && !valid(valid_arg)) { rc = -EBADR; break; }
		e = &m->rqes[tail & (m->rq_entries - 1)];
		e->off = (off & ~IORING_ZCRX_AREA_MASK) | m->rq_area_token;
		e->len = len; e->__pad = 0;
		__atomic_store_n(m->rq_tail, tail + 1, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&s->lock);
	return rc;
}

static inline int fm_refill_many(struct fm_shared *s, const void *items, size_t stride, unsigned int n,
			  int (*flush)(void *), void *arg)
{
	return fm_refill_many_checked(s, items, stride, n, flush, arg, NULL, NULL);
}
static volatile sig_atomic_t fm_stop;
static void fm_signal(int sig) { fm_stop = sig; }

/* Strictly validate every port and CPU before installing a NIC provider. */
static int fm_addresses(const char *s, char out[FM_MAX][80], unsigned int n)
{
	const char *colon;
	char host[64], *end;
	unsigned long port;
	struct in_addr addr;
	if (!s) { for (unsigned int i = 0; i < n; i++) out[i][0] = 0; return 0; }
	colon = strrchr(s, ':');
	if (!colon || colon == s || (size_t)(colon - s) >= sizeof(host)) return -EINVAL;
	memcpy(host, s, (size_t)(colon - s)); host[colon - s] = 0;
	if (inet_pton(AF_INET, host, &addr) != 1 || colon[1] < '0' || colon[1] > '9') return -EINVAL;
	errno = 0; port = strtoul(colon + 1, &end, 10);
	if (errno || *end || !port || port > 65535 || n - 1 > 65535 - port) return -EINVAL;
	for (unsigned int i = 0; i < n; i++) snprintf(out[i], 80, "%s:%lu", host, port + i);
	return 0;
}

static int fm_plan_make(const struct fm_options *o, const char *listen, const char *connect, struct fm_plan *p)
{
	const char *s = o->cpus;
	cpu_set_t available;
	memset(p, 0, sizeof(*p));
	if (o->workers < 2 || o->workers > FM_MAX || !s || !o->prefix || !*o->prefix) return -EINVAL;
	if (sched_getaffinity(0, sizeof(available), &available)) return -errno;
	p->n = o->workers;
	for (unsigned int i = 0; i < p->n; i++) {
		char *end; unsigned long cpu;
		if (*s < '0' || *s > '9') return -EINVAL;
		errno = 0; cpu = strtoul(s, &end, 10);
		if (errno || cpu >= CPU_SETSIZE || !CPU_ISSET(cpu, &available) || (i + 1 < p->n ? *end != ',' : *end != '\0')) return -EINVAL;
		for (unsigned int j = 0; j < i; j++) if (p->cpus[j] == cpu) return -EINVAL;
		p->cpus[i] = cpu; s = end + (*end == ',');
		if (snprintf(p->log[i], sizeof(p->log[i]), "%s.%u.log", o->prefix, i) >= (int)sizeof(p->log[i])) return -ENAMETOOLONG;
	}
	if (fm_addresses(listen, p->listen, p->n) || fm_addresses(connect, p->connect, p->n)) return -EINVAL;
	return 0;
}

typedef int (*fm_worker_fn)(unsigned int, int, const char *, const char *);

static void fm_deadline(struct timespec *t, uint64_t ns)
{
	if (clock_gettime(CLOCK_MONOTONIC, t)) {
		dprintf(STDERR_FILENO, "multi: monotonic clock unavailable; cleanup uncertain\n");
		_exit(125);
	}
	t->tv_sec += ns / 1000000000ULL;
	t->tv_nsec += ns % 1000000000ULL;
	if (t->tv_nsec >= 1000000000L) { t->tv_sec++; t->tv_nsec -= 1000000000L; }
}

static bool fm_expired(const struct timespec *t)
{
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now)) {
		dprintf(STDERR_FILENO, "multi: monotonic clock unavailable; cleanup uncertain\n");
		_exit(125);
	}
	return now.tv_sec > t->tv_sec || (now.tv_sec == t->tv_sec && now.tv_nsec >= t->tv_nsec);
}

/* Owner remains alive until every child has been reaped, including on errors.
 * Logs are exclusively created; existing paths are never overwritten. */
static int fm_run(const struct fm_plan *p, const char *dev, uint64_t area, unsigned int rq,
		  fm_worker_fn worker, bool raw)
{
	struct ring ring = { .fd = -1 };
	struct maio m = {0};
	struct dp_maio_cfg cfg = { .dev = dev, .area_bytes = area, .rq_entries = rq };
	struct zcrx_ctrl ctrl = { .op = ZCRX_CTRL_EXPORT };
	struct sigaction sa = { .sa_handler = fm_signal }, oldterm, oldint, oldhup;
	int logs[FM_MAX], exported = -1, rc = 1, started = 0, remaining = 0, close_rc = 0;
	const char *reason = "setup", *close_reason = NULL;
	pid_t children[FM_MAX] = {0};
	int wait_error[FM_MAX] = {0};
	bool failed = false, stopping = false, killed = false, term_set = false, int_set = false, hup_set = false;
	bool mutex_ready = false;
	struct timespec deadline = {0};

	for (unsigned int i = 0; i < p->n; i++) logs[i] = -1;
	for (unsigned int i = 0; i < p->n; i++) {
		logs[i] = open(p->log[i], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (logs[i] < 0) { perror("multi: create flow log"); goto out; }
	}
	if (ring_init(&ring, 8, 32, 0) < 0) { ring.fd = -1; fprintf(stderr, "multi: owner ring setup failed\n"); goto out; }
	int err = maio_open(&ring, &cfg, &m);
	if (err < 0) { maio_report("multi", dev, err); goto out; }
	if (raw) {
		pthread_mutexattr_t attr;
		if (!m.region || !m.rq_head || !m.rq_tail || !m.rqes || !m.rq_entries ||
		    (m.rq_entries & (m.rq_entries - 1))) {
			fprintf(stderr, "multi: owner has no valid refill ring\n"); goto out;
		}
		fm_shared = mmap(NULL, sizeof(*fm_shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		if (fm_shared == MAP_FAILED) { fm_shared = NULL; perror("multi: shared refill"); goto out; }
		memset(fm_shared, 0, sizeof(*fm_shared));
		err = pthread_mutexattr_init(&attr);
		if (err) { fprintf(stderr, "multi: mutex attributes: %s\n", strerror(err)); goto out; }
		err = pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
		if (!err) err = pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
		if (!err) err = pthread_mutex_init(&fm_shared->lock, &attr);
		pthread_mutexattr_destroy(&attr);
		if (err) { fprintf(stderr, "multi: shared mutex: %s\n", strerror(err)); goto out; }
		mutex_ready = true;
		fm_shared->owner = m;
	}
	ctrl.zcrx_id = m.id;
	err = ring_register(&ring, IORING_REGISTER_ZCRX_CTRL, &ctrl, 0);
	if (err < 0 || ctrl.zc_export.zcrx_fd > INT32_MAX || !ctrl.zc_export.zcrx_fd) {
		fprintf(stderr, "multi: export failed: %d\n", err); goto out;
	}
	exported = (int)ctrl.zc_export.zcrx_fd;
	sigemptyset(&sa.sa_mask);
	fm_stop = 0;
	if (sigaction(SIGTERM, &sa, &oldterm)) { perror("multi: SIGTERM"); goto restore; }
	term_set = true;
	if (sigaction(SIGINT, &sa, &oldint)) { perror("multi: SIGINT"); goto restore; }
	int_set = true;
	if (sigaction(SIGHUP, &sa, &oldhup)) { perror("multi: SIGHUP"); goto restore; }
	hup_set = true;
	printf("multi workers=%u dev=%s area=%zu instance=%u\n", p->n, dev, m.area_len, m.id); fflush(stdout);
	for (unsigned int i = 0; i < p->n && !fm_stop; i++) {
		pid_t parent = getpid();
		pid_t pid = FM_FORK();
		if (pid < 0) { perror("multi: fork"); failed = true; break; }
		if (!pid) {
			cpu_set_t set;
			if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(1);
			/* This child must never use the parent's SINGLE_ISSUER ring. */
			if (raw) {
				/* Keep the owner's inherited RQ mapping, not its area or ring. */
				if (m.area && munmap(m.area, m.area_len)) _exit(1);
			} else if (maio_close_checked(&m)) _exit(1);
			ring_exit(&ring);
			if (ring.exit_error) _exit(1);
			for (unsigned int j = 0; j < p->n; j++) if (j != i) close(logs[j]);
			if (dup2(logs[i], STDOUT_FILENO) < 0 || dup2(logs[i], STDERR_FILENO) < 0) _exit(1);
			close(logs[i]);
			sigaction(SIGTERM, &oldterm, NULL); sigaction(SIGINT, &oldint, NULL); sigaction(SIGHUP, &oldhup, NULL);
			CPU_ZERO(&set); CPU_SET(p->cpus[i], &set);
			if (sched_setaffinity(0, sizeof(set), &set)) { perror("multi: CPU affinity"); _exit(1); }
			printf("flow index=%u cpu=%u listen=%s connect=%s\n", i, p->cpus[i], p->listen[i], p->connect[i]); fflush(stdout);
			err = worker(i, exported, p->listen[i], p->connect[i]);
			fflush(NULL); close(exported); _exit(err ? 1 : 0);
		}
		children[i] = pid; started++; remaining++;
		printf("flow index=%u pid=%ld cpu=%u listen=%s connect=%s log=%s\n", i, (long)pid, p->cpus[i], p->listen[i], p->connect[i], p->log[i]); fflush(stdout);
	}
	if (started != (int)p->n) failed = true;
	while (remaining) {
		for (unsigned int i = 0; i < p->n; i++) if (children[i]) {
			int status; pid_t got = wait_error[i] ? 0 : FM_WAITPID(children[i], &status, WNOHANG);
			if (got == children[i]) {
				printf("flow_exit index=%u status=%d\n", i, status); fflush(stdout);
				if (!WIFEXITED(status) || WEXITSTATUS(status)) failed = true;
				children[i] = 0; remaining--;
			} else if (got < 0 && errno != EINTR) {
				/* Lost wait ownership is uncertain, not proof of exit. Do not
				 * signal a PID which might no longer identify our child. */
				wait_error[i] = errno; failed = true;
			}
		}
		if (!remaining) break;
		if ((fm_stop || failed) && !stopping) {
			stopping = true; fm_deadline(&deadline, FM_TERM_GRACE_NSEC);
			for (unsigned int i = 0; i < p->n; i++) if (children[i] && !wait_error[i]) FM_KILL(children[i], SIGTERM);
		}
		if (stopping && fm_expired(&deadline)) {
			if (!killed) {
				killed = true;
				for (unsigned int i = 0; i < p->n; i++) if (children[i] && !wait_error[i]) FM_KILL(children[i], SIGKILL);
				fm_deadline(&deadline, FM_KILL_GRACE_NSEC);
			} else {
				for (unsigned int i = 0; i < p->n; i++) if (children[i])
					dprintf(STDERR_FILENO, "multi: cleanup uncertain index=%u pid=%ld state=unreaped wait_errno=%d\n",
						i, (long)children[i], wait_error[i]);
				/* Never unmap shared state as if the child were gone. The
				 * kernel closes this process's refs; an unreaped child can
				 * retain its own mappings and IFQ refs until it really exits. */
				_exit(125);
			}
		}
		if (remaining) { struct timespec pause = { .tv_nsec = 10000000 }; nanosleep(&pause, NULL); }
	}
	{
		struct dp_maio_stat stats;
		if (!m.stats) printf("multi_stats scope=instance status=unavailable\n");
		else {
			maio_snapshot(&m, &stats);
			printf("multi_stats scope=instance status=ok copy_bytes=%llu copy_count=%llu fallback_pages=%llu exhaust_count=%llu limbo_enter=%llu limbo_leave=%llu\n",
			       (unsigned long long)stats.copy_bytes, (unsigned long long)stats.copy_count,
			       (unsigned long long)stats.fallback_pages, (unsigned long long)stats.exhaust_count,
			       (unsigned long long)stats.limbo_enter, (unsigned long long)stats.limbo_leave);
		}
	}
	rc = failed || fm_stop ? 1 : 0;
	reason = fm_stop ? "signal" : failed ? "worker" : "none";
restore:
	if (term_set) sigaction(SIGTERM, &oldterm, NULL);
	if (int_set) sigaction(SIGINT, &oldint, NULL);
	if (hup_set) sigaction(SIGHUP, &oldhup, NULL);
out:
	if (exported >= 0 && FM_CLOSE(exported) && !close_rc) { close_rc = -errno; close_reason = "export_close"; }
	if (fm_shared) {
		if (mutex_ready) {
			int err = pthread_mutex_destroy(&fm_shared->lock);
			if (err && !close_rc) { close_rc = -err; close_reason = "shared_mutex"; }
		}
		if (munmap(fm_shared, sizeof(*fm_shared)) && !close_rc) { close_rc = -errno; close_reason = "shared_unmap"; }
		fm_shared = NULL;
	}
	err = maio_close_checked(&m);
	if (err && !close_rc) { close_rc = err; close_reason = "maio_close"; }
	if (ring.fd >= 0) {
		ring_exit(&ring);
		if (ring.exit_error && !close_rc) { close_rc = ring.exit_error; close_reason = "ring_close"; }
	}
	for (unsigned int i = 0; i < p->n; i++) {
		if (logs[i] >= 0 && FM_CLOSE(logs[i]) && !close_rc) { close_rc = -errno; close_reason = "log_close"; }
	}
	if (close_rc) rc = 1;
	bool worker_and_close = close_reason && failed;
	printf("multi_end status=%s reason=%s%s%s signal=%d started=%d close_checked=1 close_checked_rc=%d\n",
	       rc ? "fail" : "ok", worker_and_close ? "worker" : close_reason ? close_reason : reason,
	       worker_and_close ? "," : "", worker_and_close ? close_reason : "", (int)fm_stop, started, close_rc);
	fflush(stdout);
	return rc;
}
#endif
