/* SPDX-License-Identifier: MIT */
/*
 * dp.c: the backend-independent half of libdp. Owns the ring, the
 * request records and their cap, the values, the synthesized event FIFO,
 * multishot accept, the connection lifecycle and dp_close()'s drain.
 * See dp_internal.h for the backend boundary.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <malloc.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "dp.h"
#include "dp_internal.h"
#include "dp_rx_wait_internal.h"
#include "dp_tx_wait_internal.h"
#include "ring.h"

static uint64_t page_size(void)
{
	static uint64_t ps;

	if (!ps) {
		long v = sysconf(_SC_PAGESIZE);

		ps = v > 0 ? (uint64_t)v : 4096;
	}
	return ps;
}

uint64_t dp_page_round_up(uint64_t bytes)
{
	return (bytes + page_size() - 1) & ~(page_size() - 1);
}

uint64_t dp_page_round_down(uint64_t bytes)
{
	return bytes & ~(page_size() - 1);
}

static int cfg_fail(const char *fmt, ...)
{
	va_list ap;

	fputs("libdp: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	return -EINVAL;
}

/* ---- the synthetic event FIFO ---- */

static int fifo_init(struct dp_event_fifo *f)
{
	f->mask = 1023;
	f->head = f->tail = 0;
	f->ev = calloc(f->mask + 1, sizeof(*f->ev));
	return f->ev ? 0 : -ENOMEM;
}

static void fifo_free(struct dp_event_fifo *f)
{
	free(f->ev);
	memset(f, 0, sizeof(*f));
}

static int fifo_grow(struct dp_event_fifo *f)
{
	struct dp_event *nev;
	unsigned int size = (f->mask + 1) * 2, i, n = 0;

	nev = calloc(size, sizeof(*nev));
	if (!nev)
		return -ENOMEM;
	for (i = f->head; i != f->tail; i++)
		nev[n++] = f->ev[i & f->mask];
	free(f->ev);
	f->ev = nev;
	f->mask = size - 1;
	f->head = 0;
	f->tail = n;
	return 0;
}

/* The kernel's CQ overflow counter counts CQEs actually dropped, not merely
 * the overflow list being nonempty. It can expose loss even when a positive
 * submission count masks the wait error. A ring is never trusted again once
 * either indication is observed. A STREAM_STAT protocol violation also makes
 * the ring untrustworthy, but is kept distinct from actual dropped CQEs. */
bool dp_cq_lost(struct dp *dp, int rc)
{
	if (rc == -EBADR || (dp->ring.cq_overflow &&
	    __atomic_load_n(dp->ring.cq_overflow, __ATOMIC_ACQUIRE)))
		dp->cq_lost = true;
	return dp->cq_lost || dp->stream_stat_more;
}

static bool dp_stream_cq_lost(struct dp *dp)
{
	return dp->stream_stat_more || (dp->recv_stream_used && dp_cq_lost(dp, 0));
}

void dp_event_push(struct dp *dp, uint64_t tag, int32_t res, uint32_t flags,
		   uint64_t extra0, uint64_t extra1)
{
	struct dp_event *e;

	if (dp->fifo.tail - dp->fifo.head > dp->fifo.mask &&
	    fifo_grow(&dp->fifo)) {
		/* A staged operation must never lose its completion.  There is no
		 * useful recovery after the reserved completion queue cannot grow,
		 * so fail closed instead of silently corrupting the protocol. */
		fprintf(stderr, "libdp: completion FIFO allocation failed\n");
		abort();
	}
	e = &dp->fifo.ev[dp->fifo.tail & dp->fifo.mask];
	e->tag = tag;
	e->res = res;
	e->flags = flags;
	e->extra[0] = extra0;
	e->extra[1] = extra1;
	dp->fifo.tail++;
}

static bool fifo_pop(struct dp *dp, struct dp_event *ev)
{
	struct dp_event *e;

	if (dp->fifo.head == dp->fifo.tail)
		return false;
	e = &dp->fifo.ev[dp->fifo.head & dp->fifo.mask];
	*ev = *e;
	dp->fifo.head++;
	return true;
}

/* On CQ loss no event may escape as a successful stream result. Keep the
 * FIFO intact if loss appears while copying a batch. */
static int fifo_pop_checked(struct dp *dp, struct dp_event *ev, int max)
{
	unsigned int head = dp->fifo.head;
	int n = 0;

	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	while (n < max && fifo_pop(dp, &ev[n])) n++;
	if (dp_cq_lost(dp, 0)) {
		dp->fifo.head = head;
		return dp_cq_failure(dp);
	}
	return n;
}

/* ---- request records ---- */

static void req_recycle(struct dp_req *r)
{
	struct dp_conn *c = r->c;
	struct dp *dp = r->dp;

	dp->n_req--;
	if (c)
		c->n_req--;
	if (r->flags & DP_REQ_HDR_ONLY) {
		/* no vec block: not for the freelist, where the next dp_sendv would take it
		 * and write past its end */
		free(r);
	} else {
		dp_req_zero(r);
		r->dp = dp;
		r->priv.r[0] = dp->req_free;
		dp->req_free = r;
	}
	if (c)
		dp_conn_check_terminal(c);
}

/* The record is logically finished; recycle once its holds drain. */
void dp_req_free(struct dp_req *r)
{
	r->done = true;
	if (r->holds) {
		r->priv.r[0] = r->dp->dead_reqs;
		r->dp->dead_reqs = r;
		return;
	}
	req_recycle(r);
}

static void req_free_list_destroy(struct dp *dp)
{
	while (dp->req_free) {
		struct dp_req *r = dp->req_free;

		dp->req_free = r->priv.r[0];
		free(r);
	}
}

static void req_unhold(struct dp_req *target)
{
	if (target->holds && !--target->holds && target->done)
		req_recycle(target);
}

struct dp_req *dp_req_alloc_int(struct dp *dp, uint32_t kind, struct dp_conn *c,
				uint64_t tag)
{
	struct dp_req *r = dp->req_free;

	if (r) {
		dp->req_free = r->priv.r[0];
		dp_req_zero(r);
	} else {
		r = calloc(1, sizeof(*r));
		if (!r)
			return NULL;
	}
	r->kind = kind;
	r->dp = dp;
	r->c = c;
	r->tag = tag;
	dp->n_req++;
	if (c)
		c->n_req++;
	return r;
}

struct dp_req *dp_req_alloc(struct dp *dp, uint32_t kind, struct dp_conn *c,
			    uint64_t tag)
{
	if (dp->n_req >= dp->max_req)
		return NULL;
	return dp_req_alloc_int(dp, kind, c, tag);
}

struct io_uring_sqe *dp_sqe_next(struct dp *dp)
{
	return ring_sqe(&dp->ring);
}

int dp_ring_submit(struct dp *dp, unsigned int wait_nr)
{
#ifdef DP_TEST_GROUP_WAIT_HOOK
	unsigned int before = dp->group ? ring_sq_pending(&dp->ring) : 0;
#endif
	int rc = ring_submit(&dp->ring, wait_nr);

	dp_cq_lost(dp, rc);
	if (rc > 0)
		dp->ct.submits++;
#ifdef DP_TEST_GROUP_WAIT_HOOK
	if (dp->group) {
		extern void dp_test_group_enter_observed(struct dp *, int, unsigned int, unsigned int, unsigned int);
		dp_test_group_enter_observed(dp, rc, before, ring_sq_pending(&dp->ring), ring_cq_ready(&dp->ring));
	}
#endif
	return rc;
}

/* ---- internal cancel ---- */

int dp_cancel_req(struct dp_req *target)
{
	struct dp *dp = target->dp;
	struct dp_req *r = dp_req_alloc_int(dp, DP_REQ_CANCEL, target->c, 0);
	struct io_uring_sqe *sqe;

	if (target->flags & DP_REQ_CANCELING)
		return 0;
	if (!r)
		return -ENOMEM;
	sqe = ring_sqe(&dp->ring);
	if (!sqe) {
		r->done = true;
		req_recycle(r);
		return -EBUSY;
	}
	target->holds++;
	target->flags |= DP_REQ_CANCELING;
	r->priv.r[0] = target;
	sqe->opcode = IORING_OP_ASYNC_CANCEL;
	sqe->fd = -1;
	sqe->addr = (uintptr_t)target;
	sqe->user_data = (uintptr_t)r;
	return 0;
}

/* ---- values ---- */

/* Called with values_lock held; registration and descriptor closure use the
 * same lock, so a notifier cannot write to a closed or recycled descriptor. */
static void group_notify_locked(struct dp_group *g)
{
	uint64_t one = 1;
	int saved = errno;

	for (struct dp *dp = g->workers; dp; dp = dp->group_next) {
		ssize_t n;
		do { n = write(dp->group_wake_fd, &one, sizeof(one)); } while (n < 0 && errno == EINTR);
		/* EAGAIN means the counter is already readable. Any other failure
		 * means the internal descriptor lifetime invariant was broken. */
		if (n != sizeof(one) && !(n < 0 && errno == EAGAIN)) {
			fprintf(stderr, "libdp: group wake eventfd failed\n");
			abort();
		}
	}
	errno = saved;
}

void dp_group_notify(struct dp_group *g)
{
	pthread_mutex_lock(&g->values_lock);
#ifdef DP_TEST_GROUP_WAIT_HOOK
	extern void dp_test_group_user_notify(struct dp_group *, unsigned int);
	dp_test_group_user_notify(g, 3); /* explicit notification */
#endif
	group_notify_locked(g);
	pthread_mutex_unlock(&g->values_lock);
}

/* The budget and its hysteresis are one transition under the group lock.
 * Atomic loads allow lock-free, observational statistics. */
static void copy_capacity_mode(struct dp *dp, uint64_t capacity)
{
	if (capacity >= dp->cfg.high_watermark)
		__atomic_store_n(&dp->group->copy_memory_mode, 1, __ATOMIC_RELAXED);
	else if (capacity <= dp->cfg.low_watermark)
		__atomic_store_n(&dp->group->copy_memory_mode, 0, __ATOMIC_RELAXED);
}

int dp_copy_reserve_locked(struct dp *dp, uint64_t bytes)
{
	struct dp_group *g = dp->group;
	uint64_t old;

	if (!bytes) return 0;
	old = __atomic_load_n(&g->copy_capacity, __ATOMIC_RELAXED);
	if (old > dp->cfg.allowance || bytes > dp->cfg.allowance - old)
		return -ENOBUFS;
	__atomic_store_n(&g->copy_capacity, old + bytes, __ATOMIC_RELAXED);
	return 0;
}

void dp_copy_rollback_locked(struct dp *dp, uint64_t bytes)
{
	struct dp_group *g = dp->group;
	uint64_t old;

	if (!bytes) return;
	old = __atomic_load_n(&g->copy_capacity, __ATOMIC_RELAXED);
	if (old < bytes) abort();
	__atomic_store_n(&g->copy_capacity, old - bytes, __ATOMIC_RELAXED);
}

void dp_copy_commit_locked(struct dp *dp)
{
	copy_capacity_mode(dp, __atomic_load_n(&dp->group->copy_capacity, __ATOMIC_RELAXED));
}

int dp_copy_reserve(struct dp *dp, uint64_t bytes)
{
	struct dp_group *g = dp->group;
	int rc;

	if (!g || !bytes) return 0;
	pthread_mutex_lock(&g->values_lock);
	rc = dp_copy_reserve_locked(dp, bytes);
	if (!rc) dp_copy_commit_locked(dp);
	pthread_mutex_unlock(&g->values_lock);
	return rc;
}

void dp_copy_release(struct dp *dp, uint64_t bytes)
{
	struct dp_group *g = dp->group;

	if (!g || !bytes) return;
	pthread_mutex_lock(&g->values_lock);
	dp_copy_rollback_locked(dp, bytes);
	dp_copy_commit_locked(dp);
#ifdef DP_TEST_GROUP_WAIT_HOOK
	extern void dp_test_group_user_notify(struct dp_group *, unsigned int);
	dp_test_group_user_notify(g, 2); /* real released capacity */
#endif
	group_notify_locked(g);
	pthread_mutex_unlock(&g->values_lock);
}

struct dp_value *dp_value_new(struct dp *dp, uint64_t len, uint32_t flags,
			      void *buf, bool owns_buf)
{
	struct dp_value *v = calloc(1, sizeof(*v));

	if (!v)
		return NULL;
	v->dp = dp->group ? NULL : dp;
	v->group = dp->group;
	v->len = len;
	v->flags = flags;
	v->refs = 1;
	v->buf = buf;
	v->owns_buf = owns_buf;
	if (v->group) {
		struct dp_group *g = v->group;
		pthread_mutex_lock(&g->values_lock);
		v->next = g->values;
		if (v->next) v->next->prev = v;
		g->values = v;
		__atomic_add_fetch(&g->bytes_held, len, __ATOMIC_RELAXED);
		__atomic_add_fetch(&g->n_values, 1, __ATOMIC_RELAXED);
		pthread_mutex_unlock(&g->values_lock);
		dp->ct.values_created++;
		return v;
	}
	v->next = dp->values;
	if (v->next)
		v->next->prev = v;
	dp->values = v;
	dp->bytes_held += len;
	dp->n_values++;
	dp->ct.values_created++;
	return v;
}

void dp_value_unref(struct dp_value *v)
{
	struct dp *dp;

	if (v->group) {
		struct dp_group *g = v->group;
		pthread_mutex_lock(&g->values_lock);
		if (__atomic_sub_fetch(&v->refs, 1, __ATOMIC_ACQ_REL)) {
			pthread_mutex_unlock(&g->values_lock);
			return;
		}
#ifdef DP_TEST_VALUE_UNREF_HOOK
		{
			extern void dp_test_final_unref_locked(struct dp_group *);
			dp_test_final_unref_locked(g);
		}
#endif
		v->garbage_next = g->garbage;
		g->garbage = v;
		g->garbage_pending++;
#ifdef DP_TEST_GROUP_WAIT_HOOK
		extern void dp_test_group_user_notify(struct dp_group *, unsigned int);
		dp_test_group_user_notify(g, 1); /* final value put */
#endif
		group_notify_locked(g);
		pthread_mutex_unlock(&g->values_lock);
		return;
	}
	dp = v->dp;

	if (--v->refs)
		return;
	dp->ct.values_released++;
	dp->bytes_held -= v->len;
	dp->n_values--;
	if (v->prev)
		v->prev->next = v->next;
	else
		dp->values = v->next;
	if (v->next)
		v->next->prev = v->prev;
	dp->ops->value_free(v);
	free(v);
}

/* Only a ring's owner calls this. Zero-ref values are private after removal
 * from the queue, so the backend may use this ring to stage its FREE. */
void dp_group_collect(struct dp *dp)
{
	struct dp_group *g = dp->group;
	struct dp_value *v;

	if (!g) return;
	for (;;) {
		pthread_mutex_lock(&g->values_lock);
		v = g->garbage;
		if (v) {
			g->garbage = v->garbage_next;
			if (v->prev) v->prev->next = v->next;
			else g->values = v->next;
			if (v->next) v->next->prev = v->prev;
			__atomic_sub_fetch(&g->bytes_held, v->len, __ATOMIC_RELAXED);
			__atomic_sub_fetch(&g->n_values, 1, __ATOMIC_RELAXED);
		}
		pthread_mutex_unlock(&g->values_lock);
		if (!v) break;
#ifdef DP_TEST_GROUP_WAIT_HOOK
		extern void dp_test_group_collect_popped(struct dp_group *);
		dp_test_group_collect_popped(g);
#endif
		v->dp = dp;
		dp->ct.values_released++;
		dp->ops->value_free(v);
		free(v);
		pthread_mutex_lock(&g->values_lock);
		if (!g->garbage_pending)
			abort();
		g->garbage_pending--;
		pthread_mutex_unlock(&g->values_lock);
	}
}

/* ---- registered files ---- */

/*
 * The ring's table of registered files: one sparse table, made at dp_open(), a slot for each connection that can be live.
 * A connection is a descriptor, so the connections the process can have are the descriptors it may open
 * (RLIMIT_NOFILE), and that is the size of the table, no larger than DP_FIXED_MAX: slots beyond it are memory (the kernel's
 * table, a word each, and ours, another) for a connection count no store reaches. The 65,537th connection and the ones
 * after it name their descriptors: slower for each request, never refused. Anything the kernel refuses leaves no table, and
 * every connection then names its descriptor. A build can set DP_FIXED_MAX (-D): the tests that fill the table do.
 */
#ifndef DP_FIXED_MAX
#define DP_FIXED_MAX	65536u
#endif

static unsigned int fixed_table_size(void)
{
	unsigned int n = DP_FIXED_MAX;
	struct rlimit rl;

	if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur != RLIM_INFINITY && n > rl.rlim_cur)
		n = (unsigned int)rl.rlim_cur;
	return n;
}

static void fixed_init(struct dp *dp)
{
	struct io_uring_rsrc_register reg = { .flags = IORING_RSRC_REGISTER_SPARSE };
	unsigned int n, i;
	uint32_t *stack;

	if (!dp->cfg.fixed_files)
		return;
	n = fixed_table_size();
	if (!n)
		return;
	stack = malloc(n * sizeof(*stack));
	if (!stack)
		return;
	reg.nr = n;
	if (ring_register(&dp->ring, IORING_REGISTER_FILES2, &reg, sizeof(reg)) < 0) {
		free(stack);
		return;
	}
	for (i = 0; i < n; i++)
		stack[i] = n - 1 - i;		/* slot 0 is the first to be taken */
	dp->fixed_free = stack;
	dp->fixed_nfree = n;
}

/*
 * Put the connection's socket in a free slot. Best effort: with no table, no free slot or an error from the kernel (a descriptor it
 * does not know, no memory), the connection keeps its descriptor and its requests fail or not as they always did.
 */
static void fixed_register(struct dp_conn *c)
{
	struct dp *dp = c->dp;
	struct io_uring_rsrc_update up;
	int32_t fd = c->fd;
	uint32_t slot;

	if (!dp->fixed_nfree)
		return;
	slot = dp->fixed_free[dp->fixed_nfree - 1];
	up = (struct io_uring_rsrc_update){ .offset = slot, .data = (uintptr_t)&fd };
	if (ring_register(&dp->ring, IORING_REGISTER_FILES_UPDATE, &up, 1) != 1)
		return;
	dp->fixed_nfree--;
	c->fixed = true;
	c->slot = slot;
}

/*
 * Empty the connection's slot, which lets the ring's reference to the socket go: until then closing the descriptor does not close the
 * socket. Called when no request of the connection is left (a slot is read when a request is submitted, so an SQE that
 * outlived it would reach the next connection's socket) and before the descriptor is closed. The slot is free for the next
 * registration whatever the answer: a registration replaces what a slot holds.
 */
static void fixed_release(struct dp_conn *c)
{
	struct dp *dp = c->dp;
	struct io_uring_rsrc_update up;
	int32_t none = -1;
	int rc;

	if (!c->fixed)
		return;
	if (c->n_req)		/* an SQE could still be waiting to read the slot: it would reach the next connection's socket */
		abort();
	up = (struct io_uring_rsrc_update){ .offset = c->slot, .data = (uintptr_t)&none };
	rc = ring_register(&dp->ring, IORING_REGISTER_FILES_UPDATE, &up, 1);
	if (rc != 1) {
		fprintf(stderr, "libdp: emptying slot %u of the ring's file table failed: the peer sees no close until the slot is "
			"reused or the ring ends\n", c->slot);
		if (!dp->close_error) dp->close_error = rc < 0 ? rc : -EIO;
	}
	dp->fixed_free[dp->fixed_nfree++] = c->slot;
	c->fixed = false;
}

bool dp_conn_fixed(const struct dp_conn *c)
{
	return c->fixed;
}

/* ---- connection lifecycle ---- */

void dp_conn_finish(struct dp_conn *c)
{
	if (c->state != DP_CONN_CLOSING)
		return;
	if (c->group_stream_counted) {
		__atomic_sub_fetch(&c->dp->group->copy_streams, 1, __ATOMIC_RELAXED);
		c->group_stream_counted = false;
	}
	fixed_release(c);
	if (c->fd >= 0) {
		if (close(c->fd) && !c->dp->close_error) c->dp->close_error = -errno;
		c->fd = -1;
	}
	c->state = DP_CONN_TERMINAL;
	dp_event_push(c->dp, c->tag, c->rx_errno, 0, 0, 0);
}

void dp_conn_check_terminal(struct dp_conn *c)
{
	if (c->state == DP_CONN_CLOSING && !c->n_req && c->close_done)
		dp_conn_finish(c);
}

static int conn_new(struct dp *dp, int fd, uint64_t tag, struct dp_conn **out)
{
	struct dp_conn *c = calloc(1, sizeof(*c));

	if (!c)
		return -ENOMEM;
	c->dp = dp;
	c->state = DP_CONN_ATTACHING;
	c->fd = fd;
	c->tag = tag;
	c->prev = dp->conns_tail;
	if (dp->conns_tail)
		dp->conns_tail->next = c;
	else
		dp->conns = c;
	dp->conns_tail = c;
	*out = c;
	return 0;
}

/* A connection is going: the prepared vectors made for it send nowhere (-ENOTCONN), and are still the caller's to free. */
static void vsends_detach(struct dp *dp, const struct dp_conn *c)
{
	for (struct dp_vsend *p = dp->vsends; p; p = p->next)
		if (p->c == c)
			p->c = NULL;
}

static unsigned int conn_live(const struct dp *dp)
{
	unsigned int n = 0;

	for (const struct dp_conn *c = dp->conns; c; c = c->next)
		if (c->state != DP_CONN_TERMINAL)
			n++;
	return n;
}

/* ---- configuration ---- */

static int dp_fill_cfg(const struct dp_cfg *user, struct dp_eff_cfg *cfg)
{
	const uint64_t headroom_min = 4ull << 20;
	const uint64_t reserve_def = 4ull << 20;

	memset(cfg, 0, sizeof(*cfg));
	cfg->mem = user->mem ? user->mem : (1ull << 30);
	cfg->mem = dp_page_round_up(cfg->mem);
	if (cfg->mem < page_size())
		return cfg_fail("hard_limit %llu is below one page",
				(unsigned long long)cfg->mem);
	if (user->compact_headroom) {
		cfg->compact_headroom = user->compact_headroom;
	} else {
		cfg->compact_headroom = cfg->mem / 16;
		if (cfg->compact_headroom < headroom_min)
			cfg->compact_headroom = headroom_min;
	}
	cfg->compact_headroom = dp_page_round_up(cfg->compact_headroom);
	cfg->reply_reserve = dp_page_round_up(user->reply_reserve ?: reserve_def);

	if (cfg->compact_headroom >= cfg->mem)
		return cfg_fail("compact_headroom %llu is not below hard_limit %llu",
			(unsigned long long)cfg->compact_headroom,
			(unsigned long long)cfg->mem);
	if (cfg->reply_reserve >= cfg->mem - cfg->compact_headroom)
		return cfg_fail("budget too small: hard_limit %llu minus "
				"compact_headroom %llu leaves %llu for a reply "
				"reserve of %llu; raise mem or lower the "
				"headroom and reserve",
				(unsigned long long)cfg->mem,
				(unsigned long long)cfg->compact_headroom,
				(unsigned long long)(cfg->mem - cfg->compact_headroom),
				(unsigned long long)cfg->reply_reserve);
	cfg->allowance = cfg->mem - cfg->compact_headroom - cfg->reply_reserve;
	if (cfg->allowance < page_size())
		return cfg_fail("capture allowance %llu is below one page",
				(unsigned long long)cfg->allowance);

	cfg->high_watermark = user->high_watermark ?
		dp_page_round_down(user->high_watermark) :
		dp_page_round_down(cfg->allowance * 9 / 10);
	cfg->low_watermark = user->low_watermark ?
		dp_page_round_down(user->low_watermark) :
		dp_page_round_down(cfg->allowance * 4 / 5);
	if (cfg->high_watermark > cfg->allowance)
		return cfg_fail("high_watermark %llu exceeds the capture "
				"allowance %llu",
				(unsigned long long)cfg->high_watermark,
				(unsigned long long)cfg->allowance);
	if (cfg->high_watermark <= cfg->low_watermark)
		return cfg_fail("high_watermark %llu must exceed "
				"low_watermark %llu",
				(unsigned long long)cfg->high_watermark,
				(unsigned long long)cfg->low_watermark);
	if (cfg->low_watermark < page_size())
		return cfg_fail("low_watermark %llu is below one page",
				(unsigned long long)cfg->low_watermark);

	cfg->max_object_size = user->max_object_size ?: (64u << 20);	/* a default: any size the kernel takes is accepted */
	cfg->rx_buf = user->rx_buf ?: (256u << 10);
	if (cfg->rx_buf < (16u << 10))
		return cfg_fail("rx_buf %u is below 16 KiB", cfg->rx_buf);
	cfg->sq_entries = user->sq_entries ?: 4096;
	cfg->cq_entries = user->cq_entries ?: 16384;
	if (cfg->cq_entries < cfg->sq_entries)
		return cfg_fail("cq_entries %u below sq_entries %u",
				cfg->cq_entries, cfg->sq_entries);
	/* Provisional until ring_init reports the actual CQ size (which can be rounded). */
	cfg->max_requests = cfg->cq_entries / 2;
	cfg->fixed_files = !user->no_fixed_file;
	cfg->auto_compact = user->auto_compact;
	cfg->compact_bytes_per_second = user->compact_bytes_per_second;
	cfg->compact_burst_bytes = user->compact_burst_bytes;
	cfg->compact_max_temporary = user->compact_max_temporary;
	if (cfg->auto_compact) {
		/* SET_POLICY rejects an enabled zero-rate policy. Zero selects
		 * one store budget/s, one store budget burst, and the reserved
		 * compaction headroom as the temporary-allocation ceiling. */
		if (!cfg->compact_bytes_per_second)
			cfg->compact_bytes_per_second = cfg->mem;
		if (!cfg->compact_burst_bytes)
			cfg->compact_burst_bytes = cfg->mem;
		if (!cfg->compact_max_temporary)
			cfg->compact_max_temporary = cfg->compact_headroom;
	}
	/* The store binds a MAIO instance: dev, nodev or import_fd asks for it, nothing else does. */
	if (user->maio.dev || user->maio.nodev || user->maio.import_fd > 0) {
		const struct dp_maio_cfg *m = &user->maio;
		uint64_t rq;

		if (user->backend != DP_BACKEND_OPAQUE)
			return cfg_fail("a MAIO binding needs the opaque backend");
		if (m->import_fd > 0) {
			if (m->dev || m->nodev || m->area_bytes || m->rq_entries)
				return cfg_fail("an imported MAIO instance takes no dev, nodev, area_bytes or "
						"rq_entries: the exporter decided them");
			cfg->maio_import_fd = m->import_fd;
		} else {
			if (m->nodev == (m->dev != NULL))
				return cfg_fail("a MAIO instance is registered on a device (dev) or on none "
						"(nodev), not on both and not on neither");
			if (m->dev && (!*m->dev || strlen(m->dev) >= sizeof(cfg->maio_dev)))
				return cfg_fail("MAIO dev '%s' is not an interface name", m->dev);
			cfg->maio_area = m->area_bytes ? m->area_bytes : MAIO_AREA_DEFAULT;
			if (cfg->maio_area % page_size())
				return cfg_fail("MAIO area_bytes %llu is not a multiple of the page size %llu",
						(unsigned long long)cfg->maio_area,
						(unsigned long long)page_size());
			rq = m->rq_entries ? m->rq_entries : MAIO_RQ_DEFAULT;
			if (rq > MAIO_RQ_MAX)
				return cfg_fail("MAIO rq_entries %u is above the kernel's %d", m->rq_entries,
						MAIO_RQ_MAX);
			while (rq & (rq - 1))	/* the kernel rounds up to a power of two */
				rq += rq & -rq;
			cfg->maio_rq = (uint32_t)rq;
			cfg->maio_nodev = m->nodev;
			if (m->dev)
				memcpy(cfg->maio_dev, m->dev, strlen(m->dev) + 1);
		}
		cfg->maio = true;
	}
	return 0;
}

/* ---- shared CQE translation ---- */

static void accept_unlink(struct dp *dp, struct dp_req *r)
{
	struct dp_req **p = &dp->accepts;

	while (*p && *p != r)
		p = &(*p)->priv.r[1];
	if (*p)
		*p = r->priv.r[1];
}

static void accept_complete(struct dp_req *r, const struct ring_event *ev)
{
	uint64_t tag = r->tag;
	uint32_t flags = (ev->flags & IORING_CQE_F_MORE) ? DP_EV_MORE : 0;

	if (ev->res >= 0) {
		int one = 1;

		setsockopt(ev->res, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	}
	if (!(ev->flags & IORING_CQE_F_MORE)) {
		accept_unlink(r->dp, r);
		dp_req_free(r);
	}
	dp_event_push(r->dp, tag, ev->res, flags, 0, 0);
}

static void cancel_complete(struct dp_req *r, const struct ring_event *ev)
{
	struct dp_req *target = r->priv.r[0];

	(void)ev;
	if (target)
		req_unhold(target);
	dp_req_free(r);
}

void dp_dispatch_cqe(struct dp *dp, const struct ring_event *ev)
{
	struct dp_req *r = (struct dp_req *)(uintptr_t)ev->tag;

	switch (r->kind) {
	case DP_REQ_ACCEPT:
		accept_complete(r, ev);
		break;
	case DP_REQ_CANCEL:
		cancel_complete(r, ev);
		break;
	default:
		dp->ops->complete(r, ev);
		break;
	}
}

void dp_drain_cqes(struct dp *dp)
{
	struct ring_event ev;

	while (!dp->stream_stat_more && ring_peek(&dp->ring, &ev))
		dp_dispatch_cqe(dp, &ev);
}

/* ---- lifecycle ---- */

static int dp_open_internal(const struct dp_cfg *cfg, struct dp **out,
			    struct dp_group *group, int wake_fd)
{
	struct dp *dp;
	int rc;

	if (!cfg || !out)
		return -EINVAL;
	switch (cfg->backend) {
	case DP_BACKEND_COPY:
		break;
#ifdef DP_HAVE_OPAQUE
	case DP_BACKEND_OPAQUE:
		break;
#endif
	default:
		fprintf(stderr, "libdp: backend %d is not built into this "
			"binary\n", cfg->backend);
		return -EINVAL;
	}

	dp = calloc(1, sizeof(*dp));
	if (!dp)
		return -ENOMEM;
	dp->group = group;
	rc = dp_fill_cfg(cfg, &dp->cfg);
	if (rc) {
		free(dp);
		return rc;
	}
	dp->backend = cfg->backend;
#ifdef DP_HAVE_OPAQUE
	dp->ops = cfg->backend == DP_BACKEND_OPAQUE ? &dp_opaque_ops :
						      &dp_copy_ops;
#else
	dp->ops = &dp_copy_ops;
#endif
	rc = fifo_init(&dp->fifo);
	if (rc) {
		free(dp);
		return rc;
	}
	rc = ring_init(&dp->ring, dp->cfg.sq_entries, dp->cfg.cq_entries, 0);
	if (rc) {
		fifo_free(&dp->fifo);
		free(dp);
		return rc;
	}
	if (group) {
		/* Normal, not ASYNC: deferred local task work must signal too. */
		rc = ring_register(&dp->ring, IORING_REGISTER_EVENTFD, &wake_fd, 1);
		if (rc < 0) {
			ring_exit(&dp->ring);
			fifo_free(&dp->fifo);
			free(dp);
			return rc;
		}
	}
	/* Half the actual CQ reserves headroom for pressure CQEs (E08); multishot
	 * CQEs can still fill it, so this is not a guarantee against a full CQ.
	 * Do not retain a smaller bound merely because the CQ was rounded up. */
	dp->cfg.max_requests = dp->max_req = dp->ring.cq_entries / 2;
	fixed_init(dp);

	rc = dp->ops->open(dp);
	if (rc) {
		if (dp->open_quarantined) {
			/* A setup SQE may still access its heap arguments after ring
			 * release. Retain the whole unpublished dp until worker exit. */
			ring_exit(&dp->ring);
			fprintf(stderr, "libdp: setup request not retired; resources quarantined until worker exit\n");
			return rc;
		}
		if (group) (void)ring_register(&dp->ring, IORING_UNREGISTER_EVENTFD, NULL, 0);
		free(dp->fixed_free);
		ring_exit(&dp->ring);
		req_free_list_destroy(dp);
		fifo_free(&dp->fifo);
		free(dp);
		return rc;
	}
	*out = dp;
	return 0;
}

int dp_open(const struct dp_cfg *cfg, struct dp **out)
{
	return dp_open_internal(cfg, out, NULL, -1);
}

/* maio_open historically uses positive import descriptors. Move fd 0 above
 * the standard descriptors, without losing or leaking the exported hold. */
#ifdef DP_HAVE_OPAQUE
static int group_export_fd(int fd)
{
	int copy;

	if (fd != 0)
		return fd;
	copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
	if (copy < 0) {
		int err = -errno;
		close(fd);
		return err;
	}
	close(fd);
	return copy;
}
#endif

int dp_group_open(const struct dp_cfg *cfg, struct dp_group **out)
{
	struct dp_group *g;
	int rc;

	if (!cfg || !out)
		return -EINVAL;
	*out = NULL;
	g = calloc(1, sizeof(*g));
	if (!g)
		return -ENOMEM;
	rc = pthread_mutex_init(&g->values_lock, NULL);
	if (rc) { free(g); return -rc; }
	g->store_fd = g->maio_fd = -1;
	g->cfg = *cfg;
	if (cfg->maio.dev) {
		g->dev = strdup(cfg->maio.dev);
		if (!g->dev) { rc = -ENOMEM; goto fail; }
		g->cfg.maio.dev = g->dev;
	}
	rc = dp_open(&g->cfg, &g->control);
	if (rc)
		goto fail;
#ifdef DP_HAVE_OPAQUE
	if (cfg->backend == DP_BACKEND_OPAQUE) {
		rc = dp_opaque_export(g->control);
		if (rc < 0) goto fail;
		g->store_fd = group_export_fd(rc);
		if (g->store_fd < 0) { rc = g->store_fd; goto fail; }
		if (g->control->cfg.maio) {
			struct zcrx_ctrl ctrl = { .zcrx_id = g->control->maio.id, .op = ZCRX_CTRL_EXPORT };
			rc = ring_register(&g->control->ring, IORING_REGISTER_ZCRX_CTRL, &ctrl, 0);
			if (rc < 0) goto fail;
			g->maio_fd = group_export_fd((int)ctrl.zc_export.zcrx_fd);
			if (g->maio_fd < 0) { rc = g->maio_fd; goto fail; }
		}
	}
#endif
	*out = g;
	return 0;
fail:
	if (g->maio_fd >= 0) close(g->maio_fd);
	if (g->store_fd >= 0) close(g->store_fd);
	if (g->control) dp_close(g->control);
	pthread_mutex_destroy(&g->values_lock);
	free(g->dev);
	free(g);
	return rc;
}

int dp_group_attach(struct dp_group *g, struct dp **out)
{
	int rc, wake_fd;

	if (!g || !out)
		return -EINVAL;
	*out = NULL;
	if (g->fatal_error)
		return g->fatal_error;
	wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	if (wake_fd < 0)
		return -errno;
	rc = dp_open_internal(&g->cfg, out, g, wake_fd);
	if (rc) {
		close(wake_fd);
		return rc;
	}
	(*out)->group_wake_fd = wake_fd;
	pthread_mutex_lock(&g->values_lock);
	(*out)->group_next = g->workers;
	g->workers = *out;
	g->members++;
	pthread_mutex_unlock(&g->values_lock);
	return rc;
}

/* -EBUSY from group_close means a live group that can be retried.  Do not
 * expose that value for an already-consumed or quarantined close failure. */
static int group_record_fatal(struct dp_group *g, int error)
{
	if (error == -EBUSY) {
		fprintf(stderr, "libdp: non-retryable group close returned EBUSY; reporting EIO\n");
		error = -EIO;
	}
	pthread_mutex_lock(&g->values_lock);
	if (!g->fatal_error) g->fatal_error = error;
	error = g->fatal_error;
	pthread_mutex_unlock(&g->values_lock);
	return error;
}

int dp_group_close(struct dp_group *g)
{
	struct dp *control;
	bool live;
	int rc;

	if (!g)
		return -EINVAL;
	if (g->fatal_error)
		return g->fatal_error;
	if (g->members)
		return -EBUSY;
	/* No member can issue on the coordinator ring. A zero-ref value is
	 * removed before the live check, but its FREE is drained by dp_close. */
	g->control->group = g;
	dp_group_collect(g->control);
	g->control->group = NULL;
	pthread_mutex_lock(&g->values_lock);
	live = g->values != NULL;
	pthread_mutex_unlock(&g->values_lock);
	if (live) return -EBUSY;
	/* Checked close consumes control on both success and error.  On error it
	 * may instead have quarantined it, and queued FREE requests can still
	 * refer to g.  Never destroy the group or exported resources in that case. */
	control = g->control;
	g->control = NULL;
	rc = dp_close_checked(control);
	if (!rc) {
		pthread_mutex_lock(&g->values_lock);
		rc = g->cleanup_error;
		pthread_mutex_unlock(&g->values_lock);
	}
	if (rc) return group_record_fatal(g, rc);
	if (g->maio_fd >= 0) {
		rc = close(g->maio_fd) ? -errno : 0;
		g->maio_fd = -1;
	}
	if (g->store_fd >= 0) {
		int close_rc = close(g->store_fd) ? -errno : 0;
		g->store_fd = -1;
		if (!rc) rc = close_rc;
	}
	if (rc) return group_record_fatal(g, rc);
	rc = pthread_mutex_destroy(&g->values_lock);
	if (rc) {
		/* Do not lock a mutex whose destruction failed. There are no
		 * members, and group lifecycle is externally serialized. */
		g->fatal_error = rc == EBUSY ? -EIO : -rc;
		return g->fatal_error;
	}
	free(g->dev);
	free(g);
	return 0;
}

static void cleanup_unknown_on_close(struct dp *dp, int error)
{
	struct dp_group *g = dp->group;
	if (dp->backend != DP_BACKEND_OPAQUE || !dp->closing || !dp->n_cleanup || !g || error >= 0 ||
	    error == -EINTR || error == -EBUSY) return;
	pthread_mutex_lock(&g->values_lock);
	if (!g->cleanup_error) g->cleanup_error = error;
	pthread_mutex_unlock(&g->values_lock);
	dp_group_notify(g);
}

/* Report whether all requests and connections actually retired, even if an
 * enter failed after some completions were dispatched. */
static bool close_drain(struct dp *dp, struct dp_event *ev)
{
	while (dp->n_req || conn_live(dp)) {
		int n = dp_reap(dp, ev, 16, true);

		if (n < 0 && n != -EINTR && n != -EBUSY) {
			cleanup_unknown_on_close(dp, n);
			if (!dp->close_error) dp->close_error = n;
			break;
		}
	}
	return !dp->n_req && !conn_live(dp);
}

static int cleanup_error(const struct dp *dp)
{
	int error = dp->cleanup_error;
	if (dp->backend != DP_BACKEND_OPAQUE) return 0;
	if (dp->group) {
		struct dp_group *g = dp->group;
		pthread_mutex_lock(&g->values_lock);
		if (!error) error = g->cleanup_error;
		pthread_mutex_unlock(&g->values_lock);
	}
	return error;
}

int dp_close_checked(struct dp *dp)
{
	struct dp_event ev[16];
	struct dp_req *acc;
	struct dp_value *v;
	struct dp_vsend *vs;
	int status, rc;
	struct dp_group *group;

	if (!dp)
		return -EINVAL;
	group = dp->group;
	if (dp->close_quarantined || dp_cq_lost(dp, 0))
		goto quarantine;
	dp->closing = true;

	for (acc = dp->accepts; acc; acc = acc->priv.r[1])
		dp_cancel_req(acc);
	for (struct dp_conn *c = dp->conns; c; c = c->next)
		dp_conn_close(c);

	/* Drains: cancellations complete, connections reach TERMINAL. */
	if (!close_drain(dp, ev) || dp_cq_lost(dp, 0))
		goto quarantine;

	/* Prepared vectors first: each holds references to values, which the pass below would otherwise free under it.
	 * Their release stages the FREEs of values nobody else holds: drain again, so that those complete. */
	if (dp->vsends) {
		fprintf(stderr, "libdp: dp_close with live prepared vector(s); the caller must free them first\n");
		while ((vs = dp->vsends)) {
			vs->refs = 1;
			dp_vsend_unref(vs);
		}
		if (!close_drain(dp, ev) || dp_cq_lost(dp, 0))
			goto quarantine;
	}

	while (dp->conns) {
		struct dp_conn *c = dp->conns;

		dp->conns = c->next;
		if (dp->conns)
			dp->conns->prev = NULL;
		else
			dp->conns_tail = NULL;
		if (dp->ops->conn_destroy)
			dp->ops->conn_destroy(c);
		free(c);
	}

	/* Values first: value_free is a backend call, and the contract
	 * says the caller released them all before dp_close anyway. */
	if (dp->values) {
		fprintf(stderr, "libdp: dp_close with %u live value(s); the "
			"caller must release them first\n", dp->n_values);
		while ((v = dp->values)) {
			v->refs = 1;
			dp_value_unref(v);
		}
	}
	/* Releasing a forgotten kernel-backed value can stage a new FREE after
	 * the earlier drains. It too must retire before backend/ring cleanup. */
	if (!close_drain(dp, ev) || dp_cq_lost(dp, 0))
		goto quarantine;

	dp->ops->close(dp);
	status = cleanup_error(dp);
	if (!status) status = dp->close_error;

	req_free_list_destroy(dp);
	fifo_free(&dp->fifo);
	free(dp->fixed_free);
	if (dp->group) {
		struct dp_group *g = dp->group;
		struct dp **p;
		pthread_mutex_lock(&g->values_lock);
		for (p = &g->workers; *p && *p != dp; p = &(*p)->group_next) { }
		if (*p != dp) abort();
		*p = dp->group_next;
		g->members--;
		rc = ring_register(&dp->ring, IORING_UNREGISTER_EVENTFD, NULL, 0);
		if (rc < 0) {
			fprintf(stderr, "libdp: unregistering group eventfd failed; ring exit releases it\n");
			if (!status) status = rc;
		}
		if (close(dp->group_wake_fd) && !status) status = -errno;
		pthread_mutex_unlock(&g->values_lock);
	}
	ring_exit(&dp->ring);
	if (!status) status = dp->ring.exit_error;
	if (status && group) (void)group_record_fatal(group, status);
	free(dp);
	return status;

quarantine:
	/* A lost terminal CQE or unfinished drain makes retirement unknowable.
	 * Closing an io_uring fd can schedule asynchronous teardown, so do not free request,
	 * connection, value, or backend memory under the kernel. The worker must
	 * exit without reusing caller-owned buffers; process exit reclaims these
	 * intentionally retained resources. This is not clean-drain evidence. */
	dp->closing = true;
	if (!dp->close_quarantined) {
		dp->close_quarantined = true;
		ring_exit(&dp->ring);
		fprintf(stderr, "libdp: CQ loss, protocol failure or incomplete drain; ring closed, resources quarantined until worker exit\n");
	}
	status = dp->cq_lost || dp->stream_stat_more ? dp_cq_failure(dp) : dp->close_error ? dp->close_error : -EIO;
	if (group) (void)group_record_fatal(group, status);
	return status;
}

void dp_close(struct dp *dp)
{
	(void)dp_close_checked(dp);
}

enum dp_backend dp_backend(const struct dp *dp)
{
	return dp->backend;
}

int dp_fd(const struct dp *dp)
{
	return dp->ring.fd;
}

/* ---- accepting ---- */

int dp_accept(struct dp *dp, int listen_fd, uint64_t tag)
{
	struct dp_req *r;
	struct io_uring_sqe *sqe;

	if (listen_fd < 0)
		return -EINVAL;
	r = dp_req_alloc(dp, DP_REQ_ACCEPT, NULL, tag);
	if (!r)
		return -EBUSY;
	sqe = ring_sqe(&dp->ring);
	if (!sqe) {
		r->done = true;
		req_recycle(r);
		return -EBUSY;
	}
	r->flags = DP_REQ_KEEP;
	r->priv.r[1] = dp->accepts;
	dp->accepts = r;
	sqe->opcode = IORING_OP_ACCEPT;
	sqe->fd = listen_fd;
	sqe->ioprio = IORING_ACCEPT_MULTISHOT;
	sqe->accept_flags = SOCK_CLOEXEC;
	sqe->file_index = 0;
	sqe->user_data = (uintptr_t)r;
	return 0;
}

/* ---- connections ---- */

int dp_conn_open(struct dp *dp, int fd, uint64_t tag, struct dp_conn **out)
{
	struct dp_conn *c;
	int rc;

	if (!dp || !out || fd < 0)
		return -EINVAL;
	rc = conn_new(dp, fd, tag, &c);
	if (rc)
		return rc;
	fixed_register(c);		/* before the attach: its first SQE names the socket */
	rc = dp->ops->conn_attach(c);
	if (rc) {
		fixed_release(c);
		if (c->prev)
			c->prev->next = c->next;
		else
			dp->conns = c->next;
		if (c->next)
			c->next->prev = c->prev;
		else
			dp->conns_tail = c->prev;
		free(c);
		return rc;
	}
	if (dp->group && dp->backend == DP_BACKEND_COPY) {
		__atomic_add_fetch(&dp->group->copy_streams, 1, __ATOMIC_RELAXED);
		c->group_stream_counted = true;
	}
	*out = c;
	return 0;
}

int dp_conn_close(struct dp_conn *c)
{
	struct dp *dp;

	if (!c)
		return -EINVAL;
	if (dp_cq_lost(c->dp, 0))
		return dp_cq_failure(c->dp);
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return 0;
	dp = c->dp;
	c->state = DP_CONN_CLOSING;
	dp->ops->conn_close(c);
	dp_conn_check_terminal(c);
	return 0;
}

void dp_conn_free(struct dp_conn *c)
{
	struct dp *dp;

	if (!c || c->state != DP_CONN_TERMINAL)
		return;
	dp = c->dp;
	if (c->prev)
		c->prev->next = c->next;
	else
		dp->conns = c->next;
	if (c->next)
		c->next->prev = c->prev;
	else
		dp->conns_tail = c->prev;
	vsends_detach(dp, c);
	if (dp->ops->conn_destroy)
		dp->ops->conn_destroy(c);
	free(c);
}

int dp_conn_fd(const struct dp_conn *c)
{
	return c->fd;
}

int dp_stream_stat(struct dp_conn *c, uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!c) return -EINVAL;
	if (c->dp->stream_stat_more) return dp_cq_failure(c->dp);
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL) return -ENOTCONN;
	if (!c->dp->ops->stream_stat) return -EOPNOTSUPP;
	r = dp_req_alloc(c->dp, DP_REQ_STREAM_STAT, c, tag);
	if (!r) return -EBUSY;
	rc = c->dp->ops->stream_stat(r);
	if (rc) dp_req_free(r);
	return rc;
}

uint64_t dp_conn_tag(const struct dp_conn *c)
{
	return c->tag;
}

void *dp_conn_user(const struct dp_conn *c)
{
	return c->user;
}

void dp_conn_set_user(struct dp_conn *c, void *user)
{
	c->user = user;
}

uint64_t dp_conn_undecided(const struct dp_conn *c)
{
	return c->undecided;
}

/* ---- the stream ---- */

int dp_inspect(struct dp_conn *c, uint64_t off, void *buf, uint32_t cap,
	       uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!c || !buf)
		return -EINVAL;
	if (!cap || cap > DP_INSPECT_MAX)
		return -EINVAL;
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	r = dp_req_alloc(c->dp, DP_REQ_INSPECT, c, tag);
	if (!r)
		return -EBUSY;
	r->inspect.off = off;
	r->inspect.buf = buf;
	r->inspect.cap = cap;
	rc = c->dp->ops->inspect(r);
	if (rc) {
		dp_req_free(r);
		return rc;
	}
	c->dp->ct.inspects++;
	return 0;
}

int dp_available(struct dp_conn *c, uint64_t off, uint32_t cap, uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!c || !cap || cap > INT32_MAX || off > UINT64_MAX - cap)
		return -EINVAL;
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	r = dp_req_alloc(c->dp, DP_REQ_AVAILABLE, c, tag);
	if (!r)
		return -EBUSY;
	r->inspect.off = off;
	r->inspect.cap = cap;
	rc = c->dp->ops->available(r);
	if (rc) {
		dp_req_free(r);
		return rc;
	}
	return 0;
}

int dp_take(struct dp_conn *c, uint64_t off, uint32_t len, uint64_t tag)
{
	struct dp_req *r;
	uint64_t max_obj;
	int rc;

	if (!c)
		return -EINVAL;
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	max_obj = c->dp->cfg.max_object_size;
	if (max_obj > c->dp->cfg.allowance)
		max_obj = c->dp->cfg.allowance;
	if ((uint64_t)len > max_obj) {
		/* A completion, not an argument error: the ABI rejects
		 * oversized RECV_OBJECT ranges with EMSGSIZE. */
		dp_event_push(c->dp, tag, -EMSGSIZE, 0, 0, 0);
		return 0;
	}
	r = dp_req_alloc(c->dp, DP_REQ_TAKE, c, tag);
	if (!r)
		return -EBUSY;
	r->range.off = off;
	r->range.len = len;
	rc = c->dp->ops->take(r);
	if (rc) {
		dp_req_free(r);
		return rc;
	}
	c->dp->ct.takes++;
	return 0;
}

int dp_skip(struct dp_conn *c, uint64_t off, uint32_t len, uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!c)
		return -EINVAL;
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	r = dp_req_alloc(c->dp, DP_REQ_SKIP, c, tag);
	if (!r)
		return -EBUSY;
	r->range.off = off;
	r->range.len = len;
	rc = c->dp->ops->skip(r);
	if (rc) {
		dp_req_free(r);
		return rc;
	}
	c->dp->ct.skips++;
	return 0;
}

int dp_recv_stream(struct dp_conn *c, uint64_t off, uint32_t cap, uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!c || !cap || cap > INT32_MAX || off > UINT64_MAX - cap)
		return -EINVAL;
	if (dp_cq_lost(c->dp, 0)) {
		/* A caller attempting an enabled stream must take the fatal close
		 * path even when loss preceded its first successful arm. */
		if (c->dp->ops->recv_stream)
			c->dp->recv_stream_used = true;
		return dp_cq_failure(c->dp);
	}
	if (c->state != DP_CONN_OPEN && c->state != DP_CONN_RX_ENDED)
		return -ENOTCONN;
	if (!c->dp->ops->recv_stream)
		return -EOPNOTSUPP;
	if (!c->dp->ring.cq_overflow)
		return -EOPNOTSUPP;
	if (c->recv_stream)
		return -EBUSY;
	r = dp_req_alloc(c->dp, DP_REQ_RECV_STREAM, c, tag);
	if (!r)
		return -EBUSY;
	r->range.off = off;
	r->range.len = cap;
	c->recv_stream = r;
	rc = c->dp->ops->recv_stream(r);
	if (rc) {
		c->recv_stream = NULL;
		dp_req_free(r);
		return rc;
	}
	c->dp->recv_stream_used = true;
	return 0;
}

int dp_recv_stream_cancel(struct dp_conn *c)
{
	if (!c)
		return -EINVAL;
	if (dp_stream_cq_lost(c->dp))
		return dp_cq_failure(c->dp);
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	if (!c->recv_stream)
		return -ENOENT;
	/* dp_cancel_req holds the target until its cancel CQE. Do not allocate
	 * another internal record when cancellation was already staged. */
	if (c->recv_stream->flags & DP_REQ_CANCELING)
		return 0;
	return dp_cancel_req(c->recv_stream);
}

/* ---- values ---- */

uint64_t dp_value_len(const struct dp_value *v)
{
	return v->len;
}

uint32_t dp_value_flags(const struct dp_value *v)
{
	return v->flags;
}

void dp_value_get(struct dp_value *v)
{
	if (v->group)
		__atomic_add_fetch(&v->refs, 1, __ATOMIC_RELAXED);
	else
		v->refs++;
}

void dp_value_put(struct dp_value *v)
{
	dp_value_unref(v);
}

int dp_read_on(struct dp *target, struct dp_value *v, uint64_t off, void *buf,
	       uint32_t len, uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!target || !v || !buf || (v->group ? v->group != target->group : v->dp != target))
		return -EINVAL;
	if (len > DP_INSPECT_MAX)
		return -EINVAL;
	if (off > v->len || len > v->len - off)
		return -EINVAL;
	r = dp_req_alloc(target, DP_REQ_READ, NULL, tag);
	if (!r)
		return -EBUSY;
	r->val.v = v;
	r->val.off = off;
	r->val.buf = buf;
	r->val.len = len;
	dp_value_get(v);			/* pinned across the request */
	/* A userspace value has no opaque kernel handle, regardless of the
	 * selected backend. Complete on this target's event queue. */
	if (dp_value_is_local(v)) {
		if (len) memcpy(buf, (const unsigned char *)v->buf + off, len);
		target->ct.copy_read_bytes += len;
		dp_event_push(target, tag, (int32_t)len, 0, 0, 0);
		dp_value_put(v);
		dp_req_free(r);
		target->ct.reads++;
		return 0;
	}
	rc = target->ops->read(r);
	if (rc) {
		dp_value_put(v);
		dp_req_free(r);
		return rc;
	}
	target->ct.reads++;
	return 0;
}

int dp_read(struct dp_value *v, uint64_t off, void *buf, uint32_t len, uint64_t tag)
{
	if (v && v->group) return -EOPNOTSUPP;
	return dp_read_on(v ? v->dp : NULL, v, off, buf, len, tag);
}

struct dp_value *dp_value_from_buf(struct dp *dp, void *buf, uint64_t len)
{
	struct dp_value *v;
	bool charge = dp && dp->group && dp->backend == DP_BACKEND_COPY;
	uint64_t capacity = charge && buf ? malloc_usable_size(buf) : 0;

	if (!dp || (charge && (len > capacity || dp_copy_reserve(dp, capacity))))
		return NULL;
	v = dp_value_new(dp, len, 0, buf, true);
	if (!v) {
		if (charge) dp_copy_release(dp, capacity);
		return NULL;
	}
	if (charge) v->copy_charge = capacity;
	return v;
}

void *dp_value_buf(const struct dp_value *v)
{
	return v->buf;
}

int dp_compact_on(struct dp *target, struct dp_value *v, uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!target || !v || (v->group ? v->group != target->group : v->dp != target))
		return -EINVAL;
	r = dp_req_alloc(target, DP_REQ_COMPACT, NULL, tag);
	if (!r)
		return -EBUSY;
	r->val.v = v;
	dp_value_get(v);
	if (dp_value_is_local(v)) {
		dp_event_push(target, tag, 0, 0, 0, 0);
		dp_value_put(v);
		dp_req_free(r);
		return 0;
	}
	rc = target->ops->compact(r);
	if (rc) {
		dp_value_put(v);
		dp_req_free(r);
		return rc;
	}
	return 0;
}

int dp_compact(struct dp_value *v, uint64_t tag)
{
	if (v && v->group) return -EOPNOTSUPP;
	return dp_compact_on(v ? v->dp : NULL, v, tag);
}

int dp_value_extents_on(struct dp *target, struct dp_value *v, struct dp_extent *out, unsigned int cap, uint64_t tag)
{
	struct dp_req *r;
	int rc;

	if (!target || !v || (v->group ? v->group != target->group : v->dp != target) || cap > DP_EXTENTS_MAX || (cap && !out))
		return -EINVAL;
	if (!target->ops->extents)
		return -EOPNOTSUPP;
	r = dp_req_alloc(target, DP_REQ_EXTENTS, NULL, tag);
	if (!r)
		return -EBUSY;
	r->val.v = v;
	r->val.buf = out;
	r->val.len = cap;
	dp_value_get(v);			/* pinned across the request */
	rc = target->ops->extents(r);
	if (rc) {
		dp_value_put(v);
		dp_req_free(r);
		return rc;
	}
	return 0;
}

int dp_value_extents(struct dp_value *v, struct dp_extent *out, unsigned int cap, uint64_t tag)
{
	if (v && v->group) return -EOPNOTSUPP;
	return dp_value_extents_on(v ? v->dp : NULL, v, out, cap, tag);
}

int dp_create(struct dp *dp, const void *buf, uint32_t len, uint64_t tag)
{
	struct dp_req *r;
	uint64_t max_obj;
	int rc;

	if (!dp || (!buf && len) || !len)
		return -EINVAL;
	if (len > INT_MAX)
		return -EINVAL;
	max_obj = dp->cfg.max_object_size;
	if (max_obj > dp->cfg.allowance)
		max_obj = dp->cfg.allowance;
	if (len > max_obj)
		return -EMSGSIZE;
	r = dp_req_alloc(dp, DP_REQ_CREATE, NULL, tag);
	if (!r)
		return -EBUSY;
	r->create.src = buf;
	r->create.len = len;
	rc = dp->ops->create(r);
	if (rc) {
		dp_req_free(r);
		return rc;
	}
	return 0;
}

/* ---- sending ---- */

int dp_send(struct dp_conn *c, const struct dp_frame *f, uint64_t tag)
{
	struct dp_req *r;
	struct dp *dp;
	int rc;

	if (!c || !f)
		return -EINVAL;
	if (f->value && (f->value->group ? f->value->group != c->dp->group :
			 (c->dp->group && f->value->dp != c->dp)))
		return -EINVAL;
	if ((uint64_t)f->prefix_len + f->suffix_len > DP_FRAME_MAX)
		return -EINVAL;
	if (f->value && (f->off > f->value->len || f->len > f->value->len - f->off))
		return -EINVAL;
	if (!f->len && !f->prefix_len && !f->suffix_len)
		return -EINVAL;
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	dp = c->dp;
	r = dp_req_alloc(dp, DP_REQ_SEND, c, tag);
	if (!r)
		return -EBUSY;

	if (f->prefix_len) {
		r->send.prefix = malloc(f->prefix_len);
		if (!r->send.prefix)
			goto nomem;
		memcpy(r->send.prefix, f->prefix, f->prefix_len);
	}
	if (f->suffix_len) {
		r->send.suffix = malloc(f->suffix_len);
		if (!r->send.suffix)
			goto nomem;
		memcpy(r->send.suffix, f->suffix, f->suffix_len);
	}
	r->send.prefix_len = f->prefix_len;
	r->send.suffix_len = f->suffix_len;
	r->send.v = f->value;
	r->send.off = f->off;
	r->send.len = f->len;
	r->send.last = f->last;
	r->send.more = f->more;
	if (f->value && !f->last)
		dp_value_get(f->value);		/* the record's reference */

	dp->ct.frames++;
	if (!f->value)
		dp->ct.frames_generated++;

	rc = dp->ops->send(r);
	if (rc) {
		if (f->value && !f->last)
			dp_value_put(f->value);
		free(r->send.prefix);
		free(r->send.suffix);
		dp_req_free(r);
		return rc;
	}
	return 0;

nomem:
	free(r->send.prefix);
	dp_req_free(r);
	return -ENOMEM;
}

/*
 * The faults of a vector that no retry and no state of the connection can mend: a range with no value, an empty one or one
 * outside its value, and a total with the frame past INT32_MAX. -EINVAL, or 0 with the total bytes of the ranges in *body.
 */
static int sendv_check(const struct dp_vframe *f, uint64_t *body)
{
	uint64_t sum = 0;
	unsigned int i;

	for (i = 0; i < f->n; i++) {
		if (!dp_range_ok(&f->ranges[i]))
			return -EINVAL;
		sum += f->ranges[i].len;
	}
	if (sum + f->prefix_len + f->suffix_len > INT32_MAX)
		return -EINVAL;
	*body = sum;
	return 0;
}

/*
 * A refusal that says nothing about the vector itself: a closing connection, no cap left, no memory for the frame's copies.
 * The vector's own faults outrank it, as they did when every vector was walked before anything else (-EBUSY says "reap and
 * retry", and a vector that no retry mends must never be told so). Only a refusal pays for the walk, and only when the
 * backend checks the ranges in its own staging pass (walked is false: dp.c has not).
 */
static int sendv_refuse(const struct dp_vframe *f, bool walked, int err)
{
	uint64_t body;

	return !walked && sendv_check(f, &body) ? -EINVAL : err;
}

/*
 * dp_sendv: dp_send's admission for a vector of ranges. The record is the same
 * DP_REQ_SEND with nvec = n and no single value; the backend copies the ranges
 * into its own block. References: a last vector's are the caller's, transferred
 * one per range; a clear one's record is pinned, by dp.c one per range or by a
 * backend that says sendv_takes_refs as it sees fit. A refusal leaves every one
 * as it was, last or not.
 *
 * The ranges are walked once. A backend that says sendv_validates checks them in the pass that
 * stages them (opaque: building the kernel's entries), and dp.c does not walk them at all on the way
 * through; for any other backend dp.c walks them first, as it always did. Either way a call returns
 * the same error for the same input, several faults at once included (sendv_refuse).
 */
int dp_sendv(struct dp_conn *c, const struct dp_vframe *f, uint64_t tag)
{
	struct dp_req *r;
	struct dp *dp;
	uint64_t body = 0;
	unsigned int i;
	bool pin, walked;
	int rc;

	if (!c || !f || !f->ranges || !f->n || f->n > DP_SENDV_MAX)
		return -EINVAL;
	if ((uint64_t)f->prefix_len + f->suffix_len > DP_FRAME_MAX ||
	    (f->prefix_len && !f->prefix) || (f->suffix_len && !f->suffix))
		return -EINVAL;
	dp = c->dp;
	for (i = 0; i < f->n; i++)
		if (f->ranges[i].value && (f->ranges[i].value->group ?
		    f->ranges[i].value->group != dp->group :
		    (dp->group && f->ranges[i].value->dp != dp)))
			return -EINVAL;
	walked = !dp->ops->sendv_validates;
	if (walked) {
		rc = sendv_check(f, &body);
		if (rc)
			return rc;
	}
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return sendv_refuse(f, walked, -ENOTCONN);
	if (!dp->ops->sendv)
		return sendv_refuse(f, walked, -EOPNOTSUPP);
	r = dp_req_alloc(dp, DP_REQ_SEND, c, tag);
	if (!r)
		return sendv_refuse(f, walked, -EBUSY);

	if (f->prefix_len) {
		r->send.prefix = malloc(f->prefix_len);
		if (!r->send.prefix)
			goto nomem;
		memcpy(r->send.prefix, f->prefix, f->prefix_len);
	}
	if (f->suffix_len) {
		r->send.suffix = malloc(f->suffix_len);
		if (!r->send.suffix)
			goto nomem;
		memcpy(r->send.suffix, f->suffix, f->suffix_len);
	}
	r->send.prefix_len = f->prefix_len;
	r->send.suffix_len = f->suffix_len;
	if (walked)
		r->send.len = (uint32_t)body;	/* else the backend's pass sets it */
	r->send.nvec = (uint16_t)f->n;
	r->send.last = f->last;
	r->send.more = f->more;
	pin = !f->last && !dp->ops->sendv_takes_refs;
	if (pin)
		for (i = 0; i < f->n; i++)
			dp_value_get(f->ranges[i].value);	/* the record's references */

	dp->ct.frames++;

	rc = dp->ops->sendv(r, f->ranges, f->n);
	if (rc) {
		if (pin)
			for (i = 0; i < f->n; i++)
				dp_value_put(f->ranges[i].value);
		free(r->send.prefix);
		free(r->send.suffix);
		dp_req_free(r);
		return rc;
	}
	return 0;

nomem:
	free(r->send.prefix);
	dp_req_free(r);
	return sendv_refuse(f, walked, -ENOMEM);
}

/* ---- prepared vectors ---- */

/*
 * dp_vsend_prepare: dp_sendv's checks, in dp_sendv's order, then the backend stages the vector once. dp.c holds the rest of its
 * life: the list of every live one (a connection that goes first lets them go: vsends_detach), and refs, the owner's reference
 * and one per send in flight. A negative return leaves *out NULL and nothing taken.
 */
int dp_vsend_prepare(struct dp_conn *c, const struct dp_vframe *f, struct dp_vsend **out)
{
	struct dp_vsend *p;
	struct dp *dp;
	uint64_t body;
	int rc;

	if (out)
		*out = NULL;
	if (!c || !f || !out || f->last || !f->ranges || !f->n || f->n > DP_SENDV_MAX)
		return -EINVAL;
	if ((uint64_t)f->prefix_len + f->suffix_len > DP_FRAME_MAX ||
	    (f->prefix_len && !f->prefix) || (f->suffix_len && !f->suffix))
		return -EINVAL;
	rc = sendv_check(f, &body);
	if (rc)
		return rc;
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	dp = c->dp;
	for (unsigned int i = 0; i < f->n; i++)
		if (f->ranges[i].value->group ? f->ranges[i].value->group != dp->group :
		    (dp->group && f->ranges[i].value->dp != dp))
			return -EINVAL;
	if (!dp->ops->vsend_prepare)
		return -EOPNOTSUPP;
	rc = dp->ops->vsend_prepare(c, f, &p);
	if (rc)
		return rc;
	p->dp = dp;
	p->c = c;
	p->refs = 1;
	p->prev = NULL;
	p->next = dp->vsends;
	if (p->next)
		p->next->prev = p;
	dp->vsends = p;
	*out = p;
	return 0;
}

/*
 * dp_vsend_submit: what is left of a dp_sendv once the staging is done: the request record, the SQE, the link into the
 * connection's sends. Nothing is checked and nothing copied, and no value is touched: the send holds p, which holds the values.
 */
int dp_vsend_submit(struct dp_vsend *p, uint64_t tag)
{
	struct dp_conn *c;
	struct dp_req *r;
	struct dp *dp;
	int rc;

	if (!p)
		return -EINVAL;
	c = p->c;
	if (!c || c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return -ENOTCONN;
	dp = p->dp;
	r = dp_req_alloc(dp, DP_REQ_SEND, c, tag);
	if (!r)
		return -EBUSY;
	rc = dp->ops->vsend_submit(r, p);
	if (rc) {
		dp_req_free(r);
		return rc;
	}
	dp->ct.frames++;
	return 0;
}

static void vsend_unlink(struct dp_vsend *p)
{
	if (p->prev)
		p->prev->next = p->next;
	else
		p->dp->vsends = p->next;
	if (p->next)
		p->next->prev = p->prev;
}

void dp_vsend_unref(struct dp_vsend *p)
{
	unsigned int i;

	if (--p->refs)
		return;
	vsend_unlink(p);
	for (i = 0; i < p->nrun; i++)
		dp_value_unref(p->run[i].v);
	free(p);
}

void dp_vsend_free(struct dp_vsend *p)
{
	if (p)
		dp_vsend_unref(p);
}

/* ---- the loop ---- */

int dp_submit(struct dp *dp)
{
	int rc;

	if (dp_cq_lost(dp, 0))
		return dp_cq_failure(dp);
	dp_group_collect(dp);
	if (dp->ops->flush)
		dp->ops->flush(dp);
	rc = dp_ring_submit(dp, 0);
	return dp_cq_lost(dp, rc) ? dp_cq_failure(dp) : rc;
}

#ifdef DP_TEST_GROUP_WAIT_HOOK
unsigned int dp_test_group_pending_sq(const struct dp *dp)
{
	return ring_sq_pending(&dp->ring);
}
#endif

/* Wait for either ring readiness or its registered normal eventfd, which also
 * carries group notifications. In the target kernel io_req_local_work_add()
 * calls io_eventfd_signal(..., false, ...) for new deferred task work, even
 * without a CQ tail change. Drain the eventfd, then enter GETEVENTS before
 * waiting again. Its persistent counter closes the check/sleep race. */
static int group_wait(struct dp *dp, const struct timespec *timeout,
		      const volatile sig_atomic_t *stop, int *mask_error)
{
	struct pollfd fds[2] = {
		{ .fd = dp->ring.fd, .events = POLLIN },
		{ .fd = dp->group_wake_fd, .events = POLLIN },
	};
	sigset_t all, original;
	uint64_t count;
	int rc, saved;
#ifdef DP_TEST_GROUP_WAIT_HOOK
	int poll_result, read_result = -2, read_error = 0;
	uint64_t read_count = 0;
#endif

	if (stop) {
		sigfillset(&all);
		if (sigprocmask(SIG_BLOCK, &all, &original)) {
			rc = -errno;
			if (mask_error) *mask_error = rc;
			return rc;
		}
		if (*stop) { rc = -EINTR; goto restore; }
	}
#ifdef DP_TEST_GROUP_WAIT_HOOK
	/* Native gate only: observation immediately before the real ppoll. */
	extern void dp_test_group_wait_enter(struct dp *);
	dp_test_group_wait_enter(dp);
#endif
	rc = ppoll(fds, 2, timeout, stop ? &original : NULL);
	saved = errno;
#ifdef DP_TEST_GROUP_WAIT_HOOK
	poll_result = rc;
#endif
	if (rc < 0) rc = -saved;
	else if (!rc) rc = -ETIME;
	else if ((fds[0].revents | fds[1].revents) & (POLLERR | POLLHUP | POLLNVAL)) rc = -EIO;
	else if (fds[1].revents & POLLIN) {
		ssize_t n;
		do { n = read(dp->group_wake_fd, &count, sizeof(count)); } while (n < 0 && errno == EINTR);
#ifdef DP_TEST_GROUP_WAIT_HOOK
		read_result = (int)n;
		if (n == sizeof(count)) read_count = count;
		if (n < 0) read_error = errno;
#endif
		if (n != sizeof(count) && !(n < 0 && errno == EAGAIN)) rc = -EIO;
		else rc = 1;
	} else rc = 0;
#ifdef DP_TEST_GROUP_WAIT_HOOK
	{
		extern void dp_test_group_wait_observed(struct dp *, int, int, short, short, int, int, uint64_t);
		dp_test_group_wait_observed(dp, poll_result, poll_result < 0 ? saved : 0,
					    fds[0].revents, fds[1].revents, read_result, read_error, read_count);
	}
#endif
restore:
	if (stop && sigprocmask(SIG_SETMASK, &original, NULL)) {
		rc = -errno;
		if (mask_error) *mask_error = rc;
	}
	return rc;
}

/* Mask only across the flag-check/wait boundary. io_uring_enter temporarily
 * restores the original mask while sleeping (the same contract as ppoll).
 * Linux's syscall signal-set size is _NSIG/8, not libc's sizeof(sigset_t).
 * Keep this optional wait in common code; no backend or application sees
 * ring internals. Counters match dp_ring_submit/ring_submit exactly. */
static int dp_wait_min_interruptible(struct dp *dp, unsigned int minimum, const volatile sig_atomic_t *stop,
				     bool *entered)
{
	sigset_t all, original;
	int rc, saved;

	sigfillset(&all);
	if (sigprocmask(SIG_BLOCK, &all, &original))
		return -errno;
	if (*stop) {
		rc = -EINTR;
	} else {
		if (entered) *entered = true;
		long submitted = syscall(__NR_io_uring_enter, dp->ring.fd,
				ring_sq_pending(&dp->ring), minimum, IORING_ENTER_GETEVENTS,
				&original, _NSIG / 8);

		saved = errno;
		dp->ring.n_enters++;
		rc = submitted < 0 ? -saved : (int)submitted;
		dp_cq_lost(dp, rc);
		if (rc > 0)
			dp->ct.submits++;
	}
	if (sigprocmask(SIG_SETMASK, &original, NULL))
		return -errno;
	return rc;
}

int dp_reap_interruptible(struct dp *dp, struct dp_event *ev, int max, bool wait,
			 const volatile sig_atomic_t *stop)
{
	int n = 0;
	int rc;
	unsigned int cleanup;
	struct dp_req *a;

	if (max <= 0)
		return -EINVAL;
	if (dp_cq_lost(dp, 0))
		return dp_cq_failure(dp);
	dp_group_collect(dp);
	cleanup = dp->n_cleanup;
	if (dp->ops->flush)
		dp->ops->flush(dp);
	if (dp->closing) {
		for (a = dp->accepts; a; a = a->priv.r[1])
			if (!(a->flags & DP_REQ_CANCELING))
				dp_cancel_req(a);
	}
	rc = dp_ring_submit(dp, 0);
	if (dp_cq_lost(dp, rc))
		return dp_cq_failure(dp);
	dp_drain_cqes(dp);
	cleanup_unknown_on_close(dp, rc);
	n = fifo_pop_checked(dp, ev, max);
	if (n)
		return n;
	if (cleanup_error(dp))
		return cleanup_error(dp);
	if (stop && *stop)
		return -EINTR;
	if (dp->backend == DP_BACKEND_OPAQUE && rc < 0 && rc != -EBUSY)
		return rc;
	if (dp->n_cleanup < cleanup || (dp->closing && !dp->n_req))
		return 0;
	if (rc < 0 && rc != -EBUSY)
		return rc;
	if (!n && wait) {
		while (!n) {
			bool woke = false;
			int rc;

			if (dp->group) {
				rc = group_wait(dp, NULL, stop, NULL);
				woke = rc == 1;
				if (rc >= 0) {
					dp_group_collect(dp);
					if (dp->ops->flush) dp->ops->flush(dp);
					rc = dp_ring_submit(dp, 0);
				}
			} else {
				rc = stop ? dp_wait_min_interruptible(dp, 1, stop, NULL) : dp_ring_submit(dp, 1);
			}

			if (dp_cq_lost(dp, rc))
				return dp_cq_failure(dp);
			dp_drain_cqes(dp);
			cleanup_unknown_on_close(dp, rc);
			n = fifo_pop_checked(dp, ev, max);
			if (n)
				return n;
			if (cleanup_error(dp))
				return cleanup_error(dp);
			if (stop && *stop)
				return -EINTR;
			if (dp->backend == DP_BACKEND_OPAQUE && rc < 0 && rc != -EBUSY)
				return rc;
			if (dp->n_cleanup < cleanup || (dp->closing && !dp->n_req))
				return 0;
			if (rc < 0 && rc != -EBUSY)
				return rc;
			if (woke) return 0;
		}
	}
	return n;
}

int dp_reap(struct dp *dp, struct dp_event *ev, int max, bool wait)
{
	return dp_reap_interruptible(dp, ev, max, wait, NULL);
}

int dp_reap_min_observed(struct dp *dp, struct dp_event *ev, int max,
			 unsigned int min_complete, const volatile sig_atomic_t *stop, bool *entered)
{
	int n = 0, rc;

	if (entered) *entered = false;
	if (!dp || !ev || max <= 0 || !min_complete)
		return -EINVAL;
	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	if (min_complete > dp->ring.cq_entries) return -EINVAL;
	if (dp->group || dp->closing)
		return -EOPNOTSUPP;
	/* Do not sleep with already available events, and never throw them away
	 * on a concurrent stop. The caller must drain this FIFO before relying on
	 * a pending SQE being submitted. */
	dp_drain_cqes(dp);
	n = fifo_pop_checked(dp, ev, max);
	if (n)
		return n;
	if (cleanup_error(dp))
		return cleanup_error(dp);
	if (stop && *stop)
		return -EINTR;
	if (dp->ops->flush)
		dp->ops->flush(dp);
	if (!ring_sq_pending(&dp->ring) && !dp->n_req)
		return 0;
	if (stop) {
		rc = dp_wait_min_interruptible(dp, min_complete, stop, entered);
	} else {
		if (entered) *entered = true;
		rc = dp_ring_submit(dp, min_complete);
	}
	if (dp_cq_lost(dp, rc)) return dp_cq_failure(dp);
	dp_drain_cqes(dp);
	cleanup_unknown_on_close(dp, rc);
	n = fifo_pop_checked(dp, ev, max);
	if (n)
		return n;
	if (cleanup_error(dp))
		return cleanup_error(dp);
	if (stop && *stop)
		return -EINTR;
	return rc < 0 ? rc : 0;
}

int dp_reap_min_interruptible(struct dp *dp, struct dp_event *ev, int max,
			      unsigned int min_complete, const volatile sig_atomic_t *stop)
{
	return dp_reap_min_observed(dp, ev, max, min_complete, stop, NULL);
}

int dp_reap_enter_first(struct dp *dp, struct dp_event *ev, int max,
			unsigned int min_complete, const volatile sig_atomic_t *stop_flag, bool *entered)
{
	int n = 0, rc;

	if (entered) *entered = false;
	if (!dp || !ev || max <= 0 || !min_complete)
		return -EINVAL;
	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	if (min_complete > dp->ring.cq_entries) return -EINVAL;
	if (dp->group || dp->closing)
		return -EOPNOTSUPP;
	/* A prior library-buffered event is not a CQE that GETEVENTS can see.
	 * Entering over it could sleep indefinitely and is not the raw schedule. */
	if (dp->fifo.head != dp->fifo.tail)
		return -EALREADY;
	if (cleanup_error(dp))
		return cleanup_error(dp);
	if (stop_flag && *stop_flag)
		return -EINTR;
	if (dp->ops->flush)
		dp->ops->flush(dp);
	if (!ring_sq_pending(&dp->ring) && !dp->n_req && !ring_cq_ready(&dp->ring))
		return 0;
	if (stop_flag)
		rc = dp_wait_min_interruptible(dp, min_complete, stop_flag, entered);
	else {
		if (entered) *entered = true;
		rc = dp_ring_submit(dp, min_complete);
	}
	if (dp_cq_lost(dp, rc))
		return dp_cq_failure(dp);
	if (rc < 0)
		return rc; /* no successful enter: leave CQEs and staged SQEs to the caller */
	if (rc >= 0 && ring_sq_pending(&dp->ring))
		return -EIO; /* a short submit would split this round */
	dp_drain_cqes(dp);
	cleanup_unknown_on_close(dp, rc);
	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	if (dp->fifo.tail - dp->fifo.head > (unsigned int)max)
		return -EOVERFLOW; /* retain every event for the caller */
	n = fifo_pop_checked(dp, ev, max);
	if (n)
		return n;
	if (cleanup_error(dp))
		return cleanup_error(dp);
	if (stop_flag && *stop_flag)
		return -EINTR;
	return rc < 0 ? rc : 0;
}

int dp_reap_min_relative_observed(struct dp *dp, struct dp_event *ev, int max,
				  unsigned int min_complete, struct dp_rx_wait_record *rec)
{
	const unsigned int required = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQE32;
	struct __kernel_timespec ts = { .tv_nsec = DP_RX_WAIT_TIMEOUT_NS };
	struct io_uring_getevents_arg arg = { .ts = (uintptr_t)&ts };
	struct ring_event event;
	bool incomplete_submit;
	long submitted;
	int rc, saved;

	if (!rec) return -EINVAL;
	memset(rec, 0, sizeof(*rec));
	rec->min_complete = min_complete;
	rec->timeout_ns = DP_RX_WAIT_TIMEOUT_NS;
	if (!dp || !ev || max <= 0 || min_complete != 1) return -EINVAL;
	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	if (dp->group || dp->closing || !dp->ring.cq_entries || !dp->ring.cq_overflow ||
	    !dp->ops || !dp->ops->flush_checked ||
	    !(dp->ring.p.features & IORING_FEAT_EXT_ARG) || (dp->ring.p.flags & required) != required ||
	    (dp->ring.p.flags & (IORING_SETUP_IOPOLL | IORING_SETUP_SQPOLL))) return -EOPNOTSUPP;
	if (dp->fifo.head != dp->fifo.tail) return -EALREADY;
	if (cleanup_error(dp)) return cleanup_error(dp);
	rc = dp->ops->flush_checked(dp);
	if (dp_cq_lost(dp, rc)) return dp_cq_failure(dp);
	if (rc) return rc; /* an unflushable backlog refuses the experiment */
	if (cleanup_error(dp)) return cleanup_error(dp);
	/* Flush can finish a connection or request without a CQE. Entering over
	 * such a newly queued event would not follow the raw wait schedule. */
	if (dp->fifo.head != dp->fifo.tail) return -EALREADY;

	/* Exactly the raw usink wait shape: no preliminary submit or CQ drain,
	 * no absolute timer and no signal-mask substitution. */
	rec->entered = true;
	submitted = syscall(__NR_io_uring_enter, dp->ring.fd, ring_sq_pending(&dp->ring),
			    min_complete, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
	saved = errno;
	dp->ring.n_enters++;
	rc = submitted < 0 ? -saved : (int)submitted;
	rec->enter_result = rc;
	if (rc > 0) dp->ct.submits++;
	if (dp_cq_lost(dp, rc)) return dp_cq_failure(dp);
	if (rc < 0 && rc != -ETIME && rc != -EINTR && rc != -EAGAIN && rc != -EBUSY) return rc;
	/* Snapshot before dispatch, which may itself stage unrelated SQEs. A
	 * positive return can still represent a short submission. */
	incomplete_submit = ring_sq_pending(&dp->ring) != 0;
	while (!dp->stream_stat_more && ring_peek(&dp->ring, &event)) {
		rec->cqes_drained++;
		if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
		dp_dispatch_cqe(dp, &event);
	}
	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	/* An internal FREE can fail while draining without creating an event.
	 * Refuse the round and leave any application events in the FIFO. */
	if (cleanup_error(dp)) return cleanup_error(dp);
	if (incomplete_submit) return -EIO;
	if (dp->fifo.tail - dp->fifo.head > (unsigned int)max) return -EOVERFLOW;
	return fifo_pop_checked(dp, ev, max);
}

/* The bounded path never changes the legacy drain or flush contract. */
#define DP_UNTIL_CQE_BUDGET 256u
#define DP_UNTIL_PASS_BUDGET 32u
#define DP_UNTIL_STALL_LIMIT 3u

int dp_enable_reap_until(struct dp *dp)
{
	int rc;

	if (!dp)
		return -EINVAL;
	if (dp_stream_cq_lost(dp))
		return dp_cq_failure(dp);
	if (dp->reap_until_enabled)
		return 0;
	if (!dp->ops || !dp->ops->flush_checked)
		return -EOPNOTSUPP;
	rc = ring_probe_abs_timer(&dp->ring);
	if (!rc)
		dp->reap_until_enabled = true;
	return rc;
}

/* 0 means quiescent, -EBUSY means immediately actionable SQ backlog. */
static int dp_flush_checked(struct dp *dp)
{
	dp_group_collect(dp);
	int rc = dp->ops->flush_checked(dp);
	rc = dp_flush_merge(rc, cleanup_error(dp));

	if (dp->closing) {
		for (struct dp_req *a = dp->accepts; a; a = a->priv.r[1])
			if (!(a->flags & DP_REQ_CANCELING))
				rc = dp_flush_merge(rc, dp_cancel_req(a));
	}
	return rc;
}

static void dp_until_fatal(struct dp *dp, int rc)
{
	unsigned int err;

	if (rc >= 0 || rc == dp->reap_until_error)
		return;
	if (!dp->reap_until_error) {
		dp->reap_until_error = rc;
		return;
	}
	/* Linux syscall errnos are in 1..4095. Coalesce repeated instances,
	 * but do not lose a separate wait error if mask restoration also fails. */
	err = (unsigned int)-(int64_t)rc;
	if (err < 4096)
		dp->reap_until_errors[err / 64] |= UINT64_C(1) << (err % 64);
}

static void dp_until_error(struct dp *dp, int rc)
{
	if (rc < 0 && rc != -EBUSY && rc != -EAGAIN &&
	    rc != -EINTR && rc != -ETIME)
		dp_until_fatal(dp, rc);
}

static int dp_until_take_error(struct dp *dp)
{
	int rc = dp->reap_until_error;

	dp->reap_until_error = 0;
	for (unsigned int i = 0; i < 64; i++) {
		uint64_t bits = dp->reap_until_errors[i];

		if (bits) {
			unsigned int bit = (unsigned int)__builtin_ctzll(bits);

			dp->reap_until_errors[i] &= ~(UINT64_C(1) << bit);
			dp->reap_until_error = -(int)(i * 64 + bit);
			break;
		}
	}
	return rc;
}

/* Process a bounded acquired CQ snapshot, not a replenished while-loop. */
static unsigned int dp_until_snapshot(struct dp *dp, unsigned int limit,
				      bool *free_completed)
{
	unsigned int ready = ring_cq_ready(&dp->ring), n = 0;
	struct ring_event e;

	if (ready > limit)
		ready = limit;
	while (n < ready && !dp->stream_stat_more && ring_peek(&dp->ring, &e)) {
		struct dp_req *r = (struct dp_req *)(uintptr_t)e.tag;

		if (r->kind == DP_REQ_FREE)
			*free_completed = true;
		dp_dispatch_cqe(dp, &e);
		n++;
	}
	return n;
}

/* Returns whether a syscall ran separately from its return value, because
 * the stop check may avoid the timed syscall. Mask failures are fatal. */
static int dp_wait_until(struct dp *dp, const struct __kernel_timespec *ts,
			 const volatile sig_atomic_t *stop, bool *entered,
			 int *mask_error)
{
	sigset_t all, original;
	int rc;

	*entered = false;
	*mask_error = 0;
	if (dp->group) {
		struct timespec now, remaining;
		int wait_rc;

		if (clock_gettime(CLOCK_MONOTONIC, &now)) return -errno;
		remaining.tv_sec = ts->tv_sec - now.tv_sec;
		remaining.tv_nsec = ts->tv_nsec - now.tv_nsec;
		if (remaining.tv_nsec < 0) { remaining.tv_nsec += 1000000000L; remaining.tv_sec--; }
		if (remaining.tv_sec < 0) remaining = (struct timespec){0};
		wait_rc = group_wait(dp, &remaining, stop, mask_error);
		if (wait_rc < 0 && wait_rc != -ETIME) {
			dp_cq_lost(dp, wait_rc);
			return wait_rc;
		}
		*entered = true;
		rc = dp_ring_submit(dp, 0);
		return rc < 0 ? rc : wait_rc == -ETIME ? -ETIME : rc;
	}
	if (!stop) {
		*entered = true;
		rc = ring_submit_until(&dp->ring, ts, NULL);
		dp_cq_lost(dp, rc);
		if (rc > 0)
			dp->ct.submits++;
	} else {
		sigfillset(&all);
		if (sigprocmask(SIG_BLOCK, &all, &original)) {
			*mask_error = -errno;
			return *mask_error;
		}
		if (*stop) {
			rc = -EINTR;
		} else {
			*entered = true;
			rc = ring_submit_until(&dp->ring, ts, &original);
			dp_cq_lost(dp, rc);
			if (rc > 0)
				dp->ct.submits++;
		}
		if (sigprocmask(SIG_SETMASK, &original, NULL)) {
			*mask_error = -errno;
		}
	}
	return rc;
}

int dp_reap_until(struct dp *dp, struct dp_event *ev, int max,
		  const struct timespec *deadline,
		  const volatile sig_atomic_t *stop)
{
	struct __kernel_timespec ts;
	unsigned int passes = 0, cq_budget = DP_UNTIL_CQE_BUDGET, stalls = 0;
	bool entered_once = false, free_completed = false;
	int last_rc = 0;

	if (!dp || !ev || !deadline || max <= 0 || deadline->tv_sec < 0 ||
	    (uintmax_t)deadline->tv_sec > INT64_MAX || deadline->tv_nsec < 0 ||
	    deadline->tv_nsec >= 1000000000L)
		return -EINVAL;
	if (dp_stream_cq_lost(dp))
		return dp_cq_failure(dp);
	if (!dp->reap_until_enabled)
		return -EOPNOTSUPP;
	ts.tv_sec = (__s64)deadline->tv_sec;
	ts.tv_nsec = (__s64)deadline->tv_nsec;

	for (;;) {
		struct timespec now;
		unsigned int consumed, head_before;
		bool stopped, expired = false, entered;
		int flush_rc, n = 0, rc, mask_error = 0;

		if (dp_stream_cq_lost(dp))
			return dp_cq_failure(dp);
		passes++;
		flush_rc = dp_flush_checked(dp);
		dp_cq_lost(dp, flush_rc);
		if (dp_stream_cq_lost(dp))
			return dp_cq_failure(dp);
		dp_until_error(dp, flush_rc);
		consumed = dp_until_snapshot(dp, cq_budget, &free_completed);
		cq_budget -= consumed;
		if (dp->stream_stat_more)
			return dp_cq_failure(dp);
		if (dp->recv_stream_used)
			n = fifo_pop_checked(dp, ev, max);
		else
			while (n < max && fifo_pop(dp, &ev[n])) n++;
		if (n)
			return n;
		if (cleanup_error(dp))
			return cleanup_error(dp);

		stopped = stop && *stop;
		if (clock_gettime(CLOCK_MONOTONIC, &now)) {
			dp_until_fatal(dp, -errno);
		} else {
			expired = now.tv_sec > ts.tv_sec ||
				(now.tv_sec == ts.tv_sec && now.tv_nsec >= ts.tv_nsec);
		}
		/* Even a pre-existing stop/deadline gets one task-work progress
		 * enter before its outcome, unless this call already entered. */
		if ((stopped || expired) && !entered_once) {
			rc = dp_ring_submit(dp, 0);
			entered_once = true;
			dp_until_error(dp, rc);
			last_rc = rc;
			continue;
		}
		if (stopped)
			return -EINTR;
		if (free_completed ||
		    (dp->closing && !dp->n_req && !conn_live(dp)))
			return 0;
		if (dp->reap_until_error) {
			return dp_until_take_error(dp);
		}
		if (last_rc == -EINTR)
			return -EINTR;
		if (last_rc == -ETIME || expired)
			return 0;
		if ((last_rc == -EBUSY || last_rc == -EAGAIN) &&
		    stalls >= DP_UNTIL_STALL_LIMIT)
			return last_rc;
		if (!cq_budget || passes >= DP_UNTIL_PASS_BUDGET)
			return 0;
		/* CQEs can create more backend work. Reflush before sleeping;
		 * also leave post-snapshot arrivals for another finite pass. */
		if (consumed || ring_cq_ready(&dp->ring)) {
			continue;
		}

		head_before = __atomic_load_n(dp->ring.sq_head, __ATOMIC_ACQUIRE);
		if (flush_rc == -EBUSY || (dp->group && ring_sq_pending(&dp->ring))) {
			/* The group wait uses ppoll, not an enter that submits SQEs.
			 * Submit pending work and recheck CQ/stop/deadline before
			 * sleeping; short submissions may leave more SQEs pending. */
			rc = dp_ring_submit(dp, 0);
			entered = true;
		} else {
			rc = dp_wait_until(dp, &ts, stop, &entered, &mask_error);
		}
		if (entered)
			entered_once = true;
		dp_until_error(dp, rc);
		/* Even an errno normally considered transient is fatal here. */
		dp_until_fatal(dp, mask_error);
		if (rc == -EBUSY || rc == -EAGAIN) {
			if (__atomic_load_n(dp->ring.sq_head, __ATOMIC_ACQUIRE) != head_before ||
			    ring_cq_ready(&dp->ring))
				stalls = 0;
			else
				stalls++;
		} else {
			stalls = 0;
		}
		last_rc = rc;
	}
}

/* ---- statistics ---- */

int dp_ring_sizes(const struct dp *dp, unsigned int *sq_entries, unsigned int *cq_entries)
{
	if (!dp || !sq_entries || !cq_entries)
		return -EINVAL;
	*sq_entries = dp->ring.sq_entries;
	*cq_entries = dp->ring.cq_entries;
	return 0;
}

void dp_limits(const struct dp *dp, struct dp_limits *out)
{
	*out = (struct dp_limits) {
		.hard_limit = dp->cfg.mem, .capture = dp->cfg.allowance,
		.compact_headroom = dp->cfg.compact_headroom,
		.reply_reserve = dp->cfg.reply_reserve,
		.high_watermark = dp->cfg.high_watermark,
		.low_watermark = dp->cfg.low_watermark,
		.max_requests = dp->max_req,
	};
}

unsigned int dp_cleanup_pending(const struct dp *dp)
{
	unsigned int pending = dp->n_cleanup;

	if (dp->group) {
		struct dp_group *g = dp->group;
		unsigned int group_pending;

#ifdef DP_TEST_VALUE_UNREF_HOOK
		{
			extern void dp_test_cleanup_before_lock(struct dp_group *);
			dp_test_cleanup_before_lock(g);
		}
#endif
		pthread_mutex_lock(&g->values_lock);
		if (g->cleanup_error) {
			pthread_mutex_unlock(&g->values_lock);
			return UINT_MAX;
		}
		pending = 0; /* all grouped opaque FREEs are included below */
		group_pending = g->garbage_pending;
		if (UINT_MAX - group_pending < g->copy_closing_pending)
			group_pending = UINT_MAX;
		else
			group_pending += g->copy_closing_pending;
		if (g->opaque_cleanup_pending > UINT_MAX - group_pending)
			group_pending = UINT_MAX;
		else
			group_pending += (unsigned int)g->opaque_cleanup_pending;
		pthread_mutex_unlock(&g->values_lock);
		if (UINT_MAX - pending < group_pending)
			return UINT_MAX;
		pending += group_pending;
	}
	if (dp->cleanup_error) return UINT_MAX;
	return pending;
}

uint64_t dp_capture_need(const struct dp_conn *c)
{
	return c->dp->ops->capture_need(c);
}

int dp_stat(struct dp *dp, struct dp_stat *out)
{
	int rc;

	if (!dp || !out)
		return -EINVAL;
	if (dp_cq_lost(dp, 0))
		return dp_cq_failure(dp);
	rc = dp->ops->stat(dp, out);
	return dp_cq_lost(dp, rc) ? dp_cq_failure(dp) : rc;
}

void dp_counters(const struct dp *dp, struct dp_counters *out)
{
	*out = dp->ct;
	out->sqes = dp->ring.n_sqes;
	out->cqes = dp->ring.n_cqes;
	out->enters = dp->ring.n_enters;
}

int dp_maio_stat(const struct dp *dp, struct dp_maio_stat *out)
{
	if (!dp || !out)
		return -EINVAL;
	if (!dp->maio.area)
		return -EOPNOTSUPP;
	maio_snapshot(&dp->maio, out);
	return dp->maio.stats ? 0 : -ENODATA;
}

const void *dp_maio_area(const struct dp *dp, size_t *len)
{
	const bool bound = dp && dp->maio.area;

	if (len)
		*len = bound ? dp->maio.area_len : 0;
	return bound ? dp->maio.area : NULL;
}

int dp_maio_fd(const struct dp *dp)
{
	return dp && dp->maio.area ? dp->ring.fd : -EOPNOTSUPP;
}
