/* SPDX-License-Identifier: MIT */
/*
 * dp_copy.c: the copy backend (W1). io_uring RECV into a per-connection
 * buffer, one SENDMSG in flight per connection with a FIFO behind it.
 * Emulates the opaque ABI's observable semantics: absolute offsets,
 * nonconsuming inspects, whole-range takes, future skips, the capture
 * hold (any undecided byte stops receiving; a waiting inspect or a
 * decision further ahead reopens it), partial-take restore on failure,
 * budget pressure with coalesced notifications and silent resumption.
 *
 * When a take is pending and the received frontier sits exactly at its
 * fill point, the RECV targets the value's buffer directly: one copy
 * from the socket into the value, the conventional server's path.
 */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <malloc.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include "dp.h"
#include "dp_internal.h"

#ifndef UIO_MAXIOV
#define UIO_MAXIOV 1024		/* iovecs one sendmsg takes */
#endif

/* take/skip request words (priv[]); priv[1] is the send-FIFO link */
#define T_V(r)		((struct dp_value *)(r)->priv.v[0])
#define T_FILLED(r)	((r)->priv.w[2])
#define T_CONS0(r)	((r)->priv.w[3])
#define S_DONE(r)	((r)->priv.w[2])
/* a skip's decision node once cc_skip_progress() linked it into
 * k->decisions (r->decision is NULL then; the list owns the node) */
static struct dp_req **pnextp(struct dp_req *r)		/* parked-take link */
{
	return &r->priv.r[4];
}

#define T_PARKED(r)	((r)->priv.w[5])

struct restore_segment;

struct cc {
	struct dp_conn	*c;
	uint8_t		*buf;			/* rx buffer */
	uint32_t	buf_len, buf_pos, buf_used;
	uint64_t	buf_charge;
	uint64_t	buf_base;		/* stream offset of buf[buf_pos] */
	uint64_t	rcv;			/* received frontier */
	uint64_t	cons;			/* consumed frontier */

	/* failed-take restore: [tail_off, tail_off + tail_len) */
	uint8_t		*tail;
	uint64_t	tail_base, tail_off;
	uint64_t	tail_charge;
	uint32_t	tail_len;
	struct restore_segment *restores;

	struct decision *decisions;

	struct dp_req	*insp, *take, *skip, *recv;
	bool		recv_direct;		/* recv targets the take's value */

	struct dp_req	*sq_head, *sq_tail;	/* frame FIFO, head may be in flight */
	bool		tx_armed;
	struct msghdr	msg;
	struct iovec	iov[3];

	bool		need_arm, need_issue;	/* SQ was full */
	bool		in_pressure;
	bool		recv_cancel, tx_cancel, close_retry;
	bool		closing_counted;
};

struct decision {
	uint64_t off, end;
	struct decision *next;
};

struct restore_segment {
	uint8_t *buf;
	uint64_t base;
	uint64_t charge;
	uint32_t len;
	struct restore_segment *next;
};

struct cdp {
	struct dp_req	*parked_head, *parked_tail;
	uint64_t	parked_bytes;
	uint64_t	framing_bytes;		/* staged prefix + suffix */
	uint32_t	memory_mode;
};

static struct cc *K(struct dp_conn *c) { return c->bpriv; }
static struct cdp *D(struct dp *dp) { return dp->bpriv; }

#ifdef DP_TEST_GROUP_WAIT_HOOK
bool dp_test_group_copy_rx_inflight(struct dp_conn *c)
{
	return K(c)->recv != NULL;
}
#endif

static struct dp_req **sq_nextp(struct dp_req *r)	/* send-FIFO link */
{
	return &r->priv.r[1];
}

/* The recv record's pinned take value (direct receives only): the value
 * buffer is the RECV's destination, so it must outlive the SQE. The pin
 * belongs to the record, not the connection: cc_try_arm() runs inside
 * copy_recv_complete() before the completing record drops its own pin,
 * so a second direct receive can be armed while the first is completing. */
#define R_PINV(r)	((r)->priv.v[0])

/* DP_ECHO_TRACE, read once: it is asked on every receive and every inspect. */
static bool copy_trace(void)
{
	static int on = -1;
	int value = __atomic_load_n(&on, __ATOMIC_RELAXED);

	if (value < 0) {
		value = getenv("DP_ECHO_TRACE") != NULL;
		__atomic_store_n(&on, value, __ATOMIC_RELAXED);
	}
	return value;
}

/* ---- private allocation fault injection (deterministic tests) ---- */

uint32_t dp_test_fail_decision, dp_test_fail_restore, dp_test_fail_admit;

/* Fail the (n+1)-th matching allocation when set to n+1; 0 never fails. */
static bool test_fail(uint32_t *counter)
{
	if (!*counter)
		return false;
	return --*counter == 0;
}

/* Keep candidate capacity private under admission serialization across malloc
 * and rounding checks. Lock-free statistics see only committed capacity.
 * Payload copying and all ring operations happen after this lock is dropped. */
static int copy_group_alloc(struct dp *dp, size_t len, bool inject,
			    void **out, uint64_t *charge)
{
	void *p;
	size_t usable = 0;
	uint64_t used;
	int rc;

	*out = NULL;
	*charge = 0;
	if (!len) return 0;
	pthread_mutex_lock(&dp->group->values_lock);
	used = __atomic_load_n(&dp->group->copy_capacity, __ATOMIC_RELAXED);
	if (used > dp->cfg.allowance || len > dp->cfg.allowance - used) {
		rc = -ENOBUFS; goto unlock;
	}
	p = inject && test_fail(&dp_test_fail_admit) ? NULL : malloc(len);
	if (!p) { rc = -ENOMEM; goto unlock; }

#ifdef DP_TEST_COPY_USABLE_HOOK
	extern size_t dp_test_copy_usable(void *, size_t);
	usable = dp_test_copy_usable(p, len);
#else
	usable = malloc_usable_size(p);
#endif
	if (usable < len) { free(p); rc = -EIO; goto unlock; }
	if (usable > dp->cfg.allowance - used) {
#ifdef DP_TEST_GROUP_WAIT_HOOK
		extern void dp_test_copy_rounding_failure(struct dp *, uint64_t, uint64_t, uint64_t);
		dp_test_copy_rounding_failure(dp, len, usable,
			dp->cfg.allowance - used - len);
#endif
		free(p); rc = -ENOBUFS; goto unlock;
	}
	rc = dp_copy_reserve_locked(dp, usable);
	if (rc) { free(p); goto unlock; }
	dp_copy_commit_locked(dp);
	*out = p;
	*charge = usable;
unlock:
	pthread_mutex_unlock(&dp->group->values_lock);
#ifdef OKVS_GROUP_NATIVE_TEST
	if (rc == -ENOBUFS && getenv("OKVS_NATIVE_TRACE_BUDGET"))
		fprintf(stderr, "OKVS_GROUP_NATIVE copy_alloc_park requested=%zu usable=%zu usable_known=%u used=%llu limit=%llu\n",
			len, usable, usable != 0, (unsigned long long)used,
			(unsigned long long)dp->cfg.allowance);
#endif
	return rc;
}

static void cc_update_undecided(struct cc *k)
{
	k->c->undecided = k->rcv > k->cons ? k->rcv - k->cons : 0;
}

/* Physical pointer of stream offset off inside the rx buffer. */
static uint8_t *buf_at(struct cc *k, uint64_t off)
{
	return k->buf + k->buf_pos + (off - k->buf_base);
}

/*
 * Copy n received bytes at off out of the retained segments (tail, buf).
 * The segments are disjoint and ordered; the copy stops at the first
 * gap, which only the received frontier can produce.
 */
static uint32_t cc_copy_out(struct cc *k, uint64_t off, void *dst, uint32_t n)
{
	uint8_t *d = dst;
	uint32_t left = n;

	while (left) {
		uint64_t cover_end;
		uint8_t *src;
		size_t m;
		struct restore_segment *restore;

		if (k->tail_len && off >= k->tail_off &&
		    off < k->tail_off + k->tail_len) {
			cover_end = k->tail_off + k->tail_len;
			src = k->tail + (off - k->tail_base);
		} else if (k->buf_used && off >= k->buf_base &&
			   off < k->buf_base + k->buf_used) {
			cover_end = k->buf_base + k->buf_used;
			src = buf_at(k, off);
		} else {
			for (restore = k->restores; restore; restore = restore->next)
				if (off >= restore->base &&
				    off < restore->base + restore->len)
					break;
			if (!restore)
				break;
			cover_end = restore->base + restore->len;
			src = restore->buf + (off - restore->base);
		}
		m = cover_end - off;
		if (m > left)
			m = left;
		memcpy(d, src, m);
		d += m;
		off += m;
		left -= m;
	}
	return n - left;
}

/* Count coverage without touching payload, stopping at any decided range. */
static uint32_t cc_available(struct cc *k, uint64_t off, uint32_t cap)
{
	uint64_t start = off, limit = off + cap;
	struct decision *d;
	struct dp_req *range = k->take ? k->take : k->skip;

	for (d = k->decisions; d; d = d->next) {
		if (d->off <= off && off < d->end)
			return 0;
		if (d->off > off && d->off < limit)
			limit = d->off;
	}
	if (range && range->range.off > off && range->range.off < limit)
		limit = range->range.off;
	while (off < limit) {
		uint64_t end = off;
		struct restore_segment *s;

		if (k->tail_len && off >= k->tail_off && off < k->tail_off + k->tail_len)
			end = k->tail_off + k->tail_len;
		if (k->buf_used && off >= k->buf_base && off < k->buf_base + k->buf_used &&
		    k->buf_base + k->buf_used > end)
			end = k->buf_base + k->buf_used;
		for (s = k->restores; s; s = s->next)
			if (off >= s->base && off < s->base + s->len && s->base + s->len > end)
				end = s->base + s->len;
		if (end == off)
			break;
		off = end < limit ? end : limit;
	}
	return (uint32_t)(off - start);
}

/*
 * Drop retained bytes the consumed frontier has passed.
 *
 * A receive into the buffer's tail may be in flight (the one an inspect beyond the received bytes waits for). It lands
 * at buf + buf_pos + buf_used as that was when it was armed, and its completion appends its bytes there. So while it is
 * in flight buf_pos + buf_used does not change: a drop that empties the buffer moves buf_pos up to the tail and does
 * not reset it to the start (the next bytes would be read from where the buffer used to begin), and the buffer is not
 * moved down to make room. Both wait for the completion, or for the next receive to be armed.
 */
static void cc_reclaim(struct cc *k)
{
	bool tail_recv = k->recv && !k->recv_direct;

	if (k->cons > k->buf_base) {
		uint64_t drop = k->cons - k->buf_base;

		if (drop >= k->buf_used) {
			k->buf_base = k->rcv;
			k->buf_pos = tail_recv ? k->buf_pos + k->buf_used : 0;
			k->buf_used = 0;
		} else {
			k->buf_base += drop;
			k->buf_pos += (uint32_t)drop;
			k->buf_used -= (uint32_t)drop;
		}
	}
	if (k->tail_len && k->cons > k->tail_off) {
		uint64_t drop = k->cons - k->tail_off;

		if (drop >= k->tail_len) {
			free(k->tail);
			dp_copy_release(k->c->dp, k->tail_charge);
			k->tail_charge = 0;
			k->tail = NULL;
			k->tail_len = 0;
		} else {
			k->tail_off += drop;
			k->tail_len -= (uint32_t)drop;
		}
	}
	{
		struct restore_segment **p = &k->restores;

		while (*p) {
			struct restore_segment *restore = *p;

			if (k->cons <= restore->base) {
				p = &restore->next;
				continue;
			}
			if (k->cons - restore->base >= restore->len) {
				*p = restore->next;
				free(restore->buf);
				dp_copy_release(k->c->dp, restore->charge);
				free(restore);
				continue;
			}
			restore->len -= (uint32_t)(k->cons - restore->base);
			restore->base = k->cons;
			p = &restore->next;
		}
	}
	if (!k->buf_used) {
		k->buf_base = k->rcv;
		if (!tail_recv)
			k->buf_pos = 0;
	} else if (k->buf_pos && !tail_recv &&
		   k->buf_len - k->buf_pos - k->buf_used < k->buf_len / 8) {
		memmove(k->buf, k->buf + k->buf_pos, k->buf_used);
		k->buf_pos = 0;
	}
}

/*
 * Sweep the consumed frontier across contiguous decided ranges and
 * reclaim what it passed. Decided bytes are consumed (an unsuccessful
 * take restores its prefix; a skip never restores what it discarded);
 * the sweep stops at the first undecided byte, so a decision that
 * starts past undecided bytes never consumes them.
 */
static void cc_decide(struct cc *k, uint64_t off, uint32_t len,
		      struct decision *d)
{
	struct decision **p = &k->decisions;

	if (!len) {
		free(d);
		return;
	}
	/* Reserved before the request was accepted: a completion cannot
	 * consume bytes without being able to record the decision. */
	d->off = off;
	d->end = off + len;
	while (*p && (*p)->off < d->off)
		p = &(*p)->next;
	d->next = *p;
	*p = d;
	while (k->decisions && k->decisions->off <= k->cons) {
		d = k->decisions;
		if (d->end <= k->cons) {
			k->decisions = d->next;
			free(d);
			continue;
		}
		if (d->off > k->cons)
			break;
		k->cons = d->end;
		k->decisions = d->next;
		free(d);
	}
	cc_reclaim(k);
}

static bool take_parked(const struct dp_req *r)
{
	return r && T_PARKED(r);
}

static void req_done(struct dp_req *r, int32_t res, uint32_t flags,
		     uint64_t e0, uint64_t e1)
{
	free(r->decision);
	r->decision = NULL;
	free(r->restore_record);
	r->restore_record = NULL;
	dp_event_push(r->dp, r->tag, res, flags, e0, e1);
	dp_req_free(r);
}

/* ---- pressure (budget) ---- */

static void copy_budget_update(struct dp *dp)
{
	struct cdp *d = D(dp);

	if (dp->group) {
		d->memory_mode = __atomic_load_n(&dp->group->copy_memory_mode, __ATOMIC_RELAXED);
		return;
	}
	if (dp_held_bytes(dp) >= dp->cfg.high_watermark)
		d->memory_mode = 1;
	else if (dp_held_bytes(dp) <= dp->cfg.low_watermark)
		d->memory_mode = 0;
}

static bool copy_lowmem(const struct dp *dp)
{
	return dp->group ? __atomic_load_n(&dp->group->copy_memory_mode, __ATOMIC_RELAXED) != 0 :
		dp_held_bytes(dp) >= dp->cfg.high_watermark;
}

static void copy_group_count(struct dp *dp, uint64_t bytes)
{
	if (dp->group)
		__atomic_add_fetch(&dp->group->copy_copied_bytes, bytes, __ATOMIC_RELAXED);
}

static void copy_park(struct dp_req *r)
{
	struct dp *dp = r->dp;
	struct cdp *d = D(dp);
	struct cc *k = K(r->c);

	*pnextp(r) = NULL;
	if (d->parked_tail)
		*pnextp(d->parked_tail) = r;
	else
		d->parked_head = r;
	d->parked_tail = r;
	T_PARKED(r) = 1;
	d->parked_bytes += r->range.len;
	if (!k->in_pressure) {
		k->in_pressure = true;
		dp->ct.pressure_events++;
		dp_event_push(dp, r->c->tag, -ENOBUFS,
			      DP_EV_MORE | DP_EV_PRESSURE, 0, k->rcv);
#ifdef OKVS_GROUP_NATIVE_TEST
		if (getenv("OKVS_NATIVE_TRACE_BUDGET"))
			fprintf(stderr, "OKVS_GROUP_NATIVE copy_park take=%#llx requested=%u rx_charge=%llu\n",
				(unsigned long long)r->tag, r->range.len,
				(unsigned long long)k->buf_charge);
#endif
	}
}

static void copy_unpark(struct dp_req *r)
{
	struct dp *dp = r->dp;
	struct cdp *d = D(dp);
	struct dp_req **p = &d->parked_head, *prev = NULL;

	while (*p && *p != r) {
		prev = *p;
		p = pnextp(*p);
	}
	if (*p) {
		*p = *pnextp(r);
		if (d->parked_tail == r)
			d->parked_tail = prev;
		d->parked_bytes -= r->range.len;
	}
	T_PARKED(r) = 0;
	K(r->c)->in_pressure = false;
}

static void take_consume_present(struct cc *k);
static int cc_try_arm(struct cc *k);
static int take_admit(struct dp_req *r);
static void copy_take_fail(struct cc *k, int err, bool closing);

static void copy_unpark_sweep(struct dp *dp)
{
	struct cdp *d = D(dp);

	if (dp->closing)
		return;
	while (d->parked_head) {
		struct dp_req *r = d->parked_head;
		struct cc *k = K(r->c);

		/* A parked take holds metadata only: no value exists and
		 * nothing is charged, so the live total plus the candidate
		 * length is the one admission test. FIFO order; every
		 * iteration removes one request, so the loop is bounded. */
		if (!dp->group && dp_held_bytes(dp) + r->range.len > dp->cfg.allowance)
			break;
		int rc = take_admit(r);
		if (rc == -ENOBUFS)
			break;
		if (rc) {
			copy_take_fail(k, rc, false);
			continue;
		}
	}
}

/* ---- take ---- */

/*
 * Admit a staged take: allocate its value exactly once and charge the
 * budget. r is k->take and not parked; the caller has checked
 * bytes_held + len <= allowance. On allocation failure the take fails
 * with -ENOMEM and its bytes stay in the stream.
 */
static int take_admit(struct dp_req *r)
{
	struct dp *dp = r->dp;
	struct cc *k = K(r->c);
	void *buf;
	uint64_t charge = 0;
	int rc;

	if (dp->group) {
		rc = copy_group_alloc(dp, r->range.len, true, &buf, &charge);
		if (rc) return rc;
	} else {
		if (test_fail(&dp_test_fail_admit)) buf = NULL;
		else buf = r->range.len ? malloc(r->range.len) : NULL;
		if (r->range.len && !buf) return -ENOMEM;
	}
	{
		struct dp_value *v = dp_value_new(dp, r->range.len,
			 copy_lowmem(dp) ?
			 DP_EV_FORWARD_ONLY : 0, buf, true);

		if (!v) {
			free(buf);
			dp_copy_release(dp, charge);
			return -ENOMEM;
		}
		v->copy_charge = charge;
		r->priv.v[0] = v;
	}
	if (take_parked(r))
		copy_unpark(r);
	copy_budget_update(dp);
	take_consume_present(k);
	if (k->take && T_FILLED(k->take) < k->take->range.len)
		cc_try_arm(k);
	return 0;
}

static void copy_take_complete(struct cc *k)
{
	struct dp_req *r = k->take;
	struct dp_value *v = T_V(r);

	k->take = NULL;
	cc_decide(k, r->range.off, r->range.len, r->decision);
	r->decision = NULL;
	req_done(r, (int32_t)r->range.len,
		       v->flags & DP_EV_FORWARD_ONLY, (uintptr_t)v, 0);
	cc_update_undecided(k);
}

/*
 * The take failed: its received prefix stays in the stream (ABI: an
 * unsuccessful RECV_OBJECT restores its prefix). Merge every retained
 * byte (tail, buffer, the value's filled prefix) into one tail segment
 * so later inspects, skips and retries see them; roll the consumed
 * frontier back to where staging found it. A parked take has no value
 * (T_V NULL) and no filled prefix; it fails without touching the stream.
 */
static void copy_take_fail(struct cc *k, int err, bool closing)
{
	struct dp_req *r = k->take;
	struct dp_value *v = T_V(r);
	uint32_t filled = T_FILLED(r);
	uint64_t off = r->range.off;
	uint64_t cons0 = T_CONS0(r);

	k->take = NULL;
	if (take_parked(r))
		copy_unpark(r);
	if (!closing) {
		if (filled) {
			/* Keep the partially assembled value as its own stream segment;
			 * existing buffer/tail segments remain independently owned. */
			struct restore_segment *restore = r->restore_record;
			struct restore_segment **p = &k->restores;

			restore->buf = v->buf;
			restore->base = off;
			restore->len = filled;
			restore->charge = v->copy_charge;
			v->copy_charge = 0;
			while (*p && (*p)->base < off)
				p = &(*p)->next;
			restore->next = *p;
			*p = restore;
			r->restore_record = NULL;
			v->buf = NULL;
			v->owns_buf = false;
		}
		k->cons = cons0;
	}
	free(r->decision);
	r->decision = NULL;
	free(r->restore_record);
	r->restore_record = NULL;
	if (v)
		dp_value_put(v);
	k->c->dp->ct.cancels += err == -ECANCELED;
	req_done(r, err, 0, 0, 0);
	cc_update_undecided(k);
}

/* Move bytes the stream already holds into the pending take's value.
 * A parked take has no value yet; there is nothing to fill. */
static void take_consume_present(struct cc *k)
{
	while (k->take && T_V(k->take) && T_FILLED(k->take) < k->take->range.len) {
		struct dp_req *r = k->take;
		uint64_t fp = r->range.off + T_FILLED(r);
		uint64_t avail = k->rcv > fp ? k->rcv - fp : 0;
		uint32_t n, cap;

		if (!avail)
			break;
		cap = r->range.len - T_FILLED(r);
		n = cc_copy_out(k, fp, T_V(r)->buf + T_FILLED(r),
				avail < cap ? (uint32_t)avail : cap);
		if (!n)
			break;
		T_FILLED(r) += n;
			k->c->dp->ct.copy_value_bytes += n;
		copy_group_count(k->c->dp, n);
	}
	if (k->take && T_V(k->take) && T_FILLED(k->take) == k->take->range.len)
		copy_take_complete(k);
}

/* ---- receive arming ---- */

static int cc_try_arm(struct cc *k)
{
	struct dp_conn *c = k->c;
	struct dp *dp = c->dp;
	struct dp_req *t = k->take, *recv;
	struct io_uring_sqe *sqe;
	uint8_t *dst;
	uint32_t len;
	bool direct;

	if (k->recv || c->eof || c->rx_errno ||
	    c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return 0;
	if (take_parked(t))
		return 0;				/* admission blocked */

	direct = t && T_FILLED(t) < t->range.len &&
		 k->rcv == t->range.off + T_FILLED(t);
	if (!direct) {
		bool demand;

		if (k->rcv > k->cons) {		/* capture hold */
			demand = (t && t->range.off + t->range.len > k->rcv) ||
				 (k->skip && k->skip->range.off + k->skip->range.len > k->rcv) ||
				 (k->insp && k->insp->inspect.off >= k->rcv);
			if (!demand)
				return 0;
		}
		cc_reclaim(k);
		/* The tail can own the frontier: then a take must be filling
		 * it directly and the direct path above applies instead. */
		if (k->buf_base + k->buf_used != k->rcv)
			return 0;
		len = k->buf_len - k->buf_pos - k->buf_used;
		if (!len) {
			if (k->insp) {		/* buffer full of undecided bytes */
				struct dp_req *r = k->insp;

				k->insp = NULL;
				req_done(r, -ENOBUFS, 0, 0, 0);
			}
			return 0;
		}
		dst = k->buf + k->buf_pos + k->buf_used;
	} else {
		dst = T_V(t)->buf + T_FILLED(t);
		len = t->range.len - T_FILLED(t);
	}

	recv = dp_req_alloc_int(dp, DP_REQ_RECV, c, 0);
	if (!recv) {
		k->need_arm = true;
		return -ENOMEM;
	}
	sqe = ring_sqe(&dp->ring);
	if (!sqe) {
		recv->done = true;
		dp_req_free(recv);
		k->need_arm = true;
		return -EBUSY;
	}
	k->need_arm = false;
	k->recv = recv;
	k->recv_direct = direct;
	if (direct) {
		/* The take can be failed by close before this CQE arrives.
		 * Keep its destination alive until the kernel has completed
		 * the RECV. The pin is this record's: a new direct receive
		 * may already be armed when this one completes. */
		dp_value_get(T_V(t));
		R_PINV(recv) = T_V(t);
	}
	sqe->opcode = IORING_OP_RECV;
	dp_sqe_conn(sqe, c);
	sqe->addr = (uintptr_t)dst;
	sqe->len = len;
	sqe->user_data = (uintptr_t)recv;
	return 0;
}

/* ---- the receive path ---- */

static void cc_feed(struct cc *k)
{
	take_consume_present(k);
	if (k->skip) {
		struct dp_req *r = k->skip;

		while (S_DONE(r) < r->range.len) {
			uint64_t sp = r->range.off + S_DONE(r);
			uint64_t avail = k->rcv > sp ? k->rcv - sp : 0;
			uint32_t n;

			if (!avail)
				break;
			n = avail > r->range.len - S_DONE(r) ?
			    r->range.len - S_DONE(r) : (uint32_t)avail;
			S_DONE(r) += n;
		}
		/*
		 * Consume the skip's arrived prefix as it streams in, the
		 * way the kernel's DISCARD does (no backing retained; dp.h:
		 * a failed DISCARD does not restore what it already
		 * discarded), so a skip longer than the receive buffer
		 * cannot fill it with decided bytes and stall the stream
		 * while the peer has already sent the rest.
		 *
		 * The frontier only moves over the contiguous decided
		 * prefix: staging guarantees off >= cons, and no other
		 * decision can overlap the skip, so off <= cons makes
		 * [cons, off + done) decided in its entirety. When the
		 * skip starts past cons - undecided bytes precede it - the
		 * frontier stays put: those bytes remain retained and
		 * inspectable, the buffer fills, and collection stops,
		 * which is exactly the ABI's behavior while a stream holds
		 * undecided bytes (the peer sees TCP flow control). The
		 * arrived prefix is never confused with the declared
		 * range: done counts only received bytes, so an EOF or
		 * cancellation mid-skip consumes exactly what arrived, and
		 * completion records the whole range through cc_decide()
		 * with the request's preallocated node (no allocation
		 * happens on this path, so progress cannot fail to
		 * consume or falsely consume).
		 */
		{
			uint64_t prog = r->range.off + S_DONE(r);

			if (r->range.off <= k->cons && prog > k->cons) {
				k->cons = prog;
				cc_reclaim(k);
			}
		}
		if (S_DONE(r) == r->range.len) {
			k->skip = NULL;
			cc_decide(k, r->range.off, r->range.len, r->decision);
			r->decision = NULL;
			req_done(r, (int32_t)r->range.len, 0, 0, 0);
		}
	}
	if (k->insp && k->insp->inspect.off < k->rcv) {
		struct dp_req *r = k->insp;
		uint32_t n = r->kind == DP_REQ_AVAILABLE ?
			cc_available(k, r->inspect.off, r->inspect.cap) :
			cc_copy_out(k, r->inspect.off, r->inspect.buf, r->inspect.cap);

		k->insp = NULL;
		if (r->kind == DP_REQ_INSPECT) {
			k->c->dp->ct.copy_inspect_bytes += n;
			copy_group_count(k->c->dp, n);
		}
		req_done(r, n ? (int32_t)n : -ENODATA, 0, 0, 0);
	}
	cc_update_undecided(k);
}

static void copy_rx_ended(struct cc *k, int err)
{
	struct dp_conn *c = k->c;

	c->state = DP_CONN_RX_ENDED;
	if (err)
		c->rx_errno = err;
	else
		c->eof = true;
	if (k->take)
		copy_take_fail(k, err ? err : -ENODATA, false);
	if (k->skip) {
		struct dp_req *r = k->skip;

		k->skip = NULL;
		c->dp->ct.cancels += err == -ECANCELED;
		req_done(r, err ? err : -ENODATA, 0, 0, 0);
	}
	if (k->insp) {
		struct dp_req *r = k->insp;

		k->insp = NULL;
		req_done(r, err ? err : 0, 0, 0, 0);
	}
	dp_event_push(c->dp, c->tag, err, DP_EV_MORE | (err ? 0 : DP_EV_EOF),
		      0, 0);
	cc_update_undecided(k);
}

static void copy_recv_complete(struct dp_req *r, const struct ring_event *ev)
{
	struct dp_conn *c = r->c;
	struct cc *k = K(c);
	struct dp_value *pin = R_PINV(r);
	bool direct = k->recv_direct;

	if (copy_trace())
		fprintf(stderr, "recv fd=%d res=%d eof=%d err=%d\n",
			c->fd, ev->res, c->eof, c->rx_errno);
	k->recv = NULL;
	k->recv_direct = false;
	R_PINV(r) = NULL;
	if (c->state >= DP_CONN_CLOSING) {
		if (pin)
			dp_value_put(pin);	/* data, if any, is dropped */
		dp_req_free(r);
		return;
	}
	if (ev->res == 0) {
		copy_rx_ended(k, 0);
	} else if (ev->res > 0) {
		k->rcv += ev->res;
		if (direct && k->take) {
			struct dp_req *t = k->take;

			T_FILLED(t) += ev->res;
			c->dp->ct.copy_value_bytes += ev->res;
			copy_group_count(c->dp, ev->res);
			if (T_FILLED(t) == t->range.len)
				copy_take_complete(k);
			cc_feed(k);
		} else {
			k->buf_used += ev->res;
			cc_feed(k);
		}
		cc_update_undecided(k);
		cc_try_arm(k);
	} else if (ev->res == -EINTR || ev->res == -EAGAIN) {
		cc_try_arm(k);
	} else {
		copy_rx_ended(k, ev->res);
	}
	if (pin)
		dp_value_put(pin);
	dp_req_free(r);
}

/* ---- sending ---- */

/*
 * dp_sendv's request block (priv.v[0]): the n ranges, copied at staging, then
 * the iovec array every SENDMSG of the vector is built into (the prefix, the
 * ranges and the suffix, at most UIO_MAXIOV of them).
 */
static struct dp_range *vec_ranges(const struct dp_req *r)
{
	return r->priv.v[0];
}

static struct iovec *vec_iov(const struct dp_req *r)
{
	return (struct iovec *)(vec_ranges(r) + r->send.nvec);
}

static void copy_send_drop(struct dp_req *r)
{
	if (r->send.nvec) {
		struct dp_range *g = vec_ranges(r);

		/* one reference per range, whether the caller's or the record's */
		for (unsigned int i = 0; i < r->send.nvec; i++)
			dp_value_put(g[i].value);
		free(g);
		r->priv.v[0] = NULL;
	} else if (r->send.v) {
		dp_value_put(r->send.v);
	}
	free(r->send.prefix);
	free(r->send.suffix);
	r->send.prefix = r->send.suffix = NULL;
	D(r->dp)->framing_bytes -= r->send.prefix_len + r->send.suffix_len;
	if (r->dp->group)
		__atomic_sub_fetch(&r->dp->group->copy_framing,
				   r->send.prefix_len + r->send.suffix_len, __ATOMIC_RELAXED);
}

/*
 * Append what is left of [base, base + len) once the cursor has passed its
 * first bytes. False when the array is full and bytes of the segment remain.
 */
static bool iov_add(struct iovec *iov, unsigned int *niov, uint64_t *cursor,
		    const void *base, uint64_t len)
{
	if (*cursor >= len) {			/* sent already, or empty */
		*cursor -= len;
		return true;
	}
	if (*niov == UIO_MAXIOV)
		return false;
	iov[*niov].iov_base = (void *)((uintptr_t)base + *cursor);
	iov[*niov].iov_len = len - *cursor;
	(*niov)++;
	*cursor = 0;
	return true;
}

/*
 * The iovecs of a vector from the byte cursor on: the prefix, every range, the
 * suffix. A SENDMSG takes UIO_MAXIOV at most, so a vector of 1023 or 1024
 * ranges with a prefix and a suffix goes out in two: *cut says bytes remain
 * past this window. The completion then continues from the cursor like any
 * short send, and this SENDMSG holds back its push (MSG_MORE) for the next.
 */
static unsigned int copy_vec_iov(const struct dp_req *r, uint64_t cursor, bool *cut)
{
	const struct dp_range *g = vec_ranges(r);
	struct iovec *iov = vec_iov(r);
	unsigned int i, niov = 0;

	*cut = true;
	if (!iov_add(iov, &niov, &cursor, r->send.prefix, r->send.prefix_len))
		return niov;
	for (i = 0; i < r->send.nvec; i++)
		if (!iov_add(iov, &niov, &cursor,
			     (uint8_t *)g[i].value->buf + g[i].off, g[i].len))
			return niov;
	if (!iov_add(iov, &niov, &cursor, r->send.suffix, r->send.suffix_len))
		return niov;
	*cut = false;
	return niov;
}

static int copy_send_issue(struct cc *k)
{
	struct dp_req *r = k->sq_head;
	struct dp_conn *c = k->c;
	struct io_uring_sqe *sqe;
	struct iovec *iov = k->iov;
	uint64_t base[3], cursor;
	uint32_t seglen[3];
	int i, niov = 0;
	bool cut = false;

	if (!r || k->tx_armed)
		return 0;
	if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
		return 0;

	cursor = r->send.sent;
	if (r->send.nvec) {
		niov = (int)copy_vec_iov(r, cursor, &cut);
		iov = vec_iov(r);
	} else {
		base[0] = (uintptr_t)r->send.prefix;
		seglen[0] = r->send.prefix_len;
		base[1] = (uintptr_t)(r->send.v ?
				      (uint8_t *)r->send.v->buf + r->send.off : NULL);
		seglen[1] = r->send.v ? r->send.len : 0;
		base[2] = (uintptr_t)r->send.suffix;
		seglen[2] = r->send.suffix_len;

		for (i = 0; i < 3; i++) {
			if (cursor >= seglen[i]) {
				cursor -= seglen[i];
				continue;
			}
			k->iov[niov].iov_base = (void *)(base[i] + cursor);
			k->iov[niov].iov_len = seglen[i] - cursor;
			cursor = 0;
			niov++;
		}
	}
	memset(&k->msg, 0, sizeof(k->msg));
	k->msg.msg_iov = iov;
	k->msg.msg_iovlen = niov;

	sqe = ring_sqe(&c->dp->ring);
	if (!sqe) {
		k->need_issue = true;
		return -EBUSY;
	}
	k->need_issue = false;
	k->tx_armed = true;
	sqe->opcode = IORING_OP_SENDMSG;
	dp_sqe_conn(sqe, c);
	sqe->addr = (uintptr_t)&k->msg;
	sqe->msg_flags = MSG_WAITALL | MSG_NOSIGNAL |
			 (r->send.more || cut ? MSG_MORE : 0);
	sqe->user_data = (uintptr_t)r;
	return 0;
}

/* Fail every queued frame (not an in-flight one) with err. */
static void copy_send_fail_rest(struct cc *k, int32_t err)
{
	while (k->sq_head) {
		struct dp_req *r = k->sq_head;

		k->sq_head = *sq_nextp(r);
		k->c->dp->ct.cancels += err == -ECANCELED;
		copy_send_drop(r);		/* before req_done wipes r */
		req_done(r, err, 0, 0, 0);
	}
	k->sq_tail = NULL;
}

static void copy_send_complete(struct dp_req *r, const struct ring_event *ev)
{
	struct dp_conn *c = r->c;
	struct cc *k = K(c);
	uint64_t total = r->send.prefix_len + r->send.len + r->send.suffix_len;

	k->tx_armed = false;
	if (ev->res > 0) {
		r->send.sent += ev->res;
		if (r->send.sent < total) {
			if (c->state == DP_CONN_CLOSING) {
				k->sq_head = *sq_nextp(r);
				if (!k->sq_head)
					k->sq_tail = NULL;
				copy_send_drop(r);
				req_done(r, (int32_t)r->send.sent, 0, 0, 0);
				copy_send_fail_rest(k, -ECANCELED);
				return;
			}
			copy_send_issue(k);	/* continue from the cursor */
			return;
		}
		k->sq_head = *sq_nextp(r);	/* r is the head */
		if (!k->sq_head)
			k->sq_tail = NULL;
		c->dp->ct.send_bytes += total;
		copy_send_drop(r);		/* before req_done wipes r */
		req_done(r, (int32_t)total,
			 r->send.last ? DP_EV_CONSUMED : 0, 0, 0);
		if (c->state == DP_CONN_CLOSING || c->state == DP_CONN_TERMINAL)
			copy_send_fail_rest(k, -ECANCELED);
		else
			copy_send_issue(k);
		return;
	}
	if (ev->res == -EINTR || ev->res == -EAGAIN) {
		copy_send_issue(k);
		return;
	}
	/* this frame failed: it and every queued follower are canceled */
	k->sq_head = *sq_nextp(r);
	copy_send_drop(r);
	req_done(r, ev->res, 0, 0, 0);
	copy_send_fail_rest(k, -ECANCELED);
}

/* ---- backend operations ---- */

static int copy_open(struct dp *dp)
{
	struct cdp *d = calloc(1, sizeof(*d));

	if (!d)
		return -ENOMEM;
	dp->bpriv = d;
	return 0;
}

static void copy_close(struct dp *dp)
{
	free(dp->bpriv);
	dp->bpriv = NULL;
}

static uint64_t copy_capture_need(const struct dp_conn *c)
{
	const struct cc *k = c->bpriv;

	return k->take && take_parked(k->take) ? k->take->range.len : 0;
}

static int copy_stat(struct dp *dp, struct dp_stat *out)
{
	struct cdp *d = D(dp);
	unsigned int streams = 0;

	for (struct dp_conn *c = dp->conns; c; c = c->next)
		if (c->state != DP_CONN_TERMINAL)
			streams++;
	memset(out, 0, sizeof(*out));
	out->backing_bytes = dp->group ? __atomic_load_n(&dp->group->copy_capacity, __ATOMIC_RELAXED) : dp_held_bytes(dp);
	out->bytes_held = dp_held_bytes(dp);
	out->copied_bytes = dp->group ? __atomic_load_n(&dp->group->copy_copied_bytes, __ATOMIC_RELAXED) :
		dp->ct.copy_value_bytes + dp->ct.copy_inspect_bytes;
	out->framing_bytes = dp->group ? __atomic_load_n(&dp->group->copy_framing, __ATOMIC_RELAXED) : d->framing_bytes;
	out->hard_limit = dp->cfg.mem;
	out->objects = dp_held_values(dp);
	out->streams = dp->group ? __atomic_load_n(&dp->group->copy_streams, __ATOMIC_RELAXED) : streams;
	out->memory_mode = dp->group ? __atomic_load_n(&dp->group->copy_memory_mode, __ATOMIC_RELAXED) : d->memory_mode;
	return 0;
}

static int copy_conn_attach(struct dp_conn *c)
{
	struct cc *k = calloc(1, sizeof(*k));
	int rc;

	if (!k)
		return -ENOMEM;
	k->c = c;
	k->buf_len = c->dp->cfg.rx_buf;
	if (c->dp->group) {
		void *buf;
		rc = copy_group_alloc(c->dp, k->buf_len, false, &buf, &k->buf_charge);
		if (rc) { free(k); return rc; }
		k->buf = buf;
	} else {
		k->buf = malloc(k->buf_len);
		if (!k->buf) { free(k); return -ENOMEM; }
	}
	c->bpriv = k;
	c->state = DP_CONN_OPEN;
	dp_event_push(c->dp, c->tag, 0, DP_EV_MORE, 0, 0);
	cc_try_arm(k);
	return 0;
}

static void copy_conn_close(struct dp_conn *c)
{
	struct dp *dp = c->dp;
	struct cc *k = K(c);

	if (dp->group && !k->closing_counted) {
		pthread_mutex_lock(&dp->group->values_lock);
		assert(dp->group->copy_closing_pending != UINT_MAX);
		dp->group->copy_closing_pending++;
		k->closing_counted = true;
		pthread_mutex_unlock(&dp->group->values_lock);
	}

	if (k->insp) {
		struct dp_req *r = k->insp;

		k->insp = NULL;
		dp->ct.cancels++;
		req_done(r, -ECANCELED, 0, 0, 0);
	}
	if (k->take)
		copy_take_fail(k, -ECANCELED, true);
	if (k->skip) {
		struct dp_req *r = k->skip;

		k->skip = NULL;
		dp->ct.cancels++;
		req_done(r, -ECANCELED, 0, 0, 0);
	}
	if (k->tx_armed && k->sq_head) {
		/* the in-flight frame is canceled by SQE, the queue now */
		struct dp_req *head = k->sq_head;

		k->sq_head = *sq_nextp(head);
		copy_send_fail_rest(k, -ECANCELED);
		k->sq_head = head;
		k->sq_tail = head;
		*sq_nextp(head) = NULL;
		if (dp_cancel_req(head) == 0)
			k->tx_cancel = true;
		else
			k->close_retry = true;
	} else {
		copy_send_fail_rest(k, -ECANCELED);
	}
	if (k->recv && !k->recv_cancel) {
		if (dp_cancel_req(k->recv) == 0)
			k->recv_cancel = true;
		else
			k->close_retry = true;
	}
	c->close_done = true;
}

static void copy_conn_destroy(struct dp_conn *c)
{
	struct cc *k = K(c);
	struct dp_group *g;
	bool counted;

	if (!k)
		return;
	free(k->buf);
	dp_copy_release(c->dp, k->buf_charge);
	free(k->tail);
	dp_copy_release(c->dp, k->tail_charge);
	while (k->decisions) {
		struct decision *d = k->decisions;

		k->decisions = d->next;
		free(d);
	}
	while (k->restores) {
		struct restore_segment *restore = k->restores;

		k->restores = restore->next;
		free(restore->buf);
		dp_copy_release(c->dp, restore->charge);
		free(restore);
	}
	counted = k->closing_counted;
	g = c->dp->group;
	free(k);
	c->bpriv = NULL;
	if (counted) {
		pthread_mutex_lock(&g->values_lock);
		assert(g->copy_closing_pending);
		g->copy_closing_pending--;
		pthread_mutex_unlock(&g->values_lock);
		dp_group_notify(g);
	}
}

static int copy_inspect(struct dp_req *r)
{
	struct dp_conn *c = r->c;
	struct cc *k = K(c);
	uint64_t off = r->inspect.off;
	uint32_t n;

	if (copy_trace())
		fprintf(stderr, "inspect off=%llu rcv=%llu cons=%llu eof=%d\n",
			(unsigned long long)off, (unsigned long long)k->rcv,
			(unsigned long long)k->cons, c->eof);
	if (off < k->cons) {
		req_done(r, -ENODATA, 0, 0, 0);
		return 0;
	}
	if (k->take || k->skip) {
		uint64_t lo = k->take ? k->take->range.off : k->skip->range.off;
		uint64_t hi = k->take ? k->take->range.off + k->take->range.len :
					k->skip->range.off + k->skip->range.len;

		if (off >= lo && off < hi)
			return -EINVAL;
	}
	if (off < k->rcv) {
		uint64_t avail = k->rcv - off;

		n = r->kind == DP_REQ_AVAILABLE ? cc_available(k, off, r->inspect.cap) :
			cc_copy_out(k, off, r->inspect.buf,
				avail < r->inspect.cap ? (uint32_t)avail :
				r->inspect.cap);
		if (r->kind == DP_REQ_INSPECT) {
			c->dp->ct.copy_inspect_bytes += n;
			copy_group_count(c->dp, n);
		}
		req_done(r, n ? (int32_t)n : -ENODATA, 0, 0, 0);
		return 0;
	}
	if (c->eof) {
		req_done(r, 0, 0, 0, 0);
		return 0;
	}
	if (c->rx_errno) {
		req_done(r, c->rx_errno, 0, 0, 0);
		return 0;
	}
	if (k->insp)
		return -EBUSY;		/* one waiting inspect per connection */
	k->insp = r;
	cc_try_arm(k);
	return 0;
}

static int copy_take(struct dp_req *r)
{
	struct dp_conn *c = r->c;
	struct cc *k = K(c);
	struct dp *dp = c->dp;
	uint64_t off = r->range.off;
	uint32_t len = r->range.len;

	if (off < k->cons) {
		req_done(r, -ENODATA, 0, 0, 0);
		return 0;
	}
	if (k->take || k->skip)
		return -EINVAL;
	if (k->insp && k->insp->inspect.off >= off &&
	    k->insp->inspect.off < off + len)
		return -EINVAL;
	if (c->eof && off + len > k->rcv) {
		req_done(r, -ENODATA, 0, 0, 0);
		return 0;
	}
	/*
	 * Reserve the decision and restore nodes before acceptance: a
	 * completion must be able to record its decision, and a failed
	 * partial take must be able to restore its prefix, whatever malloc
	 * does later. Failing here returns -ENOMEM synchronously with no
	 * request staged and no byte consumed.
	 */
	if (test_fail(&dp_test_fail_decision))
		r->decision = NULL;
	else
		r->decision = malloc(sizeof(struct decision));
	if (r->decision && test_fail(&dp_test_fail_restore))
		r->restore_record = NULL;
	else if (r->decision)
		r->restore_record = malloc(sizeof(struct restore_segment));
	if (!r->decision || !r->restore_record) {
		free(r->decision);
		free(r->restore_record);
		r->decision = NULL;
		r->restore_record = NULL;
		return -ENOMEM;
	}
	/*
	 * Parked takes are metadata: no value exists and nothing is charged
	 * until admission, so parked requests can neither exceed the budget
	 * in real memory nor double-count their range. Admission is exactly
	 * one allocation, once: live held bytes plus this range must fit.
	 */
	r->priv.v[0] = NULL;
	T_FILLED(r) = 0;
	T_CONS0(r) = k->cons;
	k->take = r;
	if (!dp->group && len && dp_held_bytes(dp) + len > dp->cfg.allowance) {
		copy_park(r);
		cc_update_undecided(k);
		return 0;
	}
	int rc = take_admit(r);
	if (rc == -ENOBUFS) {
		copy_park(r);
		cc_update_undecided(k);
		return 0;
	}
	if (rc) {
		copy_take_fail(k, rc, false);
		return 0;
	}
	cc_update_undecided(k);
	return 0;
}

static int copy_skip(struct dp_req *r)
{
	struct dp_conn *c = r->c;
	struct cc *k = K(c);
	uint64_t off = r->range.off;
	uint32_t len = r->range.len;

	if (off < k->cons) {
		req_done(r, -ENODATA, 0, 0, 0);
		return 0;
	}
	if (k->take || k->skip)
		return -EINVAL;
	if (k->insp && k->insp->inspect.off >= off &&
	    k->insp->inspect.off < off + len)
		return -EINVAL;
	if (c->eof && off + len > k->rcv) {
		req_done(r, -ENODATA, 0, 0, 0);
		return 0;
	}
	if (test_fail(&dp_test_fail_decision))
		r->decision = NULL;
	else
		r->decision = malloc(sizeof(struct decision));
	if (!r->decision)
		return -ENOMEM;
	S_DONE(r) = 0;
	k->skip = r;
	cc_feed(k);				/* consumes present bytes */
	if (k->skip)
		cc_try_arm(k);
	cc_update_undecided(k);
	return 0;
}

static int copy_send(struct dp_req *r)
{
	struct dp_conn *c = r->c;
	struct cc *k = K(c);

	*sq_nextp(r) = NULL;
	if (k->sq_tail)
		*sq_nextp(k->sq_tail) = r;
	else
		k->sq_head = r;
	k->sq_tail = r;
	D(c->dp)->framing_bytes += r->send.prefix_len + r->send.suffix_len;
	if (c->dp->group)
		__atomic_add_fetch(&c->dp->group->copy_framing,
				   r->send.prefix_len + r->send.suffix_len, __ATOMIC_RELAXED);
	copy_send_issue(k);
	return 0;
}

/*
 * dp_sendv: the n ranges are copied into one block, with room for the iovec
 * array, before the frame joins the same FIFO as any send. Staging cannot fail
 * after the allocation, so a refusal here leaves every reference as dp.c took
 * it and dp.c undoes its own.
 */
static int copy_sendv(struct dp_req *r, const struct dp_range *ranges,
		      unsigned int n)
{
	unsigned int niov = n + 2 < UIO_MAXIOV ? n + 2 : UIO_MAXIOV;
	struct dp_range *g = malloc((size_t)n * sizeof(*g) +
				    (size_t)niov * sizeof(struct iovec));

	if (!g)
		return -ENOMEM;
	memcpy(g, ranges, (size_t)n * sizeof(*g));
	r->priv.v[0] = g;
	return copy_send(r);
}

static int copy_read(struct dp_req *r)
{
	if (r->val.len) {
		memcpy(r->val.buf, (uint8_t *)r->val.v->buf + r->val.off,
		       r->val.len);
		r->dp->ct.copy_read_bytes += r->val.len;
	}
	dp_value_put(r->val.v);		/* before req_done wipes r */
	req_done(r, (int32_t)r->val.len, 0, 0, 0);
	return 0;
}

static int copy_compact(struct dp_req *r)
{
	/* Nothing to compact: every value is already dense userspace memory. */
	dp_value_put(r->val.v);
	req_done(r, 0, 0, 0, 0);
	return 0;
}

/*
 * dp_create on the copy backend: the equivalent owned, immutable
 * userspace copy. The caller's buffer is copied before the call returns
 * and the completion is synthesized into the event FIFO (no ring op;
 * dp_reap drains the FIFO, so no wakeup is needed). Budget and object
 * bounds are enforced at staging, so a negative return never leaves an
 * event behind.
 */
static int copy_create(struct dp_req *r)
{
	struct dp *dp = r->dp;
	void *buf;
	uint64_t charge = 0;
	int rc;

	if (!dp->group && dp_held_bytes(dp) + r->create.len > dp->cfg.allowance)
		return -ENOBUFS;
	if (dp->group) {
		rc = copy_group_alloc(dp, r->create.len, true, &buf, &charge);
		if (rc) return rc;
	} else {
		if (test_fail(&dp_test_fail_admit)) buf = NULL;
		else buf = malloc(r->create.len);
		if (!buf) return -ENOMEM;
	}
	memcpy(buf, r->create.src, r->create.len);
	{
		struct dp_value *v = dp_value_new(dp, r->create.len,
			 copy_lowmem(dp) ?
			 DP_EV_FORWARD_ONLY : 0, buf, true);

		if (!v) {
			free(buf);
			dp_copy_release(dp, charge);
			return -ENOMEM;
		}
		v->copy_charge = charge;
		copy_budget_update(dp);
		dp_event_push(dp, r->tag, (int32_t)r->create.len,
			      v->flags & DP_EV_FORWARD_ONLY, (uintptr_t)v, 0);
	}
	dp_req_free(r);
	return 0;
}

static void copy_complete(struct dp_req *r, const struct ring_event *ev)
{
	switch (r->kind) {
	case DP_REQ_RECV:
		copy_recv_complete(r, ev);
		break;
	case DP_REQ_SEND:
		copy_send_complete(r, ev);
		break;
	default:
		dp_req_free(r);
		break;
	}
}

static int copy_flush_checked(struct dp *dp)
{
	int result = 0;

	/* Another member may have released group capacity since this worker
	 * parked a take. Only this worker touches its parked list and ring. */
	if (dp->group)
		copy_unpark_sweep(dp);
	for (struct dp_conn *c = dp->conns; c; c = c->next) {
		struct cc *k = K(c);

		if (c->state == DP_CONN_CLOSING && k->close_retry) {
			bool retry = false;

			if (k->tx_armed && !k->tx_cancel && k->sq_head) {
				int rc = dp_cancel_req(k->sq_head);

				if (!rc)
					k->tx_cancel = true;
				else {
					retry = true;
					result = dp_flush_merge(result, rc);
				}
			}
			if (k->recv && !k->recv_cancel) {
				int rc = dp_cancel_req(k->recv);

				if (!rc)
					k->recv_cancel = true;
				else {
					retry = true;
					result = dp_flush_merge(result, rc);
				}
			}
			k->close_retry = retry;
			dp_conn_check_terminal(c);
		}
		if (k->need_issue || (!k->tx_armed && k->sq_head &&
				      c->state != DP_CONN_CLOSING &&
				      c->state != DP_CONN_TERMINAL))
			result = dp_flush_merge(result, copy_send_issue(k));
		if (k->need_arm)
			result = dp_flush_merge(result, cc_try_arm(k));
	}
	return result;
}

static void copy_flush(struct dp *dp)
{
	(void)copy_flush_checked(dp);
}

static void copy_value_free(struct dp_value *v)
{
	if (v->owns_buf)
		free(v->buf);
	dp_copy_release(v->dp, v->copy_charge);
	copy_budget_update(v->dp);
	copy_unpark_sweep(v->dp);
}

const struct dp_ops dp_copy_ops = {
	.name = "copy",
	.open = copy_open,
	.close = copy_close,
	.stat = copy_stat,
	.capture_need = copy_capture_need,
	.conn_attach = copy_conn_attach,
	.conn_close = copy_conn_close,
	.conn_destroy = copy_conn_destroy,
	.inspect = copy_inspect,
	.available = copy_inspect,
	.take = copy_take,
	.skip = copy_skip,
	.send = copy_send,
	.sendv = copy_sendv,
	.read = copy_read,
	.compact = copy_compact, .create = copy_create,
	.complete = copy_complete,
	.flush = copy_flush,
	.flush_checked = copy_flush_checked,
	.value_free = copy_value_free,
};
