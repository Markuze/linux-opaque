/* SPDX-License-Identifier: MIT */
/* OPAQUE_OBJ backend for libdp. */
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/io_uring/opaque.h>
#include "dp_internal.h"
#include "dp_opaque_list.h"

struct opaque_dp {
	uint32_t store;
	bool bound;			/* the store binds the MAIO instance in dp->maio */
	struct dp_req *frees;
	struct dp_req **free_pool;
	unsigned int free_pool_size, free_pool_next;
};
struct opaque_conn {
	uint64_t token;
	struct dp_req *collector, *close_req, *sends;
	bool ready, closing, terminal;
	bool pressure_seen;
	uint64_t pressure_off;
};
struct opaque_frame { struct io_uring_opaque_frame uapi; unsigned char bytes[]; };
static void opaque_conn_close(struct dp_conn *c);
static int opaque_try_close(struct dp_conn *c);

/*
 * The FREE reserve: n records so that the first n object FREEs never allocate. A
 * FREE only reads and writes the record's header, so the records are allocated
 * without the vec block of dp_sendv (DP_REQ_HDR_BYTES instead of sizeof(struct
 * dp_req), and flagged DP_REQ_HDR_ONLY
 * when taken (free_req_get), which makes dp.c free them when the FREE completes,
 * never list them for reuse. opaque_sendv refuses such a record.
 *
 * n is max_requests, the most requests the ring has in flight, FREEs among them. It used to be max_objects +
 * max_requests, the store's cap on values and the ring's: with no cap on values there is no such sum, and a reserve that
 * followed the values stored would be a reserve that grows with the store. The FREEs after the reserve take dp.c's
 * records (free_req_get), which recycle through its freelist when the FREE completes: that is what they always did after
 * the first n, and it is the cheaper way once the store is in motion (a pop of the freelist, where a reserve record is
 * allocated once and freed after one use). Growing the reserve as it is spent would keep the cost of an allocation and
 * the memory of an array that only ever gets longer.
 */
static int free_pool_init(struct opaque_dp *od, unsigned int n)
{
	unsigned int i;

	od->free_pool = calloc(n, sizeof(*od->free_pool));
	if (!od->free_pool)
		return -ENOMEM;
	od->free_pool_size = n;
	od->free_pool_next = 0;
	for (i = 0; i < n; i++) {
		/* Deliberately shorter than struct dp_req; through void * so that
		 * -Walloc-size does not take it for a mistake. */
		void *rec = calloc(1, DP_REQ_HDR_BYTES);

		od->free_pool[i] = rec;
		if (!rec) {
			while (i)
				free(od->free_pool[--i]);
			free(od->free_pool);
			od->free_pool = NULL;
			od->free_pool_size = 0;
			return -ENOMEM;
		}
	}
	return 0;
}

/* The reserve records no FREE took (the ones that did are dp.c's to free). */
static void free_pool_drop(struct opaque_dp *od)
{
	for (unsigned int i = 0; i < od->free_pool_size; i++)
		free(od->free_pool[i]);
	free(od->free_pool);
	od->free_pool = NULL;
	od->free_pool_size = 0;
}

static void opaque_dp_free(struct opaque_dp *od)
{
	if (!od) return;
	free_pool_drop(od);
	free(od);
}

static struct io_uring_sqe *opaque_sqe(struct dp *dp, struct dp_req *r,
					       uint8_t op)
{
	struct io_uring_sqe *sqe = dp_sqe_next(dp);
	if (!sqe) return NULL;
	sqe->opcode = op;
	sqe->user_data = (uintptr_t)r;
	sqe->opaque_store_id = ((struct opaque_dp *)dp->bpriv)->store;
	return sqe;
}

static struct io_uring_sqe *control(struct dp_req *r, uint16_t op)
{
	struct io_uring_sqe *sqe = opaque_sqe(r->dp, r, IORING_OP_OPAQUE_OBJ);
	if (sqe) { sqe->fd = -1; sqe->ioprio = op; }
	return sqe;
}

static int opaque_open(struct dp *dp)
{
	struct io_uring_opaque_config cfg = {
		.hard_limit = dp->cfg.mem, .compact_headroom = dp->cfg.compact_headroom,
		.max_object_size = dp->cfg.max_object_size,
		/* A store is bounded by its hard limit and its cgroup; the current
		 * kernel derives object/stream/extent/request capacity from hard_limit
		 * and requires all four legacy cap fields to be zero. */
		.high_watermark = dp->cfg.high_watermark,
		.low_watermark = dp->cfg.low_watermark,
		.reply_reserve = dp->cfg.reply_reserve,
	};
	struct io_uring_opaque_register reg = {
		.size = sizeof(reg), .fd = -1, .config = (uintptr_t)&cfg,
		.config_size = sizeof(cfg),
	};
	struct opaque_dp *od = calloc(1, sizeof(*od));
	int ret;
	if (!od) return -ENOMEM;
	/* The kernel's objects have lengths of an int: max_object_size above INT_MAX is the ABI's bound, and the only one libdp refuses. */
	if (dp->cfg.max_object_size > INT_MAX) {
		fprintf(stderr, "libdp: max_object_size %u is above INT_MAX, which the kernel's object lengths are\n",
			dp->cfg.max_object_size);
		free(od);
		return -EINVAL;
	}
	if (dp->cfg.maio) {
		/* The instance first (it restarts the device's receive queues), then the store that binds it. */
		struct dp_maio_cfg mc = {
			.dev = dp->cfg.maio_dev[0] ? dp->cfg.maio_dev : NULL, .area_bytes = dp->cfg.maio_area,
			.rq_entries = dp->cfg.maio_rq, .import_fd = dp->cfg.maio_import_fd,
			.nodev = dp->cfg.maio_nodev,
		};
		if (dp->group) {
			memset(&mc, 0, sizeof(mc));
			mc.import_fd = dp->group->maio_fd;
		}

		ret = maio_open(&dp->ring, &mc, &dp->maio);
		if (ret < 0) {
			maio_report("libdp", mc.dev, -ret);
			free(od);
			return ret;
		}
		cfg.flags = IORING_OPAQUE_CFG_MAIO;
		cfg.zcrx_id = dp->maio.id;
		od->bound = true;
	}
	if (dp->group) {
		reg.flags = IORING_OPAQUE_REG_IMPORT;
		reg.fd = dp->group->store_fd;
		reg.config = 0;
		reg.config_size = 0;
	}
	ret = ring_register(&dp->ring, IORING_REGISTER_OPAQUE_STORE, &reg, 1);
	if (ret == -EINVAL && !dp->group) {
		/*
		 * A kernel from before the store-limits work wants the counts it used to cap (max_objects 1 to 16,384, max_streams 1 to
		 * 1,024, max_extents 4 to 65,536) and refuses a store registered with 0 for them. Once more, with the most it takes,
		 * and said once: this is for running against such a kernel (an A/B against an older one), and the store is then as
		 * limited as that kernel makes it. It is not a limit of libdp's, and the kernel with the work ignores the fields.
		 */
		cfg.max_objects = 16384;
		cfg.max_streams = 1024;
		cfg.max_extents = 65536;
		cfg.max_requests = dp->cfg.max_requests;
		fprintf(stderr, "libdp: the kernel refused the store (EINVAL): registering it again with the most that a kernel from before the "
			"store-limits work takes, 16384 objects, 1024 streams and 65536 extents\n");
		ret = ring_register(&dp->ring, IORING_REGISTER_OPAQUE_STORE, &reg, 1);
		/* Still older kernels also enforced 1..4096 on max_requests. Try
		 * that ABI only after the counts-only registration was refused: a
		 * kernel that merely needs the counts must keep the full CQ capacity. */
		if (ret == -EINVAL && cfg.max_requests > 4096) {
			fprintf(stderr, "libdp: retrying registration with the older kernel's 4096-request limit\n");
			cfg.max_requests = 4096;
			ret = ring_register(&dp->ring, IORING_REGISTER_OPAQUE_STORE, &reg, 1);
			if (ret >= 0)
				dp->cfg.max_requests = dp->max_req = cfg.max_requests;
		}
		if (ret == -EINVAL)
			fprintf(stderr, "libdp: the kernel refused the store again (EINVAL): something else in its configuration\n");
	}
	if (ret < 0) {
		if (od->bound)
			fprintf(stderr, "libdp: binding the store to MAIO instance %u failed: %s (%d)\n",
				dp->maio.id, strerror(-ret), ret);
		maio_close(&dp->maio);
		free(od);
		return ret;
	}
	od->store = reg.store_id;
	ret = free_pool_init(od, dp->max_req ?: dp->cfg.max_requests);	/* the bound the ring left (dp_open), else what was asked */
	if (ret) { maio_close(&dp->maio); free(od); return ret; }
	dp->bpriv = od;
	if (dp->cfg.auto_compact && !dp->group) {
		struct io_uring_opaque_policy *policy = calloc(1, sizeof(*policy));
		struct dp_req *r = dp_req_alloc_int(dp, DP_REQ_STAT, NULL, 0);
		struct io_uring_sqe *sqe;
		if (!r || !policy) {
			if (r) dp_req_free(r);
			free(policy); dp->bpriv = NULL; opaque_dp_free(od); maio_close(&dp->maio); return -ENOMEM;
		}
		policy->flags = IORING_OPAQUE_POLICY_F_AUTO_COMPACT;
		policy->bytes_per_second = dp->cfg.compact_bytes_per_second;
		policy->burst_bytes = dp->cfg.compact_burst_bytes;
		policy->max_temporary_bytes = dp->cfg.compact_max_temporary;
		r->priv.v[0] = policy;
		sqe = control(r, IORING_OPAQUE_SET_POLICY);
		if (!sqe) { free(policy); dp_req_free(r); dp->bpriv = NULL; opaque_dp_free(od); maio_close(&dp->maio); return -EBUSY; }
		sqe->addr3 = (uintptr_t)policy;
		sqe->len = sizeof(*policy);
		if (dp_cq_lost(dp, 0)) { ret = dp_cq_failure(dp); goto policy_pending; }
		ret = dp_ring_submit(dp, 0);
		if (dp_cq_lost(dp, ret)) { ret = dp_cq_failure(dp); goto policy_pending; }
		if (ret < 0) goto policy_pending;
		for (;;) {
			struct ring_event ev;
			if (dp_cq_lost(dp, 0)) { ret = dp_cq_failure(dp); goto policy_pending; }
			if (ring_peek(&dp->ring, &ev)) {
				if (dp_cq_lost(dp, 0)) { ret = dp_cq_failure(dp); goto policy_pending; }
				if (ev.tag == (uintptr_t)r) { ret = ev.res; break; }
				dp_dispatch_cqe(dp, &ev);
				continue;
			}
			ret = dp_ring_submit(dp, 1);
			if (dp_cq_lost(dp, ret)) { ret = dp_cq_failure(dp); goto policy_pending; }
			if (ret < 0 && ret != -EINTR && ret != -EBUSY) goto policy_pending;
		}
		if (dp_cq_lost(dp, 0)) { ret = dp_cq_failure(dp); goto policy_pending; }
		free(policy);
		dp_req_free(r);
		if (ret < 0) { dp->bpriv = NULL; opaque_dp_free(od); maio_close(&dp->maio); return ret; }
		return 0;
policy_pending:
		/* dp_open cannot return a stack policy or release state while this
		 * staged request might still access it. The caller must exit. */
		dp->open_quarantined = true;
		return ret;
	}
	return 0;
}

int dp_opaque_export(struct dp *dp)
{
	struct opaque_dp *od = dp->bpriv;
	struct io_uring_opaque_register reg = {
		.size = sizeof(reg), .flags = IORING_OPAQUE_REG_EXPORT,
		.fd = -1, .store_id = od->store,
	};
	int rc = ring_register(&dp->ring, IORING_REGISTER_OPAQUE_STORE, &reg, 1);

	return rc < 0 ? rc : reg.fd;
}

static int stage_free(struct dp *dp, struct dp_req *r)
{
	struct io_uring_sqe *sqe = control(r, IORING_OPAQUE_FREE);
	(void)dp;
	if (!sqe) return -EBUSY;
	sqe->addr = r->priv.w[1];
	return 0;
}

static void queue_free(struct dp *dp, struct dp_req *r)
{
	struct opaque_dp *od = dp->bpriv;
	if (!stage_free(dp, r)) return;
	r->priv.r[0] = od->frees;
	od->frees = r;
}

static struct dp_req *free_req_get(struct dp *dp, uint64_t handle)
{
	struct opaque_dp *od = dp->bpriv;
	struct dp_req *r = NULL;
	for (unsigned int i = od->free_pool_next; i < od->free_pool_size; i++) {
		r = od->free_pool[i];
		if (!r) continue;
		od->free_pool[i] = NULL;
		od->free_pool_next = i + 1;
		dp_req_zero(r);
		r->kind = DP_REQ_FREE;
		r->flags = DP_REQ_HDR_ONLY;	/* no vec block: dp.c frees it, never lists it */
		r->dp = dp;
		r->priv.w[1] = handle;
		dp->n_req++;
		break;
	}
	/* The reserve is used up: dp.c's own records, full ones, which recycle through
	 * its freelist when the FREE completes. */
	if (!r) r = dp_req_alloc_int(dp, DP_REQ_FREE, NULL, 0);
	if (!r) return NULL;
	r->priv.w[1] = handle;
	if (dp->n_cleanup == UINT_MAX) abort();
	dp->n_cleanup++;
	r->cleanup_group = dp->group;
	if (r->cleanup_group) {
		struct dp_group *g = r->cleanup_group;
		pthread_mutex_lock(&g->values_lock);
		if (g->opaque_cleanup_pending == UINT64_MAX) abort();
		g->opaque_cleanup_pending++;
		pthread_mutex_unlock(&g->values_lock);
	}
	return r;
}

static void free_handle(struct dp *dp, uint64_t handle)
{
	struct dp_req *r = free_req_get(dp, handle);
	if (!r) {
		fprintf(stderr, "libdp: handle cleanup allocation failed\n");
		abort();
	}
	queue_free(dp, r);
}

static int opaque_flush_checked(struct dp *dp)
{
	struct opaque_dp *od = dp->bpriv;
	struct dp_conn *c;
	int result = 0;
	for (c = dp->conns; c; c = c->next) {
		struct opaque_conn *oc = c->bpriv;
		struct dp_req *r;
		if (!oc || c->state != DP_CONN_CLOSING)
			continue;
		/* STREAM_CLOSE releases the token and range requests. Also cancel
		 * the native multishot poll: an idle socket need not wake it again. */
		if (oc->collector &&
		    !(oc->collector->flags & DP_REQ_CANCELING))
			result = dp_flush_merge(result, dp_cancel_req(oc->collector));
		for (r = oc->sends; r; r = r->priv.r[1])
			if (!(r->flags & DP_REQ_CANCELING))
				result = dp_flush_merge(result, dp_cancel_req(r));
		result = dp_flush_merge(result, opaque_try_close(c));
	}
	while (od->frees) {
		struct dp_req *r = od->frees;
		if (stage_free(dp, r)) {
			result = dp_flush_merge(result, -EBUSY);
			break;
		}
		od->frees = r->priv.r[0];
	}
	return result;
}

static void opaque_flush(struct dp *dp)
{
	(void)opaque_flush_checked(dp);
}

/*
 * Explicit backing rule for the opaque backend: a value is userspace
 * (or synthetic and handle-less) when it owns userspace memory or
 * carries the no-kernel-handle marker. dp_value_from_buf() always sets
 * owns_buf - including the valid empty value dp_value_from_buf(dp,
 * NULL, 0), whose NULL buffer address must NOT be read as "the kernel
 * holds this" (the first version of that test queued a FREE for handle
 * 0 and let a last send use kernel SEND_LAST). Kernel-backed values
 * (take results, completed CREATEs) own nothing and carry no marker.
 * Inline: opaque_vec_stage asks it once per range of every vector.
 */
static inline bool op_userspace(const struct dp_value *v)
{
	return dp_value_is_local(v) || v->priv[1];
}

/* The dp_value flags that the second extra word of a TAKE or CREATE completion stands for. */
static uint32_t value_flags(uint64_t extra1)
{
	return ((extra1 & IORING_OPAQUE_OBJECT_F_FORWARD_ONLY) ? DP_EV_FORWARD_ONLY : 0) |
	       ((extra1 & IORING_OPAQUE_OBJECT_F_MAPPED) ? DP_EV_MAPPED : 0);
}

static void opaque_value_free(struct dp_value *v)
{
	struct dp_req *r;
	if (op_userspace(v)) {
		if (v->buf && v->owns_buf)
			free(v->buf);
		return;		/* No kernel handle to FREE. */
	}
	if (v->priv[0])
		return; /* Consumed by a SEND_LAST: no table reference. */
	r = free_req_get(v->dp, v->handle);
	if (!r) { fprintf(stderr, "libdp: deferred FREE allocation failed\n"); abort(); }
	queue_free(v->dp, r);
}

static int opaque_attach(struct dp_conn *c)
{
	struct dp_req *r = dp_req_alloc_int(c->dp, DP_REQ_COLLECT, c, c->tag);
	struct opaque_conn *oc = calloc(1, sizeof(*oc));
	struct io_uring_sqe *sqe;
	if (!r || !oc) { if (r) dp_req_free(r); free(oc); return -ENOMEM; }
	sqe = opaque_sqe(c->dp, r, IORING_OP_OPAQUE_COLLECT);
	if (!sqe) { dp_req_free(r); free(oc); return -EBUSY; }
	/*
	 * ioprio stays 0 (the ABI default): attach immediately and post the
	 * stream-token CQE, so dp.h's ready event arrives without waiting for
	 * socket readability. IORING_RECVSEND_POLL_FIRST would delay the
	 * token until the peer sends, which deadlocks a libdp client that
	 * only sends (its connection never becomes readable; measured in the
	 * UML guest: the client staged nothing and the server collected 0
	 * bytes). The collector still polls after the initial empty pass.
	 */
	dp_sqe_conn(sqe, c); sqe->ioprio = 0; sqe->len = 0;
	r->flags |= DP_REQ_KEEP;
	oc->collector = r; c->bpriv = oc;
	return 0;
}

static int stage_control(struct dp_req *r, uint16_t op, uint64_t handle)
{
	struct io_uring_sqe *sqe = control(r, op);
	if (!sqe) return -EBUSY;
	sqe->addr = handle;
	return 0;
}

static int opaque_inspect(struct dp_req *r)
{
	struct io_uring_sqe *s = control(r, IORING_OPAQUE_INSPECT);
	if (!s) return -EBUSY;
	s->addr = ((struct opaque_conn *)r->c->bpriv)->token;
	s->off = r->inspect.off; s->len = r->inspect.cap;
	s->addr3 = (uintptr_t)r->inspect.buf;
	return 0;
}
static int opaque_available(struct dp_req *r)
{
	struct io_uring_sqe *s = control(r, IORING_OPAQUE_AVAILABLE);
	if (!s) return -EBUSY;
	s->addr = ((struct opaque_conn *)r->c->bpriv)->token;
	s->off = r->inspect.off; s->len = r->inspect.cap;
	s->addr3 = 0;
	return 0;
}
static int opaque_take(struct dp_req *r)
{
	if (!r->range.len) {
		struct dp_value *v = dp_value_new(r->dp, 0, 0, NULL, false);
		if (!v) return -ENOMEM;
		v->priv[1] = 1;
		dp_event_push(r->dp, r->tag, 0, 0, (uintptr_t)v, 0);
		dp_req_free(r);
		return 0;
	}
	struct io_uring_sqe *s = control(r, IORING_OPAQUE_RECV_OBJECT);
	if (!s) return -EBUSY;
	s->addr = ((struct opaque_conn *)r->c->bpriv)->token;
	s->off = r->range.off; s->len = r->range.len;
	return 0;
}
static int opaque_skip(struct dp_req *r)
{
	struct io_uring_sqe *s = control(r, IORING_OPAQUE_DISCARD);
	if (!s) return -EBUSY;
	s->addr = ((struct opaque_conn *)r->c->bpriv)->token;
	s->off = r->range.off; s->len = r->range.len;
	return 0;
}

/* Production remains disabled until the single shared UAPI is reconciled.
 * The fake-only sentinel exercises exactly this staging path without naming
 * or guessing a kernel ABI value; it must never be used with a live ring. */
#if defined(DP_TEST_RECV_STREAM_FAKE) && defined(DP_HAVE_OPAQUE_DISCARD_MULTISHOT)
#error "fake receive-stream sentinel cannot be combined with the real UAPI"
#endif
#if defined(DP_TEST_RECV_STREAM_FAKE) || defined(DP_HAVE_OPAQUE_DISCARD_MULTISHOT)
static int opaque_recv_stream(struct dp_req *r)
{
	struct io_uring_sqe *s;
#ifdef DP_TEST_RECV_STREAM_FAKE
	const uint16_t subop = UINT16_MAX;
#else
	const uint16_t subop = IORING_OPAQUE_DISCARD_MULTISHOT;
#endif

	s = control(r, subop);
	if (!s) return -EBUSY;
	s->addr = ((struct opaque_conn *)r->c->bpriv)->token;
	s->off = r->range.off;
	s->len = r->range.len;
	s->addr3 = 0;
	r->flags |= DP_REQ_KEEP;
	return 0;
}
#endif

static int opaque_stream_stat(struct dp_req *r)
{
	struct io_uring_sqe *s = control(r, IORING_OPAQUE_STREAM_STAT);

	if (!s) return -EBUSY;
	r->stream_status.size = sizeof(r->stream_status);
	s->addr = ((struct opaque_conn *)r->c->bpriv)->token;
	s->addr3 = (uintptr_t)&r->stream_status;
	s->len = sizeof(r->stream_status);
	return 0;
}

static int opaque_read(struct dp_req *r)
{
	struct io_uring_sqe *s = control(r, IORING_OPAQUE_READ_OBJECT);
	if (!s) return -EBUSY;
	s->addr = r->val.v->handle; s->off = r->val.off;
	s->len = r->val.len; s->addr3 = (uintptr_t)r->val.buf;
	return 0;
}
static int opaque_compact(struct dp_req *r)
{
	struct io_uring_sqe *s = control(r, IORING_OPAQUE_COMPACT);
	if (!s) return -EBUSY;
	s->addr = r->val.v->handle;
	return 0;
}

/*
 * dp_value_extents on the opaque backend: one OBJECT_EXTENTS control. The kernel writes its pairs (struct
 * io_uring_opaque_extent, 16 bytes) from the start of the caller's array of struct dp_extent (24 bytes each),
 * which has room for the cap pairs the request names, and the completion expands them in place. A store that
 * binds no instance is refused here, as the kernel would at prep, and so is a value no kernel handle names.
 */
static int opaque_extents(struct dp_req *r)
{
	struct opaque_dp *od = r->dp->bpriv;
	struct io_uring_sqe *s;

	if (!od->bound)
		return -EOPNOTSUPP;
	if (op_userspace(r->val.v))
		return -EINVAL;
	s = control(r, IORING_OPAQUE_OBJECT_EXTENTS);
	if (!s) return -EBUSY;
	s->addr = r->val.v->handle;
	s->len = r->val.len * (uint32_t)sizeof(struct io_uring_opaque_extent);
	s->addr3 = (uintptr_t)r->val.buf;
	return 0;
}

/*
 * The completion of an OBJECT_EXTENTS: bytes is the kernel's result, the pairs it wrote at the start of out.
 * Check them (every extent of the area lies in it, the lengths add up to the value's), then turn each pair into
 * a struct dp_extent in place, last first: extent i moves from byte 16 * i to byte 24 * i, and the ones still
 * unread lie below its destination, so none is overwritten before it is read. Returns the number of extents,
 * or -EPROTO if the kernel's answer does not fit.
 */
static int extents_expand(const struct dp *dp, struct dp_value *v, struct dp_extent *out, unsigned int cap,
			  int bytes)
{
	const size_t pair = sizeof(struct io_uring_opaque_extent);
	uint64_t sum = 0;
	unsigned int n, i;

	if (bytes % pair || (size_t)bytes / pair > cap)
		return -EPROTO;
	n = (unsigned int)((size_t)bytes / pair);
	for (i = 0; i < n; i++) {
		struct io_uring_opaque_extent raw;

		memcpy(&raw, (const char *)out + (size_t)i * pair, pair);
		if (!raw.len || raw.len > UINT32_MAX || raw.len > v->len - sum)
			return -EPROTO;
		if (raw.area_off != IORING_OPAQUE_EXTENT_UNMAPPED &&
		    ((raw.area_off >> IORING_ZCRX_AREA_SHIFT) ||
		     (raw.area_off & MAIO_OFF_MASK) + raw.len > dp->maio.area_len))
			return -EPROTO;
		sum += raw.len;
	}
	if (sum != v->len)
		return -EPROTO;
	for (i = n; i-- > 0;) {
		struct io_uring_opaque_extent raw;

		memcpy(&raw, (const char *)out + (size_t)i * pair, pair);
		out[i] = (struct dp_extent){
			.ptr = raw.area_off == IORING_OPAQUE_EXTENT_UNMAPPED ? NULL :
			       dp->maio.area + (raw.area_off & MAIO_OFF_MASK),
			.area_off = raw.area_off, .len = (uint32_t)raw.len,
		};
	}
	return (int)n;
}

/*
 * dp_create on the opaque backend: one CREATE control with no stream
 * token. The value wrapper is preallocated (and charged) at staging and
 * carries the "no kernel handle yet" marker, so a wrapper allocation can
 * never race the kernel CQE and a failed CREATE cannot leak a handle;
 * only the success path installs the handle and clears the marker. The
 * request holds one reference to the wrapper across the CQE.
 */
static int opaque_create(struct dp_req *r)
{
	struct dp_value *v = dp_value_new(r->dp, r->create.len, 0, NULL, false);
	struct io_uring_sqe *s;

	if (!v)
		return -ENOMEM;
	v->priv[1] = 1;			/* no live kernel handle yet */
	s = control(r, IORING_OPAQUE_CREATE);
	if (!s) {
		/* refs == 1 here and the marker keeps value_free from
		 * staging a FREE control for a handle that never existed */
		dp_value_put(v);
		return -EBUSY;
	}
	r->create.v = v;
	dp_value_get(v);		/* the request's pin */
	s->len = r->create.len;
	s->addr3 = (uintptr_t)r->create.src;
	return 0;
}

static int opaque_send(struct dp_req *r)
{
	struct dp_value *v = r->send.v;
	/* Kernel ownership transfer only for a kernel-backed value that is
	 * exclusively referenced; userspace values (including the empty
	 * dp_value_from_buf(dp, NULL, 0)) travel as generated-only frames
	 * even when last is requested, with the ordinary reference
	 * bookkeeping below releasing what staging took. */
	bool kernel_body = v && !op_userspace(v);
	bool last = r->send.last && kernel_body && !r->dp->group && v->refs == 1;
	size_t body = v && v->buf ? r->send.len : 0;
	size_t generated_prefix = r->send.prefix_len;
	size_t total;
	struct opaque_frame *f = NULL;
	struct io_uring_sqe *s;
	if (r->send.prefix_len > DP_FRAME_MAX ||
	    r->send.suffix_len > DP_FRAME_MAX - r->send.prefix_len)
		return -EMSGSIZE;
	if (body) {
		if (body > DP_FRAME_MAX - r->send.prefix_len - r->send.suffix_len)
			return -EMSGSIZE;
		generated_prefix += body;
	}
	total = generated_prefix + r->send.suffix_len;
	/* A kernel body with no prefix or suffix is sent as it is: no frame to
	 * build, and addr3 = 0 spares the kernel importing an empty one. */
	if (total || !kernel_body) {
		f = calloc(1, sizeof(*f) + total);
		if (!f) return -ENOMEM;
		f->uapi.size = sizeof(f->uapi);
		f->uapi.prefix = generated_prefix ? (uintptr_t)f->bytes : 0;
		f->uapi.prefix_length = generated_prefix;
		if (r->send.prefix_len) memcpy(f->bytes, r->send.prefix, r->send.prefix_len);
		if (body) memcpy(f->bytes + r->send.prefix_len,
				 (char *)v->buf + r->send.off, body);
		f->uapi.suffix = r->send.suffix_len ?
			(uintptr_t)(f->bytes + generated_prefix) : 0;
		f->uapi.suffix_length = r->send.suffix_len;
		if (r->send.suffix_len)
			memcpy((void *)(uintptr_t)f->uapi.suffix, r->send.suffix,
			       r->send.suffix_len);
	}
	s = opaque_sqe(r->dp, r, IORING_OP_OPAQUE_OBJ_SEND);
	if (!s) { free(f); return -EBUSY; }
	dp_sqe_conn(s, r->c); s->addr = kernel_body ? v->handle : 0;
	s->off = kernel_body ? r->send.off : 0;
	s->len = kernel_body ? r->send.len : 0;
	s->addr3 = f ? (uintptr_t)&f->uapi : 0;
	s->ioprio = last ? IORING_OPAQUE_SEND_LAST : 0;
	/* The kernel's OBJ_SEND takes MSG_MORE and MSG_DONTWAIT from msg_flags
	 * and fails anything else with -EINVAL; only MSG_MORE is ever set. */
	if (r->send.more)
		s->msg_flags = MSG_MORE;
	r->priv.v[0] = f;
	{
		struct opaque_conn *oc = r->c->bpriv;
		opaque_send_link(&oc->sends, r);
	}
	/* dp.c owns one request pin for non-last; add one for last too. */
	if (v && r->send.last) dp_value_get(v);
	return 0;
}

_Static_assert(DP_SENDV_MAX <= IORING_OPAQUE_SEND_VEC_MAX,
	       "dp_sendv may not name more ranges than one OBJ_SEND takes");
_Static_assert(DP_SENDV_MAX <= UINT16_MAX,
	       "vector run indices must fit in the local hash table");
_Static_assert(DP_SENDV_MAX == 1024,
	       "vector hash shift and table size must agree");

/*
 * Whether every distinct value of the vector is referenced by nothing but the
 * vector: its reference count is exactly the number of ranges that name it,
 * the references a last vector carries. A value is in one run, with that
 * number, so this is one comparison per distinct value. Nothing is pinned yet.
 */
static bool opaque_vec_exclusive(const struct dp_vrun *run, unsigned int nrun)
{
	unsigned int i;

	for (i = 0; i < nrun; i++)
		if (run[i].v->refs != run[i].k)
			return false;
	return true;
}

/*
 * The one walk over a vector's ranges, in the order they were given. For each it checks that the
 * range names bytes of a value (dp_range_ok) and that the value is a kernel object: only an
 * object can be named by handle, a userspace-backed value cannot be a range (-EINVAL for either).
 * It writes the entry, and files the value in a run of its own, found again however many ranges
 * later in a request-local hash table. *nrun is the number of runs, one per distinct value
 * with the number of ranges that name it; *body the bytes of all the ranges. No reference is
 * taken and nothing is staged, so a refusal leaves nothing to undo.
 */
static int opaque_vec_stage(const struct dp_range *ranges, unsigned int n,
			    struct io_uring_opaque_send_entry *ent, struct dp_vrun *run,
			    unsigned int *nrun, uint64_t *body)
{
	unsigned int i, k = 0;
	uint64_t sum = 0;
	/* At most half full, including at the ABI's maximum vector length.
	 * Zero denotes an empty bucket; occupied buckets hold run index + 1. */
	uint16_t slots[2 * DP_SENDV_MAX] = {0};

	for (i = 0; i < n; i++) {
		const struct dp_range *g = &ranges[i];
		struct dp_value *v = g->value;
		unsigned int slot;

		if (!dp_range_ok(g) || op_userspace(v))
			return -EINVAL;
		slot = ((uintptr_t)v >> 4) * UINT64_C(11400714819323198485) >>
			(64 - 11);
		ent[i] = (struct io_uring_opaque_send_entry){
			.handle = v->handle, .off = g->off, .len = g->len,
		};
		while (slots[slot] && run[slots[slot] - 1].v != v)
			slot = (slot + 1) & (2 * DP_SENDV_MAX - 1);
		if (slots[slot]) {
			run[slots[slot] - 1].k++;
		} else {
			slots[slot] = (uint16_t)(k + 1);
			run[k++] = (struct dp_vrun){ .v = v, .k = 1 };
		}
		sum += g->len;
	}
	*nrun = k;
	*body = sum;
	return 0;
}

/*
 * A refusal that is not about the ranges (no memory for the block): the ranges' own faults outrank it, a userspace value
 * among them, as they did when each was checked before the block was asked for. frame is the bytes of the prefix and the
 * suffix. -EINVAL, or err.
 */
static int opaque_vec_refuse(const struct dp_range *ranges, unsigned int n, uint64_t frame, int err)
{
	uint64_t sum = 0;
	unsigned int i;

	for (i = 0; i < n; i++) {
		if (!dp_range_ok(&ranges[i]) || op_userspace(ranges[i].value))
			return -EINVAL;
		sum += ranges[i].len;
	}
	return sum + frame > INT32_MAX ? -EINVAL : err;
}

/*
 * dp_sendv on the opaque backend: one OBJ_SEND with IORING_OPAQUE_SEND_VECTOR.
 * The request record carries what the send needs (r->vec): the entries the SQE
 * points at, the frame around them and the distinct values they name, so up to
 * DP_REQ_VEC_INLINE ranges are staged without an allocation. A larger vector
 * keeps its entries and runs in one heap block (priv.v[0], freed with the
 * record at completion). One walk over the ranges (opaque_vec_stage) checks them
 * (dp.c does not: sendv_validates), writes each entry and files each value in a
 * run, and it is the only walk: the kernel checks the ranges again, as it must.
 * The frame points at the prefix and suffix copies dp.c made,
 * which live as long as the record. SEND_LAST only for a last vector whose every
 * distinct value is the vector's alone (a handle in several entries is consumed
 * once, all or nothing at admission); otherwise every value is pinned and sent
 * reusably, and the objects are freed with their last reference like dp_send's
 * shared last. Nothing is pinned, staged or linked before the last step that can
 * fail (the SQE); the record then holds one reference per distinct value.
 */
static int opaque_sendv(struct dp_req *r, const struct dp_range *ranges,
			unsigned int n)
{
	struct io_uring_opaque_send_entry *ent;
	struct dp_vrun *run;
	struct io_uring_sqe *s;
	void *heap = NULL;
	unsigned int i, nrun;
	uint64_t body;
	bool last;
	int rc;

	/* The one place r->vec is used, so the one place to refuse a record allocated
	 * without it (the FREE reserve): none gets here through dp_req_alloc. */
	if (r->flags & DP_REQ_HDR_ONLY)
		abort();
	ent = r->vec.ent;
	run = r->vec.run;
	if (n > DP_REQ_VEC_INLINE) {
		heap = calloc(1, (size_t)n * (sizeof(*ent) + sizeof(*run)));
		if (!heap)
			return opaque_vec_refuse(ranges, n, (uint64_t)r->send.prefix_len + r->send.suffix_len, -ENOMEM);
		ent = heap;
		run = (struct dp_vrun *)(ent + n);
	}
	rc = opaque_vec_stage(ranges, n, ent, run, &nrun, &body);
	if (!rc && body + r->send.prefix_len + r->send.suffix_len > INT32_MAX)
		rc = -EINVAL;
	if (rc) {
		free(heap);
		return rc;
	}
	r->send.len = (uint32_t)body;
	last = r->send.last && !r->dp->group && opaque_vec_exclusive(run, nrun);
	s = opaque_sqe(r->dp, r, IORING_OP_OPAQUE_OBJ_SEND);
	if (!s) { free(heap); return -EBUSY; }
	dp_sqe_conn(s, r->c); s->addr = (uintptr_t)ent; s->off = 0; s->len = n;
	s->addr3 = 0;
	if (r->send.prefix_len || r->send.suffix_len) {
		r->vec.frame = (struct io_uring_opaque_frame){
			.size = sizeof(r->vec.frame),
			.prefix = (uintptr_t)r->send.prefix,
			.prefix_length = r->send.prefix_len,
			.suffix = (uintptr_t)r->send.suffix,
			.suffix_length = r->send.suffix_len,
		};
		s->addr3 = (uintptr_t)&r->vec.frame;
	}
	s->ioprio = IORING_OPAQUE_SEND_VECTOR | (last ? IORING_OPAQUE_SEND_LAST : 0);
	if (r->send.more)
		s->msg_flags = MSG_MORE;
	r->priv.v[0] = heap;
	r->priv.v[4] = run;
	r->priv.w[5] = nrun;
	/* the record's pin, one per distinct value, last or not: dp.c took none
	 * for this backend, and a last vector's transferred references (one per
	 * range) are the caller's */
	for (i = 0; i < nrun; i++)
		dp_value_get(run[i].v);
	{
		struct opaque_conn *oc = r->c->bpriv;
		opaque_send_link(&oc->sends, r);
	}
	return 0;
}

/*
 * dp_vsend_prepare on the opaque backend: opaque_sendv's staging, done once and kept. One block holds the prepared
 * vector (struct dp_vsend), its n entries, its runs and the copies of the prefix and the suffix that the frame points at.
 * dp.c has found the vector's faults already (sendv_check); the walk here is opaque_sendv's, so it writes the entries and
 * the runs and adds the backend's own refusal, a userspace value. The vector takes one reference to each distinct value,
 * which dp_vsend_unref puts. Nothing is taken before the last step that can fail, so a refusal leaves nothing to undo.
 */
static int opaque_vsend_prepare(struct dp_conn *c, const struct dp_vframe *f, struct dp_vsend **out)
{
	const unsigned int n = f->n;
	const uint64_t frame = (uint64_t)f->prefix_len + f->suffix_len;
	struct dp_vsend *p;
	unsigned char *bytes;
	unsigned int i, nrun;
	uint64_t body;
	int rc;

	(void)c;
	p = calloc(1, sizeof(*p) + (size_t)n * (sizeof(*p->ent) + sizeof(*p->run)) + (size_t)frame);
	if (!p)
		return opaque_vec_refuse(f->ranges, n, frame, -ENOMEM);
	p->ent = (struct io_uring_opaque_send_entry *)(p + 1);
	p->run = (struct dp_vrun *)(p->ent + n);
	bytes = (unsigned char *)(p->run + n);
	rc = opaque_vec_stage(f->ranges, n, p->ent, p->run, &nrun, &body);
	if (!rc && body + frame > INT32_MAX)
		rc = -EINVAL;
	if (rc) {
		free(p);
		return rc;
	}
	p->frame.size = sizeof(p->frame);
	if (f->prefix_len) {
		memcpy(bytes, f->prefix, f->prefix_len);
		p->frame.prefix = (uintptr_t)bytes;
		p->frame.prefix_length = f->prefix_len;
		bytes += f->prefix_len;
	}
	if (f->suffix_len) {
		memcpy(bytes, f->suffix, f->suffix_len);
		p->frame.suffix = (uintptr_t)bytes;
		p->frame.suffix_length = f->suffix_len;
	}
	p->n = n;
	p->nrun = nrun;
	p->body = (uint32_t)body;
	p->prefix_len = f->prefix_len;
	p->suffix_len = f->suffix_len;
	p->more = f->more;
	for (i = 0; i < nrun; i++)
		dp_value_get(p->run[i].v);
	*out = p;
	return 0;
}

/*
 * dp_vsend_submit on the opaque backend: what opaque_sendv does once the entries are built. The SQE names the prepared
 * vector's entries and frame, which no send changes and every send shares; the record points at the vector (priv.v[0], and
 * the run array and its length in the words opaque_sendv keeps them in) and holds it until the CQE, never a value: the
 * vector holds those. A prepared vector is never last. The SQE is the one step that can fail, so nothing is taken before it.
 */
static int opaque_vsend_submit(struct dp_req *r, struct dp_vsend *p)
{
	struct io_uring_sqe *s = opaque_sqe(r->dp, r, IORING_OP_OPAQUE_OBJ_SEND);
	struct opaque_conn *oc = r->c->bpriv;

	if (!s)
		return -EBUSY;
	dp_sqe_conn(s, r->c); s->addr = (uintptr_t)p->ent; s->off = 0; s->len = p->n;
	s->addr3 = p->prefix_len || p->suffix_len ? (uintptr_t)&p->frame : 0;
	s->ioprio = IORING_OPAQUE_SEND_VECTOR;
	if (p->more)
		s->msg_flags = MSG_MORE;
	r->flags |= DP_REQ_PREPARED;
	r->priv.v[0] = p;
	r->priv.v[4] = p->run;
	r->priv.w[5] = p->nrun;
	r->send.nvec = (uint16_t)p->n;
	r->send.len = p->body;
	r->send.prefix_len = p->prefix_len;
	r->send.suffix_len = p->suffix_len;
	r->send.more = p->more;
	p->refs++;
	opaque_send_link(&oc->sends, r);
	return 0;
}

/*
 * A vector's CQE: the single send's reference bookkeeping, once per distinct
 * value with the number of its ranges. A last vector drops the references the
 * caller transferred, one per range, and the record's pin; a clear one the pin
 * alone (the kernel only consumes a last one). A value in k ranges is released
 * k times by a last vector, and the drop that takes its last reference frees
 * it, so the consumed mark goes on before the drops.
 */
static void opaque_vec_release(struct dp_req *r, bool consumed)
{
	const struct dp_vrun *run = r->priv.v[4];
	unsigned int i, nrun = (unsigned int)r->priv.w[5];

	for (i = 0; i < nrun; i++) {
		struct dp_value *v = run[i].v;

		if (consumed)
			v->priv[0] = 1;
		if (r->flags & DP_REQ_PREPARED)
			continue;		/* no pin of its own: the prepared vector holds the value, and the send holds the vector */
		if (r->send.last) {
			if (v->group) {
				for (unsigned int j = 0; j < run[i].k; j++)
					dp_value_put(v); /* the request pin keeps it alive */
			} else {
				v->refs -= run[i].k;
			}
		}
		dp_value_put(v);		/* the pin */
	}
}

static int opaque_stat(struct dp *dp, struct dp_stat *out)
{
	struct dp_req *r = dp_req_alloc_int(dp, DP_REQ_STAT, NULL, 0);
	struct io_uring_opaque_stat *st;
	struct dp_stat result = {0};
	struct io_uring_sqe *s;
	int ret;
	if (!r) return -ENOMEM;
	st = calloc(1, sizeof(*st));
	if (!st) { dp_req_free(r); return -ENOMEM; }
	st->size = sizeof(*st);
	r->priv.v[0] = st;
	s = control(r, IORING_OPAQUE_STAT);
	if (!s) { free(st); dp_req_free(r); return -EBUSY; }
	s->addr3 = (uintptr_t)st; s->len = sizeof(*st);
	/* Even a failed enter can leave this staged request live. Its buffer and
	 * record are released only by its terminal CQE, or at worker exit after
	 * fatal quarantine. Never unwind a kernel-visible pointer to the stack. */
	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	ret = dp_ring_submit(dp, 0);
	if (dp_cq_lost(dp, ret)) return dp_cq_failure(dp);
	if (ret < 0) return ret;
	for (;;) {
		struct ring_event ev;
		if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
		if (ring_peek(&dp->ring, &ev)) {
			if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
			if (ev.tag == (uintptr_t)r) { ret = ev.res; break; }
			dp_dispatch_cqe(dp, &ev);
			continue;
		}
		ret = dp_ring_submit(dp, 1);
		if (dp_cq_lost(dp, ret)) return dp_cq_failure(dp);
		if (ret < 0 && ret != -EINTR && ret != -EBUSY) return ret;
	}
	if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
	if (ret >= 0) {
		result.backing_bytes = st->backing_bytes; result.hard_limit = st->hard_limit;
		result.copied_bytes = st->copied_bytes; result.compacted_bytes = st->compacted_bytes;
		result.framing_bytes = st->framing_bytes; result.bytes_held = dp_held_bytes(dp);
		result.objects = st->objects; result.streams = st->streams; result.extents = st->extents;
		result.memory_mode = st->memory_mode;
		if (dp_cq_lost(dp, 0)) return dp_cq_failure(dp);
		*out = result;
	}
	free(st);
	dp_req_free(r);
	return ret < 0 ? ret : 0;
}

static void opaque_complete(struct dp_req *r, const struct ring_event *ev)
{
	struct dp *dp = r->dp;
	struct dp_conn *c = r->c;
	uint32_t flags = 0;
	bool more = ev->flags & IORING_CQE_F_MORE;
	if (r->kind == DP_REQ_RECV_STREAM) {
		if (c->recv_stream != r) abort();
		dp_event_push(dp, r->tag, ev->res, more ? DP_EV_MORE : 0, ev->extra[0], ev->extra[1]);
		if (!more) {
			c->recv_stream = NULL;
			r->flags &= ~DP_REQ_KEEP;
			dp_req_free(r);
		}
		return;
	}
	if (r->kind == DP_REQ_STREAM_STAT) {
		const struct io_uring_opaque_stream_stat *st = &r->stream_status;
		int res = ev->res;

		if (more) {
			/* Single-shot by contract. The kernel may still write the request's
			 * embedded output, even after ring_exit: quarantine until exit. */
			dp->stream_stat_more = true;
			fprintf(stderr, "libdp: failure_reason=stream_stat_more error=EPROTO\n");
			return;
		}
		if (res > 0 || (res == 0 && st->size < offsetof(struct io_uring_opaque_stream_stat, error) + sizeof(st->error)))
			res = -EPROTO;
		if (!res && st->error)
			res = st->error < 0 ? st->error : -EPROTO;
		if (!res && (st->flags & IORING_OPAQUE_STREAM_F_EOF)) flags |= DP_EV_EOF;
		dp_event_push(dp, r->tag, res, flags, res ? 0 : st->rx_next, res ? 0 : st->undecided_bytes);
		dp_req_free(r);
		return;
	}
	if (r->kind == DP_REQ_COLLECT) {
		struct opaque_conn *oc = c->bpriv;
		if (more && !oc->ready && ev->res == 0) {
			oc->ready = true; oc->token = ev->extra[0];
			if (!oc->closing) c->state = DP_CONN_OPEN;
			flags = DP_EV_MORE;
		} else if (more) {
			flags = DP_EV_MORE;
			if (ev->res == -ENOBUFS) {
				if (oc->pressure_seen && oc->pressure_off == ev->extra[1])
					goto collector_done;
				oc->pressure_seen = true;
				oc->pressure_off = ev->extra[1];
				flags |= DP_EV_PRESSURE;
				dp->ct.pressure_events++;
			}
		} else {
			oc->terminal = true;
			if (ev->res == 0) { c->eof = true; flags = DP_EV_MORE | DP_EV_EOF; }
			else {
				if (!(oc->closing && ev->res == -ECANCELED))
					c->rx_errno = ev->res;
				flags = DP_EV_MORE;
			}
		}
		dp_event_push(dp, r->tag, ev->res, flags,
			      ev->extra[0], ev->res == -ENOBUFS ? ev->extra[1] : 0);
	collector_done:
		if (more && oc->closing && oc->ready && !oc->close_req)
			opaque_conn_close(c);
		if (!more) {
			r->flags &= ~DP_REQ_KEEP; dp_req_free(r); oc->collector = NULL;
			if (oc->closing && !oc->close_req)
				opaque_try_close(c);	/* the stream's STREAM_CLOSE, or, if none was ever made, the end of the close */
		}
		return;
	}
	if (r->kind == DP_REQ_CLOSE) {
		struct opaque_conn *oc = c->bpriv;
		if (ev->res < 0 && !dp->close_error) dp->close_error = ev->res;
		oc->close_req = NULL; oc->token = 0; c->close_done = true;
		dp_req_free(r);
		dp_conn_check_terminal(c);
		return;
	}
	if (r->kind == DP_REQ_FREE || r->kind == DP_REQ_STAT) {
		if (r->kind == DP_REQ_FREE) {
			struct dp_group *g = r->cleanup_group;
			if (ev->res < 0 && !dp->cleanup_error) dp->cleanup_error = ev->res;
			if (g) {
				pthread_mutex_lock(&g->values_lock);
				if (ev->res < 0 && !g->cleanup_error) g->cleanup_error = ev->res;
				if (!g->opaque_cleanup_pending) abort();
				g->opaque_cleanup_pending--;
				r->cleanup_group = NULL;
				pthread_mutex_unlock(&g->values_lock);
				dp_group_notify(g);
			}
			dp->n_cleanup--;
		}
		if (r->kind == DP_REQ_STAT) free(r->priv.v[0]);
		dp_req_free(r); return;
	}
	if (r->kind == DP_REQ_CREATE) {
		struct dp_value *v = r->create.v;

		if (ev->res >= 0) {
			v->handle = ev->extra[0];
			v->priv[1] = 0;		/* the kernel handle is live */
			v->flags = value_flags(ev->extra[1]);
			/* the caller's reference is the event's extra[0];
			 * drop only the request's pin */
			dp_event_push(dp, r->tag, ev->res, v->flags,
				      (uintptr_t)v, 0);
			dp_value_put(v);
		} else {
			/* no handle was installed: the marker keeps the
			 * unwind from staging a FREE; drop pin and the
			 * never-delivered caller reference */
			dp_event_push(dp, r->tag, ev->res, 0, 0, 0);
			dp_value_put(v);
			dp_value_put(v);
		}
		dp_req_free(r);
		return;
	}
	if (r->kind == DP_REQ_EXTENTS) {
		int res = ev->res;
		uint64_t needed = 0;

		if (res == -EOVERFLOW)		/* the first extra word: the size the kernel needs, in bytes */
			needed = ev->extra[0] / sizeof(struct io_uring_opaque_extent);
		else if (res >= 0)
			res = extents_expand(dp, r->val.v, r->val.buf, r->val.len, res);
		dp_event_push(dp, r->tag, res, 0, needed, 0);
		dp_value_put(r->val.v);
		dp_req_free(r);
		return;
	}
	if (r->kind == DP_REQ_TAKE && ev->res >= 0) {
		struct dp_value *v = dp_value_new(dp, ev->res, value_flags(ev->extra[1]), NULL, false);
		if (v) { v->handle = ev->extra[0]; flags = v->flags;
			dp_event_push(dp, r->tag, ev->res, flags, (uintptr_t)v, 0); }
		else { free_handle(dp, ev->extra[0]); dp_event_push(dp, r->tag, -ENOMEM, 0, 0, 0); }
	} else if (r->kind == DP_REQ_SEND) {
		struct dp_value *v = r->send.v;
		struct opaque_conn *oc = c->bpriv;
		opaque_send_unlink(&oc->sends, r);
		bool consumed = ev->flags & IORING_CQE_F_OPAQUE_CONSUMED;
		if (r->send.nvec)
			opaque_vec_release(r, consumed); /* v is NULL: every distinct value has its own */
		if (consumed) { flags = DP_EV_CONSUMED; if (v) v->priv[0] = 1; }
		else if (r->send.last && v) dp_value_put(v); /* transferred ref */
		if (v) {
			if (consumed) dp_value_put(v); /* transferred user-space ref */
			dp_value_put(v); /* request pin */
		}
		dp_event_push(dp, r->tag, ev->res, flags, 0, 0);
		if (r->flags & DP_REQ_PREPARED) {
			/* the entries, the frame and the copies are the prepared vector's, shared with every send of it:
			 * this send lets go of its hold, and the last one's releases the vector's values */
			dp_vsend_unref(r->priv.v[0]);
		} else {
			/* free only what the send owns: a vector in the record, a send without
			 * a frame and one without a prefix or a suffix own nothing there */
			if (r->priv.v[0])
				free(r->priv.v[0]);
			if (r->send.prefix)
				free(r->send.prefix);
			if (r->send.suffix)
				free(r->send.suffix);
		}
	} else {
		dp_event_push(dp, r->tag, ev->res, 0, ev->extra[0], ev->extra[1]);
	}
	if (r->kind == DP_REQ_READ || r->kind == DP_REQ_COMPACT) dp_value_put(r->val.v);
	dp_req_free(r);
}

static int opaque_try_close(struct dp_conn *c)
{
	struct opaque_conn *oc = c->bpriv;
	struct dp_req *r;
	if (!oc || !oc->closing) return 0;
	if (!oc->ready) {
		/*
		 * No stream yet. While the collector is in flight its completion decides: its token CQE makes the stream, which
		 * opaque_complete then closes, and its failure ends the close there. Once the collector is gone and no stream was
		 * made, the attach failed (a descriptor the kernel does not know, say) and nothing is left in flight that could
		 * say more, nor is there a STREAM_CLOSE to send: the close is done. Waiting for a ready stream here, as it once did,
		 * left a connection closed after its failure without a terminal event, and dp_close() waiting for it for good.
		 */
		if (!oc->collector) { c->close_done = true; dp_conn_check_terminal(c); }
		return 0;
	}
	if (!oc->token) { c->close_done = true; dp_conn_check_terminal(c); return 0; }
	if (oc->close_req) return 0;
	r = dp_req_alloc_int(c->dp, DP_REQ_CLOSE, c, 0);
	if (!r) return -ENOMEM;
	if (stage_control(r, IORING_OPAQUE_STREAM_CLOSE, oc->token)) { dp_req_free(r); return -EBUSY; }
	oc->close_req = r;
	return 0;
}

static void opaque_conn_close(struct dp_conn *c)
{
	struct opaque_conn *oc = c->bpriv;
	oc->closing = true;
	opaque_try_close(c);
}

/*
 * What the capture of a stream waits for under the limit: a page and, if the stream has no block to take a chunk from, the block that
 * is charged with it (K1: io_opaque_need(); the block is 4 KiB by construction). The collector is let in when both fit and not
 * when only the page does, so a caller that judges a stall to be over by the page alone ends it, in a store with 4 to 8 KiB of room, with
 * the collector still blocked and no event to come. The library does not know whether the stream has a block: it says the most it
 * waits for, for a page of the kind the NIC makes. (A compound page widens the window to its own size; the caller keeps a margin.)
 */
#define OPAQUE_BLOCK_BYTES	4096u

static uint64_t opaque_capture_need(const struct dp_conn *c)
{
	(void)c;
	return dp_page_round_up(1) + OPAQUE_BLOCK_BYTES;
}

static void opaque_conn_destroy(struct dp_conn *c) { free(c->bpriv); }
static void opaque_close(struct dp *dp)
{
	struct opaque_dp *od = dp->bpriv;
	int rc;
	opaque_flush(dp); opaque_dp_free(od);
	rc = maio_close_checked(&dp->maio); /* ring exit ends the store, then the instance */
	if (rc && !dp->close_error) dp->close_error = rc;
}

const struct dp_ops dp_opaque_ops = {
	.name = "opaque", .open = opaque_open, .close = opaque_close,
	.stat = opaque_stat, .stream_stat = opaque_stream_stat, .conn_attach = opaque_attach,
	.capture_need = opaque_capture_need,
	.conn_close = opaque_conn_close, .conn_destroy = opaque_conn_destroy,
	.inspect = opaque_inspect, .available = opaque_available,
	.take = opaque_take, .skip = opaque_skip,
#if defined(DP_TEST_RECV_STREAM_FAKE) || defined(DP_HAVE_OPAQUE_DISCARD_MULTISHOT)
	.recv_stream = opaque_recv_stream,
#endif
	.send = opaque_send, .sendv = opaque_sendv, .sendv_takes_refs = true, .sendv_validates = true,
	.vsend_prepare = opaque_vsend_prepare, .vsend_submit = opaque_vsend_submit,
	.read = opaque_read, .compact = opaque_compact, .extents = opaque_extents,
	.create = opaque_create,
	.complete = opaque_complete, .flush = opaque_flush, .value_free = opaque_value_free,
	.flush_checked = opaque_flush_checked,
};
