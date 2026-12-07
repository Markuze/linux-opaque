/* SPDX-License-Identifier: MIT */
/*
 * libdp internals: the backend boundary.
 *
 * PRIVATE. dp.h and ring.h are the public contract; this header is the
 * contract between dp.c and one backend file (dp_copy.c today, dp_opaque.c
 * for W3). Only the backend .c files and the tests include it. Changing a
 * public header is an owner decision; changing this one is coordinated
 * through the W1 owner because every backend must move with it.
 *
 * Layout of the library:
 *
 *        dp.h / ring.h                dp_internal.h
 *   app -------------> dp.c (common) ----------------> dp_copy.c / dp_opaque.c
 *                       ring.c (raw io_uring)
 *
 * dp.c owns: configuration validation, the ring, request records and their
 * cap, values and refcounts, the synthetic event FIFO, multishot accept,
 * the connection lifecycle state machine, dp_reap()/dp_submit() and
 * dp_close()'s drain. A backend owns: how a stream is fed (SQEs or
 * synthesized data movement), how requests are staged, and how ring CQEs
 * become dp events.
 */
#ifndef LIBDP_DP_INTERNAL_H
#define LIBDP_DP_INTERNAL_H

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <linux/io_uring.h>
#include <linux/io_uring/opaque.h>

#include "dp.h"
#include "ring.h"
#include "maio.h"

/* ---- effective configuration ---- */

/*
 * dp_open() computes this from struct dp_cfg: zero fields become the
 * DESIGN.md section 3.5 defaults, page alignment is applied, and the
 * ordering rules of the opaque ABI are checked. dp_open() rejects an
 * impossible budget (headroom + reserve >= mem, watermarks unordered)
 * with a message on stderr and -EINVAL, so misconfiguration fails at
 * startup for both backends. W3 submits these numbers to
 * IORING_REGISTER_OPAQUE_STORE unchanged.
 */
struct dp_eff_cfg {
	uint64_t mem;			/* hard_limit */
	uint64_t compact_headroom;
	uint64_t reply_reserve;
	uint64_t high_watermark;
	uint64_t low_watermark;
	uint64_t allowance;		/* mem - compact_headroom - reply_reserve */
	uint32_t max_object_size;
	uint32_t max_requests;		/* actual CQ / 2 after ring_init; older kernels may require less */
	uint32_t rx_buf;		/* copy backend per-connection buffer */
	uint32_t sq_entries;
	uint32_t cq_entries;
	bool auto_compact;
	uint64_t compact_bytes_per_second;
	uint64_t compact_burst_bytes;
	uint64_t compact_max_temporary;
	/* Register each connection's socket with the ring (dp_cfg.no_fixed_file clear). */
	bool fixed_files;
	/* The store binds a MAIO instance (struct dp_maio_cfg after defaults and checks); all zero when it does not. */
	bool maio;
	bool maio_nodev;
	int maio_import_fd;		/* > 0: import the exporter's instance */
	uint64_t maio_area;		/* bytes of the area: a multiple of the page size */
	uint32_t maio_rq;		/* refill ring entries: a power of two */
	char maio_dev[IFNAMSIZ];	/* the interface to register on */
};

/* ---- connection lifecycle ---- */

/*
 * ATTACHING: dp_conn_open() staged; the ready event is pending.
 * OPEN: ready; the stream is live.
 * RX_ENDED: EOF or a receive error was seen; the stream token (opaque) is
 *           still live and pending requests may still complete; the app
 *           must still call dp_conn_close().
 * CLOSING:  dp_conn_close() called; requests are being canceled; the fd is
 *           still open until the last request of the connection completes.
 * TERMINAL: terminal event delivered; dp_conn_free() is valid.
 *
 * App-visible events per state: ready (ATTACHING->OPEN), pressure (OPEN),
 * EOF (OPEN/RX_ENDED transition) and receive error (with DP_EV_MORE: the
 * stream still needs dp_conn_close()), terminal (CLOSING->TERMINAL, the
 * only event without DP_EV_MORE).
 */
enum dp_conn_state {
	DP_CONN_ATTACHING = 1,
	DP_CONN_OPEN,
	DP_CONN_RX_ENDED,
	DP_CONN_CLOSING,
	DP_CONN_TERMINAL,
};

/* ---- requests ---- */

enum dp_req_kind {
	DP_REQ_ACCEPT,		/* shared: multishot accept, no connection */
	DP_REQ_CANCEL,		/* shared: internal ASYNC_CANCEL during close */
	DP_REQ_INSPECT,
	DP_REQ_AVAILABLE,
	DP_REQ_TAKE,
	DP_REQ_SKIP,
	DP_REQ_RECV_STREAM,	/* persistent consume-only receive */
	DP_REQ_READ,		/* value-based, no connection */
	DP_REQ_COMPACT,		/* value-based, no connection */
	DP_REQ_CREATE,		/* value-building, no connection */
	DP_REQ_SEND,
	DP_REQ_RECV,		/* copy: the armed per-connection receive */
	DP_REQ_COLLECT,		/* opaque: multishot collector */
	DP_REQ_CLOSE,		/* opaque: STREAM_CLOSE */
	DP_REQ_STAT,		/* opaque: synchronous STAT */
	DP_REQ_FREE,		/* opaque: deferred object FREE */
	DP_REQ_EXTENTS,		/* value-based, no connection: where a value is in the MAIO area */
	DP_REQ_STREAM_STAT,	/* opaque: asynchronous stream cursor snapshot */
};

/* r->flags */
#define DP_REQ_KEEP	(1u << 0)	/* record survives this CQE (multishot) */
#define DP_REQ_CANCELING	(1u << 1)	/* an internal cancel is staged */
#define DP_REQ_HDR_ONLY	(1u << 2)	/* allocated without the vec block (the opaque FREE
					 * reserve): never listed for reuse, freed when done */
#define DP_REQ_PREPARED	(1u << 3)	/* a dp_vsend_submit() send: priv.v[0] is its struct dp_vsend, which owns the
					 * entries, the frame and the run array; the record holds no value reference */

/* Ranges of a dp_sendv whose whole per-call block lives in its request record. */
#define DP_REQ_VEC_INLINE	8u

/* One distinct value of a dp_sendv and the number of its ranges naming it. */
struct dp_vrun {
	struct dp_value	*v;
	uint32_t	k;
};

/*
 * A prepared vector (dp_vsend_prepare): everything a dp_sendv's send needs that does not change from one send to the
 * next, staged once. The backend that prepares it allocates it in one block, so that free() releases all of it: this header,
 * then ent (n entries), run (n runs, nrun of them filled) and the copies of the prefix and the suffix that frame points
 * at, and takes one reference to each distinct value (run[i].v). dp.c owns the rest of its life: the dp's list, the connection
 * it sends on, and refs, the owner's reference (until dp_vsend_free) and one per send in flight; the last to go puts the
 * values' references (dp_vsend_unref) and frees the block. The entries and the frame are what the SQEs of every send name,
 * so they stay as they were from dp_vsend_prepare until the last send completes.
 */
struct dp_vsend {
	struct dp	*dp;
	struct dp_conn	*c;		/* the connection it sends on; NULL once that was freed */
	struct dp_vsend	*next, *prev;	/* dp->vsends */
	uint32_t	refs;
	uint32_t	n;		/* ranges */
	uint32_t	nrun;		/* distinct values */
	uint32_t	body;		/* bytes of the ranges */
	uint32_t	prefix_len, suffix_len;
	bool		more;		/* MSG_MORE on every send */
	struct io_uring_opaque_frame frame;		/* valid when prefix_len or suffix_len is not 0 */
	struct io_uring_opaque_send_entry *ent;
	struct dp_vrun	*run;
};

/*
 * One staged request. user_data of every SQE is (uintptr_t)r. The common
 * fields are owned by dp.c; the unions are filled by the staging path
 * named in the comment. All per-kind state a backend needs across the
 * request's life must fit here; extend through the W1 owner.
 */
struct dp_req {
	uint32_t	kind;
	uint32_t	flags;		/* DP_REQ_* */
	struct dp	*dp;
	struct dp_group *cleanup_group; /* FREE accounting owner, captured at admission */
	struct dp_conn	*c;		/* NULL: dp-wide or value request */
	uint64_t	tag;		/* the application's tag, echoed */
	bool		done;		/* set by complete(): record is finished */
	uint8_t		holds;		/* pending internal cancels etc. */
	void		*decision;	/* copy backend's preallocated stream decision */
	void		*restore_record;	/* copy backend's reserved take-restore node */

	/* staging-time shared state */
	union {
		/* DP_REQ_INSPECT: c, off, destination, capacity */
		struct {
			uint64_t off;
			void *buf;
			uint32_t cap;
		} inspect;
		/* DP_REQ_TAKE / DP_REQ_SKIP: declared range */
		struct {
			uint64_t off;
			uint32_t len;
		} range;
		struct io_uring_opaque_stream_stat stream_status;
		/* DP_REQ_READ / DP_REQ_COMPACT / DP_REQ_EXTENTS: the pinned value */
		struct {
			struct dp_value *v;
			uint64_t off;	/* read only */
			void *buf;	/* read: the destination; extents: the caller's struct dp_extent array */
			uint32_t len;	/* read: bytes; extents: the array's capacity in extents */
		} val;
		/* DP_REQ_CREATE: the caller-owned source and the opaque
		 * backend's preallocated value wrapper (v, still without a
		 * kernel handle until the CREATE CQE). */
		struct {
			const void *src;
			uint32_t len;
			struct dp_value *v;
		} create;
		/* DP_REQ_SEND: frame as admitted; prefix/suffix are
		 * library-owned copies made at dp_send() time. refs: the
		 * record owns one reference, plus the caller's transferred
		 * reference when last is set (two only transiently at
		 * staging: last means the caller's ref IS the record's). */
		struct {
			void *prefix;
			void *suffix;
			uint32_t prefix_len;
			uint32_t suffix_len;
			struct dp_value *v;	/* NULL: generated-only */
			uint64_t off;
			uint32_t len;
			bool last;
			bool more;		/* MSG_MORE in the SQE's msg_flags */
			/* dp_sendv: the range count (1..DP_SENDV_MAX), 0 for dp_send. A
			 * vector has v NULL and off 0, len is the total body bytes, and
			 * each backend keeps the ranges in its own block (copy: priv.v[0];
			 * opaque: the vec block below); last transfers one reference per
			 * range, and a clear vector's record holds references per
			 * ops->sendv_takes_refs. */
			uint16_t nvec;
			uint64_t sent;		/* copy: continuation cursor */
		} send;
	};

	/* backend-private words, zeroed when the record is allocated;
	 * access pointer-sized members through .r[]/.v[] so no aliasing
	 * rules are bent */
	union {
		uint64_t w[6];
		struct dp_req *r[6];
		void *v[6];
	} priv;

	/*
	 * dp_sendv on the opaque backend: the request's per-call block, so that
	 * staging up to DP_REQ_VEC_INLINE ranges allocates nothing. frame is what
	 * the SQE's addr3 names when the vector is framed, ent the entries addr
	 * names, run the distinct values the entries name, each once with the
	 * number of ranges that name it. A larger vector keeps ent and run in one
	 * heap block instead (priv.v[0], freed at completion); frame stays here.
	 * The LAST member: dp_req_zero() clears the record up to it and never this
	 * block, which opaque_sendv writes in full before anything reads it. A
	 * record that never carries a vector may be allocated without it, DP_REQ_HDR_BYTES
	 * long (the opaque FREE reserve): it is flagged DP_REQ_HDR_ONLY, so req_recycle
	 * frees it instead of listing it, where a send could take it and write here.
	 */
	struct {
		struct io_uring_opaque_frame frame;
		struct io_uring_opaque_send_entry ent[DP_REQ_VEC_INLINE];
		struct dp_vrun run[DP_REQ_VEC_INLINE];
	} vec;
};

/* A record without the vec block, and what dp_req_zero clears (see struct dp_req). */
#define DP_REQ_HDR_BYTES	offsetof(struct dp_req, vec)
_Static_assert(DP_REQ_HDR_BYTES + sizeof(((struct dp_req *)0)->vec) == sizeof(struct dp_req),
	       "vec must stay the last member of struct dp_req: a header-only record ends before it");

/* Zero a record for reuse: everything but the vec block. */
static inline void dp_req_zero(struct dp_req *r)
{
	memset(r, 0, DP_REQ_HDR_BYTES);
}

/* ---- values ---- */

/*
 * Immutable, refcounted payload. refs == 1 owned by the caller (take
 * completion, dp_value_from_buf) or by a request record. When the last
 * reference drops, dp.c unlinks the value and calls ops->value_free()
 * with the value still valid; the backend releases the payload and dp.c
 * frees the struct. A zero-length value is legal and userspace-backed on
 * both backends (a kernel RECV_OBJECT of length 0 is never issued).
 */
struct dp_value {
	struct dp	*dp;
	struct dp_group *group;
	struct dp_value *next, *prev;	/* dp's list */
	struct dp_value *garbage_next;
	uint64_t	len;
	uint64_t	copy_charge;	/* group COPY payload capacity reserved */
	uint32_t	flags;			/* DP_EV_FORWARD_ONLY, DP_EV_MAPPED */
	uint32_t	refs;
	void		*buf;			/* userspace payload, or NULL */
	bool		owns_buf;		/* free(buf) at release */
	/* opaque (W3): the kernel handle and object identity live here. */
	uint64_t	handle;
	uint64_t	priv[2];
};

/* Empty values have no kernel object on any backend. Nonempty local values
 * own their userspace buffer. Kernel objects are never zero length. */
static inline bool dp_value_is_local(const struct dp_value *v)
{
	return v->owns_buf || !v->len;
}

/*
 * Whether a range of a vector (dp_sendv) names bytes of its value: it has a value, is not empty, and lies inside the value.
 * The one place the rule is written. dp.c walks the ranges with it for a backend that does not, and a backend that stages
 * them in a pass of its own (dp_ops.sendv_validates) checks each as that pass goes by.
 */
static inline bool dp_range_ok(const struct dp_range *g)
{
	return g->value && g->len && g->off <= g->value->len && g->len <= g->value->len - g->off;
}

/* ---- the per-dp state ---- */

struct dp_event_fifo {
	struct dp_event *ev;
	unsigned int head, tail, mask;	/* power-of-two ring */
};

struct dp_group {
	struct dp_cfg cfg;
	char *dev;
	struct dp *control;
	int store_fd, maio_fd;
	unsigned int members;
	pthread_mutex_t values_lock;
	struct dp_value *values, *garbage;
	unsigned int garbage_pending; /* group values awaiting owner-ring reclamation */
	unsigned int copy_closing_pending; /* COPY connections awaiting physical teardown */
	uint64_t opaque_cleanup_pending; /* admitted FREEs, including coordinator requests */
	int cleanup_error; /* sticky failure or unknown FREE outcome */
	int fatal_error; /* failed setup/close: retain the group until worker exit */
	struct dp *workers;
	uint64_t bytes_held;
	uint64_t copy_capacity;
	uint64_t copy_framing;
	uint64_t copy_copied_bytes;
	unsigned int copy_streams;
	unsigned int copy_memory_mode;
	unsigned int n_values;
};

struct dp {
	struct dp_group *group;
	struct dp *group_next;
	int group_wake_fd;
	struct ring ring;
	const struct dp_ops *ops;
	struct dp_eff_cfg cfg;
	enum dp_backend backend;

	struct dp_req	*req_free;	/* freelist, singly linked via (struct dp_req *)priv */
	unsigned int	n_req;		/* live records, app and internal */
	unsigned int n_cleanup;		/* staged/deferred opaque FREEs */
	int cleanup_error;		/* sticky FREE failure on this ring */
	int close_error;		/* sticky stream/socket/backend close error */
	unsigned int	max_req;	/* actual CQ / 2, or a smaller legacy-kernel limit */

	struct dp_conn	*conns, *conns_tail;	/* all connections */
	struct dp_value	*values;			/* all live values */
	uint64_t	bytes_held;	/* sum of live value lengths */
	unsigned int	n_values;
	struct dp_event_fifo fifo;	/* synthesized events, drained first */

	struct dp_counters ct;		/* see dp.h; backends bump the copy_* fields */

	struct dp_vsend	*vsends;	/* every live prepared vector (dp_vsend_prepare .. dp_vsend_free) */
	struct dp_req	*accepts;	/* live multishot accept records */
	struct dp_req	*dead_reqs;	/* finished records waiting on holds */

	void		*bpriv;		/* backend-private dp state */
	bool		closing;	/* dp_close() drain in progress */
	bool		cq_lost;	/* an enter reported EBADR or the CQ drop counter was nonzero */
	bool		stream_stat_more; /* impossible MORE: request storage remains kernel-visible */
	bool		recv_stream_used; /* a persistent receive was staged on this ring */
	bool		close_quarantined; /* incomplete/fatal close already released the ring */
	bool		open_quarantined; /* setup request may still own its user buffer */
	bool		reap_until_enabled;
	int		reap_until_error;	/* first fatal error awaiting delivery */
	uint64_t	reap_until_errors[64]; /* further distinct Linux errnos */

	struct maio	maio;		/* the MAIO instance of a bound store (opaque backend); maio.area NULL: none */

	/* The ring's table of registered files (IORING_REGISTER_FILES2, sparse), made by dp_open: fixed_free is a stack of the
	 * slots no connection has, fixed_nfree its depth. NULL and 0 when there is no table (dp_cfg.no_fixed_file, or the kernel
	 * would not make one): every connection then names its descriptor. */
	uint32_t	*fixed_free;
	unsigned int	fixed_nfree;
};

/* The CQ is untrustworthy after either actual loss or a protocol violation. */
static inline int dp_cq_failure(const struct dp *dp)
{
	return dp->cq_lost ? -EBADR : dp->stream_stat_more ? -EPROTO : -EBADR;
}

static inline uint64_t dp_held_bytes(const struct dp *dp)
{
	return dp->group ? __atomic_load_n(&dp->group->bytes_held, __ATOMIC_RELAXED) : dp->bytes_held;
}

static inline unsigned int dp_held_values(const struct dp *dp)
{
	return dp->group ? __atomic_load_n(&dp->group->n_values, __ATOMIC_RELAXED) : dp->n_values;
}

/* COPY group reservations include allocations not yet published as values.
 * Standalone dps retain their historical accounting. */
int dp_copy_reserve(struct dp *dp, uint64_t bytes);
/* Caller holds group->values_lock. These modify committed capacity but do not
 * themselves update watermarks or notify; allocation candidates stay private. */
int dp_copy_reserve_locked(struct dp *dp, uint64_t bytes);
void dp_copy_rollback_locked(struct dp *dp, uint64_t bytes);
void dp_copy_commit_locked(struct dp *dp);
void dp_group_notify(struct dp_group *group);
void dp_copy_release(struct dp *dp, uint64_t bytes);

/* ---- connections (common part) ---- */

struct dp_conn {
	struct dp	*dp;
	struct dp_conn	*next, *prev;
	enum dp_conn_state state;
	int		fd;
	uint64_t	tag;
	void		*user;
	int		rx_errno;	/* stored receive error, 0 until one */
	bool		eof;
	unsigned int	n_req;		/* live dp_reqs of this connection */
	bool		close_done;	/* backend finished its close work */
	bool		group_stream_counted;
	struct dp_req	*recv_stream;	/* one live persistent consuming arm, if any */
	uint64_t	undecided;	/* cached estimate; dp_conn_undecided() */
	void		*bpriv;		/* backend-private connection state */
	bool		fixed;		/* the socket is in the ring's table, at slot: the connection's SQEs name the slot (dp_sqe_conn) */
	uint32_t	slot;
};

/*
 * Name the connection's socket in an SQE: its slot in the ring's table of registered files with IOSQE_FIXED_FILE, or its descriptor.
 * Only the opcodes that take a file (needs_file in the kernel's opdef.c) name it: OPAQUE_COLLECT and OPAQUE_OBJ_SEND, and the copy
 * backend's RECV and SENDMSG. The OPAQUE_OBJ controls take fd -1 and refuse IOSQE_FIXED_FILE; ASYNC_CANCEL names a user_data.
 */
static inline void dp_sqe_conn(struct io_uring_sqe *sqe, const struct dp_conn *c)
{
	if (c->fixed) {
		sqe->fd = (int)c->slot;
		sqe->flags |= IOSQE_FIXED_FILE;
	} else {
		sqe->fd = c->fd;
	}
}

/* ---- the backend interface (the W3 handoff) ---- */

/*
 * Every entry is called by dp.c only, from the application's thread.
 * Staging entries return 0 when the request is staged (ownership of the
 * record has moved to the backend) or -errno; -EBUSY means "reap and
 * retry". No entry blocks. The copy backend completes most stream
 * operations without any SQE; it pushes events with dp_event_push().
 */
struct dp_ops {
	const char *name;

	/* Called by dp_open() after the ring exists and cfg is validated. */
	int (*open)(struct dp *dp);
	/* Called by dp_close() after every connection reached TERMINAL. */
	void (*close)(struct dp *dp);
	/* Fill a stats snapshot. May block (opaque waits for a STAT CQE);
	 * completions that arrive meanwhile must be pushed to the FIFO. */
	int (*stat)(struct dp *dp, struct dp_stat *out);
	int (*stream_stat)(struct dp_req *r);
	uint64_t (*capture_need)(const struct dp_conn *c);

	/* Stage the attach (opaque: one COLLECT SQE). Copy: pushes the ready
	 * event itself and returns 0; dp.c has already set ATTACHING. On
	 * failure the connection is not created. */
	int (*conn_attach)(struct dp_conn *c);
	/* Begin the close: stop receiving, cancel everything the backend has
	 * in flight, release undecided bytes. dp.c has already set CLOSING
	 * and failed the parked app requests. When the backend has nothing
	 * left it must call dp_conn_finish() itself. The terminal event
	 * follows when n_req reaches 0. */
	void (*conn_close)(struct dp_conn *c);
	/* Free the backend connection state (dp_conn_free, dp_close). */
	void (*conn_destroy)(struct dp_conn *c);

	/* Stream staging. r is allocated, kind/flags/dp/c/tag are filled, and
	 * the shared validation in dp.c has already passed. */
	int (*inspect)(struct dp_req *r);
	int (*available)(struct dp_req *r);
	int (*take)(struct dp_req *r);
	int (*skip)(struct dp_req *r);
	int (*recv_stream)(struct dp_req *r); /* NULL: unsupported */
	/* r->send holds the frame and its reference(s); issue or queue it.
	 * One event per frame, res = total bytes queued or -errno. */
	int (*send)(struct dp_req *r);
	/* dp_sendv: r->send holds the frame as for send, with nvec = n and v
	 * NULL; the n ranges are the caller's array, valid for this call only:
	 * copy what is needed. dp.c has validated them (value, len >= 1, inside
	 * the value, total within INT32_MAX) unless sendv_validates, and, unless
	 * sendv_takes_refs, taken one reference per range unless last. 0 stages
	 * it (one event); -errno leaves every reference as it was, so dp.c can
	 * undo its own. NULL: unsupported (-EOPNOTSUPP). */
	int (*sendv)(struct dp_req *r, const struct dp_range *ranges, unsigned int n);
	/* Who checks the ranges. false: dp.c, in a walk of its own before anything else. true: sendv, in the pass that stages
	 * them (one walk instead of two): for each range dp_range_ok(), and the total with the frame within INT32_MAX, all
	 * -EINVAL, and it sets r->send.len to the total bytes of the ranges. dp.c then does not walk them, and still returns
	 * what it always did when several things are wrong at once: the vector's own faults outrank a closing connection, the
	 * request cap and memory (dp_sendv), so a retry loop never spins on a vector that cannot be sent. It needs
	 * sendv_takes_refs: dp.c touches no range that nothing has checked, so it cannot pin them. */
	bool sendv_validates;
	/* Who takes a clear vector's references for the record. false: dp.c, one
	 * per range, before sendv, and it puts them back when sendv fails. true:
	 * sendv itself, as many as it needs (the opaque backend: one per distinct
	 * value), once nothing can fail any more, so dp.c moves none. A last
	 * vector's transferred references are the caller's either way. */
	bool sendv_takes_refs;
	/* dp_vsend_prepare: dp.c has checked the frame's arguments, the ranges (sendv_check: the faults of the vector) and
	 * that the connection is open. Allocate the prepared vector in one block (struct dp_vsend), stage the n entries and runs
	 * in one walk (the backend's own refusals, such as a value it cannot name, are -EINVAL as for sendv), copy the frame, and
	 * take one reference to each distinct value. 0 with *out the vector (dp.c finishes it: dp, c, refs, the list), or -errno
	 * with nothing taken and nothing allocated. NULL: unsupported (-EOPNOTSUPP). */
	int (*vsend_prepare)(struct dp_conn *c, const struct dp_vframe *f, struct dp_vsend **out);
	/* dp_vsend_submit: r is a fresh DP_REQ_SEND record of p->c with the application's tag. Fill the SQE and link r as sendv
	 * does, mark it DP_REQ_PREPARED and hold p with p->refs++; the completion (ops->complete) lets go with dp_vsend_unref.
	 * -EBUSY (no SQE) leaves everything as it was. */
	int (*vsend_submit)(struct dp_req *r, struct dp_vsend *p);
	/* r->val holds the pinned value (a reference is already taken). */
	int (*read)(struct dp_req *r);
	int (*compact)(struct dp_req *r);
	/* r->val holds the pinned value, the caller's extent array in buf and its capacity in len (a reference is
	 * already taken). One event: res the number of extents written to buf, or -errno. NULL: -EOPNOTSUPP. */
	int (*extents)(struct dp_req *r);
	/* r->create holds the source pointer and length; the backend owns
	 * the request and pushes the completion (res = len, extra0 = the
	 * new value with one caller reference). */
	int (*create)(struct dp_req *r);

	/* One ring completion whose user_data is r. The backend translates
	 * it into dp events (dp_event_push), updates its state, and must set
	 * r->done when the record is finished. The backend owns completion
	 * cleanup and calls dp_req_free(); shared kinds never reach this. */
	void (*complete)(struct dp_req *r, const struct ring_event *ev);

	/* Deferred work: called from dp_submit() and before dp_reap() waits.
	 * Re-arm receives, issue queued sends, flush deferred FREEs. */
	void (*flush)(struct dp *dp);
	/* 0: no immediately actionable unstaged work; -EBUSY: SQ full,
	 * work remains owned by the backend; other negatives: actual error.
	 * In-flight I/O and user-blocked work do not count as backlog. */
	int (*flush_checked)(struct dp *dp);

	/* The last reference of a value dropped; the value is still linked
	 * and valid. Release the payload (copy: free the buffer; opaque:
	 * stage or defer a FREE). dp.c frees the struct afterwards. */
	void (*value_free)(struct dp_value *v);
};

extern const struct dp_ops dp_copy_ops;
/* Defined by dp_opaque.c; selected at build time (Makefile adds
 * -DDP_HAVE_OPAQUE when libdp/dp_opaque.c exists) so the copy backend
 * links without it. */
#ifdef DP_HAVE_OPAQUE
extern const struct dp_ops dp_opaque_ops;
int dp_opaque_export(struct dp *dp);
#endif

/* ---- services dp.c provides to the backends ---- */

/* Allocate a record; counts against max_req, NULL -> caller returns -EBUSY. */
struct dp_req *dp_req_alloc(struct dp *dp, uint32_t kind, struct dp_conn *c,
			    uint64_t tag);
/* Same, without the application cap (internal recv/cancel/FREE records). */
struct dp_req *dp_req_alloc_int(struct dp *dp, uint32_t kind, struct dp_conn *c,
				uint64_t tag);
/* Recycle a finished record (deferred until holds == 0). */
void dp_req_free(struct dp_req *r);

/* Push one synthesized event; delivered by the next dp_reap(). */
void dp_event_push(struct dp *dp, uint64_t tag, int32_t res, uint32_t flags,
		   uint64_t extra0, uint64_t extra1);

/* A zeroed SQE, or NULL when the SQ is full (-EBUSY; retry after a reap
 * or from flush()). Bumps the sqe counter. */
struct io_uring_sqe *dp_sqe_next(struct dp *dp);

/* ring_submit() with the dp counters. wait_nr as in ring.h. */
bool dp_cq_lost(struct dp *dp, int rc);
int dp_ring_submit(struct dp *dp, unsigned int wait_nr);

/* Preserve a fatal error over SQ pressure while attempting all flush work. */
static inline int dp_flush_merge(int a, int b)
{
	if (!a || (a == -EBUSY && b && b != -EBUSY))
		return b;
	return a;
}

/*
 * A connection in CLOSING whose n_req and backend work are done: close the
 * fd, mark TERMINAL and push the terminal event. Backends call this when
 * their close work finishes asynchronously; dp.c calls it after every
 * request completion of a closing connection.
 */
void dp_conn_finish(struct dp_conn *c);

/* The connection's terminal check after any request completion. */
void dp_conn_check_terminal(struct dp_conn *c);

/* Shared CQE dispatch is exported so an opaque backend can drain CQEs
 * while a synchronous STAT request is in progress. */
void dp_dispatch_cqe(struct dp *dp, const struct ring_event *ev);
void dp_drain_cqes(struct dp *dp);

/* Drop one reference of a prepared vector, a send's or the owner's: the last puts the values' references and frees it. */
void dp_vsend_unref(struct dp_vsend *p);

/* Values: create with one reference; from take completion or
 * dp_value_from_buf(). buf ownership moves to the value when owns_buf. */
struct dp_value *dp_value_new(struct dp *dp, uint64_t len, uint32_t flags,
			      void *buf, bool owns_buf);
/* Drop one reference (dp_value_put is the public wrapper). */
void dp_value_unref(struct dp_value *v);
void dp_group_collect(struct dp *dp);

/* Effective-page helpers shared with the configuration validation. */
uint64_t dp_page_round_up(uint64_t bytes);
uint64_t dp_page_round_down(uint64_t bytes);

/*
 * Stage an internal ASYNC_CANCEL for target's user_data (close paths).
 * The target's completion proceeds normally; its record is recycled only
 * after the cancel completes. Returns 0 or -EBUSY (SQ full: retry from
 * flush()); -ENOMEM. No application event.
 */
int dp_cancel_req(struct dp_req *target);

/*
 * Private test hooks (defined in dp_copy.c; never part of the public
 * ABI in dp.h). Deterministic fault injection for the copy backend's
 * own allocations: a counter set to n+1 lets n matching allocations
 * succeed and fails the next one; 0 (the default) never fails.
 * dp_test_fail_decision counts struct decision nodes (take and skip
 * staging), dp_test_fail_restore take-restore nodes, and
 * dp_test_fail_admit the value buffer at take admission. Tests only;
 * production code never sets them.
 */
extern uint32_t dp_test_fail_decision;
extern uint32_t dp_test_fail_restore;
extern uint32_t dp_test_fail_admit;

#endif /* LIBDP_DP_INTERNAL_H */
