// SPDX-License-Identifier: MIT
/*
 * okvs: a memcached-text key-value store on libdp (DESIGN.md section 4).
 *
 * One thread, one ring, multishot accept, one connection state machine per
 * client. A connection looks at its stream through a window: one dp_inspect
 * copies what has arrived (up to MC_WIN_DEFAULT bytes), and one pass parses
 * every complete command line in it. The bytes of the commands a pass has
 * run are consumed together, with one dp_skip. Bodies are taken (or skipped
 * for oversized and unsupported commands) and the "\r\n" data trailer is
 * validated. The index owns one value reference per entry and every staged
 * send takes its own, so a replace during a large get is safe (DESIGN.md 4.4).
 *
 * Tags: bit 0 set marks the connection records (and the two listeners);
 * bit 0 clear marks request records embedded in a connection or heap
 * allocated for sends. The library never interprets tags.
 */
#include <errno.h>
#include <assert.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "../libdp/dp.h"
#include "index.h"
#include "proto_mc.h"

#define TAG_CONN	1ul

/* Request kinds. */
enum { RQ_INSPECT = 1, RQ_TAKE, RQ_SKIP, RQ_SEND };

/* Connection states. */
enum mc_state {
	MC_ST_LINE,		/* reading the next command line */
	MC_ST_DATA,		/* a take of the data block is (to be) armed */
	MC_ST_TRAILER,		/* validating the "\r\n" after the data block */
	MC_ST_SKIPDATA,		/* skipping data of an oversized/unsupported cmd */
};

/* Deferred replies of skipped data blocks. DR_STORE_FAILED: a set given up on for want of memory; its
 * trailer is consumed and SERVER_ERROR answers (DESIGN.md 4.5). */
enum { DR_NONE = 0, DR_LARGE, DR_UNSUPPORTED, DR_STORE_FAILED };

/*
 * What a request that the store refuses (an inspect, a discard, a take, all -ENOBUFS), and a recovery that waits, count: the steps of
 * the recovery that made no progress, in a row. A step makes progress when it evicts, or when the backing is lower than it has been
 * since the recovery began; it waits when FREEs are pending (the backing still holds the values okvs has dropped) or, with nothing
 * to evict, when a send, a close or a set being given up is on its way to releasing something. This many steps in a row without
 * progress give up a take (its set is failed, SERVER_ERROR, and the connection goes on), or end the wait, and the last resort acts;
 * an inspect or a discard that is refused this many times waits for an event, and is never given up: a client that is alive is not
 * closed for it. Loop turns count for nothing: a request that is staged again at once fails again in the same turn.
 */
#define MC_RETRIES	64
#define MC_CLEANUP_SNAPSHOT_TRIES 4u

/*
 * The recovery's waits are counted in steps (MC_RETRIES), and a step is a turn of the loop. A turn comes from an event, and in a quiet
 * server none may come: one set stalled at the top, one client that stopped reading a large get, nothing else (review 5, S2). The
 * loop blocked in the ring until that client read or went, possibly for hours, with the set waiting for a count that nobody advanced.
 * While the recovery waits on a count (its last step answered REC_WAIT) the loop's blocking wait ends at a deadline, this long after
 * it began, and the turn that follows takes a step: 64 of them, 128 ms, end any wait a busy server's turns would have ended in
 * microseconds. An event ends the wait at once, as before. The deadline is a one-shot timer signal around the wait (recovery_reap),
 * armed for that wait and disarmed after it, and is never set when the recovery is not waiting: the loop with no stall is as it was.
 */
#define MC_RECOVERY_TICK_NS	2000000ull

/*
 * How long a data block waits for room that nothing gives (O4: quiet_probe on the named backend). A set that does not fit, after
 * everything the index holds has been evicted, waits for a release: a send that completes, a value that is put. If the clients of
 * those sends never read, nothing is released and the set waited for ever, with the recovery not even started (nothing was staged,
 * the kernel had not stalled). Memcached answers such a set SERVER_ERROR out of memory storing object at once; okvs waits as long
 * as the store is draining and no longer: the wait is over when this long has passed without the bytes it is short of going
 * down (wait_over), and each new low starts the count again. The set is then failed as the recovery's are, the block skipped,
 * the connection kept.
 */
#define MC_ADMIT_PATIENCE_NS	250000000ull

/*
 * What a value kept in userspace memory (a --small value, an empty one, any value of the copy backend) costs beyond
 * its bytes, counted against --mem with them: a dp_value (80 bytes, 96 with the allocator's header), a kv_entry with
 * the key (about 130), the buffer's header and rounding (16 to 32), a slot in the table of versions (16, at a load of
 * 35 to 70%) and one in the index's buckets (8 to 16). Measured on kc1 as the growth of okvs's resident set per
 * value: 283 bytes at 8, 64 and 512 bytes, before the kernel-held list of the index added 24; with it, 320 holds.
 * Without it a store of 64-byte values held five times its --mem.
 */
#define MC_COPY_OVERHEAD	320u

/*
 * What the kernel's store charges for a value it holds (K1 and K2 of the store-limits design): a page of 4096 bytes and a
 * record of 89 (a 4 KiB block of 46) for each page the value spans, and 56 for its slot. okvs charges a kernel-held value that
 * against --mem, scaled by what the store's own STAT says (charge_refresh); the payload is the least it can cost.
 */
#define MC_KERN_PAGE_COST	(4096u + 89u)
#define MC_KERN_SLOT_COST	56u
#define MC_SCALE_MIN		1u	/* per mille of the model: the scale the STAT gives is kept inside these */
#define MC_SCALE_MAX		64000u
/*
 * The scale before a STAT has been read: above every factor E0 measured of the kernel's charge over the model on virtio-net (1.18
 * for values of 64 KiB, 1.09 for 1 MiB, 1.05 for 16 MiB, 0.98 for 64 bytes). The charge errs high, as the design says: less
 * capacity until the first reading, and never a store that fills the kernel's limit before okvs evicts.
 */
#define MC_SCALE_START		1250u

/*
 * The room a stalled connection needs before its stall is over: what the library says its collector waits for (a page and the
 * block that goes with it, 8 KiB) and this margin on the named backend, so that a recovery step that ends a stall always leaves
 * enough for the collector that waits. A compound page widens the collector's wait to its own size, which the library does not
 * know, and the backing moves between the STAT and the collector's own check. 64 KiB, more than any compound page of a socket's
 * page fragment, and a thousandth of the capture limit when that is more: no loss at a store of any size.
 */
#define MC_STALL_MARGIN_MIN	(64u << 10)

/*
 * What the named backend asks of the library for the two reservations that keep part of --mem from capture (okvs_dp_cfg). The
 * kernel charges the records that drain the store (a split, an inspect's copies, a take's vector) without a limit, so neither is
 * there to hold them, and neither is mem/16 of anything: each is what its own work needs.
 *
 * The reply reserve is the room of the framing of the replies in flight. A reply's frame (its header and suffix, and a value that
 * okvs keeps in its own memory, a --small one, which libdp copies into it) is allocated by the kernel when the send is staged,
 * charged by the allocator's size class against the capture limit while there is room there and else against the reserve, and given
 * back when the send completes. A send that fits in neither fails -ENOBUFS, its reply is lost and the ones behind it may have gone:
 * the connection can only be closed. So okvs stages no reply whose frame does not fit. It counts the classes of the frames it has in
 * flight (shared.frame_inflight: an upper bound of what the kernel charged, whichever of the two it took), stops a flush when the next
 * frame would take the count over the reserve, as it does at -EBUSY, and goes on when a send completes (frame_admit). The reserve is
 * for what the library can have in flight: MC_REQUESTS_MAX requests (half the CQ of 16,384, erratum E08: dp_limits().max_requests
 * says it) of MC_FRAME_CHARGE bytes, the frame of a hit of a kernel-held value (the header with the longest key, MC_HIT_HDR_MAX = 314
 * bytes, and its suffix of 7, in the 512-byte class). 8,192 x 512 = 4 MiB, so no such hit waits for the reserve. A --small value
 * travels in its frame and has fewer in flight (512 of 8 KiB at --small 4096, 64 of 64 KiB at the most), and the replies behind them
 * wait. --reply-reserve sets another, not less than the largest frame (frame_max).
 *
 * The compaction headroom is the room of a compaction's copy above the capture limit. Automatic compaction copies one object at a
 * time (one dispatcher, one slot compacting), and charges for the pass, all together and before it copies, its pages, a block of one
 * chunk (128 bytes, io_opaque_alone_bytes) for each destination unit and the vector of the units (16 bytes each, rounded up to the
 * allocator's size). The units are of 2^IO_OPAQUE_MAX_ORDER pages (64 KiB) when the host can give them, and then the records are
 * 144 bytes in 64 KiB, 0.22% of the object. The host may not: a unit is allocated without retrying (__GFP_NORETRY), and a
 * fragmented host gives smaller ones, down to single pages. The reservation covers the units it expected, and each unit beyond them
 * pays its own block out of the store's room (opaque_compact.c io_opaque_compact_build, with CREATE's rule), and the copy fails
 * -ENOBUFS if that is not there, after it has copied part of the object and taken the tokens. Into single pages the blocks are 1/32
 * of the pages (128 bytes in 4096) and the vector 1/256 (16 in 4096), which the size class of its allocation may double: 1/32 +
 * 1/128 = 1/25.6 of records beyond the pages. So the headroom is the pass for the largest object that compaction takes, at the worst
 * the host can make of it: MC_COMPACT_RECORDS (1/25) of records beyond its pages, and a page. The policy's ceiling
 * (compact_max_temporary) is that object's pages, so that nothing bigger is chosen. The largest object is the largest value okvs
 * holds (--max-item) and not more than a sixty-fourth of the store (MC_COMPACT_FRACTION): the store pays the headroom whether a copy
 * is running or not, so it is 1.5625% of it at the most before the records and 1.625% with them. --compact-max sets the object.
 * Without compaction no pass runs, and the headroom is a page, the least the library takes.
 */
#define MC_REQUESTS_MAX		8192u
#define MC_FRAME_CHARGE		512u
#define MC_STATS_REPLY_MAX	(8192u + 5u)	/* build_stats_reply: its buffer, and the END */
#define MC_REPLY_RESERVE	((uint64_t)MC_REQUESTS_MAX * MC_FRAME_CHARGE)
#define MC_COMPACT_RECORDS	25u
#define MC_COMPACT_FRACTION	64u

#define MC_HIT_HDR_MAX	(MC_KEY_MAX + 64)

/* What a connection looks at of its stream: one inspect fills the window with up
 * to this many bytes, and a pass runs every complete command in it. */
#define MC_WIN_DEFAULT	(16u << 10)
/* Replies a pass makes before they are sent; the rest of the window waits. */
#define MC_PASS_REPS	256

struct mc_conn;

/* One charge per immutable value version, independent of library-private
 * assembly wrappers and of mutable index entries. refs counts KV owners:
 * caller/trailer, index, queued hits, and sends, not libdp's internal pins.
 * The records are the slots of a table keyed by the value's address (shared.vtab). */
struct mc_version {
	struct dp_value *v;	/* NULL: the slot is free */
	unsigned int refs;
	bool copy;		/* kept by copy in okvs's memory (a small value), not taken */
};

struct mc_req {
	uint8_t kind;
	struct mc_conn *c;
};

struct mc_sendreq {
	struct mc_req hdr;	/* kind == RQ_SEND */
	struct mc_sendreq *next;/* freelist */
	struct dp_value *v;	/* one reference, dropped at completion */
	uint32_t frame;		/* its frame's class, in shared.frame_inflight until it completes (0: none counted) */
};

/* One reply, in the order the commands came. Its generated bytes are in the
 * connection's arena (a get hit's "VALUE" header, or a whole text reply); a
 * hit also names the value that follows them, sent as one framed send. */
struct mc_rep {
	struct dp_value *v;	/* get hit: one reference, moved into the send; NULL: text only */
	uint32_t off, len;	/* the generated bytes: arena[off, off + len) */
	bool end;		/* last hit of its get: the suffix carries END */
};

/*
 * Skips. The bytes a pass consumes are all in the window, so their skip names
 * nothing that has not arrived and completes at once on every backend: any
 * number may be in flight, in order (sk). A skip of a data block that is not
 * kept (defer) may name bytes that have not arrived; libdp's copy backend takes
 * no other decision while one is pending, so it goes alone, and its completion
 * releases the error reply that waits for it. A skip that cannot be issued yet
 * (the ring is full, or it must go alone) is queued with the skips that follow
 * it, and issued when it can.
 */
#define MC_SKIPS_OUT	8

struct mc_skip {
	uint64_t off;
	uint32_t len;
	bool defer;
};

struct mc_conn {
#ifdef OKVS_GROUP_NATIVE_TEST
	bool native_hold_announced;
	bool native_wait_announced;
#endif
	struct mc_conn *next, *prev;	/* the server's list */
	struct dp_conn *dc;
	uint8_t state;
	bool started;		/* the ready event arrived */
	bool closing;		/* dp_conn_close() called, waiting for terminal */
	bool close_after_send;	/* reply staged; close when sends drain */
	bool blocked;		/* a staging call returned -EBUSY */
	bool insp_armed, take_armed;
	bool skip_armed;	/* a skip is in flight (sk_n > 0) */
	uint8_t take_retries;
	uint64_t off;		/* absolute offset of the next unparsed byte */
	uint64_t dec_off;	/* every byte below is decided; [dec_off, off) is parsed and waits for its skip */
	uint64_t line_end;	/* offset just past the current line's '\n' */
	uint32_t data_len;	/* data bytes of the current command */
	uint8_t defer_reply;
	bool close_admitted;	/* the STREAM_CLOSE request was admitted */
	uint64_t resrv;		/* the charge reserved: this take's in-flight assembly */
	bool take_reserved;	/* this command's data block is in resrv */
	bool waiting;		/* the data block waits for budget, not staged */
	uint64_t wait_since;	/* ... since this time (clock_ns), or the last time its shortfall was a new low */
	uint64_t wait_best;	/* ... the least bytes it has been short by since it began */
	bool pressure_stalled;	/* collector/take cannot acquire physical quota */
	uint8_t retries;	/* recovery steps in a row that made no progress for this connection's refused inspect or discard (up to MC_RETRIES + 1) */
	bool retry_wait;	/* refused -ENOBUFS, and the recovery waits, or has made no progress MC_RETRIES times: staged again when something has happened */
	bool recovery_retry;	/* owner-published inspect/discard recovery demand */
	uint64_t retry_wake;	/* g.wake when it was refused */
	bool take_held;		/* its take was refused while the recovery waits, and is not staged again until something has happened: not in flight, so it can be failed */
	bool store_failed;	/* the block was given up on: the trailer is consumed and SERVER_ERROR answers */
	/* The window: stream bytes [win_off, win_off + win_len), copied by inspects.
	 * The parser is at win_pos; off == win_off + win_pos while the connection
	 * parses lines. While a storage command waits for its block, win_off +
	 * win_pos is the end of the block instead: the window holds the trailer
	 * and what follows it. */
	uint8_t *win;
	uint64_t win_off;
	uint32_t win_len, win_pos;
	uint32_t icap;		/* capacity of the next inspect; 0: all the room */
	char key[MC_KEY_MAX];	/* the storage command's key, kept until it publishes */
	struct mc_cmdline cmd;
	struct dp_value *value;	/* taken value, owned until publish */
	struct mc_req rq_inspect, rq_take, rq_skip;
	struct mc_skip sk[MC_SKIPS_OUT];	/* in flight, oldest first (len and defer are used) */
	uint8_t sk_head, sk_n;
	bool sk_defer;		/* the one in flight that goes alone is there */
	struct mc_skip skipq[2];	/* not issued yet */
	uint8_t skipq_n;
	/* Replies in order; [rep_i, nreps) are not sent yet. */
	struct mc_rep *reps;
	uint32_t nreps, rep_i, reps_cap;
	char *arena;		/* the replies' generated bytes */
	uint32_t arena_len, arena_cap;
	uint32_t pending_sends;
};

/* Request records must be 8-byte aligned: a clear bit 0 in the tag marks
 * them (DESIGN.md section 3.1). */
_Static_assert((offsetof(struct mc_conn, rq_inspect) & 7) == 0, "inspect tag alignment");
_Static_assert((offsetof(struct mc_conn, rq_take) & 7) == 0, "take tag alignment");
_Static_assert((offsetof(struct mc_conn, rq_skip) & 7) == 0, "skip tag alignment");

struct mc_listener {
	int fd;
	bool used;
	bool rearm;		/* the multishot accept ended and dp_accept could not be staged again yet */
};

struct mc_opts {
	enum dp_backend backend;
	bool mapped;
	char maio_dev[IFNAMSIZ];
	uint64_t maio_area;
	bool maio_area_set;
	int port;
	char bind[64];
	bool bind_set;
	char bind_dev[IFNAMSIZ];
	bool bind_dev_set;
	uint64_t mem;
	uint64_t small;
	uint64_t reply_reserve;
	uint64_t hi, lo;	/* okvs's own watermarks, from the store's (okvs_set_limits) */
	uint64_t wm_hi, wm_lo;	/* --watermarks HI,LO: the store's, asked of the library, and okvs's own thresholds then */
	uint64_t compact_max;	/* --compact-max: the largest value that compaction copies (0: the default, MC_COMPACT_FRACTION) */
	bool watermarks_set;
	bool auto_compact;
	uint32_t copy_overhead;	/* bytes a value in userspace memory costs beyond its own (MC_COPY_OVERHEAD) */
	uint64_t evict_batch;
	uint32_t rx_buf;
	uint64_t max_item;
	int workers;
	int worker_cpus[CPU_SETSIZE];
	unsigned int worker_cpu_count;
};

struct mc_stats {
	_Atomic uint64_t cmd_get, cmd_set, cmd_delete;
	_Atomic uint64_t get_hits, get_misses;
	_Atomic uint64_t bytes_read, bytes_written, inspect_bytes, frames_more;
	_Atomic uint64_t small_sets, small_bytes;
	_Atomic uint64_t pressure_sets_failed, pressure_conns_closed;
	_Atomic uint64_t pressure_inspect_retries, pressure_discard_retries;
	_Atomic uint64_t pressure_retry_waits, pressure_take_giveups;
	_Atomic uint64_t pressure_wait_steps, frame_waits, admission_giveups;
	_Atomic uint64_t accepts_ended, accept_rearms, stat_errors, charge_reads;
	_Atomic uint64_t forward_only_sets, total_items, total_connections, curr_connections;
	_Atomic uint64_t flush_delay_noted;
	time_t start;
};

#define MC_DP_COUNTERS(X) \
	X(inspects) X(takes) X(skips) X(reads) X(frames) X(frames_generated) X(send_bytes) \
	X(submits) X(enters) X(sqes) X(cqes) X(pressure_events) X(evictions_requested) \
	X(cancels) X(values_created) X(values_released) X(copy_value_bytes) X(copy_inspect_bytes) X(copy_read_bytes)

struct mc_counter_totals {
#define MC_COUNTER_FIELD(name) _Atomic uint64_t name;
	MC_DP_COUNTERS(MC_COUNTER_FIELD)
#undef MC_COUNTER_FIELD
};

/* Process-wide state. Multi-worker mutation is deliberately not enabled until
 * every budget/version transition and libdp value release is synchronized. */
struct mc_server {
	struct kv_index *idx;
	struct mc_opts opt;
	struct mc_stats st;
	struct mc_counter_totals counters;
	struct dp_group *group; /* reserved for the shared-store setup API */
	_Atomic uint32_t inflight_takes;
	_Atomic uint64_t pending_bytes;
	_Atomic uint32_t waiting_demand;
	_Atomic uint32_t pressure_count;
	_Atomic uint64_t recovery_progress;
	_Atomic uint64_t release_seq; /* even outside a serialized app-to-libdp release handoff */
	_Atomic uint64_t reply_work; /* queued and in-flight value reply leases */
	uint64_t pressure_epoch;
	_Atomic bool recovery_active, recovery_running;
	_Atomic uint64_t rec_best;
	_Atomic uint32_t rec_frees, rec_idle;
	struct dp_limits limits;
	uint64_t max_obj;
	struct mc_version *vtab;
	uint32_t vcap, vshift;
	uint64_t vgrows, live_bytes;
	_Atomic uint32_t live_versions, live_handles;
	uint64_t held_ref_bytes, held_copy_bytes, held_overhead_bytes;
	uint32_t kern_versions;
	uint64_t kern_pages, kern_bytes;
	_Atomic uint32_t charge_scale;
	uint64_t kern_published;
	_Atomic int stop, dump, dump_notify;
	uint64_t frame_inflight;
	pthread_mutex_t index_lock;
	pthread_mutex_t budget_lock;
	pthread_mutex_t pressure_lock;
	pthread_mutex_t release_writer_lock;
};

/* Each event loop owns its connection state, requests, ring and send queue. */
struct mc_worker {
#ifdef OKVS_GROUP_NATIVE_TEST
	unsigned native_id;
	bool native_hold_pending;
	bool native_wait_reported;
#endif
	struct dp *dp;
	struct mc_conn *conns;
	struct mc_listener lst[2];
	uint64_t wake;
	unsigned int frees_seen;
	bool draining;
	volatile sig_atomic_t tick;
	volatile sig_atomic_t interrupt_flag;
	bool rec_tick;
	bool recovery_runnable;
	uint32_t pressure_count;
	uint32_t retry_count;
	uint32_t waiting_count;
	uint64_t recovery_seen;
	struct mc_sendreq *sendreq_freelist;
	struct dp_counters published_counters;
};
static struct mc_server shared = { .index_lock = PTHREAD_MUTEX_INITIALIZER,
	.budget_lock = PTHREAD_MUTEX_INITIALIZER, .pressure_lock = PTHREAD_MUTEX_INITIALIZER,
	.release_writer_lock = PTHREAD_MUTEX_INITIALIZER };
static _Thread_local struct mc_worker g;
#ifdef OKVS_GROUP_NATIVE_TEST
/* Operator fixture only. None of these switches exist in production builds. */
static int native_fail_prepare = -1, native_fail_reap = -1, native_hang_close = -1, native_hold_worker = -1;
static const char *native_hold_path;
static bool native_trace_budget;
static _Atomic int native_peer_in_close;

static int native_env_id(const char *name)
{
	const char *v = getenv(name);
	char *end;
	long n;

	if (!v || !*v)
		return -1;
	errno = 0;
	n = strtol(v, &end, 10);
	if (errno || *end || n < 0 || n >= CPU_SETSIZE) {
		fprintf(stderr, "TESTBUILD invalid %s\n", name);
		exit(2);
	}
	return (int)n;
}
#endif
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal publication requires lock-free atomic int");
#ifdef OKVS_TEST_HOOKS
static void (*budget_transition_hook)(void);
static void (*cleanup_snapshot_hook)(void);
static void (*recovery_stat_hook)(void);
static void (*late_take_put_hook)(void);
static void (*wait_boundary_hook)(void);
#define BUDGET_TRANSITION_HOOK() do { if (budget_transition_hook) budget_transition_hook(); } while (0)
#define CLEANUP_SNAPSHOT_HOOK() do { if (cleanup_snapshot_hook) cleanup_snapshot_hook(); } while (0)
#define RECOVERY_STAT_HOOK() do { if (recovery_stat_hook) recovery_stat_hook(); } while (0)
#define LATE_TAKE_PUT_HOOK() do { if (late_take_put_hook) late_take_put_hook(); } while (0)
#define WAIT_BOUNDARY_HOOK() do { if (wait_boundary_hook) wait_boundary_hook(); } while (0)
#else
#define BUDGET_TRANSITION_HOOK() ((void)0)
#define CLEANUP_SNAPSHOT_HOOK() ((void)0)
#define RECOVERY_STAT_HOOK() ((void)0)
#define LATE_TAKE_PUT_HOOK() ((void)0)
#define WAIT_BOUNDARY_HOOK() ((void)0)
#endif

/* Only the ring owner reads its libdp counters; other workers see atomic
 * cumulative deltas, never another worker's mutable libdp structure. */
static void publish_dp_counters(void)
{
	struct dp_counters now;

	dp_counters(g.dp, &now);
#define MC_COUNTER_PUBLISH(name) do { \
	uint64_t delta = now.name >= g.published_counters.name ? \
		now.name - g.published_counters.name : now.name; \
	atomic_fetch_add_explicit(&shared.counters.name, delta, memory_order_relaxed); \
	g.published_counters.name = now.name; \
} while (0);
	MC_DP_COUNTERS(MC_COUNTER_PUBLISH)
#undef MC_COUNTER_PUBLISH
}

static void aggregate_dp_counters(struct dp_counters *out)
{
#define MC_COUNTER_READ(name) out->name = atomic_load_explicit(&shared.counters.name, memory_order_relaxed);
	MC_DP_COUNTERS(MC_COUNTER_READ)
#undef MC_COUNTER_READ
}

static void conn_progress(struct mc_conn *c);
static void close_conn(struct mc_conn *c);
static bool cleanup_pending(unsigned int *pending);
static void build_stats_reply(struct mc_conn *c);
static void arm_skip(struct mc_conn *c, uint64_t off, uint32_t len, bool defer);
static void decide_skip(struct mc_conn *c, uint64_t off, uint32_t len, bool defer);
static void window_reset(struct mc_conn *c, uint64_t off);
static void publish_value(struct mc_conn *c);

/* ---- small helpers ---- */

static int64_t now_sec(void)
{
	return (int64_t)time(NULL);
}

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* The clock of the waits that are bounded in time: a variable, so that the tests can run it by hand. */
static uint64_t (*clock_ns)(void) = now_ns;

static void *xmalloc(size_t n)
{
	void *p = malloc(n);

	if (!p) {
		fprintf(stderr, "okvs: out of memory\n");
		exit(1);
	}
	return p;
}

static void *xrealloc(void *p, size_t n)
{
	p = realloc(p, n);
	if (!p) {
		fprintf(stderr, "okvs: out of memory\n");
		exit(1);
	}
	return p;
}

/* The window's capacity: a command line and, for the small values kept by
 * copy, its data block and trailer. */
static uint32_t win_cap(void)
{
	uint64_t need = (uint64_t)MC_LINE_MAX + shared.opt.small + 2;

	return need > MC_WIN_DEFAULT ? (uint32_t)need : MC_WIN_DEFAULT;
}

/*
 * The version table. Every value okvs holds has a record, found by the value's
 * address on every get hit and every send's completion, so a lookup must cost a
 * slot or two however many values there are: open addressing with linear probing,
 * a multiplicative hash of the address, load kept under 70%, backward-shift
 * deletion (no tombstones). It is sized from the configuration and grows by
 * doubling. A fixed 4,096-chain table did for the 16,384 objects a store used to
 * hold, and no longer for a store that holds as many values as its memory does
 * (--small keeps millions).
 */
#define MC_VTAB_MIN	4096u
#define MC_VTAB_MAX0	(1u << 20)	/* the largest first size (16 MiB); it grows past it */

static uint32_t ver_home(const struct dp_value *v)
{
	return (uint32_t)((((uint64_t)(uintptr_t)v >> 4) * 0x9E3779B97F4A7C15ull) >> shared.vshift);
}

/* A table of slots (a power of two) in place of the old one. */
static void ver_alloc(uint32_t slots)
{
	shared.vtab = calloc(slots, sizeof(*shared.vtab));
	if (!shared.vtab) {
		fprintf(stderr, "okvs: out of memory\n");
		exit(1);
	}
	shared.vcap = slots;
	shared.vshift = 64 - (uint32_t)__builtin_ctz(slots);
}

/*
 * Its first size: the versions a store can hold at 70% load. A store holds as many as its memory allows, a page or more each
 * for a kernel-held value and less for a --small one: a first guess of one version in 4 KiB of --mem is made (a table of
 * about 0.5% of --mem), up to MC_VTAB_MAX0 slots, and the table doubles when it fills.
 */
static uint32_t ver_first_size(void)
{
	uint64_t versions = shared.opt.mem / 4096;
	uint64_t want = versions * 10 / 7, slots = MC_VTAB_MIN;

	if (want > MC_VTAB_MAX0)
		want = MC_VTAB_MAX0;
	while (slots < want)
		slots <<= 1;
	return (uint32_t)slots;
}

static struct mc_version *ver_find(const struct dp_value *v)
{
	uint32_t i;

	if (!shared.vtab)
		return NULL;
	for (i = ver_home(v); shared.vtab[i].v; i = (i + 1) & (shared.vcap - 1))
		if (shared.vtab[i].v == v)
			return &shared.vtab[i];
	return NULL;
}

/* Put r in the first free slot from its home. */
static struct mc_version *ver_place(const struct mc_version *r)
{
	uint32_t i = ver_home(r->v);

	while (shared.vtab[i].v)
		i = (i + 1) & (shared.vcap - 1);
	shared.vtab[i] = *r;
	return &shared.vtab[i];
}

/* Twice the slots, every record placed again. */
static void ver_grow(void)
{
	struct mc_version *old = shared.vtab;
	uint32_t n = shared.vcap, i;

	ver_alloc(n * 2);
	for (i = 0; i < n; i++)
		if (old[i].v)
			ver_place(&old[i]);
	free(old);
	shared.vgrows++;
}

/* Free slot i and close the gap: the records after it that can move up do. */
static void ver_delete(uint32_t i)
{
	uint32_t j = i;

	for (;;) {
		uint32_t k;

		j = (j + 1) & (shared.vcap - 1);
		if (!shared.vtab[j].v)
			break;
		k = ver_home(shared.vtab[j].v);
		/* the record at j may move to i unless its home lies in (i, j] */
		if (i <= j ? (i < k && k <= j) : (i < k || k <= j))
			continue;
		shared.vtab[i] = shared.vtab[j];
		i = j;
	}
	shared.vtab[i].v = NULL;
}

/* What v is charged against --mem: its bytes, and the overhead of a value in userspace memory. A value the kernel holds is
 * charged by kern_charge_of() instead of by its bytes, in the totals (kern_*). */
static uint64_t value_overhead(const struct dp_value *v)
{
	return dp_value_buf(v) ? shared.opt.copy_overhead : 0;
}

static uint32_t charge_scale(void)
{
	uint32_t scale = atomic_load(&shared.charge_scale);

	return scale ? scale : MC_SCALE_START;
}

/* The scale as `stats` and the dump say it: the copy backend has no model to scale, and says 1000. */
static uint32_t charge_scale_shown(void)
{
	return dp_backend(g.dp) == DP_BACKEND_OPAQUE ? charge_scale() : 1000;
}

/*
 * Where okvs evicts. Both backends evict against the whole of their budget, in charged bytes, and exactly what a set needs: the
 * copy backend against --mem, the named backend against the store's capture limit (the library's allowance: --mem less the
 * compaction headroom and the reply reserve, okvs_dp_cfg). A set that would take the charge over it evicts the least recently used
 * entries it needs and no more, and nothing is evicted before. The capacity of the two differs by what each value really costs:
 * the pages it does not fill, its records and its slot on the named backend; its 320 bytes in userspace memory on the copy backend.
 *
 * No band. The copy backend has no kernel store to keep one for; it is given the whole of --mem, and the library's allowance and
 * watermarks are put out of the way (okvs_dp_cfg), so that its own take admission and its forwarding-only mark do not decide first.
 * The named backend's watermarks are the kernel's forwarding watermarks: from the high one a take starts forwarding-only, and the
 * values are not compacted. They are for a store of values forwarded once and not kept; okvs keeps its values and serves each many
 * times, so they are at the top of the capture limit (okvs_dp_cfg), where a store that is full is also in that mode and nothing is
 * marked before. `--watermarks HI,LO` asks for others, for an experiment on the mode: the kernel's, and okvs's own thresholds.
 * It used to be 90% and 80% of the capture limit, and okvs half a band under them (79.7% of --mem at 16 GiB, 74.4% at 64 MiB).
 */
static void okvs_set_limits(void)
{
	dp_limits(g.dp, &shared.limits);
	if (dp_backend(g.dp) != DP_BACKEND_OPAQUE) {
		shared.opt.hi = shared.opt.mem;
		shared.opt.lo = shared.opt.mem;
	} else if (shared.opt.watermarks_set) {
		shared.opt.hi = shared.limits.high_watermark;
		shared.opt.lo = shared.limits.low_watermark;
	} else {
		shared.opt.hi = shared.limits.capture;
		shared.opt.lo = shared.limits.capture;
	}
}

/*
 * The charge of values values the kernel holds, pages pages and bytes bytes between them, by a scale: the model, scaled, and never
 * less than the payload and the slots (the least a page-backed value can cost). The scale is the last reading of the STAT
 * (charge_refresh), MC_SCALE_START until there is one.
 */
static uint64_t kern_charge_at(uint64_t pages, uint64_t bytes, uint64_t values, uint32_t scale)
{
	uint64_t scaled = (pages * MC_KERN_PAGE_COST + values * MC_KERN_SLOT_COST) * scale / 1000;
	uint64_t least = bytes + values * MC_KERN_SLOT_COST;

	return scaled > least ? scaled : least;
}

static uint64_t kern_charge_of(uint64_t pages, uint64_t bytes, uint64_t values)
{
	return kern_charge_at(pages, bytes, values, charge_scale());
}

static uint64_t kern_entry_charge(uint64_t len)
{
	return kern_charge_of(kv_kern_pages_of(len), len, 1);
}

/* What a take of len bytes will be charged when it completes: what its reservation holds meanwhile. On the copy backend the bytes and
 * what a value in userspace memory costs beyond them (value_overhead), so that the charge does not rise when the take completes. */
static uint64_t take_charge(uint64_t len)
{
	return dp_backend(g.dp) == DP_BACKEND_OPAQUE ? kern_entry_charge(len) : len + shared.opt.copy_overhead;
}

/* ... and the most it can be charged until a reading says the model is low by more than the start scale allows: what the test of
 * a block that cannot be refused later (prestage_ok) uses, so that a scale that rises does not refuse a block it let go ahead. */
static uint64_t take_charge_worst(uint64_t len)
{
	uint32_t scale = charge_scale();

	return dp_backend(g.dp) == DP_BACKEND_OPAQUE ?
	       kern_charge_at(kv_kern_pages_of(len), len, 1, scale > MC_SCALE_START ? scale : MC_SCALE_START) :
	       len + shared.opt.copy_overhead;
}

/* One more owner of v; the first makes the record. copy: the bytes are okvs's own. */
/* budget_lock protects the version table and its coupled occupancy totals. */
static void version_own_locked(struct dp_value *v, bool copy)
{
	struct mc_version *r = ver_find(v);

	if (r) {
		r->refs++;
		return;
	}
	if (!shared.vtab)
		ver_alloc(ver_first_size());
	else if ((uint64_t)(shared.live_versions + 1) * 10 > (uint64_t)shared.vcap * 7)
		ver_grow();
	ver_place(&(struct mc_version) { .v = v, .refs = 1, .copy = copy });
	shared.live_bytes += dp_value_len(v) + value_overhead(v);
	shared.held_overhead_bytes += value_overhead(v);
	shared.live_versions++;
	if (!dp_value_buf(v)) {
		shared.kern_versions++;
		shared.kern_pages += kv_kern_pages_of(dp_value_len(v));
		shared.kern_bytes += dp_value_len(v);
		shared.kern_published += kv_kern_pages_of(dp_value_len(v)) * MC_KERN_PAGE_COST + MC_KERN_SLOT_COST;
	}
	if (copy) {
		shared.held_copy_bytes += dp_value_len(v);
	} else {
		shared.held_ref_bytes += dp_value_len(v);
		shared.live_handles++;
	}
}

static void version_own_as(struct dp_value *v, bool copy)
{
	pthread_mutex_lock(&shared.budget_lock);
	version_own_locked(v, copy);
	pthread_mutex_unlock(&shared.budget_lock);
}

/* v is a take's result: held by reference on the named backend. */
static void version_own(struct dp_value *v)
{
	version_own_as(v, false);
}

/* Index observer: the index puts its own dp reference after this call. */
static void version_drop_locked(struct dp_value *v)
{
	struct mc_version *r = ver_find(v);

	assert(r && r->refs);
	if (--r->refs)
		return;
	shared.live_bytes -= dp_value_len(v) + value_overhead(v);
	shared.held_overhead_bytes -= value_overhead(v);
	shared.live_versions--;
	if (!dp_value_buf(v)) {
		shared.kern_versions--;
		shared.kern_pages -= kv_kern_pages_of(dp_value_len(v));
		shared.kern_bytes -= dp_value_len(v);
	}
	if (r->copy) {
		shared.held_copy_bytes -= dp_value_len(v);
	} else {
		shared.held_ref_bytes -= dp_value_len(v);
		shared.live_handles--;
	}
	ver_delete((uint32_t)(r - shared.vtab));
}

static void version_drop(struct dp_value *v)
{
	pthread_mutex_lock(&shared.budget_lock);
	version_drop_locked(v);
	pthread_mutex_unlock(&shared.budget_lock);
}

static void release_handoff_begin(void)
{
	/* Serialize writers and bracket the entire app-accounting -> libdp-put
	 * handoff. Readers validate this sequence around their backend snapshot. */
	pthread_mutex_lock(&shared.release_writer_lock);
	atomic_fetch_add_explicit(&shared.release_seq, 1, memory_order_seq_cst);
	assert(atomic_load_explicit(&shared.release_seq, memory_order_relaxed) & 1);
}

static void release_handoff_end(void)
{
	uint64_t old = atomic_fetch_add_explicit(&shared.release_seq, 1, memory_order_seq_cst);
	assert(old & 1);
	pthread_mutex_unlock(&shared.release_writer_lock);
}

static void version_drop_begin(struct dp_value *v)
{
	release_handoff_begin();
	version_drop(v);
}

static void version_drop_done(void)
{
	release_handoff_end();
}

static void value_put(struct dp_value *v)
{
	version_drop_begin(v);
	dp_value_put(v);
	version_drop_done();
}

/* Retire the visible reply only after its application and libdp puts are
 * published. A stable cleanup snapshot cannot see neither side. */
static void reply_value_put(struct dp_value *v)
{
	uint64_t old;

	version_drop_begin(v);
	dp_value_put(v);
	old = atomic_fetch_sub_explicit(&shared.reply_work, 1, memory_order_seq_cst);
	assert(old);
	version_drop_done();
}

static struct mc_sendreq *sendreq_alloc(void)
{
	struct mc_sendreq *r = g.sendreq_freelist;

	if (r) {
		g.sendreq_freelist = r->next;
	} else {
		r = xmalloc(sizeof(*r));
		r->hdr.kind = RQ_SEND;
	}
	return r;
}

static void sendreq_free(struct mc_sendreq *r)
{
	r->next = g.sendreq_freelist;
	g.sendreq_freelist = r;
}

/* ---- reservations and eviction (DESIGN.md 4.5) ---- */

/*
 * Reservation: only a STAGED take holds a reservation (its in-flight
 * assembly). The reservation is made once, when admission succeeds and the
 * take is actually staged. At completion it transfers to a KV value-version
 * charge, or is released on failure. Library-private value wrappers can exist
 * before or after the CQE; their accounting does not enter this sum.
 */
static void resrv_add_locked(struct mc_conn *c, uint64_t charge)
{
	c->resrv += charge;
	c->take_reserved = true;
	shared.pending_bytes += charge;
}

static void resrv_release_locked(struct mc_conn *c)
{
	shared.pending_bytes -= c->resrv;
	c->resrv = 0;
	c->take_reserved = false;
}

static void resrv_release(struct mc_conn *c)
{
	pthread_mutex_lock(&shared.budget_lock);
	resrv_release_locked(c);
	pthread_mutex_unlock(&shared.budget_lock);
}

/*
 * Logical occupancy: unique KV value versions (indexed, leased or awaiting
 * a trailer) plus admitted unfinished bodies. A second reference never adds
 * a second byte charge. Index replacement does not mutate version identity.
 */
static uint64_t current_occupancy_locked(void)
{
	return shared.live_bytes - shared.kern_bytes + kern_charge_of(shared.kern_pages, shared.kern_bytes, shared.kern_versions) + shared.pending_bytes;
}

static uint64_t current_occupancy(void)
{
	uint64_t bytes;

	pthread_mutex_lock(&shared.budget_lock);
	bytes = current_occupancy_locked();
	pthread_mutex_unlock(&shared.budget_lock);
	return bytes;
}

/* Account for an about-to-be-staged take before leaving the lock. */
static bool reserve_if_fits(struct mc_conn *c, uint64_t need, uint64_t limit)
{
	uint64_t used;
	bool fits;

	pthread_mutex_lock(&shared.budget_lock);
	used = current_occupancy_locked();
	fits = need <= limit && used <= limit - need;
	if (fits) {
		resrv_add_locked(c, need);
		shared.inflight_takes++;
	}
	pthread_mutex_unlock(&shared.budget_lock);
	return fits;
}

/* The empty-store decision must observe the reservation and its in-flight
 * count together. Index -> budget is the established lock order. */
static bool admission_impossible(uint64_t need)
{
	bool impossible;
	uint64_t used;

	pthread_mutex_lock(&shared.index_lock);
	pthread_mutex_lock(&shared.budget_lock);
	used = current_occupancy_locked();
	impossible = !kv_items(shared.idx) && !shared.live_versions &&
		!shared.inflight_takes && !shared.pending_bytes &&
		(need > shared.opt.hi || used > shared.opt.hi - need);
	pthread_mutex_unlock(&shared.budget_lock);
	pthread_mutex_unlock(&shared.index_lock);
	return impossible;
}

static void take_reservation_rollback(struct mc_conn *c)
{
	pthread_mutex_lock(&shared.budget_lock);
	assert(shared.inflight_takes);
	shared.inflight_takes--;
	BUDGET_TRANSITION_HOOK();
	resrv_release_locked(c);
	pthread_mutex_unlock(&shared.budget_lock);
}

/* What the index's entries are charged against --mem: the same, for the entries alone. */
static uint64_t index_charge(void)
{
	uint64_t charge;

	pthread_mutex_lock(&shared.index_lock);
	charge = kv_charge(shared.idx) - kv_kern_bytes(shared.idx) +
	       kern_charge_of(kv_kern_pages(shared.idx), kv_kern_bytes(shared.idx), kv_kern_items(shared.idx));
	pthread_mutex_unlock(&shared.index_lock);
	return charge;
}

static uint32_t index_items(void)
{
	uint32_t n;

	pthread_mutex_lock(&shared.index_lock);
	n = kv_items(shared.idx);
	pthread_mutex_unlock(&shared.index_lock);
	return n;
}

/* What an entry is charged against --mem: what the kernel charges for a value it holds, else the bytes and the overhead of a
 * value in userspace memory. */
static uint64_t entry_charge(const struct kv_entry *e)
{
	return kv_entry_kern(e) ? kern_entry_charge(kv_entry_bytes(e)) : kv_entry_bytes(e) + shared.opt.copy_overhead;
}

static void evict_bytes_down(uint64_t target)
{
	uint64_t batch = 0;

	while (index_charge() > target && batch < shared.opt.evict_batch) {
		struct kv_entry *e;

		pthread_mutex_lock(&shared.index_lock);
		e = kv_lru_victim(shared.idx);
		if (!e) {
			pthread_mutex_unlock(&shared.index_lock);
			break;
		}
		batch += entry_charge(e);
		kv_entry_release(e);
		pthread_mutex_unlock(&shared.index_lock);
	}
	if (index_charge() > target) {
		pthread_mutex_lock(&shared.pressure_lock);
		shared.recovery_active = true;
		shared.pressure_epoch++;
		pthread_mutex_unlock(&shared.pressure_lock);
		g.recovery_runnable = true;
	}
}

/*
 * One bounded eviction pass to make room: the victims that the need requires, and at most one --evict-batch of them (bytes, not
 * entries: a store of 64-byte values frees a mebibyte in 250 victims and a gibibyte in a quarter of a million). Entries whose values
 * stay pinned by sends free nothing yet; the caller re-reads the occupancy and decides again.
 */
static void evict_for_room(uint64_t need)
{
	uint64_t batch = 0;

	while (current_occupancy() + need > shared.opt.hi && batch < shared.opt.evict_batch) {
		struct kv_entry *e;

		pthread_mutex_lock(&shared.index_lock);
		e = kv_lru_victim(shared.idx);
		if (!e) {
			pthread_mutex_unlock(&shared.index_lock);
			break;
		}
		batch += entry_charge(e);
		kv_entry_release(e);
		pthread_mutex_unlock(&shared.index_lock);
	}
}

/* The caller owns buf on failure; on success the returned value owns it.
 * Reserve the same shared capacity as takes before allocating its wrapper. */
static struct dp_value *copy_value_create(struct mc_conn *c, void *buf, uint64_t len)
{
	struct dp_value *v;
	uint64_t need = len + shared.opt.copy_overhead;
	uint64_t limit = need <= shared.opt.hi ? shared.opt.hi : shared.limits.capture;

	if (current_occupancy() > (need <= shared.opt.hi ? shared.opt.hi - need : 0))
		evict_bytes_down(shared.opt.lo);
	if (!reserve_if_fits(c, need, limit))
		return NULL;
	v = dp_value_from_buf(g.dp, buf, len);
	pthread_mutex_lock(&shared.budget_lock);
	resrv_release_locked(c);
	shared.inflight_takes--;
	if (v)
		version_own_locked(v, true);
	pthread_mutex_unlock(&shared.budget_lock);
	return v;
}

/*
 * A data block waits for bytes, nothing staged and nothing reserved. A release re-admits it (service_conns tries again each
 * turn).
 */
static void wait_for(struct mc_conn *c)
{
	if (!c->waiting) {
		c->waiting = true;
		shared.waiting_demand++;
		g.waiting_count++;
		c->wait_since = clock_ns();
		c->wait_best = ~0ull;
		#ifdef OKVS_GROUP_NATIVE_TEST
		if (native_trace_budget && !c->native_wait_announced) {
			fprintf(stderr, "OKVS_GROUP_NATIVE budget_wait worker=%u bytes=%u\n", g.native_id, c->data_len);
			fflush(stderr);
			c->native_wait_announced = true;
		}
		#endif
	}
}

/*
 * Whether the wait of c has gone on MC_ADMIT_PATIENCE_NS with no progress, short bytes being what it is short of room by now. Progress
 * is a new low of that: a send that completes, an entry evicted whose value no send holds. It is not a release of anything, for a
 * set that the store cannot take would wait for ever beside a churn of small ones that keep the store full, each release taken by
 * another; the shortfall of such a wait does not go down. (Its count starts again at each new low, and a run of lows is a store
 * that is draining.)
 */
static bool wait_over(struct mc_conn *c, uint64_t short_by)
{
	uint64_t now = clock_ns();

	if (short_by < c->wait_best) {
		c->wait_best = short_by;
		c->wait_since = now;
		return false;
	}
	return now - c->wait_since >= MC_ADMIT_PATIENCE_NS;
}

static void unwait(struct mc_conn *c)
{
	if (c->waiting) {
		c->waiting = false;
		shared.waiting_demand--;
		assert(g.waiting_count);
		g.waiting_count--;
	}
}

/* ---- pressure: the kernel's backstop (DESIGN.md 4.5) ---- */

/* Only the connection's owner touches c and its worker-local count. The
 * shared count and epoch publish pressure without inspecting foreign conns. */
static void pressure_set(struct mc_conn *c, bool stalled)
{
	if (c->pressure_stalled == stalled)
		return;
	pthread_mutex_lock(&shared.pressure_lock);
	c->pressure_stalled = stalled;
	if (stalled) {
		g.pressure_count++;
		shared.pressure_count++;
		shared.recovery_active = true;
	} else {
		assert(g.pressure_count && shared.pressure_count);
		g.pressure_count--;
		shared.pressure_count--;
	}
	shared.pressure_epoch++;
	pthread_mutex_unlock(&shared.pressure_lock);
}

/* Inspect/discard refusals are independent of capture pressure and can
 * coexist with it on one connection. Each remains published until retry or
 * close, including while a different worker owns the recovery election. */
static void recovery_retry_set(struct mc_conn *c, bool waiting)
{
	if (c->recovery_retry == waiting)
		return;
	pthread_mutex_lock(&shared.pressure_lock);
	c->recovery_retry = waiting;
	if (waiting) {
		g.retry_count++;
		g.pressure_count++;
		shared.pressure_count++;
		shared.recovery_active = true;
	} else {
		assert(g.retry_count && g.pressure_count && shared.pressure_count);
		g.retry_count--;
		g.pressure_count--;
		shared.pressure_count--;
	}
	shared.pressure_epoch++;
	pthread_mutex_unlock(&shared.pressure_lock);
}

/*
 * Give up on the block c holds: DISCARD it (the prefix the kernel kept goes with it), then the trailer, and
 * answer SERVER_ERROR. No take may be in flight: libdp cannot cancel one, and a skip may not name the range a
 * take waits on. The window already stands at the end of the block, so it is the block's range alone that is
 * skipped, alone (it may name bytes that have not arrived); the trailer and what follows are read from the
 * window as for any set (finish_store).
 */
static void store_fail(struct mc_conn *c)
{
	unwait(c);
	pressure_set(c, false);
	recovery_retry_set(c, false);
	c->take_held = false;		/* a take that was held is given up with the set */
	c->store_failed = true;
	c->defer_reply = DR_STORE_FAILED;
	decide_skip(c, c->line_end, c->data_len, true);
	c->state = MC_ST_SKIPDATA;
	shared.st.pressure_sets_failed++;
	conn_progress(c);	/* the skip, if it was queued */
}

/* A set that can be given up on with the connection going on: its take is not in flight (libdp cannot cancel one). */
static bool store_failable(const struct mc_conn *c)
{
	return c->state == MC_ST_DATA && !c->take_armed && !c->close_after_send;
}

/*
 * The entry the recovery evicts next. The store can be short in two ways.
 *  - In the kernel's (physical: a connection is stalled, or the backing is over its low watermark). On the named backend the
 *    entries the kernel holds go first, the least recently used first: a copy in okvs's memory frees none of the store. The
 *    copies go after them, but only while okvs's own charge is over the low watermark.
 *  - In okvs's own charge only (the charge is over the low watermark, the kernel's store is not short). Any entry is a victim,
 *    the least recently used, for a copy is charged like the rest.
 * On the copy backend every entry is a victim.
 */
static struct kv_entry *recovery_victim(bool physical)
{
	struct kv_entry *e = NULL;

	if (dp_backend(g.dp) == DP_BACKEND_OPAQUE && physical)
		e = kv_lru_victim_kern(shared.idx);
	if (!e && (dp_backend(g.dp) != DP_BACKEND_OPAQUE || !physical || current_occupancy() > shared.opt.lo))
		e = kv_lru_victim(shared.idx);
	return e;
}

/* Whether the recovery has an entry to evict, the loop's reason to go round without waiting for an event (recovery_victim). */
static bool recovery_has_victims(void)
{
	bool result;

	pthread_mutex_lock(&shared.index_lock);
	if (dp_backend(g.dp) != DP_BACKEND_OPAQUE)
		result = kv_items(shared.idx) > 0;
	else
		result = kv_kern_items(shared.idx) > 0 || (kv_items(shared.idx) > 0 && current_occupancy() > shared.opt.lo);
	pthread_mutex_unlock(&shared.index_lock);
	return result;
}

/*
 * What the store holds without the framing of the sends in flight: backing_bytes less framing_bytes. The STAT's backing has the framing
 * twice over: the part that went to the reply reserve is outside the kernel's bytes, which capture is measured against, and the part
 * that went to ordinary capacity is transient. At a full store the frames of new sends all go to the reserve, so a reading made
 * against the capture limit must not count them (review 5, N1: with them it was refused whenever a reply was in flight, and the scale
 * stayed where it was). The part in ordinary capacity that was charged before the store filled does count against capture, and this
 * leaves it out; the stall test (pressure_recovery_step) therefore keeps backing_bytes, as the safe side: it evicts what the framing
 * in flight comes to more, once, and does not end a stall that the collector does not see ended.
 */
static uint64_t store_bytes(const struct dp_stat *st)
{
	return st->backing_bytes > st->framing_bytes ? st->backing_bytes - st->framing_bytes : 0;
}

/*
 * The scale of the model from a STAT in hand: what the kernel says it charges for the values it holds (backing_bytes, less the
 * framing of the sends in flight) against what the model says for the same values. It moves both ways (a store that compacts holds
 * less than its pages; a NIC that delivers short pieces makes more records), within MC_SCALE_MIN and MAX. The charge errs high, so
 * a reading errs high, never low:
 *  - the model counts the values the kernel holds and not the takes in flight. A take has captured some of its pages and the kernel
 *    counts those, so the reading is high by them (a little, among many values, and for a while); counting the takes in full, as
 *    this once did, made it low by the pages they had not captured yet, and the store admitted what the kernel could not hold;
 *  - a reading is made with no FREE pending (the backing still holds values okvs has dropped), and with the backing under the
 *    capture limit: capture never reaches above it, so what is above is a drain's copies (a split, an inspect's copies, a take's
 *    vector, which the kernel charges with no check), and they are not the values'. A reading that is refused leaves the scale as
 *    it was.
 * Where it is read: at every recovery step, and on okvs's own schedule (charge_scheduled), never because a client asked for
 * `stats`. Returns whether the scale was set.
 */
static bool charge_refresh(const struct dp_stat *st)
{
	uint64_t model, real, scale;
	unsigned int pending;

	if (dp_backend(g.dp) != DP_BACKEND_OPAQUE || !cleanup_pending(&pending) || pending)
		return false;
	real = store_bytes(st);
	if (real > shared.limits.capture)
		return false;
	pthread_mutex_lock(&shared.budget_lock);
	if (!shared.kern_versions) {
		pthread_mutex_unlock(&shared.budget_lock);
		return false;
	}
	model = shared.kern_pages * MC_KERN_PAGE_COST + (uint64_t)shared.kern_versions * MC_KERN_SLOT_COST;
	scale = (real * 1000 + model / 2) / model;		/* to the nearest per mille */
	shared.charge_scale = (uint32_t)(scale < MC_SCALE_MIN ? MC_SCALE_MIN : scale > MC_SCALE_MAX ? MC_SCALE_MAX : scale);
	pthread_mutex_unlock(&shared.budget_lock);
	shared.st.charge_reads++;
	return true;
}

/*
 * okvs's own schedule for the reading: a sixteenth of the high watermark in kernel-held values published since the last STAT it
 * asked for the scale. A synchronous STAT is a round trip to the kernel, so it is not asked at each publish; and it is asked by
 * what okvs does, so that an observer's `stats` never moves the charge, and with it the admission of the next set.
 */
static void charge_scheduled(void)
{
	struct dp_stat st;
	bool due;
	unsigned int pending;

	if (dp_backend(g.dp) != DP_BACKEND_OPAQUE || !cleanup_pending(&pending) || pending)
		return;
	pthread_mutex_lock(&shared.budget_lock);
	due = shared.kern_published >= shared.opt.hi / 16;
	if (due)
		shared.kern_published = 0;
	pthread_mutex_unlock(&shared.budget_lock);
	if (!due)
		return;
	if (dp_stat(g.dp, &st) < 0) {
		shared.st.stat_errors++;
		return;
	}
	(void)charge_refresh(&st);
}

/* What a stalled connection needs under the capture limit: what the library says, and the margin (the named backend). */
static uint64_t stall_room(const struct mc_conn *c)
{
	uint64_t need = dp_capture_need(c->dc), margin;

	if (!need || dp_backend(g.dp) != DP_BACKEND_OPAQUE)
		return need;
	margin = shared.limits.capture >> 10;
	return need + (margin > MC_STALL_MARGIN_MIN ? margin : MC_STALL_MARGIN_MIN);
}

static bool any_stalled_pressure_fits(uint64_t backing)
{
	struct mc_conn *c;

	for (c = g.conns; c; c = c->next) {
		uint64_t room;

		if (!c->pressure_stalled || c->closing)
			continue;
		room = stall_room(c);
		if (!room || (room <= shared.limits.capture &&
			      backing <= shared.limits.capture - room))
			return true;
	}
	return false;
}

/* What a recovery step did. The retry accounting and the waits below are in these terms (MC_RETRIES). */
enum rec_result {
	REC_IDLE,		/* nothing to do: the store is under its low watermarks and nobody waits */
	REC_WAIT,		/* it waited: FREEs are pending, or work that may release something is on its way */
	REC_PROGRESS,		/* it evicted, or the backing is lower than it has been since the recovery began, or it gave one up */
	REC_STUCK,		/* it ran and made none */
};

static bool cleanup_pending(unsigned int *pending)
{
	for (unsigned int attempt = 0; attempt < MC_CLEANUP_SNAPSHOT_TRIES; attempt++) {
		uint64_t before = atomic_load_explicit(&shared.release_seq, memory_order_seq_cst);
		unsigned int backend;
		uint64_t after;

		/* Writers are serialized and keep the sequence odd from before
		 * budget release until after dp_value_put publishes group garbage.
		 * The second SC read rejects even a complete 0->1->0 handoff during
		 * the backend snapshot; the 64-bit sequence cannot ABA in one read
		 * unless 2^63 releases complete during that bounded operation. */
		if (before & 1)
			continue;
		backend = dp_cleanup_pending(g.dp);
		CLEANUP_SNAPSHOT_HOOK();
		after = atomic_load_explicit(&shared.release_seq, memory_order_seq_cst);
		if (before == after && !(after & 1)) {
			*pending = backend;
			return true;
		}
	}
	return false;
}

enum cleanup_snapshot_result {
	CLEANUP_SNAPSHOT_STAT_ERROR = -1,
	CLEANUP_SNAPSHOT_UNSTABLE = 0,
	CLEANUP_SNAPSHOT_OK = 1,
};

/* At last resort, validate pending cleanup and physical backing in one bounded
 * app-release sequence window. dp_group_collect releases COPY capacity before
 * it drops garbage_pending under values_lock; observing zero there and then
 * STATing gives a happens-before edge to copy_stat's capacity load. */
static enum cleanup_snapshot_result cleanup_capacity_snapshot(unsigned int *pending,
								struct dp_stat *st, uint64_t *reply_work)
{
	for (unsigned int attempt = 0; attempt < MC_CLEANUP_SNAPSHOT_TRIES; attempt++) {
		uint64_t before = atomic_load_explicit(&shared.release_seq, memory_order_seq_cst);
		unsigned int backend;
		int stat_rc = 0;
		uint64_t after;

		if (before & 1)
			continue;
		backend = dp_cleanup_pending(g.dp);
		CLEANUP_SNAPSHOT_HOOK();
		stat_rc = dp_stat(g.dp, st);
		*reply_work = atomic_load_explicit(&shared.reply_work, memory_order_seq_cst);
		after = atomic_load_explicit(&shared.release_seq, memory_order_seq_cst);
		if (before != after || (after & 1))
			continue;
		*pending = backend;
		return stat_rc < 0 ? CLEANUP_SNAPSHOT_STAT_ERROR : CLEANUP_SNAPSHOT_OK;
	}
	return CLEANUP_SNAPSHOT_UNSTABLE;
}

static unsigned int cleanup_pending_display(void)
{
	unsigned int pending;

	return cleanup_pending(&pending) ? pending : UINT_MAX;
}

static enum rec_result cleanup_snapshot_wait(void)
{
	shared.st.pressure_wait_steps++;
	g.rec_tick = true;
	return REC_WAIT;
}

#ifdef OKVS_GROUP_NATIVE_TEST
static void native_recovery_decision(const char *branch, const struct mc_conn *c,
				     const struct dp_stat *st, unsigned int pending,
				     uint64_t replies)
{
	uint64_t live, reserved;

	if (!native_trace_budget)
		return;
	pthread_mutex_lock(&shared.budget_lock);
	live = shared.live_bytes;
	reserved = shared.pending_bytes;
	pthread_mutex_unlock(&shared.budget_lock);
	fprintf(stderr, "OKVS_GROUP_NATIVE recovery worker=%u branch=%s take=%p requested=%u used=%llu limit=%llu live=%llu reserved=%llu cleanup=%u reply_work=%llu\n",
		g.native_id, branch, c ? (void *)&c->rq_take : NULL, c ? c->data_len : 0,
		(unsigned long long)st->backing_bytes, (unsigned long long)shared.limits.capture,
		(unsigned long long)live, (unsigned long long)reserved, pending,
		(unsigned long long)replies);
}
static void native_recovery_early(const char *branch, unsigned int pending)
{
	struct dp_stat st = {};
	const struct mc_conn *c;

	if (!native_trace_budget)
		return;
	for (c = g.conns; c && !c->pressure_stalled; c = c->next) { }
	if (dp_stat(g.dp, &st) < 0)
		st.backing_bytes = UINT64_MAX; /* unavailable, not a measured byte count */
	native_recovery_decision(branch, c, &st, pending,
		atomic_load_explicit(&shared.reply_work, memory_order_seq_cst));
}
#define NATIVE_RECOVERY(branch, c, st, pending, replies) native_recovery_decision(branch, c, st, pending, replies)
#define NATIVE_RECOVERY_EARLY(branch, pending) native_recovery_early(branch, pending)
#else
#define NATIVE_RECOVERY(branch, c, st, pending, replies) ((void)0)
#define NATIVE_RECOVERY_EARLY(branch, pending) ((void)0)
#endif

/* The recovery is over: the next one starts from nothing. */
static void recovery_over(uint64_t epoch)
{
	pthread_mutex_lock(&shared.pressure_lock);
	if (shared.pressure_count || shared.pressure_epoch != epoch) {
		shared.recovery_active = true;
		g.rec_tick = true;
		pthread_mutex_unlock(&shared.pressure_lock);
		return;
	}
	shared.recovery_active = false;
	pthread_mutex_unlock(&shared.pressure_lock);
	shared.rec_best = 0;
	shared.rec_frees = 0;
	shared.rec_idle = 0;
	g.rec_tick = false;
}

/*
 * One bounded recovery step against the AUTHORITATIVE occupancy, not the index bytes: pinned leases can hold occupancy above the low
 * watermark while the index is empty or below it. Useful index victims are still evicted then (each entry evicted is charge that can
 * no longer be pinned by a future lease); the step evicts what the stalled connections need, or what brings the store down to its
 * low watermarks, and at most one --evict-batch. Physical backing is sampled once per turn, after queued FREEs complete. Recovery can
 * evict below the logical low watermark.
 *
 * It waits while FREEs are pending (the backing still holds the values okvs has dropped; a step now would evict for bytes that are
 * on their way back). The wait ends when the FREEs are done, or when MC_RETRIES steps in a row have seen no FREE complete: a FREE
 * that never does (a client that does not acknowledge a zero-copy send) does not stop the recovery for ever.
 * This is a global no-capacity-progress episode, not a per-value timer: replacing
 * one known pending item with another at the same count does not reset it.
 */
static enum rec_result pressure_recovery_step_owned(void)
{
	struct dp_stat st;
	uint64_t batch = 0, want = 0, needs = 0, biggest = 0, sampled_backing;
	unsigned int frees;
	uint64_t reply_work;
	bool evicted = false;
	bool blocked = false;
	bool pressure = false;
	bool dropped = false;
	struct mc_conn *c, *other;
	uint64_t epoch;

	pthread_mutex_lock(&shared.pressure_lock);
	epoch = shared.pressure_epoch;
	pthread_mutex_unlock(&shared.pressure_lock);

	/* Every answer REC_WAIT sets g.rec_tick: it is a wait on a count of steps, and the loop must give it the turns (MC_RECOVERY_TICK_NS). */
	g.rec_tick = false;
	if (!cleanup_pending(&frees)) {
		NATIVE_RECOVERY_EARLY("unstable-wait", UINT_MAX);
		return cleanup_snapshot_wait();
	}
	if (frees) {
		if (!shared.rec_frees || frees < shared.rec_frees) {	/* one fewer than before: the FREEs are completing */
			NATIVE_RECOVERY_EARLY("cleanup-progress-wait", frees);
			shared.rec_frees = frees;
			shared.rec_idle = 0;
			shared.st.pressure_wait_steps++;
			g.rec_tick = true;
			return REC_WAIT;
		}
		if (shared.rec_idle < MC_RETRIES) {
			NATIVE_RECOVERY_EARLY("cleanup-wait", frees);
			shared.rec_idle++;
			shared.st.pressure_wait_steps++;
			g.rec_tick = true;
			return REC_WAIT;
		}
	} else {
		shared.rec_frees = 0;
	}
	if (dp_stat(g.dp, &st) < 0) {
		/* A STAT that fails is waited out like the rest: a few steps, and then it is a step that made none. */
		shared.st.stat_errors++;
		if (shared.rec_idle >= MC_RETRIES)
			return REC_STUCK;
		shared.rec_idle++;
		g.rec_tick = true;
		return REC_WAIT;
	}
	RECOVERY_STAT_HOOK();
	charge_refresh(&st);
	if (!shared.rec_best || (st.backing_bytes ? st.backing_bytes : 1) < shared.rec_best) {
		dropped = shared.rec_best != 0;
		shared.rec_best = st.backing_bytes ? st.backing_bytes : 1;
	}
	for (c = g.conns; c; c = c->next) {
		uint64_t room;

		if (!c->pressure_stalled || c->closing)
			continue;
		pressure = true;
		room = stall_room(c);
		/* COPY can silently admit a parked take after a value release.
		 * OPAQUE needs room for its next capture page and the block with it, and a margin, not the whole body.
		 * Keep an admitted body alive while it waits for client input. */
		if (!room || (room <= shared.limits.capture && st.backing_bytes <= shared.limits.capture - room)) {
			pressure_set(c, false);
			if (c->take_held) {	/* there is room for the take it holds: stage it now */
				c->take_held = false;
				conn_progress(c);
			}
		} else {
			uint64_t short_by = st.backing_bytes + room - shared.limits.capture, need = dp_capture_need(c->dc);

			blocked = true;
			needs += need;
			if (short_by > want) {
				want = short_by;
				biggest = need;
			}
		}
	}
	/* Every stalled connection needs its own page and block under the limit; the margin is shared. The largest short_by has one
	 * connection's need in it: the others' come on top (review 5, N2: with the largest alone, 40 streams of 8 KiB each got in
	 * 8 at a time with a margin of 64 KiB, a round of FREEs for each). */
	want += needs - biggest;
	/* backing includes framing. Neither capture nor recovery borrows the
	 * protected reserve or compaction headroom. Physical pressure is not
	 * conditional on the logical low watermark (tiny objects retain pages). */
	/* Once current capture demand fits, recovery must not evict the newly
	 * admitted value just because its allocation itself lies above LO. */
	if ((pressure && !blocked) ||
	    (!blocked && st.backing_bytes <= shared.limits.low_watermark &&
	     current_occupancy() <= shared.opt.lo)) {
		recovery_over(epoch);
		return dropped ? REC_PROGRESS : REC_IDLE;
	}
	if (!blocked) {		/* nobody waits: down to the low watermarks, the kernel's backing and okvs's charge */
		if (st.backing_bytes > shared.limits.low_watermark)
			want = st.backing_bytes - shared.limits.low_watermark;
		if (current_occupancy() > shared.opt.lo && current_occupancy() - shared.opt.lo > want)
			want = current_occupancy() - shared.opt.lo;
	}
	while (batch < want && batch < shared.opt.evict_batch) {
		struct kv_entry *e;

		pthread_mutex_lock(&shared.index_lock);
		e = recovery_victim(blocked || st.backing_bytes > shared.limits.low_watermark);
		if (!e) {
			pthread_mutex_unlock(&shared.index_lock);
			break;
		}
		batch += entry_charge(e);
		evicted = true;
		kv_entry_release(e);
		pthread_mutex_unlock(&shared.index_lock);
	}
	if (evicted) {
		shared.rec_idle = 0;
		return REC_PROGRESS;
	}
	if (dropped)			/* nothing to evict, but a send or a FREE gave something back: what waits starts its wait over */
		shared.rec_idle = 0;
	sampled_backing = st.backing_bytes;
	/* Do not authorize the last resort from the earlier STAT. Validate pending
	 * cleanup and take fresh physical capacity in one bounded snapshot. A stable
	 * zero from dp_cleanup_pending() precedes the later COPY-capacity read: group
	 * collection releases capacity before publishing garbage_pending == 0. */
	{
		enum cleanup_snapshot_result snap = cleanup_capacity_snapshot(&frees, &st, &reply_work);

		if (snap == CLEANUP_SNAPSHOT_UNSTABLE)
			return cleanup_snapshot_wait();
		if (snap == CLEANUP_SNAPSHOT_STAT_ERROR) {
			shared.st.stat_errors++;
			if (shared.rec_idle >= MC_RETRIES)
				return REC_STUCK;
			shared.rec_idle++;
			shared.st.pressure_wait_steps++;
			g.rec_tick = true;
			return REC_WAIT;
		}
	}
	if (frees) {
		if (!shared.rec_frees || frees < shared.rec_frees)
			shared.rec_idle = 0;
		shared.rec_frees = frees;
		if (shared.rec_idle < MC_RETRIES) {
			NATIVE_RECOVERY("cleanup-wait", NULL, &st, frees, reply_work);
			shared.rec_idle++;
			shared.st.pressure_wait_steps++;
			g.rec_tick = true;
			return REC_WAIT;
		}
	}
	if (dp_backend(g.dp) == DP_BACKEND_COPY) {
		if (any_stalled_pressure_fits(st.backing_bytes))
			return REC_PROGRESS;
		if (st.backing_bytes < sampled_backing) {
			/* A completed physical release invalidated the earlier full-store
			 * sample. Re-evaluate on a timed turn; if it now fits, the normal
			 * pressure scan clears the stall before any close is considered. */
			shared.rec_idle = 0;
			shared.st.pressure_wait_steps++;
			g.rec_tick = true;
			return REC_WAIT;
		}
	}
	{
		struct mc_conn *clean = NULL, *doomed = NULL;
		bool external = reply_work != 0;

		/* A pressure-stalled assembly cannot release its own quota by waiting for more bytes. Only work that releases something
		 * can: a send in flight (its value is put when it completes), a stream closing, a set being given up (its prefix goes
		 * with its discard). An unrelated take in flight, or a value awaiting its trailer, releases nothing: a client that
		 * sent a `set` line and no data held the last resort back for every stalled set. */
		for (other = g.conns; other; other = other->next) {
			if (other->pending_sends || other->closing || other->store_failed) {
				external = true;
				break;
			}
		}
		for (c = g.conns; c; c = c->next) {
			if (!c->pressure_stalled || c->closing)
				continue;
			if (store_failable(c)) {
				if (!clean || c->data_len > clean->data_len)
					clean = c;
			} else if (!doomed || c->data_len > doomed->data_len) {
				doomed = c;
			}
		}
		/* ... and it is waited for, but not for ever: a send that a client does not read holds nothing back after MC_RETRIES
		 * steps in a row that saw the backing no lower. */
		if (external && shared.rec_idle < MC_RETRIES) {
			NATIVE_RECOVERY("external-wait", clean ? clean : doomed, &st, frees, reply_work);
			shared.rec_idle++;
			shared.st.pressure_wait_steps++;
			g.rec_tick = true;
			return REC_WAIT;
		}
		if (!clean && !doomed)
			return dropped ? REC_PROGRESS : REC_STUCK;
		/*
		 * The last resort, with nothing left to evict and nothing that can make room, and one connection at a time: what a
		 * failure frees may be what the others wait for. A set whose take is not in flight is given up, the largest block
		 * first (its prefix is what holds the most), and the connection goes on. A take in flight cannot be cancelled but by
		 * closing its stream, which frees what the stream holds.
		 */
		if (clean) {
			NATIVE_RECOVERY("fail-set", clean, &st, frees, reply_work);
			store_fail(clean);
		} else {
			NATIVE_RECOVERY("close", doomed, &st, frees, reply_work);
			shared.st.pressure_conns_closed++;
			close_conn(doomed);
		}
		shared.rec_idle = 0;		/* what that frees is waited for, as much as anything else is: the next one is not given up at once */
		return REC_PROGRESS;
	}
}

/* Ownership is a nonblocking election, not a mutex held across STAT or I/O. */
static enum rec_result pressure_recovery_step(void)
{
	bool expected = false;
	enum rec_result result;

	if (!atomic_compare_exchange_strong(&shared.recovery_running, &expected, true)) {
		g.recovery_runnable = false;
		g.rec_tick = true;
		return REC_WAIT;
	}
	result = pressure_recovery_step_owned();
	/* A victim alone is not runnable work: the step must have actually
	 * progressed. An idle/waiting result requires a bounded next turn. */
	g.recovery_runnable = result == REC_PROGRESS;
	if (result == REC_PROGRESS)
		atomic_fetch_add(&shared.recovery_progress, 1);
	atomic_store(&shared.recovery_running, false);
	return result;
}

/*
 * A pressure signal from c: its take failed -ENOBUFS, or the collector reported a stall (the kernel's pressure event). The
 * store is at the capture limit: arm the recovery and take its first step.
 */
static enum rec_result pressure_signal(struct mc_conn *c)
{
	pressure_set(c, true);
	return pressure_recovery_step();
}

/*
 * An inspect or a discard failed -ENOBUFS on the named backend. It needed a record of the store's (an inspect's snapshot of the
 * extents it spans, a discard's split of one), and the store was above hard_limit - reply_reserve, which capture never reaches: not
 * an error of the connection, and the connection is not stalled by capture. A recovery step makes room, and the request is staged
 * again (service_conns retries a blocked connection), but not while FREEs are on their way: they are what makes the room.
 *
 * The connection is never closed for it. After MC_RETRIES steps in a row that made no progress (nothing to evict, no FREE pending,
 * no send on its way) the request waits for an event, as it does for FREEs, and is staged again when one comes; a request staged
 * again at once fails again in the same turn, so the quick retries are bounded and the wait is not a spin. It used to close the
 * connection at the 65th refusal, a live client that had done nothing wrong; and 64 loop turns passed while a FREE waited for the
 * acknowledgment of a send, and a GET client whose window met a full headroom (compaction's copies, vectors, split records,
 * framing) was closed. The kernel with the work of the store-limits design (K1, ddb917564) charges an inspect's copies and a
 * discard's split without the limit and never refuses them for room; the older kernels do, and for them this is the answer.
 */
static void retry_after_recovery(struct mc_conn *c, _Atomic uint64_t *count)
{
	enum rec_result r;
	unsigned int pending;
	bool cleanup_known;

	recovery_retry_set(c, true);
	r = pressure_recovery_step();
	if (r == REC_PROGRESS) {
		c->retries = 0;
	} else if (r != REC_WAIT && c->retries <= MC_RETRIES) {		/* it ran, and nothing was made: REC_STUCK, or a store that is not short (REC_IDLE) */
		if (++c->retries == MC_RETRIES + 1)
			shared.st.pressure_retry_waits++;
	}
	(*count)++;
	c->blocked = true;
	cleanup_known = cleanup_pending(&pending);
	c->retry_wait = r == REC_WAIT || !cleanup_known || pending != 0 || c->retries > MC_RETRIES;
	c->retry_wake = g.wake;
}

/* Proactive: keep the held bytes under the high watermark after publishes. */
static void watermark_evict(void)
{
	/* Admission permits one item above HI within the hard budget. Do not
	 * immediately evict that item on publication. */
	if (index_items() == 1 && index_charge() <= shared.limits.capture)
		return;
	if (index_charge() > shared.opt.hi)
		evict_bytes_down(shared.opt.lo);
}

/*
 * Bounded admission, immediately before the take is staged:
 *
 *   - bytes: occupancy (live values incl. leases + staged reservations)
 *     plus this data block must fit the high watermark after one bounded
 *     eviction pass;
 *   - if it still does not fit: a block not larger than the high
 *     watermark WAITS (its demand is queued, nothing is staged, nothing
 *     reserved - released capacity re-admits it); a block larger than the
 *     high watermark is admitted only when the total stays inside the hard
 *     budget (--mem), so at most one such oversized item at a time, and is
 *     rejected (-E2BIG) otherwise.
 *
 * There is no other bound: a store is limited by its memory, and by nothing it counts (the kernel has no count of objects,
 * streams or extents to run out of). A block that waits waits for a release, and not for ever: MC_ADMIT_PATIENCE_NS without one
 * ends the wait, -ETIMEDOUT, and the set is failed.
 *
 * Returns 0 when the take is staged, 1 when the block waits, -EBUSY when
 * the ring is full (retry after reap), -E2BIG when rejected, -ETIMEDOUT when the wait is over.
 */
static int try_admit_take(struct mc_conn *c)
{
	uint64_t need = take_charge(c->data_len);
	int rc;

	if (current_occupancy() + need > shared.opt.hi) {
		/* One bounded batch per turn. Waiting demand keeps local turns
		 * runnable while victims remain, without requiring another CQE. */
		evict_for_room(need);
		if (current_occupancy() + need > shared.opt.hi) {
			if (need <= shared.opt.hi) {
				uint64_t used;

				if (admission_impossible(need))
					return -E2BIG;
				wait_for(c);
				used = current_occupancy();
				if (wait_over(c, used > shared.opt.hi - need ? used - (shared.opt.hi - need) : 0)) {
					unwait(c);
					return -ETIMEDOUT;
				}
				return 1;	/* queued demand, not staged */
			}
			if (current_occupancy() + need > shared.limits.capture)
				return -E2BIG;	/* reject the oversized block: the kernel cannot hold it with what is held */
		}
	}
	/* Reserve before issuing: concurrent workers must not all observe the
	 * same remaining capacity. No ring operation runs under budget_lock. */
	if (!reserve_if_fits(c, need, need <= shared.opt.hi ? shared.opt.hi : shared.limits.capture)) {
		if (need > shared.opt.hi)
			return -E2BIG;
		wait_for(c);
		return 1;
	}
	unwait(c);
	rc = dp_take(c->dc, c->line_end, c->data_len, (uintptr_t)&c->rq_take);
	if (rc == 0) {
		c->take_armed = true;
		c->blocked = false;
		#ifdef OKVS_GROUP_NATIVE_TEST
		if (native_trace_budget) {
			fprintf(stderr, "OKVS_GROUP_NATIVE take_staged worker=%u bytes=%u\n", g.native_id, c->data_len);
			fflush(stderr);
		}
		#endif
	} else {
		take_reservation_rollback(c);
	}
	return rc;
}

/* Reject a data block: skip it whole and answer SERVER_ERROR large. */
static void reject_take(struct mc_conn *c)
{
	uint32_t rem = c->data_len + 2;

	unwait(c);
	decide_skip(c, c->off, rem, true);
	c->off += rem;
	c->defer_reply = DR_LARGE;
	c->state = MC_ST_SKIPDATA;
	window_reset(c, c->off);
}

/* ---- replies ---- */

/*
 * A command's reply is queued, in command order, and sent when the pass that
 * made it is over (conn_progress). Generated bytes go to the arena, which is
 * reused once every queued reply is staged: dp_send copies what it is given.
 */
static void *arena_room(struct mc_conn *c, size_t n)
{
	if (c->arena_len + n > c->arena_cap) {
		size_t cap = c->arena_cap ? c->arena_cap : 1024;

		while (cap < c->arena_len + n)
			cap *= 2;
		c->arena = xrealloc(c->arena, cap);
		c->arena_cap = (uint32_t)cap;
	}
	return c->arena + c->arena_len;
}

static struct mc_rep *rep_new(struct mc_conn *c)
{
	if (c->nreps == c->reps_cap) {
		c->reps_cap = c->reps_cap ? c->reps_cap * 2 : 16;
		c->reps = xrealloc(c->reps, c->reps_cap * sizeof(*c->reps));
	}
	return &c->reps[c->nreps++];
}

static void reply_bytes(struct mc_conn *c, const void *p, size_t n)
{
	struct mc_rep *r;

	memcpy(arena_room(c, n), p, n);
	r = rep_new(c);
	*r = (struct mc_rep) { .off = c->arena_len, .len = (uint32_t)n };
	c->arena_len += (uint32_t)n;
}

static void reply_text(struct mc_conn *c, const char *s)
{
	reply_bytes(c, s, strlen(s));
}

/* A get hit: the "VALUE" header and a reference to the value that follows it.
 * False (and nothing queued) if the header does not fit. */
static bool reply_hit(struct mc_conn *c, const struct mc_key *k, uint32_t flags,
		      struct dp_value *v, uint64_t bytes, bool with_cas, uint64_t cas)
{
	char *d = arena_room(c, MC_HIT_HDR_MAX);
	int n = mc_fmt_value_header(d, MC_HIT_HDR_MAX, k->p, k->len, flags, bytes,
				    with_cas, cas);
	struct mc_rep *r;

	if (n <= 0)
		return false;
	dp_value_get(v);
	version_own(v);
	r = rep_new(c);
	*r = (struct mc_rep) { .v = v, .off = c->arena_len, .len = (uint32_t)n };
	c->arena_len += (uint32_t)n;
	return true;
}

/*
 * What the kernel charges for a frame of n bytes: the allocator's size class (kmalloc_size_roundup). This is the next power of two from
 * 8, which is that class or, between 64 and 96 and between 128 and 192 where the allocator has the classes 96 and 192, a third more:
 * an upper bound, as a count of what is in flight must be. (Above 8 KiB the class is whole pages of a power of two, and this is that.)
 */
static uint64_t frame_class(uint64_t n)
{
	uint64_t c = 8;

	while (c < n)
		c <<= 1;
	return c;
}

/* The class of the frame that dp_send makes of f: its prefix and suffix, and a value in userspace memory, which libdp copies into it. */
static uint64_t frame_of(const struct dp_frame *f)
{
	uint64_t n = (uint64_t)f->prefix_len + f->suffix_len;

	if (f->value && dp_value_buf(f->value))
		n += f->len;
	return n ? frame_class(n) : 0;
}

/* The largest frame okvs stages: a `stats` reply, or the hit of the largest --small value with the longest key. */
static uint64_t frame_max(uint64_t small)
{
	uint64_t hit = frame_class(MC_HIT_HDR_MAX + small + sizeof("\r\nEND\r\n") - 1), st = frame_class(MC_STATS_REPLY_MAX);

	return hit > st ? hit : st;
}

/*
 * Whether a frame of class cls may be staged: the frames in flight stay within the reply reserve (the comment at MC_REPLY_RESERVE).
 * A frame alone always goes, so that a connection is never left waiting for room that nothing is going to give back; the reserve is
 * at least frame_max, and the kernel then charges it. The copy backend has no frames to charge; a limit of 0 is a library that did
 * not say (the tests' fakes).
 */
static bool frame_admit(uint64_t cls)
{
	bool allowed;

	pthread_mutex_lock(&shared.budget_lock);
	allowed = dp_backend(g.dp) != DP_BACKEND_OPAQUE || !shared.limits.reply_reserve || !shared.frame_inflight ||
		  (cls <= shared.limits.reply_reserve && shared.frame_inflight <= shared.limits.reply_reserve - cls);
	if (allowed)
		shared.frame_inflight += cls;
	pthread_mutex_unlock(&shared.budget_lock);
	if (!allowed)
		shared.st.frame_waits++;
	return allowed;
}

static void frame_release(uint64_t cls)
{
	pthread_mutex_lock(&shared.budget_lock);
	assert(shared.frame_inflight >= cls);
	shared.frame_inflight -= cls;
	pthread_mutex_unlock(&shared.budget_lock);
}

static int send_generated(struct mc_conn *c, const void *buf, size_t len, bool more)
{
	struct mc_sendreq *r;
	struct dp_frame f;
	uint64_t cls;
	int rc;

	memset(&f, 0, sizeof(f));
	f.prefix = buf;
	f.prefix_len = (uint32_t)len;
	f.more = more;
	cls = frame_of(&f);
	if (!frame_admit(cls))
		return -EBUSY;
	r = sendreq_alloc();
	rc = dp_send(c->dc, &f, (uintptr_t)r);
	if (rc < 0) {
		frame_release(cls);
		sendreq_free(r);
		return rc;
	}
	r->hdr.c = c;
	r->v = NULL;
	r->frame = (uint32_t)cls;
	c->pending_sends++;
	shared.st.frames_more += more;
	return 0;
}

static int send_hit(struct mc_conn *c, const struct mc_rep *h, bool more)
{
	struct mc_sendreq *r;
	struct dp_frame f;
	uint64_t cls;
	int rc;

	memset(&f, 0, sizeof(f));
	f.prefix = c->arena + h->off;
	f.prefix_len = h->len;
	f.value = h->v;
	f.off = 0;
	f.len = (uint32_t)dp_value_len(h->v);
	f.suffix = h->end ? "\r\nEND\r\n" : "\r\n";
	f.suffix_len = h->end ? (uint32_t)sizeof("\r\nEND\r\n") - 1
			      : (uint32_t)sizeof("\r\n") - 1;
	f.more = more;
	cls = frame_of(&f);
	if (!frame_admit(cls))
		return -EBUSY;
	r = sendreq_alloc();
	rc = dp_send(c->dc, &f, (uintptr_t)r);
	if (rc < 0) {
		/* Not staged: the queue keeps its reference. */
		frame_release(cls);
		sendreq_free(r);
		return rc;
	}
	r->hdr.c = c;
	r->v = h->v;		/* the send's own reference */
	r->frame = (uint32_t)cls;
	c->pending_sends++;
	shared.st.frames_more += more;
	return 0;
}

/*
 * Stage every queued reply, in order. All but the last carry `more` (MSG_MORE):
 * the bytes wait in TCP for the send that closes the batch instead of going out
 * as a segment each, and the last send, which has no more, pushes them all. A
 * flush that stops on -EBUSY leaves the rest queued, and the retry ends the
 * batch; the connection's close pushes what is held, too. Returns 0 when none
 * remain (the queue and the arena start over), -EBUSY when the ring is full
 * (retry after reap) or another -errno on a failed frame.
 */
static int flush_replies(struct mc_conn *c)
{
	while (c->rep_i < c->nreps) {
		const struct mc_rep *r = &c->reps[c->rep_i];
		bool more = c->rep_i + 1 < c->nreps;
		#ifdef OKVS_GROUP_NATIVE_TEST
		if (r->v && native_hold_path && (int)g.native_id == native_hold_worker &&
		    access(native_hold_path, F_OK) != 0) {
			g.native_hold_pending = true;
			if (!c->native_hold_announced) {
				fprintf(stderr, "OKVS_GROUP_NATIVE held_reply worker=%u\n", g.native_id);
				fflush(stderr);
				c->native_hold_announced = true;
			}
			return -EBUSY;
		}
		#endif
		int rc = r->v ? send_hit(c, r, more) :
			 send_generated(c, c->arena + r->off, r->len, more);

		if (rc)
			return rc;
		c->rep_i++;
	}
	c->nreps = c->rep_i = 0;
	c->arena_len = 0;
	return 0;
}

/* noreply suppresses the success and NOT_* replies, never the errors. */
static void reply_status(struct mc_conn *c, bool noreply, const char *s)
{
	if (!noreply)
		reply_text(c, s);
}

static void reply_then_close(struct mc_conn *c, const char *s)
{
	int rc;

	reply_text(c, s);
	c->close_after_send = true;
	rc = flush_replies(c);
	if (rc == -EBUSY)
		c->blocked = true;
	else if (rc < 0 || c->pending_sends == 0)
		close_conn(c);
}

/* ---- staging the stream decisions ---- */

/* Ask for the stream bytes after the window's last, appended to it. The window
 * is moved down first, so the bytes already parsed never take its room. */
static int arm_win_inspect(struct mc_conn *c)
{
	uint32_t room, cap;
	int rc;

	if (!c->win)
		c->win = xmalloc(win_cap());
	if (c->win_pos) {
		memmove(c->win, c->win + c->win_pos, c->win_len - c->win_pos);
		c->win_off += c->win_pos;
		c->win_len -= c->win_pos;
		c->win_pos = 0;
	}
	room = win_cap() - c->win_len;
	cap = c->icap && c->icap < room ? c->icap : room;
	rc = dp_inspect(c->dc, c->win_off + c->win_len, c->win + c->win_len, cap,
			(uintptr_t)&c->rq_inspect);
	if (rc == 0) {
		c->insp_armed = true;
		c->blocked = false;
	}
	return rc;
}

/* The window starts over at stream offset off: nothing is held. */
static void window_reset(struct mc_conn *c, uint64_t off)
{
	c->win_len = c->win_pos = 0;
	c->win_off = off;
}

static int arm_skip_now(struct mc_conn *c, uint64_t off, uint32_t len, bool defer)
{
	int rc = dp_skip(c->dc, off, len, (uintptr_t)&c->rq_skip);

	if (rc == 0) {
		struct mc_skip *e = &c->sk[(c->sk_head + c->sk_n++) % MC_SKIPS_OUT];

		e->off = off;
		e->len = len;
		e->defer = defer;
		c->skip_armed = true;
		c->sk_defer |= defer;
		c->blocked = false;
	}
	return rc;
}

/* Whether a skip can be issued now, with the ones in flight. */
static bool skip_can_go(const struct mc_conn *c, bool defer)
{
	if (c->sk_defer || c->sk_n == MC_SKIPS_OUT)
		return false;
	return !defer || c->sk_n == 0;
}

/*
 * Consume [off, off+len): at once if it can go, else queued behind what must
 * come first. Skips that follow one another and are queued are one entry, so
 * a client faster than the completions cannot overflow the queue; nothing
 * follows a deferred skip until it completes, so two entries are enough.
 */
static void arm_skip(struct mc_conn *c, uint64_t off, uint32_t len, bool defer)
{
	int rc;

	if (c->skipq_n || !skip_can_go(c, defer)) {
		struct mc_skip *last = &c->skipq[c->skipq_n ? c->skipq_n - 1 : 0];

		if (c->skipq_n && !last->defer && !defer && last->off + last->len == off) {
			last->len += len;
			return;
		}
		if (c->skipq_n < 2) {
			c->skipq[c->skipq_n].off = off;
			c->skipq[c->skipq_n].len = len;
			c->skipq[c->skipq_n].defer = defer;
			c->skipq_n++;
			return;
		}
		close_conn(c);	/* unreachable: see the state machine */
		return;
	}
	rc = arm_skip_now(c, off, len, defer);
	if (rc == -EBUSY) {
		c->skipq[0].off = off;
		c->skipq[0].len = len;
		c->skipq[0].defer = defer;
		c->skipq_n = 1;
		c->blocked = true;
	} else if (rc < 0) {
		close_conn(c);
	}
}

/* Issue the queued skips that can go. */
static void arm_queued_skip(struct mc_conn *c)
{
	while (c->skipq_n && skip_can_go(c, c->skipq[0].defer)) {
		int rc = arm_skip_now(c, c->skipq[0].off, c->skipq[0].len, c->skipq[0].defer);

		if (rc == -EBUSY) {
			c->blocked = true;
			return;
		}
		if (rc < 0) {
			close_conn(c);
			return;
		}
		c->skipq_n--;
		c->skipq[0] = c->skipq[1];
	}
}

/* ---- the connection state machine ---- */

/* Decide [off, off + len) as skipped: every byte below its end is decided. */
static void decide_skip(struct mc_conn *c, uint64_t off, uint32_t len, bool defer)
{
	arm_skip(c, off, len, defer);
	c->dec_off = off + len;
}

/* Skip the bytes parsed since the last decision, all of them in one request. */
static void commit_skip(struct mc_conn *c)
{
	if (c->off > c->dec_off)
		decide_skip(c, c->dec_off, (uint32_t)(c->off - c->dec_off), false);
}

static bool parse_window(struct mc_conn *c);
static bool finish_store(struct mc_conn *c);

/*
 * Whether the inspect after a block may be asked for while the take is in
 * flight. A block that is refused after the take was staged is answered by
 * skipping it, and that skip covers the inspect's first byte, which no backend
 * allows, and the window is reset under the inspect besides (the bytes it
 * brings would land after the old window, and the first byte of what follows
 * the block is skipped). Two refusals: the library's, for the block's size
 * (-EMSGSIZE: above the capture allowance or the object bound), and admission's
 * (-E2BIG, when the take is retried after -ENOBUFS and the block, above the high
 * watermark, no longer fits the budget: a block at or below the watermark waits
 * instead). So the inspect goes with the take only for a block that cannot be
 * refused later.
 */
static bool prestage_ok(const struct mc_conn *c)
{
	return c->data_len <= shared.limits.capture && c->data_len <= shared.max_obj && take_charge_worst(c->data_len) <= shared.opt.hi;
}

static void conn_progress(struct mc_conn *c)
{
	int rc = 0;

	if (c->closing)
		return;

	for (;;) {
		rc = flush_replies(c);
		if (rc == -EBUSY) {
			c->blocked = true;
			return;
		}
		if (rc < 0) {
			close_conn(c);
			return;
		}
		if (c->close_after_send) {
			/* The reply is staged; close once it has been sent. */
			if (c->nreps == 0 && c->pending_sends == 0)
				close_conn(c);
			return;
		}
		arm_queued_skip(c);
		/*
		 * While a skip is in flight (or queued) the connection does nothing; the skip's completion goes on. Staging the
		 * next inspect, and a take, with the skip (402d3c43) saved a round trip through the ring per command on the named
		 * backend and cost the copy backend 9% on loopback get at depth 1 (a receive armed in the turn the reply is sent
		 * finds no request waiting and takes the poll path), and on the testbed, at depth 1 on both backends, neither order
		 * won by more than the spread (skip-order sweep, three repetitions per cell): the overlap is gone.
		 */
		if (c->skip_armed || c->skipq_n)
			return;

		if (c->state == MC_ST_LINE) {
			if (!parse_window(c))
				break;
		} else if (c->state == MC_ST_TRAILER) {
			if (!finish_store(c))
				break;
		} else {
			break;
		}
		if (c->closing)
			return;
	}

	switch (c->state) {
	case MC_ST_LINE:
		/* The inspect goes after the skips (one that is still queued must
		 * be issued first): libdp's copy backend gives the receive that
		 * waits beyond the window the buffer's tail, and a skip that frees
		 * the whole buffer after that would move the tail under it. */
		if (!c->insp_armed && !c->skipq_n)
			rc = arm_win_inspect(c);
		break;
	case MC_ST_DATA:
		if (c->skipq_n)
			break;		/* a skip goes before the take, and the inspect after it */
		if (c->take_held)
			break;		/* refused while the recovery waits: a recovery step lets it go, or fails the set (on_take) */
		if (!c->take_armed) {
			/* Not armed: (re-)try admission. Waiting demand re-evaluates
			 * the occupancy here; try_admit_take is idempotent. */
			rc = try_admit_take(c);
			if (rc == 1) {
				rc = 0;		/* queued demand; a release re-admits */
				break;
			}
			if (rc == -E2BIG) {
				reject_take(c);
				rc = 0;		/* answered: not an error from here on */
				break;
			}
			if (rc == -ETIMEDOUT) {
				shared.st.admission_giveups++;
				store_fail(c);	/* no progress for MC_ADMIT_PATIENCE_NS: the set is failed, SERVER_ERROR, the connection goes on */
				rc = 0;
				break;
			}
			if (rc)
				break;
		}
		/* The take is staged. Ask for the bytes after the block now, so
		 * that the trailer, and the commands behind it, are here when
		 * the take completes. */
		if (!c->insp_armed && c->win_len - c->win_pos < 2 && prestage_ok(c))
			rc = arm_win_inspect(c);
		break;
	case MC_ST_TRAILER:
		/* The block is taken (or empty); the trailer is not all here. */
		if (!c->insp_armed && !c->skipq_n)
			rc = arm_win_inspect(c);
		break;
	case MC_ST_SKIPDATA:
		break;
	}

	if (rc == -EBUSY)
		c->blocked = true;
	else if (rc < 0)
		close_conn(c);
}

/*
 * Closing is two things: requested (closing) and admitted (close_admitted,
 * after dp_conn_close() staged its STREAM_CLOSE). -EBUSY leaves it
 * requested but not admitted; service_conns() retries after reap. Never a
 * silent loss: the terminal event follows only the admitted close.
 */
static void close_conn(struct mc_conn *c)
{
	recovery_retry_set(c, false);
	if (c->close_admitted)
		return;
	c->closing = true;
	{
		int rc = dp_conn_close(c->dc);
#ifdef OKVS_GROUP_NATIVE_TEST
		if (native_trace_budget) {
			fprintf(stderr, "OKVS_GROUP_NATIVE close_attempt worker=%u state=%u off=%llu line_end=%llu data_len=%u window=%u/%u take=%u inspect=%u skips=%u sends=%u rc=%d\n",
				g.native_id, (unsigned)c->state, (unsigned long long)c->off,
				(unsigned long long)c->line_end, c->data_len, c->win_pos,
				c->win_len, c->take_armed, c->insp_armed, c->sk_n,
				c->pending_sends, rc);
			fflush(stderr);
		}
#endif
		if (rc == 0)
			c->close_admitted = true;
	}
}

/* The line is run (or the command is skipped as a whole): move the parser past it. */
static void consume_line(struct mc_conn *c, uint32_t linebytes)
{
	c->win_pos += linebytes;
	c->off = c->line_end;
	c->icap = 0;
}

/*
 * A command whose data block is skipped, not kept (oversized, or append and
 * prepend): the line, the block and its trailer go in one skip, together with
 * the commands parsed before them. The reply comes when the skip is done.
 */
static void skip_block(struct mc_conn *c, uint32_t linebytes, uint8_t reply)
{
	uint64_t end = c->off + linebytes + (uint64_t)c->cmd.bytes + 2;

	decide_skip(c, c->dec_off, (uint32_t)(end - c->dec_off), true);
	c->off = end;
	c->defer_reply = reply;
	c->state = MC_ST_SKIPDATA;
	window_reset(c, end);
}

/*
 * A storage command whose block is taken: the commands before it and its line
 * are skipped, the key is kept for the publish, and the connection goes to
 * wait for the block. The window moves to the end of the block: what it holds
 * past the block (the trailer, the commands after it) stays, and what it
 * holds of the block, copied by an inspect for nothing, goes.
 */
static void start_store(struct mc_conn *c, uint32_t linebytes)
{
	struct mc_cmdline *m = &c->cmd;

	consume_line(c, linebytes);
	commit_skip(c);
	memcpy(c->key, m->keys[0].p, m->keys[0].len);
	m->keys[0].p = c->key;
	c->data_len = m->bytes;
	c->value = NULL;
	c->take_retries = 0;
	c->icap = m->bytes > MC_LINE_MAX ? MC_LINE_MAX : 0;
	if (c->win_len - c->win_pos >= m->bytes)
		c->win_pos += m->bytes;
	else
		window_reset(c, c->line_end + m->bytes);
	/* An empty block needs no take: an empty dp_value is made from a buffer
	 * at publish time, and the trailer check still applies. */
	c->state = m->bytes ? MC_ST_DATA : MC_ST_TRAILER;
}

/*
 * The block is taken (or empty) and the window is at its end: check the
 * trailer and publish. False if the trailer is not all in the window yet.
 */
static bool finish_store(struct mc_conn *c)
{
	uint32_t un = c->win_len - c->win_pos;
	const uint8_t *t = c->win + c->win_pos;

	if ((un >= 1 && t[0] != '\r') || (un >= 2 && t[1] != '\n')) {
		if (c->value) {
			value_put(c->value);
			c->value = NULL;
		}
		c->store_failed = false;
		/* the stream position is ambiguous */
		reply_then_close(c, MC_R_CLIENT_ERROR_CHUNK);
		return true;
	}
	if (un < 2)
		return false;
	/* the trailer belongs to the command; its skip comes with the next one's */
	c->win_pos += 2;
	c->off = c->line_end + c->data_len + 2;
	c->state = MC_ST_LINE;
	if (c->store_failed) {		/* the block was dropped: nothing is published */
		c->store_failed = false;
		reply_text(c, MC_R_SERVER_ERROR_STORING);
		return true;
	}
	publish_value(c);
	return true;
}

/*
 * A small value (--small T): kept by copy in okvs's own memory, so it is not
 * taken and holds no kernel object. The line, the block and the trailer are in
 * the window or the command waits for them: false, consuming and counting
 * nothing, and the caller asks for more bytes and parses the line again when
 * they come. One skip, with the rest of the pass's, consumes the three.
 */
static bool store_small(struct mc_conn *c, uint32_t linebytes)
{
	struct mc_cmdline *m = &c->cmd;
	uint32_t un = c->win_len - c->win_pos;
	uint32_t need = linebytes + m->bytes + 2;
	const uint8_t *blk = c->win + c->win_pos + linebytes;
	struct dp_value *v;
	void *buf;

	/* a first trailer byte that is wrong is wrong whatever follows it */
	if (un > linebytes + m->bytes && blk[m->bytes] != '\r')
		goto bad;
	if (un < need) {
		c->icap = 0;		/* the room for the rest, not a line's worth */
		return false;
	}
	if (blk[m->bytes + 1] != '\n')
		goto bad;
	shared.st.cmd_set++;
	buf = malloc(m->bytes);
	if (buf) {
		memcpy(buf, blk, m->bytes);
		v = copy_value_create(c, buf, m->bytes);	/* owns buf on success */
		if (!v)
			free(buf);
	} else {
		v = NULL;
	}
	if (!v) {
		reply_then_close(c, MC_R_SERVER_ERROR_MEMORY);
		return true;
	}
	memcpy(c->key, m->keys[0].p, m->keys[0].len);
	c->value = v;
	shared.st.small_sets++;
	shared.st.small_bytes += m->bytes;
	c->win_pos += need;
	c->off = c->line_end + m->bytes + 2;
	c->icap = 0;
	publish_value(c);
	return true;
bad:
	shared.st.cmd_set++;
	reply_then_close(c, MC_R_CLIENT_ERROR_CHUNK);	/* the stream position is ambiguous */
	return true;
}

/*
 * The command is parsed (c->cmd); linebytes is its line with the terminator,
 * line_end the stream offset just past it. False if the command is not all in
 * the window yet (a small value's block); nothing has been done.
 */
static bool handle_parsed(struct mc_conn *c, uint32_t linebytes)
{
	struct mc_cmdline *m = &c->cmd;
	const char *key;
	uint16_t klen;

	if (m->error != MC_OK) {
		reply_text(c, m->error == MC_E_UNKNOWN ? MC_R_ERROR :
			   MC_R_CLIENT_ERROR_FORMAT);
		goto consume;
	}

	key = m->keys[0].p;
	klen = m->keys[0].len;

	switch (m->cmd) {
	case MC_GET:
	case MC_GETS: {
		bool with_cas = m->cmd == MC_GETS;
		uint32_t nhits = 0;
		int i;
		int64_t now = now_sec();

		shared.st.cmd_get++;
		for (i = 0; i < m->nkeys; i++) {
			struct kv_snapshot s;
			bool found;

			pthread_mutex_lock(&shared.index_lock);
			found = kv_lookup_snapshot(shared.idx, m->keys[i].p, m->keys[i].len, now, &s);
			if (found) {
				version_own(s.value);
				/* Publish before the index lock permits a foreign delete. */
				atomic_fetch_add_explicit(&shared.reply_work, 1, memory_order_seq_cst);
			}
			pthread_mutex_unlock(&shared.index_lock);
			if (found) {
				if (reply_hit(c, &m->keys[i], s.flags, s.value, s.bytes,
						      with_cas, s.cas)) {
					nhits++;
					value_put(s.value); /* reply retains the visible lease */
				} else {
					reply_value_put(s.value);
				}
			}
		}
		shared.st.get_hits += nhits;
		shared.st.get_misses += m->nkeys - nhits;
		if (nhits)
			c->reps[c->nreps - 1].end = true;
		else
			reply_text(c, MC_R_END);
		goto consume;
	}
	case MC_SET:
	case MC_ADD:
	case MC_REPLACE:
	case MC_CAS:
		if ((uint64_t)m->bytes > shared.opt.max_item) {
			shared.st.cmd_set++;
			skip_block(c, linebytes, DR_LARGE);
		} else if (shared.opt.small && m->bytes && m->bytes <= shared.opt.small) {
			return store_small(c, linebytes);
		} else {
			shared.st.cmd_set++;
			start_store(c, linebytes);
		}
		return true;
	case MC_APPEND:
	case MC_PREPEND:
		shared.st.cmd_set++;
		skip_block(c, linebytes, DR_UNSUPPORTED);
		return true;
	case MC_INCR:
	case MC_DECR:
		/* No data block: nothing to skip beyond the line. */
		reply_text(c, MC_R_SERVER_ERROR_UNSUPPORTED);
		goto consume;
	case MC_DELETE: {
		int rc;

		shared.st.cmd_delete++;
		/* Expired keys are NOT_FOUND: the lookup removes them. */
		pthread_mutex_lock(&shared.index_lock);
		rc = kv_delete_at(shared.idx, key, klen, now_sec());
		pthread_mutex_unlock(&shared.index_lock);
		reply_status(c, m->noreply, rc == 0 ? MC_R_DELETED : MC_R_NOT_FOUND);
		goto consume;
	}
	case MC_TOUCH: {
		int64_t ea = mc_exptime_abs(m->exptime, now_sec());
		int rc;

		pthread_mutex_lock(&shared.index_lock);
		rc = kv_touch(shared.idx, key, klen, ea, now_sec());
		pthread_mutex_unlock(&shared.index_lock);

		reply_status(c, m->noreply, rc == 0 ? MC_R_TOUCHED : MC_R_NOT_FOUND);
		goto consume;
	}
	case MC_FLUSH_ALL:
		if (m->delay != 0)
			shared.st.flush_delay_noted++;
		pthread_mutex_lock(&shared.index_lock);
		kv_flush(shared.idx);
		pthread_mutex_unlock(&shared.index_lock);
		reply_status(c, m->noreply, MC_R_OK);
		goto consume;
	case MC_VERSION:
		reply_text(c, "VERSION okvs-0.1\r\n");
		goto consume;
	case MC_VERBOSITY:
		/* Level accepted and ignored. */
		reply_status(c, m->noreply, MC_R_OK);
		goto consume;
	case MC_STATS:
		build_stats_reply(c);
		goto consume;
	case MC_QUIT:
		/* The replies before it are sent, then the connection closes. */
		c->close_after_send = true;
		goto consume;
	default:
		reply_text(c, MC_R_ERROR);
		goto consume;
	}

consume:
	/* The line is consumed; its skip waits for the end of the pass. */
	consume_line(c, linebytes);
	return true;
}

/*
 * Run the complete command lines the window holds, one after another, until
 * it holds no complete line, a command needs the stream (a data block to take
 * or skip), the connection is closing, or enough replies are waiting to be
 * sent. The bytes of the lines run are skipped together at the end. Returns
 * true if it consumed anything or changed the connection's state, so that
 * conn_progress sends the replies and goes on.
 */
static bool parse_window(struct mc_conn *c)
{
	bool progress = false;

	while (c->state == MC_ST_LINE && !c->closing && !c->close_after_send) {
		uint32_t un = c->win_len - c->win_pos;
		uint32_t scan = un < MC_LINE_MAX ? un : MC_LINE_MAX;
		const char *line = (const char *)c->win + c->win_pos;
		const char *nl = scan ? memchr(line, '\n', scan) : NULL;
		uint32_t i, linelen;

		if (!nl) {
			if (un >= MC_LINE_MAX) {	/* no terminator in 2 KiB */
				reply_then_close(c, MC_R_CLIENT_ERROR_FORMAT);
				progress = true;
			}
			break;
		}
		i = (uint32_t)(nl - line);
		linelen = i;
		if (linelen > 0 && line[linelen - 1] == '\r')
			linelen--;
		c->line_end = c->off + i + 1;
		mc_parse_line(line, linelen, &c->cmd);	/* on error c->cmd.error is set */
		if (!handle_parsed(c, i + 1))
			break;		/* a small value's block is not all here: ask for more */
		progress = true;
		if (c->nreps - c->rep_i >= MC_PASS_REPS)
			break;
	}
	if (c->state == MC_ST_LINE && !c->closing)
		commit_skip(c);
	return progress;
}

static void publish_value(struct mc_conn *c)
{
	struct mc_cmdline *m = &c->cmd;
	const char *key = c->key;
	uint16_t klen = m->keys[0].len;
	int64_t now = now_sec();
	int64_t ea = mc_exptime_abs(m->exptime, now);
	uint64_t cas_out = 0;
	const char *r;
	int rc;

	if (!c->value) {	/* zero-length data block */
		void *b = malloc(1);

		c->value = b ? copy_value_create(c, b, 0) : NULL;
		if (!c->value) {
			free(b);
			c->state = MC_ST_LINE;
			reply_then_close(c, MC_R_SERVER_ERROR_MEMORY);
			return;
		}
	}

	pthread_mutex_lock(&shared.index_lock);
	if (m->cmd == MC_CAS) {
		rc = kv_cas(shared.idx, key, klen, m->flags, ea, c->value, m->cas,
			    now, &cas_out);
		if (rc == 0)
			r = MC_R_STORED;
		else if (rc == -EEXIST)
			r = MC_R_EXISTS;
		else if (rc == -ENOENT)
			r = MC_R_NOT_FOUND;
		else
			r = MC_R_SERVER_ERROR_MEMORY;
	} else {
		enum kv_mode mode = m->cmd == MC_ADD ? KV_ADD :
				    m->cmd == MC_REPLACE ? KV_REPLACE : KV_SET;

		rc = kv_publish(shared.idx, key, klen, m->flags, ea, c->value, mode,
				now, &cas_out);
		if (rc == 0)
			r = MC_R_STORED;
		else if (rc == -EEXIST || rc == -ENOENT)
			r = MC_R_NOT_STORED;
		else
			r = MC_R_SERVER_ERROR_MEMORY;
	}
	pthread_mutex_unlock(&shared.index_lock);
	c->value = NULL;	/* consumed by the index in every outcome */

	if (rc == 0) {
		shared.st.total_items++;
		watermark_evict();
		reply_status(c, m->noreply, r);
	} else if (rc == -ENOMEM) {
		reply_then_close(c, r);	/* SERVER_ERROR, even with noreply */
	} else {
		reply_status(c, m->noreply, r);
	}
}

/* ---- stats (DESIGN.md 4.6) ---- */

static void build_stats_reply(struct mc_conn *c)
{
	struct dp_counters ct;
	struct dp_stat st;
	struct dp_maio_stat ms;
	uint32_t items, fwd_items;
	uint64_t bytes, evictions;
	uint32_t live_versions, version_slots;
	uint64_t logical_bytes, kernel_charge, version_grows;
	uint64_t held_ref, held_copy, held_overhead, frame_bytes;
	int maio_rc = shared.opt.mapped ? dp_maio_stat(g.dp, &ms) : -EOPNOTSUPP;
	char *b = xmalloc(8192);
	size_t used = 0;
	int n;

	publish_dp_counters();
	aggregate_dp_counters(&ct);
	/* `stats` only looks: it moves neither the charge nor the recovery. The lines that come from the STAT say 0 if it fails, and
	 * stat_errors says why. */
	if (dp_stat(g.dp, &st) < 0) {
		memset(&st, 0, sizeof(st));
		shared.st.stat_errors++;
	}
	pthread_mutex_lock(&shared.index_lock);
	items = kv_items(shared.idx);
	bytes = kv_bytes(shared.idx);
	fwd_items = kv_fwd_items(shared.idx);
	evictions = kv_evictions(shared.idx);
	pthread_mutex_unlock(&shared.index_lock);
	pthread_mutex_lock(&shared.budget_lock);
	logical_bytes = current_occupancy_locked();
	live_versions = shared.live_versions;
	kernel_charge = kern_charge_of(shared.kern_pages, shared.kern_bytes, shared.kern_versions);
	version_slots = shared.vcap;
	version_grows = shared.vgrows;
	held_ref = shared.held_ref_bytes;
	held_copy = shared.held_copy_bytes;
	held_overhead = shared.held_overhead_bytes;
	frame_bytes = shared.frame_inflight;
	pthread_mutex_unlock(&shared.budget_lock);

#define ADDF(fmt, ...) do { \
	n = snprintf(b + used, 8192 - used, fmt "\r\n", ##__VA_ARGS__); \
	if (n < 0 || (size_t)n >= 8192 - used) \
		goto full; \
	used += (size_t)n; \
} while (0)

	ADDF("STAT pid %ld", (long)getpid());
	if (shared.opt.mapped) {
		ADDF("STAT maio_status %s", maio_rc == 0 ? "available" :
		     maio_rc == -ENODATA ? "unavailable" : "error");
		if (!maio_rc) {
			ADDF("STAT maio_limbo_enter %llu", (unsigned long long)ms.limbo_enter);
			ADDF("STAT maio_limbo_leave %llu", (unsigned long long)ms.limbo_leave);
			ADDF("STAT maio_fallback_pages %llu", (unsigned long long)ms.fallback_pages);
			ADDF("STAT maio_exhaust_count %llu", (unsigned long long)ms.exhaust_count);
		}
	}
	ADDF("STAT uptime %lld", (long long)(now_sec() - (int64_t)shared.st.start));
	ADDF("STAT curr_connections %llu", (unsigned long long)shared.st.curr_connections);
	ADDF("STAT total_connections %llu", (unsigned long long)shared.st.total_connections);
	ADDF("STAT cmd_get %llu", (unsigned long long)shared.st.cmd_get);
	ADDF("STAT cmd_set %llu", (unsigned long long)shared.st.cmd_set);
	ADDF("STAT cmd_delete %llu", (unsigned long long)shared.st.cmd_delete);
	ADDF("STAT get_hits %llu", (unsigned long long)shared.st.get_hits);
	ADDF("STAT get_misses %llu", (unsigned long long)shared.st.get_misses);
	ADDF("STAT bytes_read %llu", (unsigned long long)shared.st.bytes_read);
	ADDF("STAT bytes_written %llu", (unsigned long long)shared.st.bytes_written);
	ADDF("STAT inspect_bytes %llu", (unsigned long long)shared.st.inspect_bytes);
	ADDF("STAT curr_items %u", items);
	ADDF("STAT total_items %llu", (unsigned long long)shared.st.total_items);
	ADDF("STAT bytes %llu", (unsigned long long)bytes);
	ADDF("STAT logical_bytes %llu", (unsigned long long)logical_bytes);
	ADDF("STAT logical_versions %u", live_versions);
	ADDF("STAT charge_scale %u", charge_scale_shown());
	ADDF("STAT charge_reads %llu", (unsigned long long)shared.st.charge_reads);
	ADDF("STAT charge_kernel_bytes %llu",
	     (unsigned long long)kernel_charge);
	ADDF("STAT version_slots %u", version_slots);
	ADDF("STAT version_grows %llu", (unsigned long long)version_grows);
	ADDF("STAT mem_budget %llu", (unsigned long long)shared.opt.mem);
	ADDF("STAT capture_limit %llu", (unsigned long long)shared.limits.capture);
	ADDF("STAT compact_headroom %llu", (unsigned long long)shared.limits.compact_headroom);
	ADDF("STAT reply_reserve %llu", (unsigned long long)shared.limits.reply_reserve);
	ADDF("STAT store_high_watermark %llu", (unsigned long long)shared.limits.high_watermark);
	ADDF("STAT store_low_watermark %llu", (unsigned long long)shared.limits.low_watermark);
	ADDF("STAT high_watermark %llu", (unsigned long long)shared.opt.hi);
	ADDF("STAT low_watermark %llu", (unsigned long long)shared.opt.lo);
	ADDF("STAT forward_only_sets %llu", (unsigned long long)shared.st.forward_only_sets);
	ADDF("STAT forward_only_items %u", fwd_items);
	ADDF("STAT evictions %llu", (unsigned long long)evictions);
	ADDF("STAT inspects %llu", (unsigned long long)ct.inspects);
	ADDF("STAT takes %llu", (unsigned long long)ct.takes);
	ADDF("STAT skips %llu", (unsigned long long)ct.skips);
	ADDF("STAT reads %llu", (unsigned long long)ct.reads);
	ADDF("STAT frames %llu", (unsigned long long)ct.frames);
	ADDF("STAT frames_generated %llu", (unsigned long long)ct.frames_generated);
	ADDF("STAT frames_more %llu", (unsigned long long)shared.st.frames_more);
	ADDF("STAT pressure_events %llu", (unsigned long long)ct.pressure_events);
	ADDF("STAT backing_bytes %llu", (unsigned long long)st.backing_bytes);
	ADDF("STAT copied_bytes %llu", (unsigned long long)
	     (shared.group && shared.opt.backend == DP_BACKEND_COPY ?
	      ct.copy_value_bytes + ct.copy_inspect_bytes : st.copied_bytes));
	ADDF("STAT compacted_bytes %llu", (unsigned long long)st.compacted_bytes);
	if (shared.group && shared.opt.backend == DP_BACKEND_COPY) {
		ADDF("STAT worker_framing_bytes %llu", (unsigned long long)st.framing_bytes);
		ADDF("STAT worker_bytes_held %llu", (unsigned long long)st.bytes_held);
	} else {
		ADDF("STAT framing_bytes %llu", (unsigned long long)st.framing_bytes);
		ADDF("STAT bytes_held %llu", (unsigned long long)st.bytes_held);
	}
	ADDF("STAT values_created %llu", (unsigned long long)ct.values_created);
	ADDF("STAT values_released %llu", (unsigned long long)ct.values_released);
	ADDF("STAT sqes %llu", (unsigned long long)ct.sqes);
	ADDF("STAT cqes %llu", (unsigned long long)ct.cqes);
	ADDF("STAT enters %llu", (unsigned long long)ct.enters);
	ADDF("STAT submits %llu", (unsigned long long)ct.submits);
	ADDF("STAT held_ref_bytes %llu", (unsigned long long)held_ref);
	ADDF("STAT held_copy_bytes %llu", (unsigned long long)held_copy);
	ADDF("STAT held_overhead_bytes %llu", (unsigned long long)held_overhead);
	ADDF("STAT copy_overhead %u", shared.opt.copy_overhead);
	ADDF("STAT small_threshold %llu", (unsigned long long)shared.opt.small);
	ADDF("STAT small_sets %llu", (unsigned long long)shared.st.small_sets);
	ADDF("STAT small_bytes %llu", (unsigned long long)shared.st.small_bytes);
	ADDF("STAT pressure_sets_failed %llu", (unsigned long long)shared.st.pressure_sets_failed);
	ADDF("STAT pressure_conns_closed %llu", (unsigned long long)shared.st.pressure_conns_closed);
	ADDF("STAT pressure_inspect_retries %llu", (unsigned long long)shared.st.pressure_inspect_retries);
	ADDF("STAT pressure_discard_retries %llu", (unsigned long long)shared.st.pressure_discard_retries);
	ADDF("STAT pressure_retry_waits %llu", (unsigned long long)shared.st.pressure_retry_waits);
	ADDF("STAT pressure_take_giveups %llu", (unsigned long long)shared.st.pressure_take_giveups);
	ADDF("STAT pressure_wait_steps %llu", (unsigned long long)shared.st.pressure_wait_steps);
	ADDF("STAT admission_giveups %llu", (unsigned long long)shared.st.admission_giveups);
	ADDF("STAT frame_waits %llu", (unsigned long long)shared.st.frame_waits);
	ADDF("STAT frame_bytes_inflight %llu", (unsigned long long)frame_bytes);
	ADDF("STAT stat_errors %llu", (unsigned long long)shared.st.stat_errors);
	ADDF("STAT accepts_ended %llu", (unsigned long long)shared.st.accepts_ended);
	ADDF("STAT accept_rearms %llu", (unsigned long long)shared.st.accept_rearms);
	ADDF("STAT accept_unarmed %u", (unsigned)g.lst[0].rearm + (unsigned)g.lst[1].rearm);
	if (shared.group && shared.opt.backend == DP_BACKEND_COPY) {
		ADDF("STAT worker_objects %u", st.objects);
		ADDF("STAT worker_extents %u", st.extents);
		ADDF("STAT worker_memory_mode %u", st.memory_mode);
	} else {
		ADDF("STAT objects %u", st.objects);
		ADDF("STAT extents %u", st.extents);
		ADDF("STAT memory_mode %u", st.memory_mode);
	}
	ADDF("STAT backend %s",
	     shared.opt.mapped ? "mapped" : dp_backend(g.dp) == DP_BACKEND_OPAQUE ? "opaque" : "copy");
#undef ADDF
full:
	memcpy(b + used, "END\r\n", 5);
	used += 5;
	reply_bytes(c, b, used);
	free(b);
}

/* ---- completions ---- */

static void on_inspect(struct mc_conn *c, struct dp_event *ev)
{
	uint32_t res = ev->res > 0 ? (uint32_t)ev->res : 0;

	c->insp_armed = false;
	if (c->closing)
		return;
	if (ev->res == -ENOBUFS && dp_backend(g.dp) == DP_BACKEND_OPAQUE) {
		retry_after_recovery(c, &shared.st.pressure_inspect_retries);
		return;
	}
	if (ev->res < 0) {
		if (ev->res != -ECANCELED)
			close_conn(c);
		return;
	}
	if (res) {
		/* The stall is not over because bytes came: the inspect beside a take is for the trailer, and the take may still wait
		 * for room. The recovery step says when it is over (it fits), and so does the take that completes. It used to be
		 * cleared here, and the recovery that nobody asked for then went on down to the kernel's low watermark and found the
		 * room; with that watermark at the top of the capture limit a collector that waits for room is forgotten for good. */
		c->retries = 0;
	}
	if (res == 0) {
		close_conn(c);		/* EOF: between lines, in a line, a block or a trailer */
		return;
	}
	c->win_len += res;
	shared.st.inspect_bytes += res;
	conn_progress(c);
}

static void on_take(struct mc_conn *c, struct dp_event *ev)
{
	bool ok = ev->res >= 0 && (uint32_t)ev->res == c->data_len;
	bool late_put = c->closing && ok && ev->extra[0];

	c->take_armed = false;
	/* A successful take received after close is not version-owned: keep the
	 * handoff sequence odd across reservation release and its raw libdp put. */
	if (late_put)
		release_handoff_begin();
	/* Transfer the reservation to the successful immutable value below.
	 * A late success during close instead drops the untracked caller ref. */
	pthread_mutex_lock(&shared.budget_lock);
	assert(shared.inflight_takes);
	shared.inflight_takes--;
	BUDGET_TRANSITION_HOOK();
	resrv_release_locked(c);
	if (ok && !c->closing)
		version_own_locked((struct dp_value *)(uintptr_t)ev->extra[0], false);
	pthread_mutex_unlock(&shared.budget_lock);
	if (c->closing) {
		/* A take that completed before the close cancellation still
		 * owns its value reference: release it. */
		if (late_put) {
			LATE_TAKE_PUT_HOOK();
			dp_value_put((struct dp_value *)(uintptr_t)ev->extra[0]);
			release_handoff_end();
		}
		return;
	}

	if (ok) {
		pressure_set(c, false);
		c->value = (struct dp_value *)(uintptr_t)ev->extra[0];
		if (dp_value_flags(c->value) & DP_EV_FORWARD_ONLY)
			shared.st.forward_only_sets++;
		charge_scheduled();
		shared.st.bytes_read += c->data_len;
		c->dec_off = c->line_end + c->data_len;	/* the block is decided */
		c->state = MC_ST_TRAILER;
		conn_progress(c);
		return;
	}

	switch (ev->res) {
	case -ECANCELED:
		return;
	case -ENODATA:
		close_conn(c);		/* EOF inside the body */
		return;
	case -EMSGSIZE:
		/* Bigger than the backend's object bound: skip the rest. */
		reject_take(c);
		return;
	case -ENOBUFS: {
		enum rec_result r;

		/* Quota: evict, then try admission again (it may queue; or the set was failed). */
		r = pressure_signal(c);
		if (c->closing || c->store_failed)
			return;		/* the recovery has given this one up */
		if (r == REC_WAIT) {
			/*
			 * The recovery waits (for FREEs, or for work on its way to release something), so a take staged again now would
			 * be deferred by the kernel's collector until the room comes, with no event, and could not be cancelled: when the
			 * wait ends and nothing has made room, the last resort could only close the connection (review 5, S3). Held, the
			 * take is not in flight, and the set can be failed cleanly: SERVER_ERROR, and the connection goes on. It is staged
			 * when a recovery step finds the room for it (pressure_recovery_step, the next step, whatever the other
			 * connections do: not on any event, or a busy server would stage it again at once), or the set is failed when the
			 * wait ends (the last resort of the same step).
			 */
			c->take_held = true;
			return;
		}
		if (r == REC_PROGRESS) {
			c->take_retries = 0;
		} else {
			if (c->take_retries <= MC_RETRIES)	/* it stays at the limit while FREEs are pending */
				c->take_retries++;
			unsigned int pending;
			if (c->take_retries > MC_RETRIES && cleanup_pending(&pending) && !pending) {
				/* it has been refused MC_RETRIES times, each after a step that made no progress (a retried take
				 * fails again when the collector meets the cap before the block's end): give the set up cleanly,
				 * as the recovery does when nothing helps. The take is not in flight, so its block can be
				 * discarded. */
				shared.st.pressure_take_giveups++;
				store_fail(c);
				return;
			}
		}
		conn_progress(c);
		return;
	}
	default:
		reply_then_close(c, MC_R_SERVER_ERROR_MEMORY);
		return;
	}
}

static void on_skip(struct mc_conn *c, struct dp_event *ev)
{
	struct mc_skip done;

	if (!c->sk_n)
		return;		/* none in flight: a stray completion */
	done = c->sk[c->sk_head];
	c->sk_head = (c->sk_head + 1) % MC_SKIPS_OUT;
	c->sk_n--;
	c->skip_armed = c->sk_n > 0;
	if (done.defer)
		c->sk_defer = false;
	if (c->closing)
		return;
	if (ev->res == -ENOBUFS && dp_backend(g.dp) == DP_BACKEND_OPAQUE && c->skipq_n < 2) {
		/* it goes back to the front of what is queued: the earliest of what is not done */
		c->skipq[1] = c->skipq[0];
		c->skipq[0] = done;
		c->skipq_n++;
		retry_after_recovery(c, &shared.st.pressure_discard_retries);
		return;
	}
	if (ev->res < 0 && ev->res != -ECANCELED) {
		close_conn(c);
		return;
	}
	shared.st.bytes_read += done.len;
	c->retries = 0;			/* a discard that was refused -ENOBUFS and went through the second time */

	if (done.defer && c->defer_reply == DR_STORE_FAILED) {
		c->state = MC_ST_TRAILER;	/* the window is at the end of the block */
		c->defer_reply = DR_NONE;
	} else if (done.defer) {
		c->state = MC_ST_LINE;
		reply_text(c, c->defer_reply == DR_LARGE ?
			   MC_R_SERVER_ERROR_LARGE : MC_R_SERVER_ERROR_UNSUPPORTED);
		c->defer_reply = DR_NONE;
	}
	conn_progress(c);
}

static void on_send(struct mc_conn *c, struct mc_sendreq *r, struct dp_event *ev)
{
	c->pending_sends--;
	frame_release(r->frame);
	if (ev->res > 0)
		shared.st.bytes_written += (uint64_t)ev->res;
	if (r->v)
		reply_value_put(r->v);
	sendreq_free(r);
	if (ev->res < 0 && ev->res != -ECANCELED) {
		close_conn(c);		/* the socket errored: fail the rest */
		return;
	}
	if (c->close_after_send && c->nreps == 0 && !c->pending_sends)
		close_conn(c);
}

static void conn_finish(struct mc_conn *c)
{
	pressure_set(c, false);
	recovery_retry_set(c, false);
	if (c->value) {
		value_put(c->value);
		c->value = NULL;
	}
	unwait(c);
	resrv_release(c);	/* every completion path releases; this is the net */
	{
		uint32_t i;

		for (i = c->rep_i; i < c->nreps; i++)
			if (c->reps[i].v)
				reply_value_put(c->reps[i].v);	/* never sent */
	}
	free(c->reps);
	free(c->arena);
	free(c->win);

	dp_conn_free(c->dc);

	if (c->prev)
		c->prev->next = c->next;
	else
		g.conns = c->next;
	if (c->next)
		c->next->prev = c->prev;
	shared.st.curr_connections--;
	free(c);
}

static void on_conn_event(struct mc_conn *c, struct dp_event *ev)
{
	if (!(ev->flags & DP_EV_MORE)) {
		conn_finish(c);		/* terminal, after dp_conn_close() */
		return;
	}
	if (ev->flags & DP_EV_PRESSURE) {
		/* Coalesced at an unchanged offset; do not wait for a
		 * repeat: eviction here and at every publish covers it. */
		pressure_signal(c);
		return;
	}
	if (ev->flags & DP_EV_EOF) {
		close_conn(c);
		return;
	}
	if (ev->res < 0) {
		/* a receive error ended the stream (a reset): dp.h says the connection still needs dp_conn_close(). */
		close_conn(c);
		return;
	}
	if (!c->started) {
		c->started = true;
		conn_progress(c);
	}
}

/* ---- connections and accepting ---- */

static void conn_new(int fd)
{
	struct mc_conn *c = xmalloc(sizeof(*c));
	int rc;

	memset(c, 0, sizeof(*c));
	c->state = MC_ST_LINE;
	c->rq_inspect.kind = RQ_INSPECT;
	c->rq_inspect.c = c;
	c->rq_take.kind = RQ_TAKE;
	c->rq_take.c = c;
	c->rq_skip.kind = RQ_SKIP;
	c->rq_skip.c = c;

	rc = dp_conn_open(g.dp, fd, (uintptr_t)c | TAG_CONN, &c->dc);
	if (rc < 0) {
		close(fd);
		free(c);
		return;
	}
	#ifdef OKVS_GROUP_NATIVE_TEST
	{
		struct sockaddr_storage peer;
		socklen_t peerlen = sizeof(peer);
		char service[NI_MAXSERV];

		if (!getpeername(fd, (struct sockaddr *)&peer, &peerlen) &&
		    !getnameinfo((struct sockaddr *)&peer, peerlen, NULL, 0, service, sizeof(service), NI_NUMERICSERV)) {
			fprintf(stderr, "OKVS_GROUP_NATIVE owner=%u peer_port=%s tid=%ld\n",
				g.native_id, service, (long)gettid());
			fflush(stderr);
		}
	}
	#endif

	c->next = g.conns;
	if (c->next)
		c->next->prev = c;
	g.conns = c;
	shared.st.total_connections++;
	shared.st.curr_connections++;
}

/*
 * (Re)arm the multishot accept of a listener. A listener is never left unarmed: if the ring has no room (-EBUSY) the
 * attempt is repeated by the loop until it is staged.
 */
static void accept_arm(struct mc_listener *l)
{
	l->rearm = dp_accept(g.dp, l->fd, (uintptr_t)l | TAG_CONN) != 0;
	if (!l->rearm)
		shared.st.accept_rearms++;
}

static bool accept_pending(void)
{
	return g.lst[0].rearm || g.lst[1].rearm;
}

static void on_accept(struct mc_listener *l, struct dp_event *ev)
{
	/* Shutting down: close what was accepted, arm nothing new. */
	if (shared.stop) {
		if (ev->res >= 0)
			close(ev->res);
		return;
	}
	if (ev->res >= 0)
		conn_new(ev->res);
	/*
	 * A multishot accept ends with an event that lacks DP_EV_MORE. dp.h says it carries -errno, and it may carry a
	 * socket: the kernel ends the request with the socket it has just taken when the CQ has no room for one more
	 * event with MORE (io_accept). Re-arm on every final event, or the listener is dead and connections wait in the
	 * accept queue, accepted by the kernel and never by okvs.
	 */
	if (!(ev->flags & DP_EV_MORE)) {
		shared.st.accepts_ended++;
		accept_arm(l);
	}
}

/* ---- dispatch ---- */

static void dispatch(struct dp_event *ev)
{
	uintptr_t t = ev->tag;
	struct mc_req *r;
	#ifdef OKVS_GROUP_NATIVE_TEST
	if (native_trace_budget && ev->res < 0) {
		const char *op;
		if (t == ((uintptr_t)&g.lst[0] | TAG_CONN) || t == ((uintptr_t)&g.lst[1] | TAG_CONN))
			op = "accept";
		else if (t & TAG_CONN)
			op = "connection";
		else {
			r = (struct mc_req *)t;
			op = r->kind == RQ_INSPECT ? "inspect" : r->kind == RQ_TAKE ? "take" :
			     r->kind == RQ_SKIP ? "skip" : r->kind == RQ_SEND ? "send" : "unknown-request";
		}
		fprintf(stderr, "OKVS_GROUP_NATIVE dp_event worker=%u op=%s tag=%#llx flags=%u res=%d extra0=%#llx\n",
			g.native_id, op, (unsigned long long)t, (unsigned)ev->flags, (int)ev->res,
			(unsigned long long)ev->extra[0]);
		fflush(stderr);
	}
	#endif
	/*
	 * The two listener records live at fixed addresses for the process's
	 * whole life: a tag equal to theirs is always a listener event, at
	 * any stage of shutdown, used or not. Anything else with bit 0 set is
	 * a connection record; a clear bit 0 is a request record.
	 */
	if (t == ((uintptr_t)&g.lst[0] | TAG_CONN)) {
		on_accept(&g.lst[0], ev);
		return;
	}
	if (t == ((uintptr_t)&g.lst[1] | TAG_CONN)) {
		on_accept(&g.lst[1], ev);
		return;
	}
	if (t & TAG_CONN) {
		on_conn_event((struct mc_conn *)(t & ~TAG_CONN), ev);
		return;
	}
	r = (struct mc_req *)t;
	switch (r->kind) {
	case RQ_INSPECT:
		on_inspect(r->c, ev);
		break;
	case RQ_TAKE:
		on_take(r->c, ev);
		break;
	case RQ_SKIP:
		on_skip(r->c, ev);
		break;
	case RQ_SEND:
		on_send(r->c, (struct mc_sendreq *)r, ev);
		break;
	}
}

/*
 * Run after every reap batch: retry -EBUSY staging and -EBUSY closes,
 * re-admit waiting demand (a release may have freed occupancy), then step
 * persistent memory recovery. All bounded, all event-driven.
 */
static void service_conns(void)
{
	struct mc_conn *c, *next;
	unsigned int frees;
	bool cleanup_known = cleanup_pending(&frees);

	if (cleanup_known) {
		if (frees < g.frees_seen)
			g.wake++;		/* FREEs completed: the store holds less than it did */
		g.frees_seen = frees;
	}
	for (c = g.conns; c; c = next) {
		next = c->next;
		if (c->closing) {
			if (!c->close_admitted)
				close_conn(c);	/* retry the STREAM_CLOSE */
			continue;
		}
		if (c->take_held)
			continue;	/* its take waits for the recovery: for the room it finds, or the last resort that fails the set */
		if (c->blocked || c->waiting) {
			if (c->retry_wait && c->retry_wake == g.wake)
				continue;	/* refused for want of room, and nothing has happened since: not before */
			c->retry_wait = false;
			c->blocked = false;
			recovery_retry_set(c, false);
			conn_progress(c);
		}
	}
	if (accept_pending() && !shared.stop) {
		int i;

		for (i = 0; i < 2; i++)
			if (g.lst[i].used && g.lst[i].rearm)
				accept_arm(&g.lst[i]);
	}
	if (shared.recovery_active && (g.pressure_count || !atomic_load(&shared.pressure_count)))
		pressure_recovery_step();
}

/*
 * Whether the loop has work of its own, which it does without waiting for an event: waiting demand with entries to evict for it, a
 * recovery with victims to evict (and no FREE pending: the step waits for those), an accept to stage again. The harness drives the
 * loop by the same predicate.
 */
static bool local_work_pending(void)
{
	unsigned int frees;
	bool cleanup_known = cleanup_pending(&frees);

	return (index_items() > 0 && g.waiting_count) ||
	       (shared.recovery_active && (g.pressure_count || !atomic_load(&shared.pressure_count)) &&
		g.recovery_runnable && cleanup_known && !frees && recovery_has_victims()) || accept_pending();
}

/*
 * The wait of a loop whose recovery waits on a count of steps (MC_RECOVERY_TICK_NS), and has nothing else to do: until an event, or
 * until the deadline, and then a turn.
 *
 * It waits where completions wake it. The ring is DEFER_TASKRUN: a completion is task work of the thread that waits in io_uring_enter,
 * and poll() on the ring's descriptor is not woken by it (probed on this kernel: a RECV that completed at 100 ms, poll() returned at
 * 1,001 ms, io_uring_enter at 100 ms; tests/tick_wait.c measures it again), so a poll() wait would leave every event of every
 * connection to the next look for as long as the recovery waits. So the wait is dp_reap_interruptible(wait), which is io_uring_enter,
 * and a one-shot timer ends it at the deadline with a signal. dp_reap_interruptible is made for this: it blocks signals, looks at the
 * flag it is given and enters the ring with the caller's mask, as ppoll does, so a signal that was handled before the wait began is
 * seen as the flag and cannot be lost. The flag it is given is the timer's (g.tick), set by the handler. A signal of another kind
 * (SIGUSR1, SIGTERM) interrupts the wait too and is returned as -EINTR, for the loop to act on; a SIGTERM that comes just before the
 * wait is acted on within it, at most the tick. (dp_reap_until, which REAP_UNTIL.md keeps out of experiments, is not used.)
 *
 * The timer is armed for the wait and disarmed after it, so none is left to fire into the next wait or into the loop that has no
 * recovery to wait on; a signal that was generated before the disarm is delivered by the time the disarm returns, and the flag is
 * cleared after it. The flag is cleared before the next arm as well, so that a stray SIGALRM cannot cut a wait short.
 */
static void on_tick(int sig)
{
	(void)sig;
	g.tick = 1;
}

#ifndef sigev_notify_thread_id
#define sigev_notify_thread_id _sigev_un._tid
#endif

static _Thread_local timer_t tick_timer;
static _Thread_local int tick_timer_state;	/* 0 not made yet, 1 made, -1 could not be made */

static bool tick_timer_make(void)
{
	struct sigaction sa;
	struct sigevent sev;

	if (tick_timer_state)
		return tick_timer_state > 0;
	tick_timer_state = -1;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_tick;			/* no SA_RESTART: the signal ends the wait */
	if (sigaction(SIGALRM, &sa, NULL) < 0) {
		fprintf(stderr, "okvs: sigaction(SIGALRM): %s: the recovery waits in short sleeps\n", strerror(errno));
		return false;
	}
	memset(&sev, 0, sizeof(sev));
	sev.sigev_notify = SIGEV_THREAD_ID;		/* this thread: nothing else may take the signal */
	sev.sigev_signo = SIGALRM;
	sev.sigev_notify_thread_id = (pid_t)gettid();
	if (timer_create(CLOCK_MONOTONIC, &sev, &tick_timer) < 0) {
		fprintf(stderr, "okvs: timer_create: %s: the recovery waits in short sleeps\n", strerror(errno));
		return false;
	}
	tick_timer_state = 1;
	return true;
}

/* No timer to end a wait: look at the ring and sleep a little, so that a wait on a count of steps is never waited on for ever. */
static int recovery_reap_sleeping(struct dp_event *ev, int max, uint64_t left_ns)
{
	int n = dp_reap_interruptible(g.dp, ev, max, false, NULL);

	if (n == 0) {
		struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)(left_ns < 500000ull ? left_ns : 500000ull) };

		nanosleep(&ts, NULL);
	}
	return n;
}

static int recovery_reap(struct dp_event *ev, int max, uint64_t deadline_ns)
{
	static const struct itimerspec off;
	uint64_t now = now_ns();
	struct itimerspec its = { .it_value = { .tv_sec = (time_t)(deadline_ns / 1000000000ull),
						.tv_nsec = (long)(deadline_ns % 1000000000ull) } };
	int n;

	if (deadline_ns <= now)				/* the turn is due: no wait */
		return dp_reap_interruptible(g.dp, ev, max, false, NULL);
	if (!tick_timer_make())
		return recovery_reap_sleeping(ev, max, deadline_ns - now);
	g.tick = 0;
	if (atomic_load(&shared.stop) || atomic_load(&shared.dump))
		return -EINTR;
	if (timer_settime(tick_timer, TIMER_ABSTIME, &its, NULL) < 0)
		return recovery_reap_sleeping(ev, max, deadline_ns - now);
	n = dp_reap_interruptible(g.dp, ev, max, true, &g.tick);
	timer_settime(tick_timer, 0, &off, NULL);
	if (n == -EINTR && g.tick)			/* the timer ended it: the turn is due */
		n = 0;
	g.tick = 0;
	return n;
}

/* The wait of the loop while the recovery waits on a count: a variable, so that the tests can run it on a clock of their own. */
static int (*recovery_wait)(struct dp_event *, int, uint64_t) = recovery_reap;

/*
 * One turn of the server loop, shared with the regression harness so tests
 * exercise the real scheduling: the reap blocks ONLY when there is no
 * useful local work. While recovery is armed and index victims remain,
 * batches of bounded eviction are useful local work, so the reap runs
 * non-blocking and many batches can proceed without any CQE (a coalesced
 * pressure notification never repeats). When the local work runs out, the
 * loop blocks in dp_reap and external releases (send completions) wake it;
 * while the recovery waits on a count of steps, or a data block waits for room,
 * it blocks until the deadline at the most (MC_RECOVERY_TICK_NS), for the
 * steps are turns and the patience of a wait is a time that must be looked at.
 */
static int server_run_once(void)
{
	struct dp_event ev[64];
	bool local_work = local_work_pending();
	bool tick = !local_work && !g.draining && ((shared.recovery_active && (g.rec_tick || g.pressure_count)) || shared.waiting_demand);
	int n, j;
	#ifdef OKVS_GROUP_NATIVE_TEST
	if (g.native_hold_pending && native_hold_path && access(native_hold_path, F_OK) == 0) {
		g.native_hold_pending = false;
		service_conns();
	}
	if (shared.group && (int)g.native_id == native_fail_reap) {
		while (native_hang_close >= 0 && !atomic_load(&native_peer_in_close))
			sched_yield();
		/* Synthetic error evidence only. This code is absent from production
		 * builds and is not on the production fatal-exit path. */
		fprintf(stderr, "OKVS_GROUP_NATIVE fatal_reap_injected worker=%u\n", g.native_id);
		fflush(stderr);
		return -EIO;
	}
	#endif

	publish_dp_counters();
	/* Clear before checking the atomic publication: a later signal sets this
	 * thread-local flag, which libdp checks atomically with entering the wait. */
	if (!g.draining) {
		g.interrupt_flag = 0;
		if (atomic_load(&shared.stop) || atomic_load(&shared.dump))
			g.interrupt_flag = 1;
	}
	WAIT_BOUNDARY_HOOK();
	#ifdef OKVS_GROUP_NATIVE_TEST
	if (shared.group && !local_work && !g.draining && !g.native_wait_reported) {
		fprintf(stderr, "OKVS_GROUP_NATIVE wait_boundary=%u tid=%ld\n", g.native_id, (long)gettid());
		fflush(stderr);
		g.native_wait_reported = true;
	}
	#endif
	n = g.draining ? dp_reap(g.dp, ev, 64, !local_work) :
		tick ? recovery_wait(ev, 64, now_ns() + MC_RECOVERY_TICK_NS) :
		dp_reap_interruptible(g.dp, ev, 64, !local_work, &g.interrupt_flag);

	if (n < 0)
		return n;
	if (n > 0)
		g.wake++;
	if (n == 0 && tick && g.retry_count) {
		uint64_t progress;

		(void)pressure_recovery_step();
		progress = atomic_load(&shared.recovery_progress);
		if (progress != g.recovery_seen)
			g.wake++;
		g.recovery_seen = progress;
	}
	for (j = 0; j < n; j++)
		dispatch(&ev[j]);
	service_conns();
	publish_dp_counters();
	return n;
}

/* ---- options, listeners, main ---- */

static void usage(FILE *out)
{
	fprintf(out,
		"usage: okvs --backend copy|opaque|mapped --port N [--bind ADDR] --mem BYTES\n"
		"            [--maio IF --area BYTES] (required for mapped)\n"
		"            [--bind-dev DEVICE]\n"
		"            [--small T]\n"
		"            [--reply-reserve BYTES] [--watermarks HI,LO] [--compact off|auto] [--compact-max BYTES]\n"
		"            (the named backend's store: the reserve for replies in flight, 4 MiB; the kernel's forwarding watermarks and\n"
		"            okvs's own thresholds, at the top of the capture limit; the compaction headroom, sized for one copy of the largest\n"
		"            value compaction takes. The copy backend evicts at --mem, and ignores all of them)\n"
		"            [--evict-batch BYTES] [--rx-buf BYTES]\n"
		"            [--max-item BYTES] [--workers N] [--worker-cpus LIST]\n");
}

static void parse_worker_cpus(const char *list, struct mc_opts *o)
{
	const char *p = list;

	if (!*p)
		goto bad;
	while (*p) {
		char *end;
		long cpu;
		unsigned int i;

		if (*p < '0' || *p > '9')
			goto bad;
		errno = 0;
		cpu = strtol(p, &end, 10);
		if (errno || cpu >= CPU_SETSIZE || (*end && *end != ',') ||
		    o->worker_cpu_count == CPU_SETSIZE)
			goto bad;
		for (i = 0; i < o->worker_cpu_count; i++)
			if (o->worker_cpus[i] == cpu)
				goto bad;
		o->worker_cpus[o->worker_cpu_count++] = (int)cpu;
		if (!*end)
			return;
		p = end + 1;
		if (!*p)
			goto bad;
	}
bad:
	fprintf(stderr, "okvs: invalid --worker-cpus list: %s\n", list);
	exit(2);
}

static uint64_t parse_bytes(const char *s, const char *what)
{
	char *end;
	unsigned long long v;
	unsigned int shift = 0;

	errno = 0;
	v = strtoull(s, &end, 0);
	if (end == s || errno || *s == '-')
		goto bad;
	switch (*end) {
	case 'K': case 'k': shift = 10; end++; break;
	case 'M': case 'm': shift = 20; end++; break;
	case 'G': case 'g': shift = 30; end++; break;
	default: break;
	}
	if (*end || v > (UINT64_MAX >> shift))
		goto bad;
	return v << shift;
bad:
	fprintf(stderr, "okvs: bad %s: %s\n", what, s);
	exit(2);
}

static void parse_options(int argc, char **argv, struct mc_opts *o)
{
	static const struct option longopts[] = {
		{ "backend", required_argument, NULL, 'b' },
		{ "maio", required_argument, NULL, 'M' },
		{ "area", required_argument, NULL, 'A' },
		{ "port", required_argument, NULL, 'p' },
		{ "bind", required_argument, NULL, 'B' },
		{ "bind-dev", required_argument, NULL, 'D' },
		{ "mem", required_argument, NULL, 'm' },
		{ "small", required_argument, NULL, 's' },
		{ "reply-reserve", required_argument, NULL, 'r' },
		{ "watermarks", required_argument, NULL, 'w' },
		{ "compact", required_argument, NULL, 'c' },
		{ "compact-max", required_argument, NULL, 'C' },
		{ "evict-batch", required_argument, NULL, 'e' },
		{ "rx-buf", required_argument, NULL, 'x' },
		{ "max-item", required_argument, NULL, 'I' },
		{ "workers", required_argument, NULL, 'W' },
		{ "worker-cpus", required_argument, NULL, 'P' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	int opt;

	memset(o, 0, sizeof(*o));
	o->backend = DP_BACKEND_COPY;
	o->port = 11211;
	o->mem = 1ull << 30;
	o->max_item = 16ull << 20;
	o->workers = 1;
	o->copy_overhead = MC_COPY_OVERHEAD;

	while ((opt = getopt_long(argc, argv, "", longopts, NULL)) != -1) {
		switch (opt) {
		case 'b':
			o->mapped = false;
			if (!strcmp(optarg, "copy"))
				o->backend = DP_BACKEND_COPY;
			else if (!strcmp(optarg, "opaque"))
				o->backend = DP_BACKEND_OPAQUE;
			else if (!strcmp(optarg, "mapped")) {
				o->backend = DP_BACKEND_OPAQUE;
				o->mapped = true;
			}
			else {
				fprintf(stderr, "okvs: bad backend: %s\n", optarg);
				exit(2);
			}
			break;
		case 'M':
			if (!*optarg || strlen(optarg) >= sizeof(o->maio_dev)) {
				fprintf(stderr, "okvs: invalid --maio: %s\n", optarg);
				exit(2);
			}
			strcpy(o->maio_dev, optarg);
			break;
	case 'A':
			o->maio_area = parse_bytes(optarg, "--area");
			o->maio_area_set = true;
			break;
		case 'p':
			o->port = atoi(optarg);
			if (o->port <= 0 || o->port > 65535) {
				fprintf(stderr, "okvs: bad port: %s\n", optarg);
				exit(2);
			}
			break;
		case 'B':
			snprintf(o->bind, sizeof(o->bind), "%s", optarg);
			o->bind_set = true;
			break;
		case 'D':
			if (!*optarg || strlen(optarg) >= sizeof(o->bind_dev)) {
				fprintf(stderr, "okvs: invalid --bind-dev: %s\n", optarg);
				exit(2);
			}
			strcpy(o->bind_dev, optarg);
			o->bind_dev_set = true;
			break;
		case 'm':
			o->mem = parse_bytes(optarg, "--mem");
			break;
		case 's':
			o->small = parse_bytes(optarg, "--small");
			break;
		case 'r':
			o->reply_reserve = parse_bytes(optarg, "--reply-reserve");
			break;
		case 'w': {
			char *comma = strchr(optarg, ',');

			if (!comma) {
				fprintf(stderr, "okvs: --watermarks HI,LO\n");
				exit(2);
			}
			*comma = '\0';
			o->wm_hi = parse_bytes(optarg, "--watermarks");
			o->wm_lo = parse_bytes(comma + 1, "--watermarks");
			if (o->wm_hi <= o->wm_lo) {
				fprintf(stderr, "okvs: high watermark must exceed the low\n");
				exit(2);
			}
			o->watermarks_set = true;
			break;
		}
		case 'c':
			if (!strcmp(optarg, "auto"))
				o->auto_compact = true;
			else if (strcmp(optarg, "off")) {
				fprintf(stderr, "okvs: --compact off|auto\n");
				exit(2);
			}
			break;
		case 'C':
			o->compact_max = parse_bytes(optarg, "--compact-max");
			break;
		case 'e':
			o->evict_batch = parse_bytes(optarg, "--evict-batch");
			break;
		case 'x':
			o->rx_buf = (uint32_t)parse_bytes(optarg, "--rx-buf");
			break;
		case 'I':
			o->max_item = parse_bytes(optarg, "--max-item");
			break;
		case 'W':
			{
				char *end;
				long n;

				errno = 0;
				n = strtol(optarg, &end, 10);
				if (errno || end == optarg || *end || n < 1 || n > CPU_SETSIZE) {
					fprintf(stderr, "okvs: invalid --workers: %s\n", optarg);
					exit(2);
				}
				o->workers = (int)n;
			}
			break;
		case 'P':
			if (o->worker_cpu_count) {
				fprintf(stderr, "okvs: --worker-cpus specified more than once\n");
				exit(2);
			}
			parse_worker_cpus(optarg, o);
			break;
		case 'h':
			usage(stdout);
			exit(0);
		default:
			usage(stderr);
			exit(2);
		}
	}
	if (optind != argc) {
		usage(stderr);
		exit(2);
	}
	if (o->mapped) {
		long page = sysconf(_SC_PAGESIZE);

		if (!o->maio_dev[0] || !o->maio_area || page <= 0 ||
		    o->maio_area % (uint64_t)page) {
			fprintf(stderr, "okvs: mapped requires --maio IF and page-aligned nonzero --area BYTES\n");
			exit(2);
		}
	} else if (o->maio_dev[0] || o->maio_area_set) {
		fprintf(stderr, "okvs: --maio and --area require --backend mapped\n");
		exit(2);
	}
	if (o->small > 32u * 1024u) {
		fprintf(stderr, "okvs: --small is capped at 32 KiB\n");
		exit(2);
	}
	/* The reply reserve holds a frame at least: the largest okvs stages, and a send that the kernel cannot charge closes its connection. */
	if (o->backend == DP_BACKEND_OPAQUE && o->reply_reserve && o->reply_reserve < frame_max(o->small)) {
		fprintf(stderr, "okvs: --reply-reserve %llu is less than the largest frame okvs sends, %llu bytes\n",
			(unsigned long long)o->reply_reserve, (unsigned long long)frame_max(o->small));
		exit(2);
	}
	/* The copy backend holds a connection's undecided bytes in its receive buffer; a
	 * small value's line, block and trailer are undecided until the pass ends. */
	if (o->small && o->rx_buf && o->rx_buf < MC_LINE_MAX + o->small + 2) {
		fprintf(stderr, "okvs: --rx-buf %u cannot hold a line and a --small value of %llu bytes\n",
			o->rx_buf, (unsigned long long)o->small);
		exit(2);
	}
	if (o->worker_cpu_count && o->worker_cpu_count != (unsigned int)o->workers) {
		fprintf(stderr, "okvs: --worker-cpus count must match --workers\n");
		exit(2);
	}
	#ifndef OKVS_GROUP_NATIVE_TEST
	if (o->workers != 1) {
		fprintf(stderr, "okvs: --workers != 1 is not implemented (deferred); "
			"refusing to run with a silent fallback\n");
		exit(2);
	}
	#endif
	if (!o->evict_batch)
		o->evict_batch = o->mem / 32;
	if (!o->evict_batch)
		o->evict_batch = 1;
	if (o->max_item >= 0x7ffffffeu) {
		fprintf(stderr, "okvs: --max-item is capped at INT_MAX - 2 bytes\n");
		exit(2);
	}
}

static int make_listener(int family, const struct sockaddr *sa, socklen_t salen,
			 bool v6only)
{
	int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
	int one = 1;

	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (shared.opt.bind_dev_set && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
						 shared.opt.bind_dev,
						 strlen(shared.opt.bind_dev) + 1) < 0) {
		int err = errno;
		close(fd);
		errno = err;
		return -1;
	}
	if (family == AF_INET6) {
		int v6 = v6only;

		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6, sizeof(v6));
	}
	if (bind(fd, sa, salen) < 0 || listen(fd, 1024) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Fill lst[]: IPv4 and IPv6 listeners (DESIGN.md 4.1). */
static void setup_listeners(void)
{
	char portstr[8];
	struct addrinfo hints, *res = NULL;
	int rc;

	snprintf(portstr, sizeof(portstr), "%d", shared.opt.port);
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;
	hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV;

	rc = getaddrinfo(shared.opt.bind_set ? shared.opt.bind : NULL, portstr, &hints, &res);
	if (rc == 0 && res) {
		struct mc_listener *l = &g.lst[0];
		int family = res->ai_family;
		bool v6only = shared.opt.bind_set;

		l->fd = make_listener(family, res->ai_addr, res->ai_addrlen, v6only);
		if (l->fd >= 0)
			l->used = true;
		freeaddrinfo(res);
		if (l->used)
			return;
	} else if (rc != 0) {
		fprintf(stderr, "okvs: %s: %s\n",
			shared.opt.bind_set ? "--bind" : "listen",
			gai_strerror(rc));
	}

	if (!shared.opt.bind_set) {
		/* Default: an IPv6 dual-stack listener, else IPv4 only. */
		struct sockaddr_in6 a6;
		struct sockaddr_in a4;

		memset(&a6, 0, sizeof(a6));
		a6.sin6_family = AF_INET6;
		a6.sin6_addr = in6addr_any;
		a6.sin6_port = htons((uint16_t)shared.opt.port);
		g.lst[0].fd = make_listener(AF_INET6, (struct sockaddr *)&a6,
					    sizeof(a6), false);
		if (g.lst[0].fd >= 0) {
			g.lst[0].used = true;
			return;
		}
		memset(&a4, 0, sizeof(a4));
		a4.sin_family = AF_INET;
		a4.sin_addr.s_addr = htonl(INADDR_ANY);
		a4.sin_port = htons((uint16_t)shared.opt.port);
		g.lst[1].fd = make_listener(AF_INET, (struct sockaddr *)&a4,
					    sizeof(a4), false);
		if (g.lst[1].fd >= 0)
			g.lst[1].used = true;
	}

	if (!g.lst[0].used && !g.lst[1].used) {
		fprintf(stderr, "okvs: cannot listen on port %d: %s\n",
			shared.opt.port, strerror(errno));
		exit(1);
	}
}

/* One independent socket per group worker. Ownership remains here until
 * transferred to the worker; cleanup closes only untransferred descriptors. */
struct mc_group_listeners {
	unsigned count;
	int *fds;
};

static void group_listeners_close(struct mc_group_listeners *set)
{
	unsigned i;

	if (!set->fds)
		return;
	for (i = 0; i < set->count; i++)
		if (set->fds[i] >= 0)
			close(set->fds[i]);
	free(set->fds);
	set->fds = NULL;
	set->count = 0;
}

/* Option errors are fatal, not a reason to silently fall back to a socket
 * without the requested reuseport, interface binding or IPv6 semantics. */
static int make_group_listener(int family, const struct sockaddr *sa, socklen_t salen,
			       bool v6only, bool *option_error)
{
	int fd, one = 1, err;

	*option_error = false;
	fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0 ||
	    (shared.opt.bind_dev_set && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
		shared.opt.bind_dev, strlen(shared.opt.bind_dev) + 1) < 0) ||
	    (family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY,
		&(int){v6only}, sizeof(int)) < 0)) {
		*option_error = true;
		goto fail;
	}
	if (bind(fd, sa, salen) < 0 || listen(fd, 1024) < 0)
		goto fail;
	return fd;
fail:
	err = errno;
	close(fd);
	errno = err;
	return -1;
}

/* Resolve and bind once, then bind every other socket to that exact selected
 * endpoint. A later failure unwinds the entire group; no partial fallback. */
static int group_listeners_open(struct mc_group_listeners *set, unsigned n)
{
	struct sockaddr_storage selected;
	struct addrinfo hints = {0}, *res = NULL;
	socklen_t selected_len = sizeof(selected);
	bool option_error = false, v6only = shared.opt.bind_set;
	char portstr[8];
	int first = -1, family = AF_UNSPEC, saved = EINVAL, rc;
	unsigned i;

	if (!n || !shared.opt.port)
		return -EINVAL;
	set->fds = malloc(n * sizeof(*set->fds));
	if (!set->fds)
		return -ENOMEM;
	set->count = n;
	for (i = 0; i < n; i++)
		set->fds[i] = -1;
	snprintf(portstr, sizeof(portstr), "%d", shared.opt.port);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;
	hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV;
	rc = getaddrinfo(shared.opt.bind_set ? shared.opt.bind : NULL, portstr, &hints, &res);
	if (!rc && res) {
		family = res->ai_family;
		first = make_group_listener(family, res->ai_addr, res->ai_addrlen, v6only, &option_error);
		if (first < 0)
			saved = errno;
		freeaddrinfo(res);
	}
	if (first < 0 && !shared.opt.bind_set && !option_error) {
		struct sockaddr_in6 a6 = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_ANY_INIT,
			.sin6_port = htons((uint16_t)shared.opt.port) };
		struct sockaddr_in a4 = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY),
			.sin_port = htons((uint16_t)shared.opt.port) };

		family = AF_INET6;
		v6only = false;
		first = make_group_listener(family, (struct sockaddr *)&a6, sizeof(a6), false, &option_error);
		if (first < 0) {
			saved = errno;
			if (!option_error) {
				family = AF_INET;
				first = make_group_listener(family, (struct sockaddr *)&a4, sizeof(a4), false, &option_error);
				if (first < 0)
					saved = errno;
			}
		}
	}
	if (first < 0)
		goto fail;
	set->fds[0] = first;
	if (getsockname(first, (struct sockaddr *)&selected, &selected_len) < 0) {
		saved = errno;
		goto fail;
	}
	for (i = 1; i < n; i++) {
		set->fds[i] = make_group_listener(family, (struct sockaddr *)&selected, selected_len, v6only, &option_error);
		if (set->fds[i] < 0) {
			saved = errno;
			goto fail;
		}
	}
	return 0;
fail:
	group_listeners_close(set);
	return -saved;
}

static int group_listener_take(struct mc_group_listeners *set, unsigned id, struct mc_listener *out)
{
	if (id >= set->count || set->fds[id] < 0)
		return -EINVAL;
	out->fd = set->fds[id];
	out->used = true;
	set->fds[id] = -1;
	return 0;
}

static void on_signal(int sig)
{
	(void)sig;
	atomic_store_explicit(&shared.stop, 1, memory_order_relaxed);
	g.interrupt_flag = 1;
	g.tick = 1;
}

static void on_usr1(int sig)
{
	(void)sig;
	atomic_store_explicit(&shared.dump, 1, memory_order_relaxed);
	atomic_store_explicit(&shared.dump_notify, 1, memory_order_relaxed);
	g.interrupt_flag = 1;
	g.tick = 1;
}

static bool claim_dump(void)
{
	return atomic_exchange(&shared.dump, 0) != 0;
}

/*
 * What okvs thinks is going on, for a run that stopped answering: SIGUSR1 prints it to stderr at the next turn of the
 * loop (the signal also ends a wait in the ring, so a loop that sleeps wakes for it). apps/okvs/stall_snapshot.sh asks
 * for it together with what the kernel says. One line each, prefixed, so that a log can be searched for them.
 */
static void dump_state(FILE *f)
{
	struct dp_counters ct;
	struct dp_stat st;
	const struct mc_conn *c;
	unsigned int n = 0;
	int i;

	dp_counters(g.dp, &ct);
	fprintf(f, "okvs-state: uptime %lds connections %llu total %llu items %u logical_bytes %llu live_handles %u\n",
		(long)(time(NULL) - shared.st.start), (unsigned long long)shared.st.curr_connections,
		(unsigned long long)shared.st.total_connections, index_items(),
		(unsigned long long)current_occupancy(), shared.live_handles);
	for (i = 0; i < 2; i++)
		if (g.lst[i].used)
			fprintf(f, "okvs-state: listener %d fd %d unarmed %d\n", i, g.lst[i].fd, g.lst[i].rearm);
	fprintf(f, "okvs-state: accepts ended %llu rearmed %llu\n",
		(unsigned long long)shared.st.accepts_ended, (unsigned long long)shared.st.accept_rearms);
	fprintf(f, "okvs-state: ring sqes %llu cqes %llu enters %llu submits %llu inspects %llu takes %llu skips %llu "
		"pressure_events %llu cleanup_pending %u\n",
		(unsigned long long)ct.sqes, (unsigned long long)ct.cqes, (unsigned long long)ct.enters,
		(unsigned long long)ct.submits, (unsigned long long)ct.inspects, (unsigned long long)ct.takes,
		(unsigned long long)ct.skips, (unsigned long long)ct.pressure_events, cleanup_pending_display());
	if (dp_stat(g.dp, &st) == 0)
		fprintf(f, "okvs-state: store backing_bytes %llu objects %u streams %u extents %u memory_mode %u charge_scale %u\n",
			(unsigned long long)st.backing_bytes, st.objects, st.streams, st.extents, st.memory_mode, charge_scale_shown());
	fprintf(f, "okvs-state: recovery active %d inflight_takes %u waiting %u pending_bytes %llu\n", shared.recovery_active,
		shared.inflight_takes, shared.waiting_demand, (unsigned long long)shared.pending_bytes);
	fprintf(f, "okvs-state: recovery-steps idle %u frees_pending %u wake %llu timed_wait %d\n", shared.rec_idle, cleanup_pending_display(),
		(unsigned long long)g.wake, g.rec_tick);
	for (c = g.conns; c; c = c->next, n++) {
		if (n >= 64)
			continue;
		fprintf(f, "okvs-state: conn fd %d state %u take %d inspect %d skips %u+%u sends %u data_len %u waiting %d "
			"blocked %d closing %d stalled %d retry_wait %d held %d retries %u\n", dp_conn_fd(c->dc), c->state,
			c->take_armed, c->insp_armed, c->sk_n, c->skipq_n, c->pending_sends, c->data_len, c->waiting,
			c->blocked, c->closing, c->pressure_stalled, c->retry_wait, c->take_held, c->retries);
	}
	if (n > 64)
		fprintf(f, "okvs-state: and %u more connections\n", n - 64);
	fflush(f);
}

static uint64_t page_up(uint64_t n, uint64_t page)
{
	return (n + page - 1) / page * page;
}

/* The largest value that compaction copies, in the pages it fills: --compact-max, else --max-item and not more than 1/64 of the store. */
static uint64_t compact_max_pages(uint64_t mem, uint64_t page)
{
	uint64_t n = shared.opt.compact_max;

	if (!n) {
		n = mem / MC_COMPACT_FRACTION;
		if (shared.opt.max_item < n)
			n = shared.opt.max_item;
	}
	return n < page ? page : page_up(n, page);
}

/* What one compaction pass charges for an object of dense bytes (a multiple of the page): its pages, the records of the copy and a page. */
static uint64_t compact_pass_bytes(uint64_t dense, uint64_t page)
{
	return page_up(dense + dense / MC_COMPACT_RECORDS, page) + page;
}

/*
 * What okvs asks of the library, from its options: the library's own limits are decided here, and main() and the tests that open
 * a real library use this one function.
 *
 * The named backend. The library's defaults keep mem/16 (at least 4 MiB) for compaction, 4 MiB for replies, and put the kernel's
 * forwarding watermarks at 90% and 80% of what is left. okvs asks for what it needs instead (MC_REPLY_RESERVE, and the pass of the
 * largest object that compaction takes, a page without compaction: see the comment at their constants), and for the watermarks at the
 * top of the capture limit, a page apart, so that nothing is marked forward-only, and no mode of the kernel's is entered, before the
 * store is full. The capture limit, which okvs evicts against (okvs_set_limits), is then --mem less the two: at 64 MiB 93.7% of it
 * without compaction, 92.1% with; at 1 GiB 99.6%, 98.0%; at 16 GiB 99.98%, 99.9%. --reply-reserve, --compact-max and --watermarks ask
 * for others.
 *
 * The copy backend has no store to compact, nothing to reserve and no kernel to keep a band for, and okvs gives it the whole of
 * --mem (okvs_set_limits). So that the library does not decide first, its headroom and its reserve are a page each, which makes its
 * allowance --mem less two pages (a take is parked, and a value made forwarding-only, only past it), and its watermarks are at the
 * top of the allowance. --reply-reserve, --compact-max and --watermarks are the named store's, and are not passed.
 */
static void okvs_dp_cfg(struct dp_cfg *cfg)
{
	uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
	uint64_t mem = page_up(shared.opt.mem, page);

	memset(cfg, 0, sizeof(*cfg));
	cfg->backend = shared.opt.backend;
	if (shared.opt.mapped) {
		cfg->maio.dev = shared.opt.maio_dev;
		cfg->maio.area_bytes = shared.opt.maio_area;
	}
	cfg->mem = shared.opt.mem;
	cfg->rx_buf = shared.opt.rx_buf;
	cfg->max_object_size = 64u << 20;
	if (shared.opt.max_item > cfg->max_object_size)
		cfg->max_object_size = (uint32_t)shared.opt.max_item;
	shared.max_obj = cfg->max_object_size;
	cfg->auto_compact = shared.opt.auto_compact;
	if (shared.opt.backend == DP_BACKEND_COPY) {
		cfg->compact_headroom = page;
		cfg->reply_reserve = page;
		if (mem > 4 * page) {		/* a store of less than four pages is the library's to refuse */
			cfg->high_watermark = mem - 2 * page;
			cfg->low_watermark = mem - 3 * page;
		}
		return;
	}
	{
		uint64_t cmax = compact_max_pages(mem, page);

		cfg->reply_reserve = page_up(shared.opt.reply_reserve ? shared.opt.reply_reserve : MC_REPLY_RESERVE, page);
		cfg->compact_headroom = shared.opt.auto_compact ? compact_pass_bytes(cmax, page) : page;
		if (shared.opt.auto_compact)
			cfg->compact_max_temporary = cmax;
		if (shared.opt.watermarks_set) {
			cfg->high_watermark = shared.opt.wm_hi;
			cfg->low_watermark = shared.opt.wm_lo;
		} else if (mem > cfg->compact_headroom + cfg->reply_reserve + 3 * page) {
			uint64_t top = mem - cfg->compact_headroom - cfg->reply_reserve;	/* the capture limit */

			cfg->high_watermark = top;
			cfg->low_watermark = top - page;
		}
	}
}

/* Never infer effective MAIO capacity from the requested configuration. */
static int report_worker_maio(unsigned id, FILE *out)
{
	size_t len = 0;
	const void *area;

	if (!shared.opt.mapped)
		return 0;
	area = dp_maio_area(g.dp, &len);
	if (!area || !len)
		return -ENODATA;
	if (fprintf(out, "okvs_maio worker=%u dev=%s area_effective=%zu\n",
		    id, shared.opt.maio_dev, len) < 0 || fflush(out) == EOF)
		return -EIO;
	return 0;
}

#ifndef OKVS_NO_MAIN
#include "worker_group.h"
/* The calling thread owns its TLS worker for the entire event loop and drain. */
static int server_worker_loop(void)
{
	int i;

	while (!shared.stop) {
		int n;

		if (claim_dump()) {
			dump_state(stderr);
		}
		n = server_run_once();
		if (n < 0) {
			if (n == -EINTR)
				continue;
			return n;
		}
	}

	/* Drain: close every connection, wait for the terminal events. */
	g.draining = true;
	for (i = 0; i < 2; i++) {
		if (g.lst[i].used) {
			close(g.lst[i].fd);
			g.lst[i].used = false;
			g.lst[i].rearm = false;
		}
	}
	while (g.conns) {
		struct mc_conn *c, *next;

		for (c = g.conns; c; c = next) {
			next = c->next;
			close_conn(c);
		}
		{
			int n = server_run_once();

			if (n < 0 && n != -EINTR)
				return n;
		}
	}
	return 0;
}

struct group_server {
	struct dp_group *group;
	struct mc_group_listeners listeners;
	_Atomic bool retained_member;
};

static int group_thread_create(pthread_t *thread, void *(*fn)(void *), void *arg)
{
	return pthread_create(thread, NULL, fn, arg);
}

static int group_attach(void *p, unsigned id, void **member)
{
	struct group_server *s = p;
	struct dp *dp = NULL;
	int rc;

	if (shared.opt.worker_cpu_count) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		CPU_SET(shared.opt.worker_cpus[id], &cpus);
		if (sched_setaffinity(0, sizeof(cpus), &cpus) < 0)
			return -errno;
	}
	rc = dp_group_attach(s->group, &dp);
	*member = dp;
	return rc;
}

static int group_prepare(void *p, unsigned id, void *member)
{
	struct group_server *s = p;
	int rc;

	g.dp = member;
	#ifdef OKVS_GROUP_NATIVE_TEST
	g.native_id = id;
	if ((int)id == native_fail_prepare) {
		fprintf(stderr, "OKVS_GROUP_NATIVE inject_prepare=%u\n", id);
		fflush(stderr);
		return -EIO;
	}
	#endif
	rc = report_worker_maio(id, stderr);
	if (rc)
		return rc;
	rc = group_listener_take(&s->listeners, id, &g.lst[0]);
	if (rc)
		return rc;
	/* No worker begins processing before all preparations finish. */
	if (id == 0)
		okvs_set_limits();
	#ifdef OKVS_GROUP_NATIVE_TEST
	fprintf(stderr, "OKVS_GROUP_NATIVE ready=%u tid=%ld\n", id, (long)gettid());
	fflush(stderr);
	#endif
	return 0;
}

/* Called before taking lifecycle: another member may be stuck in dp_close
 * while holding it. No other thread can safely reclaim this worker's CQEs. */
static void group_abort_fatal(struct group_server *s)
{
	(void)s;
	_Exit(EXIT_FAILURE);
}

static int group_run_worker(void *p, unsigned id, void *member)
{
	int i, rc;

	(void)id;
	(void)member;
	#ifdef OKVS_GROUP_NATIVE_TEST
	if ((int)id == native_hang_close)
		return 0;
	#endif
	for (i = 0; i < 2; i++)
		if (g.lst[i].used)
			accept_arm(&g.lst[i]);
	rc = server_worker_loop();
	if (rc)
		group_abort_fatal(p);
	publish_dp_counters();
	return rc;
}

static void group_close_worker(void *p, unsigned id, void *member)
{
	struct group_server *s = p;
	int i;

	(void)id;
	#ifdef OKVS_GROUP_NATIVE_TEST
	if ((int)id == native_hang_close) {
		fprintf(stderr, "OKVS_GROUP_NATIVE hang_close=%u\n", id);
		fflush(stderr);
		atomic_store(&native_peer_in_close, 1);
		for (;;)
			pause();
	}
	#endif
	/* A peer may be stuck forever in reap or close. Do not wait for the
	 * supervisor's joins when this ring cannot drain its producing requests. */
	if (g.conns)
		group_abort_fatal(s);
	for (i = 0; i < 2; i++)
		if (g.lst[i].used) {
			close(g.lst[i].fd);
			g.lst[i].used = false;
		}
	while (g.sendreq_freelist) {
		struct mc_sendreq *next = g.sendreq_freelist->next;

		free(g.sendreq_freelist);
		g.sendreq_freelist = next;
	}
	/* A failed close can leave kernel-visible requests and shared values
	 * quarantined. Do not let the coordinator free the shared index or the
	 * group after that failure, even if the connection list was empty. */
	if (dp_close_checked(member))
		group_abort_fatal(s);
}

static void group_require_drained(const struct group_server *s)
{
	if (atomic_load(&s->retained_member)) {
		_Exit(EXIT_FAILURE);
	}
}

static int group_finish(struct group_server *s, int rc)
{
	int close_rc;

	group_require_drained(s);
	/* The coordinator remains alive until the shared index releases values. */
	kv_index_free(shared.idx);
	shared.idx = NULL;
	free(shared.vtab);
	shared.vtab = NULL;
	close_rc = dp_group_close(s->group);
	if (close_rc && !rc)
		rc = close_rc;
	shared.group = NULL;
	return rc;
}

static bool group_stopping(void *p) { (void)p; return atomic_load(&shared.stop) != 0; }
static void group_stop(void *p) { (void)p; atomic_store(&shared.stop, 1); }
static void group_interrupt(void *p, pthread_t thread) { (void)p; pthread_kill(thread, SIGUSR2); }
static bool group_notify(void *p) { (void)p; return atomic_exchange(&shared.dump_notify, 0) != 0; }
static void on_worker_wake(int sig) { (void)sig; g.interrupt_flag = 1; g.tick = 1; }

static int group_server_run(const struct dp_cfg *cfg)
{
	static const struct mc_wg_ops ops = {
		.create = group_thread_create, .attach = group_attach, .prepare = group_prepare,
		.run = group_run_worker, .close = group_close_worker, .stopping = group_stopping,
		.stop = group_stop, .interrupt = group_interrupt, .notify = group_notify,
	};
	struct group_server server = {0};
	struct sigaction sa = { 0 };
	int rc;

	shared.idx = kv_index_new(1024);
	if (!shared.idx)
		return -ENOMEM;
	kv_index_set_drop(shared.idx, version_drop_begin);
	kv_index_set_drop_done(shared.idx, version_drop_done);
	kv_index_set_copy_overhead(shared.idx, shared.opt.copy_overhead);
	shared.st.start = time(NULL);
	rc = group_listeners_open(&server.listeners, (unsigned)shared.opt.workers);
	if (rc)
		goto out_index;
	rc = dp_group_open(cfg, &server.group);
	if (rc)
		goto out_index;
	shared.group = server.group;
	sa.sa_handler = on_worker_wake;
	sigaction(SIGUSR2, &sa, NULL);
	rc = mc_wg_run((unsigned)shared.opt.workers, &ops, &server);
	rc = group_finish(&server, rc);
out_index:
	if (shared.idx) {
		kv_index_free(shared.idx);
		shared.idx = NULL;
	}
	group_listeners_close(&server.listeners);
	return rc;
}

int main(int argc, char **argv)
{
	struct dp_cfg cfg;
	struct sigaction sa;
	int i;

	#ifdef OKVS_GROUP_NATIVE_TEST
	fprintf(stderr, "OKVS_GROUP_NATIVE TESTBUILD operator-only\n");
	fflush(stderr);
	native_fail_prepare = native_env_id("OKVS_NATIVE_FAIL_PREPARE");
	native_fail_reap = native_env_id("OKVS_NATIVE_FAIL_REAP");
	native_hang_close = native_env_id("OKVS_NATIVE_HANG_CLOSE");
	native_hold_worker = native_env_id("OKVS_NATIVE_HOLD_WORKER");
	native_hold_path = getenv("OKVS_NATIVE_HOLD_PATH");
	native_trace_budget = getenv("OKVS_NATIVE_TRACE_BUDGET") != NULL;
	#endif
	parse_options(argc, argv, &shared.opt);
	if (shared.opt.workers == 1 && shared.opt.worker_cpu_count) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		CPU_SET(shared.opt.worker_cpus[0], &cpus);
		if (sched_setaffinity(0, sizeof(cpus), &cpus) < 0) {
			fprintf(stderr, "okvs: cannot pin worker to CPU %d: %s\n",
				shared.opt.worker_cpus[0], strerror(errno));
			return 1;
		}
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sa.sa_handler = on_usr1;
	sigaction(SIGUSR1, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	okvs_dp_cfg(&cfg);
	if (shared.opt.workers > 1) {
		int rc = group_server_run(&cfg);

		if (rc)
			fprintf(stderr, "okvs: worker group failed: %s (%d)\n", strerror(-rc), rc);
		return rc ? 1 : 0;
	}
	if (shared.opt.backend == DP_BACKEND_COPY && (shared.opt.watermarks_set || shared.opt.reply_reserve || shared.opt.compact_max))
		fprintf(stderr, "okvs: --watermarks, --reply-reserve and --compact-max are the named backend's store's; the copy backend evicts at --mem\n");

	int open_rc = dp_open(&cfg, &g.dp);
	if (open_rc < 0) {
		fprintf(stderr, "okvs: dp_open failed: %s (%d)\n", strerror(-open_rc), open_rc);
		return 1;
	}
	open_rc = report_worker_maio(0, stderr);
	if (open_rc) {
		fprintf(stderr, "okvs: mapped worker has no readable MAIO area (%d)\n", open_rc);
		dp_close(g.dp);
		return 1;
	}
	okvs_set_limits();
	shared.idx = kv_index_new(1024);
	if (!shared.idx) {
		fprintf(stderr, "okvs: kv_index_new failed\n");
		return 1;
	}
	kv_index_set_drop(shared.idx, version_drop_begin);
	kv_index_set_drop_done(shared.idx, version_drop_done);
	kv_index_set_copy_overhead(shared.idx, shared.opt.copy_overhead);
	shared.st.start = time(NULL);

	setup_listeners();
	for (i = 0; i < 2; i++) {
		if (g.lst[i].used)
			accept_arm(&g.lst[i]);
	}

	int loop_rc = server_worker_loop();
	if (loop_rc && g.conns) {
		_Exit(EXIT_FAILURE);
	}

	/* dp.h: the caller releases its value references before dp_close.
	 * kv_index_free drops every entry's reference, so the store is empty
	 * when the ring and the opaque store are torn down. */
	kv_index_free(shared.idx);
	assert(!shared.live_versions && !shared.live_bytes && !shared.pending_bytes);
	assert(!shared.kern_versions && !shared.kern_pages && !shared.kern_bytes);
	assert(!shared.live_handles && !shared.held_ref_bytes && !shared.held_copy_bytes && !shared.held_overhead_bytes);
	free(shared.vtab);
	dp_close(g.dp);

	while (g.sendreq_freelist) {
		struct mc_sendreq *r = g.sendreq_freelist->next;

		free(g.sendreq_freelist);
		g.sendreq_freelist = r;
	}
	return loop_rc ? 1 : 0;
}
#endif
