/* SPDX-License-Identifier: MIT */
/*
 * libdp: one stream interface over the kernel's data paths.
 *
 * The opaque ABI (Documentation/userspace-api/io_uring-opaque.rst at
 * 875cf36709ca) is the model: an application owns absolute stream offsets,
 * inspects available header bytes, declares the ranges it keeps or skips,
 * and sends held values by reference in framed sends admitted in protocol
 * order. The other backends emulate these semantics, so a parser written
 * against this header runs unchanged on every data path.
 *
 * Threading: one struct dp per thread. Group values alone support concurrent
 * reference get/put; a caller must already hold a reference when getting one.
 *
 * Every call that names a tag completes asynchronously through dp_reap()
 * with that tag; the library never interprets tags. Calls return 0 when the
 * request is staged, -EBUSY when the ring or the request cap is full (submit,
 * reap, retry), -EINVAL for bad arguments and -ENOTCONN on a closed
 * connection. Blocking calls are dp_reap(wait=true),
 * dp_reap_interruptible(wait=true), dp_stat(), and the explicitly enabled
 * dp_reap_until()/dp_enable_reap_until() probe described below.
 */
#ifndef LIBDP_DP_H
#define LIBDP_DP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <time.h>

enum dp_backend {
	DP_BACKEND_COPY = 1,	/* io_uring RECV into a buffer; SENDMSG; the conventional path */
	DP_BACKEND_OPAQUE,	/* OPAQUE_OBJ: payload held in the kernel by handle */
};

struct dp;
struct dp_group;
struct dp_conn;
struct dp_value;
struct dp_vsend;

/* One completion. Same layout as the ring's; flags are DP_EV_*. */
struct dp_event {
	uint64_t tag;
	int32_t res;
	uint32_t flags;
	uint64_t extra[2];
};

/* Event flags. */
#define DP_EV_MORE		(1u << 0)	/* connection, accept and receive-stream events: still live */
#define DP_EV_EOF		(1u << 1)	/* connection event: no more bytes will arrive */
#define DP_EV_PRESSURE		(1u << 2)	/* connection event: res == -ENOBUFS; extra[1] = first unread offset */
#define DP_EV_CONSUMED		(1u << 3)	/* send event: this send took the value (last) */
#define DP_EV_FORWARD_ONLY	(1u << 4)	/* take event: admitted under memory pressure; forward and release promptly */
#define DP_EV_MAPPED		(1u << 5)	/* take event: every byte of the value is in the area of the MAIO instance the store binds */

/* Limits shared by every backend (the opaque ABI's). */
#define DP_INSPECT_MAX		(64u * 1024u)	/* bytes per dp_inspect / dp_read */
#define DP_FRAME_MAX		(64u * 1024u)	/* prefix + suffix per dp_send */
#define DP_SENDV_MAX		1024u		/* ranges per dp_sendv (IORING_OPAQUE_SEND_VEC_MAX) */

/*
 * Binds the opaque backend's store to a MAIO instance, the kernel-allocated receive area of io_uring zero-copy
 * receive on a NIC without header/data split or flow steering (Documentation/networking/iou-zcrx.rst, "MAIO mode";
 * Documentation/userspace-api/io_uring-opaque.rst, "Stores in the area of a MAIO instance"). The object interface
 * does not change. What changes: a bound store keeps every byte it captures in the area, which this process maps
 * read-write, so a value can be read (and written) in place (dp_value_extents()); the take event of such a value
 * carries DP_EV_MAPPED. libdp registers the instance on this dp's ring and never posts RECV_ZC.
 *
 * The configuration is off, and the dp behaves as it always did, unless dev, nodev or import_fd is set. It needs
 * the opaque backend and a kernel with MAIO mode, and registering needs CAP_NET_ADMIN (and memlock for the area and
 * the refill ring, on top of the store's budget). dp_open() restarts every receive queue of dev while it registers,
 * so register before the first connection. It fails with the errno of the kernel (EINVAL: no MAIO mode in this
 * kernel; EPERM; ENOMEM: memlock; ENODEV; EEXIST: the device has a provider already, after waiting up to 3 s for an
 * earlier instance to go away; ENETDOWN; EBUSY; EOPNOTSUPP), after saying what it means on stderr. dp_close()
 * unregisters nothing: the exit of the ring takes the provider off the queues, and the store ends before the instance.
 */
struct dp_maio_cfg {
	const char *dev;	/* the interface to register on; NULL: no instance and no binding (the default) */
	uint64_t area_bytes;	/* the area: a multiple of the page size; 0 = 64 MiB; 0 with import_fd (the kernel decides) */
	uint32_t rq_entries;	/* refill ring entries, a power of two up to 32768; 0 = 4096. The ring exists for the
				 * kernel's counters (dp_maio_stat()): the dp never receives, so never refills; 0 with import_fd */
	int import_fd;		/* > 0: do not register, import the instance that another ring exported (ZCRX_CTRL_EXPORT
				 * on dp_maio_fd() of its dp); the area only, no counters. <= 0: register here */
	bool nodev;		/* tests: ZCRX_REG_NODEV | ZCRX_REG_MAIO, no device, every byte is copied into the area */
};

struct dp_cfg {
	enum dp_backend backend;
	/* The budget. Opaque: hard_limit (page aligned). Copy: the limit dp_stat reports against. */
	uint64_t mem;
	/* Opaque store policy; 0 selects the defaults of DESIGN.md section 2.7. */
	uint64_t compact_headroom;
	uint64_t reply_reserve;
	uint64_t high_watermark;
	uint64_t low_watermark;
	/* 0: 64 MiB, a default and not a cap: any size up to INT_MAX, the kernel's bound, is passed on. */
	uint32_t max_object_size;
	bool auto_compact;
	/* With auto_compact, zero selects mem/s, mem, and compact_headroom. */
	uint64_t compact_bytes_per_second;
	uint64_t compact_burst_bytes;
	uint64_t compact_max_temporary;
	/* Copy backend: per-connection receive buffer; 0 = 256 KiB. */
	uint32_t rx_buf;
	/* Ring sizes; 0 = 4096 and 16384. Outstanding requests stay below cq/2 (erratum E08). */
	uint32_t sq_entries;
	uint32_t cq_entries;
	/* Opaque backend: bind the store to a MAIO instance. Zero (the default) binds nothing. */
	struct dp_maio_cfg maio;
	/*
	 * By default dp_open() makes a table of registered files in the ring (a slot for each descriptor the process may open, at most
	 * 65,536), dp_conn_open() puts the connection's socket in a slot, and the connection's requests name that slot
	 * (IOSQE_FIXED_FILE) instead of the descriptor: the kernel then looks the file up and lets it go without the reference
	 * count a descriptor costs on every request. See dp_conn_open() for what that means for the descriptor. Where it cannot be
	 * done (a kernel without registered files, no table, no free slot, an error from the kernel) the connection uses its
	 * descriptor as it always did, and dp_conn_fixed() says which. true turns it off for this dp: to measure what it saves.
	 */
	bool no_fixed_file;
};

/*
 * A framed send: generated prefix, a range of a held value, generated suffix,
 * one completion with the bytes queued in res. value == NULL sends a
 * generated-only reply through the same ordered queue. The library copies
 * prefix and suffix before returning, so the caller may reuse them.
 *
 * last: the caller's one reference to value is transferred to the library,
 * which consumes the value with this send (opaque: SEND_LAST when exclusive
 * on a standalone dp; a group member always uses a reusable kernel send).
 * The caller
 * must not touch value afterwards. The completion carries DP_EV_CONSUMED
 * when the kernel took it; when it did not (rejected before admission) the
 * library releases the value itself.
 *
 * more: more sends on this connection follow at once, so the bytes may be
 * held (MSG_MORE) until a send without it. It changes when TCP pushes the
 * bytes, never which bytes or in what order. Set it on every send of a
 * batch but the last; a send without it pushes what is held, and so do
 * shutdown and close, so a batch must not end on a send that has it. Clear
 * (the default) ends every send with TCP's ordinary push. Opaque: MSG_MORE
 * in the OBJ_SEND's msg_flags; copy: in the SENDMSG's.
 */
struct dp_frame {
	const void *prefix;
	uint32_t prefix_len;
	struct dp_value *value;
	uint64_t off;
	uint32_t len;
	const void *suffix;
	uint32_t suffix_len;
	bool last;
	bool more;
};

/* One range of a held value in a vectored send. */
struct dp_range {
	struct dp_value *value;
	uint64_t off;
	uint32_t len;
};

/*
 * A vectored send: the prefix, n ranges of held values in order, the suffix,
 * as one send with one completion (res = the bytes queued, prefix + every
 * range + suffix, or -errno). A range is [off, off + len) of a value, len >= 1;
 * one value may appear in several ranges. Where dp_send moves one range, a
 * vector moves n in one kernel send, so what a send costs is paid once per
 * vector (opaque: one request, one SQE, one socket lock and one push; copy: one
 * SENDMSG of prefix + n + suffix iovecs). Order, failure and cancellation are
 * dp_send's: frames on a connection complete in the order admitted, and a failed
 * one cancels those admitted after it. The library copies the prefix, the suffix
 * and the ranges array, so the caller may reuse them.
 *
 * n is 1..DP_SENDV_MAX, prefix + suffix at most DP_FRAME_MAX and the whole
 * frame at most INT32_MAX bytes; a range outside its value or empty is as bad
 * (-EINVAL). A generated-only reply is a dp_send. On the opaque backend a
 * userspace-backed value (dp_value_from_buf) cannot be a range: -EINVAL.
 *
 * last: the caller's references are transferred, one per range (a value in
 * three ranges transfers three), and the values must not be touched afterwards.
 * The completion carries DP_EV_CONSUMED when the kernel took every value; when
 * it did not, the library releases the references itself. Opaque: SEND_LAST is
 * set only when the vector is every value's only holder (its references equal
 * the ranges naming it); otherwise the values are sent reusably and the
 * objects are freed with their last reference, as for a shared last in dp_send.
 * Group members always use reusable kernel sends, regardless of reference count.
 * A negative return transfers nothing, with or without last.
 *
 * more: as in dp_frame, for the one send the vector is.
 */
struct dp_vframe {
	const void *prefix;
	uint32_t prefix_len;
	const struct dp_range *ranges;
	unsigned int n;
	const void *suffix;
	uint32_t suffix_len;
	bool last;
	bool more;
};

struct dp_stat {
	uint64_t backing_bytes;		/* opaque: kernel backing; group COPY: buffer capacity; standalone COPY: bytes_held */
	uint64_t bytes_held;		/* sum of live value lengths, both backends */
	uint64_t copied_bytes;		/* opaque: capture copies; copy: every byte copied out of the receive buffer */
	uint64_t compacted_bytes;
	uint64_t framing_bytes;
	uint64_t hard_limit;
	uint32_t objects;
	uint32_t streams;
	uint32_t extents;		/* opaque: the records the store holds (a value is one or more); copy: 0 */
	uint32_t memory_mode;		/* 0 normal, 1 lowmem */
};

/* Counters the experiments read; all monotonically increasing.
 * Copy categories: copied_bytes in dp_stat is copy_value_bytes +
 * copy_inspect_bytes. Assert the category you mean, not the sum. */
struct dp_counters {
	uint64_t inspects, takes, skips, reads;
	uint64_t frames, frames_generated, send_bytes;
	uint64_t submits, enters, sqes, cqes;
	uint64_t pressure_events, evictions_requested, cancels;
	uint64_t values_created, values_released;
	/* Split copy categories. copy_value_bytes: bytes that arrived into
	 * value storage (the direct socket-to-value receive plus moves out
	 * of the receive buffer); copy_inspect_bytes: bytes copied into
	 * inspect destinations; copy_read_bytes: dp_read copies. */
	uint64_t copy_value_bytes, copy_inspect_bytes, copy_read_bytes;
};

/* ---- lifecycle ---- */

/* An auto-compaction setup failure can leave a setup request unretired.
 * In that case dp_open reports quarantine on stderr and retains its state;
 * the worker must exit rather than attempt recovery in the same process. */
int dp_open(const struct dp_cfg *cfg, struct dp **out);
/* Setup-only shared namespace. Serialize group_open/attach/close and member
 * dp_close calls externally. Each attached dp remains owned by one thread.
 * Opaque workers import one coordinator store and, if configured, one MAIO
 * instance. COPY workers share one capture allowance including receive
 * buffers, reserved takes, values and restored buffers. COPY reserves the
 * requested bytes before allocating, then checks malloc_usable_size rounding
 * before publishing the committed capacity. Admission is serialized through
 * allocation; failed candidates do not change statistics or send a wakeup. This bounds
 * admitted buffer capacity, not transient allocator overhead, metadata or
 * the process's physical memory. Group values outlive
 * their creator and may be referenced across threads with get/put. Every dp
 * operation, including submits/reaps and closing, is owner-thread-only.
 * A last put queues cleanup and wakes members blocked in libdp reap; the
 * member owner progresses its own ring. group_close drains queued cleanup
 * after all members close. Each member registers its eventfd with its ring
 * using IORING_REGISTER_EVENTFD (not ASYNC). On the target kernel, deferred
 * local task-work arrival signals this eventfd even without a CQ tail change;
 * the owner drains the eventfd and enters GETEVENTS before waiting again.
 * Failure to register prevents attachment; this source contract has not been
 * qualified on every kernel.
 * Finish and reap all value-producing requests before closing their member: otherwise
 * an undelivered caller reference cannot be recovered from the discarded event.
 * group_close returns -EBUSY while members or externally held values remain;
 * in that case it remains usable. Any other group_close failure is fatal:
 * it may quarantine live state, so the worker must exit without using the
 * group or freeing/reusing memory potentially named by its requests. */
int dp_group_open(const struct dp_cfg *cfg, struct dp_group **out);
int dp_group_attach(struct dp_group *group, struct dp **out);
int dp_group_close(struct dp_group *group);
/* Closes every connection and drains the ring. On a standalone dp, values and
 * prepared vectors still held are released with a message on stderr. A group
 * value instead outlives its member; prepared vectors remain member-local. */
/* On fatal CQ loss, a STREAM_STAT protocol failure, or when a drain stops while requests or connections remain
 * unretired, close closes the ring but deliberately retains libdp-owned
 * state: ring teardown may be asynchronous. This is not successful cleanup.
 * The worker must exit without using the dp or freeing/reusing any buffers
 * potentially named by pending requests, including caller-owned buffers;
 * process exit reclaims them. Do not continue group teardown in the same
 * worker after this failure. */
/* Returns 0 only after complete drain and successful observed cleanup, or a
 * negative errno on quarantine or an observed cleanup/close failure. NULL is
 * -EINVAL. A failed close is fatal to the worker; do not use dp afterwards. */
int dp_close_checked(struct dp *dp);
/* Compatibility wrapper: same close, discarding its status. NULL is a no-op. */
void dp_close(struct dp *dp);
enum dp_backend dp_backend(const struct dp *dp);
/* The ring descriptor, for poll()ing from another loop. */
int dp_fd(const struct dp *dp);

/* Read-only effective limits after defaults and alignment. Capture excludes
 * compact headroom and the protected reply reserve. max_requests is half the
 * actual CQ, or a lower limit required by a legacy kernel. This admission
 * bound reserves CQ headroom but does not prevent multishot CQEs filling it;
 * applications must drain completions and handle terminal errors. No STAT. */
struct dp_limits {
	uint64_t hard_limit, capture, compact_headroom, reply_reserve;
	uint64_t high_watermark, low_watermark;
	uint32_t max_requests;
};
void dp_limits(const struct dp *dp, struct dp_limits *out);
/* Local cleanup, or for a group an upper bound on all members' garbage,
 * opaque FREEs and closing COPY connections. Handoffs may overlap. UINT_MAX
 * also denotes a sticky failed or unknown FREE outcome; reap reports its
 * error after queued events. Successful FREE removes the handle, not
 * necessarily its physical backing or deferred kernel garbage collection. */
unsigned int dp_cleanup_pending(const struct dp *dp);
/* Minimum capture allocation needed to resume this connection. COPY returns
 * its parked take length, or zero once admitted. OPAQUE reports what the kernel's collector
 * waits for: a page and, when the stream has no block to take a chunk from, the 4 KiB block
 * that is charged with it. It is let in when both fit and not when only the page does, so a
 * stall is not over at a page of room. A compound page widens the wait to its own size: keep a
 * margin. Compare fresh STAT backing and dp_limits.capture; a past
 * pressure event alone does not mean the connection is still quota-blocked. */
uint64_t dp_capture_need(const struct dp_conn *c);

/* ---- accepting ---- */

/*
 * Multishot accept on a listening socket. One event per accepted socket:
 * res = the new fd (TCP_NODELAY set) with DP_EV_MORE; a final event without
 * DP_EV_MORE carries -errno and must be re-armed by the caller.
 */
int dp_accept(struct dp *dp, int listen_fd, uint64_t tag);

/* ---- connections ---- */

/*
 * Attach a connected TCP socket. The connection's events carry tag:
 *   res 0, DP_EV_MORE:                     ready (opaque: the stream token exists)
 *   res -ENOBUFS, DP_EV_MORE|DP_EV_PRESSURE: the store is full; extra[1] = first
 *                                          unread stream offset; release values,
 *                                          collection resumes by itself (the
 *                                          notification is coalesced; recovery
 *                                          needs no reply to the library)
 *   res 0, DP_EV_MORE|DP_EV_EOF:           the peer closed; pending takes fail
 *   res -errno, DP_EV_MORE:                a receive error ended the stream; the
 *                                          connection still needs dp_conn_close()
 *                                          (opaque: the stream token is live, but
 *                                          when the attach itself failed there is no
 *                                          stream: the close then sends no
 *                                          STREAM_CLOSE, and the terminal event
 *                                          follows all the same, whether the close
 *                                          came before the error or after it)
 *   res 0 or -errno, no DP_EV_MORE:        terminal, after dp_conn_close(): every
 *                                          request of this connection has completed;
 *                                          call dp_conn_free()
 * Stream offset 0 is the first byte received after attach. Connection-level
 * events already queued when dp_conn_close() is called may still be delivered;
 * the terminal event is always the last.
 * The descriptor is the library's from here on: it registers the socket with the ring (unless
 * dp_cfg.no_fixed_file; dp_conn_fixed()), and closes the descriptor, after emptying the slot, at the terminal event. A
 * failed dp_conn_open() leaves fd with the caller and takes nothing. A group
 * COPY connection returns -ENOBUFS if its receive buffer cannot be reserved.
 */
int dp_conn_open(struct dp *dp, int fd, uint64_t tag, struct dp_conn **out);
/*
 * Stop receiving, cancel pending requests (they complete with -ECANCELED),
 * release undecided bytes (opaque: STREAM_CLOSE, required even after EOF),
 * then close the fd. The terminal event follows. Idempotent. After fatal CQ
 * loss it returns -EBADR instead: use dp_close and
 * terminate the worker; no successful connection terminal is promised.
 */
int dp_conn_close(struct dp_conn *c);
/* Valid only after the terminal event. */
void dp_conn_free(struct dp_conn *c);
/*
 * The connection's descriptor: the application's for shutdown(2), setsockopt(2) and the like, still valid whether or not the
 * socket is registered with the ring (see below). The library closes it, in dp_conn_close(): the application must not.
 */
int dp_conn_fd(const struct dp_conn *c);

/* Opaque STREAM_STAT: stage a receiver-side snapshot on this connection.
 * Completion with the supplied tag has res=0, extra[0]=rx_next and
 * extra[1]=undecided bytes; DP_EV_EOF says the stream has ended. rx_next
 * includes discarded bytes. A recorded receive error or unsupported/truncated
 * output completes negatively; neither a missing EOF flag nor an error is
 * proof of a clean end. A STREAM_STAT CQE with MORE is a fatal protocol
 * violation: reaps and checked close return -EPROTO (or -EBADR if CQ loss
 * was also detected), no snapshot is delivered,
 * and its potentially kernel-visible storage is quarantined until worker
 * exit (as for CQ loss above). COPY returns -EOPNOTSUPP at submission. */
int dp_stream_stat(struct dp_conn *c, uint64_t tag);
/*
 * Whether the connection's socket is in the ring's table of registered files, so that its requests name a slot and not the
 * descriptor (dp_cfg.no_fixed_file). The table holds a reference to the socket: closing the descriptor does not close the
 * socket (the peer sees no FIN) until the slot is emptied, which the library does when the connection reaches its terminal
 * event, just before it closes the descriptor. That is one more reason the application leaves the descriptor to the library.
 * A request stays with the socket it was submitted for: a slot is emptied only when every request of the connection has
 * completed, and its next user is a connection opened after that, so a descriptor number that is reused meanwhile reaches
 * neither.
 */
bool dp_conn_fixed(const struct dp_conn *c);
uint64_t dp_conn_tag(const struct dp_conn *c);
void *dp_conn_user(const struct dp_conn *c);
void dp_conn_set_user(struct dp_conn *c, void *user);
/* Cached, nonblocking estimate; OPAQUE does not update this for readiness.
 * not a synchronous query into the kernel. */
uint64_t dp_conn_undecided(const struct dp_conn *c);

/* ---- the stream ---- */

/*
 * Copy the bytes available at off, at most cap (<= DP_INSPECT_MAX), into buf.
 * Completion: res = bytes copied; 0 = EOF at off; -ENODATA = off already
 * consumed; -ECANCELED on close. If nothing is available at off the request
 * waits for the first byte. It never waits for cap bytes: to wait for more,
 * inspect again at off + res. Inspecting an offset again while the connection
 * holds undecided bytes returns only what is already received.
 * Nonconsuming: inspected bytes still need dp_take() or dp_skip().
 */
int dp_inspect(struct dp_conn *c, uint64_t off, void *buf, uint32_t cap, uint64_t tag);

/* Nonconsuming, no-payload-copy contiguous availability at off. Waits for
 * the first byte, then completes with 1..cap bytes; 0 means EOF, negative
 * results report a gap, stream error or cancellation. cap is 1..INT32_MAX;
 * off + cap must not overflow. Conflicts use the first byte as for inspect.
 * Unsupported OPAQUE kernels complete with an error; there is no fallback. */
int dp_available(struct dp_conn *c, uint64_t off, uint32_t cap, uint64_t tag);

/*
 * Keep the range [off, off + len) as a value. Completes only when the whole
 * range has arrived: res = len, extra[0] = (uintptr_t) struct dp_value * with
 * one reference owned by the caller, flags may carry DP_EV_FORWARD_ONLY.
 * len 0 is legal and completes immediately: an empty value is userspace-backed
 * on both backends. On failure (-ENODATA at EOF, -ENOBUFS, -ECANCELED,
 * -EMSGSIZE) the bytes stay in the stream for a retry, an inspect or a skip.
 * Ranges never overlap each other or a pending inspect's first byte.
 */
int dp_take(struct dp_conn *c, uint64_t off, uint32_t len, uint64_t tag);

/* Consume [off, off + len) without keeping it; len may name future bytes. */
int dp_skip(struct dp_conn *c, uint64_t off, uint32_t len, uint64_t tag);

/* Persistent consume-only receive. One arm owns the suffix from off and
 * emits positive results up to cap bytes; short positive results are valid.
 * Every result, including a final positive result without DP_EV_MORE, consumes
 * that many bytes. A zero without MORE is EOF; negative without MORE is an
 * error or cancellation. The caller must drain the final event and track the
 * committed offset before any rearm. cap is 1..INT32_MAX and off+cap must not
 * overflow. The ring must expose its CQ drop counter. No capture, finite byte
 * limit, or exact-unit policy is provided.
 *
 * Only one arm may be active on a connection. An unavailable backend returns
 * -EOPNOTSUPP; a kernel that does not implement the subop can complete with
 * -EINVAL. There is no fallback. A successful submission is not a feature
 * probe: a disposable stream must verify behavior on the target kernel first.
 * dp_recv_stream_cancel stages an asynchronous cancellation; it returns 0
 * when already requested, -ENOENT when no arm is active, and -EBUSY when no
 * SQE is available. The final receive-stream event, not the cancel return,
 * ends the arm. dp_conn_close also closes and drains it in the nonfatal case.
 *
 * CQ loss (-EBADR from an enter or a nonzero CQ drop counter) makes the
 * entire ring's stream cursors untrusted. Reaps return sticky -EBADR before
 * buffered data or terminal events; no further stream arm or cancellation
 * can succeed. The caller must discard all byte counts, must not rearm, and
 * must close the dp and terminate the worker as described at dp_close. The
 * ring-level error is the terminal indication; a tagged final stream event
 * might itself have been lost and is not promised. */
int dp_recv_stream(struct dp_conn *c, uint64_t off, uint32_t cap, uint64_t tag);
int dp_recv_stream_cancel(struct dp_conn *c);

/* ---- values ---- */

uint64_t dp_value_len(const struct dp_value *v);
uint32_t dp_value_flags(const struct dp_value *v);	/* DP_EV_FORWARD_ONLY, DP_EV_MAPPED */
void dp_value_get(struct dp_value *v);
/* The last reference releases the value (opaque: FREE, deferred if the SQ is full). */
void dp_value_put(struct dp_value *v);
/* Copy [off, off + len) of a value (len <= DP_INSPECT_MAX) into buf: the application-reads-payload path. */
int dp_read(struct dp_value *v, uint64_t off, void *buf, uint32_t len, uint64_t tag);
/* Explicit completion ring. A group value requires a member of that group;
 * a standalone value requires its owning dp. The value-only read, compact and
 * extents calls return -EOPNOTSUPP for group values. */
int dp_read_on(struct dp *target, struct dp_value *v, uint64_t off, void *buf, uint32_t len, uint64_t tag);
/*
 * Ask the backend to compact v's backing under the same value. Asynchronous:
 * one event with res 0 on success. The value stays valid either way; the
 * copy backend has nothing to compact and completes with 0 immediately.
 */
int dp_compact(struct dp_value *v, uint64_t tag);
int dp_compact_on(struct dp *target, struct dp_value *v, uint64_t tag);
/*
 * A value backed by a userspace buffer (malloc'd; ownership moves to the
 * value, freed with the last reference). The store uses it for values below
 * its small-value threshold. The opaque backend sends such a value as a
 * generated-only frame, so prefix + len + suffix must stay below DP_FRAME_MAX.
 * For group COPY, buf must be a malloc-family allocation; its full
 * malloc_usable_size is charged at ownership transfer. NULL means the
 * allowance could not fit it, the allocation is shorter than len, or the
 * wrapper allocation failed; ownership then remains with the caller.
 */
struct dp_value *dp_value_from_buf(struct dp *dp, void *buf, uint64_t len);
/*
 * Build a new kernel-held object from a userspace buffer (the CREATE
 * control; the copy backend makes the equivalent owned copy). One
 * completion event carries tag, res = len, extra[0] = (uintptr_t)
 * struct dp_value * with ONE reference for the caller, and dp_take-style
 * flags (DP_EV_FORWARD_ONLY under memory pressure).
 *
 * The buffer is NOT transferred (unlike dp_value_from_buf): the caller
 * owns it and must keep it unmodified until the completion event; after
 * the event the value is independent and the buffer may be freed or
 * reused. A negative return is an immediate staging failure with no
 * ownership taken and NO event: -EINVAL (len 0 or NULL buf), -EMSGSIZE
 * (above the object cap or the effective capture allowance), -ENOBUFS
 * (the copy backend's budget), -EBUSY (reap and retry). len 0 is
 * rejected; an empty value is dp_value_from_buf's job. This needs the
 * CREATE kernel control; on v9 the opaque backend's completion fails
 * with -EINVAL.
 */
int dp_create(struct dp *dp, const void *buf, uint32_t len, uint64_t tag);
/* The buffer of a userspace-backed value: non-NULL when the payload lives in
 * library-owned userspace memory (the copy backend and dp_value_from_buf),
 * NULL when the kernel holds it (the opaque backend). */
void *dp_value_buf(const struct dp_value *v);

/* ---- values in the area of a MAIO instance ---- */

/* The most extents one dp_value_extents() names (its buffer is at most INT32_MAX bytes of the kernel's pairs). */
#define DP_EXTENTS_MAX		(INT32_MAX / 16u)

/*
 * One extent of a value: len bytes that do not cross a page. ptr is where they are in this process: area +
 * (area_off & ((1 << 48) - 1)), valid for reads (and writes: a write is seen by every holder of the page, a send
 * transmits what is there when TCP builds the segment) while the value and the target dp's mapping live. ptr is NULL, and area_off
 * UINT64_MAX, for an extent that is not in the area: all of a dp_create() value's (it is made of ordinary pages,
 * not MAPPED); dp_read() those.
 */
struct dp_extent {
	const void *ptr;
	uint64_t area_off;	/* the zcrx offset (area id from bit 48), as in the kernel's extent; UINT64_MAX: not in the area */
	uint32_t len;
};

/*
 * Ask where the bytes of a kernel-held value are in the area: one OBJECT_EXTENTS request, one event with tag.
 * out has room for cap extents and is the kernel's buffer until the event: do not touch it before. The event's
 * res is the number of extents written to out[0..res), in value order; their lengths add up to dp_value_len().
 * res is -EOVERFLOW when cap is too small, with extra[0] the number of extents needed, and nothing written:
 * ask again with that many. cap 0 with out NULL asks for the number alone. The value is pinned across the
 * request. Other negative results are the kernel's (-ESTALE: a stale handle).
 *
 * A negative return stages nothing and delivers no event: -EOPNOTSUPP (the store binds no MAIO instance, or the
 * backend is copy), -EINVAL (a bad argument, cap above DP_EXTENTS_MAX, out NULL with a cap, or a value that no
 * kernel handle names: dp_value_from_buf() and the empty value), -EBUSY (reap and retry).
 */
int dp_value_extents(struct dp_value *v, struct dp_extent *out, unsigned int cap, uint64_t tag);
int dp_value_extents_on(struct dp *target, struct dp_value *v, struct dp_extent *out, unsigned int cap, uint64_t tag);

/* ---- sending ---- */

/*
 * Admit a frame on a connection. Frames on one connection complete in the
 * order admitted; one completion per frame with res = bytes queued to TCP
 * (prefix + body + suffix), or -errno. A failed frame cancels the frames
 * admitted after it on that connection (they complete with -ECANCELED).
 * The caller keeps a value reference across the send unless last is set.
 */
int dp_send(struct dp_conn *c, const struct dp_frame *f, uint64_t tag);
/* One vectored frame (struct dp_vframe) as one send and one event. -EINVAL for bad arguments,
 * for a range outside its value or empty, and (opaque) for a userspace-backed value. */
int dp_sendv(struct dp_conn *c, const struct dp_vframe *f, uint64_t tag);

/*
 * Prepared vectors: dp_sendv with its staging done once. Every dp_sendv checks its ranges, copies its frame and builds
 * what the kernel is given for them, so a sender whose ranges do not change from one send to the next (a response made
 * of the same few held values, a benchmark's one vector) pays for that on every send but the first for nothing. A
 * prepared vector is that staging, kept: dp_vsend_prepare() does it once, dp_vsend_submit() is the rest of a dp_sendv
 * (the request, the submission queue entry, the place in the connection's sends), and dp_vsend_free() ends it.
 *
 * dp_vsend_prepare(c, f, &p): f is a struct dp_vframe as for dp_sendv, checked as dp_sendv checks it, with the same
 * errors in the same order (-EINVAL for bad arguments, an empty range, one outside its value, a total past INT32_MAX
 * and, on the opaque backend, a userspace-backed value; then -ENOTCONN for a closing connection), and the library copies
 * the prefix, the suffix and the ranges, so the caller may reuse them. last is not taken (-EINVAL): a send that consumes
 * its values cannot be repeated, so send those with dp_sendv. more is part of the frame, as the prefix is: every send
 * of p carries it. Returns 0 with *p the prepared vector, which the caller owns until dp_vsend_free(). A negative return
 * sets *p to NULL, takes nothing, and leaves every reference as it was. -EOPNOTSUPP: the copy backend, which has no
 * staging to keep. The vector is prepared for the connection c, and sends on it only.
 *
 * A prepared vector holds one reference to each distinct value its ranges name, for as long as it lives (see
 * dp_vsend_free for the sends in flight). The caller's own references stay its own: it may put them at any time,
 * before the first send or between two, and the vector goes on sending the bytes it named, because the values stay
 * alive for it. The memory of a value that a prepared vector names is therefore not released until the vector is freed
 * (opaque: its FREE is staged then). A caller that wants a value's memory back frees the vectors that name it. Values
 * are immutable, so a send of the vector is the send it always was. A send with last of a value that a prepared vector
 * names is a reusable send, as one of a value held by anyone else is.
 *
 * dp_vsend_submit(p, tag): one dp_sendv of the prepared frame, and the same event: one with tag, res the bytes queued
 * (prefix + every range + suffix) or -errno, in the order the frames on the connection were admitted, failed and canceled
 * as dp_send's are. It does no checking and no copying, and takes no reference to a value: it takes one to p, which the
 * send holds until its completion. Any number of sends may be in flight from one vector. Returns 0, -EBUSY (the
 * submission queue or the request cap is full: reap, submit and retry; nothing was taken), or -ENOTCONN (the connection
 * is closing or closed, or was freed with dp_conn_free), -EINVAL for p NULL.
 *
 * dp_vsend_free(p): the caller is done with p (NULL is a no-op). A second call, and any use of p after it, are
 * errors. Sends already submitted from p stay valid and complete as usual: p is released with the last of them, and its
 * references to the values with it. Freeing the connection (dp_conn_free) does not wait for p either: later submits
 * return -ENOTCONN, and p is still freed with dp_vsend_free. dp_close() frees the vectors left, saying so on stderr, as it
 * does for values, so free them before it.
 */
int dp_vsend_prepare(struct dp_conn *c, const struct dp_vframe *f, struct dp_vsend **out);
int dp_vsend_submit(struct dp_vsend *p, uint64_t tag);
void dp_vsend_free(struct dp_vsend *p);

/* ---- the loop ---- */

/* Submit staged requests; also produces completions. Returns submitted or
 * -errno. Observed CQ loss returns sticky -EBADR
 * even if a submission count would otherwise hide the loss. */
int dp_submit(struct dp *dp);
/*
 * Pop up to max completions. With wait, blocks until at least one exists.
 * Returns the count or -errno. Submits first when something is staged.
 * A wait can return 0 after internal FREE progress or when close has drained
 * all requests. An interrupted wait returns -EINTR if no application completion
 * is available. Available completions take precedence and are never dropped,
 * except that sticky CQ loss (-EBADR) is returned before buffered events.
 */
int dp_reap(struct dp *dp, struct dp_event *ev, int max, bool wait);
/* As dp_reap, but return -EINTR when *stop is nonzero and no application
 * event is available. A signal handler may set *stop. The flag check and
 * blocking wait are atomic with respect to signal delivery, so a signal
 * handled before entering the wait cannot be lost. Restores the caller's
 * signal mask on every return. Does not retain stop beyond the call. */
int dp_reap_interruptible(struct dp *dp, struct dp_event *ev, int max, bool wait,
			 const volatile sig_atomic_t *stop);

/* An explicit GETEVENTS minimum for a standalone dp. Already-buffered
 * application events are returned first without submitting pending SQEs;
 * otherwise flush, submit and wait once for min_complete kernel CQEs, then
 * drain available application events. Internal CQEs can yield 0 events.
 * min_complete must be 1..actual CQ size; caller must ensure it can arrive.
 * Group and closing dps are not supported. Signal-mask/stop semantics match
 * dp_reap_interruptible. This does not change the legacy reap API. */
int dp_reap_min_interruptible(struct dp *dp, struct dp_event *ev, int max,
			      unsigned int min_complete, const volatile sig_atomic_t *stop);
/* As above, and set *entered only if this call actually issued its own
 * io_uring_enter (including an interrupted/failed syscall). Buffered events
 * and a stop observed before the syscall leave it false. */
int dp_reap_min_observed(struct dp *dp, struct dp_event *ev, int max,
			 unsigned int min_complete, const volatile sig_atomic_t *stop, bool *entered);

/* Explicitly probe and enable absolute completion waits for this dp. The
 * source-verified target and external-watchdog restrictions, signal rules,
 * return values, error precedence, ownership and teardown limitations are
 * specified in libdp/REAP_UNTIL.md. No legacy API is changed or selected
 * automatically on failure. Single owner thread; neither pointer is retained. */
int dp_enable_reap_until(struct dp *dp);
int dp_reap_until(struct dp *dp, struct dp_event *ev, int max,
		  const struct timespec *abs_monotonic,
		  const volatile sig_atomic_t *stop);

/* ---- statistics ---- */

/* Synchronous: completes a STAT request inline; completions that arrive meanwhile are kept for dp_reap(). Not for the hot path.
 * On a fatal CQ loss, returns -EBADR without returning a successful snapshot;
 * a pending STAT's private buffer and request remain live until retirement or
 * fatal close and worker exit. An earlier non-CQ enter error can likewise
 * leave a STAT pending until its completion is reaped.
 * Group COPY fields are group-wide: capacity, values, capture/inspect copies,
 * framing, streams and capacity-watermark hysteresis. Fields are individually
 * observed, not a single atomic snapshot. dp_counters remains member-local. */
int dp_stat(struct dp *dp, struct dp_stat *out);
void dp_counters(const struct dp *dp, struct dp_counters *out);
/* The sizes actually returned by io_uring_setup, not the requested dp_cfg.
 * All arguments are required; returns -EINVAL for a NULL argument. */
int dp_ring_sizes(const struct dp *dp, unsigned int *sq_entries, unsigned int *cq_entries);

/*
 * The counters of the dp's MAIO instance (struct zcrx_stats of the kernel, read in place from the refill ring
 * region: cumulative since the registration, not synchronous with the kernel). copy_count and copy_bytes count
 * the copies of RECV_ZC, and this dp posts none, so they stay 0; limbo_enter and limbo_leave (pages parked
 * because an outsider, such as TCP's transmit queue after a send, still held a reference, and freed again),
 * fallback_pages (ordinary pages the provider gave a page pool, the area being full) and exhaust_count (times
 * the area ran out) are the instance's whole life. An imported instance has no counters (-ENODATA).
 * -EOPNOTSUPP: this dp binds no instance.
 */
struct dp_maio_stat {
	uint64_t copy_count, copy_bytes, limbo_enter, limbo_leave, fallback_pages, exhaust_count;
	uint32_t zcrx_id;	/* the instance's id in the dp's ring (ZCRX_CTRL_EXPORT names it) */
	uint32_t rq_entries;	/* the refill ring, after rounding */
	size_t area_len;	/* bytes of the area */
};
int dp_maio_stat(const struct dp *dp, struct dp_maio_stat *out);
/* The mapped area (area_len bytes, read-write), or NULL and *len 0 when this dp binds no instance. */
const void *dp_maio_area(const struct dp *dp, size_t *len);
/* The ring descriptor that owns the instance, for ZCRX_CTRL_EXPORT by the caller; -EOPNOTSUPP without an instance. */
int dp_maio_fd(const struct dp *dp);

#endif
