/* SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR MIT */
#ifndef LINUX_IO_URING_OPAQUE_H
#define LINUX_IO_URING_OPAQUE_H

#include <linux/types.h>

/* IORING_REGISTER_OPAQUE_STORE, nr_args == 1. size includes reserved bytes. */
struct io_uring_opaque_register {
	__u32 size;
	__u32 flags;
	__s32 fd;
	__u32 store_id;
	__u64 config;
	__u32 config_size;
	__u32 __resv0;
	__u64 __resv[2];
};

#define IORING_OPAQUE_REG_IMPORT	(1U << 0)
#define IORING_OPAQUE_REG_EXPORT	(1U << 1)

/* Reserved declarations only; no block engine is implemented in this source. */
enum io_uring_opaque_block_command {
	IORING_OPAQUE_BLOCK_BIND,
	IORING_OPAQUE_BLOCK_QUERY,
	IORING_OPAQUE_BLOCK_UNBIND,
};

#define IORING_OPAQUE_BLOCK_RIGHT_READ	(1U << 0)
#define IORING_OPAQUE_BLOCK_FEAT_READ	(1ULL << 0)
#define IORING_OPAQUE_BLOCK_STATE_SHUTDOWN	(1U << 0)
#define IORING_OPAQUE_BLOCK_STATE_DRAINED	(1U << 1)

struct io_uring_opaque_block_control {
	__u32 size;
	__u32 command;
	__s32 fd;
	__u32 rights;
	__u64 window_start;
	__u64 window_length;
	__u32 max_bytes;
	__u32 depth;
	__u64 features;
	__u64 capacity;
	__u32 logical_block_size;
	__u32 state;
	__u32 inflight;
	__u32 flags;
	__u64 __resv[3];
};

#define IORING_OPAQUE_BLOCK_RIGHT_WRITE	(1U << 2)
#define IORING_OPAQUE_BLOCK_FEAT_WRITE	(1ULL << 1)
#define IORING_OPAQUE_BLOCK_WRITE_F_CONSUME	(1U << 0)

/*
 * CREATE uses flags=0 and a complete config/config_size; no implicit default.
 * config_size must be sizeof(config)..PAGE_SIZE. Larger inputs require a zero
 * tail. All reserved fields and unsupported capacity inputs must be zero.
 * Unknown flags are invalid. dense_order and dense_bytes must both be zero
 * (order-0 inventory only) or both nonzero. The latter reserves dense_bytes
 * of the inventory for folios of PAGE_SIZE << dense_order; dense_bytes must
 * be aligned to that size, at most 64 KiB per folio. The remaining order-0
 * inventory must cover max(16, ceil(max_object_size/PAGE_SIZE) + 1) pages.
 * Nonzero controls are unsupported with CFG_MAIO. Setup may still fail for
 * allocation/memlock limits; all physical inventory and cache stock is charged.
 */
struct io_uring_opaque_config {
	__u64 hard_limit;
	__u64 compact_headroom;
	__u32 max_object_size;
	/* Must be zero; capacity is derived from hard_limit. */
	__u32 max_objects;
	/* Must be zero; capacity is derived from hard_limit. */
	__u32 max_streams;
	/* Must be zero; capacity is derived from hard_limit. */
	__u32 max_extents;
	/* Must be zero; capacity is derived from hard_limit. */
	__u32 max_requests;
	__u32 flags;			/* IORING_OPAQUE_CFG_* */
	__u64 __resv[2];
	__u64 high_watermark;
	__u64 low_watermark;
	__u64 reply_reserve;
	/*
	 * The zcrx id of the MAIO instance to bind, in the registering ring.
	 * Valid only with IORING_OPAQUE_CFG_MAIO. Must be 0 without it.
	 */
	__u32 zcrx_id;
	__u32 __resv1;
	__u32 dense_order;
	__u32 __resv2;
	__aligned_u64 dense_bytes;
	__aligned_u64 __resv3;
};

/*
 * Bind the store to a MAIO zcrx instance (ZCRX_REG_MAIO) of the registering
 * ring. @zcrx_id names the instance. The store keeps every byte that it
 * captures from a stream in the area of the instance. The process that maps
 * the area can read and write the bytes of such an object in place. A send
 * transmits the bytes that are present when TCP builds the segment. A byte
 * that is not in the area is copied into it. When the area has no free page,
 * the copy waits and retries, as it does when a page allocation fails.
 * IORING_OPAQUE_CREATE is the exception. It copies the bytes of the process
 * into pages outside the area, and the object is not
 * IORING_OPAQUE_OBJECT_F_MAPPED.
 *
 * The store holds a reference to the instance until the store is gone. The
 * instance can go first, for example when its ring exits. The objects keep
 * their pages, and the store keeps taking free pages of the area. Another ring
 * can import the store. The store stays bound to the instance of the ring that
 * created it.
 *
 * Registration fails with -ENXIO if the ring has no MAIO instance with this
 * id, and with -EOPNOTSUPP if the kernel has no zero-copy receive.
 */
#define IORING_OPAQUE_CFG_MAIO		(1U << 0)

/* OBJ RECV_OBJECT rw_flags: packed copy; bound MAIO stores refuse it.
 * Copying authorized input is not proof of a coherent externally mutable
 * source snapshot. BIO WRITE additionally requires proof for every root;
 * packing alone never confers that proof, including with mixed input.
 */
#define IORING_OPAQUE_RECV_F_DENSE (1U << 0)
/* COLLECT ioprio: only requested bytes are collected; held FIN waits for payload. */
#define IORING_OPAQUE_COLLECT_F_HOLD (1U << 15)

/* IORING_OP_OPAQUE_OBJ: sqe->ioprio selects the operation. */
enum io_uring_opaque_op {
	/* Nonconsuming available window; len is capacity, never WAITALL. */
	IORING_OPAQUE_INSPECT,
	/* Complete-only object-ready CQE for the declared future stream range. */
	IORING_OPAQUE_RECV_OBJECT,
	IORING_OPAQUE_DISCARD,
	/* Copy from an already complete immutable object. */
	IORING_OPAQUE_READ_OBJECT,
	IORING_OPAQUE_FREE,
	IORING_OPAQUE_STAT,
	IORING_OPAQUE_OBJECT_STAT,
	IORING_OPAQUE_STREAM_STAT,
	IORING_OPAQUE_STREAM_CLOSE,
	IORING_OPAQUE_COMPACT,
	IORING_OPAQUE_SET_POLICY,
	/* Copy userspace bytes into a new complete immutable object. */
	IORING_OPAQUE_CREATE,
	/* Nonconsuming contiguous byte count, without copying payload. */
	IORING_OPAQUE_AVAILABLE,
	/*
	 * List where the bytes of an object are in the area of the MAIO
	 * instance that the store binds. addr is the handle and off is 0. The
	 * buffer at addr3 has len bytes. The kernel writes one
	 * struct io_uring_opaque_extent for each extent of the object, in object
	 * order, and the result is the number of bytes written. If the buffer is
	 * too small, the result is -EOVERFLOW, nothing is written, and the first
	 * extra word of the completion holds the size that is needed. A buffer
	 * with len 0 and addr3 0 asks for that size. A store that binds no
	 * instance returns -EOPNOTSUPP. An extent that is not in the area, such
	 * as one of an object that IORING_OPAQUE_CREATE made, has area_off
	 * IORING_OPAQUE_EXTENT_UNMAPPED. -EFAULT may leave a written prefix of
	 * the output, including part of an extent pair; discard it on error.
	 */
	IORING_OPAQUE_OBJECT_EXTENTS,
	/* Reserved for UDP capture; unsupported in this source. */
	IORING_OPAQUE_RECV_DATAGRAM = 14,
	/* Persistent cap/short consume-only receive; no object is created. */
	IORING_OPAQUE_DISCARD_MULTISHOT = 15,
	/* Exact-size objects in a registered exclusive-owner result ledger. */
	IORING_OPAQUE_RECV_VECTOR = 16,
	/* All-or-nothing release of a snapshotted array of handles. */
	IORING_OPAQUE_FREE_VECTOR = 17,
};

/* The UDP ABI occupies subop 14 even on kernels without UDP capture. */
#define IORING_OPAQUE_DATAGRAM_SIZE 32U
struct io_uring_opaque_datagram {
	__u32 size;
	union {
		__u32 reserved;
		struct {
			__u16 gso_size;
			__u16 __reserved_hi;
		};
	};
	__be32 peer_addr;
	__be32 local_addr;
	__be16 peer_port;
	__be16 local_port;
	__u32 ifindex;
	__u32 copied_bytes;
	__u32 retained_bytes;
};

/* Optional DISCARD_MULTISHOT addr3, snapshotted once during preparation. */
struct io_uring_opaque_recv_stream {
	__u32 size;
	__u32 flags;
	__u32 max_live_objects;
	__u32 reserved;
	__u64 byte_limit;
	__u64 reserved2;
};

/* IORING_REGISTER_OPAQUE_RX, nr_args=1. Only CREATE accepts input limits. */
enum io_uring_opaque_rx_control {
	IORING_OPAQUE_RX_CREATE,
	IORING_OPAQUE_RX_KICK,
	IORING_OPAQUE_RX_UNREGISTER,
	IORING_OPAQUE_RX_STREAM_ATTACH,
};

#define IORING_OPAQUE_RX_EXCLUSIVE	(1U << 0)
/* Explicit CREATE binding to zcrx_id, including a real MAIO instance at id 0. */
#define IORING_OPAQUE_RX_MAPPED		(1U << 1)
#define IORING_OPAQUE_RX_VEC_MAX		64U
#define IORING_OPAQUE_RX_RING_MAX		1024U
#define IORING_OPAQUE_RX_ARMS_MAX		64U
#define IORING_OPAQUE_RX_CAP_NAMED		(1ULL << 0)
#define IORING_OPAQUE_RX_CAP_READ		(1ULL << 1)
/* Every payload extent is in the bound area; OBJECT_EXTENTS is supported. */
#define IORING_OPAQUE_RX_CAP_MAPPED_EXTENTS (1ULL << 2)

/*
 * CREATE makes a new store, never converts an ordinary store. Without MAPPED,
 * zcrx_id must be zero and is not looked up. MAPPED binds a MAIO instance in
 * this ring and returns CAP_MAPPED_EXTENTS|CAP_READ, not CAP_NAMED.
 * max_requests reserves control/FREE commands independently of live objects
 * and result slots. All output fields
 * must be zero on input; unknown flags/reserved extensions are rejected.
 */
struct io_uring_opaque_rx_register {
	__u32 size;
	__u32 op;
	__u32 flags;
	__u32 store_id;
	__u32 ring_entries;
	__u32 vector_max;
	__u32 max_live;
	/* Vector RX supports exactly one stream/status slot per domain. */
	__u32 max_arms;
	__u32 max_object_size;
	__u32 max_requests;
	__u32 zcrx_id;
	__u32 __resv0;
	/* MAPPED: metadata plus retained/copy slot credits, not the whole area.
	 * Memlock reserves metadata only; area pages stay charged to MAIO's owner.
	 */
	__aligned_u64 hard_limit;
	__aligned_u64 metadata_limit;
	__aligned_u64 capabilities;
	__aligned_u64 result_offset;
	__aligned_u64 result_bytes;
	__aligned_u64 ack_offset;
	__aligned_u64 ack_bytes;
	__u32 record_stride;
	__u32 status_offset;
	__aligned_u64 __resv[2];
};

/* STREAM_ATTACH is setup, not a collector: no stream bytes are consumed. */
struct io_uring_opaque_rx_stream {
	__u32 size;
	__u32 op;
	__u32 store_id;
	__u32 flags;
	__s32 fd;
	__u32 __resv0;
	__aligned_u64 stream_token;
	__u32 status_index;
	__u32 __resv1;
	__aligned_u64 __resv[2];
};

/*
 * Only F_MORE is used in CQE flags. extra2 is kind in bits 56..63, status
 * index in bits 32..55 and store id in bits 0..31. extra1 is data sequence
 * for DATA, status version for STATUS/FINAL. FINAL has no MORE. The status
 * carries the committed cursor, generation, terminal result and last sequence.
 */
enum io_uring_opaque_rx_cqe_kind {
	IORING_OPAQUE_RX_CQE_DATA = 1,
	IORING_OPAQUE_RX_CQE_STATUS = 2,
	IORING_OPAQUE_RX_CQE_FINAL = 3,
};

#define IORING_OPAQUE_RX_CQE_KIND_SHIFT 56
#define IORING_OPAQUE_RX_CQE_ARM_SHIFT 32

/* RECV_VECTOR addr3: copied once at prep; no user pointer survives prep. */
struct io_uring_opaque_recv_vector {
	__u32 size;
	__u32 flags;
	__u32 result_ring_id;
	__u32 max_per_cqe;
	__u32 max_live;
	__u32 __resv0;
	__aligned_u64 arm_cookie;
	__aligned_u64 __resv[2];
};

/* FREE_VECTOR addr3, len=count: array at handles is snapshotted at prep. */
struct io_uring_opaque_free_vector {
	__u32 size;
	__u32 flags;
	__aligned_u64 handles;
	__aligned_u64 __resv[2];
};

/*
 * Read-only result mapping. Records start at records_offset, indexed by
 * (sequence-1)&(ring_entries-1). Acquire tail before reading records; sequence
 * starts at 1 and never wraps. Metadata ACK does NOT release object handles.
 */
struct io_uring_opaque_rx_ring {
	__u32 size;
	__u32 ring_entries;
	__u32 record_stride;
	__u32 records_offset;
	__u32 status_offset;
	__u32 max_arms;
	__u32 entry_size;
	__u32 __resv0;
	__aligned_u64 __resv[4];
	__aligned_u64 tail;
	__aligned_u64 __resv1[7];
};

/* Writable ACK mapping. Release head after retaining/copying all entries. */
struct io_uring_opaque_rx_ack {
	__aligned_u64 head;
	__aligned_u64 __resv[7];
	/* Terminal generation ACK per status slot; write only after data ACK. */
	__aligned_u64 terminal[IORING_OPAQUE_RX_ARMS_MAX];
};

/* Versioned entry tuples; record entry_size permits future zero extensions. */
struct io_uring_opaque_rx_entry {
	__u32 size;
	__u32 object_flags;
	__aligned_u64 handle;
	__u32 length;
	__u32 __resv;
};

#define IORING_OPAQUE_RX_F_EOF		(1U << 0)
#define IORING_OPAQUE_RX_F_TAIL		(1U << 1)
#define IORING_OPAQUE_RX_F_ERROR		(1U << 2)
#define IORING_OPAQUE_RX_F_TERMINAL	(1U << 3)

struct io_uring_opaque_rx_record {
	__u32 size;
	__u32 flags;
	__aligned_u64 sequence;
	__aligned_u64 arm_generation;
	__aligned_u64 arm_cookie;
	__aligned_u64 stream_offset;
	__aligned_u64 total_bytes;
	__u32 count;
	__s32 pending_error;
	__u32 status_index;
	__u32 entry_size;
	struct io_uring_opaque_rx_entry entries[];
};

enum io_uring_opaque_rx_park {
	IORING_OPAQUE_RX_NOT_PARKED,
	IORING_OPAQUE_RX_LIVE_LIMIT,
	IORING_OPAQUE_RX_RESULT_RING,
	IORING_OPAQUE_RX_STORE_BYTES,
	IORING_OPAQUE_RX_METADATA,
	IORING_OPAQUE_RX_MAIO_SLOTS,
	IORING_OPAQUE_RX_RETIREMENT,
	IORING_OPAQUE_RX_CQ,
};

/*
 * One reserved status slot per admitted arm, outside the data ring. Read
 * version (acquire), retry if odd, copy fields, read-barrier before rereading
 * version, and retry if changed. No data credit is needed for terminal status.
 * A terminal slot cannot be reused until terminal[index] ACKs its generation
 * and head ACKs its last_sequence. Versions/generations never wrap.
 *
 * Stage 1 admits one arm per domain. While parked, its latest snapshot's
 * last_sequence covers every published record and equals the ledger tail at
 * that park. Getting a builder unparks before publication. Every new park,
 * including one after publication in the same activation, snapshots the
 * current last_sequence. Snapshot and tail change only inside the owner's
 * own enter/register syscalls.
 *
 * In a nonterminal snapshot, episode > 0 with park_reason ==
 * IORING_OPAQUE_RX_NOT_PARKED means resumed (result and needed_credit are 0).
 */
struct io_uring_opaque_rx_status {
	__aligned_u64 version;
	__u32 size;
	__u32 flags;
	__aligned_u64 arm_generation;
	__aligned_u64 arm_cookie;
	__aligned_u64 stream_token;
	__aligned_u64 cursor;
	__aligned_u64 last_sequence;
	__aligned_u64 episode;
	__aligned_u64 needed_credit;
	__u32 park_reason;
	__s32 result;
};

/*
 * One extent of an object in the area of a MAIO instance. The sum of the @len
 * of all extents is the length of the object.
 */
struct io_uring_opaque_extent {
	/*
	 * The zcrx offset of the first byte of the extent: the area id in the
	 * bits from IORING_ZCRX_AREA_SHIFT up, and the byte offset in the area
	 * below. It is the format of the offset in the completion of RECV_ZC.
	 * IORING_OPAQUE_EXTENT_UNMAPPED if the extent is not in the area.
	 */
	__u64 area_off;
	/* The number of bytes of the extent. They do not cross a page. */
	__u64 len;
};

/* @area_off of an extent that is not in the area, as all those of a created object. */
#define IORING_OPAQUE_EXTENT_UNMAPPED	(~0ULL)

/* IORING_OP_OPAQUE_OBJ_SEND: sqe->ioprio contains these flags. */
#define IORING_OPAQUE_SEND_LAST	(1U << 0)
/* addr points at len struct io_uring_opaque_send_entry, off is zero: one send, many ranges. */
#define IORING_OPAQUE_SEND_VECTOR	(1U << 1)
/* Requires LAST and a whole object; addr3 names a sockaddr_in destination. */
#define IORING_OPAQUE_SEND_DATAGRAM (1U << 2)
/* Entries of one vectored send, as many as SEND_ZC takes iovecs (UIO_MAXIOV). */
#define IORING_OPAQUE_SEND_VEC_MAX	1024

/* One range of a vectored send, named as addr, off and len name it in a single one. */
struct io_uring_opaque_send_entry {
	__u64 handle;
	__u64 off;
	__u32 len;
	__u32 __resv;
};

/* Optional SEND sqe->addr3 framing; size includes zero reserved extensions. */
struct io_uring_opaque_frame {
	__u32 size;
	__u32 flags;
	__u64 prefix;
	__u64 suffix;
	__u32 prefix_length;
	__u32 suffix_length;
	__u64 __resv[2];
};

/* Combined copied prefix and suffix, independently of object body length. */
#define IORING_OPAQUE_FRAME_MAX	(64U * 1024U)

#define IORING_OPAQUE_OBJECT_F_COMPACTED	(1U << 0)
#define IORING_OPAQUE_OBJECT_F_COMPACTING	(1U << 1)
#define IORING_OPAQUE_OBJECT_F_FORWARD_ONLY (1U << 2)
/*
 * Every extent of the object is in the area of the MAIO instance that the
 * store binds, so the process can see all its bytes through the mapping of the
 * area. Set for every object that a bound store captured, and never for an
 * object that IORING_OPAQUE_CREATE made. The flag is in the flags of
 * IORING_OPAQUE_OBJECT_STAT and in the second extra word of the completion of
 * IORING_OPAQUE_RECV_OBJECT, next to IORING_OPAQUE_OBJECT_F_FORWARD_ONLY.
 */
#define IORING_OPAQUE_OBJECT_F_MAPPED		(1U << 3)
#define IORING_OPAQUE_STREAM_F_EOF		(1U << 0)
#define IORING_OPAQUE_POLICY_F_AUTO_COMPACT	(1U << 0)

enum io_uring_opaque_memory_mode {
	IORING_OPAQUE_MEMORY_NORMAL,
	IORING_OPAQUE_MEMORY_LOWMEM,
};

/* Scalar STAT requires exactly sizeof(struct io_uring_opaque_stat). */
struct io_uring_opaque_stat {
	__u32 size;
	__u32 __resv;
	__u64 backing_bytes;
	__u64 hard_limit;
	__u64 copied_bytes;
	__u64 compacted_bytes;
	__u64 compact_count;
	__u32 objects;
	__u32 streams;
	__u32 extents;
	/* Always 0. */
	__u32 requests;
	__u64 framing_bytes;
	__u64 framing_copied_bytes;
	__u32 memory_mode;
	__u32 __resv1;
};

/* Current vector-domain STAT layout, never a scalar/vector-record alternative.
 * Request exactly sizeof(struct io_uring_opaque_rx_stat). Disabled diagnostics
 * have diag_flags == 0; their zero counters are not measurements.
 * Park history is always available. No old-size or version negotiation.
 * When IORING_OPAQUE_RX_DIAG_ENABLED is set, causes are disjoint in this
 * precedence order and sum to copied_bytes. Disabled counters are not measurements.
 */
enum io_uring_opaque_rx_copy_cause {
	IORING_OPAQUE_RX_COPY_LINEAR,
	IORING_OPAQUE_RX_COPY_SHARED,
	IORING_OPAQUE_RX_COPY_COMPOUND,
	IORING_OPAQUE_RX_COPY_WRONG_AREA,
	IORING_OPAQUE_RX_COPY_OUTSIDE,
	IORING_OPAQUE_RX_COPY_FRAGMENTATION,
	IORING_OPAQUE_RX_COPY_CAUSES,
};

#define IORING_OPAQUE_RX_DIAG_ENABLED (1U << 0)

/* Current vector-domain park history, with diagnostics either on or off. */
#define IORING_OPAQUE_RX_PARK_OVERFLOW (1U << 0)
#define IORING_OPAQUE_RX_PARK_COUNTS 8

enum io_uring_opaque_rx_root_kind {
	IORING_OPAQUE_RX_ROOT_PAGE,
	IORING_OPAQUE_RX_ROOT_POOL,
	IORING_OPAQUE_RX_ROOT_COPY,
	IORING_OPAQUE_RX_ROOT_MAIO_PAGE,
	IORING_OPAQUE_RX_ROOT_MAIO_POOL,
	IORING_OPAQUE_RX_ROOT_MAIO_COPY,
	IORING_OPAQUE_RX_ROOT_KINDS,
};

struct io_uring_opaque_rx_stat {
	struct io_uring_opaque_stat base;
	__u32 __resv;
	__u32 diag_flags;
	__u64 instance_generation;
	__u64 copy_cause_bytes[IORING_OPAQUE_RX_COPY_CAUSES];
	/* Identifiable bound-provider fallback source, a subset, not a cause. */
	__u64 fallback_source_bytes;
	__u32 peak_roots;
	__u32 live_roots;
	__u32 copy_reserve;
	__u32 metadata_reserve;
	/* One underlying retention/release per typed physical root. COPY kinds
	 * transfer a pre-seeded reference, rather than doing another ref get.
	 * Private COPY puts return inventory, not a page allocator reference.
	 */
	__u64 root_gets[IORING_OPAQUE_RX_ROOT_KINDS];
	__u64 root_puts[IORING_OPAQUE_RX_ROOT_KINDS];
	/* Local extent references, separately from underlying page/pool refs. */
	__u64 root_reuses[IORING_OPAQUE_RX_ROOT_KINDS];
	__u64 root_local_puts[IORING_OPAQUE_RX_ROOT_KINDS];
	/* Park history: reserved/flags/mask/counts at 368/372/376/384, size 448.
	 * Domain-lifetime history, never reset by FREE, resume, FINAL or rearm.
	 * A transition into a nonzero reason sets BIT(reason) and increments its
	 * counter once; retrying that reason does not, nor does NOT_PARKED.
	 * Counters saturate at U64_MAX; PARK_OVERFLOW is sticky on lost counts.
	 * Index 0 is always zero; indices 1..7 use io_uring_opaque_rx_park.
	 * The mask remains monotonic even if counts overflow. This witnesses
	 * parks, NOT all queued CQ overflow events. Read after FINAL/all FREEs
	 * before domain teardown; a reused domain's mask cannot isolate a row.
	 */
	__u32 __resv_park;
	__u32 park_flags;
	__u64 park_reason_mask;
	__u64 park_count[IORING_OPAQUE_RX_PARK_COUNTS];
};

/* OBJECT_STAT requires exactly sizeof(struct io_uring_opaque_object_stat). */
struct io_uring_opaque_object_stat {
	__u32 size;
	__u32 flags;
	__u64 length;
	__u64 backing_bytes;
	__u32 extents;
	__u32 __resv;
};

/* STREAM_STAT requires exactly sizeof(struct io_uring_opaque_stream_stat). */
struct io_uring_opaque_stream_stat {
	__u32 size;
	__u32 flags;
	__u64 rx_next;
	__u64 undecided_bytes;
	__s32 error;
	__u32 __resv;
	/* Serialized by the stream mutex; includes single-shot DISCARD. */
	__u64 direct_discard_bytes;
	__u64 retained_discard_bytes;
	__u64 multishot_yields;
};

struct io_uring_opaque_policy {
	__u32 flags;
	__u32 __resv0;
	__u64 bytes_per_second;
	__u64 burst_bytes;
	__u64 max_temporary_bytes;
	__u64 __resv[2];
};

#endif /* LINUX_IO_URING_OPAQUE_H */
