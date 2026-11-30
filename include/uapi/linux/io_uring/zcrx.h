/* SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR MIT */
/*
 * Header file for the io_uring zerocopy receive (zcrx) interface.
 *
 * Copyright (C) 2026 Pavel Begunkov
 * Copyright (C) 2026 David Wei
 * Copyright (C) Meta Platforms, Inc.
 */
#ifndef LINUX_IO_ZCRX_H
#define LINUX_IO_ZCRX_H

#include <linux/types.h>
#include <linux/socket.h>

/* One-shot IPv4 UDP into MAIO; incompatible with multishot receive. */
#define IORING_ZCRX_RECV_DGRAM	(1U << 15)
#define IORING_ZCRX_DGRAM_MAX_RANGES 64
#define IORING_ZCRX_DGRAM_END	(1U << 0)
#define IORING_ZCRX_DGRAM_COPIED	(1U << 1)
#define IORING_ZCRX_DGRAM_IN_PLACE (1U << 2)
#define IORING_ZCRX_DGRAM_GSO	(1U << 3)
#define IORING_ZCRX_RANGE_COPIED	(1U << 0)

struct io_uring_zcrx_dgram_range {
	__u64 off;
	__u32 len;
	__u32 flags;
};

/*
 * Output at page-aligned sqe.addr outside the MAIO area. A nonnegative terminal
 * CQE validates the descriptor; zero is an empty datagram. len bounds payload
 * (zero means 65507). Each range owns one refill lease, returned after the local
 * send notification if its CQE has F_MORE, or after the send CQE otherwise.
 * Both reserved fields are zero; this is the single descriptor layout.
 */
struct io_uring_zcrx_dgram {
	__u32 size;
	union {
		__u32 reserved0;
		struct {
			__u16 gso_size;
			__u16 __reserved1;
		};
	};
	__u32 flags;
	__u32 len;
	__u32 nr_ranges;
	__u32 peer_len;
	__u32 local_len;
	__u32 ifindex;
	__u32 copied_bytes;
	__u32 in_place_bytes;
	__u64 reserved;
	struct __kernel_sockaddr_storage peer;
	struct __kernel_sockaddr_storage local;
	struct io_uring_zcrx_dgram_range ranges[IORING_ZCRX_DGRAM_MAX_RANGES];
};

/* Zero copy receive refill queue entry */
struct io_uring_zcrx_rqe {
	__u64	off;
	__u32	len;
	__u32	__pad;
};

struct io_uring_zcrx_cqe {
	__u64	off;
	__u64	__pad;
};

/* The bit from which area id is encoded into offsets */
#define IORING_ZCRX_AREA_SHIFT	48
#define IORING_ZCRX_AREA_MASK	(~(((__u64)1 << IORING_ZCRX_AREA_SHIFT) - 1))

struct io_uring_zcrx_offsets {
	__u32	head;
	__u32	tail;
	__u32	rqes;
	__u32	__resv2;
	__u64	__resv[2];
};

enum io_uring_zcrx_area_flags {
	IORING_ZCRX_AREA_DMABUF		= 1,

	/*
	 * The kernel allocates the area. The area is a set of order-0 pages
	 * that the process maps read-write. @addr and @dmabuf_fd must be 0.
	 * @len is the size in bytes, a multiple of the page size. The kernel
	 * returns the mmap offset in @mmap_offset. Valid only with
	 * ZCRX_REG_MAIO, and required by it.
	 */
	IORING_ZCRX_AREA_KERNEL		= 2,
};

struct io_uring_zcrx_area_reg {
	__u64	addr;
	__u64	len;
	__u64	rq_area_token;
	__u32	flags;
	__u32	dmabuf_fd;
	/*
	 * Output for IORING_ZCRX_AREA_KERNEL: the offset to pass to mmap() on
	 * the ring file descriptor to map the area. Must be 0 on input.
	 */
	__u64	mmap_offset;
	__u64	__resv2;
};

enum zcrx_reg_flags {
	ZCRX_REG_IMPORT		= 1,

	/*
	 * Register a zcrx instance without a net device. All data will be
	 * copied. The refill queue entries might not be automatically
	 * consumed and need to be flushed, see ZCRX_CTRL_FLUSH_RQ.
	 */
	ZCRX_REG_NODEV		= 2,

	/*
	 * Register a MAIO zcrx instance: the area is kernel memory, see
	 * IORING_ZCRX_AREA_KERNEL, and the kernel installs a provider of
	 * readable pages on every receive queue of the device @if_idx.
	 * @if_rxq must be 0. The kernel receives into the area and into
	 * ordinary pages when the area has no free page. Needs CAP_NET_ADMIN.
	 * May be combined with ZCRX_REG_NODEV. All data is then copied and
	 * the area serves as a test buffer.
	 */
	ZCRX_REG_MAIO		= 4,
};

enum zcrx_features {
	/*
	 * The user can ask for the desired rx page size by passing the
	 * value in struct io_uring_zcrx_ifq_reg::rx_buf_len.
	 */
	ZCRX_FEATURE_RX_PAGE_SIZE	= 1 << 0,
	ZCRX_FEATURE_EVENT		= 1 << 1,
	ZCRX_FEATURE_MAIO_DGRAM		= 1 << 2,
};

enum zcrx_event_type {
	ZCRX_EVENT_ALLOC_FAIL,
	ZCRX_EVENT_COPY,

	__ZCRX_EVENT_TYPE_LAST,
};

enum zcrx_event_desc_flags {
	/* If set, stats_offset holds a valid offset to a zcrx_stats struct */
	ZCRX_EVENT_DESC_FLAG_STATS = 1 << 0,
};

/*
 * One append-only layout. IO_URING_QUERY_ZCRX_EVENT reports the maximum size,
 * not the required registration size. stats_size selects the writable prefix.
 * UDP tail counters are diagnostic-only and stay zero with MAIO_DIAG disabled.
 */
struct zcrx_stats {
	__u64	copy_count;	/* ordinary fallback CQEs; UDP descriptor copy calls */
	__u64	copy_bytes;	/* cumulative bytes copied */

	/* The counters below count the events of a ZCRX_REG_MAIO instance. */
	__u64	limbo_enter;	/* cumulative pages parked, an outsider held a reference */
	__u64	limbo_leave;	/* cumulative parked pages that became free again */
	__u64	fallback_pages;	/* cumulative ordinary pages given to a pool, the area was full */
	__u64	exhaust_count;	/* cumulative times the area ran out, see ZCRX_EVENT_ALLOC_FAIL */
	__u64	dgram_ref_count;
	__u64	dgram_ref_bytes;
	__u64	dgram_drop_csum;
	__u64	dgram_drop_unsupported;
	__u64	dgram_drop_gso;
	__u64	dgram_drop_ranges;
	__u64	dgram_rq_flush;
};

struct zcrx_event_desc {
	__u64	user_data;
	__u32	type_mask;
	__u32	flags; /* see enum zcrx_event_desc_flags */
	__u64	stats_offset; /* offset from the beginning of refill ring region for stats */
	/* Writable capacity, in bytes, aligned to 8. Zero retains the original
	 * 16-byte prefix, or the 48-byte MAIO prefix. An explicit capacity must
	 * cover that prefix. Only min(stats_size, sizeof(zcrx_stats)) is written;
	 * bytes beyond it are untouched. Without ZCRX_EVENT_DESC_FLAG_STATS,
	 * stats_size must be zero.
	 */
	__u64	stats_size;
	__u64	__resv2[8];
};

/*
 * Argument for IORING_REGISTER_ZCRX_IFQ
 */
struct io_uring_zcrx_ifq_reg {
	__u32	if_idx;
	__u32	if_rxq;
	__u32	rq_entries;
	__u32	flags;

	__u64	area_ptr; /* pointer to struct io_uring_zcrx_area_reg */
	__u64	region_ptr; /* struct io_uring_region_desc * */

	struct io_uring_zcrx_offsets offsets;
	__u32	zcrx_id;
	__u32	rx_buf_len;
	__u64	event_desc; /* see struct zcrx_event_desc */
	__u64	__resv[2];
};

enum zcrx_ctrl_op {
	ZCRX_CTRL_FLUSH_RQ,
	ZCRX_CTRL_EXPORT,
	ZCRX_CTRL_ARM_EVENT,
	ZCRX_CTRL_ADD_AREA,

	__ZCRX_CTRL_LAST,
};

struct zcrx_ctrl_flush_rq {
	__u64		__resv[6];
};

struct zcrx_ctrl_export {
	__u32		zcrx_fd;
	__u32 		__resv1[11];
};

struct zcrx_ctrl_arm_event {
	__u32		event_type; /* see enum zcrx_event_type */
	__u32		__resv[11];
};

struct zcrx_ctrl_add_area {
	__u64		area_ptr; /* pointer to struct io_uring_zcrx_area_reg */
	__u64		__resv[5];
};

struct zcrx_ctrl {
	__u32	zcrx_id;
	__u32	op; /* see enum zcrx_ctrl_op */
	__u64	__resv[2];

	union {
		struct zcrx_ctrl_export		zc_export;
		struct zcrx_ctrl_flush_rq	zc_flush;
		struct zcrx_ctrl_arm_event	zc_arm_event;
		struct zcrx_ctrl_add_area	zc_area;
	};
};

#endif /* LINUX_IO_ZCRX_H */
