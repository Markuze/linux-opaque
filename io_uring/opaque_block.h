/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_OPAQUE_BLOCK_H
#define IO_URING_OPAQUE_BLOCK_H

#include <linux/bvec.h>
#include <linux/sizes.h>
#include <linux/spinlock.h>
#include <linux/types.h>

struct io_opaque_req;

#define IO_OPAQUE_BLOCK_MAX_BYTES SZ_1M

struct io_opaque_block_window {
	u64 start;
	u64 length;
	u64 capacity;
	u32 lbs;
	u32 max_logical;
};

struct io_opaque_block_cap {
	u32 physical_bytes;
	u32 pages;
	u64 charge;
};

struct io_opaque_block_plan {
	u64 physical_start;
	u64 charge;
	u32 physical_bytes;
	u32 skip;
	u32 length;
	u32 pages;
};

struct io_opaque_block_piece {
	u32 physical_bytes;
	u32 offset;
	u32 length;
	u32 start;
};

/*
 * Caller-owned bounded workspace, private until task-context finalization.
 * The caller pins op/registration and serializes task operations with uring_lock.
 * No generic opaque cancellation/cleanup may touch op until release succeeds.
 * Child callbacks only use lock-protected bookkeeping, never op or its pools.
 */
struct io_opaque_block_read {
	/* Protects child states, sentinel, first error and finalization handoff. */
	spinlock_t lock;
	struct io_opaque_req *op;
	struct io_opaque_block_plan plan;
	struct bio_vec *physical;
	u8 *children;
	u32 nr_children;
	u32 submitted;
	u32 pending;
	int error;
	bool prepared;
	bool sealed;
	bool ready;
	bool finalized;
	bool released;
};

int io_opaque_block_cap(u32 lbs, u32 max_logical,
			struct io_opaque_block_cap *cap);
int io_opaque_block_plan(const struct io_opaque_block_window *window,
			 u64 offset, u64 length, struct io_opaque_block_plan *plan);
int io_opaque_block_piece(const struct io_opaque_block_plan *plan, u32 index,
			  struct io_opaque_block_piece *piece);
/* Fresh read/workspace only. No allocations outside the existing store pools. */
int io_opaque_block_prepare(struct io_opaque_block_read *read,
			    struct io_opaque_req *op,
			    const struct io_opaque_block_window *window,
			    u64 offset, u64 length, struct bio_vec *physical,
			    u8 *children, u32 capacity, u32 nr_children);
int io_opaque_block_child_submit(struct io_opaque_block_read *read, u32 index);
/* Return 1 only for the unique finalization handoff, 0 for accepted progress. */
int io_opaque_block_child_done(struct io_opaque_block_read *read, u32 index,
			       int error);
int io_opaque_block_submission_done(struct io_opaque_block_read *read, int error);
/* Task context only; success leaves an unpublished, finalized op->data. */
int io_opaque_block_finish(struct io_opaque_block_read *read);
int io_opaque_block_release(struct io_opaque_block_read *read);

#ifdef CONFIG_IO_URING_OPAQUE_BLOCK
struct queue_limits;
struct io_uring_opaque_block_control;
int io_opaque_block_queue_check(const struct queue_limits *lim, u32 lbs);
int io_opaque_block_control_check(const struct io_uring_opaque_block_control *ctl);
#endif

#endif /* IO_URING_OPAQUE_BLOCK_H */
