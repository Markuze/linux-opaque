// SPDX-License-Identifier: GPL-2.0
/* Private construction and the optional restricted raw-block READ endpoint. */
#include <linux/log2.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/string.h>

#include "opaque_internal.h"
#include "opaque_block.h"

enum io_opaque_block_child_state {
	IO_OPAQUE_BLOCK_UNUSED,
	IO_OPAQUE_BLOCK_ACTIVE,
	IO_OPAQUE_BLOCK_DONE,
};

int io_opaque_block_cap(u32 lbs, u32 max_logical,
			struct io_opaque_block_cap *cap)
{
	struct io_opaque_block_cap result;

	/* This gate guarantees that every covering page has a visible extent. */
	if (lbs < 512 || lbs > PAGE_SIZE || !is_power_of_2(lbs))
		return -EOPNOTSUPP;
	if (!max_logical)
		return -EINVAL;
	if (max_logical > IO_OPAQUE_BLOCK_MAX_BYTES)
		return -EMSGSIZE;
	result.physical_bytes = ALIGN(max_logical + lbs - 1, lbs);
	result.pages = DIV_ROUND_UP(result.physical_bytes, PAGE_SIZE);
	result.charge = (u64)result.pages * PAGE_SIZE;
	*cap = result;
	return 0;
}

int io_opaque_block_plan(const struct io_opaque_block_window *window,
			 u64 offset, u64 length, struct io_opaque_block_plan *plan)
{
	struct io_opaque_block_plan result;
	struct io_opaque_block_cap cap;
	u64 window_end, logical_end, start, end, rounded;
	int ret;

	ret = io_opaque_block_cap(window->lbs, window->max_logical, &cap);
	if (ret)
		return ret;
	if (!window->length || !length)
		return -EINVAL;
	if (check_add_overflow(window->start, window->length, &window_end))
		return -EOVERFLOW;
	if (!IS_ALIGNED(window->start, window->lbs) ||
	    !IS_ALIGNED(window->length, window->lbs))
		return -EINVAL;
	if (length > window->max_logical)
		return -EMSGSIZE;
	if (check_add_overflow(offset, length, &logical_end) ||
	    check_add_overflow(window->start, offset, &start) ||
	    check_add_overflow(start, length, &end) ||
	    check_add_overflow(end, -end & (window->lbs - 1), &rounded))
		return -EOVERFLOW;
	if (window_end > window->capacity || logical_end > window->length ||
	    rounded > window_end)
		return -ERANGE;
	result.physical_start = round_down(start, window->lbs);
	result.physical_bytes = rounded - result.physical_start;
	result.skip = start - result.physical_start;
	result.length = length;
	result.pages = DIV_ROUND_UP(result.physical_bytes, PAGE_SIZE);
	result.charge = (u64)result.pages * PAGE_SIZE;
	if (result.pages > cap.pages)
		return -EMSGSIZE;
	*plan = result;
	return 0;
}

int io_opaque_block_piece(const struct io_opaque_block_plan *plan, u32 index,
			  struct io_opaque_block_piece *piece)
{
	u64 at = (u64)index * PAGE_SIZE;
	u64 next, start, end;

	if (index >= plan->pages)
		return -ERANGE;
	next = min_t(u64, at + PAGE_SIZE, plan->physical_bytes);
	start = max_t(u64, at, plan->skip);
	end = min_t(u64, next, (u64)plan->skip + plan->length);
	if (start >= end)
		return -EOPNOTSUPP;
	piece->physical_bytes = next - at;
	piece->offset = start - at;
	piece->length = end - start;
	piece->start = start - plan->skip;
	return 0;
}

static void io_opaque_block_abort(struct io_opaque_block_read *read)
{
	io_opaque_slot_unreserve(read->op);
	io_opaque_create_release(read->op);
	read->op->handle = 0;
	memset(read->physical, 0, array_size(read->plan.pages,
					     sizeof(*read->physical)));
	read->released = true;
}

static int io_opaque_block_build(struct io_opaque_block_read *read, bool nowait)
{
	struct io_opaque_req *op = read->op;
	struct io_opaque_store *store = op->store;
	u32 i;

	io_opaque_builder_index_init(store, op->data);
	for (i = 0; i < read->plan.pages; i++) {
		struct io_opaque_block_piece piece;
		struct io_opaque_extent *extent;
		struct page *page;
		int ret;

		ret = io_opaque_block_piece(&read->plan, i, &piece);
		if (ret)
			return ret;
		page = io_opaque_inventory_take(store);
		/* Pages earlier transmits still hold come back: retryable back-pressure. */
		if (!page)
			return atomic_read(&store->inventory->nr_cooling) ? -ENOBUFS : -ENOMEM;
		extent = io_opaque_extent_new_owned(store, op->registration,
						    page, piece.offset, piece.length,
						    piece.start, IO_OPAQUE_EXT_RESERVED);
		if (IS_ERR(extent)) {
			io_opaque_unit_put(store, page);
			return PTR_ERR(extent);
		}
		op->create_reserved -= PAGE_SIZE;
		extent->backing->ref = IO_OPAQUE_REF_UNIT;
		extent->backing->block_private = true;
		io_opaque_builder_index_append(store, op->data, extent);
		op->data->length += piece.length;
		bvec_set_page(&read->physical[i], page, piece.physical_bytes, 0);
		if (!nowait)
			cond_resched();
	}
	return 0;
}

/*
 * With @nowait nothing here sleeps: the store pools and inventory are taken
 * under spinlocks only. M has fixed slots and a spinlock table; the slot
 * remains the last reservation so no fallible work follows admission.
 */
static int __io_opaque_block_prepare(struct io_opaque_block_read *read,
				     struct io_opaque_req *op,
				     const struct io_opaque_block_window *window,
				     u64 offset, u64 length, struct bio_vec *physical,
				     u8 *children, u32 capacity, u32 nr_children,
				     bool nowait)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_block_plan plan;
	struct mem_cgroup *old;
	int ret;

	if (!nowait)
		might_sleep();
	lockdep_assert_held(&op->req->ctx->uring_lock);
	ret = io_opaque_block_plan(window, offset, length, &plan);
	if (ret)
		return ret;
	if (!physical || !children || !nr_children || nr_children > plan.pages)
		return -EINVAL;
	if (capacity < plan.pages)
		return -EMSGSIZE;
	if (length > store->config.max_object_size)
		return -EMSGSIZE;
	if (op->data || op->slot_reserved || op->create_reserved || op->handle)
		return -EBUSY;
	if (!op->registration || op->registration->store != store ||
	    !store->retention_reserved || !store->inventory || !store->versions ||
	    !store->fixed_tables)
		return -EOPNOTSUPP;
	if (READ_ONCE(store->dead))
		return -ESHUTDOWN;
	memset(read, 0, sizeof(*read));
	spin_lock_init(&read->lock);
	read->op = op;
	read->plan = plan;
	read->physical = physical;
	read->children = children;
	read->nr_children = nr_children;
	memset(children, IO_OPAQUE_BLOCK_UNUSED, nr_children);
	memset(physical, 0, array_size(plan.pages, sizeof(*physical)));
	op->length = length;
	old = set_active_memcg(store->memcg);
	op->data = io_opaque_data_new_owned(store, op->registration);
	set_active_memcg(old);
	if (!op->data) {
		ret = -ENOMEM;
		goto abort;
	}
	if (!nowait) {
		ret = io_opaque_slot_reserve(op);
		if (ret)
			goto abort;
	}
	if (!io_opaque_charge(store, plan.charge, true)) {
		ret = -ENOBUFS;
		goto abort;
	}
	op->create_reserved = plan.charge;
	ret = io_opaque_block_build(read, nowait);
	if (ret)
		goto abort;
	read->pending = 1; /* Submission sentinel, independent of child callbacks. */
	read->prepared = true;
	return 0;
abort:
	io_opaque_block_abort(read);
	return ret;
}

int io_opaque_block_prepare(struct io_opaque_block_read *read,
			    struct io_opaque_req *op,
			    const struct io_opaque_block_window *window,
			    u64 offset, u64 length, struct bio_vec *physical,
			    u8 *children, u32 capacity, u32 nr_children)
{
	return __io_opaque_block_prepare(read, op, window, offset, length, physical,
					 children, capacity, nr_children, false);
}

int io_opaque_block_child_submit(struct io_opaque_block_read *read, u32 index)
{
	guard(spinlock_irqsave)(&read->lock);
	if (!read->prepared || index >= read->nr_children)
		return -EINVAL;
	if (read->sealed)
		return -ESHUTDOWN;
	if (read->children[index] != IO_OPAQUE_BLOCK_UNUSED)
		return -EALREADY;
	read->children[index] = IO_OPAQUE_BLOCK_ACTIVE;
	read->submitted++;
	read->pending++;
	return 0;
}

/* The lock orders completed payload stores before task-context finalization. */
static int io_opaque_block_complete(struct io_opaque_block_read *read, int error)
{
	lockdep_assert_held(&read->lock);
	if (!read->error && error)
		read->error = error;
	if (--read->pending)
		return 0;
	read->ready = true;
	return 1;
}

static int __io_opaque_block_child_done(struct io_opaque_block_read *read,
					u32 index, int error)
{
	lockdep_assert_held(&read->lock);
	if (!read->prepared || index >= read->nr_children || error > 0)
		return -EINVAL;
	if (read->children[index] == IO_OPAQUE_BLOCK_DONE)
		return -EALREADY;
	if (read->children[index] != IO_OPAQUE_BLOCK_ACTIVE)
		return -EINVAL;
	read->children[index] = IO_OPAQUE_BLOCK_DONE;
	return io_opaque_block_complete(read, error);
}

int io_opaque_block_child_done(struct io_opaque_block_read *read, u32 index,
			       int error)
{
	guard(spinlock_irqsave)(&read->lock);
	return __io_opaque_block_child_done(read, index, error);
}

static int __io_opaque_block_submission_done(struct io_opaque_block_read *read,
					     int error)
{
	lockdep_assert_held(&read->lock);
	if (!read->prepared || error > 0)
		return -EINVAL;
	if (read->sealed)
		return -EALREADY;
	if (!error && read->submitted != read->nr_children)
		return -EINVAL;
	read->sealed = true;
	return io_opaque_block_complete(read, error);
}

int io_opaque_block_submission_done(struct io_opaque_block_read *read, int error)
{
	guard(spinlock_irqsave)(&read->lock);
	return __io_opaque_block_submission_done(read, error);
}

int io_opaque_block_finish(struct io_opaque_block_read *read)
{
	int ret;

	might_sleep();
	lockdep_assert_held(&read->op->req->ctx->uring_lock);
	scoped_guard(spinlock_irqsave, &read->lock) {
		if (!read->prepared)
			return -EINVAL;
		if (read->finalized)
			return -EALREADY;
		if (!read->ready)
			return -EAGAIN;
		read->finalized = true;
		ret = read->error;
	}
	if (!ret)
		ret = io_opaque_vector(read->op->store, read->op->data, false, NULL);
	if (ret)
		io_opaque_block_abort(read);
	return ret;
}

int io_opaque_block_release(struct io_opaque_block_read *read)
{
	might_sleep();
	lockdep_assert_held(&read->op->req->ctx->uring_lock);
	if (read->released)
		return 0;
	scoped_guard(spinlock_irqsave, &read->lock) {
		if (!read->ready)
			return -EBUSY;
		read->finalized = true;
	}
	io_opaque_block_abort(read);
	return 0;
}

#ifdef CONFIG_IO_URING_OPAQUE_BLOCK
#include <linux/anon_inodes.h>
#include <linux/bio.h>
#include <linux/blk-cgroup.h>
#include <linux/blkdev.h>
#include <linux/buffer_head.h>
#include <linux/cgroup.h>
#include <linux/file.h>
#include <linux/ioprio.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <xen/xen.h>

#include "io_uring.h"
#include "rsrc.h"
#include "timeout.h"

#define IO_OPAQUE_BLOCK_DEPTH_MAX 64

struct io_opaque_block_endpoint {
	struct mutex lock;
	struct file *auth;
	struct file *claim;
	struct io_opaque_block_window window;
	struct user_struct *user;
	struct mm_struct *mm;
	u32 depth;
	u32 inflight;
	u32 rights;
	bool shutdown;
	bool dead;
	/*
	 * One workspace per admissible request, charged at bind. A slot is
	 * taken and returned under @lock, at admission and where inflight
	 * drops, so outside @lock no more than inflight slots are taken.
	 */
	void *pool;
	size_t slot_bytes;
	unsigned long pool_charged;
	u32 slot_pages;
	u32 nr_free;
	u8 free[IO_OPAQUE_BLOCK_DEPTH_MAX];
};

struct io_opaque_block_bio {
	struct bio bio;
	struct io_opaque_block_io *io;
	u32 index;
};

struct io_opaque_block_io {
	struct io_opaque_block_read read;
	struct io_opaque_req *op;
	struct io_opaque_block_endpoint *endpoint;
	struct file *endpoint_file;
	struct cgroup_subsys_state *blkcg;
	struct io_kiocb *timeout;
	struct bio_vec *physical;
	u8 *children;
	/* The endpoint whose pool slot this is, or NULL if allocated and charged. */
	struct io_opaque_block_endpoint *pool;
	u32 slot;
	u32 capacity;
	u32 initialized;
	unsigned long charged;
	u16 ioprio;
	/* Protected by read.lock after prepare, including the worker handoff. */
	bool admitted;
	bool work_released;
	bool queued;
	bool retiring;
	bool done;
	/* Task context, under uring_lock: expiry won but its task work is pending. */
	bool waiting_timeout;
	/* Admitted by a non-blocking issue, with REQ_NOWAIT children. */
	bool nowait;
	/* Timed requests gate each child and release uring_lock across submit_bio. */
	bool timed;
	/* A REQ_NOWAIT child was refused: redo the whole request from io-wq. */
	bool wouldblock;
	/* Independent of retryable refusals, protected by read.lock. */
	int terminal_error;
	struct io_opaque_block_bio bios[];
};

/*
 * Deliberately conservative, and enough for multi-page children: every
 * segment is a page-aligned page except a short last one, so whole-page
 * segments are always legal.
 */
int io_opaque_block_queue_check(const struct queue_limits *lim, u32 lbs)
{
	if (lbs < 512 || lbs > PAGE_SIZE || !is_power_of_2(lbs) ||
	    lim->logical_block_size != lbs || lim->max_sectors < PAGE_SIZE / 512 ||
	    lim->max_hw_sectors < PAGE_SIZE / 512 || !lim->max_segments ||
	    lim->max_segment_size < PAGE_SIZE ||
	    lim->seg_boundary_mask < PAGE_SIZE - 1 ||
	    (lim->virt_boundary_mask && lim->virt_boundary_mask != PAGE_SIZE - 1) ||
	    ((lim->dma_alignment | lim->dma_pad_mask) & ~(lbs - 1)) ||
	    lim->chunk_sectors ||
	    lim->integrity.metadata_size || (lim->features & BLK_FEAT_ZONED))
		return -EOPNOTSUPP;
	return 0;
}

/*
 * Pages per child BIO: as many consecutive pages as one unsplit BIO carries
 * under the snapshot limits. A page is at most one segment; queue_check()
 * guarantees at least one page.
 */
static u32 io_opaque_block_child_pages(const struct queue_limits *lim)
{
	return min_t(u32, min_t(u32, BIO_MAX_VECS, lim->max_segments),
		     lim->max_sectors >> (PAGE_SHIFT - SECTOR_SHIFT));
}

/* The production validator at the child's own size: zero means no split. */
static bool io_opaque_block_child_fits(struct bio *bio, const struct queue_limits *lim)
{
	u64 max = min_t(u64, bio->bi_iter.bi_size, (u64)lim->max_sectors << SECTOR_SHIFT);
	unsigned int segments;

	return !bio_split_rw_at(bio, lim, &segments, max);
}

/* Free the pool and its bind-time charge; every slot is back. */
static void io_opaque_block_pool_free(struct io_opaque_block_endpoint *ep)
{
	if (!ep->pool)
		return;
	WARN_ON_ONCE(ep->nr_free != ep->depth);
	kvfree(ep->pool);
	ep->pool = NULL;
	io_unaccount_mem(ep->user, ep->mm, ep->pool_charged);
	ep->pool_charged = 0;
}

/* Shut down or dead, and drained: no admission can follow, so the pool goes too. */
static void io_opaque_block_drop_claim(struct io_opaque_block_endpoint *ep)
{
	lockdep_assert_held(&ep->lock);
	if ((ep->shutdown || READ_ONCE(ep->dead)) && !ep->inflight) {
		if (ep->claim) {
			bdev_fput(ep->claim);
			ep->claim = NULL;
		}
		io_opaque_block_pool_free(ep);
	}
}

static void io_opaque_block_mark_dead(struct block_device *bdev, bool surprise)
{
	struct io_opaque_block_endpoint *ep = bdev->bd_holder;

	/* Anchor survives until bdev_fput; do not acquire ep->lock under this. */
	WRITE_ONCE(ep->dead, true);
	mutex_unlock(&bdev->bd_holder_lock);
}

static const struct blk_holder_ops io_opaque_block_holder_ops = {
	.mark_dead = io_opaque_block_mark_dead,
};

static int io_opaque_block_endpoint_release(struct inode *inode, struct file *file)
{
	struct io_opaque_block_endpoint *ep = file->private_data;

	mutex_lock(&ep->lock);
	ep->shutdown = true;
	/* Each admitted request holds its endpoint file through generic cleanup. */
	WARN_ON_ONCE(ep->inflight);
	io_opaque_block_drop_claim(ep);
	mutex_unlock(&ep->lock);
	fput(ep->auth);
	io_unaccount_mem(ep->user, ep->mm, 1);
	free_uid(ep->user);
	if (ep->mm)
		mmdrop(ep->mm);
	kfree(ep);
	return 0;
}

static const struct file_operations io_opaque_block_fops = {
	.owner = THIS_MODULE,
	.release = io_opaque_block_endpoint_release,
};

/* A workspace: @nr_children BIOs and child states, @nr_segs vectors, WRITE's starts. */
static size_t io_opaque_block_io_bytes(u32 nr_children, u32 nr_segs, bool write)
{
	struct io_opaque_block_io *io;

	return struct_size(io, bios, nr_children) +
	       array_size(nr_segs, sizeof(struct bio_vec)) +
	       (write ? array_size(nr_children + 1, sizeof(u32)) : 0) + nr_children;
}

/*
 * Preallocate one workspace per admissible request, each enough for any READ
 * and any WRITE of up to one vector per page, of the window's max_logical.
 * It is charged once, here, to the endpoint's memlock account and the
 * binder's memory cgroup. Best effort: without a pool, every request
 * allocates and charges its own workspace, as it always did.
 */
static void io_opaque_block_pool_init(struct io_opaque_block_endpoint *ep)
{
	u32 pages = DIV_ROUND_UP(ep->window.max_logical + 2 * PAGE_SIZE - 2, PAGE_SIZE);
	size_t slot = ALIGN(io_opaque_block_io_bytes(pages, pages, true), SMP_CACHE_BYTES);
	unsigned long charge = PAGE_ALIGN(slot * ep->depth) >> PAGE_SHIFT;
	u32 i;

	if (io_account_mem(ep->user, ep->mm, charge))
		return;
	ep->pool = kvzalloc(slot * ep->depth, GFP_KERNEL_ACCOUNT);
	if (!ep->pool) {
		io_unaccount_mem(ep->user, ep->mm, charge);
		return;
	}
	ep->slot_bytes = slot;
	ep->slot_pages = pages;
	ep->pool_charged = charge;
	for (i = 0; i < ep->depth; i++)
		ep->free[i] = i;
	ep->nr_free = ep->depth;
}

/*
 * @op's workspace, for @nr_children BIOs over @nr_segs vectors. A slot of
 * @ep's pool if it fits, taken under ep->lock after the depth check: neither
 * allocation nor charge, nor sleeping. Otherwise it is allocated and charged
 * to the store, without sleeping if @nowait, as before the pool. A workspace
 * that is not admitted goes back under the same ep->lock hold.
 */
static int io_opaque_block_io_get(struct io_kiocb *req, struct io_opaque_req *op,
				  struct io_opaque_block_endpoint *ep, u32 nr_children,
				  u32 nr_segs, bool write, bool nowait)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_block_io *io;

	/* The depth check bounds the slots taken: an empty pool is a bug. */
	if (ep && ep->pool && nr_children <= ep->slot_pages && nr_segs <= ep->slot_pages &&
	    !WARN_ON_ONCE(!ep->nr_free)) {
		u32 slot;

		lockdep_assert_held(&ep->lock);
		slot = ep->free[--ep->nr_free];
		io = ep->pool + slot * ep->slot_bytes;
		memset(io, 0, struct_size(io, bios, nr_children));
		io->pool = ep;
		io->slot = slot;
		io->physical = (void *)&io->bios[ep->slot_pages];
		memset(io->physical, 0, array_size(nr_segs, sizeof(*io->physical)));
		io->children = (void *)((u32 *)&io->physical[ep->slot_pages] +
					ep->slot_pages + 1);
	} else {
		size_t bytes = io_opaque_block_io_bytes(nr_children, nr_segs, write);
		struct mem_cgroup *old;
		int ret;

		ret = io_account_mem(store->user, store->mm, PAGE_ALIGN(bytes) >> PAGE_SHIFT);
		if (ret)
			return ret;
		old = set_active_memcg(store->memcg);
		io = nowait ? kzalloc(bytes, GFP_NOWAIT | __GFP_ACCOUNT | __GFP_NOWARN) :
			      kvzalloc(bytes, GFP_KERNEL_ACCOUNT);
		set_active_memcg(old);
		if (!io) {
			io_unaccount_mem(store->user, store->mm, PAGE_ALIGN(bytes) >> PAGE_SHIFT);
			return nowait ? -EAGAIN : -ENOMEM;
		}
		io->charged = PAGE_ALIGN(bytes) >> PAGE_SHIFT;
		io->physical = (void *)&io->bios[nr_children];
		io->children = write ? (void *)((u32 *)&io->physical[nr_segs] + nr_children + 1) :
				       (void *)&io->physical[nr_segs];
	}
	io->op = op;
	/* READ's capacity bounds the vectors, WRITE's counts the children. */
	io->capacity = write ? nr_children : nr_segs;
	io->ioprio = op->block_ioprio;
#ifdef CONFIG_BLK_CGROUP
	if (op->block_blkcg) {
		io->blkcg = op->block_blkcg;
		css_get(io->blkcg);
	} else {
		rcu_read_lock();
		io->blkcg = task_css(req->tctx->task, io_cgrp_id);
		css_get(io->blkcg);
		rcu_read_unlock();
	}
#endif
	op->block = io;
	return 0;
}

/* Back to its pool slot, under ep->lock, or freed and uncharged. */
static void io_opaque_block_io_put(struct io_opaque_req *op)
{
	struct io_opaque_block_io *io = op->block;
	u32 i;

	for (i = 0; i < io->initialized; i++)
		bio_uninit(&io->bios[i].bio);
#ifdef CONFIG_BLK_CGROUP
	css_put(io->blkcg);
#endif
	op->block = NULL;
	if (io->pool) {
		lockdep_assert_held(&io->pool->lock);
		if (!WARN_ON_ONCE(io->pool->nr_free >= io->pool->depth))
			io->pool->free[io->pool->nr_free++] = io->slot;
		return;
	}
	io_unaccount_mem(op->store->user, op->store->mm, io->charged);
	kvfree(io);
}

int io_opaque_block_control_check(const struct io_uring_opaque_block_control *ctl)
{
	struct io_opaque_block_cap cap;
	u64 end;

	if (ctl->size != sizeof(*ctl) || ctl->command > IORING_OPAQUE_BLOCK_UNBIND ||
	    ctl->fd < 0 || ctl->flags || ctl->features || ctl->capacity ||
	    ctl->logical_block_size || ctl->state || ctl->inflight ||
	    memchr_inv(ctl->__resv, 0, sizeof(ctl->__resv)))
		return -EINVAL;
	if (ctl->command != IORING_OPAQUE_BLOCK_BIND)
		return ctl->rights || ctl->window_start || ctl->window_length ||
			ctl->max_bytes || ctl->depth ? -EINVAL : 0;
	if (ctl->rights != IORING_OPAQUE_BLOCK_RIGHT_READ &&
	    ctl->rights != (IORING_OPAQUE_BLOCK_RIGHT_READ | IORING_OPAQUE_BLOCK_RIGHT_WRITE))
		return -EOPNOTSUPP;
	if (!ctl->window_length || !ctl->depth || ctl->depth > IO_OPAQUE_BLOCK_DEPTH_MAX)
		return -EINVAL;
	if (check_add_overflow(ctl->window_start, ctl->window_length, &end) ||
	    end > LLONG_MAX || ctl->window_length > SIZE_MAX)
		return -EOVERFLOW;
	return io_opaque_block_cap(512, ctl->max_bytes, &cap);
}

static int io_opaque_block_bind(struct io_ring_ctx *ctx,
			      struct io_uring_opaque_block_control *ctl)
{
	struct io_opaque_block_endpoint *ep;
	struct block_device *bdev;
	struct file *file;
	loff_t pos = ctl->window_start;
	u64 end = ctl->window_start + ctl->window_length;
	int fd, ret;

	ep = kzalloc_obj(*ep, GFP_KERNEL_ACCOUNT);
	if (!ep)
		return -ENOMEM;
	mutex_init(&ep->lock);
	ep->auth = fget(ctl->fd);
	if (!ep->auth) {
		ret = -EBADF;
		goto free;
	}
	/* Claim helper independently validates type, open mode and device policy. */
	ep->rights = ctl->rights;
	if (ep->rights & IORING_OPAQUE_BLOCK_RIGHT_WRITE)
		ep->claim = bdev_file_claim_rw_from_file(ep->auth, ep,
						       &io_opaque_block_holder_ops);
	else
		ep->claim = bdev_file_claim_ro_from_file(ep->auth, ep,
						       &io_opaque_block_holder_ops);
	if (IS_ERR(ep->claim)) {
		ret = PTR_ERR(ep->claim);
		ep->claim = NULL;
		goto auth;
	}
	bdev = file_bdev(ep->claim);
	ep->window = (struct io_opaque_block_window) {
		.start = ctl->window_start, .length = ctl->window_length,
		.capacity = bdev_nr_bytes(bdev), .lbs = bdev_logical_block_size(bdev),
		.max_logical = ctl->max_bytes,
	};
	ep->depth = ctl->depth;
	ret = io_opaque_block_queue_check(bdev_limits(bdev), ep->window.lbs);
	if (ret)
		goto claim;
	ret = -ERANGE;
	if (end > ep->window.capacity)
		goto claim;
	ret = -EINVAL;
	if (!IS_ALIGNED(pos, ep->window.lbs) ||
	    !IS_ALIGNED(ctl->window_length, ep->window.lbs))
		goto claim;
	ret = rw_verify_area(READ, ep->auth, &pos, ctl->window_length);
	if (!ret && (ep->rights & IORING_OPAQUE_BLOCK_RIGHT_WRITE)) {
		pos = ctl->window_start;
		ret = rw_verify_area(WRITE, ep->auth, &pos, ctl->window_length);
	}
	if (ret)
		goto claim;
	/* Whole mapping, not only the authorized payload window. */
	filemap_invalidate_lock(bdev->bd_mapping);
	ret = filemap_write_and_wait(bdev->bd_mapping);
	if (!ret) {
		/* As invalidate_bdev(): per-CPU bh LRUs pin cached blocks. */
		invalidate_bh_lrus();
		ret = invalidate_inode_pages2(bdev->bd_mapping);
	}
	filemap_invalidate_unlock(bdev->bd_mapping);
	if (ret)
		goto claim;
	if (READ_ONCE(ep->dead) || !disk_live(bdev->bd_disk)) {
		ret = -ENODEV;
		goto claim;
	}
	ep->user = ctx->user ? get_uid(ctx->user) : NULL;
	ep->mm = ctx->mm_account;
	if (ep->mm)
		mmgrab(ep->mm);
	ret = io_account_mem(ep->user, ep->mm, 1);
	if (ret)
		goto account;
	io_opaque_block_pool_init(ep);
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		ret = fd;
		goto uncharge;
	}
	file = anon_inode_create_getfile("[io_uring-opaque-block]",
					&io_opaque_block_fops, ep,
					O_RDONLY | O_CLOEXEC, NULL);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		put_unused_fd(fd);
		goto uncharge;
	}
	fd_install(fd, file);
	return fd;
uncharge:
	io_opaque_block_pool_free(ep);
	io_unaccount_mem(ep->user, ep->mm, 1);
account:
	free_uid(ep->user);
	if (ep->mm)
		mmdrop(ep->mm);
claim:
	bdev_fput(ep->claim);
auth:
	fput(ep->auth);
free:
	kfree(ep);
	return ret;
}

int io_register_opaque_block(struct io_ring_ctx *ctx, void __user *arg)
{
	struct io_uring_opaque_block_control ctl;
	struct io_opaque_block_endpoint *ep;
	struct file *file;
	int ret;

	if (copy_from_user(&ctl, arg, sizeof(ctl)))
		return -EFAULT;
	ret = io_opaque_block_control_check(&ctl);
	if (ret)
		return ret;
	if (ctl.command == IORING_OPAQUE_BLOCK_BIND)
		return io_opaque_block_bind(ctx, &ctl);
	file = fget(ctl.fd);
	if (!file)
		return -EBADF;
	ret = -EBADF;
	if (file->f_op != &io_opaque_block_fops)
		goto put;
	ep = file->private_data;
	mutex_lock(&ep->lock);
	if (ctl.command == IORING_OPAQUE_BLOCK_UNBIND)
		ep->shutdown = true;
	io_opaque_block_drop_claim(ep);
	ctl.rights = ep->rights;
	ctl.window_start = ep->window.start;
	ctl.window_length = ep->window.length;
	ctl.max_bytes = ep->window.max_logical;
	ctl.depth = ep->depth;
	ctl.capacity = ep->window.capacity;
	ctl.logical_block_size = ep->window.lbs;
	ctl.features = IORING_OPAQUE_BLOCK_FEAT_READ;
	if (ep->rights & IORING_OPAQUE_BLOCK_RIGHT_WRITE)
		ctl.features |= IORING_OPAQUE_BLOCK_FEAT_WRITE;
	ctl.inflight = ep->inflight;
	if (ep->shutdown || READ_ONCE(ep->dead))
		ctl.state |= IORING_OPAQUE_BLOCK_STATE_SHUTDOWN;
	if (!ep->claim)
		ctl.state |= IORING_OPAQUE_BLOCK_STATE_DRAINED;
	mutex_unlock(&ep->lock);
	ret = copy_to_user(arg, &ctl, sizeof(ctl)) ? -EFAULT : 0;
put:
	fput(file);
	return ret;
}

int io_opaque_block_read_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
	struct io_opaque_store *store;
	struct io_opaque_req *op;
	u32 length = READ_ONCE(sqe->len);
	u32 id = READ_ONCE(sqe->opaque_store_id);
	u16 prio = READ_ONCE(sqe->ioprio);
	int ret;

	if (!(req->ctx->flags & IORING_SETUP_CQE32))
		return -EOPNOTSUPP;
	if (!length || length > IO_OPAQUE_BLOCK_MAX_BYTES ||
	    READ_ONCE(sqe->addr) || READ_ONCE(sqe->addr3) ||
	    READ_ONCE(sqe->rw_flags) || READ_ONCE(sqe->buf_index) ||
	    READ_ONCE(sqe->__pad2[0]) || (req->flags & REQ_F_CQE_SKIP))
		return -EINVAL;
	if (prio) {
		ret = ioprio_check_cap(prio);
		if (ret)
			return ret;
	} else {
		prio = get_current_ioprio();
	}
	store = xa_load(&req->ctx->opaque_stores, id);
	if (!store)
		return -ENXIO;
	if (store->rx)
		return -EOPNOTSUPP;
	if (length > store->config.max_object_size)
		return -EMSGSIZE;
	op = io_opaque_req_alloc(req, store, id, U16_MAX - 2);
	if (IS_ERR(op))
		return PTR_ERR(op);
	op->offset = READ_ONCE(sqe->off);
	op->length = length;
	op->block_ioprio = prio;
	/* The workspace waits for the endpoint and its queue limits, at issue. */
#ifdef CONFIG_BLK_CGROUP
	rcu_read_lock();
	op->block_blkcg = task_css(req->tctx->task, io_cgrp_id);
	css_get(op->block_blkcg);
	rcu_read_unlock();
#endif
	return 0;
}

/* READ's vector table: the object's pages, and one more at either end. */
static u32 io_opaque_block_read_capacity(u32 length)
{
	return DIV_ROUND_UP(length + 2 * PAGE_SIZE - 2, PAGE_SIZE);
}

static void io_opaque_block_ready(struct io_tw_req tw_req, io_tw_token_t tw);
static void io_opaque_block_write_ready(struct io_tw_req tw_req, io_tw_token_t tw);

/*
 * Elect the single context that queues final task work. A caller that does not
 * win must not touch io once read.lock is dropped: the winner's task work may
 * already have freed it, together with the BIOs embedded in it.
 */
static struct io_kiocb *io_opaque_block_elect(struct io_opaque_block_io *io)
{
	lockdep_assert_held(&io->read.lock);
	if (!io->read.ready || !io->work_released || io->queued)
		return NULL;
	io->queued = true;
	return io->op->req;
}

/* Only the elected winner calls this; req cannot complete before it is queued. */
static void io_opaque_block_queue(struct io_kiocb *req)
{
	if (!req)
		return;
	req->io_task_work.func = req->opcode == IORING_OP_OPAQUE_BLOCK_WRITE ?
		io_opaque_block_write_ready : io_opaque_block_ready;
	io_req_task_work_add(req);
}

/* Drop the submission sentinel; readiness and election share one lock hold. */
static void io_opaque_block_submitted(struct io_opaque_block_io *io, int error)
{
	struct io_kiocb *req = NULL;

	scoped_guard(spinlock_irqsave, &io->read.lock) {
		if (error && !(error == -EAGAIN && io->wouldblock) &&
		    !(error == -ECANCELED && io->timed) &&
		    !io->terminal_error)
			io->terminal_error = error;
		if (__io_opaque_block_submission_done(&io->read, error) == 1)
			req = io_opaque_block_elect(io);
	}
	io_opaque_block_queue(req);
}

static bool io_opaque_block_opcode(struct io_kiocb *req)
{
	return req->opcode == IORING_OP_OPAQUE_BLOCK_READ ||
	       req->opcode == IORING_OP_OPAQUE_BLOCK_WRITE;
}

bool io_opaque_block_timed_out(struct io_kiocb *req)
{
	struct io_opaque_req *op = req->async_data;

	return io_opaque_block_opcode(req) && (req->flags & REQ_F_LINK_TIMEOUT) &&
	       op && READ_ONCE(op->canceled);
}

void io_opaque_block_work_released(struct io_kiocb *req)
{
	struct io_opaque_req *op;
	struct io_opaque_block_io *io;
	struct io_kiocb *ready = NULL;

	if (!io_opaque_block_opcode(req) || !req->async_data)
		return;
	op = req->async_data;
	io = op->block;
	if (!io || !READ_ONCE(io->admitted))
		return;
	scoped_guard(spinlock_irqsave, &io->read.lock) {
		io->work_released = true;
		ready = io_opaque_block_elect(io);
	}
	/* The other winner may rearm and free io as soon as the lock drops. */
	io_opaque_block_queue(ready);
}

bool io_opaque_block_admitted(struct io_kiocb *req)
{
	struct io_opaque_req *op;

	if (!io_opaque_block_opcode(req) || !req->async_data)
		return false;
	op = req->async_data;
	return op->block && op->block->admitted && !op->block->done;
}

bool io_opaque_block_defer_timeout(struct io_kiocb *prev, struct io_kiocb *timeout)
{
	struct io_opaque_req *op;

	lockdep_assert_held(&prev->ctx->uring_lock);
	if (!io_opaque_block_opcode(prev) || !prev->async_data)
		return false;
	op = prev->async_data;
	/* Keep exact-request expiry even before admission, before the link is spliced. */
	WRITE_ONCE(op->canceled, true);
	if (!io_opaque_block_admitted(prev) || op->block->retiring)
		return false;
	WARN_ON_ONCE(op->block->timeout);
	op->block->timeout = timeout;
	if (op->block->waiting_timeout) {
		op->block->waiting_timeout = false;
		io_opaque_block_queue(prev);
	}
	return true;
}

static void io_opaque_block_end_io(struct bio *bio)
{
	struct io_opaque_block_bio *child = bio->bi_private;
	struct io_opaque_block_io *io = child->io;
	int error = blk_status_to_errno(bio->bi_status);
	struct io_kiocb *req = NULL;
	int ret = 0;

	/* Neither io nor bio may be touched after read.lock unless req was won. */
	scoped_guard(spinlock_irqsave, &io->read.lock) {
		if (bio->bi_status == BLK_STS_AGAIN && (bio->bi_opf & REQ_NOWAIT))
			io->wouldblock = true;
		else if (error && !io->terminal_error)
			io->terminal_error = error;
		ret = __io_opaque_block_child_done(&io->read, child->index, error);
		if (ret == 1)
			req = io_opaque_block_elect(io);
	}
	io_opaque_block_queue(req);
}

/*
 * A non-blocking issue goes on inline only if the queue honors REQ_NOWAIT
 * and the permission check cannot wait for an fsnotify listener.
 * Linked timeouts use one blocking admission: a NOWAIT retry must not drop
 * their workspace and temporarily lose exact-request timeout ownership.
 */
static bool io_opaque_block_nowait_ok(struct io_kiocb *req,
				      struct io_opaque_block_endpoint *ep,
				      struct block_device *bdev)
{
	if (req->flags & (REQ_F_ARM_LTIMEOUT | REQ_F_LINK_TIMEOUT))
		return false;
	return bdev_nowait(bdev) && !FMODE_FSNOTIFY_HSM(ep->auth->f_mode) &&
	       !FMODE_FSNOTIFY_ACCESS_PERM(ep->auth->f_mode);
}

static bool io_opaque_block_lock(struct mutex *lock, bool nowait)
{
	if (nowait)
		return mutex_trylock(lock);
	mutex_lock(lock);
	return true;
}

/* Snapshot the queue limits; false only if @nowait and the lock is busy. */
static bool io_opaque_block_limits(struct block_device *bdev, struct queue_limits *limits,
				   bool nowait)
{
	struct request_queue *q = bdev_get_queue(bdev);

	if (!io_opaque_block_lock(&q->limits_lock, nowait))
		return false;
	*limits = *bdev_limits(bdev);
	mutex_unlock(&q->limits_lock);
	return true;
}

/* Wait without reversing ring -> endpoint lock order on reacquisition. */
static bool io_opaque_block_issue_lock(struct io_kiocb *req,
				       struct mutex *lock, bool nowait, bool timed)
{
	if (!timed)
		return io_opaque_block_lock(lock, nowait);
	while (!mutex_trylock(lock)) {
		mutex_unlock(&req->ctx->uring_lock);
		mutex_lock(lock);
		mutex_unlock(lock);
		mutex_lock(&req->ctx->uring_lock);
		if (io_opaque_block_timed_out(req) ||
		    !io_link_timeout_claim(req, false))
			return false;
	}
	return true;
}

/* Return 1 with ep unlocked to restart validation after a limits-lock wait. */
static int io_opaque_block_issue_limits(struct io_kiocb *req,
		struct io_opaque_block_endpoint *ep, struct block_device *bdev,
		struct queue_limits *limits, bool nowait, bool timed)
{
	struct request_queue *q = bdev_get_queue(bdev);
	struct file *claim;

	if (!timed)
		return io_opaque_block_limits(bdev, limits, nowait) ? 0 : -EAGAIN;
	if (mutex_trylock(&q->limits_lock)) {
		*limits = *bdev_limits(bdev);
		mutex_unlock(&q->limits_lock);
		return 0;
	}
	claim = get_file(ep->claim);
	mutex_unlock(&ep->lock);
	mutex_unlock(&req->ctx->uring_lock);
	mutex_lock(&q->limits_lock);
	mutex_unlock(&q->limits_lock);
	fput(claim);
	mutex_lock(&req->ctx->uring_lock);
	return 1;
}

/*
 * Undo a READ admission whose children have all completed. The workspace
 * goes back with the admission: the redo takes one again, as at first issue.
 */
static void io_opaque_block_unadmit(struct io_opaque_req *op)
{
	struct io_opaque_block_io *io = op->block;
	struct io_opaque_block_endpoint *ep = io->endpoint;
	struct file *file = io->endpoint_file;

	list_del_init(&op->cancel);
	mutex_lock(&ep->lock);
	io_opaque_block_io_put(op);
	WARN_ON_ONCE(!ep->inflight);
	ep->inflight--;
	io_opaque_block_drop_claim(ep);
	mutex_unlock(&ep->lock);
	fput(file);
}

/*
 * The block layer refused a REQ_NOWAIT child of a non-blocking issue, which
 * then stopped submitting; every child it did submit has completed. Discard
 * the attempt and redo the request from io-wq, which blocks instead. The
 * children that ran only read the same blocks, or wrote the same pinned
 * version, again. A cancelled, timed-out or terminally failed request is not
 * redone. Even a failed WRITE may already have modified some device blocks.
 */
static bool io_opaque_block_rearm(struct io_kiocb *req, io_tw_token_t tw)
{
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_block_io *io = op->block;
	bool retry;

	scoped_guard(spinlock_irqsave, &io->read.lock)
		retry = io->wouldblock && !io->terminal_error;
	if (!retry || tw.cancel || atomic_read(&req->tctx->in_cancel) || io->timeout ||
	    READ_ONCE(op->canceled) ||
	    (req->flags & (REQ_F_ARM_LTIMEOUT | REQ_F_LINK_TIMEOUT)))
		return false;
	if (req->opcode == IORING_OP_OPAQUE_BLOCK_WRITE) {
		/*
		 * The redo takes a workspace again but keeps the pin: it
		 * writes the version issue named, even if FREEd meanwhile.
		 */
		io->done = true;
		list_del_init(&op->cancel);
		io_opaque_block_cleanup(op);
	} else {
		io_opaque_block_release(&io->read);
		io_opaque_block_unadmit(op);
	}
	io_queue_iowq(req);
	return true;
}

/*
 * Submit the children in order. No endpoint/table/inventory lock crosses
 * submit_bio, even inline, and the submission sentinel keeps io alive
 * throughout. A REQ_NOWAIT refusal stops submission: the attempt is redone
 * whole, so the remaining children would only be wasted.
 */
static int io_opaque_block_submit(struct io_opaque_block_io *io)
{
	struct io_kiocb *req = io->op->req;
	u32 c;
	int ret;

	for (c = 0; c < io->read.nr_children; c++) {
		/* This lock-protected observation is this child's admission. */
		if (io->timed && (READ_ONCE(io->op->canceled) ||
				 !io_link_timeout_claim(req, false)))
			return -ECANCELED;
		ret = io_opaque_block_child_submit(&io->read, c);
		if (WARN_ON_ONCE(ret))
			return ret;
		if (io->timed)
			mutex_unlock(&req->ctx->uring_lock);
		submit_bio(&io->bios[c].bio);
		if (io->timed)
			mutex_lock(&req->ctx->uring_lock);
		if (io->nowait) {
			guard(spinlock_irqsave)(&io->read.lock);
			if (io->terminal_error)
				return io->terminal_error;
			if (io->wouldblock)
				return -EAGAIN;
		}
	}
	return 0;
}

int io_opaque_block_read_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_block_endpoint *ep;
	struct io_opaque_block_plan plan;
	struct io_opaque_block_io *io;
	struct block_device *bdev;
	struct queue_limits limits;
	bool nowait = issue_flags & IO_URING_F_NONBLOCK;
	bool timed = req->flags & REQ_F_LINK_TIMEOUT, verified = false;
	loff_t pos;
	u32 pages, nr, c, i;
	int ret;

	/*
	 * Non-blocking issue prepares and submits inline as long as nothing
	 * would wait. Anything else, error or not, rolls back without
	 * sleeping and punts to io-wq: every error CQE comes from the
	 * blocking issue below, with its order of checks.
	 */
	io_ring_submit_lock(req->ctx, issue_flags);
retry:
	ret = -ECANCELED;
	if (io_wq_cancel_seen(req, issue_flags) || atomic_read(&req->tctx->in_cancel) ||
	    READ_ONCE(op->canceled) || (timed && !io_link_timeout_claim(req, false)))
		goto out;
	if (timed && nowait) {
		ret = -EAGAIN;
		goto out;
	}
	ret = -EBADF;
	if (req->file->f_op != &io_opaque_block_fops)
		goto out;
	ep = req->file->private_data;
	ret = timed ? -ECANCELED : -EAGAIN;
	if (!io_opaque_block_issue_lock(req, &ep->lock, nowait, timed))
		goto out;
	ret = -ESHUTDOWN;
	if (ep->shutdown || READ_ONCE(ep->dead) || !ep->claim)
		goto endpoint;
	bdev = file_bdev(ep->claim);
	ret = -ENODEV;
	if (!disk_live(bdev->bd_disk) || bdev_nr_bytes(bdev) != ep->window.capacity ||
	    bdev_logical_block_size(bdev) != ep->window.lbs)
		goto endpoint;
	ret = -EAGAIN;
	if (nowait && !io_opaque_block_nowait_ok(req, ep, bdev))
		goto endpoint;
	ret = io_opaque_block_issue_limits(req, ep, bdev, &limits, nowait, timed);
	if (ret == 1)
		goto retry;
	if (ret)
		goto endpoint;
	ret = io_opaque_block_queue_check(&limits, ep->window.lbs);
	if (ret)
		goto endpoint;
	ret = io_opaque_block_plan(&ep->window, op->offset, op->length, &plan);
	if (ret)
		goto endpoint;
	pos = plan.physical_start;
	if (timed && !verified) {
		mutex_unlock(&ep->lock);
		mutex_unlock(&req->ctx->uring_lock);
		ret = rw_verify_area(READ, ep->auth, &pos, plan.physical_bytes);
		mutex_lock(&req->ctx->uring_lock);
		if (ret)
			goto out;
		verified = true;
		goto retry;
	}
	if (!timed) {
		ret = rw_verify_area(READ, ep->auth, &pos, plan.physical_bytes);
		if (ret)
			goto endpoint;
	}
	ret = -EAGAIN;
	if (ep->inflight >= ep->depth)
		goto endpoint;
	pages = io_opaque_block_child_pages(&limits);
	nr = DIV_ROUND_UP(plan.pages, pages);
	ret = io_opaque_block_io_get(req, op, ep, nr, io_opaque_block_read_capacity(op->length),
				     false, nowait);
	if (ret)
		goto endpoint;
	io = op->block;
	ret = __io_opaque_block_prepare(&io->read, op, &ep->window,
					op->offset, op->length, io->physical,
					io->children, io->capacity, nr, nowait);
	if (ret)
		goto workspace;
	/* Child c reads pages [c * pages, +nr) in place from the physical table. */
	for (c = 0; c < io->read.nr_children; c++) {
		struct io_opaque_block_bio *child = &io->bios[c];
		u32 first = c * pages, nr = min(pages, plan.pages - first);

		child->io = io;
		child->index = c;
		bio_init(&child->bio, bdev, &io->physical[first], nr,
			 REQ_OP_READ | (nowait ? REQ_NOWAIT : 0));
		io->initialized++;
		child->bio.bi_iter.bi_sector = (plan.physical_start + (u64)first * PAGE_SIZE) >>
					       SECTOR_SHIFT;
		child->bio.bi_ioprio = io->ioprio;
		child->bio.bi_private = child;
		child->bio.bi_end_io = io_opaque_block_end_io;
		bio_associate_blkg_from_css(&child->bio, io->blkcg);
		ret = -EOPNOTSUPP;
		for (i = 0; i < nr; i++) {
			/* Read before the add: a merge reuses earlier table slots. */
			struct bio_vec bv = io->physical[first + i];

			if (bio_add_page(&child->bio, bv.bv_page, bv.bv_len, bv.bv_offset) !=
			    bv.bv_len)
				goto prepared;
		}
		/* Use the production block validator, not only a duplicated limit list. */
		if (!io_opaque_block_child_fits(&child->bio, &limits))
			goto prepared;
	}
	/* Last side-effect-free cancellation gate, serialized with list searches. */
	ret = -ECANCELED;
	if (io_wq_cancel_seen(req, issue_flags) || atomic_read(&req->tctx->in_cancel) ||
	    READ_ONCE(ep->dead))
		goto prepared;
	/* Inline, the slot comes last: after it, nothing can fail or roll back. */
	if (nowait) {
		ret = io_opaque_slot_reserve(op);
		if (ret)
			goto prepared;
	}
	io->endpoint = ep;
	io->endpoint_file = get_file(req->file);
	ep->inflight++;
	io->work_released = !(issue_flags & IO_URING_F_IOWQ);
	io->nowait = nowait;
	io->timed = timed;
	WRITE_ONCE(io->admitted, true);
	list_add_tail(&op->cancel, &req->ctx->opaque_waits);
	mutex_unlock(&ep->lock);
	ret = io_opaque_block_submit(io);
	io_opaque_block_submitted(io, ret);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_ISSUE_SKIP_COMPLETE;
prepared:
	io_opaque_block_submission_done(&io->read, ret);
	if (nowait) {
		/* No slot is reserved yet, so the rollback takes no mutex. */
		WARN_ON_ONCE(op->slot_reserved);
		io->read.finalized = true;
		io_opaque_block_abort(&io->read);
	} else {
		io_opaque_block_release(&io->read);
	}
workspace:
	io_opaque_block_io_put(op);
endpoint:
	mutex_unlock(&ep->lock);
out:
	if (nowait) {
		io_ring_submit_unlock(req->ctx, issue_flags);
		return -EAGAIN;
	}
	if (ret < 0)
		req_set_fail(req);
	io_req_set_res32(req, ret, 0, 0, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

static void io_opaque_block_ready(struct io_tw_req tw_req, io_tw_token_t tw)
{
	struct io_kiocb *req = tw_req.req;
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_block_io *io = op->block;
	int ret;

	io_tw_lock(req->ctx, tw);
	if (io_opaque_block_rearm(req, tw))
		return;
	/* Expiry owns the link/ref until its delayed task work hands it to us. */
	if (!io_link_timeout_claim(req, true) && !io->timeout) {
		io->waiting_timeout = true;
		return;
	}
	ret = io_opaque_block_finish(&io->read);
	/* A terminal child error wins over any retryable child, in either order. */
	if (io->terminal_error)
		ret = io->terminal_error;
	else if (io->wouldblock)
		ret = -ECANCELED;
	if (!ret && (tw.cancel || atomic_read(&req->tctx->in_cancel) || io->timeout ||
		     READ_ONCE(op->canceled)))
		ret = -ECANCELED;
	if (!ret)
		ret = io_opaque_block_commit(op);
	if (!(req->flags & REQ_F_CQE_SKIP)) {
		if (ret < 0)
			req_set_fail(req);
		io_req_set_res32(req, ret, 0, 0, 0);
	}
	io_opaque_block_release(&io->read);
	/* The expired timeout must splice its successor before parent retirement. */
	io->retiring = true;
	if (io->timeout) {
		struct io_kiocb *timeout = io->timeout;

		io->timeout = NULL;
		timeout->io_task_work.func((struct io_tw_req) { .req = timeout }, tw);
	}
	list_del_init(&op->cancel);
	io->done = true;
	io_req_task_complete(tw_req, tw);
}

void io_opaque_block_cleanup(struct io_opaque_req *op)
{
	struct io_opaque_block_io *io = op->block;
	struct io_opaque_block_endpoint *ep;
	struct file *file;

#ifdef CONFIG_BLK_CGROUP
	if (op->block_blkcg) {
		css_put(op->block_blkcg);
		op->block_blkcg = NULL;
	}
#endif
	if (!io)
		return;
	/* A completion cannot reach generic cleanup while hardware owns a page. */
	WARN_ON_ONCE(io->admitted && !io->done);
	ep = io->endpoint;
	file = io->endpoint_file;
	/* Only an admitted request keeps a pool slot outside ep->lock. */
	WARN_ON_ONCE(io->pool && io->pool != ep);
	if (!ep) {
		io_opaque_block_io_put(op);
		return;
	}
	/* The slot goes back in the same hold that drops inflight. */
	mutex_lock(&ep->lock);
	io_opaque_block_io_put(op);
	WARN_ON_ONCE(!ep->inflight);
	ep->inflight--;
	io_opaque_block_drop_claim(ep);
	mutex_unlock(&ep->lock);
	fput(file);
}

/*
 * Reference WRITE: a non-consuming write of the whole immutable version a
 * handle names at issue to a window-relative device extent. Each child BIO
 * carries as many whole logical pages as one unsplit BIO can, as for READ,
 * with as many vectors as the version's extents need. The child, sentinel,
 * worker-handoff and drain machinery
 * is READ's; nothing of READ's object construction or publication is used.
 */
#define IO_OPAQUE_BLOCK_WRITE_MAX_SEGS 4096
/* The op blkdev's O_DIRECT write uses (dio_bio_write_op), without FUA. */
#define IO_OPAQUE_BLOCK_WRITE_OPF (REQ_OP_WRITE | REQ_SYNC | REQ_IDLE)

int io_opaque_block_write_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
	struct io_opaque_store *store;
	struct io_opaque_req *op;
	u32 length = READ_ONCE(sqe->len);
	u32 id = READ_ONCE(sqe->opaque_store_id);
	u64 handle = READ_ONCE(sqe->addr);
	u32 flags = READ_ONCE(sqe->rw_flags);
	u16 prio = READ_ONCE(sqe->ioprio);
	int ret;

	/* No FLUSH, FUA, durability, partial-object or packing flag exists. */
	if (!length || length > IO_OPAQUE_BLOCK_MAX_BYTES || !handle ||
	    READ_ONCE(sqe->addr3) || (flags & ~IORING_OPAQUE_BLOCK_WRITE_F_CONSUME) ||
	    READ_ONCE(sqe->buf_index) || READ_ONCE(sqe->__pad2[0]))
		return -EINVAL;
	if (prio) {
		ret = ioprio_check_cap(prio);
		if (ret)
			return ret;
	} else {
		prio = get_current_ioprio();
	}
	store = xa_load(&req->ctx->opaque_stores, id);
	if (!store)
		return -ENXIO;
	if (store->rx)
		return -EOPNOTSUPP;
	op = io_opaque_req_alloc(req, store, id, U16_MAX - 2);
	if (IS_ERR(op))
		return PTR_ERR(op);
	req->big_cqe.extra1 = req->big_cqe.extra2 = 0;
	op->handle = handle;
	op->offset = READ_ONCE(sqe->off);
	op->length = length;
	op->block_ioprio = prio;
	op->block_consume = flags & IORING_OPAQUE_BLOCK_WRITE_F_CONSUME;
	return 0;
}

/* The issue-time linearization point: pin the version @op->handle names now. */
static int io_opaque_block_pin(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_slot *slot;
	int ret = 0;

	spin_lock(&store->tables);
	if (READ_ONCE(store->dead)) {
		ret = -ESHUTDOWN;
	} else {
		slot = io_opaque_lookup(store, op->handle);
		if (!slot || !slot->data) {
			ret = -ESTALE;
		} else {
			/* The generic request cleanup puts op->data, after the block cleanup. */
			refcount_inc(&slot->data->refs);
			op->data = slot->data;
		}
	}
	spin_unlock(&store->tables);
	return ret;
}

/*
 * Index validation proves logical coverage only; also prove every extent's
 * physical backing, and count the page-bounded vectors the children need.
 */
static int io_opaque_block_write_walk(struct io_opaque_data *data, u32 *nr_segs)
{
	struct io_opaque_extent *x;
	u64 total = 0, segs = 0;

	for (x = io_opaque_data_first(data); x; x = io_opaque_data_next(data, x)) {
		struct page *page = x->backing ? x->backing->page : NULL;
		struct folio *folio;
		u64 end;

		if (!page || !x->length || x->start != total)
			return -EIO;
		folio = page_folio(page);
		if (check_add_overflow((u64)x->offset, (u64)x->length, &end) ||
		    end > folio_size(folio) - folio_page_idx(folio, page) * PAGE_SIZE)
			return -EIO;
		segs += (x->start + x->length - 1) / PAGE_SIZE - x->start / PAGE_SIZE + 1;
		total += x->length;
	}
	if (total != data->length)
		return -EIO;
	if (segs > IO_OPAQUE_BLOCK_WRITE_MAX_SEGS)
		return -EMSGSIZE;
	*nr_segs = segs;
	return 0;
}

/*
 * A dense version was checked at publish (each extent at offset 0 of its
 * backing, every backing full but the last) and is immutable, so it needs one
 * vector per logical page and no walk. Tests still walk it, and compare.
 */
static int io_opaque_block_write_segs(struct io_opaque_data *data, u32 *nr_segs)
{
	u64 segs;

	if (!data->dense)
		return io_opaque_block_write_walk(data, nr_segs);
	segs = DIV_ROUND_UP_ULL(data->length, PAGE_SIZE);
	if (segs > IO_OPAQUE_BLOCK_WRITE_MAX_SEGS)
		return -EMSGSIZE;
	*nr_segs = segs;
	return 0;
}

/* Bounded workspace, as READ's: a pool slot, or accounted to the store; children in place. */
static int io_opaque_block_write_alloc(struct io_kiocb *req, struct io_opaque_req *op,
				       struct io_opaque_block_endpoint *ep, u32 nr_children,
				       u32 nr_segs, bool nowait)
{
	struct io_opaque_block_io *io;
	int ret;

	ret = io_opaque_block_io_get(req, op, ep, nr_children, nr_segs, true, nowait);
	if (ret)
		return ret;
	io = op->block;
	/* The aggregation state READ uses, without its object construction. */
	spin_lock_init(&io->read.lock);
	io->read.op = op;
	io->read.children = io->children;
	io->read.nr_children = nr_children;
	memset(io->children, IO_OPAQUE_BLOCK_UNUSED, nr_children);
	io->read.pending = 1; /* Submission sentinel, as for READ. */
	io->read.prepared = true;
	op->block = io;
	return 0;
}

struct io_opaque_block_group {
	u32 pages, segs;	/* per-child caps */
	u32 nr;			/* children opened */
	u32 child_pages, child_segs;
};

/* Add one logical page of @page_segs vectors; open a child when a cap is hit. */
static void io_opaque_block_group_page(struct io_opaque_block_group *g, u32 *first,
				       u32 page_first, u32 page_segs)
{
	if (!g->nr || g->child_pages == g->pages || g->child_segs + page_segs > g->segs) {
		if (first)
			first[g->nr] = page_first;
		g->nr++;
		g->child_pages = 0;
		g->child_segs = 0;
	}
	g->child_pages++;
	g->child_segs += page_segs;
}

/*
 * Lay the version out as page-bounded vectors and group whole logical pages,
 * in order, into children of at most @pages pages and @segs vectors (a page
 * that alone has more stays one child, and validation decides). Returns the
 * child count; with @physical and @first, also fills the vector table and
 * each child's first vector index.
 */
static u32 io_opaque_block_write_layout_pages(struct io_opaque_data *data, u32 pages, u32 segs,
					      struct bio_vec *physical, u32 *first)
{
	struct io_opaque_block_group g = { .pages = pages, .segs = segs };
	struct io_opaque_extent *x;
	u64 page = U64_MAX;
	u32 n = 0, page_first = 0;

	for (x = io_opaque_data_first(data); x; x = io_opaque_data_next(data, x)) {
		u64 at = x->start, done = 0;

		while (done < x->length) {
			u64 len = min_t(u64, x->length - done, PAGE_SIZE - at % PAGE_SIZE);
			u64 off = x->offset + done;

			if (at / PAGE_SIZE != page) {
				if (page != U64_MAX)
					io_opaque_block_group_page(&g, first, page_first,
								   n - page_first);
				page = at / PAGE_SIZE;
				page_first = n;
			}
			if (physical) {
				struct page *p = x->backing->page;
				struct folio *folio = page_folio(p);

				/* Normalized within the folio backing, as the walk proved. */
				p = folio_page(folio,
					folio_page_idx(folio, p) + (off >> PAGE_SHIFT));
				bvec_set_page(&physical[n], p, len, off & ~PAGE_MASK);
			}
			n++;
			at += len;
			done += len;
		}
	}
	if (page != U64_MAX)
		io_opaque_block_group_page(&g, first, page_first, n - page_first);
	if (first)
		first[g.nr] = n;
	return g.nr;
}

/*
 * A dense version has exactly one vector per logical page, each at offset 0
 * of a subpage, so its contiguous subpages can be laid out and added as one
 * run, and the BIOs come out the same: bio_add_page() would merge them. Only
 * where that merge of physically contiguous subpages always succeeds.
 */
static bool io_opaque_block_write_runs(struct io_opaque_data *data)
{
	return data->dense && !IS_ENABLED(CONFIG_KMSAN) && !xen_domain();
}

/*
 * How many more one-vector pages the current child takes before
 * io_opaque_block_group_page() would open the next: its page and vector room.
 */
static u32 io_opaque_block_run_room(const struct io_opaque_block_group *g)
{
	u32 room = g->child_pages < g->pages ? g->pages - g->child_pages : U32_MAX;

	if (g->child_segs < g->segs)
		room = min(room, g->segs - g->child_segs);
	return max(room, 1U);
}

/*
 * The same layout as io_opaque_block_write_layout_pages() for a dense version,
 * but one entry per run of a backing, cut where the child ends: a run of k
 * pages is the entry at the index of its first page, with k pages of length,
 * and the k - 1 entries after it are left unwritten. The children, their
 * first[] indices and the table size are the per-page plan's.
 */
static u32 io_opaque_block_write_layout_runs(struct io_opaque_data *data, u32 pages, u32 segs,
					     struct bio_vec *physical, u32 *first)
{
	struct io_opaque_block_group g = { .pages = pages, .segs = segs };
	struct io_opaque_extent *x;
	u32 n = 0;

	for (x = io_opaque_data_first(data); x; x = io_opaque_data_next(data, x)) {
		u64 done = 0;

		while (done < x->length) {
			u64 off = x->offset + done;
			u32 len, k;

			/* Open the next child exactly where the per-page grouping would. */
			if (!g.nr || g.child_pages == g.pages || g.child_segs + 1 > g.segs) {
				if (first)
					first[g.nr] = n;
				g.nr++;
				g.child_pages = 0;
				g.child_segs = 0;
			}
			len = min_t(u64, x->length - done,
				    (u64)io_opaque_block_run_room(&g) << PAGE_SHIFT);
			/* As the plan steps over it; dense runs start at offset 0. */
			k = DIV_ROUND_UP((off & ~PAGE_MASK) + len, PAGE_SIZE);
			if (physical) {
				struct page *p = x->backing->page;
				struct folio *folio = page_folio(p);

				p = folio_page(folio,
					       folio_page_idx(folio, p) + (off >> PAGE_SHIFT));
				bvec_set_page(&physical[n], p, len, off & ~PAGE_MASK);
			}
			g.child_pages += k;
			g.child_segs += k;
			n += k;
			done += len;
		}
	}
	if (first)
		first[g.nr] = n;
	return g.nr;
}

static u32 io_opaque_block_write_layout(struct io_opaque_data *data, u32 pages, u32 segs,
					struct bio_vec *physical, u32 *first)
{
	if (io_opaque_block_write_runs(data))
		return io_opaque_block_write_layout_runs(data, pages, segs, physical, first);
	return io_opaque_block_write_layout_pages(data, pages, segs, physical, first);
}


/*
 * Build every child and validate the whole plan with the production block
 * validator before anything is submitted: any child that does not fit as is
 * refuses the entire write.
 */
static int io_opaque_block_write_plan(struct io_opaque_block_io *io,
				      struct block_device *bdev,
				      const struct queue_limits *limits, u64 start,
				      u32 pages, u32 segs, bool nowait)
{
	/* Per-child first vector index, laid out just before the child states. */
	u32 *first = (u32 *)io->children - (io->capacity + 1);
	bool runs = io_opaque_block_write_runs(io->op->data);
	u64 at = start;
	u32 c, i, step;

	/* The pinned version is immutable: the count cannot change. */
	if (WARN_ON_ONCE(io_opaque_block_write_layout(io->op->data, pages, segs,
						      io->physical, first) != io->capacity))
		return -EIO;
	for (c = 0; c < io->capacity; c++) {
		struct io_opaque_block_bio *child = &io->bios[c];
		u32 nr = first[c + 1] - first[c];

		child->io = io;
		child->index = c;
		bio_init(&child->bio, bdev, &io->physical[first[c]], nr,
			 IO_OPAQUE_BLOCK_WRITE_OPF | (nowait ? REQ_NOWAIT : 0));
		io->initialized++;
		child->bio.bi_iter.bi_sector = at >> SECTOR_SHIFT;
		child->bio.bi_ioprio = io->ioprio;
		child->bio.bi_private = child;
		child->bio.bi_end_io = io_opaque_block_end_io;
		bio_associate_blkg_from_css(&child->bio, io->blkcg);
		for (i = 0; i < nr; i += step) {
			/* Read before the add: a merge reuses earlier table slots. */
			struct bio_vec bv = io->physical[first[c] + i];

			/* A run stands for its pages' entries; the slots after it are unused. */
			step = runs ? DIV_ROUND_UP(bv.bv_offset + bv.bv_len, PAGE_SIZE) : 1;
			if (bio_add_page(&child->bio, bv.bv_page, bv.bv_len, bv.bv_offset) !=
			    bv.bv_len)
				return -EOPNOTSUPP;
		}
		/* A split or an error refuses the whole plan. */
		if (!io_opaque_block_child_fits(&child->bio, limits))
			return -EOPNOTSUPP;
		at += child->bio.bi_iter.bi_size;
	}
	return 0;
}

int io_opaque_block_write_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_block_endpoint *ep;
	struct io_opaque_block_io *io;
	struct block_device *bdev;
	struct queue_limits limits;
	u64 start, end;
	bool nowait = issue_flags & IO_URING_F_NONBLOCK, pinned = false;
	bool timed = req->flags & REQ_F_LINK_TIMEOUT, verified = false;
	u32 nr_segs, pages, segs;
	loff_t pos;
	int ret;

	/* As READ: inline when nothing would wait, otherwise a punt to io-wq. */
	io_ring_submit_lock(req->ctx, issue_flags);
retry:
	ret = -ECANCELED;
	if (io_wq_cancel_seen(req, issue_flags) || atomic_read(&req->tctx->in_cancel) ||
	    READ_ONCE(op->canceled) || (timed && !io_link_timeout_claim(req, false)))
		goto out;
	if (timed && nowait) {
		ret = -EAGAIN;
		goto out;
	}
	ret = -EBADF;
	if (req->file->f_op != &io_opaque_block_fops)
		goto out;
	ep = req->file->private_data;
	ret = timed ? -ECANCELED : -EAGAIN;
	if (!io_opaque_block_issue_lock(req, &ep->lock, nowait, timed))
		goto out;
	ret = -EBADF;
	if (!(ep->rights & IORING_OPAQUE_BLOCK_RIGHT_WRITE))
		goto endpoint;
	ret = -ESHUTDOWN;
	if (ep->shutdown || READ_ONCE(ep->dead) || !ep->claim)
		goto endpoint;
	bdev = file_bdev(ep->claim);
	ret = -ENODEV;
	if (!disk_live(bdev->bd_disk) || bdev_nr_bytes(bdev) != ep->window.capacity ||
	    bdev_logical_block_size(bdev) != ep->window.lbs)
		goto endpoint;
	ret = -EROFS;
	if (bdev_read_only(bdev))
		goto endpoint;
	ret = -EAGAIN;
	if (nowait && !io_opaque_block_nowait_ok(req, ep, bdev))
		goto endpoint;
	ret = io_opaque_block_issue_limits(req, ep, bdev, &limits, nowait, timed);
	if (ret == 1)
		goto retry;
	if (ret)
		goto endpoint;
	ret = io_opaque_block_queue_check(&limits, ep->window.lbs);
	if (ret)
		goto endpoint;
	/* Whole logical blocks inside the window, with checked arithmetic. */
	ret = -EINVAL;
	if (!IS_ALIGNED(op->offset, ep->window.lbs) ||
	    !IS_ALIGNED(op->length, ep->window.lbs))
		goto endpoint;
	ret = -EMSGSIZE;
	if (op->length > ep->window.max_logical)
		goto endpoint;
	ret = -EOVERFLOW;
	if (check_add_overflow(ep->window.start, op->offset, &start) ||
	    check_add_overflow(start, (u64)op->length, &end))
		goto endpoint;
	ret = -ERANGE;
	if (op->offset > ep->window.length ||
	    op->length > ep->window.length - op->offset || end > ep->window.capacity)
		goto endpoint;
	pos = start;
	if (timed && !verified) {
		mutex_unlock(&ep->lock);
		mutex_unlock(&req->ctx->uring_lock);
		ret = rw_verify_area(WRITE, ep->auth, &pos, op->length);
		mutex_lock(&req->ctx->uring_lock);
		if (ret)
			goto out;
		verified = true;
		goto retry;
	}
	if (!timed) {
		ret = rw_verify_area(WRITE, ep->auth, &pos, op->length);
		if (ret)
			goto endpoint;
	}
	ret = -EAGAIN;
	if (ep->inflight >= ep->depth)
		goto endpoint;
	/* A redo after a refused REQ_NOWAIT child already holds the issue pin. */
	if (!op->data) {
		ret = io_opaque_block_pin(op);
		if (ret)
			goto endpoint;
		pinned = true;
	}
	ret = -EIO;
	if (op->data->chain_store != op->store || io_opaque_chain_validate(op->data))
		goto endpoint;
	ret = io_opaque_block_source_check(op->data);
	if (ret)
		goto endpoint;
	/* Whole-object only: the length must name every byte of the version. */
	ret = -EINVAL;
	if (op->data->length != op->length)
		goto endpoint;
	ret = io_opaque_block_write_segs(op->data, &nr_segs);
	if (ret)
		goto endpoint;
	pages = io_opaque_block_child_pages(&limits);
	segs = min_t(u32, BIO_MAX_VECS, limits.max_segments);
	ret = io_opaque_block_write_alloc(req, op, ep,
					  io_opaque_block_write_layout(op->data, pages, segs,
								       NULL, NULL),
					  nr_segs, nowait);
	if (ret)
		goto endpoint;
	io = op->block;
	ret = io_opaque_block_write_plan(io, bdev, &limits, start, pages, segs, nowait);
	if (ret)
		goto workspace;
	/* Last side-effect-free cancellation gate, serialized with list searches. */
	ret = -ECANCELED;
	if (io_wq_cancel_seen(req, issue_flags) || atomic_read(&req->tctx->in_cancel) ||
	    READ_ONCE(ep->dead))
		goto workspace;
	io->endpoint = ep;
	io->endpoint_file = get_file(req->file);
	ep->inflight++;
	io->work_released = !(issue_flags & IO_URING_F_IOWQ);
	io->nowait = nowait;
	io->timed = timed;
	WRITE_ONCE(io->admitted, true);
	list_add_tail(&op->cancel, &req->ctx->opaque_waits);
	mutex_unlock(&ep->lock);
	ret = io_opaque_block_submit(io);
	io_opaque_block_submitted(io, ret);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_ISSUE_SKIP_COMPLETE;
workspace:
	/* Not admitted: the workspace goes back in this ep->lock hold. */
	io_opaque_block_io_put(op);
endpoint:
	mutex_unlock(&ep->lock);
out:
	if (nowait) {
		/* The punted issue pins and allocates afresh; neither path sleeps. */
		io_opaque_block_cleanup(op);
		if (pinned) {
			io_opaque_data_put(op->store, op->data);
			op->data = NULL;
		}
		io_ring_submit_unlock(req->ctx, issue_flags);
		return -EAGAIN;
	}
	/* Nothing was submitted; the pin goes with the request. */
	if (ret < 0)
		req_set_fail(req);
	io_req_set_res(req, ret, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

static void io_opaque_block_write_ready(struct io_tw_req tw_req, io_tw_token_t tw)
{
	struct io_kiocb *req = tw_req.req;
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_block_io *io = op->block;
	int ret;

	io_tw_lock(req->ctx, tw);
	if (io_opaque_block_rearm(req, tw))
		return;
	if (!io_link_timeout_claim(req, true) && !io->timeout) {
		io->waiting_timeout = true;
		return;
	}
	scoped_guard(spinlock_irqsave, &io->read.lock) {
		WARN_ON_ONCE(!io->read.ready);
		ret = io->read.error;
	}
	if (io->terminal_error)
		ret = io->terminal_error;
	else if (io->wouldblock)
		ret = -ECANCELED;
	/* The device may have written: an error here means partial uncertainty. */
	if (!ret && (tw.cancel || atomic_read(&req->tctx->in_cancel) || io->timeout ||
		     READ_ONCE(op->canceled)))
		ret = -ECANCELED;
	if (!ret)
		ret = op->length;
	/* Consume-on-write: the final, successful completion releases the handle, once. */
	if (ret > 0 && op->block_consume)
		op->consumed = io_opaque_block_consume(op);
	if (ret < 0)
		req_set_fail(req);
	io_req_set_res(req, ret, op->consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0);
	/* As READ: the expired timeout splices its successor before retirement. */
	io->retiring = true;
	if (io->timeout) {
		struct io_kiocb *timeout = io->timeout;

		io->timeout = NULL;
		timeout->io_task_work.func((struct io_tw_req) { .req = timeout }, tw);
	}
	list_del_init(&op->cancel);
	io->done = true;
	io_req_task_complete(tw_req, tw);
}

#endif /* CONFIG_IO_URING_OPAQUE_BLOCK */
