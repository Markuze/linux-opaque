// SPDX-License-Identifier: GPL-2.0
/* Single-ring, capture-only ownership. Never call legacy object/pool helpers. */
#include <linux/file.h>
#include <linux/highmem.h>
#include <linux/memcontrol.h>
#include <linux/nospec.h>
#include <linux/preempt.h>
#include <linux/security.h>
#include <linux/skbuff.h>
#include <linux/uaccess.h>
#include <net/page_pool/helpers.h>
#include <net/page_pool/memory_provider.h>
#include <net/rps.h>
#include <net/tcp.h>
#include <net/udp.h>
#include <trace/events/sock.h>

#include "cancel.h"
#include "io_uring.h"
#include "memmap.h"
#include "opaque_rx.h"
#include "poll.h"
#include "rsrc.h"
#include "tw.h"
#include "zcrx.h"

#define IO_OPAQUE_RX_VISITS	1024U
#define IO_OPAQUE_RX_LAYOUT_VISITS 128U
#define IO_OPAQUE_RX_DEPTH	8U
#define IO_OPAQUE_RX_REQUESTS	1024U
#define IO_OPAQUE_RX_METADATA_MAX SZ_64M
#define IO_OPAQUE_RX_HARD_MAX	SZ_1G
#define IO_OPAQUE_RX_SEND_BVECS	28U

#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
static void io_opaque_rx_copy_diag_add(struct io_opaque_rx *d, u64 *value, u32 bytes)
{
	if (*value > U64_MAX - bytes) {
		*value = U64_MAX;
		d->copy_diag.overflow = true;
	} else {
		*value += bytes;
	}
}

static bool io_opaque_rx_copy_diag_valid(struct io_opaque_rx *d)
{
	struct io_opaque_rx_copy_diag *diag = &d->copy_diag;
	u64 sum = 0, budget;
	u32 i;

	if (diag->overflow || diag->cause[RX_COPY_UNKNOWN])
		return false;
	for (i = 0; i < RX_COPY_CAUSES; i++) {
		if (sum > U64_MAX - diag->cause[i])
			return false;
		sum += diag->cause[i];
	}
	if (diag->root_only > U64_MAX - diag->extent_only)
		return false;
	budget = diag->root_only + diag->extent_only;
	if (budget > U64_MAX - diag->both)
		return false;
	budget += diag->both;
	return sum == d->copied_bytes && sum <= diag->captured &&
		budget == diag->cause[RX_COPY_BUDGET];
}

static void io_opaque_rx_copy_diag_finish(struct io_opaque_rx *d)
{
	struct io_opaque_rx_copy_diag *diag = &d->copy_diag;
	bool drained = !d->error && !d->active_commands && !d->live &&
		!d->record_reservations && !d->roots_reserved && !d->extents_reserved &&
		d->head == d->tail;

	/* Failed registrations do not emit an apparently complete domain. */
	if (!diag->registered || diag->emitted)
		return;
	diag->emitted = true;
	pr_info("opaque_rx_copy_diag diagnostic=1 tgid=%d final_tgid=%d domain=%p id=%u epoch=%u valid=%u drained=%u overflow=%u close_discarded=%llu captured=%llu copied=%llu linear=%llu shared=%llu compound=%llu wrong_area=%llu outside=%llu budget=%llu replay=%llu unknown=%llu root_only=%llu extent_only=%llu both=%llu\n",
		diag->creator_tgid, task_tgid_nr(current), d, d->config.store_id,
		d->creation_epoch, io_opaque_rx_copy_diag_valid(d), drained, diag->overflow,
		d->close_discarded, diag->captured, d->copied_bytes, diag->cause[RX_COPY_LINEAR],
		diag->cause[RX_COPY_SHARED], diag->cause[RX_COPY_COMPOUND],
		diag->cause[RX_COPY_WRONG_AREA], diag->cause[RX_COPY_OUTSIDE],
		diag->cause[RX_COPY_BUDGET], diag->cause[RX_COPY_REPLAY],
		diag->cause[RX_COPY_UNKNOWN], diag->root_only, diag->extent_only, diag->both);
}
#endif

static void io_opaque_rx_work(struct io_tw_req tw_req, io_tw_token_t tw);
static int io_opaque_rx_attach(struct io_ring_ctx *ctx, void __user *arg, u32 size);
static void io_opaque_rx_close_stream(struct io_opaque_rx_stream *s);
static void io_opaque_rx_cq_loss(struct io_opaque_rx *d);

static void *io_opaque_rx_alloc(size_t bytes)
{
	return kvzalloc(bytes, IO_OPAQUE_SETUP_GFP);
}

static void io_opaque_rx_owner(struct io_opaque_rx *d)
{
	lockdep_assert_held(&d->ctx->uring_lock);
	/* A completion may run cleanup, but never in a half-updated transaction. */
	WARN_ON_ONCE(d->mutating);
}

static struct io_uring_opaque_rx_status *
io_opaque_rx_status_slot(struct io_opaque_rx_stream *s)
{
	return (void *)s->domain->ring + s->domain->config.status_offset +
		s->index * sizeof(struct io_uring_opaque_rx_status);
}

static void io_opaque_rx_queue(struct io_opaque_rx_cmd *cmd)
{
	if (!cmd || cmd->queued || cmd->poll_armed || cmd->terminal ||
	    cmd->op.store->rx->executing == cmd)
		return;
	if (cmd->park)
		cmd->op.store->rx->parked_idle--;
	cmd->queued = true;
	cmd->op.req->io_task_work.func = io_opaque_rx_work;
	io_opaque_rx_schedule(cmd->op.req);
}

void io_opaque_rx_schedule(struct io_kiocb *req)
{
	lockdep_assert_held(&req->ctx->uring_lock);
	io_req_task_work_add(req);
}

/* No lock, bitop or shared RMW: all callers are the serialized owner. */
int io_opaque_rx_head(struct io_opaque_rx *d)
{
	/* Pairs with userspace's release ACK after copying descriptor entries. */
	u64 head = smp_load_acquire(&d->ack->head);

	io_opaque_rx_owner(d);
	if (d->error)
		return d->error;
	if (head - d->head > d->tail - d->head) {
		d->error = -EPROTO;
		return d->error;
	}
	d->head = head;
	return 0;
}

void io_opaque_rx_status(struct io_opaque_rx_cmd *cmd, int result, bool terminal)
{
	struct io_opaque_rx_stream *s = cmd->stream;
	struct io_uring_opaque_rx_status *status = io_opaque_rx_status_slot(s);
	u64 version = s->status_version;

	io_opaque_rx_owner(s->domain);
	/* Admission and each activation leave enough sequence room to terminate. */
	if (WARN_ON_ONCE(version > U64_MAX - 2))
		return;
	WRITE_ONCE(status->version, version + 1);
	/* Make the odd version visible before any snapshot field can change. */
	smp_wmb();
	WRITE_ONCE(status->size, sizeof(*status));
	WRITE_ONCE(status->flags, terminal ? IORING_OPAQUE_RX_F_TERMINAL : 0);
	WRITE_ONCE(status->arm_generation, cmd->generation);
	WRITE_ONCE(status->arm_cookie, cmd->config.arm_cookie);
	WRITE_ONCE(status->stream_token, s->token);
	WRITE_ONCE(status->cursor, cmd->committed);
	WRITE_ONCE(status->last_sequence, cmd->last_sequence);
	WRITE_ONCE(status->episode, cmd->episode);
	WRITE_ONCE(status->needed_credit, cmd->op.need_bytes);
	WRITE_ONCE(status->park_reason, cmd->park);
	WRITE_ONCE(status->result, result);
	/* Pairs with the reader's version acquire and retry loop. */
	smp_store_release(&status->version, version + 2);
	s->status_version = version + 2;
	if (terminal) {
		s->terminal_generation = cmd->generation;
		s->last_sequence = cmd->last_sequence;
	}
}

static void io_opaque_rx_park(struct io_opaque_rx_cmd *cmd, u32 reason, u64 need)
{
	struct io_opaque_rx *d = cmd->op.store->rx;

	if (cmd->park == reason)
		return;
	if (cmd->episode == U64_MAX) {
		d->error = -EOVERFLOW;
		return;
	}
	if (WARN_ON_ONCE(!reason || reason >= ARRAY_SIZE(d->park_count)))
		return;
	if (!cmd->park && !cmd->queued)
		d->parked_idle++;
	cmd->park = reason;
	cmd->op.need_bytes = need;
	cmd->episode++;
	/* Only this transition site writes the cumulative witness. Resume, FREE,
	 * FINAL and rearm must not erase episodes that userspace never sampled.
	 */
	d->park_reason_mask |= BIT_ULL(reason);
	if (d->parks == U64_MAX)
		d->park_count_overflow = true;
	else
		d->parks++;
	if (d->park_count[reason] == U64_MAX)
		d->park_count_overflow = true;
	else
		d->park_count[reason]++;
	io_opaque_rx_status(cmd, -ENOBUFS, false);
}

static void io_opaque_rx_resume(struct io_opaque_rx_cmd *cmd)
{
	if (!cmd->park)
		return;
	if (!cmd->queued)
		cmd->op.store->rx->parked_idle--;
	cmd->park = IORING_OPAQUE_RX_NOT_PARKED;
	cmd->op.need_bytes = 0;
	/* Do not leave userspace issuing KICKs for the previous park episode. */
	io_opaque_rx_status(cmd, 0, false);
}

static void io_opaque_rx_copy_unreserve(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;

	while (cmd->copies_reserved) {
		struct page *page = d->copy_pages[--d->copy_free];

		d->copy_pages[d->copy_free] = NULL;
		cmd->copies_reserved--;
		zcrx_diag(zcrx_diag_ptr(d->store->maio), RESERVE_OUT, 1);
		io_zcrx_maio_page_put(d->store->maio, page);
	}
}

static void io_opaque_rx_unreserve(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;

	d->roots_reserved -= cmd->roots_reserved;
	d->extents_reserved -= cmd->extents_reserved;
	cmd->roots_reserved = 0;
	cmd->extents_reserved = 0;
}

/* A direct, bounded owner-local lookup. No shared provider state is authority
 * for root lifetime; an entry exists exactly while this typed root is live.
 */
static struct io_opaque_rx_root **
io_opaque_rx_root_slot(struct io_opaque_rx *d, struct page *page,
		       enum io_opaque_rx_ref kind, u32 *slot)
{
	u64 off;

	if (kind < IO_OPAQUE_RX_MAIO_PAGE || kind > IO_OPAQUE_RX_MAIO_COPY ||
	    !io_zcrx_maio_page_off(d->store->maio, page, &off))
		return NULL;
	*slot = (off & ~IORING_ZCRX_AREA_MASK) >> PAGE_SHIFT;
	if (*slot >= d->area_slots)
		return NULL;
	return &d->root_index[(size_t)*slot * IO_OPAQUE_RX_MAIO_REFS +
			     kind - IO_OPAQUE_RX_MAIO_PAGE];
}

static void io_opaque_rx_pp_put_batch(netmem_ref *netmems, u32 nr)
{
	if (!IS_ENABLED(CONFIG_PAGE_POOL) || !nr)
		return;
	while (nr) {
		struct page_pool *pp = netmem_get_pp(netmems[0]);
		u32 same = 1, i;

		for (i = 1; i < nr; i++) {
			if (netmem_get_pp(netmems[i]) == pp) {
				swap(netmems[same], netmems[i]);
				same++;
			}
		}
		page_pool_put_unrefed_netmems(pp, netmems, same);
		nr -= same;
		if (!nr)
			break;
		memmove(netmems, &netmems[same], nr * sizeof(*netmems));
	}
}

static void io_opaque_rx_root_put_batch(struct io_opaque_rx *d,
					struct io_opaque_rx_root *root,
					struct page **maio_pages, u32 *nr_maio,
					u32 max_maio, netmem_ref *pp_netmems,
					u32 *nr_pp, u32 max_pp)
{
	if (WARN_ON_ONCE(!root->refs))
		return;
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	d->root_local_puts[root->kind]++;
#endif
	zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_LOCAL_PUT, 1);
	if (--root->refs)
		return;
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	d->root_puts[root->kind]++;
#endif
	if (d->last_root == root)
		d->last_root = NULL;
	if (root->kind >= IO_OPAQUE_RX_MAIO_PAGE &&
	    d->root_index[(size_t)root->copy_index * IO_OPAQUE_RX_MAIO_REFS +
			  root->kind - IO_OPAQUE_RX_MAIO_PAGE] == root)
		d->root_index[(size_t)root->copy_index * IO_OPAQUE_RX_MAIO_REFS +
			      root->kind - IO_OPAQUE_RX_MAIO_PAGE] = NULL;
	if (root->ref_stolen) {
		root->ref_stolen = false;
		d->page_puts++;
		goto out_free;
	}
	switch (root->kind) {
	case IO_OPAQUE_RX_COPY:
		d->copy_stack[d->copy_free++] = root->copy_index;
		break;
	case IO_OPAQUE_RX_POOL:
		if (WARN_ON_ONCE(!IS_ENABLED(CONFIG_PAGE_POOL)))
			break;
		if (pp_netmems) {
			netmem_ref netmem = page_to_netmem(root->page);

			if (!page_pool_unref_netmem(netmem, 1)) {
				pp_netmems[(*nr_pp)++] = netmem;
				if (*nr_pp == max_pp) {
					io_opaque_rx_pp_put_batch(pp_netmems,
								  *nr_pp);
					*nr_pp = 0;
				}
			}
		} else {
			page_pool_put_netmem(netmem_get_pp(page_to_netmem(root->page)),
					     page_to_netmem(root->page), -1, false);
		}
		d->page_puts++;
		break;
	case IO_OPAQUE_RX_PAGE:
	case IO_OPAQUE_RX_MAIO_PAGE:
		zcrx_diag_do(zcrx_diag_ptr(d->store->maio), ROOT_PAGE_PUT, put_page(root->page));
		d->page_puts++;
		break;
	case IO_OPAQUE_RX_MAIO_POOL:
	case IO_OPAQUE_RX_MAIO_COPY:
		zcrx_diag_migrate_begin(zcrx_diag_ptr(d->store->maio));
		if (root->kind == IO_OPAQUE_RX_MAIO_COPY)
			zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_COPY_PUT, 1);
		else
			zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_POOL_PUT, 1);
		if (maio_pages) {
			maio_pages[(*nr_maio)++] = root->page;
			if (*nr_maio == max_maio) {
				io_zcrx_maio_page_put_batch(d->store->maio,
							    maio_pages,
							    *nr_maio);
				*nr_maio = 0;
			}
		} else {
			io_zcrx_maio_page_put(d->store->maio, root->page);
		}
		zcrx_diag_migrate_end(zcrx_diag_ptr(d->store->maio));
		d->page_puts++;
		break;
	}
out_free:
	root->page = NULL;
	root->writable = false;
	root->ref_stolen = false;
	list_add(&root->free, &d->free_roots);
	d->roots_free++;
}

static void io_opaque_rx_root_put(struct io_opaque_rx *d, struct io_opaque_rx_root *root)
{
	io_opaque_rx_root_put_batch(d, root, NULL, NULL, 0, NULL, NULL, 0);
}

static void io_opaque_rx_extent_put(struct io_opaque_rx *d,
				    struct io_opaque_rx_extent *extent)
{
	list_del(&extent->link);
	io_opaque_rx_root_put(d, extent->root);
	extent->root = NULL;
	list_add(&extent->link, &d->free_extents);
	d->extents_free++;
}

static void io_opaque_rx_extents_put_batch(struct io_opaque_rx *d,
					   struct list_head *head,
					   struct page **maio_pages,
					   u32 *nr_maio, u32 max_maio,
					   netmem_ref *pp_netmems,
					   u32 *nr_pp, u32 max_pp)
{
	struct io_opaque_rx_extent *extent, *next;

	list_for_each_entry_safe(extent, next, head, link) {
		list_del(&extent->link);
		if (d->store->maio)
			io_opaque_rx_root_put_batch(d, extent->root,
						    maio_pages, nr_maio,
						    max_maio,
						    NULL, NULL, 0);
		else
			io_opaque_rx_root_put_batch(d, extent->root,
						    NULL, NULL, 0,
						    pp_netmems, nr_pp,
						    max_pp);
		extent->root = NULL;
		list_add(&extent->link, &d->free_extents);
		d->extents_free++;
	}
}

static void io_opaque_rx_extents_put(struct io_opaque_rx *d, struct list_head *head)
{
	union {
		struct page *maio[32];
		netmem_ref pp[32];
	} batch;
	u32 nr_maio = 0, nr_pp = 0;

	io_opaque_rx_extents_put_batch(d, head, batch.maio, &nr_maio,
				       ARRAY_SIZE(batch.maio), batch.pp,
				       &nr_pp, ARRAY_SIZE(batch.pp));
	if (nr_maio) {
		zcrx_diag_migrate_begin(zcrx_diag_ptr(d->store->maio));
		io_zcrx_maio_page_put_batch(d->store->maio, batch.maio,
					    nr_maio);
		zcrx_diag_migrate_end(zcrx_diag_ptr(d->store->maio));
	}
	if (nr_pp)
		io_opaque_rx_pp_put_batch(batch.pp, nr_pp);
}

static void io_opaque_rx_object_put_batch(struct io_opaque_rx *d,
					  struct io_opaque_rx_object *object,
					  struct page **maio_pages,
					  u32 *nr_maio, u32 max_maio,
					  netmem_ref *pp_netmems,
					  u32 *nr_pp, u32 max_pp)
{
	io_opaque_rx_extents_put_batch(d, &object->extents, maio_pages, nr_maio,
				       max_maio, pp_netmems, nr_pp, max_pp);
	object->length = 0;
	object->nr = 0;
	object->published = false;
	object->has_writable = false;
	object->gso_size = 0;
	d->live--;
	if (object->generation == U32_MAX) {
		INIT_LIST_HEAD(&object->link);
		d->retired_objects++;
	} else {
		list_add(&object->link, &d->free_objects);
	}
}

static noinline void io_opaque_rx_object_put(struct io_opaque_rx *d,
					     struct io_opaque_rx_object *object)
{
	io_opaque_rx_extents_put(d, &object->extents);
	object->length = 0;
	object->nr = 0;
	object->published = false;
	object->has_writable = false;
	object->gso_size = 0;
	d->live--;
	if (object->generation == U32_MAX) {
		INIT_LIST_HEAD(&object->link);
		d->retired_objects++;
	} else {
		list_add(&object->link, &d->free_objects);
	}
}

static inline void io_opaque_rx_object_put_fast(struct io_opaque_rx *d,
						struct io_opaque_rx_object *object)
{
	if (likely(object->nr == 1)) {
		struct io_opaque_rx_extent *ext =
			list_first_entry(&object->extents,
					 struct io_opaque_rx_extent, link);
		struct io_opaque_rx_root *root = ext->root;

		if (likely(root->refs > 1)) {
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
			d->root_local_puts[root->kind]++;
#endif
			zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_LOCAL_PUT, 1);
			root->refs--;
			ext->root = NULL;
			list_del(&ext->link);
			list_add(&ext->link, &d->free_extents);
			d->extents_free++;
			object->length = 0;
			object->nr = 0;
			object->published = false;
			object->has_writable = false;
			object->gso_size = 0;
			d->live--;
			if (unlikely(object->generation == U32_MAX)) {
				INIT_LIST_HEAD(&object->link);
				d->retired_objects++;
			} else {
				list_add(&object->link, &d->free_objects);
			}
			return;
		}
	}
	io_opaque_rx_object_put(d, object);
}

static void io_opaque_rx_seal(struct io_opaque_rx *d, struct io_opaque_rx_object *object)
{
	struct io_opaque_rx_extent *extent;

	if (likely(!object->has_writable))
		return;
	list_for_each_entry(extent, &object->extents, link)
		extent->root->writable = false;
	object->has_writable = false;
}

/* Top up only a builder's deficit before its first byte. Unused physical
 * credits belong to the active arm, not to each completed object.
 */
static int io_opaque_rx_copy_reserve(struct io_opaque_rx_cmd *cmd, u32 nr)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	u64 off;

	if (!d->store->maio)
		return 0;
	if (nr > d->copy_capacity)
		return -EMSGSIZE;
	if (WARN_ON_ONCE(d->copy_free != cmd->copies_reserved || d->copy_free > nr))
		return -EIO;
	while (cmd->copies_reserved < nr) {
		struct page *page;
		page = io_zcrx_maio_copy_page(d->store->maio, &off);
		if (!page) {
			io_opaque_rx_copy_unreserve(cmd);
			return -ENOBUFS;
		}
		d->copy_pages[d->copy_free++] = page;
		cmd->copies_reserved++;
		zcrx_diag(zcrx_diag_ptr(d->store->maio), RESERVE_IN, 1);
	}
	return 0;
}

/*
 * Per-object direct root budget: allow 1.5x page fragmentation slack (+1 for
 * boundary misalignment) so jumbo-MTU frames spanning multiple 4 KiB RX
 * buffers (e.g. 8948B across 3 pages = ~22-23 pages per 64 KiB) capture
 * zero-copy instead of falling back to RX_COPY_BUDGET.
 */
static u32 io_opaque_rx_root_budget(u32 length)
{
	u32 dense = DIV_ROUND_UP(length, PAGE_SIZE);

	return dense + (dense >> 1) + 1;
}

/* Reserve a full worst-case builder before taking any stream bytes. */
static int io_opaque_rx_begin(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_object *object;
	u32 roots = io_opaque_rx_root_budget(cmd->op.length);
	int ret;

	if (unlikely(d->error))
		return d->error;
	if (!cmd->builder && cmd->op.offset + cmd->op.progress > U64_MAX - cmd->op.length)
		return -EOVERFLOW;
	if (unlikely(!cmd->record_reserved)) {
		if (io_opaque_rx_head(d))
			return d->error;
		if (d->tail - d->head + d->record_reservations == d->config.ring_entries) {
			io_opaque_rx_park(cmd, IORING_OPAQUE_RX_RESULT_RING, 1);
			return -EAGAIN;
		}
		if (d->tail == U64_MAX)
			return d->error = -EOVERFLOW;
		cmd->record_reserved = true;
		d->record_reservations++;
	}
	if (cmd->builder) {
		if (unlikely(cmd->park))
			io_opaque_rx_resume(cmd);
		return 0;
	}
	if (unlikely(d->live >= min(d->config.max_live, cmd->config.max_live))) {
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_LIVE_LIMIT, 1);
		return -EAGAIN;
	}
	if (unlikely(d->roots_free - d->roots_reserved < roots)) {
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_STORE_BYTES, (u64)roots * PAGE_SIZE);
		return -EAGAIN;
	}
	if (unlikely(d->extents_free - d->extents_reserved < roots + 1)) {
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_METADATA, roots + 1);
		return -EAGAIN;
	}
	if (unlikely(list_empty(&d->free_objects)))
		return d->retired_objects == d->config.max_live ? -EOVERFLOW : -EIO;
	if (unlikely(d->store->maio && cmd->copies_reserved < roots)) {
		ret = io_opaque_rx_copy_reserve(cmd, roots);
		if (ret)
			return ret;
	}
	object = list_first_entry(&d->free_objects, struct io_opaque_rx_object, link);
	list_del_init(&object->link);
	object->generation++;
	if (unlikely(object->generation > d->ctx->opaque_rx_ids->epoch))
		d->ctx->opaque_rx_ids->epoch = object->generation;
	cmd->builder = object;
	cmd->roots_reserved = roots;
	cmd->extents_reserved = roots + 1;
	d->roots_reserved += roots;
	d->extents_reserved += roots + 1;
	d->live++;
	if (unlikely(cmd->park))
		io_opaque_rx_resume(cmd);
	return 0;
}

static struct io_opaque_rx_extent *io_opaque_rx_extent_get(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_extent *extent;

	if (WARN_ON_ONCE(!cmd->extents_reserved || list_empty(&d->free_extents)))
		return NULL;
	extent = list_first_entry(&d->free_extents, struct io_opaque_rx_extent, link);
	list_del_init(&extent->link);
	cmd->extents_reserved--;
	d->extents_reserved--;
	d->extents_free--;
	return extent;
}

static struct io_opaque_rx_root *io_opaque_rx_root_get(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_root *root;

	if (WARN_ON_ONCE(!cmd->roots_reserved || list_empty(&d->free_roots)))
		return NULL;
	root = list_first_entry(&d->free_roots, struct io_opaque_rx_root, free);
	list_del_init(&root->free);
	cmd->roots_reserved--;
	d->roots_reserved--;
	d->roots_free--;
	d->peak_roots = max(d->peak_roots, d->nr_roots - d->roots_free);
	zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_PEAK, d->peak_roots);
	root->refs = 1;
	root->writable = false;
	return root;
}

static void io_opaque_rx_extent_unget(struct io_opaque_rx_cmd *cmd,
				      struct io_opaque_rx_extent *extent)
{
	struct io_opaque_rx *d = cmd->op.store->rx;

	extent->root = NULL;
	list_add(&extent->link, &d->free_extents);
	d->extents_free++;
	cmd->extents_reserved++;
	d->extents_reserved++;
}

static void io_opaque_rx_root_unget(struct io_opaque_rx_cmd *cmd,
				    struct io_opaque_rx_root *root)
{
	struct io_opaque_rx *d = cmd->op.store->rx;

	root->refs = 0;
	root->page = NULL;
	root->writable = false;
	list_add(&root->free, &d->free_roots);
	d->roots_free++;
	cmd->roots_reserved++;
	d->roots_reserved++;
}

static_assert(sizeof(struct io_uring_opaque_stat) == 88);
static_assert(offsetof(struct io_uring_opaque_rx_stat, __resv) == 88);
static_assert(offsetof(struct io_uring_opaque_rx_stat, instance_generation) == 96);
static_assert(offsetof(struct io_uring_opaque_rx_stat, copy_cause_bytes) == 104);
static_assert(offsetof(struct io_uring_opaque_rx_stat, fallback_source_bytes) == 152);
static_assert(offsetof(struct io_uring_opaque_rx_stat, root_gets) == 176);
static_assert(offsetof(struct io_uring_opaque_rx_stat, root_puts) == 224);
static_assert(offsetof(struct io_uring_opaque_rx_stat, root_reuses) == 272);
static_assert(offsetof(struct io_uring_opaque_rx_stat, root_local_puts) == 320);
static_assert(offsetof(struct io_uring_opaque_rx_stat, __resv_park) == 368);
static_assert(offsetof(struct io_uring_opaque_rx_stat, park_flags) == 372);
static_assert(offsetof(struct io_uring_opaque_rx_stat, park_reason_mask) == 376);
static_assert(offsetof(struct io_uring_opaque_rx_stat, park_count) == 384);
static_assert(sizeof(struct io_uring_opaque_rx_stat) == 448);
static_assert(IORING_OPAQUE_RX_CQ + 1 == IORING_OPAQUE_RX_PARK_COUNTS);

#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
#define RX_DIAG_ARGS(...) __VA_ARGS__
#else
#define RX_DIAG_ARGS(...)
#define io_opaque_rx_append_cause io_opaque_rx_append
#endif

#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
static_assert((u32)IO_OPAQUE_RX_PAGE == IORING_OPAQUE_RX_ROOT_PAGE);
static_assert((u32)IO_OPAQUE_RX_POOL == IORING_OPAQUE_RX_ROOT_POOL);
static_assert((u32)IO_OPAQUE_RX_COPY == IORING_OPAQUE_RX_ROOT_COPY);
static_assert((u32)IO_OPAQUE_RX_MAIO_PAGE == IORING_OPAQUE_RX_ROOT_MAIO_PAGE);
static_assert((u32)IO_OPAQUE_RX_MAIO_POOL == IORING_OPAQUE_RX_ROOT_MAIO_POOL);
static_assert((u32)IO_OPAQUE_RX_MAIO_COPY == IORING_OPAQUE_RX_ROOT_MAIO_COPY);

static void io_opaque_rx_diag_copy(struct io_opaque_rx *d, unsigned int cause,
				   bool fallback, u32 bytes)
{
	static const enum io_zcrx_diag_site sites[IORING_OPAQUE_RX_COPY_CAUSES] = {
		ZD_RX_COPY_LINEAR, ZD_RX_COPY_SHARED, ZD_RX_COPY_COMPOUND,
		ZD_RX_COPY_WRONG_AREA, ZD_RX_COPY_OUTSIDE, ZD_RX_COPY_FRAGMENTATION,
	};

	/* Consolidation can extend a named copy root even with direct input. */
	if (cause == IORING_OPAQUE_RX_COPY_CAUSES)
		cause = IORING_OPAQUE_RX_COPY_FRAGMENTATION;
	d->copy_cause_bytes[cause] += bytes;
	io_zcrx_diag_record(zcrx_diag_ptr(d->store->maio), sites[cause], ZD_EVENT, bytes);
	zcrx_diag(zcrx_diag_ptr(d->store->maio), RX_COPIED_BYTES, bytes);
	if (fallback) {
		d->fallback_source_bytes += bytes;
		zcrx_diag(zcrx_diag_ptr(d->store->maio), RX_COPY_FALLBACK_SUBSET, bytes);
	}
}
#else
#define io_opaque_rx_diag_copy(...) do { } while (0)
#endif

/* Leave a full dense-suffix reserve after the actual direct operation's cost.
 * Losing a writable copy tail must also be affordable:
 * a direct append cannot rely on that tail for finishing the remaining suffix.
 */
static bool io_opaque_rx_direct_fits(struct io_opaque_rx_cmd *cmd, u32 suffix,
				     u32 roots, u32 extents)
{
	u32 dense = DIV_ROUND_UP(suffix, PAGE_SIZE);

	return cmd->roots_reserved >= dense + roots &&
		cmd->extents_reserved >= dense + extents;
}

/*
 * Retain an order-0 page when the remaining byte suffix still fits the admitted
 * fragment budget. Otherwise fill admitted copy pages, without reallocating or
 * moving a published object. Named copy pages stay private; mapped copy roots
 * are sealed before publication/restore and return through the MAIO provider.
 */
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
static int io_opaque_rx_append_ref(struct io_opaque_rx_cmd *cmd, struct page *page,
				   u32 offset, u32 length,
				   enum io_opaque_rx_ref kind, bool copy,
				   unsigned int cause, bool fallback)
#else
static int io_opaque_rx_append_ref(struct io_opaque_rx_cmd *cmd, struct page *page,
				   u32 offset, u32 length,
				   enum io_opaque_rx_ref kind, bool copy)
#endif
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_stream *s = cmd->stream;
	struct io_opaque_rx_object *object;
	struct io_opaque_rx_extent *extent;
	struct io_opaque_rx_root *root = NULL;
	struct io_opaque_rx_root **slot = NULL;
	u32 bytes, suffix, index = 0;
	bool reuse = false;
	void *src, *dst;
	int ret;
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	bool root_budget = false, extent_budget = false;
#endif

	io_opaque_rx_owner(d);
	if (offset >= PAGE_SIZE)
		return -EINVAL;
	if ((kind == IO_OPAQUE_RX_POOL || kind == IO_OPAQUE_RX_MAIO_POOL) &&
	    !IS_ENABLED(CONFIG_PAGE_POOL))
		return -EOPNOTSUPP;
	ret = io_opaque_rx_begin(cmd);
	if (ret)
		return ret;
	object = cmd->builder;
	bytes = min(length, cmd->op.length - object->length);
	bytes = min(bytes, PAGE_SIZE - offset_in_page(offset));
	if (unlikely(!bytes))
		return -EINVAL;
	suffix = cmd->op.length - object->length - bytes;
	/*
	 * Fast path: matching the active direct root proves page is order-0
	 * (installed direct roots passed folio_order == 0), skipping struct
	 * page/folio metadata reads on 63/64 slices per 4 KiB page.
	 */
	if (likely(!copy)) {
		struct io_opaque_rx_root *last = d->last_root;

		if (likely(last && last->page == page && last->kind == kind &&
			   last->refs < U32_MAX)) {
			root = last;
			reuse = true;
		}
	}
	if (unlikely(!reuse)) {
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
		if (folio_order(page_folio(page)))
			cause = min(cause, (unsigned int)IORING_OPAQUE_RX_COPY_COMPOUND);
#endif
		/* A compound source pin would exceed a single admitted page credit. */
		copy |= folio_order(page_folio(page));
	}
	extent = object->nr ?
		list_last_entry(&object->extents, struct io_opaque_rx_extent, link) : NULL;
	/* Hard unsafe/provenance reasons never become direct through coalescing.
	 * Safe input pays (0 roots, 0 extents) or (0 roots, 1 extent) when possible,
	 * before considering the ordinary (1 root, 1 extent) budget fallback.
	 */
	if (!copy && extent && extent->root->page == page &&
	    extent->root->kind == kind && extent->offset + extent->length == offset &&
	    io_opaque_rx_direct_fits(cmd, suffix, 0, 0)) {
		zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_COALESCE, 1);
		goto done;
	}
	if (likely(!copy)) {
		if (unlikely(!reuse)) {
			if (d->store->maio) {
				slot = io_opaque_rx_root_slot(d, page, kind, &index);
				if (!slot)
					return -EIO;
				root = *slot;
				if ((root && root->refs == U32_MAX) ||
				    (!root && kind == IO_OPAQUE_RX_MAIO_COPY))
					return root ? -EOVERFLOW : -EIO;
				reuse = root && root->page == page && root->kind == kind &&
					root->refs < U32_MAX;
			} else {
				root = NULL;
				reuse = false;
			}
		}
		copy = !io_opaque_rx_direct_fits(cmd, suffix, !reuse, 1);
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
		/* Attribute the actual post-coalesce/reuse decision, not the old
		 * always-one-root predicate. Hard unsafe causes precede budgets.
		 */
		root_budget = cmd->roots_reserved < DIV_ROUND_UP(suffix, PAGE_SIZE) + !reuse;
		extent_budget = cmd->extents_reserved < DIV_ROUND_UP(suffix, PAGE_SIZE) + 1;
#endif
	}
	/* A named COPY tail is not sticky for safe input that fits directly.
	 * Packing remains mandatory for unsafe input or insufficient suffix stock.
	 */
	if (copy && extent && (extent->root->kind == IO_OPAQUE_RX_COPY ||
			       (extent->root->kind == IO_OPAQUE_RX_MAIO_COPY &&
				extent->root->writable)) &&
	    extent->offset + extent->length < PAGE_SIZE) {
		root = extent->root;
		bytes = min(bytes, PAGE_SIZE - extent->offset - extent->length);
		goto append_copy;
	}
	extent = io_opaque_rx_extent_get(cmd);
	if (!extent)
		return -EIO;
	if (!copy && reuse) {
		root->refs++;
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
		d->root_reuses[root->kind]++;
#endif
		zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_REUSE, 1);
		extent->offset = offset;
		goto link;
	}
	root = io_opaque_rx_root_get(cmd);
	if (!root) {
		io_opaque_rx_extent_unget(cmd, extent);
		return -EIO;
	}
	if (copy) {
		if (WARN_ON_ONCE(!d->copy_free)) {
			io_opaque_rx_extent_unget(cmd, extent);
			io_opaque_rx_root_unget(cmd, root);
			return -EIO;
		}
		if (d->store->maio) {
			root->page = d->copy_pages[--d->copy_free];
			d->copy_pages[d->copy_free] = NULL;
			cmd->copies_reserved--;
			zcrx_diag(zcrx_diag_ptr(d->store->maio), RESERVE_ROOT, 1);
			root->kind = IO_OPAQUE_RX_MAIO_COPY;
			slot = io_opaque_rx_root_slot(d, root->page, root->kind, &index);
			if (WARN_ON_ONCE(!slot || *slot)) {
				zcrx_diag(zcrx_diag_ptr(d->store->maio), RESERVE_ROLLBACK, 1);
				io_zcrx_maio_page_put(d->store->maio, root->page);
				io_opaque_rx_extent_unget(cmd, extent);
				io_opaque_rx_root_unget(cmd, root);
				return -EIO;
			}
			root->copy_index = index;
			*slot = root;
			root->writable = true;
			object->has_writable = true;
			zcrx_diag(zcrx_diag_ptr(d->store->maio), ROOT_COPY_GET, 1);
		} else {
			root->copy_index = d->copy_stack[--d->copy_free];
			root->page = d->copy_pages[root->copy_index];
			root->kind = IO_OPAQUE_RX_COPY;
		}
		extent->offset = 0;
	} else {
		root->page = page;
		root->kind = kind;
		if (kind == IO_OPAQUE_RX_MAIO_POOL)
			zcrx_diag_do(zcrx_diag_ptr(d->store->maio), ROOT_POOL_GET,
				     io_zcrx_maio_page_get(d->store->maio, page));
		else if (kind == IO_OPAQUE_RX_POOL)
			page_pool_ref_netmem(page_to_netmem(page));
		else
			zcrx_diag_do(zcrx_diag_ptr(d->store->maio), ROOT_PAGE_GET, get_page(page));
		if (slot) {
			root->copy_index = index;
			*slot = root;
		}
		d->page_gets++;
		d->last_root = root;
		extent->offset = offset;
	}
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	d->root_gets[root->kind]++;
#endif
link:
	extent->root = root;
	extent->start = cmd->op.offset + cmd->op.progress;
	extent->length = 0;
	list_add_tail(&extent->link, &object->extents);
	object->nr++;
	if (!copy)
		goto done;
append_copy:
	src = kmap_local_page(page);
	dst = kmap_local_page(root->page);
	memcpy(dst + extent->offset + extent->length, src + offset, bytes);
	kunmap_local(dst);
	kunmap_local(src);
	d->copied_bytes += bytes;
	io_opaque_rx_diag_copy(d, cause, fallback, bytes);
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	{
		unsigned int why = cause < IORING_OPAQUE_RX_COPY_FRAGMENTATION ? cause :
			root_budget || extent_budget ? RX_COPY_BUDGET :
			cause == IORING_OPAQUE_RX_COPY_FRAGMENTATION ?
			RX_COPY_REPLAY : RX_COPY_UNKNOWN;

		io_opaque_rx_copy_diag_add(d, &d->copy_diag.cause[why], bytes);
		if (why == RX_COPY_BUDGET) {
			u64 *subset = root_budget && extent_budget ? &d->copy_diag.both :
				root_budget ? &d->copy_diag.root_only : &d->copy_diag.extent_only;

			io_opaque_rx_copy_diag_add(d, subset, bytes);
		}
	}
#endif
done:
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	io_opaque_rx_copy_diag_add(d, &d->copy_diag.captured, bytes);
#endif
	extent->length += bytes;
	object->length += bytes;
	cmd->op.progress += bytes;
	s->next = max(s->next, cmd->op.offset + cmd->op.progress);
	if (object->length == cmd->op.length) {
		io_opaque_rx_seal(d, object);
		if (!cmd->nr_ready)
			cmd->record_start = cmd->op.offset + cmd->op.progress - object->length;
		list_add_tail(&object->link, &cmd->ready);
		cmd->nr_ready++;
		cmd->builder = NULL;
		io_opaque_rx_unreserve(cmd);
		d->objects_built++;
	}
	return bytes;
}

#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
static int io_opaque_rx_append_cause(struct io_opaque_rx_cmd *cmd, struct page *page,
				     u32 offset, u32 length, bool pool, bool copy,
				     unsigned int cause)
#else
int io_opaque_rx_append(struct io_opaque_rx_cmd *cmd, struct page *page,
			u32 offset, u32 length, bool pool, bool copy)
#endif
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_zcrx_ifq *maio = cmd->op.store->maio;
	enum io_opaque_rx_ref kind = pool ? IO_OPAQUE_RX_POOL : IO_OPAQUE_RX_PAGE;
	u64 off;
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	bool fallback = false;
	bool outside;
#endif

	if (maio) {
		struct io_opaque_rx_root *last = d->last_root;

		/* Fast path: same page as active direct root skips kmem binary search. */
		if (likely(!copy && last && last->page == page &&
			   last->refs < U32_MAX &&
			   last->kind == (pool ? IO_OPAQUE_RX_MAIO_POOL :
						 IO_OPAQUE_RX_MAIO_PAGE)))
			return io_opaque_rx_append_ref(cmd, page, offset, length,
						       last->kind, false
						       RX_DIAG_ARGS(, cause, false));
	}
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	outside = maio && !io_zcrx_maio_page_off(maio, page, &off);

	/* Only a source pool reference authorizes borrowed pool inspection. */
	if (outside) {
		bool wrong = pool && io_zcrx_maio_pool_area_page(compound_head(page));

		fallback = pool && io_zcrx_maio_page_owned(maio, compound_head(page));
		cause = min(cause, (unsigned int)(wrong ? IORING_OPAQUE_RX_COPY_WRONG_AREA :
							 IORING_OPAQUE_RX_COPY_OUTSIDE));
	}
#endif

	if (maio) {
		copy |= !io_zcrx_maio_page_off(maio, page, &off);
		/* Only an skb-held pool reference stabilizes the borrowed pp. */
		kind = !copy && pool && io_zcrx_maio_page_owned(maio, page) ?
			IO_OPAQUE_RX_MAIO_POOL : IO_OPAQUE_RX_MAIO_PAGE;
	}
	return io_opaque_rx_append_ref(cmd, page, offset, length, kind, copy
				       RX_DIAG_ARGS(, cause, fallback));
}

#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
int io_opaque_rx_append(struct io_opaque_rx_cmd *cmd, struct page *page,
			u32 offset, u32 length, bool pool, bool copy)
{
	return io_opaque_rx_append_cause(cmd, page, offset, length, pool, copy,
		copy ? IORING_OPAQUE_RX_COPY_SHARED : IORING_OPAQUE_RX_COPY_CAUSES);
}
#endif

int io_opaque_rx_publish(struct io_opaque_rx_cmd *cmd, u32 flags, int error)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_uring_opaque_rx_record *record;
	struct io_opaque_rx_object *object, *next;
	u64 total = 0, sequence;
	u32 i = 0;

	io_opaque_rx_owner(d);
	if (!cmd->nr_ready)
		return 0;
	/* Private-state corruption must not overwrite another record/status slot. */
	if (cmd->nr_ready > d->config.vector_max || cmd->nr_ready > cmd->config.max_per_cqe) {
		d->invariant_errors++;
		return -EIO;
	}
	if (io_opaque_rx_head(d))
		return d->error;
	if (WARN_ON_ONCE(!cmd->record_reserved || d->tail - d->head >= d->config.ring_entries))
		return -EIO;
	if (d->tail == U64_MAX)
		return d->error = -EOVERFLOW;
	d->mutating = true;
	sequence = d->tail + 1;
	/*
	 * Write directly into the unpublished ring slot (userspace cannot read
	 * past ring->tail until the release store below), zeroing only the
	 * record header rather than the entire record_stride + shadow copy.
	 */
	record = (void *)d->ring + sizeof(*d->ring) +
		((sequence - 1) & (d->config.ring_entries - 1)) * d->config.record_stride;
	memset(record, 0, sizeof(*record));
	record->size = sizeof(*record) + cmd->nr_ready * sizeof(record->entries[0]);
	record->flags = flags;
	record->sequence = sequence;
	record->arm_generation = cmd->generation;
	record->arm_cookie = cmd->config.arm_cookie;
	record->stream_offset = cmd->record_start;
	record->count = cmd->nr_ready;
	record->pending_error = error;
	record->status_index = cmd->stream->index;
	record->entry_size = sizeof(record->entries[0]);
	list_for_each_entry_safe(object, next, &cmd->ready, link) {
		struct io_uring_opaque_rx_entry *entry = &record->entries[i++];

		entry->size = sizeof(*entry);
		entry->object_flags = d->store->maio ? IORING_OPAQUE_OBJECT_F_MAPPED : 0;
		entry->handle = (u64)object->generation << 32 |
				(d->object_base + (object - d->objects));
		entry->length = object->length;
		entry->__resv = 0;
		total += object->length;
		object->published = true;
		list_del_init(&object->link);
	}
	record->total_bytes = total;
	cmd->committed += total;
	cmd->stream->frontier = cmd->committed;
	cmd->last_sequence = sequence;
	d->tail = sequence;
	cmd->record_reserved = false;
	d->record_reservations--;
	cmd->nr_ready = 0;
	d->vectors++;
	d->mutating = false;
	/* Pairs with userspace's tail acquire before reading the immutable record. */
	smp_store_release(&d->ring->tail, sequence);
	return i;
}

static inline struct io_opaque_rx_object *
io_opaque_rx_lookup(struct io_opaque_rx *d, u64 handle)
{
	u32 index = lower_32_bits(handle) - d->object_base;
	struct io_opaque_rx_object *object;

	if (upper_32_bits(handle) < d->creation_epoch || index >= d->config.max_live)
		return NULL;
	object = &d->objects[array_index_nospec(index, d->config.max_live)];
	return object->published && object->generation == upper_32_bits(handle) ? object : NULL;
}

static int __io_opaque_rx_free(struct io_opaque_rx *d, const u64 *handles, u32 nr, u32 *bad)
{
	struct io_opaque_rx_object *objects[IORING_OPAQUE_RX_VEC_MAX];
	u32 nr_maio = 0, nr_pp = 0, i;
	u64 mark;

	io_opaque_rx_owner(d);
	*bad = 0;
	if (d->error || d->closing)
		return d->error ?: -ESHUTDOWN;
	if (!nr || nr > IORING_OPAQUE_RX_VEC_MAX)
		return -EINVAL;
	/* Validate the whole immutable snapshot in O(N) before the first detach. */
	mark = ++d->free_seq;
	for (i = 0; i < nr; i++) {
		*bad = i;
		if (!handles[i])
			return -ESTALE;
		if (lower_32_bits(handles[i]) - d->object_base >= d->config.max_live)
			return -EXDEV;
		objects[i] = io_opaque_rx_lookup(d, handles[i]);
		if (!objects[i])
			return -ESTALE;
		if (unlikely(objects[i]->free_mark == mark))
			return -EINVAL;
		objects[i]->free_mark = mark;
	}
	/* Logical detach commits the entire batch before any physical page put. */
	for (i = 0; i < nr; i++)
		objects[i]->published = false;
	for (i = 0; i < nr; i++)
		io_opaque_rx_object_put_batch(d, objects[i], d->free_batch.maio, &nr_maio,
					      ARRAY_SIZE(d->free_batch.maio), d->free_batch.pp,
					      &nr_pp, ARRAY_SIZE(d->free_batch.pp));
	if (nr_maio) {
		zcrx_diag_migrate_begin(zcrx_diag_ptr(d->store->maio));
		io_zcrx_maio_page_put_batch(d->store->maio, d->free_batch.maio,
					    nr_maio);
		zcrx_diag_migrate_end(zcrx_diag_ptr(d->store->maio));
	}
	if (nr_pp)
		io_opaque_rx_pp_put_batch(d->free_batch.pp, nr_pp);
	d->free_batches++;
	d->freed_objects += nr;
	return nr;
}

int io_opaque_rx_free(struct io_opaque_rx *d, const u64 *handles, u32 nr, u32 *bad)
{
	int ret;

	io_opaque_rx_owner(d);
	ret = __io_opaque_rx_free(d, handles, nr, bad);
	return ret;
}

static void io_opaque_rx_restore(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_object *object = cmd->builder;

	/* A completed last builder can leave an arm-owned reserve but no object. */
	io_opaque_rx_copy_unreserve(cmd);
	if (!object)
		return;
	io_opaque_rx_seal(d, object);
	/* No allocation: these ranges precede every already retained byte. */
	list_splice_init(&object->extents, &cmd->stream->retained);
	cmd->builder = NULL;
	io_opaque_rx_unreserve(cmd);
	io_opaque_rx_object_put(d, object);
}

int io_opaque_rx_finish(struct io_opaque_rx_cmd *cmd, int result, bool transport)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_object *object = cmd->builder;
	u32 flags = transport ? (result ? IORING_OPAQUE_RX_F_ERROR : IORING_OPAQUE_RX_F_EOF) : 0;
	int published;

	io_opaque_rx_owner(d);
	if (cmd->terminal)
		return 0;
	if (transport && object && object->length) {
		io_opaque_rx_seal(d, object);
		flags |= IORING_OPAQUE_RX_F_TAIL;
		if (!cmd->nr_ready)
			cmd->record_start = cmd->op.offset + cmd->op.progress - object->length;
		list_add_tail(&object->link, &cmd->ready);
		cmd->builder = NULL;
		cmd->nr_ready++;
		d->objects_built++;
		io_opaque_rx_unreserve(cmd);
	}
	io_opaque_rx_restore(cmd);
	/* A domain revoke must not create handles after its live-slot sweep. */
	published = d->closing ? -ESHUTDOWN :
		io_opaque_rx_publish(cmd, flags, transport ? result : 0);
	if (published < 0) {
		struct io_opaque_rx_object *next;
		LIST_HEAD(restored);

		/* Domain corruption cannot authorize an invalid ledger publication. */
		list_for_each_entry_safe(object, next, &cmd->ready, link) {
			list_del_init(&object->link);
			list_splice_tail_init(&object->extents, &restored);
			io_opaque_rx_object_put(d, object);
		}
		list_splice_init(&restored, &cmd->stream->retained);
		cmd->nr_ready = 0;
		if (!d->closing || d->error)
			result = d->error ?: published;
	}
	if (cmd->record_reserved && !cmd->nr_ready) {
		cmd->record_reserved = false;
		d->record_reservations--;
	}
	cmd->terminal = true;
	cmd->op.result = result;
	if (cmd->park) {
		if (!cmd->queued)
			d->parked_idle--;
		cmd->park = IORING_OPAQUE_RX_NOT_PARKED;
	}
	cmd->op.need_bytes = 0;
	io_opaque_rx_status(cmd, result, true);
	return max(published, 0);
}

int io_opaque_rx_admit(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_stream *s = cmd->stream;
	u32 roots = io_opaque_rx_root_budget(cmd->op.length);
	u64 acknowledged;

	io_opaque_rx_owner(d);
	if (d->error || d->closing || s->closed)
		return d->error ?: -ECANCELED;
	if (s->arm)
		return -EBUSY;
	if (cmd->op.offset != s->frontier)
		return -EINVAL;
	if (cmd->op.offset > U64_MAX - cmd->op.length)
		return -EOVERFLOW;
	if (roots > d->nr_roots || roots + 1 > d->nr_extents)
		return -EMSGSIZE;
	if (io_opaque_rx_head(d))
		return d->error;
	/* Pairs with the application releasing its terminal snapshot ACK. */
	acknowledged = smp_load_acquire(&d->ack->terminal[s->index]);
	if (s->terminal_generation &&
	    (acknowledged != s->terminal_generation ||
	     d->head < s->last_sequence))
		return -EBUSY;
	if (s->arm_generation == U64_MAX || s->status_version > U64_MAX - 8)
		return -EOVERFLOW;
	cmd->generation = ++s->arm_generation;
	cmd->committed = cmd->op.offset;
	cmd->last_sequence = 0;
	s->arm = cmd;
	io_opaque_rx_status(cmd, 0, false);
	return 0;
}

void io_opaque_rx_kick(struct io_opaque_rx *d)
{
	u32 i;

	io_opaque_rx_owner(d);
	d->kicks++;
	if (test_bit(IO_CHECK_CQ_DROPPED_BIT, &d->ctx->check_cq))
		io_opaque_rx_cq_loss(d);
	io_opaque_rx_head(d);
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	for (i = 0; i < d->config.max_arms; i++)
		if (d->error && d->streams[i].arm)
			io_opaque_rx_cancel(&d->streams[i].arm->op);
		else
			io_opaque_rx_queue(d->streams[i].arm);
}

/*
 * Ordinary fixed stores cannot allocate indexes in the upper half: their
 * version_pages is bounded below 2^31 at setup. Exclusive domains reserve
 * fixed upper-half slices by ring-local store ID. A slice recycles on destroy;
 * its new creation epoch exceeds every generation ever used by this ring.
 * Plain owner-local high-water tracking prevents old-generation collisions
 * without a host-global allocator, bit-layout change or shared RMW.
 */
static int io_opaque_rx_index_range(struct io_opaque_rx *d)
{
	struct io_ring_ctx *ctx = d->ctx;
	struct io_opaque_rx_ids *ids = ctx->opaque_rx_ids;
	u32 id;

	lockdep_assert_held(&ctx->uring_lock);
	if (!ids) {
		ids = kzalloc_obj(*ids, IO_OPAQUE_SETUP_GFP);
		if (!ids)
			return -ENOMEM;
		ctx->opaque_rx_ids = ids;
	}
	if (ids->epoch == U32_MAX)
		return -EOVERFLOW;
	for (id = 0; id < IO_OPAQUE_RX_DOMAINS; id++)
		if (!ids->used[id] && !xa_load(&ctx->opaque_stores, id))
			break;
	if (id == IO_OPAQUE_RX_DOMAINS)
		return -ENOSPC;
	ids->used[id] = true;
	d->config.store_id = id;
	d->object_base = BIT(31) | (id << IO_OPAQUE_RX_INDEX_SHIFT);
	d->creation_epoch = ++ids->epoch;
	d->index_held = true;
	return 0;
}

static void io_opaque_rx_index_release(struct io_opaque_rx *d)
{
	lockdep_assert_held(&d->ctx->uring_lock);
	if (d->index_held) {
		d->ctx->opaque_rx_ids->used[d->config.store_id] = false;
		d->index_held = false;
	}
}

void io_opaque_rx_ctx_free(struct io_ring_ctx *ctx)
{
	u32 i;

	lockdep_assert_held(&ctx->uring_lock);
	if (!ctx->opaque_rx_ids)
		return;
	for (i = 0; i < IO_OPAQUE_RX_DOMAINS; i++)
		WARN_ON_ONCE(ctx->opaque_rx_ids->used[i]);
	kfree(ctx->opaque_rx_ids);
	ctx->opaque_rx_ids = NULL;
}

static int io_opaque_rx_config(struct io_uring_opaque_rx_register *c)
{
	if (!(c->flags & IORING_OPAQUE_RX_EXCLUSIVE) ||
	    c->flags & ~(IORING_OPAQUE_RX_EXCLUSIVE | IORING_OPAQUE_RX_MAPPED) || c->store_id ||
	    c->__resv0 || !mem_is_zero(c->__resv, sizeof(c->__resv)) ||
	    c->capabilities || c->result_offset || c->result_bytes || c->ack_offset ||
	    c->ack_bytes || c->record_stride || c->status_offset)
		return -EINVAL;
	if ((c->flags & IORING_OPAQUE_RX_MAPPED) &&
	    (!IS_ENABLED(CONFIG_IO_URING_ZCRX) || !IS_ENABLED(CONFIG_PAGE_POOL)))
		return -EOPNOTSUPP;
	if (!(c->flags & IORING_OPAQUE_RX_MAPPED) && c->zcrx_id)
		return -EINVAL;
	if (!is_power_of_2(c->ring_entries) || c->ring_entries > IORING_OPAQUE_RX_RING_MAX ||
	    !c->vector_max || c->vector_max > IORING_OPAQUE_RX_VEC_MAX ||
	    !c->max_live || c->max_live > SZ_64K || c->vector_max > c->max_live ||
	    !c->max_arms || c->max_arms > IORING_OPAQUE_RX_ARMS_MAX ||
	    !c->max_object_size || c->max_object_size > SZ_64K ||
	    !c->max_requests || c->max_requests > IO_OPAQUE_RX_REQUESTS ||
	    !c->hard_limit || c->hard_limit > IO_OPAQUE_RX_HARD_MAX ||
	    !IS_ALIGNED(c->hard_limit, PAGE_SIZE) ||
	    !c->metadata_limit || c->metadata_limit > IO_OPAQUE_RX_METADATA_MAX)
		return -EINVAL;
	/* One retained suffix shares the setup-reserved rearm headroom. */
	if (c->max_arms != 1)
		return -EOPNOTSUPP;
	return 0;
}

/* Bound allocation rounding, not just requested structure sizes. */
static u64 io_opaque_rx_alloc_bound(size_t bytes)
{
	return max_t(u64, PAGE_ALIGN(bytes), kmalloc_size_roundup(bytes));
}

static u64 io_opaque_rx_region_bound(u32 bytes)
{
	return (PAGE_SIZE << get_order(bytes)) +
		io_opaque_rx_alloc_bound((bytes >> PAGE_SHIFT) * sizeof(struct page *));
}

int io_opaque_rx_setup(struct io_ring_ctx *ctx, struct io_opaque_store *store,
		       struct io_uring_opaque_rx_register *config)
{
	struct io_uring_region_desc region = {};
	struct io_opaque_rx *d;
	u64 fixed, per_root, bytes, locked, lookup_bytes = 0;
	u32 commands, i, roots;
	bool mapped = config->flags & IORING_OPAQUE_RX_MAPPED;
	int ret;

	lockdep_assert_held(&ctx->uring_lock);
	ret = io_opaque_rx_config(config);
	if (ret)
		return ret;
	if (mapped != !!(store->config.flags & IORING_OPAQUE_CFG_MAIO))
		return -EINVAL;
	roots = io_opaque_rx_root_budget(config->max_object_size);
	d = kzalloc_obj(*d, IO_OPAQUE_SETUP_GFP);
	if (!d)
		return -ENOMEM;
	store->rx = d;
	d->ctx = ctx;
	d->store = store;
	d->config = *config;
	INIT_LIST_HEAD(&d->free_objects);
	INIT_LIST_HEAD(&d->free_roots);
	INIT_LIST_HEAD(&d->free_extents);
	INIT_LIST_HEAD(&d->free_commands);
	INIT_LIST_HEAD(&d->free_receivers);
	INIT_LIST_HEAD(&d->tx_heads);
	INIT_LIST_HEAD(&d->tx_waiters);
	if (mapped) {
		struct io_zcrx_area *area;

		store->maio = io_zcrx_maio_get(ctx, config->zcrx_id);
		if (!store->maio)
			return -ENXIO;
		area = store->maio->areas[0];
		if (!area || !area->mem.is_kernel || !area->kmem || READ_ONCE(area->kmem->closed))
			return -ENXIO;
		d->area_slots = area->nia.num_niovs;
		/* Live objects (including the builder), one restored suffix, and
		 * one builder's unused physical-copy reserve must all fit the area.
		 */
		if ((u64)d->area_slots < ((u64)config->max_live + 2) * roots)
			return -ENOSPC;
		lookup_bytes = (u64)d->area_slots * IO_OPAQUE_RX_MAIO_REFS * sizeof(*d->root_index);
		if (lookup_bytes > config->metadata_limit)
			return -EMSGSIZE;
	}
	commands = config->max_requests + config->max_arms;
	d->config.record_stride = ALIGN(sizeof(struct io_uring_opaque_rx_record) +
		config->vector_max * sizeof(struct io_uring_opaque_rx_entry), 64);
	d->config.status_offset = sizeof(struct io_uring_opaque_rx_ring) +
		config->ring_entries * d->config.record_stride;
	d->config.result_bytes = PAGE_ALIGN(d->config.status_offset +
		config->max_arms * sizeof(struct io_uring_opaque_rx_status));
	d->config.ack_bytes = PAGE_ALIGN(sizeof(struct io_uring_opaque_rx_ack));
	fixed = io_opaque_rx_alloc_bound(sizeof(*store)) + io_opaque_rx_alloc_bound(sizeof(*d)) +
		io_opaque_rx_alloc_bound(sizeof(struct io_opaque_rx_ids)) +
		io_opaque_rx_region_bound(d->config.result_bytes) +
		io_opaque_rx_region_bound(d->config.ack_bytes) +
		io_opaque_rx_alloc_bound(config->ring_entries * d->config.record_stride) +
		io_opaque_rx_alloc_bound(config->max_live * sizeof(*d->objects)) +
		io_opaque_rx_alloc_bound(config->max_arms * sizeof(*d->streams)) +
		io_opaque_rx_alloc_bound(commands * sizeof(*d->commands));
	if (mapped) {
		d->copy_capacity = roots;
		d->nr_roots = (config->max_live + 1) * roots;
		d->nr_extents = d->nr_roots * 2;
		/* Include kvzalloc/vmalloc bookkeeping and page-vector overhead,
		 * not only requested bytes and their allocation rounding.
		 */
		bytes = 2 * (fixed + io_opaque_rx_alloc_bound(lookup_bytes) +
			io_opaque_rx_alloc_bound(roots * sizeof(*d->copy_pages)) +
			io_opaque_rx_alloc_bound(d->nr_roots * sizeof(*d->roots)) +
			io_opaque_rx_alloc_bound(d->nr_extents * sizeof(*d->extents)));
		if (bytes + ((u64)d->nr_roots + roots) * PAGE_SIZE > config->hard_limit)
			return -EMSGSIZE;
	} else {
		/* Preserve named mode's resident-copy plus external-page bound. */
		fixed += 4 * PAGE_SIZE;
		per_root = 2 * (sizeof(*d->roots) + 2 * sizeof(*d->extents) +
			       sizeof(*d->copy_pages) + sizeof(*d->copy_stack));
		if (fixed >= config->hard_limit)
			return -EMSGSIZE;
		d->nr_roots = (config->hard_limit - fixed) / (2 * PAGE_SIZE + per_root);
		d->nr_extents = d->nr_roots * 2;
		d->copy_capacity = d->nr_roots;
		bytes = fixed + (u64)d->nr_roots * per_root;
	}
	if (bytes > config->metadata_limit ||
	    d->nr_roots < 2 * roots ||
	    d->nr_extents < 2 * (roots + 1))
		return -EMSGSIZE;
	d->metadata_bytes = bytes;
	/* Regions are also charged by core; retaining that extra charge is safe. */
	locked = DIV_ROUND_UP_ULL(mapped ? bytes : config->hard_limit, PAGE_SIZE);
	ret = io_account_mem(store->user, store->mm, locked);
	if (ret)
		return ret;
	store->memlock_pages = locked;
	d->objects = io_opaque_rx_alloc(config->max_live * sizeof(*d->objects));
	d->roots = io_opaque_rx_alloc(d->nr_roots * sizeof(*d->roots));
	d->extents = io_opaque_rx_alloc(d->nr_extents * sizeof(*d->extents));
	d->streams = io_opaque_rx_alloc(config->max_arms * sizeof(*d->streams));
	d->commands = io_opaque_rx_alloc(commands * sizeof(*d->commands));
	d->copy_pages = io_opaque_rx_alloc(d->copy_capacity * sizeof(*d->copy_pages));
	if (mapped)
		d->root_index = io_opaque_rx_alloc(lookup_bytes);
	else
		d->copy_stack = io_opaque_rx_alloc(d->nr_roots * sizeof(*d->copy_stack));
	d->shadow = io_opaque_rx_alloc(config->ring_entries * d->config.record_stride);
	if (!d->objects || !d->roots || !d->extents || !d->streams || !d->commands ||
	    !d->copy_pages || (mapped ? !d->root_index : !d->copy_stack) || !d->shadow)
		return -ENOMEM;
	for (i = 0; i < config->max_live; i++) {
		INIT_LIST_HEAD(&d->objects[i].extents);
		list_add_tail(&d->objects[i].link, &d->free_objects);
	}
	for (i = 0; i < d->nr_roots; i++) {
		list_add_tail(&d->roots[i].free, &d->free_roots);
		d->roots_free++;
		if (mapped)
			continue;
		d->copy_pages[i] = alloc_page(IO_OPAQUE_SETUP_GFP | __GFP_ZERO);
		if (!d->copy_pages[i])
			return -ENOMEM;
		d->copy_stack[d->copy_free++] = i;
	}
	for (i = 0; i < d->nr_extents; i++) {
		list_add_tail(&d->extents[i].link, &d->free_extents);
		d->extents_free++;
	}
	for (i = 0; i < config->max_arms; i++) {
		d->streams[i].domain = d;
		d->streams[i].index = i;
		INIT_LIST_HEAD(&d->streams[i].retained);
	}
	for (i = 0; i < commands; i++) {
		struct list_head *free = &d->free_commands;

		if (i >= config->max_requests)
			free = &d->free_receivers;
		list_add_tail(&d->commands[i].free, free);
	}
	d->ready = true;
	region.size = d->config.result_bytes;
	ret = io_create_region(ctx->user, &d->results, &region, 0);
	if (ret)
		return ret;
	memset(&region, 0, sizeof(region));
	region.size = d->config.ack_bytes;
	ret = io_create_region(ctx->user, &d->acknowledgments, &region, 0);
	if (ret)
		return ret;
	d->ring = io_region_get_ptr(&d->results);
	d->ack = io_region_get_ptr(&d->acknowledgments);
	d->ring->size = sizeof(*d->ring);
	d->ring->ring_entries = config->ring_entries;
	d->ring->record_stride = d->config.record_stride;
	d->ring->records_offset = sizeof(*d->ring);
	d->ring->status_offset = d->config.status_offset;
	d->ring->max_arms = config->max_arms;
	d->ring->entry_size = sizeof(struct io_uring_opaque_rx_entry);
	d->config.capabilities = IORING_OPAQUE_RX_CAP_READ |
		(mapped ? IORING_OPAQUE_RX_CAP_MAPPED_EXTENTS : IORING_OPAQUE_RX_CAP_NAMED);
	ret = io_opaque_rx_index_range(d);
	if (!ret) {
		store->ubuf_pool = io_opaque_ubuf_pool_rx_create(ctx,
								 mapped ? config->zcrx_id : 0,
								 mapped);
		if (!store->ubuf_pool)
			return -ENOMEM;
		for (i = 0; i < config->max_live; i++)
			d->objects[i].generation = d->creation_epoch - 1;
		for (i = 0; i < config->max_arms; i++)
			d->streams[i].token_generation = d->creation_epoch - 1;
		*config = d->config;
	}
	return ret;
}

struct io_mapped_region *io_opaque_rx_region(struct io_ring_ctx *ctx, u32 id, bool ack)
{
	struct io_opaque_store *store;

	lockdep_assert_held(&ctx->mmap_lock);
	store = xa_load(&ctx->opaque_stores, id);
	if (!store || !store->rx)
		return NULL;
	return ack ? &store->rx->acknowledgments : &store->rx->results;
}

static int io_opaque_rx_unregister(struct io_ring_ctx *ctx, struct io_opaque_store *store,
				   u32 id)
{
	struct io_opaque_rx *d = store->rx;
	u32 i;

	if (!d->closing && io_opaque_rx_head(d))
		io_opaque_rx_stop(store);
	if (d->active_commands || d->live || (!d->closing && d->head != d->tail))
		return -EBUSY;
	for (i = 0; i < d->config.max_arms; i++) {
		struct io_opaque_rx_stream *s = &d->streams[i];
		u64 acknowledged;

		/* Terminal ACK is release-published after the user's final read. */
		acknowledged = smp_load_acquire(&d->ack->terminal[i]);
		if (s->file || s->arm)
			return -EBUSY;
		if (!d->closing && s->terminal_generation && acknowledged != s->terminal_generation)
			return -EBUSY;
	}
	/* mmap lookup and publication/removal share mmap_lock; old PTEs pin pages. */
	if (ctx->opaque_last_rx == store)
		ctx->opaque_last_rx = NULL;
	scoped_guard(mutex, &ctx->mmap_lock)
		xa_erase(&ctx->opaque_stores, id);
	io_opaque_user_put(store);
	io_opaque_put(store);
	return 0;
}

int io_opaque_rx_ring_validate(struct io_ring_ctx *ctx)
{
	lockdep_assert_held(&ctx->uring_lock);
	if (!IS_ENABLED(CONFIG_MMU))
		return -EOPNOTSUPP;
	if (ctx->opaque_stores_dying)
		return -ESHUTDOWN;
	if ((ctx->flags & (IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SINGLE_ISSUER |
			   IORING_SETUP_CQE32 | IORING_SETUP_CQE_MIXED)) !=
	    (IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_CQE32) ||
	    ctx->flags & (IORING_SETUP_IOPOLL | IORING_SETUP_SQPOLL))
		return -EINVAL;
	return 0;
}

int io_register_opaque_rx(struct io_ring_ctx *ctx, void __user *arg)
{
	struct io_uring_opaque_rx_register c, control;
	struct io_opaque_store *store;
	struct mem_cgroup *old;
	u32 size, id;
	int ret;

	lockdep_assert_held(&ctx->uring_lock);
	ret = io_opaque_rx_ring_validate(ctx);
	if (ret)
		return ret;
	if (get_user(size, (u32 __user *)arg))
		return -EFAULT;
	if (size < 2 * sizeof(u32) || size > PAGE_SIZE)
		return -EINVAL;
	if (get_user(id, &((struct io_uring_opaque_rx_register __user *)arg)->op))
		return -EFAULT;
	if (id == IORING_OPAQUE_RX_STREAM_ATTACH)
		return io_opaque_rx_attach(ctx, arg, size);
	if (size < sizeof(c))
		return -EINVAL;
	ret = copy_struct_from_user(&c, sizeof(c), arg, size);
	if (ret)
		return ret;
	if (c.size != size)
		return -EINVAL;
	if (c.op != IORING_OPAQUE_RX_CREATE) {
		control = c;
		control.size = 0;
		control.op = 0;
		control.store_id = 0;
		if (!mem_is_zero(&control, sizeof(control)))
			return -EINVAL;
		store = xa_load(&ctx->opaque_stores, c.store_id);
		if (!store || !store->rx)
			return -ENXIO;
		if (c.op == IORING_OPAQUE_RX_UNREGISTER)
			return io_opaque_rx_unregister(ctx, store, c.store_id);
		if (c.op != IORING_OPAQUE_RX_KICK)
			return -EINVAL;
		io_opaque_rx_kick(store->rx);
		return store->rx->error;
	}
	ret = io_opaque_rx_config(&c);
	if (ret)
		return ret;
	store = io_opaque_rx_store_alloc(ctx, c.hard_limit, c.max_object_size,
					 c.flags & IORING_OPAQUE_RX_MAPPED);
	if (IS_ERR(store))
		return PTR_ERR(store);
	old = set_active_memcg(store->memcg);
	ret = io_opaque_rx_setup(ctx, store, &c);
	set_active_memcg(old);
	if (ret)
		goto free_store;
	id = c.store_id;
	scoped_guard(mutex, &ctx->mmap_lock) {
		ret = xa_insert(&ctx->opaque_stores, id, store, IO_OPAQUE_SETUP_GFP);
	}
	if (ret)
		goto free_store;
	c.store_id = id;
	c.result_offset = IORING_MAP_OFF_OPAQUE_RX | (id << IORING_OFF_OPAQUE_RX_SHIFT);
	c.ack_offset = IORING_MAP_OFF_OPAQUE_RX_ACK | (id << IORING_OFF_OPAQUE_RX_SHIFT);
	c.size = sizeof(c);
	store->rx->config = c;
	ret = copy_struct_to_user(arg, size, &c, sizeof(c), NULL);
	if (!ret) {
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
		store->rx->copy_diag.creator_tgid = task_tgid_nr(current);
		store->rx->copy_diag.registered = true;
#endif
		return 0;
	}
	scoped_guard(mutex, &ctx->mmap_lock)
		xa_erase(&ctx->opaque_stores, id);
free_store:
	io_opaque_rx_store_free(store);
	return ret;
}

static int io_opaque_rx_actor(read_descriptor_t *desc, struct sk_buff *skb,
			      unsigned int offset, size_t length);

static struct io_opaque_rx_stream *io_opaque_rx_stream(struct io_opaque_rx *d, u64 token)
{
	u32 index = lower_32_bits(token);
	struct io_opaque_rx_stream *s;

	if (index >= d->config.max_arms || !upper_32_bits(token))
		return NULL;
	s = &d->streams[array_index_nospec(index, d->config.max_arms)];
	return s->file && !s->closed && s->token == token ? s : NULL;
}

static void io_opaque_rx_receive_error(struct sock *sk, void *data, int error)
{
	struct io_opaque_rx_stream *s = data;

	/* Only this atomic mailbox is shared with the owner-local engine. */
	atomic_cmpxchg(&s->terminal_error, 0, error);
	wake_up_interruptible_poll(sk_sleep(sk), POLL_RX_OWNER);
}

__poll_t io_opaque_rx_poll_mask(struct io_kiocb *req)
{
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_rx_cmd *cmd;

	if (!op || !op->store->rx || op->op != IORING_OPAQUE_RECV_VECTOR)
		return 0;
	cmd = container_of(op, struct io_opaque_rx_cmd, op);
	return cmd->stream && atomic_read(&cmd->stream->terminal_error) ? EPOLLERR : 0;
}

int io_opaque_rx_attach_file(struct io_opaque_rx *d, struct file *file,
			     u64 *token, u32 *status_index)
{
	struct io_opaque_rx_stream *s = NULL;
	struct io_opaque_rx_ids *ids = d->ctx->opaque_rx_ids;
	struct socket *sock;
	u32 i;
	int ret;

	io_opaque_rx_owner(d);
	if (d->closing || d->error)
		return d->error ?: -ESHUTDOWN;
	for (i = 0; i < d->config.max_arms; i++)
		if (!d->streams[i].file && d->streams[i].token_generation < U32_MAX) {
			s = &d->streams[i];
			break;
		}
	if (!s)
		return -ENOSPC;
	sock = sock_from_file(file);
	if (!sock)
		return -EOPNOTSUPP;
	if (sock->type == SOCK_DGRAM && sock->sk->sk_family == AF_INET &&
	    sock->sk->sk_protocol == IPPROTO_UDP) {
		lock_sock(sock->sk);
		write_lock_bh(&sock->sk->sk_callback_lock);
		if (sock->sk->sk_rx_owner || sock->sk->sk_user_data ||
		    sock->sk->sk_prot != sock->sk->sk_prot_creator ||
		    udp_test_bit(ZCRX_MAPPED, sock->sk) ||
		    udp_sk(sock->sk)->encap_type) {
			ret = -EBUSY;
		} else {
			s->owner.actor = NULL;
			s->owner.data = s;
			s->owner.rcvlowat_one = false;
			s->owner.error = NULL;
			atomic_set(&s->terminal_error, 0);
			s->file = get_file(file);
			s->closed = false;
			s->datagram = true;
			s->eof = false;
			s->drained = false;
			s->error = 0;
			s->next = 0;
			s->frontier = 0;
			s->token_generation++;
			ids->epoch = max(ids->epoch, s->token_generation);
			s->token = (u64)s->token_generation << 32 | s->index;
			spin_lock(&udp_sk(sock->sk)->reader_queue.lock);
			WRITE_ONCE(sock->sk->sk_rx_owner, &s->owner);
			spin_unlock(&udp_sk(sock->sk)->reader_queue.lock);
			ret = 0;
		}
		write_unlock_bh(&sock->sk->sk_callback_lock);
		release_sock(sock->sk);
		if (!ret) {
			*token = s->token;
			*status_index = s->index;
			wake_up_interruptible_poll(sk_sleep(sock->sk), EPOLLIN);
		}
		return ret;
	}
	if (sock->type != SOCK_STREAM || sock->sk->sk_protocol != IPPROTO_TCP)
		return -EOPNOTSUPP;
	lock_sock(sock->sk);
	write_lock_bh(&sock->sk->sk_callback_lock);
	if (sock->sk->sk_rx_owner || sock->sk->sk_user_data ||
	    sock->sk->sk_prot != sock->sk->sk_prot_creator ||
	    tcp_sk(sock->sk)->repair || tcp_sk(sock->sk)->urg_data) {
		ret = -EBUSY;
	} else if (READ_ONCE(sock->sk->sk_rcvlowat) != 1) {
		ret = -EOPNOTSUPP;
	} else if (sock->sk->sk_state != TCP_ESTABLISHED &&
		   sock->sk->sk_state != TCP_CLOSE_WAIT) {
		ret = -ENOTCONN;
	} else {
		s->owner.actor = io_opaque_rx_actor;
		s->owner.data = s;
		s->owner.rcvlowat_one = true;
		s->owner.error = io_opaque_rx_receive_error;
		atomic_set(&s->terminal_error, 0);
		s->file = get_file(file);
		s->closed = false;
		s->datagram = false;
		s->eof = false;
		s->drained = false;
		s->error = 0;
		s->next = 0;
		s->frontier = 0;
		s->token_generation++;
		ids->epoch = max(ids->epoch, s->token_generation);
		s->token = (u64)s->token_generation << 32 | s->index;
		WRITE_ONCE(sock->sk->sk_rx_owner, &s->owner);
		ret = 0;
	}
	write_unlock_bh(&sock->sk->sk_callback_lock);
	release_sock(sock->sk);
	if (!ret) {
		*token = s->token;
		*status_index = s->index;
		/* Readers already asleep must recheck the newly published owner. */
		wake_up_interruptible_poll(sk_sleep(sock->sk), EPOLLIN);
	}
	return ret;
}

static int io_opaque_rx_attach(struct io_ring_ctx *ctx, void __user *arg, u32 size)
{
	struct io_uring_opaque_rx_stream c;
	struct io_opaque_store *store;
	struct file *file;
	int ret;

	lockdep_assert_held(&ctx->uring_lock);
	if (size < sizeof(c) || size > PAGE_SIZE)
		return -EINVAL;
	ret = copy_struct_from_user(&c, sizeof(c), arg, size);
	if (ret)
		return ret;
	if (c.size != size || c.op != IORING_OPAQUE_RX_STREAM_ATTACH || c.flags ||
	    c.__resv0 || c.__resv1 || c.stream_token || c.status_index ||
	    !mem_is_zero(c.__resv, sizeof(c.__resv)))
		return -EINVAL;
	store = xa_load(&ctx->opaque_stores, c.store_id);
	if (!store || !store->rx)
		return -ENXIO;
	file = fget(c.fd);
	if (!file)
		return -EBADF;
	ret = io_opaque_rx_attach_file(store->rx, file, &c.stream_token, &c.status_index);
	fput(file);
	if (ret)
		return ret;
	c.size = sizeof(c);
	ret = copy_struct_to_user(arg, size, &c, sizeof(c), NULL);
	if (ret)
		io_opaque_rx_close_stream(&store->rx->streams[c.status_index]);
	return ret;
}

static void io_opaque_rx_close_stream(struct io_opaque_rx_stream *s)
{
	struct io_opaque_rx *d = s->domain;
	struct socket *sock;

	io_opaque_rx_owner(d);
	if (s->file && !s->closed) {
		sock = sock_from_file(s->file);
		lock_sock(sock->sk);
		write_lock_bh(&sock->sk->sk_callback_lock);
		if (s->datagram)
			spin_lock(&udp_sk(sock->sk)->reader_queue.lock);
		if (sock->sk->sk_rx_owner == &s->owner)
			WRITE_ONCE(sock->sk->sk_rx_owner, NULL);
		if (s->datagram)
			spin_unlock(&udp_sk(sock->sk)->reader_queue.lock);
		write_unlock_bh(&sock->sk->sk_callback_lock);
		release_sock(sock->sk);
	}
	s->closed = true;
	if (s->arm) {
		io_opaque_rx_cancel(&s->arm->op);
	} else {
		d->close_discarded += s->next - s->frontier;
		s->frontier = s->next;
		io_opaque_rx_extents_put(d, &s->retained);
		if (s->file)
			fput(s->file);
		s->file = NULL;
	}
}

static struct sock *io_opaque_rx_cmd_sk(struct io_opaque_rx_cmd *cmd)
{
	struct socket *sock = cmd->op.req->file ? sock_from_file(cmd->op.req->file) : NULL;

	return sock ? sock->sk : NULL;
}

static struct io_opaque_rx_cmd *io_opaque_rx_tx_head_for(struct io_opaque_rx *d,
							 struct sock *sk)
{
	struct io_opaque_rx_cmd *head;

	list_for_each_entry(head, &d->tx_heads, tx_link)
		if (io_opaque_rx_cmd_sk(head) == sk)
			return head;
	return NULL;
}

static void io_opaque_rx_tx_wake(struct io_opaque_rx *d, struct sock *sk,
				 bool fail_followers)
{
	struct io_opaque_rx_cmd *w, *next;

	if (!sk)
		return;
	list_for_each_entry_safe(w, next, &d->tx_waiters, tx_link) {
		if (io_opaque_rx_cmd_sk(w) != sk)
			continue;
		list_del_init(&w->tx_link);
		list_del_init(&w->op.cancel);
		if (fail_followers) {
			w->op.canceled = true;
		} else {
			w->tx_head = true;
			list_add_tail(&w->tx_link, &d->tx_heads);
		}
		w->op.req->io_task_work.func = io_req_task_submit;
		io_opaque_rx_schedule(w->op.req);
		if (!fail_followers)
			break;
	}
}

static void io_opaque_rx_tx_release(struct io_opaque_rx *d,
				    struct io_opaque_rx_cmd *cmd,
				    bool fail_followers)
{
	io_opaque_rx_owner(d);
	if (!cmd->tx_head)
		return;
	cmd->tx_head = false;
	list_del_init(&cmd->tx_link);
	io_opaque_rx_tx_wake(d, io_opaque_rx_cmd_sk(cmd), fail_followers);
}

static void io_opaque_rx_tx_object_put(struct io_opaque_rx *d,
				       struct io_opaque_rx_cmd *cmd)
{
	if (!cmd->tx_object)
		return;
	io_opaque_rx_object_put_fast(d, cmd->tx_object);
	cmd->tx_object = NULL;
	d->freed_objects++;
	if (unlikely(d->parked_idle) && !d->closing && !d->error)
		io_opaque_rx_kick(d);
}

void io_opaque_rx_stop(struct io_opaque_store *store)
{
	struct io_opaque_rx *d = store->rx;
	struct io_opaque_rx_cmd *w, *next;
	u32 i;

	io_opaque_rx_owner(d);
	if (d->ctx && d->ctx->opaque_last_rx == store)
		d->ctx->opaque_last_rx = NULL;
	if (d->closing)
		return;
	d->closing = true;
	store->dead = 1;
	/* One close-epoch pin, not one atomic reference per object or command. */
	if (d->active_commands) {
		refcount_inc(&store->refs);
		d->draining_pin = true;
	}
	if (!d->ready)
		return;
	list_for_each_entry(w, &d->tx_heads, tx_link)
		w->op.canceled = true;
	list_for_each_entry_safe(w, next, &d->tx_waiters, tx_link) {
		list_del_init(&w->tx_link);
		list_del_init(&w->op.cancel);
		w->op.canceled = true;
		w->op.req->io_task_work.func = io_req_task_submit;
		io_opaque_rx_schedule(w->op.req);
	}
	for (i = 0; i < d->config.max_arms; i++)
		io_opaque_rx_close_stream(&d->streams[i]);
	for (i = 0; i < d->config.max_live; i++)
		if (d->objects[i].published)
			io_opaque_rx_object_put(d, &d->objects[i]);
}

void io_opaque_rx_destroy(struct io_opaque_store *store)
{
	struct io_opaque_rx *d = store->rx;
	u32 i;

	if (!d)
		return;
	io_opaque_rx_owner(d);
	WARN_ON_ONCE(d->active_commands || d->parked_idle || d->live ||
		     d->record_reservations || d->roots_reserved ||
		     d->extents_reserved);
	WARN_ON_ONCE(store->maio && d->ready && d->copy_free);
	io_opaque_rx_index_release(d);
	if (d->roots)
		for (i = 0; i < d->nr_roots; i++)
			WARN_ON_ONCE(d->roots[i].refs);
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	io_opaque_rx_copy_diag_finish(d);
#endif
	if (d->copy_pages)
		for (i = 0; i < d->copy_capacity; i++) {
			if (!d->copy_pages[i])
				continue;
			if (store->maio)
				io_zcrx_maio_page_put(store->maio, d->copy_pages[i]);
			else
				put_page(d->copy_pages[i]);
		}
	io_free_region(store->user, &d->results);
	io_free_region(store->user, &d->acknowledgments);
	kvfree(d->objects);
	kvfree(d->roots);
	kvfree(d->extents);
	kvfree(d->streams);
	kvfree(d->commands);
	kvfree(d->copy_pages);
	kvfree(d->copy_stack);
	kvfree(d->root_index);
	kvfree(d->shadow);
	kfree(d);
	store->rx = NULL;
}

static int io_opaque_rx_import(void *dest, size_t bytes, const void __user *arg)
{
	u32 size;
	int ret;

	if (get_user(size, (u32 __user *)arg))
		return -EFAULT;
	if (size < bytes || size > PAGE_SIZE)
		return -EINVAL;
	ret = copy_struct_from_user(dest, bytes, arg, size);
	if (!ret && *(u32 *)dest != size)
		ret = -EINVAL;
	return ret;
}

int io_opaque_rx_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe,
		      struct io_opaque_store *store)
{
	struct io_opaque_rx *d = store->rx;
	struct io_opaque_rx_cmd *cmd;
	u16 op = READ_ONCE(sqe->ioprio);
	struct list_head *free = op == IORING_OPAQUE_RECV_VECTOR ?
		&d->free_receivers : &d->free_commands;
	void __user *addr = u64_to_user_ptr(READ_ONCE(sqe->addr3));
	u64 end;
	int ret;

	if (d->ctx != req->ctx)
		return -EXDEV;
	io_opaque_rx_owner(d);
	if (d->closing || d->error)
		return d->error ?: -ESHUTDOWN;
	if (READ_ONCE(sqe->flags) || READ_ONCE(sqe->fd) != -1 ||
	    READ_ONCE(sqe->rw_flags) || READ_ONCE(sqe->buf_index) ||
	    READ_ONCE(sqe->__pad2[0]) ||
	    req->flags & (REQ_F_CQE_SKIP | REQ_F_FIXED_FILE | REQ_F_FORCE_ASYNC))
		return -EINVAL;
	if (READ_ONCE(sqe->addr3) > ULONG_MAX)
		return -EFAULT;
	switch (op) {
	case IORING_OPAQUE_RECV_VECTOR:
	case IORING_OPAQUE_FREE_VECTOR:
	case IORING_OPAQUE_FREE:
	case IORING_OPAQUE_READ_OBJECT:
	case IORING_OPAQUE_OBJECT_STAT:
	case IORING_OPAQUE_OBJECT_EXTENTS:
	case IORING_OPAQUE_STAT:
	case IORING_OPAQUE_STREAM_STAT:
	case IORING_OPAQUE_STREAM_CLOSE:
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (list_empty(free))
		return op == IORING_OPAQUE_RECV_VECTOR ? -EBUSY : -ENOMEM;
	cmd = list_first_entry(free, struct io_opaque_rx_cmd, free);
	list_del(&cmd->free);
	memset(cmd, 0, sizeof(*cmd));
	INIT_LIST_HEAD(&cmd->ready);
	INIT_LIST_HEAD(&cmd->tx_link);
	INIT_LIST_HEAD(&cmd->op.cancel);
	INIT_LIST_HEAD(&cmd->op.wait);
	cmd->op.req = req;
	cmd->op.store = store;
	cmd->op.op = op;
	cmd->op.handle = READ_ONCE(sqe->addr);
	cmd->op.offset = READ_ONCE(sqe->off);
	cmd->op.length = READ_ONCE(sqe->len);
	cmd->op.addr = addr;
	d->active_commands++;
	req->async_data = &cmd->op;
	req->flags |= REQ_F_ASYNC_DATA | REQ_F_NEED_CLEANUP;
	if (check_add_overflow(cmd->op.offset, (u64)cmd->op.length, &end))
		return -EOVERFLOW;
	if (op == IORING_OPAQUE_RECV_VECTOR) {
		io_opaque_recv_prep_creds(req);
		ret = io_opaque_rx_import(&cmd->config, sizeof(cmd->config), addr);
		if (ret)
			return ret;
		cmd->op.addr = NULL;
		if (cmd->config.flags || cmd->config.__resv0 ||
		    !mem_is_zero(cmd->config.__resv, sizeof(cmd->config.__resv)) ||
		    cmd->config.result_ring_id != d->config.store_id ||
		    !cmd->config.max_per_cqe || cmd->config.max_per_cqe > d->config.vector_max ||
		    !cmd->config.max_live || cmd->config.max_live > d->config.max_live ||
		    cmd->config.max_per_cqe > cmd->config.max_live || !cmd->op.length ||
		    cmd->op.length > d->config.max_object_size)
			return -EINVAL;
		return 0;
	}
	if (op == IORING_OPAQUE_FREE_VECTOR) {
		struct io_uring_opaque_free_vector c;

		if (cmd->op.handle || cmd->op.offset || !cmd->op.length ||
		    cmd->op.length > IORING_OPAQUE_RX_VEC_MAX)
			return -EINVAL;
		ret = io_opaque_rx_import(&c, sizeof(c), addr);
		if (ret)
			return ret;
		if (c.flags || !mem_is_zero(c.__resv, sizeof(c.__resv)))
			return -EINVAL;
		if (io_validate_user_buf_range(c.handles, cmd->op.length * sizeof(u64)))
			return -EFAULT;
		cmd->op.addr = NULL;
		return copy_from_user(cmd->handles, u64_to_user_ptr(c.handles),
				      cmd->op.length * sizeof(u64)) ? -EFAULT : 0;
	}
	if (op == IORING_OPAQUE_FREE || op == IORING_OPAQUE_STREAM_CLOSE) {
		if (cmd->op.offset || cmd->op.length || addr)
			return -EINVAL;
		cmd->handles[0] = cmd->op.handle;
		return 0;
	}
	if (op == IORING_OPAQUE_OBJECT_EXTENTS) {
		if (cmd->op.offset || (cmd->op.length && !addr))
			return -EINVAL;
		return store->maio ? 0 : -EOPNOTSUPP;
	}
	if (op == IORING_OPAQUE_READ_OBJECT) {
		if (!addr || !cmd->op.length || cmd->op.length > IO_OPAQUE_READ_MAX)
			return -EINVAL;
		return 0;
	}
	if (cmd->op.offset || !addr ||
	    (op == IORING_OPAQUE_STAT &&
	     (cmd->op.handle || cmd->op.length != sizeof(struct io_uring_opaque_rx_stat))) ||
	    (op == IORING_OPAQUE_OBJECT_STAT &&
	     cmd->op.length != sizeof(struct io_uring_opaque_object_stat)) ||
	    (op == IORING_OPAQUE_STREAM_STAT &&
	     cmd->op.length != sizeof(struct io_uring_opaque_stream_stat)))
		return -EINVAL;
	return 0;
}

int io_opaque_rx_send_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe,
			   struct io_opaque_store *store)
{
	struct io_opaque_rx *d = store->rx;
	struct io_opaque_send_inline *cmd;
	u16 send_flags = READ_ONCE(sqe->ioprio);
	u32 msg_flags = READ_ONCE(sqe->msg_flags);
	u64 addr3 = READ_ONCE(sqe->addr3);
	u64 handle = READ_ONCE(sqe->addr);
	u64 offset = READ_ONCE(sqe->off);
	u32 length = READ_ONCE(sqe->len);
	u64 end;

	if (d->ctx != req->ctx)
		return -EXDEV;
	io_opaque_rx_owner(d);
	if (d->closing || d->error)
		return d->error ?: -ESHUTDOWN;
	if (send_flags & ~(IORING_OPAQUE_SEND_LAST | IORING_OPAQUE_SEND_VECTOR |
			   IORING_OPAQUE_SEND_DATAGRAM))
		return -EINVAL;
	if (send_flags & IORING_OPAQUE_SEND_VECTOR)
		return -EOPNOTSUPP;
	if (unlikely(send_flags & IORING_OPAQUE_SEND_DATAGRAM)) {
		struct sockaddr_in dst = {};

		if (READ_ONCE(sqe->buf_index) || READ_ONCE(sqe->__pad2[0]) ||
		    (msg_flags & ~MSG_DONTWAIT) ||
		    (req->flags & (REQ_F_CQE_SKIP | REQ_F_FORCE_ASYNC)))
			return -EINVAL;
		if (!length || length > 65507)
			return -EINVAL;
		if (check_add_overflow(offset, (u64)length, &end))
			return -EOVERFLOW;
		if (addr3) {
			if (addr3 > ULONG_MAX)
				return -EFAULT;
			if (copy_from_user(&dst, u64_to_user_ptr(addr3),
					   sizeof(dst)))
				return -EFAULT;
			if (dst.sin_family != AF_INET || !dst.sin_port)
				return -EINVAL;
		}
		if (unlikely(list_empty(&d->free_commands)))
			return -ENOMEM;
		cmd = io_kiocb_to_cmd(req, struct io_opaque_send_inline);
		cmd->handle = handle;
		cmd->offset = offset;
		cmd->store_id = READ_ONCE(sqe->opaque_store_id);
		cmd->length = length;
		cmd->msg_flags = msg_flags;
		cmd->dst_addr = dst.sin_addr.s_addr;
		cmd->dst_port = dst.sin_port;
		cmd->send_flags = send_flags;
		cmd->rx_store = true;
		if (msg_flags & MSG_DONTWAIT)
			req->flags |= REQ_F_NOWAIT;
		return 0;
	}
	if (addr3)
		return -EOPNOTSUPP;
	if (READ_ONCE(sqe->buf_index) || READ_ONCE(sqe->__pad2[0]) ||
	    (msg_flags & ~(MSG_MORE | MSG_DONTWAIT)) ||
	    (req->flags & (REQ_F_CQE_SKIP | REQ_F_FORCE_ASYNC)))
		return -EINVAL;
	if (!length || length > INT_MAX)
		return -EINVAL;
	if (check_add_overflow(offset, (u64)length, &end))
		return -EOVERFLOW;
	if (unlikely(list_empty(&d->free_commands)))
		return -ENOMEM;
	cmd = io_kiocb_to_cmd(req, struct io_opaque_send_inline);
	cmd->handle = handle;
	cmd->offset = offset;
	cmd->store_id = READ_ONCE(sqe->opaque_store_id);
	cmd->length = length;
	cmd->msg_flags = msg_flags;
	cmd->dst_addr = 0;
	cmd->dst_port = 0;
	cmd->send_flags = send_flags;
	cmd->rx_store = true;
	if (msg_flags & MSG_DONTWAIT)
		req->flags |= REQ_F_NOWAIT;
	return 0;
}

static inline bool __io_opaque_rx_maio_page(struct page *page)
{
	page = compound_head(page);
	return page_pool_page_is_pp(page) &&
		io_zcrx_maio_pool_area_page(page);
}

static inline bool io_opaque_rx_maio_page(struct sk_buff *skb, struct page *page)
{
	if (!IS_ENABLED(CONFIG_PAGE_POOL) ||
	    !static_branch_unlikely(&page_pool_mem_providers) ||
	    !skb->pp_recycle)
		return false;
	return __io_opaque_rx_maio_page(page);
}

static bool io_opaque_rx_head_pool(struct sk_buff *skb, struct page *page)
{
	/* A page-backed recyclable head keeps its pool unit until skb data free. */
	return IS_ENABLED(CONFIG_PAGE_POOL) && skb->head_frag && skb->pp_recycle &&
		page_pool_page_is_pp(compound_head(page));
}

/*
 * Stage 1 accepts bounded skb layouts only. Preflight the whole tree before
 * consuming from it: a deep offset cannot repeatedly exhaust the activation
 * budget without reaching a byte. With <= 128 visits/tree, a fresh activation
 * can always afford both preflight and at least one page-bounded capture.
 */
static int io_opaque_rx_layout(struct io_opaque_rx *d, struct sk_buff *skb,
			       u32 depth, u32 *visits)
{
	struct sk_buff *part;

	if (depth > IO_OPAQUE_RX_DEPTH || ++*visits > IO_OPAQUE_RX_LAYOUT_VISITS)
		return -E2BIG;
	if (!skb_frags_readable(skb))
		return -EIO;
	*visits += skb_shinfo(skb)->nr_frags;
	if (*visits > IO_OPAQUE_RX_LAYOUT_VISITS)
		return -E2BIG;
	skb_walk_frags(skb, part) {
		int ret;

		if (++*visits > IO_OPAQUE_RX_LAYOUT_VISITS)
			return -E2BIG;
		ret = io_opaque_rx_layout(d, part, depth + 1, visits);
		if (ret)
			return ret;
	}
	return 0;
}

static int io_opaque_rx_prepare_skb(struct io_opaque_rx_cmd *cmd, struct sk_buff *skb)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	u32 visits = 0;
	int ret;

	if (d->visits > IO_OPAQUE_RX_VISITS - IO_OPAQUE_RX_LAYOUT_VISITS) {
		d->visits = IO_OPAQUE_RX_VISITS;
		return -EAGAIN;
	}
	ret = io_opaque_rx_layout(d, skb, 0, &visits);
	d->visits += visits;
	if (ret)
		return ret;
	if (visits > IO_OPAQUE_RX_VISITS - d->visits) {
		d->visits = IO_OPAQUE_RX_VISITS;
		return -EAGAIN;
	}
	return 0;
}

/* Capture page-bounded parts of a layout; @layout_checked skips redundant
 * skb preflight checks and consumes consecutive fragments in a single O(N) pass.
 */
static int io_opaque_rx_capture_skb(struct io_opaque_rx_cmd *cmd,
				    struct sk_buff *skb, u32 offset,
				    u32 length, bool shared,
				    bool layout_checked)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct sk_buff *part;
	u32 bytes, done = 0, i;

	if (++d->visits > IO_OPAQUE_RX_VISITS)
		return -EAGAIN;
	if (!layout_checked && !skb_frags_readable(skb))
		return -EIO;
	shared |= skb_shared(skb) || skb_cloned(skb) || skb_has_shared_frag(skb);
	bytes = skb_headlen(skb);
	if (offset < bytes) {
		void *source = skb->data + offset;
		struct page *page = virt_to_page(source);
		bool locked = skb_head_is_locked(skb);
		bool pool = io_opaque_rx_head_pool(skb, page);

		/* Residual MAIO pages left in a virtio RX ring after a prior MAIO
		 * user exited are copied into the named store rather than retained.
		 */
		if (!d->store->maio && pool && io_opaque_rx_maio_page(skb, page)) {
			pool = false;
			shared = true;
		}
		return io_opaque_rx_append_cause(cmd, page, offset_in_page(source),
					      min(length, bytes - offset), pool, locked || shared
					      RX_DIAG_ARGS(, locked ? IORING_OPAQUE_RX_COPY_LINEAR :
						shared ? IORING_OPAQUE_RX_COPY_SHARED :
						IORING_OPAQUE_RX_COPY_CAUSES));
	}
	offset -= bytes;
	for (i = 0; i < skb_shinfo(skb)->nr_frags && length; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
		struct page *cached_page = NULL;
		bool cached_pool = false, cached_copy = shared;
		u32 frag_off, take;

		if (++d->visits > IO_OPAQUE_RX_VISITS)
			return done ?: -EAGAIN;
		bytes = skb_frag_size(frag);
		if (offset >= bytes) {
			offset -= bytes;
			continue;
		}
		take = min(length, bytes - offset);
		frag_off = skb_frag_off(frag) + offset;
		offset = 0;
		while (take) {
			struct page *page = skb_frag_page(frag) + (frag_off >> PAGE_SHIFT);
			int ret;

			if (page != cached_page) {
				bool pool = IS_ENABLED(CONFIG_PAGE_POOL) && skb->pp_recycle &&
					    page_pool_page_is_pp(compound_head(page));

				if (unlikely(!d->store->maio && pool &&
					     io_opaque_rx_maio_page(skb, page))) {
					cached_pool = false;
					cached_copy = true;
				} else {
					cached_pool = pool;
					cached_copy = shared;
				}
				cached_page = page;
			}
			ret = io_opaque_rx_append(cmd, page, offset_in_page(frag_off),
						  take, cached_pool, cached_copy);
			if (ret < 0)
				return done ?: ret;
			done += ret;
			frag_off += ret;
			take -= ret;
			length -= ret;
			if (!layout_checked)
				return done;
			if (cmd->nr_ready >= cmd->config.max_per_cqe || !length)
				return done;
			if (take && ++d->visits > IO_OPAQUE_RX_VISITS)
				return done;
		}
	}
	if (done)
		return done;
	skb_walk_frags(skb, part) {
		if (++d->visits > IO_OPAQUE_RX_VISITS)
			return -EAGAIN;
		if (offset >= part->len) {
			offset -= part->len;
			continue;
		}
		return io_opaque_rx_capture_skb(cmd, part, offset,
						min(length, part->len - offset),
						shared, layout_checked);
	}
	return -EIO;
}

/* Capture one page-bounded part of a layout already admitted by preflight. */
static int __maybe_unused io_opaque_rx_capture(struct io_opaque_rx_cmd *cmd,
					       struct sk_buff *skb,
					       u32 offset, u32 length,
					       bool shared)
{
	return io_opaque_rx_capture_skb(cmd, skb, offset, length, shared, false);
}

static int io_opaque_rx_actor(read_descriptor_t *desc, struct sk_buff *skb,
			      unsigned int offset, size_t length)
{
	struct io_opaque_rx_stream *s = desc->arg.data;
	struct io_opaque_rx_cmd *cmd = s->arm;
	struct io_opaque_rx *d = s->domain;
	u32 done = 0;
	int ret = 0;

	io_opaque_rx_owner(d);
	if (!cmd || cmd->terminal || d->closing)
		return 0;
	if (cmd->nr_ready == cmd->config.max_per_cqe ||
	    d->activation_bytes == IO_OPAQUE_RX_BATCH)
		return 0;
	ret = io_opaque_rx_prepare_skb(cmd, skb);
	if (ret) {
		desc->error = ret;
		return 0;
	}
	length = min_t(size_t, length, desc->count);
	while (done < length && cmd->nr_ready < cmd->config.max_per_cqe &&
	       d->activation_bytes < IO_OPAQUE_RX_BATCH) {
		u32 budget = min_t(u32, length - done,
				   IO_OPAQUE_RX_BATCH - d->activation_bytes);

		ret = io_opaque_rx_capture_skb(cmd, skb, offset + done,
					       budget, false, true);
		if (ret < 0) {
			desc->error = ret;
			break;
		}
		done += ret;
		d->activation_bytes += ret;
		desc->count -= ret;
	}
	/* Every page pin was taken synchronously; no unsettled skb references. */
	return done;
}

static int io_opaque_rx_retained(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_stream *s = cmd->stream;
	int ret;

	while (!list_empty(&s->retained) && cmd->nr_ready < cmd->config.max_per_cqe &&
	       d->activation_bytes < IO_OPAQUE_RX_BATCH && d->visits++ < IO_OPAQUE_RX_VISITS) {
		struct io_opaque_rx_extent *extent =
			list_first_entry(&s->retained, struct io_opaque_rx_extent, link);
		u32 bytes = min(extent->length, IO_OPAQUE_RX_BATCH - d->activation_bytes);

		if (extent->start != cmd->op.offset + cmd->op.progress)
			return -EIO;
		if (d->store->maio) {
			/* A copy root already owns its synthetic reference. Replaying
			 * it neither reclassifies a borrowed pp nor recopies the suffix.
			 */
			extent->root->writable = false;
			ret = io_opaque_rx_append_ref(cmd, extent->root->page, extent->offset,
						      bytes, extent->root->kind, false
				      RX_DIAG_ARGS(, IORING_OPAQUE_RX_COPY_CAUSES, false));
		} else {
			ret = io_opaque_rx_append_cause(cmd, extent->root->page,
							extent->offset, bytes,
							extent->root->kind == IO_OPAQUE_RX_POOL,
							extent->root->kind == IO_OPAQUE_RX_COPY
					 RX_DIAG_ARGS(, IORING_OPAQUE_RX_COPY_FRAGMENTATION));
		}
		if (ret < 0)
			return ret;
		extent->offset += ret;
		extent->start += ret;
		extent->length -= ret;
		d->activation_bytes += ret;
		if (!extent->length)
			io_opaque_rx_extent_put(d, extent);
	}
	return 0;
}

bool io_opaque_rx_post(struct io_kiocb *req, s32 res, u32 flags, u64 extra1, u64 extra2,
		       bool overflow)
{
	struct io_uring_cqe cqe[2] = {};
	u64 extra[2] = { extra1, extra2 };

	lockdep_assert_held(&req->ctx->uring_lock);
	cqe[0].res = res;
	cqe[0].flags = flags;
	memcpy(&cqe[1], extra, sizeof(extra));
	return overflow ? io_req_post_cqe32_overflow(req, cqe) : io_req_post_cqe32(req, cqe);
}

static u64 io_opaque_rx_locator(struct io_opaque_rx_cmd *cmd, u64 kind)
{
	return kind << IORING_OPAQUE_RX_CQE_KIND_SHIFT |
		(u64)cmd->stream->index << IORING_OPAQUE_RX_CQE_ARM_SHIFT |
		cmd->op.store->rx->config.store_id;
}

static void io_opaque_rx_cq_loss(struct io_opaque_rx *d)
{
	io_opaque_rx_owner(d);
	if (d->error != -EOVERFLOW)
		d->cq_failures++;
	d->error = -EOVERFLOW;
	/* Stop/revoke walks only private slot state, never user-mapped records. */
	io_opaque_rx_stop(d->store);
}

static bool io_opaque_rx_data_cqe(struct io_opaque_rx_cmd *cmd, int count)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	bool posted;

	if (!count)
		return true;
	WARN_ON_ONCE(d->mutating || d->posting);
	d->posting = true;
	posted = io_opaque_rx_post(cmd->op.req, count, IORING_CQE_F_MORE,
				   cmd->last_sequence,
				   io_opaque_rx_locator(cmd, IORING_OPAQUE_RX_CQE_DATA), true);
	d->posting = false;
	if (!posted)
		io_opaque_rx_cq_loss(d);
	return posted;
}

static void io_opaque_rx_final(struct io_opaque_rx_cmd *cmd, int result, bool transport)
{
	int count = io_opaque_rx_finish(cmd, result, transport);
	struct io_opaque_rx *d = cmd->op.store->rx;

	if (!io_opaque_rx_data_cqe(cmd, count)) {
		cmd->op.result = d->error;
		io_opaque_rx_status(cmd, cmd->op.result, true);
	}
	if (cmd->stream->arm == cmd)
		cmd->stream->arm = NULL;
	if (cmd->stream->closed) {
		d->close_discarded += cmd->stream->next - cmd->stream->frontier;
		cmd->stream->frontier = cmd->stream->next;
		io_opaque_rx_extents_put(d, &cmd->stream->retained);
		if (cmd->stream->file)
			fput(cmd->stream->file);
		cmd->stream->file = NULL;
	}
	cmd->poll_armed = false;
	list_del_init(&cmd->op.cancel);
	if (cmd->op.result < 0)
		req_set_fail(cmd->op.req);
	io_req_set_res32(cmd->op.req, cmd->op.result, 0, cmd->stream->status_version,
			 io_opaque_rx_locator(cmd, IORING_OPAQUE_RX_CQE_FINAL));
}

static int io_opaque_rx_capture_dgram_part(struct io_opaque_rx_cmd *cmd,
					   struct sk_buff *skb, bool shared,
					   u32 *rem)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct sk_buff *part;
	u32 headlen, off = 0, i;
	int ret;

	if (++d->visits > IO_OPAQUE_RX_VISITS)
		return -EAGAIN;
	shared |= skb_shared(skb) || skb_cloned(skb) || skb_has_shared_frag(skb);
	headlen = skb_headlen(skb);
	while (off < headlen && *rem) {
		void *source = skb->data + off;
		struct page *page = virt_to_page(source);
		bool locked = skb_head_is_locked(skb);
		bool pool = io_opaque_rx_head_pool(skb, page);
		bool copy = locked || shared;
		u32 take = min(headlen - off, *rem);

		if (!d->store->maio && pool && io_opaque_rx_maio_page(skb, page)) {
			pool = false;
			copy = true;
		}
		ret = io_opaque_rx_append_cause(cmd, page, offset_in_page(source),
						take, pool, copy
						RX_DIAG_ARGS(, locked ?
							IORING_OPAQUE_RX_COPY_LINEAR :
							copy ?
							IORING_OPAQUE_RX_COPY_SHARED :
							IORING_OPAQUE_RX_COPY_CAUSES));
		if (ret < 0)
			return ret;
		off += ret;
		*rem -= ret;
	}
	for (i = 0; i < skb_shinfo(skb)->nr_frags && *rem; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
		struct page *cached_page = NULL;
		bool cached_pool = false, cached_copy = shared;
		u32 frag_off = skb_frag_off(frag);
		u32 take = min(skb_frag_size(frag), *rem);

		if (++d->visits > IO_OPAQUE_RX_VISITS)
			return -EAGAIN;
		while (take) {
			struct page *page = skb_frag_page(frag) +
					    (frag_off >> PAGE_SHIFT);

			if (page != cached_page) {
				bool pool = IS_ENABLED(CONFIG_PAGE_POOL) &&
					    skb->pp_recycle &&
					    page_pool_page_is_pp(compound_head(page));

				if (unlikely(!d->store->maio && pool &&
					     io_opaque_rx_maio_page(skb, page))) {
					cached_pool = false;
					cached_copy = true;
				} else {
					cached_pool = pool;
					cached_copy = shared;
				}
				cached_page = page;
			}
			ret = io_opaque_rx_append(cmd, page,
						  offset_in_page(frag_off),
						  take, cached_pool,
						  cached_copy);
			if (ret < 0)
				return ret;
			frag_off += ret;
			take -= ret;
			*rem -= ret;
		}
	}
	skb_walk_frags(skb, part) {
		if (!*rem)
			break;
		ret = io_opaque_rx_capture_dgram_part(cmd, part, shared, rem);
		if (ret < 0)
			return ret;
	}
	return 0;
}

static void io_opaque_rx_dgram_drop(struct sock *sk, struct sk_buff *skb,
				    enum skb_drop_reason reason)
{
	struct sk_buff_head *queue = &udp_sk(sk)->reader_queue;

	spin_lock_bh(&queue->lock);
	udp_skb_destructor(sk, skb);
	spin_unlock_bh(&queue->lock);
	if (reason == SKB_DROP_REASON_UDP_CSUM)
		UDP_INC_STATS(sock_net(sk), UDP_MIB_CSUMERRORS);
	UDP_INC_STATS(sock_net(sk), UDP_MIB_INERRORS);
	udp_drops_inc(sk);
	kfree_skb_reason(skb, reason);
}

static bool io_opaque_rx_dgram_can_resume(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	u32 max_live = min(d->config.max_live, cmd->config.max_live);

	if (io_opaque_rx_head(d))
		return false;
	if (!cmd->record_reserved &&
	    d->tail - d->head + d->record_reservations >= d->config.ring_entries)
		return false;
	if (d->live >= max_live)
		return false;
	return d->roots_free - d->roots_reserved >= 2 &&
	       d->extents_free - d->extents_reserved >= 3;
}

/*
 * Lockless batch UDP receive into the mmapped vector ring: dequeues up to
 * max_per_cqe datagrams from reader_queue without taking lock_sock(sk),
 * captures each skb zero-copy (named page_pool or mapped MAIO), and batches
 * rmem release and skb free outside locks.
 */
static noinline int __io_opaque_rx_run_dgram(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_stream *s = cmd->stream;
	struct socket *sock = s->file ? sock_from_file(s->file) : NULL;
	struct sock *sk = sock ? sock->sk : NULL;
	struct sk_buff_head *queue;
	struct sk_buff_head batch, done_skbs;
	struct sk_buff *skb;
	u32 max_live = min(d->config.max_live, cmd->config.max_live);
	u32 max_len = cmd->op.length;
	u32 max_dlen = min(max_len, 65507U);
	u32 want, pulled = 0, committed = 0, drops = 0;
	bool transport = false;
	int ret = 0, count;

	io_opaque_rx_owner(d);
	d->activations++;
	d->visits = 0;
	d->activation_bytes = 0;
	if (test_bit(IO_CHECK_CQ_DROPPED_BIT, &d->ctx->check_cq))
		io_opaque_rx_cq_loss(d);
	if (cmd->op.canceled || d->closing || d->error || s->closed) {
		ret = d->error ?: -ECANCELED;
		goto final;
	}
	if (!sk) {
		ret = -EOPNOTSUPP;
		goto final;
	}
	if (s->status_version > U64_MAX - 8 || cmd->episode == U64_MAX) {
		ret = -EOVERFLOW;
		goto final;
	}
	if (test_bit(IO_CHECK_CQ_OVERFLOW_BIT, &d->ctx->check_cq)) {
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_CQ, 1);
		goto parked;
	}
	ret = io_opaque_recv_authorize(cmd->op.req, s->file, IO_OPAQUE_RX_BATCH);
	if (ret)
		goto final;
	if (unlikely(READ_ONCE(sk->sk_prot) != sk->sk_prot_creator ||
		     READ_ONCE(udp_sk(sk)->encap_type))) {
		ret = -EOPNOTSUPP;
		goto final;
	}
	if (unlikely(d->live >= max_live)) {
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_LIVE_LIMIT, 1);
		goto parked;
	}
	queue = &udp_sk(sk)->reader_queue;
	if (skb_queue_empty_lockless(&sk->sk_receive_queue) &&
	    skb_queue_empty_lockless(queue) &&
	    !READ_ONCE(sk->sk_err) &&
	    !(READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN)) {
		if (unlikely(cmd->park)) {
			if (!io_opaque_rx_dgram_can_resume(cmd))
				goto parked;
			io_opaque_rx_resume(cmd);
		}
		return IOU_RETRY;
	}

	sock_rps_record_flow(sk);
	want = min(cmd->config.max_per_cqe - cmd->nr_ready, max_live - d->live);
	__skb_queue_head_init(&batch);
	__skb_queue_head_init(&done_skbs);

	spin_lock_bh(&queue->lock);
	if (unlikely(READ_ONCE(sk->sk_rx_owner) != &s->owner)) {
		spin_unlock_bh(&queue->lock);
		ret = -EOPNOTSUPP;
		goto final;
	}
	if (skb_queue_len(queue) < want &&
	    !skb_queue_empty_lockless(&sk->sk_receive_queue)) {
		spin_lock(&sk->sk_receive_queue.lock);
		skb_queue_splice_tail_init(&sk->sk_receive_queue, queue);
		spin_unlock(&sk->sk_receive_queue.lock);
	}
	while (pulled < want && (skb = __skb_dequeue(queue)) != NULL) {
		__skb_queue_tail(&batch, skb);
		pulled++;
	}
	spin_unlock_bh(&queue->lock);

	while ((skb = __skb_dequeue(&batch)) != NULL) {
		u32 dlen, rem;
		u64 saved_progress, saved_next;

		if (unlikely(skb_is_gso(skb) &&
			     !(skb_shinfo(skb)->gso_type & SKB_GSO_UDP_L4))) {
			io_opaque_rx_dgram_drop(sk, skb,
						SKB_DROP_REASON_SKB_BAD_GSO);
			if (++drops == 32)
				break;
			continue;
		}
		if (unlikely(!skb_frags_readable(skb))) {
			io_opaque_rx_dgram_drop(sk, skb,
						SKB_DROP_REASON_SKB_UCOPY_FAULT);
			if (++drops == 32)
				break;
			continue;
		}
		if (unlikely(udp_lib_checksum_complete(skb))) {
			io_opaque_rx_dgram_drop(sk, skb,
						SKB_DROP_REASON_UDP_CSUM);
			if (++drops == 32)
				break;
			continue;
		}
		dlen = udp_skb_len(skb);
		if (unlikely(!dlen || dlen > max_dlen)) {
			io_opaque_rx_dgram_drop(sk, skb,
						SKB_DROP_REASON_PKT_TOO_BIG);
			if (++drops == 32)
				break;
			continue;
		}
		ret = io_opaque_rx_prepare_skb(cmd, skb);
		if (unlikely(ret)) {
			if (ret == -EAGAIN) {
				__skb_queue_head(&batch, skb);
				break;
			}
			io_opaque_rx_dgram_drop(sk, skb,
						SKB_DROP_REASON_NOT_SPECIFIED);
			ret = 0;
			if (++drops == 32)
				break;
			continue;
		}
		cmd->op.length = dlen;
		ret = io_opaque_rx_begin(cmd);
		if (unlikely(ret)) {
			if (ret == -ENOBUFS) {
				io_opaque_rx_park(cmd,
						  IORING_OPAQUE_RX_MAIO_SLOTS,
						  (u64)io_opaque_rx_root_budget(dlen) *
						  PAGE_SIZE);
				ret = -EAGAIN;
			}
			cmd->op.length = max_len;
			__skb_queue_head(&batch, skb);
			break;
		}
		saved_progress = cmd->op.progress;
		saved_next = s->next;
		rem = dlen;
		ret = io_opaque_rx_capture_dgram_part(cmd, skb, false, &rem);
		cmd->op.length = max_len;
		if (unlikely(ret < 0 || cmd->builder || rem)) {
			if (cmd->builder) {
				io_opaque_rx_seal(d, cmd->builder);
				io_opaque_rx_unreserve(cmd);
				io_opaque_rx_object_put(d, cmd->builder);
				cmd->builder = NULL;
			}
			cmd->op.progress = saved_progress;
			s->next = saved_next;
			if (!ret)
				ret = -EIO;
			__skb_queue_head(&batch, skb);
			break;
		}
		if (unlikely(skb_is_gso(skb) &&
			     (skb_shinfo(skb)->gso_type & SKB_GSO_UDP_L4))) {
			struct io_opaque_rx_object *obj =
				list_last_entry(&cmd->ready,
						struct io_opaque_rx_object,
						link);

			obj->gso_size = skb_shinfo(skb)->gso_size;
		}
		d->activation_bytes += dlen;
		__skb_queue_tail(&done_skbs, skb);
		committed++;
		if (d->activation_bytes >= IO_OPAQUE_RX_BATCH ||
		    cmd->nr_ready >= cmd->config.max_per_cqe)
			break;
	}

	spin_lock_bh(&queue->lock);
	if (!skb_queue_empty(&batch))
		skb_queue_splice_init(&batch, queue);
	if (committed)
		udp_rmem_release_batch(sk, &done_skbs);
	s->drained = skb_queue_empty(queue) &&
		     skb_queue_empty_lockless(&sk->sk_receive_queue);
	spin_unlock_bh(&queue->lock);

	while ((skb = __skb_dequeue(&done_skbs)) != NULL)
		skb_consume_udp(sk, skb, udp_skb_len(skb));
	if (committed)
		SNMP_ADD_STATS(sock_net(sk)->mib.udp_statistics,
			       UDP_MIB_INDATAGRAMS, committed);

	if (unlikely(READ_ONCE(sk->sk_err)))
		s->error = sock_error(sk);
	if (unlikely(atomic_read(&s->terminal_error)))
		s->error = atomic_read(&s->terminal_error);
	if (unlikely((READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) && s->drained))
		s->eof = true;
	if (unlikely(ret < 0 && ret != -EAGAIN))
		goto final;
	if (unlikely(s->eof || (s->error && s->drained))) {
		ret = s->error;
		transport = true;
		goto final;
	}
	count = io_opaque_rx_publish(cmd, 0, 0);
	if (unlikely(count < 0)) {
		ret = count;
		goto final;
	}
	if (unlikely(!io_opaque_rx_data_cqe(cmd, count))) {
		ret = d->error;
		goto final;
	}
	if (unlikely(test_bit(IO_CHECK_CQ_OVERFLOW_BIT, &d->ctx->check_cq)))
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_CQ, 1);
	if (unlikely(cmd->park)) {
		if (!pulled && io_opaque_rx_dgram_can_resume(cmd))
			io_opaque_rx_resume(cmd);
		else
			goto parked;
	}
	if (!s->drained || d->activation_bytes >= IO_OPAQUE_RX_BATCH ||
	    d->visits >= IO_OPAQUE_RX_VISITS || count == cmd->config.max_per_cqe)
		return IOU_REQUEUE;
	return IOU_RETRY;
parked:
	if (d->error) {
		ret = d->error;
		goto final;
	}
	io_opaque_rx_status(cmd, -ENOBUFS, false);
	if (cmd->episode != cmd->notified_episode &&
	    !test_bit(IO_CHECK_CQ_OVERFLOW_BIT, &d->ctx->check_cq)) {
		io_opaque_rx_post(cmd->op.req, -ENOBUFS, IORING_CQE_F_MORE,
				  s->status_version,
				  io_opaque_rx_locator(cmd, IORING_OPAQUE_RX_CQE_STATUS),
				  false);
		cmd->notified_episode = cmd->episode;
	}
	cmd->poll_armed = false;
	return IOU_POLL_PARK;
final:
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	io_opaque_rx_final(cmd, ret, transport);
	return IOU_COMPLETE;
}

/* One bounded collection pass, inline in the arm's core poll task_work. */
static int __io_opaque_rx_run(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_stream *s = cmd->stream;
	struct socket *sock;
	read_descriptor_t desc = { .arg.data = s, .count = IO_OPAQUE_RX_BATCH };
	bool transport = false;
	int ret = 0, count;

	if (unlikely(s->datagram))
		return __io_opaque_rx_run_dgram(cmd);
	sock = s->file ? sock_from_file(s->file) : NULL;

	io_opaque_rx_owner(d);
	d->activations++;
	d->visits = 0;
	d->activation_bytes = 0;
	if (test_bit(IO_CHECK_CQ_DROPPED_BIT, &d->ctx->check_cq))
		io_opaque_rx_cq_loss(d);
	if (cmd->op.canceled || d->closing || d->error || s->closed) {
		ret = d->error ?: -ECANCELED;
		goto final;
	}
	if (sock && READ_ONCE(sock->sk->sk_rcvlowat) != 1) {
		ret = -EOPNOTSUPP;
		goto final;
	}
	if (s->status_version > U64_MAX - 8 || cmd->episode == U64_MAX) {
		ret = -EOVERFLOW;
		goto final;
	}
	if (test_bit(IO_CHECK_CQ_OVERFLOW_BIT, &d->ctx->check_cq)) {
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_CQ, 1);
		goto parked;
	}
	/* Authorize this bounded pass before replay, capture or publication. */
	if (sock) {
		ret = io_opaque_recv_authorize(cmd->op.req, s->file, desc.count);
		if (ret)
			goto final;
	}
	ret = io_opaque_rx_retained(cmd);
	if (ret && ret != -EAGAIN)
		goto final;
	if (!ret && !s->eof && (!s->error || sock) &&
	    cmd->nr_ready < cmd->config.max_per_cqe &&
	    d->activation_bytes < IO_OPAQUE_RX_BATCH && d->visits < IO_OPAQUE_RX_VISITS) {
		ret = io_opaque_rx_begin(cmd);
		if (ret && ret != -EAGAIN)
			goto final;
		if (!ret && sock) {
			desc.count -= d->activation_bytes;
			lock_sock(sock->sk);
			if (tcp_sk(sock->sk)->urg_data) {
				ret = -EOPNOTSUPP;
			} else {
				ret = tcp_read_sock(sock->sk, &desc, io_opaque_rx_actor);
				if (desc.error)
					ret = desc.error;
			}
			if (sock->sk->sk_err)
				s->error = sock_error(sock->sk);
			if (atomic_read(&s->terminal_error))
				s->error = atomic_read(&s->terminal_error);
			s->drained = skb_queue_empty(&sock->sk->sk_receive_queue);
			if (sock->sk->sk_shutdown & RCV_SHUTDOWN && s->drained)
				s->eof = true;
			release_sock(sock->sk);
			if (ret < 0 && ret != -EAGAIN) {
				if (!desc.error && s->error) {
					ret = s->error;
					transport = true;
				}
				goto final;
			}
		}
	}
	if (s->eof || (s->error && (!sock || s->drained))) {
		/* Retained bytes can remain at EOF from a cancelled predecessor. */
		if (list_empty(&s->retained)) {
			if (cmd->builder && !cmd->record_reserved) {
				ret = io_opaque_rx_begin(cmd);
				if (ret == -EAGAIN)
					goto parked;
				if (ret)
					goto final;
			}
			ret = s->error;
			transport = true;
			goto final;
		}
	}
	count = io_opaque_rx_publish(cmd, 0, 0);
	if (count < 0) {
		ret = count;
		goto final;
	}
	if (!io_opaque_rx_data_cqe(cmd, count)) {
		ret = d->error;
		goto final;
	}
	if (test_bit(IO_CHECK_CQ_OVERFLOW_BIT, &d->ctx->check_cq))
		io_opaque_rx_park(cmd, IORING_OPAQUE_RX_CQ, 1);
	if (cmd->park)
		goto parked;
	if (d->activation_bytes == IO_OPAQUE_RX_BATCH || d->visits >= IO_OPAQUE_RX_VISITS ||
	    count == cmd->config.max_per_cqe)
		return IOU_REQUEUE;
	/* Idle never makes a short object. The partial builder remains private. */
	return IOU_RETRY;
parked:
	if (d->error) {
		ret = d->error;
		goto final;
	}
	/* Publication changed the committed cursor; refresh the coherent snapshot. */
	io_opaque_rx_status(cmd, -ENOBUFS, false);
	if (cmd->episode != cmd->notified_episode &&
	    !test_bit(IO_CHECK_CQ_OVERFLOW_BIT, &d->ctx->check_cq)) {
		/* Optional notification: a full CQ leaves the durable status intact. */
		io_opaque_rx_post(cmd->op.req, -ENOBUFS, IORING_CQE_F_MORE,
				  s->status_version,
				  io_opaque_rx_locator(cmd, IORING_OPAQUE_RX_CQE_STATUS), false);
		cmd->notified_episode = cmd->episode;
	}
	cmd->poll_armed = false;
	return IOU_POLL_PARK;
final:
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	io_opaque_rx_final(cmd, ret, transport);
	return IOU_COMPLETE;
}

int io_opaque_rx_run(struct io_opaque_rx_cmd *cmd)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	int ret;

	io_opaque_rx_owner(d);
	WARN_ON_ONCE(d->executing);
	d->executing = cmd;
	ret = __io_opaque_rx_run(cmd);
	d->executing = NULL;
	return ret;
}

static int io_opaque_rx_copy(struct io_opaque_rx_cmd *cmd,
			     struct io_opaque_rx_object *object)
{
	struct io_opaque_rx_extent *extent;
	u64 position = 0, off = cmd->op.offset;
	u32 done = 0;

	if (off > object->length || cmd->op.length > object->length - off)
		return -ERANGE;
	list_for_each_entry(extent, &object->extents, link) {
		u32 start, bytes;
		void *ptr;

		if (off >= position + extent->length) {
			position += extent->length;
			continue;
		}
		start = off - position;
		bytes = min(cmd->op.length - done, extent->length - start);
		ptr = kmap_local_page(extent->root->page);
		if (copy_to_user(cmd->op.addr + done, ptr + extent->offset + start, bytes)) {
			kunmap_local(ptr);
			return -EFAULT;
		}
		kunmap_local(ptr);
		done += bytes;
		off += bytes;
		position += extent->length;
		if (done == cmd->op.length)
			return done;
	}
	return -EIO;
}

/* Validate the entire private vector before the first user write. Mapped RX
 * never reports UNMAPPED: a nonmember is an invariant failure, not fallback.
 */
static int io_opaque_rx_extents(struct io_opaque_rx_cmd *cmd,
				struct io_opaque_rx_object *object, u64 *needed)
{
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_extent *extent;
	u64 total = 0, off, done = 0;
	u32 nr = 0;

	if (!d->store->maio)
		return -EOPNOTSUPP;
	if (!object->nr || object->nr > io_opaque_rx_root_budget(d->config.max_object_size) + 1)
		return -EIO;
	list_for_each_entry(extent, &object->extents, link) {
		if (nr++ == object->nr || !extent->length || extent->offset >= PAGE_SIZE ||
		    extent->length > PAGE_SIZE - extent->offset ||
		    !extent->root || !extent->root->refs ||
		    extent->root->kind < IO_OPAQUE_RX_MAIO_PAGE ||
		    extent->root->kind > IO_OPAQUE_RX_MAIO_COPY ||
		    !io_zcrx_maio_page_off(d->store->maio, extent->root->page, &off))
			return -EIO;
		total += extent->length;
	}
	if (nr != object->nr || total != object->length)
		return -EIO;
	*needed = (u64)nr * sizeof(struct io_uring_opaque_extent);
	if (cmd->op.length < *needed)
		return -EOVERFLOW;
	list_for_each_entry(extent, &object->extents, link) {
		struct io_uring_opaque_extent pair = { .len = extent->length };

		if (!io_zcrx_maio_page_off(d->store->maio, extent->root->page, &off))
			return -EIO;
		pair.area_off = off + extent->offset;
		if (copy_to_user(cmd->op.addr + done, &pair, sizeof(pair)))
			return -EFAULT;
		done += sizeof(pair);
	}
	return done;
}

static int io_opaque_rx_arm_poll(struct io_opaque_rx_cmd *cmd)
{
	int ret;

	cmd->poll_armed = true;
	ret = io_arm_apoll(cmd->op.req, 0,
			   EPOLLIN | EPOLLRDNORM | EPOLLPRI | EPOLLERR | EPOLLHUP);
	if (ret == IO_APOLL_OK)
		return 0;
	cmd->poll_armed = false;
	if (ret == IO_APOLL_READY) {
		io_opaque_rx_queue(cmd);
		return 0;
	}
	io_opaque_rx_final(cmd, -ENOMEM, false);
	return -ENOMEM;
}

/* Object extents are builder-bounded; count a shared local root only once. */
static u64 io_opaque_rx_object_backing(struct io_opaque_rx_object *object)
{
	struct io_opaque_rx_extent *extent, *prior;
	u64 bytes = 0;

	list_for_each_entry(extent, &object->extents, link) {
		bool seen = false;

		list_for_each_entry(prior, &object->extents, link) {
			if (prior == extent)
				break;
			if (prior->root == extent->root) {
				seen = true;
				break;
			}
		}
		if (!seen)
			bytes += PAGE_SIZE;
	}
	return bytes;
}

int io_opaque_rx_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_rx_cmd *cmd = req->async_data;
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct io_opaque_rx_object *object;
	struct io_opaque_rx_stream *s;
	u64 needed = 0;
	u32 bad = 0;
	int ret;

	/* Never acquire owner state through io-wq or a foreign unlocked issue. */
	if (issue_flags & (IO_URING_F_IOWQ | IO_URING_F_UNLOCKED))
		return -EOPNOTSUPP;
	if (d->ctx != req->ctx)
		return -EXDEV;
	io_opaque_rx_owner(d);
	if (test_bit(IO_CHECK_CQ_DROPPED_BIT, &d->ctx->check_cq))
		io_opaque_rx_cq_loss(d);
	if ((d->closing || d->error) &&
	    !(cmd->op.op == IORING_OPAQUE_RECV_VECTOR && cmd->stream &&
	      cmd->stream->arm == cmd)) {
		ret = d->error ?: -ESHUTDOWN;
		goto complete;
	}
	if (cmd->op.op == IORING_OPAQUE_RECV_VECTOR) {
		/* A normal core reissue has already removed its one-shot poll. */
		if (!(issue_flags & IO_URING_F_MULTISHOT))
			cmd->poll_armed = false;
		if (!cmd->stream) {
			s = io_opaque_rx_stream(d, cmd->op.handle);
			if (!s) {
				ret = -ESTALE;
				goto complete;
			}
			cmd->stream = s;
			ret = io_opaque_rx_admit(cmd);
			if (ret)
				goto complete;
			req->file = get_file(s->file);
			req->flags |= REQ_F_APOLL_MULTISHOT;
			list_add_tail(&cmd->op.cancel, &req->ctx->opaque_waits);
		}
		ret = io_opaque_rx_run(cmd);
		if (ret == IOU_COMPLETE || issue_flags & IO_URING_F_MULTISHOT)
			return ret;
		if (ret == IOU_RETRY) {
			if (io_opaque_rx_arm_poll(cmd))
				return IOU_COMPLETE;
		} else if (ret == IOU_REQUEUE) {
			io_opaque_rx_queue(cmd);
		}
		return IOU_ISSUE_SKIP_COMPLETE;
	}
	switch (cmd->op.op) {
	case IORING_OPAQUE_FREE:
	case IORING_OPAQUE_FREE_VECTOR: {
		u32 count = cmd->op.op == IORING_OPAQUE_FREE ? 1 : cmd->op.length;

		ret = io_opaque_rx_free(d, cmd->handles, count, &bad);
		if (ret >= 0) {
			io_opaque_rx_kick(d);
			if (cmd->op.op == IORING_OPAQUE_FREE)
				ret = 0;
		}
		break;
	}
	case IORING_OPAQUE_READ_OBJECT:
		object = io_opaque_rx_lookup(d, cmd->op.handle);
		ret = object ? io_opaque_rx_copy(cmd, object) : -ESTALE;
		break;
	case IORING_OPAQUE_OBJECT_EXTENTS:
		object = io_opaque_rx_lookup(d, cmd->op.handle);
		ret = object ? io_opaque_rx_extents(cmd, object, &needed) : -ESTALE;
		break;
	case IORING_OPAQUE_OBJECT_STAT:
		object = io_opaque_rx_lookup(d, cmd->op.handle);
		if (object) {
			struct io_uring_opaque_object_stat stat = {
				.size = sizeof(stat), .length = object->length,
				.extents = object->nr,
				.flags = d->store->maio ? IORING_OPAQUE_OBJECT_F_MAPPED : 0,
				.backing_bytes = io_opaque_rx_object_backing(object),
			};

			ret = copy_struct_to_user(cmd->op.addr, cmd->op.length,
						  &stat, sizeof(stat), NULL);
		} else {
			ret = -ESTALE;
		}
		break;
	case IORING_OPAQUE_STAT: {
		struct io_uring_opaque_rx_stat stat = {
			.base = {
				.size = sizeof(stat), .hard_limit = d->config.hard_limit,
				.backing_bytes = (u64)(d->nr_roots - d->roots_free) * PAGE_SIZE,
				.copied_bytes = d->copied_bytes, .objects = d->live,
				.extents = d->nr_extents - d->extents_free,
			},
			.park_flags = d->park_count_overflow ? IORING_OPAQUE_RX_PARK_OVERFLOW : 0,
			.park_reason_mask = d->park_reason_mask,
		};
		u32 i;

		for (i = 0; i < d->config.max_arms; i++)
			stat.base.streams += !!d->streams[i].file;
		memcpy(stat.park_count, d->park_count, sizeof(stat.park_count));
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
		stat.diag_flags = IORING_OPAQUE_RX_DIAG_ENABLED;
		stat.instance_generation = io_zcrx_diag_generation(d->store->maio);
		stat.fallback_source_bytes = d->fallback_source_bytes;
		stat.peak_roots = d->peak_roots;
		stat.live_roots = d->nr_roots - d->roots_free;
		stat.copy_reserve = d->store->maio ? d->copy_free : 0;
		stat.metadata_reserve = d->roots_reserved;
		memcpy(stat.copy_cause_bytes, d->copy_cause_bytes, sizeof(d->copy_cause_bytes));
		memcpy(stat.root_gets, d->root_gets, sizeof(d->root_gets));
		memcpy(stat.root_puts, d->root_puts, sizeof(d->root_puts));
		memcpy(stat.root_reuses, d->root_reuses, sizeof(d->root_reuses));
		memcpy(stat.root_local_puts, d->root_local_puts, sizeof(d->root_local_puts));
#endif
		ret = copy_struct_to_user(cmd->op.addr, cmd->op.length, &stat, sizeof(stat), NULL);
		break;
	}
	case IORING_OPAQUE_STREAM_STAT:
	case IORING_OPAQUE_STREAM_CLOSE:
		s = io_opaque_rx_stream(d, cmd->op.handle);
		if (!s) {
			ret = -ESTALE;
		} else if (cmd->op.op == IORING_OPAQUE_STREAM_CLOSE) {
			io_opaque_rx_close_stream(s);
			ret = 0;
		} else {
			struct io_uring_opaque_stream_stat stat = {
				.size = sizeof(stat), .rx_next = s->next,
				.undecided_bytes = s->next - s->frontier,
				.error = s->error, .flags = s->eof ? IORING_OPAQUE_STREAM_F_EOF : 0,
			};

			ret = copy_struct_to_user(cmd->op.addr, cmd->op.length,
						  &stat, sizeof(stat), NULL);
		}
		break;
	default:
		ret = -EOPNOTSUPP;
	}
complete:
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	if (ret < 0)
		req_set_fail(req);
	if (cmd->op.op == IORING_OPAQUE_FREE_VECTOR && ret < 0)
		needed = bad;
	else if (cmd->op.op != IORING_OPAQUE_OBJECT_EXTENTS || ret != -EOVERFLOW)
		needed = 0;
	io_req_set_res32(req, ret, 0, needed, 0);
	return IOU_COMPLETE;
}

static void io_opaque_rx_mark_stolen(struct io_opaque_rx *d,
				     struct io_opaque_rx_object *object,
				     u64 start_off, u32 steal_out)
{
	struct io_opaque_rx_extent *extent;
	u64 position = 0, off = start_off;
	u32 idx = 0;

	list_for_each_entry(extent, &object->extents, link) {
		if (off >= position + extent->length) {
			position += extent->length;
			continue;
		}
		if (steal_out & BIT(idx)) {
			struct io_opaque_rx_root *r = extent->root;

			if (d->last_root == r)
				d->last_root = NULL;
			if (r->kind >= IO_OPAQUE_RX_MAIO_PAGE) {
				size_t slot = (size_t)r->copy_index *
					      IO_OPAQUE_RX_MAIO_REFS +
					      r->kind - IO_OPAQUE_RX_MAIO_PAGE;

				if (d->root_index[slot] == r)
					d->root_index[slot] = NULL;
			}
			r->ref_stolen = true;
			steal_out &= ~BIT(idx);
			if (!steal_out)
				break;
		}
		idx++;
		off = position + extent->length;
		position += extent->length;
	}
}

static noinline struct io_opaque_rx_cmd *
io_opaque_rx_send_promote(struct io_kiocb *req, struct io_opaque_store *store,
			  const struct io_opaque_send_inline *cmd)
{
	struct io_opaque_rx *d = store->rx;
	struct io_opaque_rx_cmd *rcmd;

	if (unlikely(list_empty(&d->free_commands)))
		return ERR_PTR(-ENOMEM);
	rcmd = list_first_entry(&d->free_commands, struct io_opaque_rx_cmd, free);
	list_del(&rcmd->free);
	INIT_LIST_HEAD(&rcmd->ready);
	INIT_LIST_HEAD(&rcmd->tx_link);
	INIT_LIST_HEAD(&rcmd->op.cancel);
	INIT_LIST_HEAD(&rcmd->op.wait);
	rcmd->op.req = req;
	rcmd->op.store = store;
	rcmd->op.op = U16_MAX;
	rcmd->op.send_flags = cmd->send_flags;
	rcmd->op.msg_flags = cmd->msg_flags;
	rcmd->op.handle = cmd->handle;
	rcmd->op.offset = cmd->offset;
	rcmd->op.length = cmd->length;
	rcmd->op.total_length = cmd->length;
	rcmd->op.destination = (struct sockaddr_in) {
		.sin_family = AF_INET,
		.sin_addr.s_addr = cmd->dst_addr,
		.sin_port = cmd->dst_port,
	};
	rcmd->op.progress = 0;
	rcmd->op.canceled = false;
	rcmd->op.consumed = false;
	rcmd->stream = NULL;
	rcmd->builder = NULL;
	rcmd->tx_object = NULL;
	rcmd->tx_head = false;
	rcmd->queued = false;
	rcmd->poll_armed = false;
	rcmd->terminal = false;
	rcmd->park = IORING_OPAQUE_RX_NOT_PARKED;
	d->active_commands++;
	req->async_data = &rcmd->op;
	req->flags |= REQ_F_ASYNC_DATA | REQ_F_NEED_CLEANUP;
	return rcmd;
}

static inline int io_opaque_rx_send_inline_done(struct io_kiocb *req,
						struct io_opaque_store *store,
						const struct io_opaque_send_inline *cmd,
						struct io_opaque_rx_object *object,
						unsigned int issue_flags,
						int ret, bool consumed)
{
	struct io_opaque_rx *d = store->rx;
	bool steal_last = !!(cmd->send_flags & IORING_OPAQUE_SEND_LAST);

	if (likely(ret == cmd->length)) {
		if (steal_last || consumed) {
			object->published = false;
			io_opaque_rx_object_put_fast(d, object);
			d->freed_objects++;
			consumed = true;
			if (unlikely(d->parked_idle) && !d->closing && !d->error)
				io_opaque_rx_kick(d);
		}
		if (unlikely(d->error && !d->closing))
			io_opaque_rx_stop(d->store);
		io_req_set_res32(req, ret,
				 consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0,
				 0, 0);
		return IOU_COMPLETE;
	}
	if (((ret > 0 && ret < cmd->length) ||
	     (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK))) &&
	    !(req->flags & REQ_F_NOWAIT)) {
		struct io_opaque_rx_cmd *rcmd;

		rcmd = io_opaque_rx_send_promote(req, store, cmd);
		if (!IS_ERR(rcmd)) {
			if (steal_last || consumed) {
				object->published = false;
				rcmd->tx_object = object;
				rcmd->op.consumed = true;
			}
			if (ret > 0)
				rcmd->op.progress = ret;
			rcmd->tx_head = true;
			list_add_tail(&rcmd->tx_link, &d->tx_heads);
			return -EAGAIN;
		}
		if (ret < 0)
			ret = PTR_ERR(rcmd);
	}
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (consumed || (steal_last && ret > 0)) {
		object->published = false;
		io_opaque_rx_object_put_fast(d, object);
		d->freed_objects++;
		consumed = true;
		if (unlikely(d->parked_idle) && !d->closing && !d->error)
			io_opaque_rx_kick(d);
	}
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	req_set_fail(req);
	io_req_set_res32(req, ret, consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0,
			 0, 0);
	return IOU_COMPLETE;
}

static noinline int io_opaque_rx_send_bvec_inline(struct io_kiocb *req,
						  struct io_opaque_store *store,
						  const struct io_opaque_send_inline *cmd,
						  struct io_opaque_rx_object *object,
						  struct socket *sock,
						  struct sock *sk,
						  unsigned int issue_flags)
{
	struct io_opaque_rx *d = store->rx;
	struct bio_vec bv[IO_OPAQUE_RX_SEND_BVECS];
	struct io_opaque_rx_extent *extent;
	struct msghdr msg __uninitialized;
	u64 off = cmd->offset, position = 0;
	u32 remaining = cmd->length, done = 0, nr = 0;
	u32 steal_in = 0, steal_out = 0;
	u32 copy_max = READ_ONCE(io_opaque_send_copy_max);
	bool steal_last = !!(cmd->send_flags & IORING_OPAQUE_SEND_LAST);
	bool zero_copy = !(copy_max && remaining <= copy_max);
	bool maio_refs = zero_copy && d->store->maio &&
			 d->store->ubuf_pool && d->store->ubuf_pool->maio;
	bool pp_refs = zero_copy && IS_ENABLED(CONFIG_PAGE_POOL) &&
		       !d->store->maio && d->store->ubuf_pool;
	bool consumed = false;
	int ret;

	list_for_each_entry(extent, &object->extents, link) {
		u32 start, bytes;

		if (off >= position + extent->length) {
			position += extent->length;
			continue;
		}
		if (nr == ARRAY_SIZE(bv)) {
			ret = -EIO;
			goto done;
		}
		start = off - position;
		bytes = min(remaining - done, extent->length - start);
		if (extent->root->kind == IO_OPAQUE_RX_COPY)
			zero_copy = false;
		if (maio_refs &&
		    extent->root->kind != IO_OPAQUE_RX_MAIO_POOL &&
		    extent->root->kind != IO_OPAQUE_RX_MAIO_COPY)
			maio_refs = false;
		if (pp_refs && extent->root->kind != IO_OPAQUE_RX_POOL)
			pp_refs = false;
		if (steal_last && extent->root->refs == 1 &&
		    !extent->root->ref_stolen &&
		    start + bytes == extent->length &&
		    ((maio_refs && extent->root->kind == IO_OPAQUE_RX_MAIO_POOL) ||
		     (pp_refs && extent->root->kind == IO_OPAQUE_RX_POOL)))
			steal_in |= BIT(nr);
		bvec_set_page(&bv[nr++], extent->root->page, bytes,
			      extent->offset + start);
		done += bytes;
		off += bytes;
		position += extent->length;
		if (done == remaining)
			break;
	}
	if (done != remaining || !nr) {
		ret = -EIO;
		goto done;
	}
	if (!zero_copy || (!maio_refs && !pp_refs))
		steal_in = 0;

	msg.msg_name = NULL;
	msg.msg_namelen = 0;
	msg.msg_inq = 0;
	msg.msg_control = NULL;
	msg.msg_control_is_user = false;
	msg.msg_get_inq = false;
	msg.msg_controllen = 0;
	msg.msg_flags = MSG_NOSIGNAL | cmd->msg_flags |
			((issue_flags & IO_URING_F_NONBLOCK) ? MSG_DONTWAIT : 0);
	msg.msg_ubuf = NULL;
	msg.sg_from_iter = NULL;
	iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, bv, nr, remaining);

	if (io_opaque_send_direct(sk)) {
		ret = security_socket_sendmsg(sock, &msg, remaining);
		if (ret)
			goto done;
		sock_rps_record_flow(sk);
		lock_sock(sk);
		if (io_opaque_send_direct(sk)) {
			ret = io_opaque_tcp_send_bvec(d->store, sk, &msg,
						      zero_copy, maio_refs,
						      pp_refs, bv, nr,
						      steal_in, &steal_out);
			release_sock(sk);
			if (steal_out) {
				io_opaque_rx_mark_stolen(d, object, cmd->offset,
							 steal_out);
				object->published = false;
				consumed = true;
			}
			goto done;
		}
		release_sock(sk);
	}
	if (zero_copy)
		msg.msg_flags |= MSG_SPLICE_PAGES;
	ret = sock_sendmsg(sock, &msg);
done:
	return io_opaque_rx_send_inline_done(req, store, cmd, object,
					     issue_flags, ret, consumed);
}

static int io_opaque_rx_send_dgram_xmit(struct io_opaque_store *store,
					struct io_opaque_rx_object *object,
					struct socket *sock,
					struct sockaddr_in *dst,
					u64 start_off, u32 remaining,
					u32 msg_flags, bool steal_last,
					unsigned int issue_flags,
					bool *stolen_any, bool *copied)
{
	struct io_opaque_rx *d = store->rx;
	struct bio_vec bv[IO_OPAQUE_RX_SEND_BVECS];
	struct io_opaque_rx_extent *extent;
	struct msghdr msg = {};
	u64 off = start_off, position = 0;
	u32 done = 0, nr = 0, steal_in = 0, steal_out = 0;
	u32 copy_max = READ_ONCE(io_opaque_send_copy_max);
	bool zero_copy, maio_refs, pp_refs;
	int ret;

	*stolen_any = false;
	*copied = false;
	if (dst && dst->sin_port) {
		msg.msg_name = dst;
		msg.msg_namelen = sizeof(*dst);
	}
	msg.msg_flags = MSG_NOSIGNAL | msg_flags |
			((issue_flags & IO_URING_F_NONBLOCK) ? MSG_DONTWAIT : 0);

	if (copy_max && remaining <= copy_max && object->nr == 1) {
		extent = list_first_entry(&object->extents,
					  struct io_opaque_rx_extent, link);
		if (likely(!PageHighMem(extent->root->page))) {
			struct kvec kv = {
				.iov_base = page_address(extent->root->page) +
					    extent->offset + start_off,
				.iov_len = remaining,
			};

			iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &kv, 1,
				      remaining);
			ret = security_socket_sendmsg(sock, &msg, remaining);
			if (unlikely(ret))
				return ret;
			ret = udp_sendmsg_one_named(sock->sk, &msg, remaining,
						    copied);
			if (trace_sock_send_length_enabled())
				trace_sock_send_length(sock->sk, ret, 0);
			return ret;
		}
	}

	zero_copy = !(copy_max && remaining <= copy_max);
	maio_refs = zero_copy && d->store->maio && d->store->ubuf_pool &&
		    d->store->ubuf_pool->maio;
	pp_refs = zero_copy && IS_ENABLED(CONFIG_PAGE_POOL) &&
		  !d->store->maio && d->store->ubuf_pool;
	list_for_each_entry(extent, &object->extents, link) {
		u32 start, bytes;

		if (off >= position + extent->length) {
			position += extent->length;
			continue;
		}
		if (nr == ARRAY_SIZE(bv))
			return -EIO;
		start = off - position;
		bytes = min(remaining - done, extent->length - start);
		if (extent->root->kind == IO_OPAQUE_RX_COPY)
			zero_copy = false;
		if (maio_refs &&
		    extent->root->kind != IO_OPAQUE_RX_MAIO_POOL &&
		    extent->root->kind != IO_OPAQUE_RX_MAIO_COPY)
			maio_refs = false;
		if (pp_refs && extent->root->kind != IO_OPAQUE_RX_POOL)
			pp_refs = false;
		if (steal_last && extent->root->refs == 1 &&
		    !extent->root->ref_stolen &&
		    start + bytes == extent->length &&
		    ((maio_refs && extent->root->kind == IO_OPAQUE_RX_MAIO_POOL) ||
		     (pp_refs && extent->root->kind == IO_OPAQUE_RX_POOL)))
			steal_in |= BIT(nr);
		bvec_set_page(&bv[nr++], extent->root->page, bytes,
			      extent->offset + start);
		done += bytes;
		off += bytes;
		position += extent->length;
		if (done == remaining)
			break;
	}
	if (done != remaining || !nr)
		return -EIO;
	if (!zero_copy || (!maio_refs && !pp_refs))
		steal_in = 0;

	iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, bv, nr, remaining);
	ret = security_socket_sendmsg(sock, &msg, remaining);
	if (unlikely(ret))
		return ret;
	ret = io_opaque_udp_send_bvec(d->store, sock->sk, &msg, zero_copy,
				      maio_refs, pp_refs, bv, nr, steal_in,
				      &steal_out, copied);
	if (steal_out) {
		io_opaque_rx_mark_stolen(d, object, start_off, steal_out);
		*stolen_any = true;
	}
	return ret;
}

static noinline_for_stack int
io_opaque_rx_send_dgram_inline(struct io_kiocb *req,
			       struct io_opaque_store *store,
			       const struct io_opaque_send_inline *cmd,
			       struct socket *sock, unsigned int issue_flags)
{
	struct io_opaque_rx *d = store->rx;
	struct io_opaque_rx_object *object;
	struct sockaddr_in dst = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = cmd->dst_addr,
		.sin_port = cmd->dst_port,
	};
	bool steal_last = !!(cmd->send_flags & IORING_OPAQUE_SEND_LAST);
	bool stolen_any = false, copied = false, consumed = false;
	int ret;

	if (unlikely(!sock || sock->type != SOCK_DGRAM ||
		     sock->sk->sk_family != AF_INET ||
		     sock->sk->sk_protocol != IPPROTO_UDP ||
		     sock->sk->sk_prot != sock->sk->sk_prot_creator)) {
		ret = -EOPNOTSUPP;
		goto fail;
	}
	object = io_opaque_rx_lookup(d, cmd->handle);
	if (unlikely(!object)) {
		ret = -ESTALE;
		goto fail;
	}
	if (unlikely(cmd->offset > object->length ||
		     cmd->length > object->length - cmd->offset)) {
		ret = -ERANGE;
		goto fail;
	}
	ret = io_opaque_rx_send_dgram_xmit(store, object, sock, &dst,
					   cmd->offset, cmd->length,
					   cmd->msg_flags, steal_last,
					   issue_flags, &stolen_any, &copied);
	if (ret > 0 && copied)
		io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
	if (stolen_any) {
		object->published = false;
		consumed = true;
	}
	if (likely(ret == cmd->length)) {
		if (steal_last || consumed) {
			object->published = false;
			io_opaque_rx_object_put_fast(d, object);
			d->freed_objects++;
			consumed = true;
			if (unlikely(d->parked_idle) && !d->closing && !d->error)
				io_opaque_rx_kick(d);
		}
		if (unlikely(d->error && !d->closing))
			io_opaque_rx_stop(d->store);
		io_req_set_res32(req, ret,
				 consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0,
				 0, 0);
		return IOU_COMPLETE;
	}
	if (((ret > 0 && ret < cmd->length) ||
	     (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK))) &&
	    !(req->flags & REQ_F_NOWAIT)) {
		struct io_opaque_rx_cmd *rcmd;

		if (!steal_last && !consumed && ret == -EAGAIN)
			return -EAGAIN;
		rcmd = io_opaque_rx_send_promote(req, store, cmd);
		if (!IS_ERR(rcmd)) {
			if (steal_last || consumed) {
				object->published = false;
				rcmd->tx_object = object;
				rcmd->op.consumed = true;
			}
			if (ret > 0)
				rcmd->op.progress = ret;
			return -EAGAIN;
		}
		if (ret < 0)
			ret = PTR_ERR(rcmd);
	}
	if (ret == 0)
		ret = -EIO;
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (consumed || (steal_last && ret > 0)) {
		object->published = false;
		io_opaque_rx_object_put_fast(d, object);
		d->freed_objects++;
		consumed = true;
		if (unlikely(d->parked_idle) && !d->closing && !d->error)
			io_opaque_rx_kick(d);
	}
fail:
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	req_set_fail(req);
	io_req_set_res32(req, ret, consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0,
			 0, 0);
	return IOU_COMPLETE;
}

static noinline_for_stack int
io_opaque_rx_send_dgram(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_rx_cmd *cmd = req->async_data;
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct socket *sock = sock_from_file(req->file);
	struct io_opaque_rx_object *object;
	bool steal_last = !!(cmd->op.send_flags & IORING_OPAQUE_SEND_LAST);
	bool stolen_any = false, copied = false;
	u64 start_off;
	u32 remaining;
	int ret;

	if (unlikely(!sock || sock->type != SOCK_DGRAM ||
		     sock->sk->sk_family != AF_INET ||
		     sock->sk->sk_protocol != IPPROTO_UDP ||
		     sock->sk->sk_prot != sock->sk->sk_prot_creator)) {
		ret = -EOPNOTSUPP;
		goto finish;
	}
	object = cmd->tx_object ?: io_opaque_rx_lookup(d, cmd->op.handle);
	if (unlikely(!object)) {
		ret = -ESTALE;
		goto finish;
	}
	if (unlikely(cmd->op.offset > object->length ||
		     cmd->op.length > object->length - cmd->op.offset)) {
		ret = -ERANGE;
		goto finish;
	}
	start_off = cmd->op.offset + cmd->op.progress;
	remaining = cmd->op.total_length - cmd->op.progress;
	ret = io_opaque_rx_send_dgram_xmit(cmd->op.store, object, sock,
					   &cmd->op.destination, start_off,
					   remaining, cmd->op.msg_flags,
					   steal_last, issue_flags,
					   &stolen_any, &copied);
	if (ret > 0 && copied)
		io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
	if (stolen_any && !cmd->tx_object) {
		object->published = false;
		cmd->tx_object = object;
		cmd->op.consumed = true;
	}
	if (ret > 0) {
		if (steal_last && !cmd->tx_object) {
			object->published = false;
			cmd->tx_object = object;
			cmd->op.consumed = true;
		}
		cmd->op.progress += ret;
		if (cmd->op.progress < cmd->op.total_length &&
		    !(req->flags & REQ_F_NOWAIT))
			return -EAGAIN;
	} else if (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK) &&
		   !(req->flags & REQ_F_NOWAIT)) {
		if (steal_last && !cmd->tx_object) {
			object->published = false;
			cmd->tx_object = object;
			cmd->op.consumed = true;
		}
		return -EAGAIN;
	} else if (ret == 0) {
		ret = -EIO;
	}
finish:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (ret < 0 || (cmd->op.progress && cmd->op.progress < cmd->op.total_length))
		req_set_fail(req);
	if (cmd->op.progress)
		ret = cmd->op.progress;
	io_opaque_rx_tx_object_put(d, cmd);
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	io_req_set_res32(req, ret,
			 cmd->op.consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0,
			 0, 0);
	return IOU_COMPLETE;
}

int io_opaque_rx_send_inline_issue(struct io_kiocb *req,
				   struct io_opaque_store *store,
				   const struct io_opaque_send_inline *cmd,
				   unsigned int issue_flags)
{
	struct io_opaque_rx *d = store->rx;
	struct socket *sock = sock_from_file(req->file);
	struct io_opaque_rx_object *object;
	struct sock *sk;
	u32 copy_max = READ_ONCE(io_opaque_send_copy_max);
	int ret;

	if (unlikely(d->ctx != req->ctx))
		return -EXDEV;
	io_opaque_rx_owner(d);
	if (unlikely(test_bit(IO_CHECK_CQ_DROPPED_BIT, &d->ctx->check_cq)))
		io_opaque_rx_cq_loss(d);
	if (unlikely(d->closing || d->error)) {
		ret = d->error ?: -ESHUTDOWN;
		goto fail;
	}
	if (unlikely(cmd->send_flags & IORING_OPAQUE_SEND_DATAGRAM))
		return io_opaque_rx_send_dgram_inline(req, store, cmd, sock,
						      issue_flags);
	if (unlikely(!sock || sock->type != SOCK_STREAM ||
		     sock->sk->sk_protocol != IPPROTO_TCP)) {
		ret = -EOPNOTSUPP;
		goto fail;
	}
	sk = sock->sk;
	if (unlikely(!list_empty(&d->tx_heads) && io_opaque_rx_tx_head_for(d, sk))) {
		struct io_opaque_rx_cmd *rcmd;

		rcmd = io_opaque_rx_send_promote(req, store, cmd);
		if (IS_ERR(rcmd)) {
			ret = PTR_ERR(rcmd);
			goto fail;
		}
		list_add_tail(&rcmd->tx_link, &d->tx_waiters);
		list_add_tail(&rcmd->op.cancel, &req->ctx->opaque_waits);
		return IOU_ISSUE_SKIP_COMPLETE;
	}
	object = io_opaque_rx_lookup(d, cmd->handle);
	if (unlikely(!object)) {
		ret = -ESTALE;
		goto fail;
	}
	if (unlikely(cmd->offset > object->length ||
		     cmd->length > object->length - cmd->offset)) {
		ret = -ERANGE;
		goto fail;
	}
	if (copy_max && cmd->length <= copy_max && object->nr == 1 &&
	    io_opaque_send_direct(sk)) {
		struct io_opaque_rx_extent *extent;

		extent = list_first_entry(&object->extents,
					  struct io_opaque_rx_extent, link);
		if (likely(!PageHighMem(extent->root->page))) {
			struct msghdr msg __uninitialized;
			struct kvec kv;

			msg.msg_name = NULL;
			msg.msg_namelen = 0;
			msg.msg_inq = 0;
			msg.msg_control = NULL;
			msg.msg_control_is_user = false;
			msg.msg_get_inq = false;
			msg.msg_controllen = 0;
			msg.msg_flags = MSG_NOSIGNAL | cmd->msg_flags |
					((issue_flags & IO_URING_F_NONBLOCK) ?
					 MSG_DONTWAIT : 0);
			msg.msg_ubuf = NULL;
			msg.sg_from_iter = NULL;
			kv.iov_base = page_address(extent->root->page) +
				      extent->offset + cmd->offset;
			kv.iov_len = cmd->length;
			iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &kv, 1,
				      cmd->length);
			ret = security_socket_sendmsg(sock, &msg, cmd->length);
			if (unlikely(ret))
				goto fail;
			sock_rps_record_flow(sk);
			lock_sock(sk);
			if (likely(io_opaque_send_direct(sk))) {
				ret = tcp_sendmsg_locked(sk, &msg, cmd->length);
				release_sock(sk);
				if (trace_sock_send_length_enabled())
					trace_sock_send_length(sk, ret, 0);
				return io_opaque_rx_send_inline_done(req, store,
								     cmd, object,
								     issue_flags,
								     ret, false);
			}
			release_sock(sk);
		}
	}
	return io_opaque_rx_send_bvec_inline(req, store, cmd, object, sock, sk,
					     issue_flags);

fail:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	req_set_fail(req);
	io_req_set_res32(req, ret, 0, 0, 0);
	return IOU_COMPLETE;
}

static struct io_opaque_rx_cmd *
io_opaque_rx_next_waiter(struct io_opaque_rx *d, struct sock *sk)
{
	struct io_opaque_rx_cmd *w;

	list_for_each_entry(w, &d->tx_waiters, tx_link)
		if (io_opaque_rx_cmd_sk(w) == sk)
			return w;
	return NULL;
}

static int __io_opaque_rx_send(struct io_kiocb *req, unsigned int issue_flags,
			       bool drain);

static void io_opaque_rx_tx_drain(struct io_opaque_rx *d, struct sock *sk,
				  unsigned int issue_flags)
{
	struct io_opaque_rx_cmd *w;
	unsigned int drained = 0;

	if (unlikely(!sk || list_empty(&d->tx_waiters)))
		return;
	while ((w = io_opaque_rx_next_waiter(d, sk)) != NULL) {
		struct io_kiocb *wreq = w->op.req;
		int wret;

		list_del_init(&w->tx_link);
		list_del_init(&w->op.cancel);
		if (unlikely(d->closing || d->error || w->op.canceled ||
			     drained >= 64 || need_resched())) {
			WARN_ON_ONCE(io_opaque_rx_tx_head_for(d, sk));
			w->tx_head = true;
			list_add_tail(&w->tx_link, &d->tx_heads);
			wreq->io_task_work.func = io_req_task_submit;
			io_opaque_rx_schedule(wreq);
			return;
		}
		WARN_ON_ONCE(io_opaque_rx_tx_head_for(d, sk));
		w->tx_head = true;
		list_add_tail(&w->tx_link, &d->tx_heads);
		wret = __io_opaque_rx_send(wreq, issue_flags, false);
		if (wret == IOU_COMPLETE) {
			bool fail_rest = w->op.progress > 0 &&
					 w->op.progress < w->op.total_length;

			io_req_complete_defer(wreq);
			drained++;
			if (unlikely(fail_rest)) {
				io_opaque_rx_tx_wake(d, sk, true);
				return;
			}
			continue;
		}
		if (wret == -EAGAIN) {
			wreq->io_task_work.func = io_req_task_submit;
			io_opaque_rx_schedule(wreq);
			return;
		}
		w->tx_head = false;
		list_del_init(&w->tx_link);
		req_set_fail(wreq);
		io_req_set_res32(wreq, wret, 0, 0, 0);
		io_req_complete_defer(wreq);
		drained++;
	}
}

static int __io_opaque_rx_send(struct io_kiocb *req, unsigned int issue_flags,
			       bool drain)
{
	struct io_opaque_rx_cmd *cmd = req->async_data;
	struct io_opaque_rx *d = cmd->op.store->rx;
	struct socket *sock = sock_from_file(req->file);
	struct bio_vec bv[IO_OPAQUE_RX_SEND_BVECS];
	struct io_opaque_rx_object *object;
	struct io_opaque_rx_extent *extent;
	struct msghdr msg = {};
	struct sock *sk = NULL;
	u64 off, start_off, position = 0;
	u32 remaining, done = 0, nr = 0;
	u32 steal_in = 0, steal_out = 0;
	u32 copy_max = READ_ONCE(io_opaque_send_copy_max);
	bool zero_copy;
	bool steal_last = !!(cmd->op.send_flags & IORING_OPAQUE_SEND_LAST);
	bool maio_refs, pp_refs, was_head, fail_followers;
	int ret;

	/* Exclusive RX state is owner-local; never enter from io-wq. */
	if (issue_flags & (IO_URING_F_IOWQ | IO_URING_F_UNLOCKED))
		return -EOPNOTSUPP;
	if (d->ctx != req->ctx)
		return -EXDEV;
	io_opaque_rx_owner(d);
	if (test_bit(IO_CHECK_CQ_DROPPED_BIT, &d->ctx->check_cq))
		io_opaque_rx_cq_loss(d);
	if (cmd->op.canceled || d->closing || d->error) {
		ret = d->error ?: (d->closing ? -ESHUTDOWN : -ECANCELED);
		goto finish;
	}
	if (unlikely(cmd->op.send_flags & IORING_OPAQUE_SEND_DATAGRAM))
		return io_opaque_rx_send_dgram(req, issue_flags);
	if (!sock || sock->type != SOCK_STREAM || sock->sk->sk_protocol != IPPROTO_TCP) {
		ret = -EOPNOTSUPP;
		goto finish;
	}
	sk = sock->sk;
	if (!cmd->tx_head && !list_empty(&d->tx_heads) &&
	    io_opaque_rx_tx_head_for(d, sk)) {
		list_add_tail(&cmd->tx_link, &d->tx_waiters);
		list_add_tail(&cmd->op.cancel, &req->ctx->opaque_waits);
		return IOU_ISSUE_SKIP_COMPLETE;
	}
	object = cmd->tx_object ?: io_opaque_rx_lookup(d, cmd->op.handle);
	if (!object) {
		ret = -ESTALE;
		goto finish;
	}
	if (cmd->op.offset > object->length ||
	    cmd->op.length > object->length - cmd->op.offset) {
		ret = -ERANGE;
		goto finish;
	}
	off = cmd->op.offset + cmd->op.progress;
	start_off = off;
	remaining = cmd->op.total_length - cmd->op.progress;
	if (copy_max && remaining <= copy_max && object->nr == 1 &&
	    io_opaque_send_direct(sk)) {
		extent = list_first_entry(&object->extents,
					  struct io_opaque_rx_extent, link);
		if (likely(!PageHighMem(extent->root->page))) {
			struct kvec kv;

			msg.msg_flags = MSG_NOSIGNAL | cmd->op.msg_flags;
			if (issue_flags & IO_URING_F_NONBLOCK)
				msg.msg_flags |= MSG_DONTWAIT;
			kv.iov_base = page_address(extent->root->page) +
				      extent->offset + off;
			kv.iov_len = remaining;
			iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &kv, 1,
				      remaining);
			ret = security_socket_sendmsg(sock, &msg, remaining);
			if (unlikely(ret))
				goto sent;
			sock_rps_record_flow(sk);
			lock_sock(sk);
			if (likely(io_opaque_send_direct(sk))) {
				ret = tcp_sendmsg_locked(sk, &msg, remaining);
				release_sock(sk);
				if (trace_sock_send_length_enabled())
					trace_sock_send_length(sk, ret, 0);
				goto sent;
			}
			release_sock(sk);
		}
	}
	zero_copy = !(copy_max && remaining <= copy_max);
	maio_refs = zero_copy && d->store->maio && d->store->ubuf_pool &&
		    d->store->ubuf_pool->maio;
	pp_refs = zero_copy && IS_ENABLED(CONFIG_PAGE_POOL) &&
		  !d->store->maio && d->store->ubuf_pool;
	list_for_each_entry(extent, &object->extents, link) {
		u32 start, bytes;

		if (off >= position + extent->length) {
			position += extent->length;
			continue;
		}
		if (nr == ARRAY_SIZE(bv)) {
			ret = -EIO;
			goto finish;
		}
		start = off - position;
		bytes = min(remaining - done, extent->length - start);
		if (extent->root->kind == IO_OPAQUE_RX_COPY)
			zero_copy = false;
		if (maio_refs &&
		    extent->root->kind != IO_OPAQUE_RX_MAIO_POOL &&
		    extent->root->kind != IO_OPAQUE_RX_MAIO_COPY)
			maio_refs = false;
		if (pp_refs && extent->root->kind != IO_OPAQUE_RX_POOL)
			pp_refs = false;
		if (steal_last && extent->root->refs == 1 &&
		    !extent->root->ref_stolen &&
		    start + bytes == extent->length &&
		    ((maio_refs && extent->root->kind == IO_OPAQUE_RX_MAIO_POOL) ||
		     (pp_refs && extent->root->kind == IO_OPAQUE_RX_POOL)))
			steal_in |= BIT(nr);
		bvec_set_page(&bv[nr++], extent->root->page, bytes,
			      extent->offset + start);
		done += bytes;
		off += bytes;
		position += extent->length;
		if (done == remaining)
			break;
	}
	if (done != remaining || !nr) {
		ret = -EIO;
		goto finish;
	}
	if (!zero_copy || (!maio_refs && !pp_refs))
		steal_in = 0;

	msg.msg_flags = MSG_NOSIGNAL | cmd->op.msg_flags;
	if (issue_flags & IO_URING_F_NONBLOCK)
		msg.msg_flags |= MSG_DONTWAIT;
	iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, bv, nr, remaining);

	if (io_opaque_send_direct(sk)) {
		ret = security_socket_sendmsg(sock, &msg, remaining);
		if (ret)
			goto sent;
		sock_rps_record_flow(sk);
		lock_sock(sk);
		if (io_opaque_send_direct(sk)) {
			ret = io_opaque_tcp_send_bvec(d->store, sk, &msg,
						      zero_copy, maio_refs,
						      pp_refs, bv, nr,
						      steal_in, &steal_out);
			release_sock(sk);
			if (steal_out) {
				io_opaque_rx_mark_stolen(d, object, start_off,
							 steal_out);
				if (!cmd->tx_object) {
					object->published = false;
					cmd->tx_object = object;
					cmd->op.consumed = true;
				}
			}
			goto sent;
		}
		release_sock(sk);
	}
	if (zero_copy)
		msg.msg_flags |= MSG_SPLICE_PAGES;
	ret = sock_sendmsg(sock, &msg);

sent:
	if (ret > 0) {
		if ((cmd->op.send_flags & IORING_OPAQUE_SEND_LAST) && !cmd->tx_object) {
			object->published = false;
			cmd->tx_object = object;
			cmd->op.consumed = true;
		}
		cmd->op.progress += ret;
		if (cmd->op.progress < cmd->op.total_length &&
		    !(req->flags & REQ_F_NOWAIT)) {
			if (!cmd->tx_head) {
				cmd->tx_head = true;
				list_add_tail(&cmd->tx_link, &d->tx_heads);
			}
			return -EAGAIN;
		}
	} else if (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK) &&
		   !(req->flags & REQ_F_NOWAIT)) {
		if ((cmd->op.send_flags & IORING_OPAQUE_SEND_LAST) && !cmd->tx_object) {
			object->published = false;
			cmd->tx_object = object;
			cmd->op.consumed = true;
		}
		if (!cmd->tx_head) {
			cmd->tx_head = true;
			list_add_tail(&cmd->tx_link, &d->tx_heads);
		}
		return -EAGAIN;
	}

finish:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (ret < 0 || (cmd->op.progress && cmd->op.progress < cmd->op.total_length))
		req_set_fail(req);
	if (cmd->op.progress)
		ret = cmd->op.progress;
	fail_followers = cmd->op.progress > 0 &&
			 cmd->op.progress < cmd->op.total_length;
	was_head = cmd->tx_head;
	if (was_head) {
		cmd->tx_head = false;
		list_del_init(&cmd->tx_link);
	}
	io_opaque_rx_tx_object_put(d, cmd);
	if (d->error && !d->closing)
		io_opaque_rx_stop(d->store);
	io_req_set_res32(req, ret,
			 cmd->op.consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0,
			 0, 0);
	if (was_head && drain) {
		if (!fail_followers && !d->closing && !d->error &&
		    (issue_flags & IO_URING_F_COMPLETE_DEFER))
			io_opaque_rx_tx_drain(d, sk ?: io_opaque_rx_cmd_sk(cmd),
					      issue_flags);
		else
			io_opaque_rx_tx_wake(d, sk ?: io_opaque_rx_cmd_sk(cmd),
					     fail_followers);
	}
	return IOU_COMPLETE;
}

int io_opaque_rx_send(struct io_kiocb *req, unsigned int issue_flags)
{
	return __io_opaque_rx_send(req, issue_flags, true);
}

static void io_opaque_rx_work(struct io_tw_req tw_req, io_tw_token_t tw)
{
	struct io_kiocb *req = tw_req.req;
	struct io_opaque_rx_cmd *cmd = req->async_data;
	int ret;

	io_tw_lock(req->ctx, tw);
	cmd->queued = false;
	if (cmd->park)
		cmd->op.store->rx->parked_idle++;
	if (tw.cancel)
		cmd->op.canceled = true;
	ret = io_opaque_rx_run(cmd);
	if (ret == IOU_RETRY && !io_opaque_rx_arm_poll(cmd))
		return;
	if (ret == IOU_POLL_PARK)
		return;
	if (ret == IOU_REQUEUE) {
		io_opaque_rx_queue(cmd);
		return;
	}
	io_opaque_rx_complete(tw_req, tw);
}

void io_opaque_rx_complete(struct io_tw_req tw_req, io_tw_token_t tw)
{
	lockdep_assert_held(&tw_req.req->ctx->uring_lock);
	io_req_task_complete(tw_req, tw);
}

bool io_opaque_rx_cancel(struct io_opaque_req *op)
{
	struct io_opaque_rx_cmd *cmd = container_of(op, struct io_opaque_rx_cmd, op);
	struct io_opaque_rx *d = op->store->rx;

	io_opaque_rx_owner(d);
	if (op->req->opcode == IORING_OP_OPAQUE_OBJ_SEND) {
		if (op->canceled || cmd->tx_head || list_empty(&cmd->tx_link))
			return false;
		op->canceled = true;
		list_del_init(&cmd->tx_link);
		list_del_init(&op->cancel);
		op->req->io_task_work.func = io_req_task_submit;
		io_opaque_rx_schedule(op->req);
		return true;
	}
	if (op->op != IORING_OPAQUE_RECV_VECTOR || op->canceled || cmd->terminal ||
	    !cmd->stream || cmd->stream->arm != cmd)
		return false;
	op->canceled = true;
	/* No later capture is authorized, including during deferred close drain. */
	io_opaque_rx_copy_unreserve(cmd);
	if (d->executing == cmd)
		return true;
	if (cmd->poll_armed)
		io_poll_request_cancel(op->req);
	else
		io_opaque_rx_queue(cmd);
	return true;
}

bool io_opaque_rx_poll_finish(struct io_kiocb *req, int error)
{
	struct io_opaque_rx_cmd *cmd = req->async_data;

	if (req->opcode != IORING_OP_OPAQUE_OBJ || !cmd || !cmd->op.store->rx ||
	    cmd->op.op != IORING_OPAQUE_RECV_VECTOR || !cmd->stream ||
	    cmd->stream->arm != cmd)
		return false;
	io_opaque_rx_owner(cmd->op.store->rx);
	cmd->poll_armed = false;
	io_opaque_rx_final(cmd, cmd->op.store->rx->error ?: error, false);
	return true;
}

void io_opaque_rx_cleanup(struct io_kiocb *req)
{
	struct io_opaque_rx_cmd *cmd = req->async_data;
	struct io_opaque_store *store;
	struct io_opaque_rx *d;
	bool put;

	if (!cmd)
		return;
	store = cmd->op.store;
	d = store->rx;
	io_opaque_rx_owner(d);
	/* Core posts the final/FREE CQE before retiring this command's storage. */
	if (test_bit(IO_CHECK_CQ_DROPPED_BIT, &d->ctx->check_cq) && !d->closing) {
		io_opaque_rx_cq_loss(d);
		if (cmd->terminal && cmd->stream &&
		    cmd->stream->arm_generation == cmd->generation) {
			cmd->op.result = d->error;
			io_opaque_rx_status(cmd, d->error, true);
		}
	}
	WARN_ON_ONCE(cmd->queued || cmd->poll_armed);
	if (cmd->stream && cmd->stream->arm == cmd)
		io_opaque_rx_final(cmd, d->error ?: -ECANCELED, false);
	if (cmd->tx_head)
		io_opaque_rx_tx_release(d, cmd,
					cmd->op.progress > 0 &&
					cmd->op.progress < cmd->op.total_length);
	else
		list_del_init(&cmd->tx_link);
	io_opaque_rx_tx_object_put(d, cmd);
	list_del_init(&cmd->op.cancel);
	list_add(&cmd->free, cmd->op.op == IORING_OPAQUE_RECV_VECTOR ?
		 &d->free_receivers : &d->free_commands);
	d->active_commands--;
	put = !d->active_commands && d->draining_pin;
	if (put)
		d->draining_pin = false;
	io_req_async_data_clear(req, 0);
	if (put)
		io_opaque_put(store);
}

#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_KUNIT_TEST)
#include "opaque_rx_d5_test.c"
#endif
