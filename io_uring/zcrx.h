// SPDX-License-Identifier: GPL-2.0
#ifndef IOU_ZC_RX_H
#define IOU_ZC_RX_H

#include <linux/io_uring_types.h>
#include <linux/dma-buf.h>
#include <linux/hash.h>
#include <linux/mm.h>
#include <linux/local_lock.h>
#include <linux/seqlock.h>
#include <linux/socket.h>
#include <net/page_pool/types.h>
#include <net/page_pool/helpers.h>
#include <net/net_trackers.h>
#include <asm/shmparam.h>

#include "zcrx_diag.h"

#define ZCRX_SUPPORTED_REG_FLAGS	(ZCRX_REG_IMPORT | ZCRX_REG_NODEV |\
					 ZCRX_REG_MAIO)
#define ZCRX_FEATURES			(ZCRX_FEATURE_RX_PAGE_SIZE |\
					 ZCRX_FEATURE_EVENT | ZCRX_FEATURE_MAIO_DGRAM)
#define ZCRX_EVENT_TYPE_MASK		((1U << ZCRX_EVENT_ALLOC_FAIL) |\
					 (1U << ZCRX_EVENT_COPY))

#define IO_DMA_ATTR (DMA_ATTR_SKIP_CPU_SYNC | DMA_ATTR_WEAK_ORDERING)

static inline bool io_zcrx_kmem_supported(void)
{
#ifdef SHM_COLOUR
	return false;
#else
	return IS_ENABLED(CONFIG_IO_URING_ZCRX) && IS_ENABLED(CONFIG_MMU);
#endif
}

struct io_zcrx_mem {
	unsigned long			size;
	bool				is_dmabuf;
	/* order-0 pages that the kernel allocated, see IORING_ZCRX_AREA_KERNEL */
	bool				is_kernel;

	struct page			**pages;
	unsigned long			nr_folios;
	struct sg_table			page_sg_table;
	unsigned long			account_pages;
	struct sg_table			*sgt;

	struct dma_buf_attachment	*attach;
	struct dma_buf			*dmabuf;
};

/* Provider authority. FREE/OWNED/RETURNING transitions use cmpxchg/release. */
enum {
	IO_ZCRX_KSLOT_FREE,	/* discoverable, including CPU-local index hints */
	IO_ZCRX_KSLOT_OWNED,	/* handed out: a page pool owns it, or it is a copy page */
	IO_ZCRX_KSLOT_LIMBO,	/* in the limbo list: an outsider holds a reference */
	IO_ZCRX_KSLOT_GONE,	/* released after the close, the area holds no reference */
	IO_ZCRX_KSLOT_RETURNING,	/* returner or GC-begin reserves this slot */
};

/* A run of pages with consecutive page frame numbers in consecutive slots. */
struct io_zcrx_kchunk {
	unsigned long		base_pfn;
	u32			nr_pages;
	u32			first_slot;
};

/* Caller-owned, zero-initialized storage. Do not copy or move a live token.
 * The caller serializes operations on it and retains its storage until
 * complete/abort invalidates it. Its reference pins ifq, not maio_users. */
struct io_zcrx_gc_token {
	struct io_zcrx_ifq *ifq;
	u64 generation;
	u64 recycle_epoch;
	u32 slot;
};

/* Token fields: ifq->alloc_lock. Epoch writer owns the slot's state transition. */
struct io_zcrx_gc_slot {
	atomic64_t recycle_epoch;
	u64 claim_generation;
	struct io_zcrx_gc_token *owner;
	bool quarantined;
};

#define IO_ZCRX_SLOT_HINTS 32
#define IO_ZCRX_STOCK_SHIFT 6
#define IO_ZCRX_STOCK_FANOUT ((u32)BIT(IO_ZCRX_STOCK_SHIFT))
#define IO_ZCRX_STOCK_LEVELS 6
#define IO_ZCRX_COLD_PASSES 2
#define IO_ZCRX_DRAIN_POLLS 4
#define IO_ZCRX_CHUNK_HASH_SHIFT	(PAGE_SHIFT < 21 ? 21 - PAGE_SHIFT : 0)
#define IO_ZCRX_CHUNK_HASH_PROBES	4
#define IO_ZCRX_CHUNK_HASH_EMPTY	U32_MAX

enum io_zcrx_slot_stat {
	IO_ZCRX_S_RETURN,
	IO_ZCRX_S_QUIET,
	IO_ZCRX_S_LIMBO,
	IO_ZCRX_S_GC,
	IO_ZCRX_S_CLOSED,
	IO_ZCRX_S_GATED,
	IO_ZCRX_S_CONTEXT,
	IO_ZCRX_S_SEQ_SAT,
	IO_ZCRX_S_POOL_RELEASE,
	IO_ZCRX_S_COPY_LAST,
	IO_ZCRX_S_REFILL_MISS,
	IO_ZCRX_S_COLD_PASS,
	IO_ZCRX_S_COLD_RETRY,
	IO_ZCRX_S_COLD_GATE,
	IO_ZCRX_S_GATE_BACKOFF,
	IO_ZCRX_S_STATE_READ,
	IO_ZCRX_S_BATCH_PUSH,
	IO_ZCRX_S_BATCH_POP,
	IO_ZCRX_S_BATCH_BUSY,
	IO_ZCRX_S_NR,
};

/* Internal diagnostic symbol: task, serving-softirq, hardirq; local writers. */
struct io_zcrx_slot_stats {
	u64 item[3][IO_ZCRX_S_NR];
};
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
DECLARE_PER_CPU(struct io_zcrx_slot_stats, io_zcrx_maio_slot_stats);
#endif

/* Preallocated hint descriptors, not payload ownership. Zero is the null ID. */
struct io_zcrx_slot_batch {
	u32 slots[IO_ZCRX_SLOT_HINTS];
	u32 next;
};

/* Hints do not reserve stock. A remote CPU can claim any FREE slot. */
struct io_zcrx_slot_cache {
	u32 slots[IO_ZCRX_SLOT_HINTS];
	u32 count;
	u32 cursor;
	/* Single local writer; odd around fast FREE publication or claim. */
	atomic64_t publish_seq;
	u64 published;
	u64 claimed;
	u32 return_batch;
	u32 return_count;
	u32 batch_retry;
	u32 recycle_batch;
};

struct io_zcrx_slot_cpu {
	local_lock_t task_lock;
	local_lock_t irq_lock;
	struct io_zcrx_slot_cache task;
	struct io_zcrx_slot_cache irq;
	u32 last_chunk;
	atomic_long_t tx_managed_inflight;
};

/*
 * Bookkeeping of a kernel area. The pages are in area->mem.pages and are
 * indexed by slot.
 */
struct io_zcrx_kmem {
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	struct io_zcrx_diag *diag;
#endif
	/* Sorted by base_pfn. Never changes after the area is created. */
	struct io_zcrx_kchunk	*chunks;
	u32			nr_chunks;
	/* Open-addressed 2 MiB PFN-window index into chunks[]. Immutable after setup. */
	u32			*chunk_hash;
	u32			chunk_hash_mask;
	u8			chunk_hash_bits;
	bool			chunk_hash_complete;
	/* One bit per PMD-aligned 2 MiB slot window with contiguous aligned PFNs. */
	unsigned long		*pmd_map;
	/* Per-slot authority. LIMBO/token changes additionally hold alloc_lock. */
	u32			*state;
	struct io_zcrx_slot_cpu __percpu *cpu;
	/* Cold empty-check scratch, two sequences per CPU ID. alloc_lock */
	u64			*scan_seq;
	/* May-contain-FREE tree; only a gated exact scan clears a node. */
	u8			*stock;
	u32			stock_off[IO_ZCRX_STOCK_LEVELS];
	u32			stock_nr[IO_ZCRX_STOCK_LEVELS];
	u32			stock_levels;
	struct io_zcrx_slot_batch *batches;
	u32			nr_batches;
	/* 16-bit ID, 48-bit generation. Never wrap a stack generation. */
	atomic64_t		batch_full;
	atomic64_t		batch_empty;
	/* alloc_lock; gate references can survive a bounded drain-poll backoff. */
	u32			gate_users;
	/* Lockless READ_ONCE pairs with the gate/sequence barriers. Use a byte:
	 * GCC's UBSAN_BOOL lowering can turn a volatile bool into __tsan_read1.
	 */
	u8			cold_gate;
	u64			locked_published;
	u64			locked_claimed;
	/* Setup-accounted separately from store H+I; never allocated on return. */
	struct io_zcrx_gc_slot	*gc_slots;
	/* FIFO ring of slots in limbo, one entry per slot at most. ->alloc_lock */
	u32			*limbo;
	u32			limbo_head;
	u32			limbo_count;
	/* Dequeues, including rotations: shared progress for bounded passes. */
	u64			limbo_scanned;
	/* Next chunk index scanned by io_zcrx_maio_alloc_run(). ->alloc_lock */
	u32			run_cursor;
	/*
	 * The instance has no user left, see io_zcrx_kmem_close(). A slot that
	 * comes back releases its page. ->alloc_lock
	 */
	u8			closed;
	/*
	 * Dekker handoff between TX-only managed MAIO SEND_ZC (SKBFL_MANAGED_FRAG_REFS)
	 * and RX slot return/refill paths. Once has_rx_returns is set, no new
	 * managed TX starts and RX checks drain any prior tx_managed_inflight.
	 */
	u8			has_rx_returns;
	u8			tx_managed_used;
	u8			tx_managed_drained;
	/* Active MAIO VMA tracking for lockless metadata-overlap checks. */
	spinlock_t		mmap_lock;
	seqcount_spinlock_t	mmap_seq;
	struct mm_struct	*mmap_mm;
	unsigned long		mmap_start;
	unsigned long		mmap_end;
	u32			mmap_vmas;
};

struct io_zcrx_area {
	struct net_iov_area	nia;
	struct io_zcrx_ifq	*ifq;
	atomic_t		*user_refs;
	/* only for a kernel area, then nia.niovs is NULL and nia.num_niovs counts the slots */
	struct io_zcrx_kmem	*kmem;
	/* Setup-owned collector shared by every store bound to this area. */
	struct io_opaque_gc	*opaque_gc;

	bool			is_mapped;
	u16			area_id;

	/* Non-kernel free inventory; kernel areas use kmem->state and local hints. */
	u32			free_count;
	/* Kernel areas retain this array as scratch for the cold close path. */
	u32			*freelist;

	struct io_zcrx_mem	mem;
};

/*
 * A slot is the unit that the refill ring and the CQE offsets address. It is
 * the idx-th net_iov of the area, or the idx-th page of a kernel area.
 */
struct io_zcrx_slot {
	struct io_zcrx_area	*area;
	u32			idx;
};

struct zcrx_rq_hdr {
	u32		head ____cacheline_aligned_in_smp;
	u32		tail ____cacheline_aligned_in_smp;
};

struct zcrx_rq {
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	struct io_zcrx_diag *diag;
#endif
	spinlock_t			lock;
	struct zcrx_rq_hdr		*ring;
	struct io_uring_zcrx_rqe	*rqes;
	u32				cached_head;
	u32				cached_tail;
	u32				nr_entries;
};

struct io_zcrx_ifq {
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	struct io_zcrx_diag *diag;
#endif
	/* read-protected by any of: ->pp_lock, ->alloc_lock, ->rq.lock */
	struct io_zcrx_area		**areas;
	unsigned			nr_areas;

	unsigned			niov_shift;
	struct user_struct		*user;
	struct mm_struct		*mm_account;
	bool				kern_readable;
	/*
	 * MAIO instance: one area of kernel pages. A slot of the area is a
	 * page, not a net_iov.
	 */
	bool				maio;
	/* the process maps the area of a MAIO instance through this region */
	struct io_mapped_region		area_region;
	/* MAIO: receive queues of the device that have the provider */
	u32				nr_rxq;
	/* MAIO: the area had no free page at the last allocation. ->alloc_lock */
	u8				maio_exhausted;
	/*
	 * MAIO: the users of the area. The rings and files of user_refs count
	 * as one, and each store that binds the instance counts as one. The
	 * last one closes the area, see zcrx_maio_close().
	 */
	refcount_t			maio_users;

	struct zcrx_rq			rq ____cacheline_aligned_in_smp;
	spinlock_t			alloc_lock ____cacheline_aligned_in_smp;

	u32				if_rxq;
	struct device			*dev;
	struct net_device		*netdev;
	netdevice_tracker		netdev_tracker;
	refcount_t			refs;
	/* counts userspace facing users like io_uring */
	refcount_t			user_refs;

	/*
	 * Page pool and net configuration lock, can be taken deeper in the
	 * net stack.
	 */
	struct mutex			pp_lock;
	struct io_mapped_region		rq_region;

	spinlock_t			ctx_lock;
	struct io_ring_ctx		*master_ctx;
	u32				allowed_notif_mask;
	u32				fired_notifs;
	u64				notif_data;
	struct zcrx_stats		*notif_stats;
	size_t				notif_stats_size;
};

static inline void zcrx_stat_add(__u64 *p, s64 v)
{
	WRITE_ONCE(*p, READ_ONCE(*p) + v);
}

static inline u64 zcrx_area_id_to_token(u32 area_id)
{
	return (u64)area_id << IORING_ZCRX_AREA_SHIFT;
}

static inline struct io_zcrx_ifq *io_pp_to_ifq(struct page_pool *pp)
{
	return pp->mp_priv;
}

static inline bool io_zcrx_page_is_quiet(struct page *page)
{
	return page_pool_page_is_quiet(page);
}

#if defined(CONFIG_IO_URING_ZCRX)
int io_zcrx_ctrl(struct io_ring_ctx *ctx, void __user *arg, unsigned nr_arg);
int io_register_zcrx(struct io_ring_ctx *ctx,
			 struct io_uring_zcrx_ifq_reg __user *arg);
void io_unregister_zcrx(struct io_ring_ctx *ctx);
void io_terminate_zcrx(struct io_ring_ctx *ctx);
int io_zcrx_recv(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
		 struct socket *sock, unsigned int flags,
		 unsigned issue_flags, unsigned int *len);
int io_zcrx_recv_dgram(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
		       struct socket *sock, unsigned long metadata,
		       unsigned int limit, unsigned int issue_flags);
int io_zcrx_dgram_prep(struct io_kiocb *req);
bool io_zcrx_kmem_has_managed_tx(struct io_zcrx_kmem *kmem);

static inline void io_zcrx_kmem_mark_rx(struct io_zcrx_kmem *kmem)
{
	if (unlikely(!READ_ONCE(kmem->has_rx_returns))) {
		WRITE_ONCE(kmem->has_rx_returns, 1);
		/* Pairs with smp_mb__after_atomic() in io_zcrx_maio_tx_managed_get(). */
		smp_mb();
	}
}

static inline bool io_zcrx_kmem_page_is_quiet(struct io_zcrx_kmem *kmem,
					      struct page *page)
{
	return !io_zcrx_kmem_has_managed_tx(kmem) &&
	       page_pool_page_is_quiet(page);
}

static inline int io_zcrx_maio_tx_managed_get(void *priv)
{
	struct io_zcrx_ifq *ifq = priv;
	struct io_zcrx_kmem *kmem = ifq->areas[0]->kmem;
	int cpu;

	if (unlikely(READ_ONCE(kmem->has_rx_returns)))
		return -1;
	if (unlikely(!READ_ONCE(kmem->tx_managed_used))) {
		WRITE_ONCE(kmem->tx_managed_used, 1);
		/* Ensure tx_managed_used is visible before tx_managed_inflight. */
		smp_wmb();
	}
	cpu = raw_smp_processor_id();
	atomic_long_inc(&per_cpu_ptr(kmem->cpu, cpu)->tx_managed_inflight);
	/* Pairs with smp_mb() in io_zcrx_kmem_mark_rx() for Dekker handoff. */
	smp_mb__after_atomic();
	if (unlikely(READ_ONCE(kmem->has_rx_returns))) {
		atomic_long_dec(&per_cpu_ptr(kmem->cpu, cpu)->tx_managed_inflight);
		return -1;
	}
	return cpu;
}

static inline void io_zcrx_maio_tx_managed_put(void *priv, int cpu)
{
	struct io_zcrx_ifq *ifq = priv;
	struct io_zcrx_kmem *kmem = ifq->areas[0]->kmem;

	atomic_long_dec(&per_cpu_ptr(kmem->cpu, cpu)->tx_managed_inflight);
}
struct io_mapped_region *io_zcrx_get_region(struct io_ring_ctx *ctx,
					    unsigned int id);
struct io_mapped_region *io_zcrx_get_area_region(struct io_ring_ctx *ctx,
						 unsigned int id);

/* zcrx.c, used by zcrx_maio.c */
unsigned int io_zcrx_ring_refill(struct page_pool *pp, struct io_zcrx_ifq *ifq,
				 netmem_ref *netmems, unsigned int to_alloc);
void zcrx_send_notif(struct io_zcrx_ifq *ifq, unsigned int type);
void io_put_zcrx_ifq(struct io_zcrx_ifq *ifq);
void io_zcrx_maio_drop_user(struct io_zcrx_ifq *ifq);
extern const struct memory_provider_ops io_uring_pp_maio_ops;

/* zcrx_maio.c */
int io_zcrx_kmem_import(struct io_zcrx_ifq *ifq, struct io_zcrx_mem *mem,
			const struct io_uring_zcrx_area_reg *area_reg);
int io_zcrx_maio_mmap(struct io_ring_ctx *ctx, unsigned int id,
		      struct vm_area_struct *vma);
int io_zcrx_maio_check_user_range(struct io_zcrx_ifq *ifq, unsigned long addr,
				  size_t len);
void io_zcrx_kmem_release(struct io_zcrx_area *area);
int io_zcrx_kmem_init_area(struct io_zcrx_area *area);
void io_zcrx_kmem_free_area(struct io_zcrx_area *area);
void io_zcrx_kmem_close(struct io_zcrx_area *area);
int io_zcrx_kmem_map(struct io_zcrx_ifq *ifq, struct device *dev);
void io_zcrx_kmem_unmap(struct io_zcrx_ifq *ifq, struct io_zcrx_area *area);
void io_zcrx_kmem_return_slot(struct io_zcrx_area *area, u32 idx);
void io_zcrx_kmem_return_slots(struct io_zcrx_area *area, const u32 *idxs,
			       u32 nr);
void io_zcrx_kmem_park_slot(struct page_pool *pp, struct io_zcrx_area *area,
			    u32 idx);
int io_zcrx_maio_gc_quarantine_begin(struct io_zcrx_ifq *ifq,
				     struct page *page, struct io_zcrx_gc_token *token);
void io_zcrx_maio_gc_quarantine_begin_batch(struct io_zcrx_ifq *ifq,
					    const u32 *slots,
					    struct io_zcrx_gc_token **tokens,
					    int *rets, u32 nr);
int io_zcrx_maio_gc_quarantine_end(struct io_zcrx_gc_token *token);
void io_zcrx_maio_gc_quarantine_end_batch(struct io_zcrx_ifq *ifq,
					  struct io_zcrx_gc_token **tokens,
					  int *rets, u32 nr);
int io_zcrx_maio_gc_quarantine_abort(struct io_zcrx_gc_token *token);
int io_zcrx_maio_gc_complete(struct io_zcrx_gc_token *token);
void io_zcrx_maio_gc_complete_batch(struct io_zcrx_ifq *ifq,
				    struct io_zcrx_gc_token **tokens,
				    bool *completed, u32 nr, bool reclaim);
int io_zcrx_maio_gc_recycle_epoch(struct io_zcrx_ifq *ifq,
				  struct page *page, u64 *epoch);
void io_zcrx_maio_gc_reclaim(struct io_zcrx_ifq *ifq);
bool __io_zcrx_kmem_lookup_slow(const struct io_zcrx_area *area,
				unsigned long pfn, u32 *slot);

static inline bool io_zcrx_kmem_lookup(const struct io_zcrx_area *area,
				       const struct page *page, u32 *slot)
{
	const struct io_zcrx_kmem *kmem = area->kmem;
	unsigned long pfn = page_to_pfn(page);
	u32 hint = raw_cpu_read(kmem->cpu->last_chunk);

	if (likely(hint < kmem->nr_chunks)) {
		const struct io_zcrx_kchunk *chunk = &kmem->chunks[hint];

		if (likely(pfn - chunk->base_pfn < chunk->nr_pages)) {
			*slot = chunk->first_slot + (pfn - chunk->base_pfn);
			return true;
		}
	}
	if (likely(kmem->chunk_hash)) {
		u32 mask = kmem->chunk_hash_mask;
		u32 h = hash_long(pfn >> IO_ZCRX_CHUNK_HASH_SHIFT,
				  kmem->chunk_hash_bits);
		u32 step;

		for (step = 0; step < IO_ZCRX_CHUNK_HASH_PROBES; step++) {
			u32 idx = kmem->chunk_hash[(h + step) & mask];
			const struct io_zcrx_kchunk *chunk;

			if (idx == IO_ZCRX_CHUNK_HASH_EMPTY) {
				if (likely(kmem->chunk_hash_complete))
					return false;
				break;
			}
			chunk = &kmem->chunks[idx];
			if (pfn - chunk->base_pfn < chunk->nr_pages) {
				raw_cpu_write(kmem->cpu->last_chunk, idx);
				*slot = chunk->first_slot + (pfn - chunk->base_pfn);
				return true;
			}
		}
	}
	return __io_zcrx_kmem_lookup_slow(area, pfn, slot);
}
netmem_ref io_pp_maio_alloc_netmems(struct page_pool *pp, gfp_t gfp);
bool io_pp_maio_release_netmem(struct page_pool *pp, netmem_ref netmem);
u32 io_pp_maio_release_netmems(struct page_pool *pp, netmem_ref *netmems,
			       u32 nr);
int io_pp_maio_init(struct page_pool *pp);

/*
 * The interface of a MAIO instance for in-kernel users, for example the
 * opaque stores. The contracts are in zcrx_maio.c.
 */
struct io_zcrx_ifq *io_zcrx_maio_get(struct io_ring_ctx *ctx, u32 zcrx_id);
void io_zcrx_maio_put(struct io_zcrx_ifq *ifq);
bool io_zcrx_maio_page_off(struct io_zcrx_ifq *ifq, struct page *page,
			   u64 *area_off);
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
void io_zcrx_maio_page_get(struct io_zcrx_ifq *ifq, struct page *page);
void io_zcrx_maio_page_put(struct io_zcrx_ifq *ifq, struct page *page);
#else
void __io_zcrx_maio_page_put_last(struct io_zcrx_ifq *ifq, struct page *page);

static inline void io_zcrx_maio_page_get(struct io_zcrx_ifq *ifq,
					 struct page *page)
{
	page_pool_ref_netmem(page_to_netmem(page));
}

static inline void io_zcrx_maio_page_put(struct io_zcrx_ifq *ifq,
					 struct page *page)
{
	if (!page_pool_unref_netmem(page_to_netmem(page), 1))
		__io_zcrx_maio_page_put_last(ifq, page);
}
#endif
void io_zcrx_maio_page_put_batch(struct io_zcrx_ifq *ifq, struct page **pages,
				 u32 nr);
struct page *io_zcrx_maio_copy_page(struct io_zcrx_ifq *ifq, u64 *area_off);
struct page *io_zcrx_maio_alloc_run(struct io_zcrx_ifq *ifq, u32 want_pages,
				    u32 *got_pages, u64 *area_off);
static inline bool io_zcrx_maio_page_owned(struct io_zcrx_ifq *ifq,
					   struct page *page)
{
	struct page_pool *pp;

	if (!page_pool_page_is_pp(page))
		return false;
	pp = netmem_get_pp(page_to_netmem(page));
	return pp->mp_ops == &io_uring_pp_maio_ops && io_pp_to_ifq(pp) == ifq;
}
bool io_zcrx_maio_pool_area_page(struct page *page);

#else
static inline struct io_zcrx_ifq *io_zcrx_maio_get(struct io_ring_ctx *ctx,
						   u32 zcrx_id)
{
	return NULL;
}

static inline void io_zcrx_maio_put(struct io_zcrx_ifq *ifq)
{
}

static inline bool io_zcrx_maio_page_off(struct io_zcrx_ifq *ifq,
					 struct page *page, u64 *area_off)
{
	return false;
}

static inline void io_zcrx_maio_page_get(struct io_zcrx_ifq *ifq,
					 struct page *page)
{
}

static inline void io_zcrx_maio_page_put(struct io_zcrx_ifq *ifq,
					 struct page *page)
{
}

static inline void io_zcrx_maio_page_put_batch(struct io_zcrx_ifq *ifq,
					       struct page **pages, u32 nr)
{
}

static inline struct page *io_zcrx_maio_copy_page(struct io_zcrx_ifq *ifq,
						  u64 *area_off)
{
	return NULL;
}

static inline struct page *io_zcrx_maio_alloc_run(struct io_zcrx_ifq *ifq,
						  u32 want_pages,
						  u32 *got_pages,
						  u64 *area_off)
{
	if (got_pages)
		*got_pages = 0;
	return NULL;
}

static inline bool io_zcrx_maio_page_owned(struct io_zcrx_ifq *ifq,
					   struct page *page)
{
	return false;
}

static inline bool io_zcrx_maio_pool_area_page(struct page *page)
{
	return false;
}

static inline int io_register_zcrx(struct io_ring_ctx *ctx,
				   struct io_uring_zcrx_ifq_reg __user *arg)
{
	return -EOPNOTSUPP;
}

static inline void io_unregister_zcrx(struct io_ring_ctx *ctx)
{
}

static inline void io_terminate_zcrx(struct io_ring_ctx *ctx)
{
}

static inline int io_zcrx_recv(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
			       struct socket *sock, unsigned int flags,
			       unsigned issue_flags, unsigned int *len)
{
	return -EOPNOTSUPP;
}

static inline int io_zcrx_recv_dgram(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
				     struct socket *sock, unsigned long metadata,
				     unsigned int limit, unsigned int issue_flags)
{
	return -EOPNOTSUPP;
}

static inline int io_zcrx_dgram_prep(struct io_kiocb *req)
{
	return -EOPNOTSUPP;
}

static inline int io_zcrx_maio_tx_managed_get(void *priv)
{
	return -1;
}

static inline void io_zcrx_maio_tx_managed_put(void *priv, int cpu)
{
}

static inline struct io_mapped_region *io_zcrx_get_region(struct io_ring_ctx *ctx,
							  unsigned int id)
{
	return NULL;
}

static inline struct io_mapped_region *io_zcrx_get_area_region(struct io_ring_ctx *ctx,
							       unsigned int id)
{
	return NULL;
}

static inline int io_zcrx_ctrl(struct io_ring_ctx *ctx,
				void __user *arg, unsigned nr_arg)
{
	return -EOPNOTSUPP;
}

static inline int io_zcrx_maio_mmap(struct io_ring_ctx *ctx, unsigned int id,
				    struct vm_area_struct *vma)
{
	return -EOPNOTSUPP;
}

static inline int io_zcrx_maio_check_user_range(struct io_zcrx_ifq *ifq,
						unsigned long addr, size_t len)
{
	return 0;
}
#endif

int io_recvzc(struct io_kiocb *req, unsigned int issue_flags);
int io_recvzc_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe);

#endif
