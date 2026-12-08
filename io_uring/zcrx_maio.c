// SPDX-License-Identifier: GPL-2.0
/*
 * MAIO mode of io_uring zero-copy receive.
 *
 * A MAIO instance owns one area of kernel pages. The registering process
 * maps the area read-write. The pages are order-0 pages with independent
 * reference counts. The area holds one reference to each page from the
 * allocation until the area is freed, so a page never reaches the page
 * allocator while the area exists.
 */
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/huge_mm.h>
#include <linux/slab.h>
#include <linux/sizes.h>
#include <linux/sort.h>
#include <linux/scatterlist.h>
#include <linux/dma-map-ops.h>
#include <linux/interrupt.h>
#include <linux/ktime.h>
#include <linux/rcupdate.h>
#include <asm/shmparam.h>

#include <net/page_pool/helpers.h>
#include <net/page_pool/memory_provider.h>

#include <uapi/linux/io_uring.h>

#include "io_uring.h"
#include "memmap.h"
#include "rsrc.h"
#include "zcrx.h"
#include "opaque_gc.h"

/*
 * The allocator asks for chunks of this size first. It halves a chunk that
 * the page allocator cannot give, down to one page, and splits each chunk
 * into order-0 pages.
 */
#define IO_ZCRX_KMEM_CHUNK_SIZE		SZ_2M

#define maio_diag(kmem) zcrx_diag_kmem(kmem)
#define area_diag(area) zcrx_diag_ptr((area)->ifq)
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
#define MAIO_DIAG_CTX(...) __VA_ARGS__
#else
#define MAIO_DIAG_CTX(...)
#endif

#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
DEFINE_PER_CPU(struct io_zcrx_slot_stats, io_zcrx_maio_slot_stats);

static void io_zcrx_slot_stat(enum io_zcrx_slot_stat item, u64 n)
{
	struct io_zcrx_slot_stats *stats;
	unsigned int context;

	if (in_nmi())
		return;
	preempt_disable();
	context = in_hardirq() ? 2 : !!in_serving_softirq();
	stats = this_cpu_ptr(&io_zcrx_maio_slot_stats);
	WRITE_ONCE(stats->item[context][item], READ_ONCE(stats->item[context][item]) + n);
	preempt_enable();
}
#else
static inline void io_zcrx_slot_stat(enum io_zcrx_slot_stat item, u64 n)
{
}
#endif

static void io_zcrx_kmem_free_pages(struct page **pages, unsigned long nr_pages
				   MAIO_DIAG_CTX(, struct io_zcrx_diag *d))
{
	unsigned long i;

	for (i = 0; i < nr_pages; i++)
		zcrx_diag_do(d, ALLOC_ERROR_PAGE_PUT, put_page(pages[i]));
}

static int io_zcrx_kmem_alloc_pages(struct page **pages, unsigned long nr_pages
				   MAIO_DIAG_CTX(, struct io_zcrx_diag *d))
{
	const unsigned int max_order = min_t(unsigned int,
					     get_order(IO_ZCRX_KMEM_CHUNK_SIZE),
					     MAX_PAGE_ORDER);
	unsigned long done = 0;

	while (done < nr_pages) {
		unsigned int order = min_t(unsigned int, max_order,
					   ilog2(nr_pages - done));
		struct page *page;
		unsigned long i;

		/*
		 * Keep slot indices naturally aligned to chunk order so a
		 * fallback to a smaller order re-aligns onto the next 2 MiB
		 * boundary instead of straddling subsequent PMD windows.
		 */
		if (order && (done & ((1UL << order) - 1)))
			order = min_t(unsigned int, order, __ffs(done));

		for (;;) {
			gfp_t gfp = GFP_KERNEL_ACCOUNT | __GFP_ZERO | __GFP_NOWARN;

			/* Do not stall on a chunk that smaller pages can fill. */
			if (order)
				gfp |= __GFP_NORETRY;
			page = alloc_pages(gfp, order);
			if (page || !order)
				break;
			order--;
		}
		if (!page) {
			io_zcrx_kmem_free_pages(pages, done MAIO_DIAG_CTX(, d));
			return -ENOMEM;
		}

		/* Each page gets its own reference count. */
		if (order)
			split_page(page, order);
		for (i = 0; i < 1UL << order; i++)
			pages[done + i] = page + i;
		done += 1UL << order;
		cond_resched();
	}
	return 0;
}

/*
 * The process maps pages that are not contiguous in the kernel. A cache that
 * aliases (SHM_COLOUR) would need a user mapping that matches a kernel alias
 * of the same colour, and io_uring cannot align the pages one by one.
 */
/*
 * Allocate the pages of a kernel area and account them against the locked
 * memory limit of the user, as a pinned user area is accounted.
 */
int io_zcrx_kmem_import(struct io_zcrx_ifq *ifq, struct io_zcrx_mem *mem,
			const struct io_uring_zcrx_area_reg *area_reg)
{
	unsigned long nr_pages = area_reg->len >> PAGE_SHIFT;
	struct page **pages;
	unsigned long i;
	int ret;

	if (!io_zcrx_kmem_supported())
		return -EOPNOTSUPP;

	/* Account first, so that the limit bounds the allocation. */
	ret = io_account_mem(ifq->user, ifq->mm_account, nr_pages);
	if (ret)
		return ret;

	pages = kvmalloc_array(nr_pages, sizeof(*pages), GFP_KERNEL_ACCOUNT);
	if (!pages) {
		ret = -ENOMEM;
		goto err_unaccount;
	}

	ret = io_zcrx_kmem_alloc_pages(pages, nr_pages MAIO_DIAG_CTX(, zcrx_diag_ptr(ifq)));
	if (ret)
		goto err_free_array;

	/*
	 * The allocator leaves list poison where a page pool keeps its pool
	 * pointer and its magic. A page that no pool owns must show a null
	 * pointer. net_mp_page_clear_page_pool() is for pages that a pool
	 * stamped, and it warns about the poison, which looks like a DMA index.
	 * Only the mapping of the area may map an area page, so mark each page
	 * before anyone else can reach it, see net_mp_page_set_nomap().
	 */
	for (i = 0; i < nr_pages; i++) {
		net_mp_page_init(pages[i]);
		net_mp_page_set_nomap(pages[i]);
	}

	mem->pages = pages;
	mem->size = area_reg->len;
	mem->account_pages = nr_pages;
	mem->is_kernel = true;
	return 0;

err_free_array:
	kvfree(pages);
err_unaccount:
	io_unaccount_mem(ifq->user, ifq->mm_account, nr_pages);
	return ret;
}

/*
 * Drop the reference of the area to each page that it still holds. A page
 * that someone else still references, for example a socket buffer or a pinned
 * user buffer, lives on until the last holder drops it. The caller undoes the
 * accounting.
 */
void io_zcrx_kmem_release(struct io_zcrx_area *area)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	unsigned long i, nr = area->mem.size >> PAGE_SHIFT;

	for (i = 0; i < nr; i++) {
		/* A closed area released these, see io_zcrx_kmem_close(). */
		if (kmem && kmem->state && kmem->state[i] == IO_ZCRX_KSLOT_GONE)
			continue;
		zcrx_diag_do(area_diag(area), AREA_PAGE_PUT, put_page(area->mem.pages[i]));
	}
	kvfree(area->mem.pages);
}

/*
 * Most LIMBO pages examined per chunk under ->alloc_lock, twice a pool refill.
 * A failed allocation completes a FIFO pass in these chunks, dropping the lock
 * and its BH disable between them. Nonready entries rotate behind the pass's
 * initial tail; concurrent dequeues count toward the same finite opportunity.
 */
#define IO_ZCRX_LIMBO_SCAN	(2 * PP_ALLOC_CACHE_REFILL)

/*
 * Add to a counter of the stats area of the application, if it has one. A
 * counter has one writer at a time, because the writers hold ->alloc_lock.
 */
static void io_zcrx_maio_stat_add(struct io_zcrx_ifq *ifq, size_t offset,
				  u64 n)
{
	lockdep_assert_held(&ifq->alloc_lock);

	if (ifq->notif_stats)
		zcrx_diag_do(zcrx_diag_ptr(ifq), STAT_WRITE,
			     zcrx_stat_add((u64 *)((char *)ifq->notif_stats + offset), n));
}

static inline struct io_zcrx_area *io_zcrx_maio_area(struct io_zcrx_ifq *ifq)
{
	/* The only area is created before the first pool binds. It never changes. */
	return ifq->areas[0];
}

static int io_zcrx_kchunk_cmp(const void *a, const void *b)
{
	const struct io_zcrx_kchunk *ca = a, *cb = b;

	return (ca->base_pfn > cb->base_pfn) - (ca->base_pfn < cb->base_pfn);
}

static void io_zcrx_kchunk_hash_init(struct io_zcrx_kmem *kmem)
{
	u32 i, nr_windows = 0, bits, size, mask;
	bool complete = true;
	u32 *table;

	for (i = 0; i < kmem->nr_chunks; i++) {
		const struct io_zcrx_kchunk *c = &kmem->chunks[i];
		unsigned long first = c->base_pfn >> IO_ZCRX_CHUNK_HASH_SHIFT;
		unsigned long last = (c->base_pfn + c->nr_pages - 1) >>
				     IO_ZCRX_CHUNK_HASH_SHIFT;
		unsigned long span = last - first + 1;

		if (span > U32_MAX - nr_windows) {
			nr_windows = U32_MAX;
			break;
		}
		nr_windows += span;
	}
	if (!nr_windows)
		return;
	bits = clamp_t(u32, fls(max_t(u32, min_t(u32, nr_windows, 1024U) * 2, 64)),
		       6, 11);
	size = 1U << bits;
	mask = size - 1;
	table = kvmalloc_array(size, sizeof(*table), GFP_KERNEL_ACCOUNT);
	if (!table)
		return;
	memset32(table, IO_ZCRX_CHUNK_HASH_EMPTY, size);
	for (i = 0; i < kmem->nr_chunks; i++) {
		const struct io_zcrx_kchunk *c = &kmem->chunks[i];
		unsigned long first = c->base_pfn >> IO_ZCRX_CHUNK_HASH_SHIFT;
		unsigned long last = (c->base_pfn + c->nr_pages - 1) >>
				     IO_ZCRX_CHUNK_HASH_SHIFT;
		unsigned long k;

		for (k = first; k <= last; k++) {
			u32 h = hash_long(k, bits);
			bool placed = false;
			u32 step;

			for (step = 0; step < IO_ZCRX_CHUNK_HASH_PROBES; step++) {
				u32 pos = (h + step) & mask;

				if (table[pos] == i) {
					placed = true;
					break;
				}
				if (table[pos] == IO_ZCRX_CHUNK_HASH_EMPTY) {
					table[pos] = i;
					placed = true;
					break;
				}
			}
			if (!placed)
				complete = false;
		}
	}
	kmem->chunk_hash = table;
	kmem->chunk_hash_mask = mask;
	kmem->chunk_hash_bits = bits;
	kmem->chunk_hash_complete = complete;
}

/*
 * Build the bookkeeping of a kernel area. The chunk table maps a page to its
 * slot. A chunk is a run of pages with consecutive page frame numbers in
 * consecutive slots. The page allocator tends to return big blocks, so the
 * table has few entries, and a lookup is a binary search over a table that
 * fits in a few cache lines per thousand pages.
 */
int io_zcrx_kmem_init_area(struct io_zcrx_area *area)
{
	struct page **pages = area->mem.pages;
	u32 nr = area->nia.num_niovs;
	struct io_zcrx_kmem *kmem;
	u32 i, nr_chunks = 0, nodes = 0, blocks, next_batch = 1;
	unsigned int cpu;

	kmem = kzalloc_obj(*kmem);
	if (!kmem)
		return -ENOMEM;
	/* From here io_zcrx_kmem_free_area() frees what is allocated. */
	area->kmem = kmem;
	spin_lock_init(&kmem->mmap_lock);
	seqcount_spinlock_init(&kmem->mmap_seq, &kmem->mmap_lock);
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	kmem->diag = area->ifq->diag;
#endif
	zcrx_diag(area_diag(area), AREA_INIT, nr);

	for (i = 0; i < nr; i++)
		if (!i || page_to_pfn(pages[i]) != page_to_pfn(pages[i - 1]) + 1)
			nr_chunks++;

	kmem->chunks = kvmalloc_array(nr_chunks, sizeof(kmem->chunks[0]),
				      GFP_KERNEL_ACCOUNT);
	kmem->state = kvcalloc(nr, sizeof(*kmem->state), GFP_KERNEL_ACCOUNT);
	kmem->cpu = alloc_percpu_gfp(struct io_zcrx_slot_cpu, GFP_KERNEL_ACCOUNT);
	kmem->scan_seq = kvcalloc(2 * nr_cpu_ids, sizeof(*kmem->scan_seq),
				  GFP_KERNEL_ACCOUNT);
	kmem->gc_slots = kvcalloc(nr, sizeof(*kmem->gc_slots), GFP_KERNEL_ACCOUNT);
	kmem->limbo = kvmalloc_array(nr, sizeof(kmem->limbo[0]),
				     GFP_KERNEL_ACCOUNT);
	blocks = DIV_ROUND_UP_ULL(nr, IO_ZCRX_STOCK_FANOUT);
	do {
		u32 level = kmem->stock_levels++;

		kmem->stock_off[level] = nodes;
		kmem->stock_nr[level] = blocks;
		nodes += blocks;
		if (blocks == 1)
			break;
		blocks = DIV_ROUND_UP(blocks, IO_ZCRX_STOCK_FANOUT);
	} while (kmem->stock_levels < IO_ZCRX_STOCK_LEVELS);
	kmem->stock = kvmalloc(nodes, GFP_KERNEL_ACCOUNT);
	kmem->nr_batches = min_t(u64, 4ULL * nr_cpu_ids + 64, U16_MAX);
	kmem->batches = kvcalloc(kmem->nr_batches, sizeof(*kmem->batches), GFP_KERNEL_ACCOUNT);
	if (!kmem->chunks || !kmem->state || !kmem->cpu || !kmem->scan_seq ||
	    !kmem->gc_slots || !kmem->limbo || !kmem->stock || !kmem->batches)
		return -ENOMEM;
	memset(kmem->stock, 1, nodes);
	zcrx_diag(maio_diag(kmem), STOCK_INIT, nodes);
	for_each_possible_cpu(cpu) {
		struct io_zcrx_slot_cpu *local = per_cpu_ptr(kmem->cpu, cpu);
		u32 start = div_u64((u64)nr * cpu, nr_cpu_ids);

		zcrx_diag_do(maio_diag(kmem), HINT_TASK_INIT, local_lock_init(&local->task_lock));
		zcrx_diag_do(maio_diag(kmem), HINT_IRQ_INIT, local_lock_init(&local->irq_lock));
		local->task.cursor = start;
		local->irq.cursor = start;
		if (next_batch <= kmem->nr_batches)
			local->task.return_batch = next_batch++;
		if (next_batch <= kmem->nr_batches)
			local->irq.return_batch = next_batch++;
	}
	for (i = next_batch; i <= kmem->nr_batches; i++) {
		kmem->batches[i - 1].next = i == kmem->nr_batches ? 0 : i + 1;
		zcrx_diag(maio_diag(kmem), BATCH_NEXT_INIT, 0);
	}
	if (next_batch <= kmem->nr_batches)
		zcrx_diag_do(maio_diag(kmem), BATCH_INIT,
			     atomic64_set(&kmem->batch_empty, next_batch));

	kmem->nr_chunks = 0;
	for (i = 0; i < nr; i++) {
		struct io_zcrx_kchunk *c;

		if (i && page_to_pfn(pages[i]) == page_to_pfn(pages[i - 1]) + 1) {
			kmem->chunks[kmem->nr_chunks - 1].nr_pages++;
			continue;
		}
		c = &kmem->chunks[kmem->nr_chunks++];
		c->base_pfn = page_to_pfn(pages[i]);
		c->nr_pages = 1;
		c->first_slot = i;
	}
	sort(kmem->chunks, kmem->nr_chunks, sizeof(kmem->chunks[0]),
	     io_zcrx_kchunk_cmp, NULL);
	io_zcrx_kchunk_hash_init(kmem);
#ifdef CONFIG_ARCH_SUPPORTS_PMD_PFNMAP
	if (nr >= HPAGE_PMD_NR) {
		u32 nr_pmds = nr >> PMD_ORDER;

		kmem->pmd_map = kvcalloc(BITS_TO_LONGS(nr_pmds),
					 sizeof(*kmem->pmd_map),
					 GFP_KERNEL_ACCOUNT);
		if (!kmem->pmd_map)
			return -ENOMEM;
		for (i = 0; i < nr_pmds; i++) {
			u32 base = i << PMD_ORDER;
			unsigned long pfn = page_to_pfn(pages[base]);
			u32 j;

			if (!IS_ALIGNED(pfn, HPAGE_PMD_NR))
				continue;
			for (j = 1; j < HPAGE_PMD_NR; j++)
				if (page_to_pfn(pages[base + j]) != pfn + j)
					break;
			if (j == HPAGE_PMD_NR)
				__set_bit(i, kmem->pmd_map);
		}
	}
#endif
	return io_opaque_gc_init(area);
}

bool io_zcrx_kmem_has_managed_tx(struct io_zcrx_kmem *kmem)
{
	int cpu;

	if (likely(!READ_ONCE(kmem->tx_managed_used) ||
		   READ_ONCE(kmem->tx_managed_drained)))
		return false;
	io_zcrx_kmem_mark_rx(kmem);
	for_each_possible_cpu(cpu) {
		if (atomic_long_read(&per_cpu_ptr(kmem->cpu, cpu)->tx_managed_inflight) > 0)
			return true;
	}
	/*
	 * has_rx_returns == 1 with a full barrier guarantees no new managed TX
	 * can pass the Dekker check; all prior ones have reached zero.
	 */
	smp_mb();
	WRITE_ONCE(kmem->tx_managed_drained, 1);
	return false;
}

void io_zcrx_kmem_free_area(struct io_zcrx_area *area)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	int cpu;
	u32 i;

	io_opaque_gc_destroy(area);
	/*
	 * Every pool is gone and every holder has returned its pages, so each
	 * slot is FREE (possibly hinted), in limbo or gone.
	 */
	if (kmem->cpu)
		for_each_possible_cpu(cpu) {
			struct io_zcrx_slot_cpu *sc = per_cpu_ptr(kmem->cpu, cpu);

			WARN_ON_ONCE(atomic_long_read(&sc->tx_managed_inflight));
		}
	if (kmem->state)
		for (i = 0; i < area->nia.num_niovs; i++) {
			WARN_ON_ONCE(kmem->state[i] == IO_ZCRX_KSLOT_OWNED);
			WARN_ON_ONCE(kmem->state[i] == IO_ZCRX_KSLOT_RETURNING);
			if (kmem->gc_slots)
				WARN_ON_ONCE(kmem->gc_slots[i].owner ||
					     kmem->gc_slots[i].quarantined);
		}

	free_percpu(kmem->cpu);
	kvfree(kmem->scan_seq);
	kvfree(kmem->stock);
	kvfree(kmem->batches);
	kvfree(kmem->limbo);
	kvfree(kmem->gc_slots);
	kvfree(kmem->state);
	kvfree(kmem->pmd_map);
	kvfree(kmem->chunk_hash);
	kvfree(kmem->chunks);
	kfree(kmem);
	area->kmem = NULL;
}

#ifdef CONFIG_MMU
static void io_zcrx_maio_vm_track_add(struct io_zcrx_kmem *kmem,
				      struct vm_area_struct *vma)
{
	spin_lock(&kmem->mmap_lock);
	write_seqcount_begin(&kmem->mmap_seq);
	if (!kmem->mmap_vmas) {
		kmem->mmap_mm = vma->vm_mm;
		kmem->mmap_start = vma->vm_start;
		kmem->mmap_end = vma->vm_end;
	} else {
		kmem->mmap_mm = NULL;
	}
	kmem->mmap_vmas++;
	write_seqcount_end(&kmem->mmap_seq);
	spin_unlock(&kmem->mmap_lock);
}

static void io_zcrx_maio_vm_track_del(struct io_zcrx_kmem *kmem,
				      struct vm_area_struct *vma)
{
	spin_lock(&kmem->mmap_lock);
	write_seqcount_begin(&kmem->mmap_seq);
	if (kmem->mmap_vmas)
		kmem->mmap_vmas--;
	if (!kmem->mmap_vmas) {
		kmem->mmap_mm = NULL;
		kmem->mmap_start = 0;
		kmem->mmap_end = 0;
	} else if (kmem->mmap_mm == vma->vm_mm &&
		   kmem->mmap_start == vma->vm_start &&
		   kmem->mmap_end == vma->vm_end) {
		kmem->mmap_mm = NULL;
	}
	write_seqcount_end(&kmem->mmap_seq);
	spin_unlock(&kmem->mmap_lock);
}

static void io_zcrx_maio_vm_open(struct vm_area_struct *vma)
{
	struct io_zcrx_ifq *ifq = vma->vm_private_data;

	zcrx_diag_do(zcrx_diag_ptr(ifq), BIND_GET, refcount_inc(&ifq->refs));
	zcrx_diag_do(zcrx_diag_ptr(ifq), BIND_USER_GET, refcount_inc(&ifq->maio_users));
	io_zcrx_maio_vm_track_add(ifq->areas[0]->kmem, vma);
}

static void io_zcrx_maio_vm_close(struct vm_area_struct *vma)
{
	struct io_zcrx_ifq *ifq = vma->vm_private_data;

	io_zcrx_maio_vm_track_del(ifq->areas[0]->kmem, vma);
	io_zcrx_maio_put(ifq);
}

static int io_zcrx_maio_vm_mremap(struct vm_area_struct *vma)
{
	struct io_zcrx_ifq *ifq = vma->vm_private_data;
	struct io_zcrx_kmem *kmem = ifq->areas[0]->kmem;

	spin_lock(&kmem->mmap_lock);
	write_seqcount_begin(&kmem->mmap_seq);
	if (kmem->mmap_vmas == 1 && kmem->mmap_mm == vma->vm_mm) {
		kmem->mmap_start = vma->vm_start;
		kmem->mmap_end = vma->vm_end;
	} else {
		kmem->mmap_mm = NULL;
	}
	write_seqcount_end(&kmem->mmap_seq);
	spin_unlock(&kmem->mmap_lock);
	return 0;
}

static vm_fault_t io_zcrx_maio_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct io_zcrx_ifq *ifq = vma->vm_private_data;
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);

	if (vmf->pgoff >= area->nia.num_niovs)
		return VM_FAULT_SIGBUS;
	return vmf_insert_pfn(vma, vmf->address,
			      page_to_pfn(area->mem.pages[vmf->pgoff]));
}

#ifdef CONFIG_ARCH_SUPPORTS_PMD_PFNMAP
static vm_fault_t io_zcrx_maio_huge_fault(struct vm_fault *vmf,
					  unsigned int order)
{
	struct vm_area_struct *vma = vmf->vma;
	struct io_zcrx_ifq *ifq = vma->vm_private_data;
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	unsigned long start = ALIGN_DOWN(vmf->address, PMD_SIZE);
	unsigned long end = start + PMD_SIZE;
	unsigned long pgoff;
	u32 pmd_idx;

	if (order != PMD_ORDER)
		return VM_FAULT_FALLBACK;
	if (start < vma->vm_start || end > vma->vm_end)
		return VM_FAULT_FALLBACK;
	pgoff = vma->vm_pgoff + ((start - vma->vm_start) >> PAGE_SHIFT);
	if (!IS_ALIGNED(pgoff, HPAGE_PMD_NR))
		return VM_FAULT_FALLBACK;
	if (pgoff + HPAGE_PMD_NR > area->nia.num_niovs)
		return VM_FAULT_FALLBACK;
	pmd_idx = pgoff >> PMD_ORDER;
	if (!area->kmem->pmd_map || !test_bit(pmd_idx, area->kmem->pmd_map))
		return VM_FAULT_FALLBACK;
	return vmf_insert_pfn_pmd(vmf, page_to_pfn(area->mem.pages[pgoff]),
				  !!(vma->vm_flags & VM_WRITE));
}
#endif

static const struct vm_operations_struct io_zcrx_maio_vm_ops = {
	.open		= io_zcrx_maio_vm_open,
	.close		= io_zcrx_maio_vm_close,
	.mremap		= io_zcrx_maio_vm_mremap,
	.fault		= io_zcrx_maio_fault,
#ifdef CONFIG_ARCH_SUPPORTS_PMD_PFNMAP
	.huge_fault	= io_zcrx_maio_huge_fault,
#endif
};

int io_zcrx_maio_check_user_range(struct io_zcrx_ifq *ifq, unsigned long addr,
				  size_t len)
{
	struct io_zcrx_kmem *kmem = ifq->areas[0]->kmem;
	struct mm_struct *mm = current->mm, *mmap_mm;
	struct vm_area_struct *vma;
	unsigned long start, vend, end;
	unsigned int seq;
	u32 vmas;
	int ret = 0;

	if (check_add_overflow(addr, len, &end))
		return -EFAULT;
	do {
		seq = read_seqcount_begin(&kmem->mmap_seq);
		vmas = kmem->mmap_vmas;
		mmap_mm = kmem->mmap_mm;
		start = kmem->mmap_start;
		vend = kmem->mmap_end;
	} while (read_seqcount_retry(&kmem->mmap_seq, seq));

	if (!vmas)
		return 0;
	if (likely(vmas == 1 && mmap_mm == mm && (end <= start || addr >= vend)))
		return 0;
	if (!mm)
		return -EFAULT;
	mmap_read_lock(mm);
	vma = find_vma_intersection(mm, addr, end);
	if (vma && vma->vm_ops == &io_zcrx_maio_vm_ops)
		ret = -EINVAL;
	mmap_read_unlock(mm);
	return ret;
}

int io_zcrx_maio_mmap(struct io_ring_ctx *ctx, unsigned int id,
		      struct vm_area_struct *vma)
{
	struct io_zcrx_ifq *ifq;
	size_t sz = vma->vm_end - vma->vm_start;

	lockdep_assert_held(&ctx->mmap_lock);
	ifq = xa_load(&ctx->zcrx_ctxs, id);
	if (!ifq || !ifq->maio || !ifq->nr_areas)
		return -EINVAL;
	if (!sz || sz > io_region_size(&ifq->area_region))
		return -EINVAL;
	if (!zcrx_diag_result(zcrx_diag_ptr(ifq), BIND_GET,
			      refcount_inc_not_zero(&ifq->refs)))
		return -EINVAL;
	if (!zcrx_diag_result(zcrx_diag_ptr(ifq), BIND_USER_GET,
			      refcount_inc_not_zero(&ifq->maio_users))) {
		io_put_zcrx_ifq(ifq);
		return -EINVAL;
	}

	/*
	 * Map MAIO order-0 pages with VM_PFNMAP so contiguous 2 MiB chunks
	 * install hardware PMDs via huge_fault without raising page mapcounts
	 * or holding head pages out of page-pool I/O. The VMA holds its own
	 * ifq/maio_users reference so area pages stay pinned until munmap().
	 */
	vm_flags_set(vma, VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY);
	vma->vm_pgoff = 0;
	vma->vm_private_data = ifq;
	vma->vm_ops = &io_zcrx_maio_vm_ops;
	io_zcrx_maio_vm_track_add(ifq->areas[0]->kmem, vma);
	return 0;
}
#else
int io_zcrx_maio_check_user_range(struct io_zcrx_ifq *ifq, unsigned long addr,
				  size_t len)
{
	return 0;
}

int io_zcrx_maio_mmap(struct io_ring_ctx *ctx, unsigned int id,
		      struct vm_area_struct *vma)
{
	return -EOPNOTSUPP;
}
#endif

/*
 * Find the slot of a page. Return false if the page is not in the area. The
 * chunk table never changes after the area is created, so the lookup takes no
 * lock.
 */
bool __io_zcrx_kmem_lookup_slow(const struct io_zcrx_area *area,
				unsigned long pfn, u32 *slot)
{
	const struct io_zcrx_kmem *kmem = area->kmem;
	const struct io_zcrx_kchunk *chunks = kmem->chunks;
	u32 lo = 0, hi = kmem->nr_chunks;

	/* Find the first chunk that starts above the page. */
	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (chunks[mid].base_pfn <= pfn)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (!lo)
		return false;

	/* The chunk before it is the only one that can hold the page. */
	chunks += lo - 1;
	if (pfn - chunks->base_pfn >= chunks->nr_pages)
		return false;
	raw_cpu_write(kmem->cpu->last_chunk, lo - 1);
	*slot = chunks->first_slot + (pfn - chunks->base_pfn);
	return true;
}

static void io_zcrx_limbo_push(struct io_zcrx_area *area, u32 idx)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	u32 tail = kmem->limbo_head + kmem->limbo_count;

	if (tail >= area->nia.num_niovs)
		tail -= area->nia.num_niovs;
	zcrx_diag_do(maio_diag(kmem), LIMBO_PUSH, kmem->limbo[tail] = idx);
	zcrx_diag_do(maio_diag(kmem), LIMBO_COUNT_GET, kmem->limbo_count++);
}

static u32 io_zcrx_limbo_pop(struct io_zcrx_area *area)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	u32 idx = kmem->limbo[kmem->limbo_head];

	if (zcrx_diag_read(maio_diag(kmem), LIMBO_POP, ++kmem->limbo_head) == area->nia.num_niovs)
		zcrx_diag_do(maio_diag(kmem), LIMBO_HEAD_WRAP, kmem->limbo_head = 0);
	zcrx_diag_do(maio_diag(kmem), LIMBO_COUNT_PUT, kmem->limbo_count--);
	zcrx_diag_do(maio_diag(kmem), LIMBO_SCANNED, kmem->limbo_scanned++);
	return idx;
}

static void io_zcrx_stock_set(struct io_zcrx_kmem *kmem, u32 idx)
{
	u32 level;

	idx >>= IO_ZCRX_STOCK_SHIFT;
	for (level = 0; level < kmem->stock_levels; level++) {
		u8 *entry = &kmem->stock[kmem->stock_off[level] + idx];

		if (!zcrx_diag_read(maio_diag(kmem), STOCK_READ, READ_ONCE(*entry)))
			zcrx_diag_do(maio_diag(kmem), STOCK_SET, WRITE_ONCE(*entry, 1));
		idx >>= IO_ZCRX_STOCK_SHIFT;
	}
}

/* A descriptor is never freed before the ifq. The generation prevents ABA even
 * if a stale pop reads next while the descriptor moves between the two stacks.
 * Saturation abandons hints, not FREE authority. Bound every fast operation.
 */
static u32 io_zcrx_batch_pop(struct io_zcrx_kmem *kmem, atomic64_t *head)
{
	u64 old = zcrx_diag_read(maio_diag(kmem), BATCH_POP_READ, atomic64_read(head));
	unsigned int tries;

	for (tries = 0; tries < 2; tries++) {
		u32 idx = old & U16_MAX, next;
		u64 new, seen;

		if (!idx || old >> 16 == U64_MAX >> 16)
			return 0;
		next = zcrx_diag_read(maio_diag(kmem), BATCH_POP_NEXT,
				      READ_ONCE(kmem->batches[idx - 1].next));
		new = (((old >> 16) + 1) << 16) | next;
		seen = zcrx_diag_cas(maio_diag(kmem), BATCH_POP_CAS,
				     atomic64_cmpxchg, head, old, new);
		if (seen == old)
			return idx;
		old = seen;
		zcrx_diag(maio_diag(kmem), BATCH_POP_RETRY, 0);
	}
	io_zcrx_slot_stat(IO_ZCRX_S_BATCH_BUSY, 1);
	return 0;
}

static bool io_zcrx_batch_push(struct io_zcrx_kmem *kmem, atomic64_t *head, u32 idx)
{
	u64 old = zcrx_diag_read(maio_diag(kmem), BATCH_PUSH_READ, atomic64_read(head));
	unsigned int tries;

	for (tries = 0; tries < 2; tries++) {
		u64 new, seen;

		if (old >> 16 == U64_MAX >> 16)
			return false;
		zcrx_diag_do(maio_diag(kmem), BATCH_PUSH_NEXT,
			     WRITE_ONCE(kmem->batches[idx - 1].next, old & U16_MAX));
		new = (((old >> 16) + 1) << 16) | idx;
		seen = zcrx_diag_cas(maio_diag(kmem), BATCH_PUSH_CAS,
				     atomic64_cmpxchg, head, old, new);
		if (seen == old)
			return true;
		old = seen;
		zcrx_diag(maio_diag(kmem), BATCH_PUSH_RETRY, 0);
	}
	io_zcrx_slot_stat(IO_ZCRX_S_BATCH_BUSY, 1);
	return false;
}

static void io_zcrx_cache_return(struct io_zcrx_kmem *kmem,
				 struct io_zcrx_slot_cache *cache, u32 idx)
{
	struct io_zcrx_slot_batch *batch;

	if (cache->count == IO_ZCRX_SLOT_HINTS)
		cache->count--;
	cache->slots[cache->count++] = idx;
	if (cache->batch_retry) {
		cache->batch_retry--;
		return;
	}
	if (cache->return_count == IO_ZCRX_SLOT_HINTS) {
		if (!io_zcrx_batch_push(kmem, &kmem->batch_full, cache->return_batch))
			goto retry;
		io_zcrx_slot_stat(IO_ZCRX_S_BATCH_PUSH, 1);
		cache->return_count = 0;
		cache->return_batch = 0;
	}
	if (!cache->return_batch) {
		cache->return_batch = io_zcrx_batch_pop(kmem, &kmem->batch_empty);
		if (!cache->return_batch)
			goto retry;
	}
	batch = &kmem->batches[cache->return_batch - 1];
	batch->slots[cache->return_count++] = idx;
	zcrx_diag(maio_diag(kmem), BATCH_SLOT_WRITE, 1);
	zcrx_diag(maio_diag(kmem), BATCH_RETURN_FILL, cache->return_count);
	if (cache->return_count == IO_ZCRX_SLOT_HINTS) {
		if (!io_zcrx_batch_push(kmem, &kmem->batch_full, cache->return_batch))
			goto retry;
		io_zcrx_slot_stat(IO_ZCRX_S_BATCH_PUSH, 1);
		cache->return_batch = 0;
		cache->return_count = 0;
	}
	return;
retry:
	/* Retry a pending descriptor at batch granularity, not a shared CAS/page. */
	cache->batch_retry = IO_ZCRX_SLOT_HINTS - 1;
	zcrx_diag(maio_diag(kmem), BATCH_RETURN_RETRY, 0);
}

static bool io_zcrx_cache_batch(struct io_zcrx_kmem *kmem,
				struct io_zcrx_slot_cache *cache)
{
	u32 idx;

	if (cache->recycle_batch) {
		if (!io_zcrx_batch_push(kmem, &kmem->batch_empty, cache->recycle_batch))
			return false;
		cache->recycle_batch = 0;
	}
	idx = io_zcrx_batch_pop(kmem, &kmem->batch_full);
	if (!idx)
		return false;
	memcpy(cache->slots, kmem->batches[idx - 1].slots, sizeof(cache->slots));
	zcrx_diag(maio_diag(kmem), BATCH_TAKE, IO_ZCRX_SLOT_HINTS);
	cache->count = IO_ZCRX_SLOT_HINTS;
	cache->recycle_batch = idx;
	if (io_zcrx_batch_push(kmem, &kmem->batch_empty, idx))
		cache->recycle_batch = 0;
	io_zcrx_slot_stat(IO_ZCRX_S_BATCH_POP, 1);
	return true;
}

static bool io_zcrx_slot_op_begin(struct io_zcrx_kmem *kmem,
				  struct io_zcrx_slot_cache *cache, u64 *seq, bool take)
{
	*seq = zcrx_diag_read(maio_diag(kmem), OP_SEQ_READ, atomic64_read(&cache->publish_seq));
	if (WARN_ON_ONCE(*seq & 1) || *seq == U64_MAX - 1) {
		zcrx_diag(maio_diag(kmem), OP_SEQ_SAT, 0);
		io_zcrx_slot_stat(IO_ZCRX_S_SEQ_SAT, 1);
		return false;
	}
	zcrx_diag_do(maio_diag(kmem), OP_SEQ_ODD, atomic64_set(&cache->publish_seq, *seq + 1));
	/* Pair odd-store/gate-load with gate-store/sequence-load. Both sides need
	 * a full barrier: a write barrier alone cannot order the gate load.
	 * A concurrent operation either sees the gate or is included in the
	 * scanner's subsequent drain/census; cold_gate's byte type keeps this
	 * READ_ONCE marked even with GCC's UBSAN_BOOL instrumentation.
	 */
	/* Odd-store/gate-load pairs with gate-store/sequence-load. */
	zcrx_diag_do(maio_diag(kmem), OP_BARRIER, smp_mb());
	if (unlikely(zcrx_diag_read(maio_diag(kmem), OP_GATE_READ, READ_ONCE(kmem->cold_gate)))) {
		zcrx_diag_do(maio_diag(kmem), OP_SEQ_GATED,
			     atomic64_set_release(&cache->publish_seq, *seq + 2));
		io_zcrx_slot_stat(IO_ZCRX_S_GATED, 1);
		return false;
	}
	return true;
}

static unsigned int io_zcrx_slot_hints_take_batch(struct io_zcrx_area *area,
						  u32 *slots, unsigned int want)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	struct io_zcrx_slot_cpu *local;
	struct io_zcrx_slot_cache *cache;
	bool irq = in_serving_softirq();
	unsigned int got = 0, batches = 0;
	u64 seq;

	if (!want || in_hardirq() || in_nmi() ||
	    IS_ENABLED(CONFIG_PREEMPT_RT) || IS_ENABLED(CONFIG_GENERIC_ATOMIC64)) {
		if (want)
			zcrx_diag(maio_diag(kmem), HINT_CONTEXT, 0);
		return 0;
	}
	if (irq) {
		local_lock_nested_bh(&kmem->cpu->irq_lock);
		zcrx_diag(maio_diag(kmem), HINT_IRQ_LOCK, 0);
	} else {
		local_bh_disable();
		zcrx_diag(maio_diag(kmem), HINT_BH_DISABLE, 0);
		local_lock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), HINT_TASK_LOCK, 0);
	}
	local = this_cpu_ptr(kmem->cpu);
	cache = irq ? &local->irq : &local->task;
	if (!io_zcrx_slot_op_begin(kmem, cache, &seq, true))
		goto out;
	/*
	 * Claim local hints and bounded remote batches under one publish_seq
	 * bracket and one smp_mb(), mirroring io_zcrx_slot_fast_publish_batch().
	 */
	while (got < want) {
		while (got < want && cache->count) {
			u32 idx = cache->slots[--cache->count];

			if (zcrx_diag_cas(maio_diag(kmem), HINT_CAS, cmpxchg,
					  &kmem->state[idx], IO_ZCRX_KSLOT_FREE,
					  IO_ZCRX_KSLOT_OWNED) == IO_ZCRX_KSLOT_FREE)
				slots[got++] = idx;
		}
		if (got == want)
			break;
		if (batches >= 2 && got >= want / 2)
			break;
		if (batches >= 4 || !io_zcrx_cache_batch(kmem, cache))
			break;
		batches++;
	}
	if (got)
		zcrx_diag_do(maio_diag(kmem), HINT_CLAIM_WRITE,
			     WRITE_ONCE(cache->claimed,
					zcrx_diag_read(maio_diag(kmem), HINT_CLAIM_READ,
						       READ_ONCE(cache->claimed)) + got));
	zcrx_diag_do(maio_diag(kmem), HINT_SEQ_EVEN,
		     atomic64_set_release(&cache->publish_seq, seq + 2));
out:
	if (irq) {
		zcrx_diag(maio_diag(kmem), HINT_IRQ_UNLOCK, 0);
		local_unlock_nested_bh(&kmem->cpu->irq_lock);
	} else {
		zcrx_diag(maio_diag(kmem), HINT_TASK_UNLOCK, 0);
		local_unlock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), HINT_BH_ENABLE, 0);
		local_bh_enable();
	}
	return got;
}

/* Local arrays and cross-CPU batches hold hints, never private stock. The
 * sequence also brackets claim deltas so a drained census is exact. Deferring
 * BH prevents an interrupted task's odd claim from blocking its softirq reader.
 */
static void io_zcrx_slot_hints_push(struct io_zcrx_area *area, u32 *indices,
				    unsigned int nr, u32 *cursor)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	struct io_zcrx_slot_cpu *local;
	struct io_zcrx_slot_cache *cache;
	bool irq = in_serving_softirq();
	unsigned int i;

	if (in_hardirq() || in_nmi()) {
		zcrx_diag(maio_diag(kmem), HINT_CONTEXT, 0);
		return;
	}
	if (irq) {
		local_lock_nested_bh(&kmem->cpu->irq_lock);
		zcrx_diag(maio_diag(kmem), HINT_IRQ_LOCK, 0);
	} else {
		local_bh_disable();
		zcrx_diag(maio_diag(kmem), HINT_BH_DISABLE, 0);
		local_lock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), HINT_TASK_LOCK, 0);
	}
	local = this_cpu_ptr(kmem->cpu);
	cache = irq ? &local->irq : &local->task;
	if (cursor)
		cache->cursor = *cursor;
	for (i = 0; i < nr; i++) {
		if (!cursor) {
			io_zcrx_cache_return(kmem, cache, indices[i]);
			continue;
		}
		/* Dropping a hint cannot drop capacity. Keep the latest return. */
		if (cache->count == IO_ZCRX_SLOT_HINTS)
			cache->count--;
		cache->slots[cache->count++] = indices[i];
	}
	if (irq) {
		zcrx_diag(maio_diag(kmem), HINT_IRQ_UNLOCK, 0);
		local_unlock_nested_bh(&kmem->cpu->irq_lock);
	} else {
		zcrx_diag(maio_diag(kmem), HINT_TASK_UNLOCK, 0);
		local_unlock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), HINT_BH_ENABLE, 0);
		local_bh_enable();
	}
}

/* Never wrap an epoch: a saturated slot refuses future GC quarantines.
 * The writer owns RETURNING, or owns LIMBO under alloc_lock. Readers can
 * observe epochs without that lock, including on 32-bit architectures.
 */
static void io_zcrx_gc_recycled(struct io_zcrx_area *area, u32 idx)
{
	struct io_zcrx_gc_slot *slot = &area->kmem->gc_slots[idx];
	u64 epoch = zcrx_diag_read(area_diag(area), RECYCLE_EPOCH_READ,
				   atomic64_read(&slot->recycle_epoch));

	if (epoch != U64_MAX)
		zcrx_diag_do(area_diag(area), RECYCLE_EPOCH_SET,
			     atomic64_set(&slot->recycle_epoch, epoch + 1));
}

static void io_zcrx_slot_publish(struct io_zcrx_area *area, u32 idx)
{
	/* All untracked FREE publications are excluded by the cold empty check. */
	lockdep_assert_held(&area->ifq->alloc_lock);
	area->kmem->locked_published++;
	zcrx_diag(area_diag(area), LOCKED_PUBLISH_WRITE, 0);
	io_zcrx_stock_set(area->kmem, idx);
	io_zcrx_gc_recycled(area, idx);
	/* Publish the epoch before any consumer can claim this slot again. */
	zcrx_diag_do(area_diag(area), LOCKED_FREE_PUBLISH,
		     /* A claim acquiring FREE must observe the new epoch. */
		     smp_store_release(&area->kmem->state[idx], IO_ZCRX_KSLOT_FREE));
	io_zcrx_slot_hints_push(area, &idx, 1, NULL);
}

/* Track fast publishers locally so a cold scanner cannot miss a return behind
 * its cursor and report false exhaustion. No global counter or private stock.
 * A saturated local sequence never wraps: future returns use alloc_lock.
 */
static bool io_zcrx_slot_fast_publish(struct io_zcrx_area *area, u32 idx)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	struct page *page = area->mem.pages[idx];
	struct io_zcrx_slot_cpu *local;
	struct io_zcrx_slot_cache *cache;
	bool irq = in_serving_softirq(), published = false;
	u64 seq;

	/* An odd publisher must not be preempted by its own cold reader. RT
	 * local locks stay preemptible, so retain locked publication there.
	 */
	if (IS_ENABLED(CONFIG_PREEMPT_RT) || IS_ENABLED(CONFIG_GENERIC_ATOMIC64) ||
	    in_hardirq() || in_nmi()) {
		io_zcrx_slot_stat(IO_ZCRX_S_CONTEXT, 1);
		zcrx_diag(maio_diag(kmem), FAST_CONTEXT, 0);
		return false;
	}
	rcu_read_lock();
	if (irq) {
		local_lock_nested_bh(&kmem->cpu->irq_lock);
		zcrx_diag(maio_diag(kmem), FAST_IRQ_LOCK, 0);
	} else {
		local_bh_disable();
		zcrx_diag(maio_diag(kmem), FAST_BH_DISABLE, 0);
		local_lock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), FAST_TASK_LOCK, 0);
	}
	local = this_cpu_ptr(kmem->cpu);
	cache = irq ? &local->irq : &local->task;
	if (!io_zcrx_slot_op_begin(kmem, cache, &seq, false))
		goto out;
	if (zcrx_diag_cas(maio_diag(kmem), FAST_RETURN_CAS, cmpxchg,
			  &kmem->state[idx], IO_ZCRX_KSLOT_OWNED,
			  IO_ZCRX_KSLOT_RETURNING) != IO_ZCRX_KSLOT_OWNED)
		goto finish;
	/* Slow returns queue as OWNED, not RETURNING. Recheck after reservation:
	 * an ordinary hold/GC claim may have appeared since the cheap prefilter.
	 */
	if (unlikely(zcrx_diag_read(maio_diag(kmem), FAST_CLOSED_READ, READ_ONCE(kmem->closed)) ||
		     zcrx_diag_read(maio_diag(kmem), FAST_OWNER_READ,
				    READ_ONCE(kmem->gc_slots[idx].owner)) ||
		     !io_zcrx_kmem_page_is_quiet(kmem, page))) {
		/* Finish the reservation before a GC begin can acquire OWNED. */
		zcrx_diag_do(maio_diag(kmem), FAST_UNRESERVE,
			     /* End reservation before any GC claim can acquire OWNED. */
			     smp_store_release(&kmem->state[idx], IO_ZCRX_KSLOT_OWNED));
		goto finish;
	}
	zcrx_diag_do(maio_diag(kmem), FAST_PUBLISH_WRITE,
		     WRITE_ONCE(cache->published,
				zcrx_diag_read(maio_diag(kmem), FAST_PUBLISH_READ,
					       READ_ONCE(cache->published)) + 1));
	io_zcrx_stock_set(kmem, idx);
	io_zcrx_gc_recycled(area, idx);
	/* Epoch precedes FREE; a successful claim acquires it. */
	zcrx_diag_do(maio_diag(kmem), FAST_FREE_PUBLISH,
		     /* Epoch and claim delta precede FREE acquisition. */
		     smp_store_release(&kmem->state[idx], IO_ZCRX_KSLOT_FREE));
	io_zcrx_cache_return(kmem, cache, idx);
	published = true;
finish:
	/* End every reservation before queueing for alloc_lock. */
	zcrx_diag_do(maio_diag(kmem), FAST_SEQ_EVEN,
		     atomic64_set_release(&cache->publish_seq, seq + 2));
out:
	if (irq) {
		zcrx_diag(maio_diag(kmem), FAST_IRQ_UNLOCK, 0);
		local_unlock_nested_bh(&kmem->cpu->irq_lock);
	} else {
		zcrx_diag(maio_diag(kmem), FAST_TASK_UNLOCK, 0);
		local_unlock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), FAST_BH_ENABLE, 0);
		local_bh_enable();
	}
	rcu_read_unlock();
	return published;
}

/*
 * Give a slot back to the area. It becomes FREE if no outsider holds
 * its page, and to limbo otherwise. The slot must be owned: a pool owned it,
 * or it was a copy page. A closed area releases the page instead.
 */
void io_zcrx_kmem_return_slot(struct io_zcrx_area *area, u32 idx)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	struct page *page = area->mem.pages[idx];
	bool release = false, reserved;

	io_zcrx_slot_stat(IO_ZCRX_S_RETURN, 1);
	zcrx_diag(maio_diag(kmem), RETURN, 1);
	io_zcrx_kmem_mark_rx(kmem);
	if (likely(!zcrx_diag_read(maio_diag(kmem), RETURN_CLOSED_READ, READ_ONCE(kmem->closed)) &&
		   !zcrx_diag_read(maio_diag(kmem), RETURN_OWNER_READ,
				    READ_ONCE(kmem->gc_slots[idx].owner)) &&
		   io_zcrx_kmem_page_is_quiet(kmem, page) &&
		   io_zcrx_slot_fast_publish(area, idx))) {
		io_zcrx_slot_stat(IO_ZCRX_S_QUIET, 1);
		zcrx_diag(maio_diag(kmem), RETURN_FAST_QUIET, 1);
		return;
	}

	scoped_guard(spinlock_bh, &area->ifq->alloc_lock) {
		zcrx_diag(maio_diag(kmem), RETURN_LOCK, 0);
		/* No externally visible RETURNING while waiting for this lock. */
		reserved = zcrx_diag_cas(maio_diag(kmem), RETURN_CAS, cmpxchg,
					 &kmem->state[idx], IO_ZCRX_KSLOT_OWNED,
					 IO_ZCRX_KSLOT_RETURNING) == IO_ZCRX_KSLOT_OWNED;
		if (WARN_ON_ONCE(!reserved))
			return;
		if (kmem->gc_slots[idx].owner) {
			io_zcrx_slot_stat(IO_ZCRX_S_GC, 1);
			zcrx_diag(maio_diag(kmem), RETURN_GC, 1);
		}
		release = kmem->closed;
		if (release) {
			io_zcrx_slot_stat(IO_ZCRX_S_CLOSED, 1);
			zcrx_diag(maio_diag(kmem), RETURN_CLOSED, 1);
			zcrx_diag_do(maio_diag(kmem), STATE_GONE_WRITE,
				     WRITE_ONCE(kmem->state[idx], IO_ZCRX_KSLOT_GONE));
		} else if (io_zcrx_kmem_page_is_quiet(kmem, page)) {
			io_zcrx_slot_stat(IO_ZCRX_S_QUIET, 1);
			zcrx_diag(maio_diag(kmem), RETURN_QUIET, 1);
			io_zcrx_slot_publish(area, idx);
		} else {
			io_zcrx_slot_stat(IO_ZCRX_S_LIMBO, 1);
			zcrx_diag(maio_diag(kmem), RETURN_LIMBO, 1);
			zcrx_diag_do(maio_diag(kmem), STATE_LIMBO_WRITE,
				     WRITE_ONCE(kmem->state[idx], IO_ZCRX_KSLOT_LIMBO));
			io_zcrx_limbo_push(area, idx);
			io_zcrx_maio_stat_add(area->ifq,
					      offsetof(struct zcrx_stats, limbo_enter), 1);
		}
	}
	/* An outsider that still holds the page frees it. */
	if (release)
		zcrx_diag_do(maio_diag(kmem), RETURN_PAGE_PUT, put_page(page));
}

static u32 io_zcrx_slot_fast_publish_batch(struct io_zcrx_area *area,
					   const u32 *idxs, u32 nr, u32 *slow)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	struct io_zcrx_slot_cpu *local;
	struct io_zcrx_slot_cache *cache;
	bool irq = in_serving_softirq();
	u32 i, nr_slow = 0, published = 0;
	u64 seq;

	if (IS_ENABLED(CONFIG_PREEMPT_RT) || IS_ENABLED(CONFIG_GENERIC_ATOMIC64) ||
	    in_hardirq() || in_nmi()) {
		io_zcrx_slot_stat(IO_ZCRX_S_CONTEXT, nr);
		zcrx_diag(maio_diag(kmem), FAST_CONTEXT, 0);
		memcpy(slow, idxs, nr * sizeof(*idxs));
		return nr;
	}
	rcu_read_lock();
	if (irq) {
		local_lock_nested_bh(&kmem->cpu->irq_lock);
		zcrx_diag(maio_diag(kmem), FAST_IRQ_LOCK, 0);
	} else {
		local_bh_disable();
		zcrx_diag(maio_diag(kmem), FAST_BH_DISABLE, 0);
		local_lock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), FAST_TASK_LOCK, 0);
	}
	local = this_cpu_ptr(kmem->cpu);
	cache = irq ? &local->irq : &local->task;
	if (!io_zcrx_slot_op_begin(kmem, cache, &seq, false)) {
		memcpy(slow, idxs, nr * sizeof(*idxs));
		nr_slow = nr;
		goto out;
	}
	io_zcrx_kmem_mark_rx(kmem);
	for (i = 0; i < nr; i++) {
		u32 idx = idxs[i];
		struct page *page = area->mem.pages[idx];

		if (unlikely(zcrx_diag_read(maio_diag(kmem), RETURN_CLOSED_READ,
					    READ_ONCE(kmem->closed)) ||
			     zcrx_diag_read(maio_diag(kmem), RETURN_OWNER_READ,
					    READ_ONCE(kmem->gc_slots[idx].owner)) ||
			     !io_zcrx_kmem_page_is_quiet(kmem, page))) {
			slow[nr_slow++] = idx;
			continue;
		}
		if (zcrx_diag_cas(maio_diag(kmem), FAST_RETURN_CAS, cmpxchg,
				  &kmem->state[idx], IO_ZCRX_KSLOT_OWNED,
				  IO_ZCRX_KSLOT_RETURNING) != IO_ZCRX_KSLOT_OWNED) {
			slow[nr_slow++] = idx;
			continue;
		}
		if (unlikely(zcrx_diag_read(maio_diag(kmem), FAST_CLOSED_READ,
					    READ_ONCE(kmem->closed)) ||
			     zcrx_diag_read(maio_diag(kmem), FAST_OWNER_READ,
					    READ_ONCE(kmem->gc_slots[idx].owner)) ||
			     !io_zcrx_kmem_page_is_quiet(kmem, page))) {
			zcrx_diag_do(maio_diag(kmem), FAST_UNRESERVE,
				     /* End reservation before any GC claim acquires OWNED. */
				     smp_store_release(&kmem->state[idx],
						       IO_ZCRX_KSLOT_OWNED));
			slow[nr_slow++] = idx;
			continue;
		}
		io_zcrx_stock_set(kmem, idx);
		io_zcrx_gc_recycled(area, idx);
		zcrx_diag_do(maio_diag(kmem), FAST_FREE_PUBLISH,
			     /* Epoch and stock update precede FREE acquisition. */
			     smp_store_release(&kmem->state[idx],
					       IO_ZCRX_KSLOT_FREE));
		io_zcrx_cache_return(kmem, cache, idx);
		published++;
	}
	if (published) {
		zcrx_diag_do(maio_diag(kmem), FAST_PUBLISH_WRITE,
			     WRITE_ONCE(cache->published,
					zcrx_diag_read(maio_diag(kmem),
						       FAST_PUBLISH_READ,
						       READ_ONCE(cache->published)) +
					published));
	}
	zcrx_diag_do(maio_diag(kmem), FAST_SEQ_EVEN,
		     atomic64_set_release(&cache->publish_seq, seq + 2));
out:
	if (irq) {
		zcrx_diag(maio_diag(kmem), FAST_IRQ_UNLOCK, 0);
		local_unlock_nested_bh(&kmem->cpu->irq_lock);
	} else {
		zcrx_diag(maio_diag(kmem), FAST_TASK_UNLOCK, 0);
		local_unlock(&kmem->cpu->task_lock);
		zcrx_diag(maio_diag(kmem), FAST_BH_ENABLE, 0);
		local_bh_enable();
	}
	rcu_read_unlock();
	return nr_slow;
}

void io_zcrx_kmem_return_slots(struct io_zcrx_area *area, const u32 *idxs,
			       u32 nr)
{
	u32 slow[32];
	u32 pos = 0;

	if (!nr)
		return;
	if (nr == 1) {
		io_zcrx_kmem_return_slot(area, idxs[0]);
		return;
	}
	while (pos < nr) {
		u32 chunk = min_t(u32, nr - pos, ARRAY_SIZE(slow));
		u32 nr_slow, published, i;

		nr_slow = io_zcrx_slot_fast_publish_batch(area, &idxs[pos],
							  chunk, slow);
		published = chunk - nr_slow;
		if (published) {
			io_zcrx_slot_stat(IO_ZCRX_S_RETURN, published);
			io_zcrx_slot_stat(IO_ZCRX_S_QUIET, published);
			zcrx_diag(area_diag(area), RETURN, published);
			zcrx_diag(area_diag(area), RETURN_FAST_QUIET, published);
		}
		for (i = 0; i < nr_slow; i++)
			io_zcrx_kmem_return_slot(area, slow[i]);
		pos += chunk;
	}
}

/**
 * io_zcrx_kmem_close() - release the pages of an instance without users
 * @area:	the area of a MAIO instance
 *
 * The area has no user left: no ring or file holds the instance, and no store
 * binds it. The provider is off every queue, and the users gave their slots
 * back. Page pools, socket buffers and objects can still hold pages. A pool
 * keeps the instance until all its pages are back, and that can take long:
 * virtio_net leaves the buffers that a pool posted in the ring until the
 * device fills them. Release every page that the area holds now, and each
 * page that comes back later, so that the instance keeps only the pages that
 * are still out. A page in limbo lives on until its outsider drops it.
 *
 * A device can still reach the pages of an area that is mapped for DMA, so
 * they stay until io_zcrx_ifq_free() unmaps the area. A device that uses the
 * DMA API takes its buffers back when its queue stops, so its pools go soon.
 *
 * The caller holds ->pp_lock, which keeps the mapping as it is.
 */
void io_zcrx_kmem_close(struct io_zcrx_area *area)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	u32 i, nr = 0;

	lockdep_assert_held(&area->ifq->pp_lock);
	zcrx_diag(maio_diag(kmem), CLOSE, 0);

	if (area->is_mapped)
		return;

	scoped_guard(spinlock_bh, &area->ifq->alloc_lock) {
		zcrx_diag(maio_diag(kmem), CLOSE_LOCK, 0);
		zcrx_diag_do(maio_diag(kmem), CLOSE_WRITE, WRITE_ONCE(kmem->closed, true));
	}
	/*
	 * Wait for all in-flight RCU read-side io_zcrx_slot_fast_publish()
	 * sections to complete before sweeping FREE slots. Any subsequent
	 * fast return observes kmem->closed and falls back to alloc_lock.
	 */
	synchronize_rcu();

	scoped_guard(spinlock_bh, &area->ifq->alloc_lock) {
		for (i = 0; i < area->nia.num_niovs; i++)
			if (zcrx_diag_cas(maio_diag(kmem), CLOSE_CAS, cmpxchg,
					  &kmem->state[i], IO_ZCRX_KSLOT_FREE,
					  IO_ZCRX_KSLOT_GONE) == IO_ZCRX_KSLOT_FREE)
				area->freelist[nr++] = i;
		while (kmem->limbo_count) {
			u32 idx = io_zcrx_limbo_pop(area);

			zcrx_diag_do(maio_diag(kmem), CLOSE_LIMBO_GONE,
				     WRITE_ONCE(kmem->state[idx], IO_ZCRX_KSLOT_GONE));
			area->freelist[nr++] = idx;
		}
	}

	/* The area is closed and empty, so no one else reads these entries. */
	for (i = 0; i < nr; i++) {
		zcrx_diag_do(maio_diag(kmem), CLOSE_PAGE_PUT,
			     put_page(area->mem.pages[area->freelist[i]]));
		cond_resched();
	}
}

/*
 * The refill ring dropped the last pool reference of a slot whose page is not
 * quiet, and @pp, the pool that refills, owns the page. The page must not go
 * to the device. Let @pp release it to the provider, which parks the slot in
 * limbo, as for a page that a pool releases.
 *
 * The caller is filling the alloc cache of @pp. The pool would recycle the page
 * into that cache if the page had no reference but the area's when the pool
 * looks, for example if the outsider and the mapping left after the test. The
 * reference that the function holds across the put prevents that, so the page
 * always takes the release path.
 */
void io_zcrx_kmem_park_slot(struct page_pool *pp, struct io_zcrx_area *area,
			    u32 idx)
{
	struct page *page = area->mem.pages[idx];

	zcrx_diag_do(area_diag(area), PARK_PAGE_GET, get_page(page));
	page_pool_put_unrefed_netmem(pp, page_to_netmem(page), -1, false);
	zcrx_diag_do(area_diag(area), PARK_PAGE_PUT, put_page(page));
}

/*
 * Publish ready pages from limbo as FREE, up to @want. Look at no more than
 * @scan entries, capped at one IO_ZCRX_LIMBO_SCAN chunk and the current queue.
 */
static void io_zcrx_kmem_reclaim(struct io_zcrx_area *area, unsigned int want,
				 unsigned int scan)
{
	struct io_zcrx_kmem *kmem = area->kmem;

	lockdep_assert_held(&area->ifq->alloc_lock);
	scan = min3(scan, kmem->limbo_count, (u32)IO_ZCRX_LIMBO_SCAN);

	while (scan-- && want) {
		u32 idx = io_zcrx_limbo_pop(area);

		if (io_zcrx_kmem_page_is_quiet(kmem, area->mem.pages[idx])) {
			io_zcrx_slot_publish(area, idx);
			io_zcrx_maio_stat_add(area->ifq,
					      offsetof(struct zcrx_stats, limbo_leave), 1);
			want--;
		} else {
			io_zcrx_limbo_push(area, idx);
		}
	}
}

/*
 * These primitives establish only the provider half of a GC handoff. The
 * caller must initially hold an ifq reference and independently prove that all
 * backing roots it releases belong to its cohort. In particular, neither an
 * epoch nor a quiet snapshot proves exclusive ownership of pool references.
 *
 * Hold one ordinary reference across the last pool put. This forces the page
 * out of pool caches and into the area's limbo. It must remain held until the
 * slot is actually LIMBO; an unreturned non-GC pool reference could otherwise
 * later recycle directly to a pool cache, without advancing the area epoch.
 *
 * begin takes its own ifq reference, but no area-user reference. Area closure
 * can therefore proceed without waiting for the token. end relinquishes the
 * quarantine page reference after provider return, not the ifq reference:
 * complete retains the metadata until an actual recycle has been observed.
 * A closed area reports -ESHUTDOWN instead; abort releases the token without
 * claiming recycling. Neither operation waits for external page holders.
 *
 * Token storage is single-owner and must not be copied, moved, or concurrently
 * operated on. The slot's owner pointer and monotonically increasing claim
 * generation reject stale claims, independently of the recycle epoch. Both
 * counters saturate: exhaustion refuses a new claim rather than wrapping.
 * The caller holds neither alloc_lock nor the refill-ring lock. Operations
 * that dispose of the token can perform final ifq teardown and run in process
 * context outside socket/spin locks.
 *
 * begin returns -EAGAIN, without changing the token or taking references, if
 * a provider return is transiently RETURNING. The collector must keep the
 * cohort/units and requeue at the same wave's tail, at most two retries, not
 * its held-only timer. Every other begin failure retains its permanent code.
 */
int io_zcrx_maio_gc_quarantine_begin(struct io_zcrx_ifq *ifq,
				     struct page *page, struct io_zcrx_gc_token *token)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct io_zcrx_kmem *kmem = area->kmem;
	struct io_zcrx_gc_slot *slot;
	u32 idx, state;

	if (!token || !io_zcrx_kmem_lookup(area, page, &idx))
		return -EINVAL;
	if (token->ifq)
		return -EBUSY;
	zcrx_diag(maio_diag(kmem), GC_BEGIN, 0);
	guard(spinlock_bh)(&ifq->alloc_lock);
	zcrx_diag(maio_diag(kmem), GC_BEGIN_LOCK, 0);
	if (!zcrx_diag_read(maio_diag(kmem), GC_BEGIN_USERS_READ,
			    refcount_read(&ifq->maio_users)) || kmem->closed ||
	    zcrx_diag_read(maio_diag(kmem), GC_BEGIN_GONE_READ,
			   READ_ONCE(kmem->state[idx])) == IO_ZCRX_KSLOT_GONE)
		return -ESHUTDOWN;
	state = zcrx_diag_read(maio_diag(kmem), GC_BEGIN_STATE_READ, READ_ONCE(kmem->state[idx]));
	if (state == IO_ZCRX_KSLOT_RETURNING)
		return -EAGAIN;
	if (state != IO_ZCRX_KSLOT_OWNED && state != IO_ZCRX_KSLOT_LIMBO)
		return -EINVAL;
	slot = &kmem->gc_slots[idx];
	if (slot->owner)
		return -EBUSY;
	if (zcrx_diag_read(maio_diag(kmem), GC_BEGIN_EPOCH_CHECK,
			   atomic64_read(&slot->recycle_epoch)) == U64_MAX ||
	    slot->claim_generation == U64_MAX)
		return -EOVERFLOW;
	/* Exclude a lockless return while installing the quarantine reference.
	 * LIMBO already has exclusive ownership under alloc_lock.
	 */
	if (state == IO_ZCRX_KSLOT_OWNED) {
		u32 seen = zcrx_diag_cas(maio_diag(kmem), GC_BEGIN_CAS, cmpxchg,
					&kmem->state[idx], state, IO_ZCRX_KSLOT_RETURNING);

		if (seen != state)
			return seen == IO_ZCRX_KSLOT_RETURNING ? -EAGAIN : -EINVAL;
	}
	zcrx_diag_do(maio_diag(kmem), GC_TOKEN_PAGE_GET, get_page(page));
	zcrx_diag_do(zcrx_diag_ptr(ifq), GC_TOKEN_GET, refcount_inc(&ifq->refs));
	token->ifq = ifq;
	token->slot = idx;
	token->generation = zcrx_diag_read(maio_diag(kmem), GC_CLAIM_GENERATION,
					   ++slot->claim_generation);
	token->recycle_epoch = zcrx_diag_read(maio_diag(kmem), GC_BEGIN_EPOCH_TOKEN,
					      atomic64_read(&slot->recycle_epoch));
	zcrx_diag_do(maio_diag(kmem), GC_QUARANTINE_WRITE, slot->quarantined = true);
	zcrx_diag_do(maio_diag(kmem), GC_CLAIM_WRITE, WRITE_ONCE(slot->owner, token));
	if (state == IO_ZCRX_KSLOT_OWNED) {
		/* Publish the quarantine reference and token before allowing a return. */
		zcrx_diag_do(maio_diag(kmem), GC_BEGIN_PUBLISH,
			     /* Quarantine and token precede allowing a provider return. */
			     smp_store_release(&kmem->state[idx], state));
	}
	return 0;
}

static bool io_zcrx_gc_token_matches(struct io_zcrx_area *area,
				    struct io_zcrx_gc_token *token)
{
	struct io_zcrx_gc_slot *slot;

	lockdep_assert_held(&area->ifq->alloc_lock);
	if (token->slot >= area->nia.num_niovs)
		return false;
	slot = &area->kmem->gc_slots[token->slot];
	return slot->owner == token && slot->claim_generation == token->generation;
}

int io_zcrx_maio_gc_quarantine_end(struct io_zcrx_gc_token *token)
{
	struct io_zcrx_ifq *ifq = token ? token->ifq : NULL;
	struct io_zcrx_area *area;
	struct io_zcrx_kmem *kmem;
	struct page *page;

	if (!ifq)
		return -EINVAL;
	area = io_zcrx_maio_area(ifq);
	kmem = area->kmem;
	spin_lock_bh(&ifq->alloc_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), GC_FINISH_LOCK, 0);
	if (!io_zcrx_gc_token_matches(area, token) ||
	    !kmem->gc_slots[token->slot].quarantined) {
		zcrx_diag(maio_diag(kmem), GC_END_INVALID_UNLOCK, 0);
		spin_unlock_bh(&ifq->alloc_lock);
		return -EINVAL;
	}
	if (!zcrx_diag_read(maio_diag(kmem), GC_END_USERS_READ,
			    refcount_read(&ifq->maio_users)) || kmem->closed) {
		zcrx_diag(maio_diag(kmem), GC_END_CLOSED_UNLOCK, 0);
		spin_unlock_bh(&ifq->alloc_lock);
		return -ESHUTDOWN;
	}
	if (zcrx_diag_read(maio_diag(kmem), GC_END_STATE_READ,
			   READ_ONCE(kmem->state[token->slot])) != IO_ZCRX_KSLOT_LIMBO) {
		zcrx_diag(maio_diag(kmem), GC_END_WAIT_UNLOCK, 0);
		spin_unlock_bh(&ifq->alloc_lock);
		return -EAGAIN;
	}
	page = area->mem.pages[token->slot];
	kmem->gc_slots[token->slot].quarantined = false;
	zcrx_diag(maio_diag(kmem), GC_FINISH_WRITE, 1);
	zcrx_diag(maio_diag(kmem), GC_END_UNLOCK, 0);
	spin_unlock_bh(&ifq->alloc_lock);
	zcrx_diag_do(maio_diag(kmem), GC_END_PAGE_PUT, put_page(page));
	return 0;
}

/* Return 1 only after actual recycling; 0 means the token still owns its ref. */
int io_zcrx_maio_gc_complete(struct io_zcrx_gc_token *token)
{
	struct io_zcrx_ifq *ifq = token ? token->ifq : NULL;
	struct io_zcrx_area *area;
	struct io_zcrx_gc_slot *slot;
	int ret = 0;

	if (!ifq)
		return -EINVAL;
	area = io_zcrx_maio_area(ifq);
	scoped_guard(spinlock_bh, &ifq->alloc_lock) {
		zcrx_diag(zcrx_diag_ptr(ifq), GC_COMPLETE_LOCK, 0);
		if (!io_zcrx_gc_token_matches(area, token))
			return -EINVAL;
		slot = &area->kmem->gc_slots[token->slot];
		if (!zcrx_diag_read(area_diag(area), GC_COMPLETE_USERS_READ,
				    refcount_read(&ifq->maio_users)) || area->kmem->closed)
			return -ESHUTDOWN;
		if (!slot->quarantined &&
		    zcrx_diag_read(zcrx_diag_ptr(ifq), GC_COMPLETE_EPOCH,
				   atomic64_read(&slot->recycle_epoch)) > token->recycle_epoch) {
			zcrx_diag_do(zcrx_diag_ptr(ifq), GC_COMPLETE_WRITE,
				     WRITE_ONCE(slot->owner, NULL));
			token->ifq = NULL;
			ret = 1;
		}
	}
	if (ret)
		io_put_zcrx_ifq(ifq);
	return ret;
}

/* Abandon observation without claiming recycling or returning a pool ref. */
int io_zcrx_maio_gc_quarantine_abort(struct io_zcrx_gc_token *token)
{
	struct io_zcrx_ifq *ifq = token ? token->ifq : NULL;
	struct io_zcrx_area *area;
	struct io_zcrx_gc_slot *slot;
	struct page *page = NULL;

	if (!ifq)
		return -EINVAL;
	area = io_zcrx_maio_area(ifq);
	scoped_guard(spinlock_bh, &ifq->alloc_lock) {
		zcrx_diag(zcrx_diag_ptr(ifq), GC_ABORT_LOCK, 0);
		if (!io_zcrx_gc_token_matches(area, token))
			return -EINVAL;
		slot = &area->kmem->gc_slots[token->slot];
		if (slot->quarantined)
			page = area->mem.pages[token->slot];
		zcrx_diag_do(zcrx_diag_ptr(ifq), GC_ABORT_QUARANTINE, slot->quarantined = false);
		zcrx_diag_do(zcrx_diag_ptr(ifq), GC_ABORT_WRITE, WRITE_ONCE(slot->owner, NULL));
		token->ifq = NULL;
	}
	if (page)
		zcrx_diag_do(area_diag(area), GC_ABORT_PAGE_PUT, put_page(page));
	io_put_zcrx_ifq(ifq);
	return 0;
}

int io_zcrx_maio_gc_recycle_epoch(struct io_zcrx_ifq *ifq,
				  struct page *page, u64 *epoch)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	u32 idx;

	if (!epoch || !io_zcrx_kmem_lookup(area, page, &idx))
		return -EINVAL;
	guard(spinlock_bh)(&ifq->alloc_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), GC_QUERY_LOCK, 0);
	*epoch = zcrx_diag_read(area_diag(area), GC_EPOCH_QUERY,
				atomic64_read(&area->kmem->gc_slots[idx].recycle_epoch));
	return 0;
}

void io_zcrx_maio_gc_reclaim(struct io_zcrx_ifq *ifq)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);

	guard(spinlock_bh)(&ifq->alloc_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), GC_RECLAIM_LOCK, 0);
	zcrx_diag(zcrx_diag_ptr(ifq), GC_RECLAIM, 0);
	if (!area->kmem->closed)
		io_zcrx_kmem_reclaim(area, IO_ZCRX_LIMBO_SCAN, IO_ZCRX_LIMBO_SCAN);
}

#define IO_ZCRX_GC_BATCH	64

void io_zcrx_maio_gc_quarantine_begin_batch(struct io_zcrx_ifq *ifq,
					    const u32 *slots,
					    struct io_zcrx_gc_token **tokens,
					    int *rets, u32 nr)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct io_zcrx_kmem *kmem = area->kmem;
	u32 i, token_refs = 0;
	bool closed;

	if (!nr)
		return;
	zcrx_diag(maio_diag(kmem), GC_BEGIN, 0);
	guard(spinlock_bh)(&ifq->alloc_lock);
	zcrx_diag(maio_diag(kmem), GC_BEGIN_LOCK, 0);
	closed = !zcrx_diag_read(maio_diag(kmem), GC_BEGIN_USERS_READ,
				 refcount_read(&ifq->maio_users)) ||
		 kmem->closed;
	for (i = 0; i < nr; i++) {
		struct io_zcrx_gc_token *token = tokens[i];
		struct io_zcrx_gc_slot *slot;
		u32 idx = slots[i];
		u32 state;

		if (!token || idx >= area->nia.num_niovs) {
			rets[i] = -EINVAL;
			continue;
		}
		if (token->ifq) {
			rets[i] = -EBUSY;
			continue;
		}
		state = zcrx_diag_read(maio_diag(kmem), GC_BEGIN_STATE_READ,
				       READ_ONCE(kmem->state[idx]));
		if (closed || state == IO_ZCRX_KSLOT_GONE) {
			rets[i] = -ESHUTDOWN;
			continue;
		}
		if (state == IO_ZCRX_KSLOT_RETURNING) {
			rets[i] = -EAGAIN;
			continue;
		}
		if (state != IO_ZCRX_KSLOT_OWNED && state != IO_ZCRX_KSLOT_LIMBO) {
			rets[i] = -EINVAL;
			continue;
		}
		slot = &kmem->gc_slots[idx];
		if (slot->owner) {
			rets[i] = -EBUSY;
			continue;
		}
		if (zcrx_diag_read(maio_diag(kmem), GC_BEGIN_EPOCH_CHECK,
				   atomic64_read(&slot->recycle_epoch)) == U64_MAX ||
		    slot->claim_generation == U64_MAX) {
			rets[i] = -EOVERFLOW;
			continue;
		}
		if (state == IO_ZCRX_KSLOT_OWNED) {
			u32 seen = zcrx_diag_cas(maio_diag(kmem), GC_BEGIN_CAS, cmpxchg,
						 &kmem->state[idx], state,
						 IO_ZCRX_KSLOT_RETURNING);

			if (seen != state) {
				rets[i] = seen == IO_ZCRX_KSLOT_RETURNING ?
					  -EAGAIN : -EINVAL;
				continue;
			}
		}
		zcrx_diag_do(maio_diag(kmem), GC_TOKEN_PAGE_GET,
			     get_page(area->mem.pages[idx]));
		token->ifq = ifq;
		token->slot = idx;
		token->generation = zcrx_diag_read(maio_diag(kmem), GC_CLAIM_GENERATION,
						   ++slot->claim_generation);
		token->recycle_epoch = zcrx_diag_read(maio_diag(kmem), GC_BEGIN_EPOCH_TOKEN,
						      atomic64_read(&slot->recycle_epoch));
		zcrx_diag_do(maio_diag(kmem), GC_QUARANTINE_WRITE, slot->quarantined = true);
		zcrx_diag_do(maio_diag(kmem), GC_CLAIM_WRITE, WRITE_ONCE(slot->owner, token));
		if (state == IO_ZCRX_KSLOT_OWNED)
			zcrx_diag_do(maio_diag(kmem), GC_BEGIN_PUBLISH,
				     /* Quarantine and token precede allowing a provider return. */
				     smp_store_release(&kmem->state[idx], state));
		token_refs++;
		rets[i] = 0;
	}
	if (token_refs)
		zcrx_diag_do(zcrx_diag_ptr(ifq), GC_TOKEN_GET,
			     refcount_add(token_refs, &ifq->refs));
}

void io_zcrx_maio_gc_quarantine_end_batch(struct io_zcrx_ifq *ifq,
					  struct io_zcrx_gc_token **tokens,
					  int *rets, u32 nr)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct io_zcrx_kmem *kmem = area->kmem;
	struct page *pages[IO_ZCRX_GC_BATCH];
	u32 off = 0;

	while (off < nr) {
		u32 chunk = min(nr - off, (u32)IO_ZCRX_GC_BATCH);
		u32 i, nr_put = 0;
		bool closed;

		spin_lock_bh(&ifq->alloc_lock);
		zcrx_diag(zcrx_diag_ptr(ifq), GC_FINISH_LOCK, 0);
		closed = !zcrx_diag_read(maio_diag(kmem), GC_END_USERS_READ,
					 refcount_read(&ifq->maio_users)) ||
			 kmem->closed;
		for (i = 0; i < chunk; i++) {
			struct io_zcrx_gc_token *token = tokens[off + i];

			if (!token || token->ifq != ifq ||
			    !io_zcrx_gc_token_matches(area, token) ||
			    !kmem->gc_slots[token->slot].quarantined) {
				rets[off + i] = -EINVAL;
				continue;
			}
			if (closed) {
				rets[off + i] = -ESHUTDOWN;
				continue;
			}
			if (zcrx_diag_read(maio_diag(kmem), GC_END_STATE_READ,
					   READ_ONCE(kmem->state[token->slot])) !=
			    IO_ZCRX_KSLOT_LIMBO) {
				rets[off + i] = -EAGAIN;
				continue;
			}
			pages[nr_put++] = area->mem.pages[token->slot];
			kmem->gc_slots[token->slot].quarantined = false;
			zcrx_diag(maio_diag(kmem), GC_FINISH_WRITE, 1);
			rets[off + i] = 0;
		}
		zcrx_diag(maio_diag(kmem), GC_END_UNLOCK, 0);
		spin_unlock_bh(&ifq->alloc_lock);

		for (i = 0; i < nr_put; i++)
			zcrx_diag_do(maio_diag(kmem), GC_END_PAGE_PUT, put_page(pages[i]));
		off += chunk;
	}
}

void io_zcrx_maio_gc_complete_batch(struct io_zcrx_ifq *ifq,
				    struct io_zcrx_gc_token **tokens,
				    bool *completed, u32 nr, bool reclaim)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	u32 i, puts = 0;
	bool closed;

	if (!nr && !reclaim)
		return;
	scoped_guard(spinlock_bh, &ifq->alloc_lock) {
		if (reclaim) {
			zcrx_diag(zcrx_diag_ptr(ifq), GC_RECLAIM_LOCK, 0);
			zcrx_diag(zcrx_diag_ptr(ifq), GC_RECLAIM, 0);
			if (!area->kmem->closed)
				io_zcrx_kmem_reclaim(area, IO_ZCRX_LIMBO_SCAN,
						     IO_ZCRX_LIMBO_SCAN);
		}
		zcrx_diag(zcrx_diag_ptr(ifq), GC_COMPLETE_LOCK, 0);
		closed = !zcrx_diag_read(area_diag(area), GC_COMPLETE_USERS_READ,
					 refcount_read(&ifq->maio_users)) ||
			 area->kmem->closed;
		for (i = 0; i < nr; i++) {
			struct io_zcrx_gc_token *token = tokens[i];
			struct io_zcrx_gc_slot *slot;

			completed[i] = false;
			if (closed || !token || token->ifq != ifq ||
			    !io_zcrx_gc_token_matches(area, token))
				continue;
			slot = &area->kmem->gc_slots[token->slot];
			if (!slot->quarantined &&
			    zcrx_diag_read(zcrx_diag_ptr(ifq), GC_COMPLETE_EPOCH,
					   atomic64_read(&slot->recycle_epoch)) >
			    token->recycle_epoch) {
				zcrx_diag_do(zcrx_diag_ptr(ifq), GC_COMPLETE_WRITE,
					     WRITE_ONCE(slot->owner, NULL));
				token->ifq = NULL;
				completed[i] = true;
				puts++;
			}
		}
	}
	if (puts) {
		if (puts > 1)
			WARN_ON_ONCE(refcount_sub_and_test(puts - 1, &ifq->refs));
		io_put_zcrx_ifq(ifq);
	}
}

/*
 * Map the area for DMA for the device of the first pool that maps DMA. A
 * later pool must use the same device. A page keeps its DMA address until
 * the area is unmapped, so the pools of all queues share one mapping.
 */
int io_zcrx_kmem_map(struct io_zcrx_ifq *ifq, struct device *dev)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct sg_table *sgt = &area->mem.page_sg_table;
	u32 nr = area->nia.num_niovs;
	struct scatterlist *sg;
	unsigned int max_seg;
	u32 idx = 0;
	int i, ret;

	zcrx_diag_migrate_begin(zcrx_diag_ptr(ifq));
	guard(mutex)(&ifq->pp_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), MAP_LOCK, 0);
	zcrx_diag_migrate_end(zcrx_diag_ptr(ifq));

	if (area->is_mapped)
		return ifq->dev == dev ? 0 : -EOPNOTSUPP;

	/* A segment must not be longer than the device can handle. */
	max_seg = ALIGN_DOWN(dma_get_max_seg_size(dev), PAGE_SIZE);
	if (!max_seg)
		return -EINVAL;
	ret = sg_alloc_table_from_pages_segment(sgt, area->mem.pages, nr, 0,
						(unsigned long)nr << PAGE_SHIFT,
						max_seg, GFP_KERNEL_ACCOUNT);
	if (ret)
		return ret;
	ret = dma_map_sgtable(dev, sgt, DMA_FROM_DEVICE, IO_DMA_ATTR);
	zcrx_diag_outcome(zcrx_diag_ptr(ifq), DMA_MAP, ret >= 0, nr);
	if (ret < 0)
		goto err_free_table;

	for_each_sgtable_dma_sg(sgt, sg, i) {
		dma_addr_t dma = sg_dma_address(sg);
		unsigned long sg_len = sg_dma_len(sg);

		if (WARN_ON_ONCE(sg_len % PAGE_SIZE)) {
			ret = -EINVAL;
			goto err_clear;
		}
		while (sg_len && idx < nr) {
			if (net_mp_page_set_dma_addr(area->mem.pages[idx], dma)) {
				ret = -EFAULT;
				goto err_clear;
			}
			sg_len -= PAGE_SIZE;
			dma += PAGE_SIZE;
			idx++;
		}
	}
	if (WARN_ON_ONCE(idx != nr)) {
		ret = -EFAULT;
		goto err_clear;
	}

	area->mem.sgt = sgt;
	get_device(dev);
	ifq->dev = dev;
	area->is_mapped = true;
	return 0;

err_clear:
	while (idx--)
		net_mp_page_set_dma_addr(area->mem.pages[idx], 0);
	zcrx_diag_do(zcrx_diag_ptr(ifq), DMA_ERROR_UNMAP,
		     dma_unmap_sgtable(dev, sgt, DMA_FROM_DEVICE, IO_DMA_ATTR));
err_free_table:
	sg_free_table(sgt);
	return ret;
}

void io_zcrx_kmem_unmap(struct io_zcrx_ifq *ifq, struct io_zcrx_area *area)
{
	u32 i;

	lockdep_assert_held(&ifq->pp_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), UNMAP, area->nia.num_niovs);

	area->is_mapped = false;
	for (i = 0; i < area->nia.num_niovs; i++)
		net_mp_page_set_dma_addr(area->mem.pages[i], 0);
	zcrx_diag_do(zcrx_diag_ptr(ifq), DMA_UNMAP,
		     dma_unmap_sgtable(ifq->dev, &area->mem.page_sg_table,
				       DMA_FROM_DEVICE, IO_DMA_ATTR));
	sg_free_table(&area->mem.page_sg_table);
	area->mem.sgt = NULL;
}

static void io_zcrx_kmem_sync_for_device(struct page_pool *pp,
					 netmem_ref *netmems, unsigned int nr)
{
#if defined(CONFIG_HAS_DMA) && defined(CONFIG_DMA_NEED_SYNC)
	struct device *dev = pp->p.dev;
	unsigned int i;

	if (!pp->dma_sync || !dma_dev_need_sync(dev))
		return;

	for (i = 0; i < nr; i++) {
		dma_addr_t dma_addr = page_pool_get_dma_addr_netmem(netmems[i]);

		__dma_sync_single_for_device(dev, dma_addr + pp->p.offset,
					     pp->p.max_len, pp->p.dma_dir);
	}
#endif
}

/*
 * Record the result of an allocation from the area, by a pool or by a copy.
 * The first allocation that finds the area empty starts an exhaustion
 * episode. It counts the episode and sets *exhausted, so that the caller
 * can tell the application when it has dropped the lock. Any allocation that
 * gets a page ends the episode.
 */
static void io_zcrx_kmem_episode(struct io_zcrx_ifq *ifq, bool got_page,
				 bool *exhausted)
{
	lockdep_assert_held(&ifq->alloc_lock);

	if (got_page) {
		zcrx_diag_do(zcrx_diag_ptr(ifq), EPISODE_SUCCESS_CLEAR,
			     WRITE_ONCE(ifq->maio_exhausted, false));
	} else if (!zcrx_diag_read(zcrx_diag_ptr(ifq), EPISODE_STATE_LOCKED, ifq->maio_exhausted)) {
		zcrx_diag(zcrx_diag_ptr(ifq), EPISODE_START, 0);
		zcrx_diag_do(zcrx_diag_ptr(ifq), EPISODE_WRITE,
			     WRITE_ONCE(ifq->maio_exhausted, true));
		*exhausted = true;
		io_zcrx_maio_stat_add(ifq,
				      offsetof(struct zcrx_stats, exhaust_count), 1);
	}
}

/* A FREE hint can have been taken remotely, or pinned since publication.
 * Claim in one batch, then recheck quiet before assigning a pool or a copy unit.
 */
static unsigned int io_zcrx_kmem_take_batch(struct io_zcrx_area *area,
					    u32 *slots, unsigned int want)
{
	u32 bad[32];
	unsigned int got = 0, tries = 2;

	if (unlikely(!want || zcrx_diag_read(area_diag(area), TAKE_CLOSED_READ,
					     READ_ONCE(area->kmem->closed)) ||
		     io_zcrx_kmem_has_managed_tx(area->kmem)))
		return 0;
	while (got < want && tries--) {
		unsigned int need = want - got;
		unsigned int n, i, out = got, nr_bad = 0;

		n = io_zcrx_slot_hints_take_batch(area, slots + got, need);
		if (!n)
			break;
		for (i = 0; i < n; i++) {
			u32 idx = slots[got + i];

			if (likely(!zcrx_diag_read(area_diag(area), USABLE_CLOSED_READ,
						   READ_ONCE(area->kmem->closed)) &&
				   page_pool_page_is_quiet(area->mem.pages[idx]))) {
				slots[out++] = idx;
			} else {
				bad[nr_bad++] = idx;
				if (unlikely(nr_bad == ARRAY_SIZE(bad))) {
					io_zcrx_kmem_return_slots(area, bad, nr_bad);
					nr_bad = 0;
				}
			}
		}
		if (unlikely(nr_bad))
			io_zcrx_kmem_return_slots(area, bad, nr_bad);
		got = out;
		if (n < need)
			break;
	}
	return got;
}

static bool io_zcrx_kmem_scan_seq(struct io_zcrx_area *area, bool begin)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	unsigned int cpu, context;
	bool stable = true;

	lockdep_assert_held(&area->ifq->alloc_lock);
	for_each_possible_cpu(cpu) {
		struct io_zcrx_slot_cpu *local = per_cpu_ptr(kmem->cpu, cpu);
		struct io_zcrx_slot_cache *cache[] = { &local->task, &local->irq };

		for (context = 0; context < ARRAY_SIZE(cache); context++) {
			u64 seq = zcrx_diag_read(maio_diag(kmem), SCAN_SEQ,
				/* Acquire the fast publisher's completed sequence. */
				atomic64_read_acquire(&cache[context]->publish_seq));
			u32 idx = 2 * cpu + context;

			if (begin)
				kmem->scan_seq[idx] = seq;
			else if (kmem->scan_seq[idx] != seq)
				stable = false;
			if (seq & 1)
				stable = false;
		}
	}
	return stable;
}

/* Only a validated or gated census may prove zero. Modulo-u64 deltas preserve
 * the exact finite (<2^32) inventory even if the locked event counters wrap.
 */
static u64 io_zcrx_stock_count(struct io_zcrx_area *area)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	u64 count = area->nia.num_niovs + kmem->locked_published - kmem->locked_claimed;
	unsigned int cpu;

	lockdep_assert_held(&area->ifq->alloc_lock);
	zcrx_diag(maio_diag(kmem), CENSUS_LOCKED_PUBLISH, 0);
	zcrx_diag(maio_diag(kmem), CENSUS_LOCKED_CLAIM, 0);
	for_each_possible_cpu(cpu) {
		struct io_zcrx_slot_cpu *local = per_cpu_ptr(kmem->cpu, cpu);

		count += zcrx_diag_read(maio_diag(kmem), CENSUS_TASK_PUBLISH,
					READ_ONCE(local->task.published)) -
			 zcrx_diag_read(maio_diag(kmem), CENSUS_TASK_CLAIM,
					READ_ONCE(local->task.claimed));
		count += zcrx_diag_read(maio_diag(kmem), CENSUS_IRQ_PUBLISH,
					READ_ONCE(local->irq.published)) -
			 zcrx_diag_read(maio_diag(kmem), CENSUS_IRQ_CLAIM,
					READ_ONCE(local->irq.claimed));
	}
	return count;
}

static u32 io_zcrx_stock_leaf(struct io_zcrx_kmem *kmem)
{
	u32 level = kmem->stock_levels - 1, idx = 0;

	if (!zcrx_diag_read(maio_diag(kmem), STOCK_ROOT_READ,
			    READ_ONCE(kmem->stock[kmem->stock_off[level]])))
		return U32_MAX;
	while (level) {
		u32 first = idx << IO_ZCRX_STOCK_SHIFT;
		u32 end = min(first + IO_ZCRX_STOCK_FANOUT, kmem->stock_nr[level - 1]);

		level--;
		for (idx = first; idx < end; idx++)
			if (zcrx_diag_read(maio_diag(kmem), STOCK_SCAN_READ,
					   READ_ONCE(kmem->stock[kmem->stock_off[level] + idx])))
				break;
		if (idx == end)
			return U32_MAX;
	}
	return idx;
}

static void io_zcrx_stock_clear(struct io_zcrx_kmem *kmem, u32 idx)
{
	u32 level;

	for (level = 0; level < kmem->stock_levels; level++) {
		u32 first, end, i;

		zcrx_diag_do(maio_diag(kmem), STOCK_CLEAR,
			     WRITE_ONCE(kmem->stock[kmem->stock_off[level] + idx], 0));
		if (level + 1 == kmem->stock_levels)
			break;
		idx >>= IO_ZCRX_STOCK_SHIFT;
		first = idx << IO_ZCRX_STOCK_SHIFT;
		end = min(first + IO_ZCRX_STOCK_FANOUT, kmem->stock_nr[level]);
		for (i = first; i < end; i++)
			if (zcrx_diag_read(maio_diag(kmem), STOCK_CLEAR_READ,
					   READ_ONCE(kmem->stock[kmem->stock_off[level] + i])))
				return;
	}
}

static unsigned int
io_zcrx_stock_take_leaf(struct io_zcrx_area *area, u32 *slots, unsigned int want, bool gated)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	u32 leaf = io_zcrx_stock_leaf(kmem), idx, end, reads = 0;
	u32 hints[IO_ZCRX_SLOT_HINTS], nr_hints = 0;
	unsigned int got = 0;

	if (leaf == U32_MAX || unlikely(io_zcrx_kmem_has_managed_tx(kmem)))
		return 0;
	idx = leaf << IO_ZCRX_STOCK_SHIFT;
	end = min_t(u64, (u64)idx + IO_ZCRX_STOCK_FANOUT, area->nia.num_niovs);
	for (; idx < end; idx++) {
		u32 state = zcrx_diag_read(maio_diag(kmem), COLD_STATE_READ,
					 READ_ONCE(kmem->state[idx]));

		reads++;
		if (state != IO_ZCRX_KSLOT_FREE)
			continue;
		if (got == want) {
			if (nr_hints < IO_ZCRX_SLOT_HINTS)
				hints[nr_hints++] = idx;
			continue;
		}
		if (zcrx_diag_cas(maio_diag(kmem), COLD_CLAIM_CAS, cmpxchg,
				  &kmem->state[idx], IO_ZCRX_KSLOT_FREE,
				  IO_ZCRX_KSLOT_OWNED) != IO_ZCRX_KSLOT_FREE)
			continue;
		kmem->locked_claimed++;
		zcrx_diag(maio_diag(kmem), LOCKED_CLAIM_WRITE, 0);
		if (page_pool_page_is_quiet(area->mem.pages[idx])) {
			slots[got++] = idx;
		} else {
			zcrx_diag_do(maio_diag(kmem), COLD_LIMBO_WRITE,
				     WRITE_ONCE(kmem->state[idx], IO_ZCRX_KSLOT_LIMBO));
			io_zcrx_limbo_push(area, idx);
			io_zcrx_maio_stat_add(area->ifq,
					      offsetof(struct zcrx_stats, limbo_enter), 1);
		}
	}
	io_zcrx_slot_stat(IO_ZCRX_S_STATE_READ, reads);
	if (nr_hints)
		io_zcrx_slot_hints_push(area, hints, nr_hints, &idx);
	else if (gated)
		io_zcrx_stock_clear(kmem, leaf);
	return got;
}

static void io_zcrx_gate_put(struct io_zcrx_kmem *kmem, bool *gated)
{
	if (!*gated)
		return;
	*gated = false;
	if (!zcrx_diag_read(maio_diag(kmem), GATE_USER_PUT, --kmem->gate_users)) {
		/* Publish the completed locked work before admitting fast operations. */
		zcrx_diag_do(maio_diag(kmem), GATE_WRITE_OFF,
			     /* Completed locked work precedes admitting fast operations. */
			     smp_store_release(&kmem->cold_gate, false));
	}
}

/* A completed reclaim chunk owns no census that may cross the unlock. Only
 * an undrained odd publisher, not FIFO progress, may retain a gate reference.
 */
static void io_zcrx_reclaim_gate_put(struct io_zcrx_kmem *kmem, bool *gated)
{
		io_zcrx_gate_put(kmem, gated);
}

static bool io_zcrx_gate_drained(struct io_zcrx_kmem *kmem)
{
	unsigned int cpu, poll;

	for (poll = 0; poll < IO_ZCRX_DRAIN_POLLS; poll++) {
		bool even = true;

		for_each_possible_cpu(cpu) {
			struct io_zcrx_slot_cpu *local = per_cpu_ptr(kmem->cpu, cpu);

			even &= !(zcrx_diag_read(maio_diag(kmem), SCAN_TASK_DRAIN,
				/* Acquire each drained publisher before the census. */
				atomic64_read_acquire(&local->task.publish_seq)) & 1);
			even &= !(zcrx_diag_read(maio_diag(kmem), SCAN_IRQ_DRAIN,
				/* Same pairing for the serving-softirq cache. */
				atomic64_read_acquire(&local->irq.publish_seq)) & 1);
		}
		if (even)
			return true;
		cpu_relax();
	}
	return false;
}

/* Two bounded optimistic probes, then one gated exact pass. Drain polling is
 * bounded per lock hold; the caller drops alloc_lock/BH before another poll.
 * A gate reference survives that backoff, so continuous churn cannot restart
 * the two optimistic passes or admit new untracked fast operations.
 */
static unsigned int io_zcrx_kmem_take_locked(struct io_zcrx_area *area, u32 *slots,
					     unsigned int want, bool *gated,
					     bool *retry)
{
	struct io_zcrx_kmem *kmem = area->kmem;
	unsigned int got = 0;
	u32 pass;

	lockdep_assert_held(&area->ifq->alloc_lock);
	for (pass = 0; !*gated && pass < IO_ZCRX_COLD_PASSES; pass++) {
		bool stable = io_zcrx_kmem_scan_seq(area, true);
		u64 available;

		io_zcrx_slot_stat(IO_ZCRX_S_COLD_PASS, 1);
		zcrx_diag(maio_diag(kmem), COLD_PASS, 0);
		/* Keep delta and authority reads inside the sequence observation. */
		/* Sequence observation precedes claim/census reads. */
		zcrx_diag_do(maio_diag(kmem), COLD_BEGIN_BARRIER, smp_rmb());
		available = io_zcrx_stock_count(area);
		/* Odd bookkeeping must not prevent claiming already advertised FREE. */
		if (available || !stable)
			got = io_zcrx_stock_take_leaf(area, slots, want, false);
		if (got)
			return got;
		available = io_zcrx_stock_count(area);
		/* Validate all preceding reads before accepting an exact zero. */
		/* Census reads precede validating the unchanged sequence. */
		zcrx_diag_do(maio_diag(kmem), COLD_END_BARRIER, smp_rmb());
		if (stable && io_zcrx_kmem_scan_seq(area, false) && !available)
			return 0;
		io_zcrx_slot_stat(IO_ZCRX_S_COLD_RETRY, 1);
		zcrx_diag(maio_diag(kmem), COLD_RETRY, 0);
	}
	if (!*gated) {
		kmem->gate_users++;
		zcrx_diag(maio_diag(kmem), GATE_USER_GET, 0);
		zcrx_diag_do(maio_diag(kmem), GATE_WRITE_ON, WRITE_ONCE(kmem->cold_gate, true));
		/* Pair gate-store/sequence-load with the fast odd-store/gate-load. */
		/* Pair gate-store/sequence-load with fast odd-store/gate-load. */
		zcrx_diag_do(maio_diag(kmem), GATE_BARRIER, smp_mb());
		*gated = true;
		io_zcrx_slot_stat(IO_ZCRX_S_COLD_GATE, 1);
	}
	if (!io_zcrx_gate_drained(kmem)) {
		*retry = true;
		io_zcrx_slot_stat(IO_ZCRX_S_GATE_BACKOFF, 1);
		return 0;
	}
	io_zcrx_slot_stat(IO_ZCRX_S_COLD_PASS, 1);
	zcrx_diag(maio_diag(kmem), GATED_PASS, 0);
	/* The gate freezes fast deltas; alloc_lock excludes locked deltas. Zero
	 * costs O(possible CPUs), never a state[] walk. Each cleared stale leaf
	 * is charged to setup or a FREE publication since its preceding clear.
	 */
	while (got < want && io_zcrx_stock_count(area)) {
		u32 leaf = io_zcrx_stock_leaf(kmem);

		if (WARN_ON_ONCE(leaf == U32_MAX))
			break;
		got += io_zcrx_stock_take_leaf(area, slots + got, want - got, true);
	}
	return got;
}

/* All consumers use identical authority; there is no extra copy/DMA reserve.
 * Reclaim and episode transitions remain serialized, but a successful local
 * allocation outside an exhaustion episode does not take alloc_lock.
 *
 * Only after a validated stock miss, snapshot the LIMBO FIFO's initial prefix.
 * Count all dequeues against it, including other reclaimers' rotations, so no
 * entry is revisited and new arrivals cannot extend this decision. Each chunk
 * drops its gate reference and alloc_lock/BH, then restarts the stock census
 * and quiet validation. At most the initial queue length is examined; an
 * outstanding odd fast operation can still require the existing persistent
 * gate-drain backoff. No external ref is waited on.
 */
static unsigned int io_zcrx_kmem_take(struct io_zcrx_area *area, u32 *slots,
				      unsigned int want, bool *exhausted)
{
	struct io_zcrx_ifq *ifq = area->ifq;
	struct io_zcrx_kmem *kmem = area->kmem;
	unsigned int got = 0;
	u64 reclaim_start = 0;
	u32 reclaim_nr = 0;
	bool gated = false;

	zcrx_diag(maio_diag(kmem), TAKE, want);
	got = io_zcrx_kmem_take_batch(area, slots, want);
	if ((!got || got < want / 4) &&
	    !zcrx_diag_read(maio_diag(kmem), TAKE_SLOW_CLOSED,
			    READ_ONCE(kmem->closed))) {
		bool retry;

		do {
			retry = false;
			spin_lock_bh(&ifq->alloc_lock);
			zcrx_diag(maio_diag(kmem), TAKE_SLOW_LOCK, 0);
			if (!kmem->closed) {
				unsigned int taken;

				/* A partial local refill keeps its single reclaim chunk. */
				if (got)
					io_zcrx_kmem_reclaim(area, want - got, IO_ZCRX_LIMBO_SCAN);
				do {
					taken = io_zcrx_kmem_take_locked(area, slots + got,
									 want - got, &gated,
									 &retry);
					got += taken;
				} while (reclaim_nr && taken && got < want);
				if (!got && !retry) {
					u64 scanned;

					if (!reclaim_nr) {
						reclaim_start = kmem->limbo_scanned;
						reclaim_nr = kmem->limbo_count;
					}
					scanned = kmem->limbo_scanned - reclaim_start;
					if (scanned < reclaim_nr) {
						u32 scan = reclaim_nr - scanned;

						io_zcrx_kmem_reclaim(area, want, scan);
						io_zcrx_reclaim_gate_put(kmem, &gated);
						retry = true;
					}
				}
			}
			if (got || kmem->closed)
				retry = false;
			if (!retry) {
				io_zcrx_gate_put(kmem, &gated);
				io_zcrx_kmem_episode(ifq, got, exhausted);
			}
			zcrx_diag(maio_diag(kmem), TAKE_SLOW_UNLOCK, 0);
			spin_unlock_bh(&ifq->alloc_lock);
			if (retry) {
				zcrx_diag(maio_diag(kmem), TAKE_RETRY, 0);
				cpu_relax();
			}
		} while (retry);
	} else if (unlikely(!got || zcrx_diag_read(zcrx_diag_ptr(ifq), EPISODE_CHECK,
						 READ_ONCE(ifq->maio_exhausted)))) {
		guard(spinlock_bh)(&ifq->alloc_lock);
		zcrx_diag(maio_diag(kmem), EPISODE_LOCK, 0);

		io_zcrx_kmem_episode(ifq, got, exhausted);
	}
	return got;
}

/*
 * Take pages from local hints and shared authority, reclaiming ready limbo
 * on a miss. Give each claimed page to the pool. Return the number of pages.
 * Set *exhausted if this call found the area empty and the previous call
 * did not.
 */
static unsigned int io_zcrx_kmem_refill_fast(struct page_pool *pp,
					     struct io_zcrx_ifq *ifq,
					     netmem_ref *netmems,
					     unsigned int to_alloc)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	u32 slots[PP_ALLOC_CACHE_REFILL];
	unsigned int i, got;

	got = io_zcrx_kmem_take_batch(area, slots,
				      min_t(unsigned int, to_alloc, ARRAY_SIZE(slots)));
	for (i = 0; i < got; i++) {
		struct page *page = area->mem.pages[slots[i]];

		net_mp_page_set_page_pool(pp, page);
		netmems[i] = page_to_netmem(page);
	}
	return got;
}

static unsigned int io_zcrx_kmem_refill(struct page_pool *pp,
					struct io_zcrx_ifq *ifq,
					netmem_ref *netmems,
					unsigned int to_alloc, bool *exhausted)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	u32 slots[PP_ALLOC_CACHE_REFILL];
	unsigned int i, allocated;

	allocated = io_zcrx_kmem_take(area, slots, to_alloc, exhausted);
	if (!allocated)
		io_zcrx_slot_stat(IO_ZCRX_S_REFILL_MISS, 1);
	for (i = 0; i < allocated; i++) {
		struct page *page = area->mem.pages[slots[i]];

		net_mp_page_set_page_pool(pp, page);
		netmems[i] = page_to_netmem(page);
	}
	return allocated;
}

/*
 * Give the queue ordinary pages, because the area has none. The pool may fill
 * its cache with more pages than the one that it returns.
 */
static netmem_ref io_zcrx_maio_fallback(struct page_pool *pp,
					struct io_zcrx_ifq *ifq, gfp_t gfp)
{
	netmem_ref netmem = net_mp_alloc_fallback(pp, gfp);

	if (netmem) {
		guard(spinlock_bh)(&ifq->alloc_lock);
		zcrx_diag(zcrx_diag_ptr(ifq), FALLBACK_LOCK, 0);
		io_zcrx_maio_stat_add(ifq,
				      offsetof(struct zcrx_stats, fallback_pages),
				      1 + pp->alloc.count);
	}
	io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_FALLBACK, netmem ? ZD_OK : ZD_FAIL,
			  netmem ? 1 + pp->alloc.count : 0);
	io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_RESULT, netmem ? ZD_OK : ZD_FAIL,
			  netmem ? 1 + pp->alloc.count : 0);
	return netmem;
}

/*
 * The refill ring gave pages. If the previous call found the area empty, that
 * episode ends here.
 */
static void io_zcrx_maio_end_exhaustion(struct io_zcrx_ifq *ifq)
{
	guard(spinlock_bh)(&ifq->alloc_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), EPISODE_CLEAR_LOCK, 0);
	zcrx_diag_do(zcrx_diag_ptr(ifq), EPISODE_CLEAR, WRITE_ONCE(ifq->maio_exhausted, false));
}

netmem_ref io_pp_maio_alloc_netmems(struct page_pool *pp, gfp_t gfp)
{
	struct io_zcrx_ifq *ifq = io_pp_to_ifq(pp);
	netmem_ref *netmems = pp->alloc.cache;
	unsigned int to_alloc = PP_ALLOC_CACHE_REFILL;
	bool exhausted = false;
	unsigned int allocated;
	/* pp should already be ensuring that */
	io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_CALLBACK, ZD_EVENT, to_alloc);
	if (WARN_ON_ONCE(pp->alloc.count)) {
		io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_RESULT, ZD_FAIL, 0);
		return 0;
	}

	allocated = io_zcrx_ring_refill(pp, ifq, netmems, to_alloc);
	io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_RAW, allocated ? ZD_OK : ZD_FAIL, allocated);
	if (allocated && allocated < to_alloc)
		io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_RAW_PARTIAL, ZD_EVENT, allocated);
	if (allocated) {
		if (unlikely(zcrx_diag_read(zcrx_diag_ptr(ifq), RAW_EPISODE_READ,
					    READ_ONCE(ifq->maio_exhausted))))
			io_zcrx_maio_end_exhaustion(ifq);
		if (allocated < to_alloc)
			allocated += io_zcrx_kmem_refill_fast(pp, ifq,
							      netmems + allocated,
							      to_alloc - allocated);
	} else {
		allocated = io_zcrx_kmem_refill(pp, ifq, netmems, to_alloc,
						&exhausted);
		io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_KMEM, allocated ? ZD_OK : ZD_FAIL, allocated);
		if (allocated && allocated < to_alloc)
			io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_KMEM_PARTIAL, ZD_EVENT, allocated);
		/* Tell the application once per episode. */
		if (exhausted)
			zcrx_send_notif(ifq, ZCRX_EVENT_ALLOC_FAIL);
		/*
		 * The host must keep receiving, so give the queue ordinary
		 * pages. Packets in them take the copy path.
		 */
		if (!allocated)
			return io_zcrx_maio_fallback(pp, ifq, gfp);
	}

	io_zcrx_kmem_sync_for_device(pp, netmems, allocated);
	if (allocated < to_alloc)
		zcrx_diag(zcrx_diag_ptr(ifq), ALLOC_PARTIAL, allocated);
	io_zcrx_diag_pool(pp, ifq, ZD_ALLOC_RESULT, ZD_OK, allocated);
	allocated--;
	pp->alloc.count += allocated;
	zcrx_diag(zcrx_diag_ptr(ifq), ALLOC_CACHE_WRITE, allocated);
	return netmems[allocated];
}

bool io_pp_maio_release_netmem(struct page_pool *pp, netmem_ref netmem)
{
	struct io_zcrx_ifq *ifq = io_pp_to_ifq(pp);
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct page *page;
	u32 idx;

	io_zcrx_diag_pool(pp, ifq, ZD_RELEASE_CALLBACK, ZD_EVENT, 1);
	if (WARN_ON_ONCE(netmem_is_net_iov(netmem)))
		return false;

	page = netmem_to_page(netmem);
	/* An ordinary fallback page. The pool unmaps and frees it. */
	if (!io_zcrx_kmem_lookup(area, page, &idx)) {
		io_zcrx_diag_pool(pp, ifq, ZD_RELEASE_FALLBACK, ZD_EVENT, 1);
		return true;
	}
	io_zcrx_slot_stat(IO_ZCRX_S_POOL_RELEASE, 1);
	io_zcrx_diag_pool(pp, ifq, ZD_RELEASE_AREA, ZD_EVENT, 1);
	net_mp_page_clear_page_pool(page);
	io_zcrx_kmem_return_slot(area, idx);
	return false;
}

u32 io_pp_maio_release_netmems(struct page_pool *pp, netmem_ref *netmems, u32 nr)
{
	struct io_zcrx_ifq *ifq = io_pp_to_ifq(pp);
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	u32 idxs[32];
	u32 i, nr_area = 0, nr_fb = 0;

	io_zcrx_diag_pool(pp, ifq, ZD_RELEASE_CALLBACK, ZD_EVENT, nr);
	for (i = 0; i < nr; i++) {
		netmem_ref netmem = netmems[i];
		struct page *page;
		u32 idx;

		if (WARN_ON_ONCE(netmem_is_net_iov(netmem)))
			continue;
		page = netmem_to_page(netmem);
		if (!io_zcrx_kmem_lookup(area, page, &idx)) {
			io_zcrx_diag_pool(pp, ifq, ZD_RELEASE_FALLBACK,
					  ZD_EVENT, 1);
			netmems[nr_fb++] = netmem;
			continue;
		}
		net_mp_page_clear_page_pool(page);
		idxs[nr_area++] = idx;
		if (nr_area == ARRAY_SIZE(idxs)) {
			io_zcrx_slot_stat(IO_ZCRX_S_POOL_RELEASE, nr_area);
			io_zcrx_diag_pool(pp, ifq, ZD_RELEASE_AREA,
					  ZD_EVENT, nr_area);
			io_zcrx_kmem_return_slots(area, idxs, nr_area);
			nr_area = 0;
		}
	}
	if (nr_area) {
		io_zcrx_slot_stat(IO_ZCRX_S_POOL_RELEASE, nr_area);
		io_zcrx_diag_pool(pp, ifq, ZD_RELEASE_AREA, ZD_EVENT, nr_area);
		io_zcrx_kmem_return_slots(area, idxs, nr_area);
	}
	return nr_fb;
}

int io_pp_maio_init(struct page_pool *pp)
{
	struct io_zcrx_ifq *ifq = io_pp_to_ifq(pp);
	int ret;

	if (WARN_ON_ONCE(!ifq || !ifq->maio))
		return -EINVAL;
	ret = io_zcrx_diag_pool_init(pp, ifq);
	if (ret)
		return ret;
	/* A slot is one page. */
	if (pp->p.order) {
		io_zcrx_diag_pool(pp, ifq, ZD_POOL_INIT_RESULT, ZD_FAIL, 0);
		return -EOPNOTSUPP;
	}

	if (pp->dma_map) {
		if (pp->p.dma_dir != DMA_FROM_DEVICE) {
			io_zcrx_diag_pool(pp, ifq, ZD_POOL_INIT_RESULT, ZD_FAIL, 0);
			return -EOPNOTSUPP;
		}
		ret = io_zcrx_kmem_map(ifq, pp->p.dev);
		if (ret) {
			io_zcrx_diag_pool(pp, ifq, ZD_POOL_INIT_RESULT, ZD_FAIL, 0);
			return ret;
		}
	}

	zcrx_diag_do(zcrx_diag_ptr(ifq), POOL_GET, refcount_inc(&ifq->refs));
	io_zcrx_diag_pool(pp, ifq, ZD_POOL_INIT_RESULT, ZD_OK, 0);
	return 0;
}

/**
 * io_zcrx_maio_get() - find a MAIO instance of a ring
 * @ctx:	the ring, locked by the caller with ->uring_lock
 * @zcrx_id:	the zcrx id that registration or import returned for the ring
 *
 * The reference keeps the area and its pages alive. It does not keep the
 * provider installed: the application can unregister the instance. The holder
 * is a user of the area, so the area keeps all its pages until the holder is
 * gone, see io_zcrx_kmem_close(). Drop the reference with io_zcrx_maio_put().
 *
 * Return: the instance with a reference, or NULL if the ring has no MAIO
 * instance with this id.
 */
struct io_zcrx_ifq *io_zcrx_maio_get(struct io_ring_ctx *ctx, u32 zcrx_id)
{
	struct io_zcrx_ifq *ifq;

	lockdep_assert_held(&ctx->uring_lock);

	/* The entry holds a reference of the ring while it exists. */
	ifq = xa_load(&ctx->zcrx_ctxs, zcrx_id);
	if (!ifq || !ifq->maio ||
	    !zcrx_diag_result(zcrx_diag_ptr(ifq), BIND_GET, refcount_inc_not_zero(&ifq->refs)))
		return NULL;
	/* A closed area takes no new user. */
	if (!zcrx_diag_result(zcrx_diag_ptr(ifq), BIND_USER_GET,
			      refcount_inc_not_zero(&ifq->maio_users))) {
		io_put_zcrx_ifq(ifq);
		return NULL;
	}
	return ifq;
}

/** io_zcrx_maio_put() - drop the reference of io_zcrx_maio_get() */
void io_zcrx_maio_put(struct io_zcrx_ifq *ifq)
{
	io_zcrx_maio_drop_user(ifq);
	io_put_zcrx_ifq(ifq);
}

/**
 * io_zcrx_maio_page_off() - tell if a page is in the area
 * @ifq:	a MAIO instance
 * @page:	any page
 * @area_off:	output: the offset of the page in the zcrx offset format, that is
 *		the area id in the top bits and the byte offset in the area below.
 *		The offset names the first byte of the page.
 *
 * A page that a page pool got as a fallback is outside the area. The function
 * takes no lock and runs in any context.
 *
 * Return: true if @page is in the area, and then @area_off holds its offset.
 * False for a page outside the area.
 */
bool io_zcrx_maio_page_off(struct io_zcrx_ifq *ifq, struct page *page,
			   u64 *area_off)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	u32 idx;

	if (!io_zcrx_kmem_lookup(area, page, &idx))
		return false;
	*area_off = zcrx_area_id_to_token(area->area_id) + ((u64)idx << PAGE_SHIFT);
	return true;
}

/**
 * io_zcrx_maio_page_get() - take a pool reference to an area page
 * @ifq:	a MAIO instance
 * @page:	a page of the area that a page pool owns, or a copy page
 *
 * A pool reference keeps the page out of the pool until the holder drops it.
 * Other holders of a pool reference are socket buffers of the receive path.
 * The caller must already hold a pool reference or know that the page is
 * owned. The function runs in any context.
 */
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
void io_zcrx_maio_page_get(struct io_zcrx_ifq *ifq, struct page *page)
{
	zcrx_diag_do(zcrx_diag_ptr(ifq), PAGE_GET, page_pool_ref_netmem(page_to_netmem(page)));
}

void io_zcrx_maio_page_put(struct io_zcrx_ifq *ifq, struct page *page)
{
	netmem_ref netmem = page_to_netmem(page);
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct page_pool *pp;
	u32 idx;

	if (zcrx_diag_read(zcrx_diag_ptr(ifq), PAGE_PUT, page_pool_unref_netmem(netmem, 1)))
		return;

	pp = netmem_get_pp(netmem);
	if (pp) {
		io_zcrx_kmem_mark_rx(area->kmem);
		if (unlikely(io_zcrx_kmem_has_managed_tx(area->kmem)) &&
		    !WARN_ON_ONCE(!io_zcrx_kmem_lookup(area, page, &idx))) {
			io_zcrx_kmem_park_slot(pp, area, idx);
			return;
		}
		zcrx_diag(zcrx_diag_ptr(ifq), PAGE_PUT_POOL, 1);
		page_pool_put_unrefed_netmem(pp, netmem, -1, false);
		return;
	}

	/* A copy page: no pool owns it. */
	if (!WARN_ON_ONCE(!io_zcrx_kmem_lookup(area, page, &idx))) {
		io_zcrx_slot_stat(IO_ZCRX_S_COPY_LAST, 1);
		zcrx_diag(zcrx_diag_ptr(ifq), COPY_RETURN_LAST, 1);
		io_zcrx_kmem_return_slot(area, idx);
	}
}
#else
void __io_zcrx_maio_page_put_last(struct io_zcrx_ifq *ifq, struct page *page)
{
	netmem_ref netmem = page_to_netmem(page);
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct page_pool *pp = netmem_get_pp(netmem);
	u32 idx;

	if (pp) {
		io_zcrx_kmem_mark_rx(area->kmem);
		if (unlikely(io_zcrx_kmem_has_managed_tx(area->kmem)) &&
		    !WARN_ON_ONCE(!io_zcrx_kmem_lookup(area, page, &idx))) {
			io_zcrx_kmem_park_slot(pp, area, idx);
			return;
		}
		page_pool_put_unrefed_netmem(pp, netmem, -1, false);
		return;
	}
	if (!WARN_ON_ONCE(!io_zcrx_kmem_lookup(area, page, &idx))) {
		io_zcrx_slot_stat(IO_ZCRX_S_COPY_LAST, 1);
		io_zcrx_kmem_return_slot(area, idx);
	}
}
#endif

void io_zcrx_maio_page_put_batch(struct io_zcrx_ifq *ifq, struct page **pages,
				 u32 nr)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	netmem_ref pp_batch[32];
	u32 copy_idxs[32];
	u32 pos = 0;

	if (!nr)
		return;
	if (nr == 1) {
		io_zcrx_maio_page_put(ifq, pages[0]);
		return;
	}
	while (pos < nr) {
		u32 chunk = min_t(u32, nr - pos, ARRAY_SIZE(pp_batch));
		u32 nr_pp = 0, nr_copy = 0, i;

		for (i = 0; i < chunk; i++) {
			struct page *page = pages[pos + i];
			netmem_ref netmem = page_to_netmem(page);
			struct page_pool *pp;
			u32 idx;

			if (zcrx_diag_read(zcrx_diag_ptr(ifq), PAGE_PUT,
					   page_pool_unref_netmem(netmem, 1)))
				continue;
			pp = netmem_get_pp(netmem);
			if (pp) {
				io_zcrx_kmem_mark_rx(area->kmem);
				if (unlikely(io_zcrx_kmem_has_managed_tx(area->kmem)) &&
				    !WARN_ON_ONCE(!io_zcrx_kmem_lookup(area, page, &idx))) {
					io_zcrx_kmem_park_slot(pp, area, idx);
					continue;
				}
				zcrx_diag(zcrx_diag_ptr(ifq), PAGE_PUT_POOL, 1);
				pp_batch[nr_pp++] = netmem;
				continue;
			}
			if (!WARN_ON_ONCE(!io_zcrx_kmem_lookup(area, page, &idx))) {
				io_zcrx_slot_stat(IO_ZCRX_S_COPY_LAST, 1);
				zcrx_diag(zcrx_diag_ptr(ifq), COPY_RETURN_LAST, 1);
				copy_idxs[nr_copy++] = idx;
			}
		}
		if (nr_copy)
			io_zcrx_kmem_return_slots(area, copy_idxs, nr_copy);
		while (nr_pp) {
			struct page_pool *pp = netmem_get_pp(pp_batch[0]);
			u32 same = 1;

			for (i = 1; i < nr_pp; i++) {
				if (netmem_get_pp(pp_batch[i]) == pp) {
					swap(pp_batch[same], pp_batch[i]);
					same++;
				}
			}
			page_pool_put_unrefed_netmems(pp, pp_batch, same);
			nr_pp -= same;
			if (!nr_pp)
				break;
			memmove(pp_batch, &pp_batch[same],
				nr_pp * sizeof(*pp_batch));
		}
		pos += chunk;
	}
}

/**
 * io_zcrx_maio_copy_page() - take a free page of the area
 * @ifq:	a MAIO instance
 * @area_off:	output: the offset of the page, see io_zcrx_maio_page_off()
 *
 * The page has no pool, and it holds one pool reference. The caller fills it.
 * The caller gives the page back with io_zcrx_maio_page_put(). The content of
 * the page is not defined.
 *
 * A call that finds the area empty, when the last allocation from the area
 * got a page, starts an exhaustion episode as a pool does: it counts the
 * episode in exhaust_count and sends ZCRX_EVENT_ALLOC_FAIL. Any allocation
 * that gets a page, also this one, ends the episode.
 *
 * The function runs in process and softirq context. The caller must not hold
 * ->alloc_lock.
 *
 * Return: the page, or NULL if the area has no free page.
 */
struct page *io_zcrx_maio_copy_page(struct io_zcrx_ifq *ifq, u64 *area_off)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	bool exhausted = false;
	struct page *page;
	bool got_page;
	u32 idx = 0;

	io_zcrx_kmem_mark_rx(area->kmem);
	got_page = io_zcrx_kmem_take(area, &idx, 1, &exhausted);
	zcrx_diag_outcome(zcrx_diag_ptr(ifq), COPY_TAKE, got_page, got_page);

	/* The application hears of the episode once the lock is gone. */
	if (exhausted)
		zcrx_send_notif(ifq, ZCRX_EVENT_ALLOC_FAIL);
	if (!got_page)
		return NULL;

	page = area->mem.pages[idx];
	/* With one reference, the last put returns the slot. */
	zcrx_diag_do(zcrx_diag_ptr(ifq), COPY_SEED,
		     page_pool_fragment_netmem(page_to_netmem(page), 1));
	*area_off = zcrx_area_id_to_token(area->area_id) + ((u64)idx << PAGE_SHIFT);
	return page;
}

/**
 * io_zcrx_maio_alloc_run() - take a physically contiguous run of free area pages
 * @ifq:	a MAIO instance
 * @want_pages:	desired number of contiguous order-0 pages
 * @got_pages:	output: actual number of contiguous pages allocated
 * @area_off:	output: area offset of the first page
 *
 * Scans MAIO's physically contiguous chunks for a run of @want_pages FREE slots
 * (halving down to 1 on fragmentation) so large MAIO objects can be mapped and
 * transmitted as single multipage extents. Each returned page is seeded with
 * one page_pool ref and returned via io_zcrx_maio_page_put().
 */
struct page *io_zcrx_maio_alloc_run(struct io_zcrx_ifq *ifq, u32 want_pages,
				    u32 *got_pages, u64 *area_off)
{
	struct io_zcrx_area *area = io_zcrx_maio_area(ifq);
	struct io_zcrx_kmem *kmem = area->kmem;
	u32 want = min_t(u32, want_pages, 16U);
	bool exhausted = false;
	u32 first = 0, got = 0, i;
	struct page *base;

	if (want <= 1) {
		base = io_zcrx_maio_copy_page(ifq, area_off);
		*got_pages = base ? 1 : 0;
		return base;
	}

	io_zcrx_kmem_mark_rx(kmem);
	spin_lock_bh(&ifq->alloc_lock);
	if (!kmem->closed && kmem->nr_chunks && !io_zcrx_kmem_has_managed_tx(kmem)) {
		u32 try_want = want;

		while (try_want >= 2 && !got) {
			u32 c_idx;

			for (c_idx = 0; c_idx < kmem->nr_chunks && !got; c_idx++) {
				u32 ci = (kmem->run_cursor + c_idx) % kmem->nr_chunks;
				const struct io_zcrx_kchunk *chunk = &kmem->chunks[ci];
				u32 run = 0, pos = 0;

				if (chunk->nr_pages < try_want)
					continue;
				while (pos < chunk->nr_pages) {
					u32 slot = chunk->first_slot + pos;

					if (READ_ONCE(kmem->state[slot]) == IO_ZCRX_KSLOT_FREE) {
						run++;
						if (run == try_want) {
							u32 start_slot = slot + 1 - try_want;
							u32 claimed = 0;
							bool ok = true;

							/* Require PMD-aligned block so struct page + PFN stay linear. */
							if ((page_to_pfn(area->mem.pages[start_slot]) >> 9) !=
							    (page_to_pfn(area->mem.pages[slot]) >> 9)) {
								run = 0;
								pos++;
								continue;
							}
							for (i = 0; i < try_want; i++) {
								u32 s = start_slot + i;

								if (cmpxchg(&kmem->state[s],
									    IO_ZCRX_KSLOT_FREE,
									    IO_ZCRX_KSLOT_OWNED) !=
								    IO_ZCRX_KSLOT_FREE) {
									ok = false;
									break;
								}
								kmem->locked_claimed++;
								if (!page_pool_page_is_quiet(area->mem.pages[s])) {
									WRITE_ONCE(kmem->state[s],
										   IO_ZCRX_KSLOT_LIMBO);
									io_zcrx_limbo_push(area, s);
									io_zcrx_maio_stat_add(ifq,
											      offsetof(struct zcrx_stats, limbo_enter), 1);
									ok = false;
									break;
								}
								claimed++;
							}
							if (ok) {
								first = start_slot;
								got = try_want;
								kmem->run_cursor = (ci + 1) % kmem->nr_chunks;
								break;
							}
							for (i = 0; i < claimed; i++)
								io_zcrx_slot_publish(area, start_slot + i);
							run = 0;
						}
					} else {
						run = 0;
					}
					pos++;
				}
			}
			try_want >>= 1;
		}
		if (got)
			io_zcrx_kmem_episode(ifq, got, &exhausted);
	}
	spin_unlock_bh(&ifq->alloc_lock);

	if (got) {
		base = area->mem.pages[first];
		for (i = 0; i < got; i++) {
			struct page *p = area->mem.pages[first + i];

			WARN_ON_ONCE(p != base + i);
			page_pool_fragment_netmem(page_to_netmem(p), 1);
		}
		*got_pages = got;
		*area_off = zcrx_area_id_to_token(area->area_id) +
			    ((u64)first << PAGE_SHIFT);
		return base;
	}

	base = io_zcrx_maio_copy_page(ifq, area_off);
	*got_pages = base ? 1 : 0;
	return base;
}

/**
 * io_zcrx_maio_pool_area_page() - tell if a page pool owns a page of a MAIO area
 * @page: any page
 *
 * The caller must hold a pool reference, which pins the provider and its area.
 * A fallback or copy page does not qualify. This lookup takes no lock.
 *
 * Return: true if a page pool using a MAIO provider owns @page and the page
 * is in that instance's area, false otherwise.
 */
bool io_zcrx_maio_pool_area_page(struct page *page)
{
	struct page_pool *pp;
	u64 off;

	if (!page_pool_page_is_pp(page))
		return false;
	pp = netmem_get_pp(page_to_netmem(page));
	if (pp->mp_ops != &io_uring_pp_maio_ops)
		return false;
	return io_zcrx_maio_page_off(io_pp_to_ifq(pp), page, &off);
}
