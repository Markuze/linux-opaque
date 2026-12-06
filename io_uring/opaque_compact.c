// SPDX-License-Identifier: GPL-2.0
/* Workers copy immutable backing without holding object table locks. */
#include <linux/highmem.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/moduleparam.h>
#include <linux/overflow.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/topology.h>

#include "io_uring.h"
#include "opaque_internal.h"
#include "opaque_gc.h"

#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "io_uring_opaque."

/*
 * Evaluation tunables under /sys/module/io_uring_opaque/parameters/. They are
 * not ABI. The defaults keep the original behaviour: no unit cache, every
 * manual compaction on the dispatcher and every body spliced. cache_bytes and
 * unit_order are sampled when a store is registered; the others apply to each
 * later compaction or send.
 */
unsigned long io_opaque_cache_bytes;
module_param_named(cache_bytes, io_opaque_cache_bytes, ulong, 0644);
MODULE_PARM_DESC(cache_bytes,
		 "Per-store destination unit cache in bytes for stores registered later (0 = off; bounded by compact_headroom)");

unsigned int io_opaque_unit_order = IO_OPAQUE_UNIT_ORDER;

static int io_opaque_unit_order_set(const char *val, const struct kernel_param *kp)
{
	return param_set_uint_minmax(val, kp, 0, IO_OPAQUE_MAX_ORDER);
}

static const struct kernel_param_ops io_opaque_unit_order_ops = {
	.set = io_opaque_unit_order_set,
	.get = param_get_uint,
};
module_param_cb(unit_order, &io_opaque_unit_order_ops, &io_opaque_unit_order, 0644);
MODULE_PARM_DESC(unit_order,
		 "Page order of cached destination units for stores registered later (default 32 KiB)");

unsigned int io_opaque_inline_compact_max;
module_param_named(inline_compact_max, io_opaque_inline_compact_max, uint, 0644);
MODULE_PARM_DESC(inline_compact_max,
		 "Legacy tuning value; manual compaction always uses the serialized dispatcher");

bool io_opaque_copy_per_page;
module_param_named(compact_copy_per_page, io_opaque_copy_per_page, bool, 0644);
MODULE_PARM_DESC(compact_copy_per_page,
		 "Use the original page-split compaction copy instead of one copy per source run");

unsigned int io_opaque_send_copy_max = 256;
module_param_named(send_copy_max, io_opaque_send_copy_max, uint, 0644);
MODULE_PARM_DESC(send_copy_max,
		 "Largest send body TCP copies instead of splicing page references (0 = always splice)");

bool io_opaque_send_managed = true;
module_param_named(send_managed, io_opaque_send_managed, bool, 0644);
MODULE_PARM_DESC(send_managed,
		 "Send a spliced body as managed fragments, held by one completion for each skb (default), or with a page reference for each fragment");

DEFINE_PER_CPU(struct io_opaque_stats, io_opaque_stats);
static atomic64_t io_opaque_peak_epoch = ATOMIC64_INIT(1);

u64 io_opaque_gc_peak_epoch(void)
{
	return atomic64_read(&io_opaque_peak_epoch);
}

static bool io_opaque_gc_peak(enum io_opaque_stat_item item)
{
	return item == IO_OPAQUE_STAT_GC_PENDING_VERSIONS_PEAK ||
	       item == IO_OPAQUE_STAT_GC_PENDING_SLOTS_PEAK ||
	       item == IO_OPAQUE_STAT_GC_SLOT_VISITS_PEAK;
}

/* Only pass-level CPU-local writes; reset performs one global update, not
 * a per-page/per-version RMW. Old-epoch publications are ignored by readers.
 */
void io_opaque_gc_publish_peaks(u64 epoch, u64 versions, u64 slots, u64 visits)
{
	struct io_opaque_stats *s = get_cpu_ptr(&io_opaque_stats);

	if (epoch != io_opaque_gc_peak_epoch())
		goto out;
	if (s->gc_peak_epoch != epoch) {
		s->item[IO_OPAQUE_STAT_GC_PENDING_VERSIONS_PEAK] = 0;
		s->item[IO_OPAQUE_STAT_GC_PENDING_SLOTS_PEAK] = 0;
		s->item[IO_OPAQUE_STAT_GC_SLOT_VISITS_PEAK] = 0;
		/* Publish cleared values before readers accept the new epoch. */
		smp_store_release(&s->gc_peak_epoch, epoch);
	}
	s->item[IO_OPAQUE_STAT_GC_PENDING_VERSIONS_PEAK] =
		max(s->item[IO_OPAQUE_STAT_GC_PENDING_VERSIONS_PEAK], versions);
	s->item[IO_OPAQUE_STAT_GC_PENDING_SLOTS_PEAK] =
		max(s->item[IO_OPAQUE_STAT_GC_PENDING_SLOTS_PEAK], slots);
	s->item[IO_OPAQUE_STAT_GC_SLOT_VISITS_PEAK] =
		max(s->item[IO_OPAQUE_STAT_GC_SLOT_VISITS_PEAK], visits);
out:
	put_cpu_ptr(&io_opaque_stats);
}

u64 io_opaque_stat_read(enum io_opaque_stat_item item)
{
	u64 sum = 0;
	u64 epoch = io_opaque_gc_peak_epoch();
	int cpu;

	for_each_possible_cpu(cpu) {
		struct io_opaque_stats *s = per_cpu_ptr(&io_opaque_stats, cpu);
		u64 value;

		/* Pairs with publish_peaks: never accept the preceding interval's values. */
		if (io_opaque_gc_peak(item) && smp_load_acquire(&s->gc_peak_epoch) != epoch)
			continue;
		value = READ_ONCE(s->item[item]);
		if (io_opaque_gc_peak(item)) {
			if (READ_ONCE(s->gc_peak_epoch) != epoch)
				continue;
			sum = max(sum, value);
		} else {
			sum += value;
		}
	}
	return sum;
}

static int io_opaque_peaks_reset(const char *val, const struct kernel_param *kp)
{
	bool reset;

	if (kstrtobool(val, &reset) || !reset)
		return -EINVAL;
	atomic64_inc(&io_opaque_peak_epoch);
	return 0;
}

static int io_opaque_peaks_epoch_get(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "%llu\n", io_opaque_gc_peak_epoch());
}

static const struct kernel_param_ops io_opaque_peaks_ops = {
	.set = io_opaque_peaks_reset,
	.get = io_opaque_peaks_epoch_get,
};
module_param_cb(stat_gc_reset_peaks, &io_opaque_peaks_ops, NULL, 0644);
MODULE_PARM_DESC(stat_gc_reset_peaks,
		 "Write 1 to start a new sampled GC peak interval; reads return interval epoch. Counters are not reset");

static int io_opaque_stat_get(char *buffer, const struct kernel_param *kp)
{
	unsigned long item = (unsigned long)kp->arg;
	u64 value = io_opaque_stat_read(item);

	/* A gauge summed from per-CPU deltas can read below zero while racing. */
	if (item == IO_OPAQUE_STAT_CACHED_BYTES && (s64)value < 0)
		value = 0;
	return scnprintf(buffer, PAGE_SIZE, "%llu\n", value);
}

/* Counters are read-only, including on the kernel command line. */
static int io_opaque_stat_set(const char *val, const struct kernel_param *kp)
{
	return -EPERM;
}

static const struct kernel_param_ops io_opaque_stat_ops = {
	.set = io_opaque_stat_set,
	.get = io_opaque_stat_get,
};

static int io_opaque_backoff_get(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "%u\n", io_opaque_gc_backoff_level());
}

static const struct kernel_param_ops io_opaque_backoff_ops = {
	.set = io_opaque_stat_set,
	.get = io_opaque_backoff_get,
};
module_param_cb(stat_gc_backoff_level, &io_opaque_backoff_ops, NULL, 0444);
MODULE_PARM_DESC(stat_gc_backoff_level,
		 "Current maximum held-pressure backoff exponent across live areas (0 = base spacing)");

#define IO_OPAQUE_STAT_PARAM(name, item) \
	module_param_cb(name, &io_opaque_stat_ops, (void *)(item), 0444)

IO_OPAQUE_STAT_PARAM(stat_cache_hits, IO_OPAQUE_STAT_CACHE_HITS);
IO_OPAQUE_STAT_PARAM(stat_cache_misses, IO_OPAQUE_STAT_CACHE_MISSES);
IO_OPAQUE_STAT_PARAM(stat_cache_fallbacks, IO_OPAQUE_STAT_CACHE_FALLBACKS);
IO_OPAQUE_STAT_PARAM(stat_cache_remote, IO_OPAQUE_STAT_CACHE_REMOTE);
IO_OPAQUE_STAT_PARAM(stat_cache_retired, IO_OPAQUE_STAT_CACHE_RETIRED);
IO_OPAQUE_STAT_PARAM(stat_cache_cooled, IO_OPAQUE_STAT_CACHE_COOLED);
IO_OPAQUE_STAT_PARAM(stat_cache_cooling_hits, IO_OPAQUE_STAT_CACHE_COOLING_HITS);
IO_OPAQUE_STAT_PARAM(stat_cache_probes_failed, IO_OPAQUE_STAT_CACHE_PROBES_FAILED);
IO_OPAQUE_STAT_PARAM(stat_cache_expired, IO_OPAQUE_STAT_CACHE_EXPIRED);
IO_OPAQUE_STAT_PARAM(stat_cache_trimmed, IO_OPAQUE_STAT_CACHE_TRIMMED);
IO_OPAQUE_STAT_PARAM(stat_cache_drained, IO_OPAQUE_STAT_CACHE_DRAINED);
IO_OPAQUE_STAT_PARAM(stat_cached_bytes, IO_OPAQUE_STAT_CACHED_BYTES);
IO_OPAQUE_STAT_PARAM(stat_compact_inline, IO_OPAQUE_STAT_COMPACT_INLINE);
IO_OPAQUE_STAT_PARAM(stat_compact_worker, IO_OPAQUE_STAT_COMPACT_WORKER);
IO_OPAQUE_STAT_PARAM(stat_compact_auto, IO_OPAQUE_STAT_COMPACT_AUTO);
IO_OPAQUE_STAT_PARAM(stat_compact_bytes, IO_OPAQUE_STAT_COMPACT_BYTES);
IO_OPAQUE_STAT_PARAM(stat_framing_copied, IO_OPAQUE_STAT_FRAMING_COPIED);
IO_OPAQUE_STAT_PARAM(stat_body_copied, IO_OPAQUE_STAT_BODY_COPIED);
IO_OPAQUE_STAT_PARAM(stat_pages_stolen, IO_OPAQUE_STAT_PAGES_STOLEN);
IO_OPAQUE_STAT_PARAM(stat_pages_held, IO_OPAQUE_STAT_PAGES_HELD);
IO_OPAQUE_STAT_PARAM(stat_pages_copied, IO_OPAQUE_STAT_PAGES_COPIED);
IO_OPAQUE_STAT_PARAM(stat_chunk_blocks, IO_OPAQUE_STAT_CHUNK_BLOCKS);
IO_OPAQUE_STAT_PARAM(stat_send_managed_skbs, IO_OPAQUE_STAT_SEND_MANAGED_SKBS);
IO_OPAQUE_STAT_PARAM(stat_send_folio_refs, IO_OPAQUE_STAT_SEND_FOLIO_REFS);
IO_OPAQUE_STAT_PARAM(stat_send_frag_fallback, IO_OPAQUE_STAT_SEND_FRAG_FALLBACK);
IO_OPAQUE_STAT_PARAM(stat_send_ubuf_copied, IO_OPAQUE_STAT_SEND_UBUF_COPIED);
IO_OPAQUE_STAT_PARAM(stat_send_admit_fast, IO_OPAQUE_STAT_SEND_ADMIT_FAST);
IO_OPAQUE_STAT_PARAM(stat_send_admit_slow, IO_OPAQUE_STAT_SEND_ADMIT_SLOW);
IO_OPAQUE_STAT_PARAM(stat_send_ubuf_reused, IO_OPAQUE_STAT_SEND_UBUF_REUSED);
IO_OPAQUE_STAT_PARAM(stat_gc_passes, IO_OPAQUE_STAT_GC_PASSES);
IO_OPAQUE_STAT_PARAM(stat_gc_full_batches, IO_OPAQUE_STAT_GC_FULL_BATCHES);
IO_OPAQUE_STAT_PARAM(stat_gc_held_only, IO_OPAQUE_STAT_GC_HELD_ONLY);
IO_OPAQUE_STAT_PARAM(stat_gc_prompt, IO_OPAQUE_STAT_GC_PROMPT);
IO_OPAQUE_STAT_PARAM(stat_gc_delayed, IO_OPAQUE_STAT_GC_DELAYED);
IO_OPAQUE_STAT_PARAM(stat_gc_early, IO_OPAQUE_STAT_GC_EARLY);
IO_OPAQUE_STAT_PARAM(stat_gc_pending_versions_peak, IO_OPAQUE_STAT_GC_PENDING_VERSIONS_PEAK);
IO_OPAQUE_STAT_PARAM(stat_gc_pending_slots_peak, IO_OPAQUE_STAT_GC_PENDING_SLOTS_PEAK);
IO_OPAQUE_STAT_PARAM(stat_gc_slot_visits, IO_OPAQUE_STAT_GC_SLOT_VISITS);
IO_OPAQUE_STAT_PARAM(stat_gc_slot_visits_peak, IO_OPAQUE_STAT_GC_SLOT_VISITS_PEAK);
IO_OPAQUE_STAT_PARAM(stat_gc_budget_kicks, IO_OPAQUE_STAT_GC_BUDGET_KICKS);
IO_OPAQUE_STAT_PARAM(stat_gc_watermark_kicks, IO_OPAQUE_STAT_GC_WATERMARK_KICKS);
IO_OPAQUE_STAT_PARAM(stat_gc_pressure_waves, IO_OPAQUE_STAT_GC_PRESSURE_WAVES);
IO_OPAQUE_STAT_PARAM(stat_gc_version_walks, IO_OPAQUE_STAT_GC_VERSION_WALKS);
IO_OPAQUE_STAT_PARAM(stat_gc_begin_retries, IO_OPAQUE_STAT_GC_BEGIN_RETRIES);
IO_OPAQUE_STAT_PARAM(stat_gc_permanent_errors, IO_OPAQUE_STAT_GC_PERMANENT_ERRORS);
IO_OPAQUE_STAT_PARAM(stat_budget_parks, IO_OPAQUE_STAT_BUDGET_PARKS);
IO_OPAQUE_STAT_PARAM(stat_budget_enobufs, IO_OPAQUE_STAT_BUDGET_ENOBUFS);

static void io_opaque_auto_compact(struct io_opaque_store *store);

struct io_opaque_cursor {
	struct io_opaque_extent *extent;
	u32 offset;
};

/*
 * One copy per contiguous source run, cut only where the source extent or the
 * destination chunk ends. Without HIGHMEM a compound page is contiguous in the
 * direct map; HIGHMEM and the compact_copy_per_page tunable keep the original
 * loop, which also cuts at every source and destination page.
 */
static int io_opaque_compact_copy(struct io_opaque_req *op,
				  struct io_opaque_cursor *cursor,
				  struct page *page, u32 length)
{
	bool pages = IS_ENABLED(CONFIG_HIGHMEM) || READ_ONCE(io_opaque_copy_per_page);
	u32 written = 0;

	while (written < length) {
		struct io_opaque_extent *src = cursor->extent;
		u32 pos = src->offset + cursor->offset;
		u32 chunk = min(length - written, src->length - cursor->offset);

		if (READ_ONCE(op->canceled) || READ_ONCE(op->store->dead))
			return -ECANCELED;
		if (pages) {
			u32 in = offset_in_page(pos), out = offset_in_page(written);
			void *from, *to;

			chunk = min_t(u32, chunk, PAGE_SIZE - in);
			chunk = min_t(u32, chunk, PAGE_SIZE - out);
			to = kmap_local_page(page + (written >> PAGE_SHIFT));
			from = kmap_local_page(src->backing->page + (pos >> PAGE_SHIFT));
			memcpy(to + out, from + in, chunk);
			kunmap_local(from);
			kunmap_local(to);
		} else {
			memcpy(page_address(page) + written,
			       page_address(src->backing->page) + pos, chunk);
		}
		written += chunk;
		cursor->offset += chunk;
		if (cursor->offset == src->length) {
			cursor->offset = 0;
			if (io_opaque_data_next(op->data, src))
				cursor->extent = io_opaque_data_next(op->data, src);
			else if (written < length)
				return -EIO;
		}
	}
	return 0;
}

struct page *io_opaque_owned_page(unsigned int *order)
{
	struct page *page;
	for (;;) {
		page = alloc_pages(GFP_KERNEL_ACCOUNT | __GFP_COMP | __GFP_NORETRY |
				   __GFP_NOWARN, *order);
		if (page || !*order)
			return page;
		(*order)--;
	}
}

static struct page *io_opaque_inventory_alloc_page(void)
{
	return io_opaque_setup_alloc(IO_OPAQUE_SETUP_PAGE, PAGE_SIZE,
				     IO_OPAQUE_SETUP_ORDER0);
}

static void io_opaque_inventory_free(struct io_opaque_inventory **invp);

/* Setup owns one base reference per folio, independent of TCP subpage refs. */
static int io_opaque_inventory_create(u64 count,
				      u32 order, struct io_opaque_inventory **invp)
{
	struct io_opaque_inventory *inv;
	unsigned long *seed;
	u32 i;
	int ret = -ENOMEM;

	if (!count || count > U32_MAX ||
	    array_size(count, sizeof(*inv->entries)) > INT_MAX ||
	    array_size(count, sizeof(*seed)) > INT_MAX)
		return -ENOMEM;
	inv = io_opaque_setup_alloc(IO_OPAQUE_SETUP_INVENTORY_HEADER, sizeof(*inv),
				    IO_OPAQUE_SETUP_KMZERO);
	if (!inv)
		return -ENOMEM;
	inv->entries = io_opaque_setup_calloc(IO_OPAQUE_SETUP_INVENTORY,
					      count, sizeof(*inv->entries));
	seed = io_opaque_setup_array(IO_OPAQUE_SETUP_INVENTORY_SEED, count, sizeof(*seed));
	if (!inv->entries || !seed)
		goto fail;
	INIT_LIST_HEAD(&inv->cooling);
	init_llist_head(&inv->pending);
	spin_lock_init(&inv->cooling_lock);
	atomic_set(&inv->nr_cooling, 0);
	inv->order = order;
	for (i = 0; i < count; i++) {
		struct page *page;

		if (order) {
			page = alloc_pages(IO_OPAQUE_SETUP_GFP | __GFP_COMP, order);
		} else {
			page = io_opaque_inventory_alloc_page();
		}

		if (!page)
			goto fail;
		inv->entries[i].page = page;
		INIT_LIST_HEAD(&inv->entries[i].cooling);
		set_page_private(page, i + 1UL);
		seed[i] = i;
		inv->nr++;
		cond_resched();
	}
	ret = io_opaque_setup_depot(IO_OPAQUE_SETUP_INVENTORY_DEPOT,
				    &inv->depot, seed, inv->nr, IO_OPAQUE_PAGE_MAG_DEPTH);
	if (ret)
		goto fail;
	ret = io_opaque_setup_attach(IO_OPAQUE_SETUP_INVENTORY_USER, &inv->depot, &inv->user);
	if (ret) {
		magazine_depot_destroy(&inv->depot);
		goto fail;
	}
	io_opaque_setup_free(seed);
	*invp = inv;
	ret = io_opaque_mag_init(&inv->magazines, &inv->depot);
	if (ret) {
		io_opaque_inventory_free(invp);
		return ret;
	}
	return 0;
fail:
	for (i = 0; i < inv->nr; i++) {
		set_page_private(inv->entries[i].page, 0);
		io_opaque_setup_put_page(inv->entries[i].page);
	}
	io_opaque_setup_free(seed);
	io_opaque_setup_free(inv->entries);
	io_opaque_setup_free(inv);
	return ret;
}

int io_opaque_inventory_init(struct io_opaque_store *store, u64 count)
{
	return io_opaque_inventory_create(count, 0, &store->inventory);
}

int io_opaque_dense_inventory_init(struct io_opaque_store *store, u64 count, u32 order)
{
	return io_opaque_inventory_create(count, order, &store->dense_inventory);
}

struct page *io_opaque_inventory_take_order(struct io_opaque_store *store, u32 order)
{
	struct io_opaque_inventory *inv = order ? store->dense_inventory : store->inventory;
	struct io_opaque_inventory_entry *entry;
	struct llist_node *node, *next;
	unsigned long index;
	unsigned int scanned = 0, remaining;
	struct page *page = NULL;
	if (!inv || inv->order != order)
		return NULL;
	if (!io_opaque_mag_take(&inv->magazines, &index)) {
		/* Capture/CREATE/compaction take pages only from task context. Return
		 * never takes this lock: it publishes to the MPSC pending list. Batch
		 * that list on a miss, without IRQ/BH masking or touching the depot.
		 */
		if (WARN_ON_ONCE(in_serving_softirq() || in_hardirq() || in_nmi()))
			return NULL;
		spin_lock(&inv->cooling_lock);
		llist_for_each_safe(node, next, llist_del_all(&inv->pending)) {
			entry = llist_entry(node, struct io_opaque_inventory_entry, pending);
			list_add_tail(&entry->cooling, &inv->cooling);
		}
		remaining = atomic_read(&inv->nr_cooling);
		while (!list_empty(&inv->cooling) && remaining--) {
			/* Full snapshot sweep, but each lock hold is bounded as in M. */
			if (scanned++ == 32) {
				spin_unlock(&inv->cooling_lock);
				spin_lock(&inv->cooling_lock);
				if (list_empty(&inv->cooling))
					break;
				scanned = 1;
			}
			entry = list_first_entry(&inv->cooling, struct io_opaque_inventory_entry,
						 cooling);
			list_move_tail(&entry->cooling, &inv->cooling);
			if (page_count(entry->page) != 1)
				continue;
			smp_acquire__after_ctrl_dep();
			list_del_init(&entry->cooling);
			atomic_dec(&inv->nr_cooling);
			index = entry - inv->entries;
			goto found;
		}
		spin_unlock(&inv->cooling_lock);
		return NULL;
found:
		spin_unlock(&inv->cooling_lock);
	}
	page = inv->entries[index].page;
	get_page(page);
	return page;
}

struct page *io_opaque_inventory_take(struct io_opaque_store *store)
{
	return io_opaque_inventory_take_order(store, 0);
}

unsigned int io_opaque_inventory_take_bulk_order(struct io_opaque_store *store,
		u32 order, struct page **pages, unsigned int nr)
{
	unsigned int taken = 0;

	while (taken < nr) {
		struct page *page = io_opaque_inventory_take_order(store, order);

		if (!page)
			break;
		pages[taken++] = page;
	}
	return taken;
}

unsigned int io_opaque_inventory_take_bulk(struct io_opaque_store *store,
		struct page **pages, unsigned int nr)
{
	return io_opaque_inventory_take_bulk_order(store, 0, pages, nr);
}

static void io_opaque_inventory_return(struct io_opaque_inventory *inv, struct page *page)
{
	unsigned long index = page_private(page) - 1;
	struct io_opaque_inventory_entry *entry;
	if (WARN_ON_ONCE(index >= inv->nr || inv->entries[index].page != page))
		return;
	entry = &inv->entries[index];
	put_page(page); /* The pool's base pin prevents a physical free here. */
	if (page_count(page) == 1) {
		smp_acquire__after_ctrl_dep();
		WARN_ON_ONCE(!io_opaque_mag_give(&inv->magazines, index));
	} else {
		atomic_inc(&inv->nr_cooling);
		llist_add(&entry->pending, &inv->pending);
	}
}

static void io_opaque_inventory_free(struct io_opaque_inventory **invp)
{
	struct io_opaque_inventory *inv = *invp;
	u32 i;

	if (!inv)
		return;
	io_opaque_mag_destroy(&inv->magazines);
	WARN_ON_ONCE(magazine_local_available(&inv->user) +
		     magazine_depot_available(&inv->depot) +
		     atomic_read(&inv->nr_cooling) != inv->nr);
	magazine_user_detach(&inv->user);
	WARN_ON_ONCE(magazine_depot_destroy(&inv->depot));
	for (i = 0; i < inv->nr; i++) {
		set_page_private(inv->entries[i].page, 0);
		io_opaque_setup_put_page(inv->entries[i].page);
	}
	io_opaque_setup_free(inv->entries);
	io_opaque_setup_free(inv);
	*invp = NULL;
}

void io_opaque_inventory_destroy(struct io_opaque_store *store)
{
	io_opaque_inventory_free(&store->dense_inventory);
	io_opaque_inventory_free(&store->inventory);
}

void io_opaque_unit_cache_init(struct io_opaque_store *store, u32 limit, u32 order)
{
	struct io_opaque_unit_cache *cache = &store->cache;

	spin_lock_init(&cache->lock);
	INIT_LIST_HEAD(&cache->idle);
	INIT_LIST_HEAD(&cache->cooling);
	cache->limit = limit;
	cache->order = order;
}

/* Sample the tunables for a new store; the cache never exceeds compaction headroom. */
void io_opaque_unit_cache_setup(struct io_opaque_store *store)
{
	u32 order = min_t(u32, READ_ONCE(io_opaque_unit_order), IO_OPAQUE_MAX_ORDER);
	u64 bytes = min_t(u64, READ_ONCE(io_opaque_cache_bytes),
			  store->config.compact_headroom);

	io_opaque_unit_cache_init(store, bytes >> (PAGE_SHIFT + order), order);
}

/*
 * The unit is unreachable from every extent, so nobody can take a new page
 * reference: once only the cache holds it, it stays that way. The acquire
 * pairs with the release in the last outside put_page(), issued after the
 * device or TCP finished reading.
 */
static bool io_opaque_unit_unused(struct page *page)
{
	if (page_count(page) != 1)
		return false;
	smp_acquire__after_ctrl_dep();
	return true;
}

static void io_opaque_unit_release(struct page *page)
{
	set_page_private(page, 0);
	put_page(page);
}

/* Keep a store-owned unit whose last extent reference dropped; false frees it. */
static bool io_opaque_unit_retire(struct io_opaque_store *store,
					    struct page *page)
{
	struct io_opaque_unit_cache *cache = &store->cache;
	bool idle;

	if (!cache->limit || compound_order(page) != cache->order ||
	    PageHWPoison(page) || page_is_pfmemalloc(page))
		return false;
	idle = io_opaque_unit_unused(page);
	spin_lock(&cache->lock);
	/* io_opaque_stop() drains under this lock after setting dead. */
	if (READ_ONCE(store->dead)) {
		spin_unlock(&cache->lock);
		return false;
	}
	if (cache->nr_idle + cache->nr_cooling >= cache->limit) {
		cache->trimmed++;
		spin_unlock(&cache->lock);
		io_opaque_count(IO_OPAQUE_STAT_CACHE_TRIMMED, 1);
		return false;
	}
	if (idle) {
		list_add(&page->lru, &cache->idle);
		cache->nr_idle++;
	} else {
		set_page_private(page, jiffies);
		list_add_tail(&page->lru, &cache->cooling);
		cache->nr_cooling++;
		cache->cooled++;
	}
	spin_unlock(&cache->lock);
	io_opaque_count(IO_OPAQUE_STAT_CACHE_RETIRED, 1);
	if (!idle)
		io_opaque_count(IO_OPAQUE_STAT_CACHE_COOLED, 1);
	io_opaque_count(IO_OPAQUE_STAT_CACHED_BYTES, page_size(page));
	return true;
}

void io_opaque_unit_put(struct io_opaque_store *store, struct page *page)
{
	if (store->inventory) {
		struct io_opaque_inventory *inv = compound_order(page) ?
			store->dense_inventory : store->inventory;

		if (WARN_ON_ONCE(!inv || inv->order != compound_order(page)))
			return;
		io_opaque_inventory_return(inv, page);
		return;
	}
	if (!io_opaque_unit_retire(store, page))
		put_page(page);
}

/* Reuse a cached unit: idle first, then cooling units nobody else references. */
static struct page *io_opaque_unit_take(struct io_opaque_store *store)
{
	struct io_opaque_unit_cache *cache = &store->cache;
	unsigned int probes = 0, promoted = 0, failed = 0, expired = 0;
	u64 unit = PAGE_SIZE << cache->order;
	struct page *page, *next, *unit_page = NULL;
	LIST_HEAD(drop);

	spin_lock(&cache->lock);
	if (list_empty(&cache->idle)) {
		/* Destinations ACK at different rates: probe a few, not just the head. */
		list_for_each_entry_safe(page, next, &cache->cooling, lru) {
			if (probes++ > IO_OPAQUE_UNIT_PROBES)
				break;
			if (io_opaque_unit_unused(page)) {
				list_move(&page->lru, &cache->idle);
				cache->nr_idle++;
				promoted++;
			} else if (time_after(jiffies, page_private(page) +
					      IO_OPAQUE_UNIT_COOL_MAX)) {
				/* The holder keeps the memory valid; stop waiting for it. */
				list_move(&page->lru, &drop);
				expired++;
			} else {
				failed++;
				continue;
			}
			cache->nr_cooling--;
		}
		cache->cooling_hits += promoted;
		cache->probes_failed += failed;
		cache->expired += expired;
	}
	unit_page = list_first_entry_or_null(&cache->idle, struct page, lru);
	if (unit_page) {
		list_del(&unit_page->lru);
		cache->nr_idle--;
		cache->hits++;
	} else {
		cache->misses++;
	}
	spin_unlock(&cache->lock);

	list_for_each_entry_safe(page, next, &drop, lru) {
		list_del(&page->lru);
		io_opaque_unit_release(page);
	}
	if (promoted)
		io_opaque_count(IO_OPAQUE_STAT_CACHE_COOLING_HITS, promoted);
	if (failed)
		io_opaque_count(IO_OPAQUE_STAT_CACHE_PROBES_FAILED, failed);
	if (expired)
		io_opaque_count(IO_OPAQUE_STAT_CACHE_EXPIRED, expired);
	if (!unit_page) {
		io_opaque_count(IO_OPAQUE_STAT_CACHE_MISSES, 1);
		if (expired)
			io_opaque_count(IO_OPAQUE_STAT_CACHED_BYTES, -(expired * unit));
		return NULL;
	}
	set_page_private(unit_page, 0);
	io_opaque_count(IO_OPAQUE_STAT_CACHE_HITS, 1);
	io_opaque_count(IO_OPAQUE_STAT_CACHED_BYTES, -((expired + 1) * unit));
	if (page_to_nid(unit_page) != numa_mem_id())
		io_opaque_count(IO_OPAQUE_STAT_CACHE_REMOTE, 1);
	return unit_page;
}

/* Teardown: release every cached unit; any outside holder keeps its memory. */
void io_opaque_unit_drain(struct io_opaque_store *store)
{
	struct io_opaque_unit_cache *cache = &store->cache;
	struct page *page, *next;
	LIST_HEAD(drop);
	u32 nr;

	if (!cache->limit)
		return;
	spin_lock(&cache->lock);
	list_splice_init(&cache->idle, &drop);
	list_splice_init(&cache->cooling, &drop);
	nr = cache->nr_idle + cache->nr_cooling;
	cache->nr_idle = 0;
	cache->nr_cooling = 0;
	spin_unlock(&cache->lock);
	list_for_each_entry_safe(page, next, &drop, lru) {
		list_del(&page->lru);
		io_opaque_unit_release(page);
	}
	if (nr) {
		io_opaque_count(IO_OPAQUE_STAT_CACHE_DRAINED, nr);
		io_opaque_count(IO_OPAQUE_STAT_CACHED_BYTES,
				-((u64)nr * (PAGE_SIZE << cache->order)));
	}
}

/*
 * Destination chunk for compaction and CREATE. With the unit cache enabled,
 * every whole unit comes from the cache or is allocated at the unit order;
 * the remainder, and every chunk of a store without a cache, takes the
 * largest order within the remaining size, falling back to smaller orders.
 */
struct page *io_opaque_dest_page(struct io_opaque_store *store, u64 pages_left,
				 unsigned int *order)
{
	struct io_opaque_unit_cache *cache = &store->cache;
	struct page *page;
	if (store->dense_inventory &&
	    pages_left >= (1ULL << store->dense_inventory->order)) {
		*order = store->dense_inventory->order;
		page = io_opaque_inventory_take_order(store, *order);
		if (page)
			return page;
	}
	if (store->inventory) {
		*order = 0;
		return io_opaque_inventory_take(store);
	}
	if (cache->limit && pages_left >= 1ULL << cache->order) {
		*order = cache->order;
		page = io_opaque_unit_take(store);
		if (page)
			return page;
		page = io_opaque_owned_page(order);
		if (page && *order != cache->order)
			io_opaque_count(IO_OPAQUE_STAT_CACHE_FALLBACKS, 1);
		return page;
	}
	*order = min_t(unsigned int, IO_OPAQUE_MAX_ORDER, ilog2(pages_left));
	return io_opaque_owned_page(order);
}

/*
 * The destination units that a copy of @length bytes takes, if each is as large as
 * io_opaque_dest_page() prefers: whole units of the order of the unit cache, or of the largest
 * order without one, and the rest in powers of two, the largest first. A copy that gets smaller
 * ones takes more.
 */
static u32 io_opaque_dest_units(struct io_opaque_store *store, u64 length)
{
	u64 pages = DIV_ROUND_UP_ULL(length, PAGE_SIZE);
	unsigned int order = store->cache.limit ? store->cache.order : IO_OPAQUE_MAX_ORDER;

	return (pages >> order) + hweight64(pages & (BIT_ULL(order) - 1));
}

int io_opaque_compact_build(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_cursor cursor;
	u64 done = 0, length = op->data->length;
	u32 units = io_opaque_dest_units(store, length);
	bool block_private = IS_ENABLED(CONFIG_IO_URING_OPAQUE_BLOCK) &&
			     io_opaque_content_stable(op->data);
	/*
	 * What the copy holds besides the original: its pages, a block of one chunk for each unit,
	 * and its vector. They are reserved together, so that the copy cannot be refused for its
	 * records after it has taken the room for its pages.
	 */
	u64 charge = ALIGN(length, PAGE_SIZE) +
		     (store->chunk_pool ? 0 : (u64)units * io_opaque_alone_bytes) +
		     (store->chunk_pool ? 0 : io_opaque_vector_bytes(units));
	struct mem_cgroup *old;
	int ret = 0;

	if (READ_ONCE(op->canceled) || READ_ONCE(store->dead))
		return -ECANCELED;
	if (op->data->extent_indexed && io_opaque_chain_validate(op->data))
		return -EIO;
	/* Registered roots are tagged before the first destination allocation. */
	if (store->chunk_pool) {
		ret = io_opaque_handoff_reserve(op, charge);
		if (ret)
			return ret;
	} else {
		return -ENOBUFS;
	}
	op->copy_reserved = true;
	old = set_active_memcg(store->memcg);
	/* Dispatcher work has no issuer lock: use the store's setup-owned,
	 * serialized coordinator pair, never the originating ring's pair. */
	op->replacement = io_opaque_data_new(store);
	if (!op->replacement) {
		ret = -ENOMEM;
		goto out;
	}
	op->replacement->forward_only = op->data->forward_only;
	io_opaque_builder_index_init(store, op->replacement);
	cursor.extent = io_opaque_data_first(op->data);
	cursor.offset = 0;
	while (done < length) {
		u64 pages_left = DIV_ROUND_UP_ULL(length - done, PAGE_SIZE);
		unsigned int flags = IO_OPAQUE_EXT_RESERVED;
		struct io_opaque_extent *extent;
		unsigned int order;
		struct page *page;
		u32 chunk;

		if (READ_ONCE(op->canceled) || READ_ONCE(store->dead)) {
			ret = -ECANCELED;
			goto out;
		}
		page = io_opaque_dest_page(store, pages_left, &order);
		if (!page) {
			ret = -ENOMEM;
			goto out;
		}
		chunk = min_t(u64, length - done, PAGE_SIZE << order);
		/*
		 * The block of the unit comes out of the reservation, while what is left of it
		 * still covers the pages to come. A copy of smaller units than it was reserved
		 * for pays for the rest as CREATE does.
		 */
		if (!store->chunk_pool &&
		    op->reserved >= pages_left * PAGE_SIZE + io_opaque_alone_bytes)
			flags |= IO_OPAQUE_EXT_COVERED;
		extent = io_opaque_extent_new(store, page, 0, chunk, done, flags);
		if (IS_ERR(extent)) {
			io_opaque_unit_put(store, page);
			ret = PTR_ERR(extent);
			goto out;
		}
		extent->backing->ref = IO_OPAQUE_REF_UNIT;
		extent->backing->block_private = block_private;
		extent->backing->content_stable = block_private;
		op->reserved -= page_size(page);
		if (flags & IO_OPAQUE_EXT_COVERED)
			op->reserved -= io_opaque_alone_bytes;
		if (op->replacement->extent_indexed)
			io_opaque_builder_index_append(store, op->replacement, extent);
		else {
			io_opaque_extent_owner(extent, op->replacement);
			list_add_tail(&extent->list, &op->replacement->extents);
		}
		ret = io_opaque_compact_copy(op, &cursor, page, chunk);
		if (ret)
			goto out;
		io_opaque_count(IO_OPAQUE_STAT_COMPACT_BYTES, chunk);
		done += chunk;
		op->replacement->length = done;
		cond_resched();
	}
	ret = io_opaque_vector(store, op->replacement, false, &op->reserved);
	if (!ret)
		op->replacement->dense = true;
out:
	set_active_memcg(old);
	return ret;
}

/* The copy is published or released; what remains charged is payload held. */
void io_opaque_compact_end(struct io_opaque_req *op)
{
	if (!op->transient)
		return;
	io_opaque_release_transient(op->store, op->reserved, op->transient);
	op->reserved = 0;
	op->transient = 0;
}

int io_opaque_compact_publish(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_slot *slot;
	struct io_opaque_data *old;
	int ret = -ESTALE;

	spin_lock(&store->tables);
	slot = io_opaque_lookup(store, op->handle);
	spin_lock(&store->wait_lock);
	if (slot && io_opaque_slot_data(store, slot) == op->data && !store->dead &&
	    !READ_ONCE(op->canceled)) {
		old = op->data;
		/* Test-only identity used to check cross-generation races. */
		if (op->handoff) {
			op->published = op->replacement;
			refcount_inc(&op->published->refs);
		}
		slot->data = op->replacement;
		op->replacement = NULL;
		op->copy_committed = true;
		slot->compacting = false;
		list_del_init(&slot->candidate);
		atomic64_add(old->length, &store->compacted);
		atomic64_inc(&store->compactions);
		ret = 0;
	} else {
		old = NULL;
	}
	spin_unlock(&store->wait_lock);
	spin_unlock(&store->tables);
	io_opaque_data_put(store, old);
	return ret;
}

void io_opaque_compact_before_publish(struct io_opaque_req *op)
{
}

void io_opaque_compact_after_publish(struct io_opaque_req *op)
{
}

/* One dispatcher owns the complete copy, publication, and settlement. */
static int io_opaque_compact_run(struct io_opaque_req *op, bool automatic)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_slot *slot;
	int ret = io_opaque_compact_build(op);

	if (!ret) {
		io_opaque_compact_before_publish(op);
		ret = io_opaque_compact_publish(op);
		if (!ret)
			io_opaque_compact_after_publish(op);
	}
	spin_lock(&store->tables);
	slot = io_opaque_lookup(store, op->handle);
	if (slot && io_opaque_slot_data(store, slot) == op->data) {
		slot->compacting = false;
		if (automatic && ret)
			slot->retry = jiffies + HZ;
	}
	spin_unlock(&store->tables);
	if (op->handoff) {
		io_opaque_handoff_settle(op);
	} else {
		io_opaque_data_put(store, op->data);
		op->data = NULL;
		io_opaque_data_put(store, op->replacement);
		op->replacement = NULL;
		io_opaque_compact_end(op);
	}
	return ret;
}

void io_opaque_compact_work(struct work_struct *work)
{
	struct io_opaque_store *store = container_of(to_delayed_work(work),
						   struct io_opaque_store, compact_work);
	unsigned long delay = MAX_JIFFY_OFFSET;
	unsigned long now;
	unsigned int i;

	atomic_inc(&store->bg_writers);
	smp_mb__after_atomic();
	/* Once shutdown is observed, drain every accepted request in this run. */
	for (i = 0; i < 8 || READ_ONCE(store->dead); i++) {
		struct io_opaque_req *op;
		int ret;

		scoped_guard(spinlock, &store->wait_lock) {
			op = list_first_entry_or_null(&store->copies, struct io_opaque_req, wait);
			if (op)
				list_del_init(&op->wait);
		}
		if (!op)
			break;
		ret = io_opaque_compact_run(op, false);
		/* Cancellation cannot complete a request still owned by this worker. */
		io_opaque_queue_ready(op, ret);
	}
	io_opaque_auto_compact(store);
	/* Keep automatic scans paced even when manual requests wake us early. */
	scoped_guard(spinlock, &store->tables) {
		now = jiffies;
		if (!store->dead && (store->policy.flags & IORING_OPAQUE_POLICY_F_AUTO_COMPACT) &&
		    !list_empty(&store->candidates))
			delay = time_before(now, store->auto_at) ? store->auto_at - now : 0;
		scoped_guard(spinlock, &store->wait_lock) {
			if (!list_empty(&store->copies))
				delay = 0;
			if (delay != MAX_JIFFY_OFFSET)
				queue_delayed_work(system_dfl_wq, &store->compact_work, delay);
		}
	}
	smp_mb__before_atomic();
	atomic_dec(&store->bg_writers);
}

int io_opaque_compact_start(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_data *data;
	struct io_opaque_slot *slot;

	scoped_guard(spinlock, &store->tables) {
		if (store->dead)
			return -ESHUTDOWN;
		slot = io_opaque_lookup(store, op->handle);
		data = slot ? io_opaque_slot_data(store, slot) : NULL;
		if (!data)
			return -ESTALE;
		/* A dense copy would move the bytes out of the area. */
		if (data->mapped || data->datagram)
			return -EOPNOTSUPP;
		if (slot->compacting)
			return -EBUSY;
		if (data->dense)
			return 0;
		op->data = data;
		refcount_inc(&data->refs);
		slot->compacting = true;
		io_opaque_wait(op, IO_OPAQUE_COPY_WORK);
		scoped_guard(spinlock, &store->wait_lock)
			list_add_tail(&op->wait, &store->copies);
		mod_delayed_work(system_dfl_wq, &store->compact_work, 0);
		io_opaque_count(IO_OPAQUE_STAT_COMPACT_WORKER, 1);
		return IOU_ISSUE_SKIP_COMPLETE;
	}
}

#define IO_OPAQUE_POLICY_CHUNK_SLOTS	IO_OPAQUE_POLICY_CHUNK
#define IO_OPAQUE_POLICY_BETWEEN(store)	((void)(store))

/*
 * Install @policy and mark the objects it concerns as candidates, or not. Where
 * the table of handles is long this is the longest thing done under tables, so
 * the walk drops it every IO_OPAQUE_POLICY_CHUNK_SLOTS slots and those waiting
 * for it wait for a chunk. What happens between chunks cannot hurt it. The
 * policy is in force from the first one, so an object published meanwhile joins
 * the candidates by itself, or does not, and one freed leaves them; the walk
 * adds a slot only if it is not on the list. A second change that starts
 * meanwhile walks the whole table itself, so the first gives up when it comes
 * back and finds it was overtaken, as it does if the store has stopped. The
 * table may grow between chunks too: the walk goes on into the segments that
 * have been added, whose objects are in the same case.
 */
static int io_opaque_apply_policy(struct io_opaque_store *store,
					    const struct io_uring_opaque_policy *policy)
{
	bool automatic = policy->flags & IORING_OPAQUE_POLICY_F_AUTO_COMPACT;
	struct io_opaque_slot *slot;
	unsigned int walked = 0;
	u64 i;
	u32 seq;

	spin_lock(&store->tables);
	if (store->dead) {
		spin_unlock(&store->tables);
		return -ESHUTDOWN;
	}
	store->policy = *policy;
	store->tokens = policy->burst_bytes;
	store->token_time = jiffies;
	store->auto_at = jiffies;
	seq = ++store->policy_seq;
	io_opaque_for_each_slot(store, i, slot) {
		struct io_opaque_data *data = io_opaque_slot_data(store, slot);

		if (automatic && data && !data->dense && !data->forward_only && !data->datagram &&
		    !data->mapped && list_empty(&slot->candidate)) {
			list_add_tail(&slot->candidate, &store->candidates);
			slot->retry = jiffies;
		} else if (!automatic) {
			list_del_init(&slot->candidate);
		}
		if (++walked < IO_OPAQUE_POLICY_CHUNK_SLOTS || !io_opaque_slot_at(store, i + 1))
			continue;
		walked = 0;
		spin_unlock(&store->tables);
		IO_OPAQUE_POLICY_BETWEEN(store);
		cond_resched();
		spin_lock(&store->tables);
		if (store->dead) {
			spin_unlock(&store->tables);
			return -ESHUTDOWN;
		}
		if (store->policy_seq != seq) {
			spin_unlock(&store->tables);
			return 0;
		}
	}
	if (automatic) {
		mod_delayed_work(system_dfl_wq, &store->compact_work, 0);
	} else {
		guard(spinlock)(&store->wait_lock);
		/* Policy changes cannot cancel an accepted manual request. */
		if (list_empty(&store->copies))
			cancel_delayed_work(&store->compact_work);
	}
	spin_unlock(&store->tables);
	return 0;
}

int io_opaque_set_policy(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_uring_opaque_policy policy;
	int ret;

	if (op->length < offsetof(struct io_uring_opaque_policy, __resv) ||
	    op->length > PAGE_SIZE)
		return -EINVAL;
	ret = copy_struct_from_user(&policy, sizeof(policy), op->addr, op->length);
	if (ret)
		return ret;
	if ((policy.flags & ~IORING_OPAQUE_POLICY_F_AUTO_COMPACT) ||
	    policy.__resv0 || !mem_is_zero(policy.__resv, sizeof(policy.__resv)) ||
	    policy.bytes_per_second > SZ_1T || policy.burst_bytes > store->config.hard_limit ||
	    policy.max_temporary_bytes > store->config.hard_limit)
		return -EINVAL;
	if ((policy.flags & IORING_OPAQUE_POLICY_F_AUTO_COMPACT) &&
	    (!policy.bytes_per_second || !policy.burst_bytes ||
	     policy.max_temporary_bytes < PAGE_SIZE))
		return -EINVAL;
	return io_opaque_apply_policy(store, &policy);
}

/* The same dispatcher handles bounded scans and the store-wide token bucket. */
static void io_opaque_auto_compact(struct io_opaque_store *store)
{
	struct io_opaque_req op = { .store = store };
	struct io_opaque_slot *slot = NULL;
	struct io_uring_opaque_policy policy;
	u64 minted, elapsed;
	u64 length = 0;
	u32 policy_seq;
	unsigned int scanned = 0;
	int ret;

	spin_lock(&store->tables);
	policy = store->policy;
	policy_seq = store->policy_seq;
	if (store->dead || !(policy.flags & IORING_OPAQUE_POLICY_F_AUTO_COMPACT) ||
	    time_before(jiffies, store->auto_at))
		goto unlock;
	store->auto_at = jiffies + msecs_to_jiffies(100);
	elapsed = jiffies - store->token_time;
	if (check_mul_overflow(elapsed, policy.bytes_per_second, &minted))
		minted = policy.burst_bytes;
	else
		minted = div_u64(minted, HZ);
	store->tokens = min(policy.burst_bytes, store->tokens + min(minted, policy.burst_bytes));
	store->token_time = jiffies;
	while (!list_empty(&store->candidates) && scanned++ < 32) {
		struct io_opaque_data *data;
		u64 dense, saving;

		slot = list_first_entry(&store->candidates, struct io_opaque_slot, candidate);
		list_move_tail(&slot->candidate, &store->candidates);
		data = io_opaque_slot_data(store, slot);
		if (!data || data->dense) {
			list_del_init(&slot->candidate);
			continue;
		}
		if (slot->compacting || time_before(jiffies, slot->retry) ||
		    time_before(jiffies, slot->born + msecs_to_jiffies(100)))
			continue;
		dense = ALIGN(data->length, PAGE_SIZE);
		saving = data->charge > dense ? data->charge - dense : 0;
		/* Selection heuristics are implementation details, not UAPI. */
		if ((!saving && data->nr == 1) ||
		    (saving && saving * 100 < data->charge * 25) ||
		    dense > policy.max_temporary_bytes || data->length > policy.burst_bytes) {
			/* Immutable backing cannot become eligible without a new policy. */
			list_del_init(&slot->candidate);
			continue;
		}
		if (data->length > store->tokens)
			continue;
		slot->compacting = true;
		store->tokens -= data->length;
		op.data = data;
		length = data->length;
		refcount_inc(&data->refs);
		op.handle = io_opaque_handle(slot->index, slot->generation);
		break;
	}
unlock:
	spin_unlock(&store->tables);
	if (op.data) {
		io_opaque_count(IO_OPAQUE_STAT_COMPACT_AUTO, 1);
		ret = io_opaque_compact_run(&op, true);
		if (ret && !op.copy_reserved) {
			spin_lock(&store->tables);
			if (store->policy_seq == policy_seq)
				store->tokens = min(policy.burst_bytes, store->tokens + length);
			spin_unlock(&store->tables);
		}
	}
}
