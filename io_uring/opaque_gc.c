// SPDX-License-Identifier: GPL-2.0
/* Area-owned retirement of sent mapped versions. */
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include "opaque_internal.h"
#include "opaque_gc.h"
#include "zcrx.h"

#define OPAQUE_GC_DELAY_MS 100
#define OPAQUE_GC_FREES 1000
#define OPAQUE_GC_BATCH 4096
#define OPAQUE_GC_SLOT_BATCH 64
/* Scheduling hint only: at 4 KiB, start after about 2 MiB of retired extents. */
#define OPAQUE_GC_EARLY_SLOTS 512
/* Base spacing; no-progress pressure waves back off to the ordinary cap. */
#define OPAQUE_GC_PRESSURE_MS 2
#define OPAQUE_GC_PRESSURE_MAX_BATCHES 4
#define OPAQUE_GC_BEGIN_RETRIES 2
#define OPAQUE_GC_CREDIT_SAMPLE 16

#define gc_diag(gc) zcrx_diag_ptr((gc)->area->ifq)

/* Control-plane registry: not taken by polling, enqueue or ordinary page put. */
static DEFINE_MUTEX(opaque_gc_areas_lock);
static LIST_HEAD(opaque_gc_areas);

struct io_opaque_gc_slot {
	struct list_head roots;
	struct list_head active;
	struct io_zcrx_gc_token token;
	bool ended;
	bool held;
	u32 held_seq;
	bool stalled;
	u8 begin_retries;
	u32 retry_seq;
};

struct io_opaque_gc {
	struct io_zcrx_area *area;
	/* Serializes the worker and store-close cancellation, never a page put. */
	struct mutex run_lock;
	/* Arrival publication, trigger state and the work's single ifq reference. */
	spinlock_t lock;
	struct list_head arrivals;
	/* Unvisited members of this sweep, followed by deferred/visited members. */
	struct list_head zone;
	struct list_head checked;
	struct list_head active;
	struct list_head visited;
	struct delayed_work work;
	u64 pending;
	u64 pending_peak;
	u32 frees;
	u32 retired_slots;
	u32 early;
	bool armed;
	bool kick;
	/* run_lock owns the finite sweep and its progress, not enqueue. */
	bool sweeping, sweep_progress;
	bool held_progress;
	u32 wave_seq, wave_request_seq;
	u32 nr_slots;
	struct io_opaque_gc_stats stats;
	struct list_head fresh;
	struct list_head next_zone;
	unsigned long next_scan;
	u32 held_seq;
	bool scan_valid, held_wave, pressure_wave;
	u64 peak_epoch;
	u32 budget_kicks, watermark_kicks;
	/* gc->lock owns requests, the pressure-store links and queued deadline. */
	struct list_head pressure;
	unsigned long pressure_after, scheduled_at;
	unsigned long pressure_end, pressure_base;
	u32 backoff_level, request_seq;
	u32 wave_slots;
	bool scan_requested, queued, running;
	struct list_head gauge_link;
	/* run_lock-owned scratch for batched provider lock acquisitions. */
	struct io_opaque_gc_slot *batch_slots[OPAQUE_GC_SLOT_BATCH];
	struct io_zcrx_gc_token *batch_tokens[OPAQUE_GC_SLOT_BATCH];
	u32 batch_slot_idx[OPAQUE_GC_SLOT_BATCH];
	int batch_rets[OPAQUE_GC_SLOT_BATCH];
	u8 batch_map[OPAQUE_GC_SLOT_BATCH];
	bool batch_done[OPAQUE_GC_SLOT_BATCH];
	bool batch_progress[OPAQUE_GC_SLOT_BATCH];
	bool batch_retry[OPAQUE_GC_SLOT_BATCH];
	bool batch_release[OPAQUE_GC_SLOT_BATCH];
	bool batch_finish[OPAQUE_GC_SLOT_BATCH];
	struct io_opaque_gc_slot slots[];
};

static void opaque_gc_set_backoff(struct io_opaque_gc *gc, u32 level)
{
	lockdep_assert_held(&gc->lock);
	zcrx_diag_do(gc_diag(gc), GC_BACKOFF_WRITE, WRITE_ONCE(gc->backoff_level, level));
}

u32 io_opaque_gc_backoff_level(void)
{
	struct io_opaque_gc *gc;
	u32 level = 0;

	/* Serialize only area creation/destruction with a diagnostic read. The
	 * worker publishes a scalar without this lock or any shared atomic RMW.
	 */
	guard(mutex)(&opaque_gc_areas_lock);
	list_for_each_entry(gc, &opaque_gc_areas, gauge_link)
		level = max(level, READ_ONCE(gc->backoff_level));
	return level;
}

/* run_lock owns the zone, slot cohorts, tokens and all backing GC fields.
 * Each member extent keeps its root's logical ref. Therefore a matching
 * refs == gc_refs is an ownership proof, not a guessed subtraction from a
 * page count. Roots in other stores are independent physical references and
 * are gathered in the same area slot. A live version/stream still sharing a
 * root prevents that root from joining the physical release cohort.
 */
typedef bool (*opaque_gc_visit)(struct io_opaque_gc *, struct io_opaque_data *,
				struct io_opaque_backing *);

static bool opaque_gc_walk(struct io_opaque_gc *gc, struct io_opaque_data *data,
			   opaque_gc_visit visit)
{
	struct io_opaque_store *store = data->chain_store;
	struct io_opaque_extent *extent;

	if (data->gc_damaged) {
		struct io_opaque_chunk *pool = store->chunk_pool;
		u32 i, found = 0;

		/* As final destruction does, trust live ownership and roots, not links. */
		for (i = 0; i < store->nr_chunk_pool; i++) {
			gc->stats.version_walks++;
			extent = &pool[i].extent;
			if (zcrx_diag_read(gc_diag(gc), GC_OWNER_TAG_READ,
					   READ_ONCE(extent->owner)) != data)
				continue;
			if (!visit(gc, data, extent->backing))
				return false;
			found++;
		}
		return found == data->owned;
	}
	for (extent = io_opaque_data_first(data); extent;
	     extent = io_opaque_data_next(data, extent)) {
		gc->stats.version_walks++;
		if (!visit(gc, data, extent->backing))
			return false;
	}
	return true;
}

static bool opaque_gc_root_valid(struct io_opaque_gc *gc, struct io_opaque_data *data,
				 struct io_opaque_backing *root)
{
	u32 slot;

	if (!root->area ||
	    (root->ref != IO_OPAQUE_REF_PAGE && root->ref != IO_OPAQUE_REF_MAIO &&
	     root->ref != IO_OPAQUE_REF_PP) ||
	    (!root->units && root->ref == IO_OPAQUE_REF_PAGE))
		return false;
	if (root->gc_slot < gc->area->nia.num_niovs &&
	    gc->area->mem.pages[root->gc_slot] == root->page)
		return true;
	if (!io_zcrx_kmem_lookup(gc->area, root->page, &slot))
		return false;
	root->gc_slot = slot;
	return true;
}

static bool opaque_gc_enroll_root(struct io_opaque_gc *gc, struct io_opaque_data *data,
				  struct io_opaque_backing *root)
{
	struct io_opaque_gc_slot *slot;

	if (!root->units) {
		root->gc_done = true;
		return true;
	}
	if (!root->gc_refs++) {
		root->gc_store = data->chain_store;
		slot = &gc->slots[root->gc_slot];
		if (list_empty(&slot->roots)) {
			list_add_tail(&slot->active, &gc->fresh);
			slot->held = false;
			slot->stalled = false;
			gc->nr_slots++;
		}
		list_add_tail(&root->gc_link, &slot->roots);
	}
	if (root->gc_done)
		return true;
	slot = &gc->slots[root->gc_slot];
	/* Only an arrival affecting THIS cohort earns an early retest. A generation
	 * distinguishes parked nodes from a whole held list activated in O(1).
	 */
	if (slot->held && slot->held_seq == gc->held_seq) {
		list_move_tail(&slot->active, &gc->fresh);
		slot->held = false;
	}
	return true;
}

static bool opaque_gc_remove_root(struct io_opaque_gc *gc, struct io_opaque_data *data,
				  struct io_opaque_backing *root)
{
	struct io_opaque_gc_slot *slot;

	if (!root->units)
		return true;
	slot = &gc->slots[root->gc_slot];
	if (--root->gc_refs)
		return true;
	if (!root->gc_done) {
		list_del_init(&root->gc_link);
		if (list_empty(&slot->roots)) {
			list_del_init(&slot->active);
			gc->nr_slots--;
			/* Store close is cancellation, not evidence of recycling. */
			if (slot->token.ifq)
				io_zcrx_maio_gc_quarantine_abort(&slot->token);
			slot->ended = false;
		}
	}
	root->gc_store = NULL;
	return true;
}

static bool opaque_gc_root_done(struct io_opaque_gc *gc, struct io_opaque_data *data,
				struct io_opaque_backing *root)
{
	return !root->units || root->gc_done;
}

static void opaque_gc_finish_batch(struct io_opaque_gc *gc, struct list_head *done)
{
	struct io_opaque_store *last_store = NULL;
	struct io_opaque_data *data, *next;
	u64 acc_charge = 0;

	if (list_empty(done))
		return;
	list_for_each_entry(data, done, gc_link) {
		if (data->gc_enrolled)
			opaque_gc_walk(gc, data, opaque_gc_remove_root);
	}
	spin_lock(&gc->lock);
	zcrx_diag(gc_diag(gc), GC_FINISH_PENDING_LOCK, 0);
	list_for_each_entry(data, done, gc_link) {
		struct io_opaque_store *store = data->chain_store;

		gc->pending--;
		if (!--store->gc_pending)
			list_del_init(&store->gc_pressure);
	}
	if (!gc->pending)
		opaque_gc_set_backoff(gc, 0);
	zcrx_diag(gc_diag(gc), GC_FINISH_PENDING_UNLOCK, 0);
	spin_unlock(&gc->lock);

	list_for_each_entry_safe(data, next, done, gc_link) {
		struct io_opaque_store *store = data->chain_store;

		list_del_init(&data->gc_link);
		if (last_store && last_store != store) {
			io_opaque_gc_flush_budget(last_store, acc_charge);
			io_opaque_put(last_store);
			last_store = NULL;
			acc_charge = 0;
		}
		acc_charge += io_opaque_gc_finish_data_charge(store, data);
		if (!last_store)
			last_store = store;
		else
			io_opaque_put(store);
		cond_resched();
	}
	if (last_store) {
		io_opaque_gc_flush_budget(last_store, acc_charge);
		io_opaque_put(last_store);
	}
}

/* A completed token describes the preceding use even if a refill has already
 * reused this page. Only roots whose physical references were handed off by
 * that claim become done; newly arrived roots must earn their own claim. */
static void opaque_gc_mark_slot_done(struct io_opaque_gc *gc, struct io_opaque_gc_slot *slot)
{
	struct io_opaque_backing *root, *next;

	slot->ended = false;
	list_for_each_entry_safe(root, next, &slot->roots, gc_link) {
		if (!root->gc_released)
			continue;
		root->gc_done = true;
		list_del_init(&root->gc_link);
	}
	if (list_empty(&slot->roots)) {
		list_del_init(&slot->active);
		gc->nr_slots--;
	}
}

static bool opaque_gc_slot_ready_release(struct io_opaque_gc *gc,
					 struct io_opaque_gc_slot *slot,
					 bool *can_finish)
{
	struct io_opaque_backing *root;
	struct page *page;
	u32 ordinary = 0, pool = 0;
	bool release = false;

	*can_finish = false;
	if (list_empty(&slot->roots))
		return false;
	page = list_first_entry(&slot->roots, struct io_opaque_backing, gc_link)->page;
	list_for_each_entry(root, &slot->roots, gc_link) {
		if (root->gc_released)
			continue;
		if (zcrx_diag_read(gc_diag(gc), GC_ROOT_REFS,
				   refcount_read(&root->refs)) != root->gc_refs)
			return false;
		if (root->ref == IO_OPAQUE_REF_PAGE) {
			if (check_add_overflow(ordinary, (u32)root->units, &ordinary))
				return false;
		} else if (check_add_overflow(pool, (u32)root->units, &pool)) {
			return false;
		}
		release = true;
	}
	if (!release) {
		*can_finish = true;
		return false;
	}
	/*
	 * Pool fields are only pinned by a pool reference. With none of ours,
	 * do not read them: the provider token can wait for actual LIMBO.
	 */
	if (pool && zcrx_diag_read(gc_diag(gc), GC_POOL_REFS,
				   atomic_long_read(&page->pp_ref_count)) != pool)
		return false;
	if (slot->token.ifq && !slot->ended &&
	    check_add_overflow(ordinary, 1U, &ordinary))
		return false;
	return page_pool_page_is_quiet_except(page, ordinary);
}

static bool opaque_gc_release_batch(struct io_opaque_gc *gc, u32 nr)
{
	struct io_zcrx_ifq *ifq = gc->area->ifq;
	struct io_opaque_gc_slot **slots = gc->batch_slots;
	bool any_progress = false;
	u32 i, k, cnt;

	/* Phase A: complete any tokens carried over from an earlier wave. */
	cnt = 0;
	for (i = 0; i < nr; i++) {
		gc->batch_progress[i] = false;
		gc->batch_retry[i] = false;
		gc->batch_release[i] = false;
		gc->batch_finish[i] = false;
		if (slots[i]->token.ifq) {
			gc->batch_tokens[cnt] = &slots[i]->token;
			gc->batch_map[cnt] = i;
			cnt++;
		}
	}
	if (cnt) {
		io_zcrx_maio_gc_complete_batch(ifq, gc->batch_tokens,
					       gc->batch_done, cnt, false);
		for (k = 0; k < cnt; k++) {
			if (!gc->batch_done[k])
				continue;
			i = gc->batch_map[k];
			opaque_gc_mark_slot_done(gc, slots[i]);
			gc->batch_progress[i] = true;
			gc->batch_retry[i] = true;
		}
	}

	/* Phase B: inspect ready cohorts and batch quarantine_begin. */
	cnt = 0;
	for (i = 0; i < nr; i++) {
		if (!opaque_gc_slot_ready_release(gc, slots[i], &gc->batch_finish[i]))
			continue;
		if (!slots[i]->token.ifq) {
			gc->batch_slot_idx[cnt] = slots[i] - gc->slots;
			gc->batch_tokens[cnt] = &slots[i]->token;
			gc->batch_map[cnt] = i;
			cnt++;
		} else {
			gc->batch_release[i] = true;
		}
	}
	if (cnt) {
		io_zcrx_maio_gc_quarantine_begin_batch(ifq, gc->batch_slot_idx,
						       gc->batch_tokens,
						       gc->batch_rets, cnt);
		for (k = 0; k < cnt; k++) {
			int ret = gc->batch_rets[k];

			i = gc->batch_map[k];
			if (!ret) {
				gc->batch_release[i] = true;
				continue;
			}
			gc->batch_retry[i] = false;
			if (ret == -EAGAIN) {
				if (slots[i]->begin_retries < OPAQUE_GC_BEGIN_RETRIES) {
					slots[i]->begin_retries++;
					gc->stats.begin_retries++;
					gc->batch_retry[i] = true;
				}
			} else {
				gc->stats.permanent_errors++;
				WARN_ONCE(1, "opaque GC quarantine_begin failed: %d\n", ret);
			}
		}
	}

	/* Phase C: release backing pool/page refs outside alloc_lock. */
	for (i = 0; i < nr; i++) {
		struct io_opaque_backing *root;

		if (!gc->batch_release[i])
			continue;
		list_for_each_entry(root, &slots[i]->roots, gc_link)
			if (!root->gc_released)
				io_opaque_gc_release_backing(root->gc_store, root);
		gc->batch_progress[i] = true;
		gc->batch_retry[i] = true;
		gc->batch_finish[i] = true;
	}

	/* Phase D: batch quarantine_end, then one reclaim + complete pass. */
	cnt = 0;
	for (i = 0; i < nr; i++) {
		if (gc->batch_finish[i] && slots[i]->token.ifq && !slots[i]->ended) {
			gc->batch_tokens[cnt] = &slots[i]->token;
			gc->batch_map[cnt] = i;
			cnt++;
		}
	}
	if (cnt) {
		io_zcrx_maio_gc_quarantine_end_batch(ifq, gc->batch_tokens,
						     gc->batch_rets, cnt);
		for (k = 0; k < cnt; k++) {
			if (gc->batch_rets[k])
				continue;
			i = gc->batch_map[k];
			slots[i]->ended = true;
			gc->batch_progress[i] = true;
			gc->batch_retry[i] = true;
		}
	}

	cnt = 0;
	for (i = 0; i < nr; i++) {
		if (gc->batch_finish[i] && slots[i]->ended) {
			gc->batch_tokens[cnt] = &slots[i]->token;
			gc->batch_map[cnt] = i;
			cnt++;
		}
	}
	if (cnt) {
		io_zcrx_maio_gc_complete_batch(ifq, gc->batch_tokens,
					       gc->batch_done, cnt, true);
		for (k = 0; k < cnt; k++) {
			if (!gc->batch_done[k])
				continue;
			i = gc->batch_map[k];
			opaque_gc_mark_slot_done(gc, slots[i]);
			gc->batch_progress[i] = true;
			gc->batch_retry[i] = true;
		}
	}

	for (i = 0; i < nr; i++) {
		struct io_opaque_gc_slot *slot = slots[i];
		bool changed = gc->batch_progress[i];

		any_progress |= changed;
		gc->held_progress |= changed && slot->stalled;
		if (!list_empty(&slot->roots)) {
			if (gc->batch_retry[i]) {
				list_move_tail(&slot->active, &gc->active);
				slot->held = false;
			}
			if (!changed)
				slot->stalled = true;
		}
	}
	return any_progress;
}

static unsigned long opaque_gc_now(struct io_opaque_gc *gc);

static void opaque_gc_schedule(struct io_opaque_gc *gc, unsigned long delay)
{
	lockdep_assert_held(&gc->lock);
	gc->queued = true;
	gc->scheduled_at = opaque_gc_now(gc) + delay;
	mod_delayed_work(system_dfl_wq, &gc->work, delay);
}

/*
 * Mirror area counters once per slice into the existing read-only stats.
 * Peaks are maxima across areas/CPUs, not a sum of unrelated high waters.
 */
static unsigned long opaque_gc_now(struct io_opaque_gc *gc)
{
	return jiffies;
}

/* A pressure request must never postpone an already queued fresh-work slice. */
static void opaque_gc_expedite(struct io_opaque_gc *gc, unsigned long delay)
{
	/* Its final locked check consumes the hint. Do not queue a redundant
	 * callback that could outlive the current callback's last work pin.
	 */
	if (gc->running)
		return;
	if (!gc->queued || time_after(gc->scheduled_at, opaque_gc_now(gc) + delay))
		opaque_gc_schedule(gc, delay);
}

static bool opaque_gc_waiting(struct io_opaque_store *store)
{
	/* A hint only: list writers use wait_lock; no waiter is dereferenced. */
	return zcrx_diag_read(zcrx_diag_ptr(store->maio), GC_WAIT_HINT,
			      /* Hint only; no waiter is dereferenced. */
			      data_race(READ_ONCE(store->budget_waits.next))) !=
		&store->budget_waits;
}

static bool opaque_gc_low_credit(struct io_opaque_store *store)
{
	return zcrx_diag_read(zcrx_diag_ptr(store->maio), GC_CREDIT_READ,
			      atomic64_read(&store->bytes)) >= store->gc_low_credit;
}

static unsigned long opaque_gc_pressure_delay(u32 slots)
{
	u32 batches = slots ? 1 + (slots - 1) / OPAQUE_GC_BATCH : 1;

	return min(batches, OPAQUE_GC_PRESSURE_MAX_BATCHES) *
		msecs_to_jiffies(OPAQUE_GC_PRESSURE_MS);
}

static unsigned long opaque_gc_backoff_delay(struct io_opaque_gc *gc)
{
	return min(gc->pressure_base << gc->backoff_level,
		   msecs_to_jiffies(OPAQUE_GC_DELAY_MS));
}

static void opaque_gc_pressure_reset(struct io_opaque_gc *gc)
{
	unsigned long base_at = gc->pressure_end + gc->pressure_base;

	lockdep_assert_held(&gc->lock);
	opaque_gc_set_backoff(gc, 0);
	gc->request_seq++;
	if (gc->scan_valid && time_after(gc->pressure_after, base_at))
		gc->pressure_after = base_at;
}

static void opaque_gc_pressure_request(struct io_opaque_gc *gc,
				       struct io_opaque_store *store, bool budget, bool reset)
{
	unsigned long now = opaque_gc_now(gc);

	lockdep_assert_held(&gc->lock);
	if (reset)
		opaque_gc_pressure_reset(gc);
	/* The pending versions already pin this store; no new reference kind. */
	if (store->gc_pending && list_empty(&store->gc_pressure))
		list_add_tail(&store->gc_pressure, &gc->pressure);
	/* A park without its own retired versions still requests one area wave,
	 * but leaves no unpinned store pointer for the worker to retain.
	 */
	if (!gc->scan_requested) {
		gc->scan_requested = true;
		if (budget)
			gc->budget_kicks++;
		else
			gc->watermark_kicks++;
	} else if (!reset) {
		return;
	}
	opaque_gc_expedite(gc, gc->scan_valid && time_before(now, gc->pressure_after) ?
			   gc->pressure_after - now : 0);
}

static void opaque_gc_pressure_prune(struct io_opaque_gc *gc)
{
	unsigned int n;

	lockdep_assert_held(&gc->lock);
	/* One live head suffices to demand an area wave. Bound the leaf-lock
	 * cleanup even if many stores recovered between callbacks.
	 */
	for (n = 0; n < 64 && !list_empty(&gc->pressure); n++) {
		struct io_opaque_store *store;

		store = list_first_entry(&gc->pressure, struct io_opaque_store, gc_pressure);
		store->gc_low = opaque_gc_low_credit(store);
		if (!zcrx_diag_read(gc_diag(gc), GC_PRUNE_DEAD_READ, READ_ONCE(store->dead)) &&
		    (store->gc_low || opaque_gc_waiting(store)))
			break;
		list_del_init(&store->gc_pressure);
	}
}

static void opaque_gc_work(struct work_struct *work)
{
	struct io_opaque_gc *gc = container_of(to_delayed_work(work), struct io_opaque_gc, work);
	struct io_zcrx_ifq *ifq = gc->area->ifq;
	struct io_opaque_data *data;
	struct io_opaque_gc_slot *slot;
	unsigned int n, slots = 0;
	unsigned long now, delay;
	u64 epoch, walks, retries, errors;
	bool put = false, prompt, progress = false;
	LIST_HEAD(arrivals);
	LIST_HEAD(done_versions);

	zcrx_diag_migrate_begin(gc_diag(gc));
	mutex_lock(&gc->run_lock);
	zcrx_diag(gc_diag(gc), GC_WORK_RUN_LOCK, 0);
	zcrx_diag_migrate_end(gc_diag(gc));
	walks = gc->stats.version_walks;
	retries = gc->stats.begin_retries;
	errors = gc->stats.permanent_errors;
	now = opaque_gc_now(gc);
	epoch = io_opaque_gc_peak_epoch();
	spin_lock(&gc->lock);
	zcrx_diag(gc_diag(gc), GC_WORK_LOCK, 0);
	gc->queued = false;
	gc->running = true;
	if (!gc->pending) {
		put = gc->armed;
		gc->armed = false;
		gc->sweeping = false;
		gc->scan_valid = false;
		gc->scan_requested = false;
		opaque_gc_set_backoff(gc, 0);
		/*
		 * Close may have canceled an expedited batch before its first pass.
		 * A later arm must be able to cross the early threshold again.
		 */
		gc->frees = 0;
		gc->retired_slots = 0;
		gc->kick = false;
		gc->running = false;
		zcrx_diag(gc_diag(gc), GC_WORK_EMPTY_UNLOCK, 0);
		spin_unlock(&gc->lock);
		goto unlock;
	}
	if (gc->peak_epoch != epoch) {
		gc->peak_epoch = epoch;
		gc->pending_peak = gc->pending;
		gc->stats.pending_versions_peak = 0;
		gc->stats.pending_slots_peak = 0;
	}
	gc->frees = 0;
	gc->retired_slots = 0;
	gc->kick = false;
	/* Admit a bounded batch; remaining arrivals retain FIFO order. */
	for (n = 0; n < OPAQUE_GC_BATCH && !list_empty(&gc->arrivals); n++) {
		data = list_first_entry(&gc->arrivals, struct io_opaque_data, gc_link);
		list_move_tail(&data->gc_link, &arrivals);
	}
	zcrx_diag(gc_diag(gc), GC_WORK_ARRIVAL_UNLOCK, 0);
	spin_unlock(&gc->lock);
	while (!list_empty(&arrivals)) {
		data = list_first_entry(&arrivals, struct io_opaque_data, gc_link);
		/* A malformed chain uses independent owner tags. Invalid roots are
		 * outside that recovery contract, as they are for ordinary FREE. */
		if (WARN_ON_ONCE(!opaque_gc_walk(gc, data, opaque_gc_root_valid))) {
			list_move_tail(&data->gc_link, &done_versions);
			progress = true;
			continue;
		}
		opaque_gc_walk(gc, data, opaque_gc_enroll_root);
		data->gc_enrolled = true;
		list_move_tail(&data->gc_link, &gc->next_zone);
		cond_resched();
	}
	if (!list_empty(&done_versions))
		opaque_gc_finish_batch(gc, &done_versions);
	if (!gc->sweeping) {
		list_splice_tail_init(&gc->fresh, &gc->active);
		list_splice_tail_init(&gc->next_zone, &gc->zone);
		spin_lock(&gc->lock);
		zcrx_diag(gc_diag(gc), GC_WAVE_LOCK, 0);
		gc->held_wave = gc->scan_valid &&
			(time_after_eq(now, gc->next_scan) ||
			 (gc->scan_requested && time_after_eq(now, gc->pressure_after)));
		gc->pressure_wave = gc->held_wave && gc->scan_requested;
		gc->wave_request_seq = gc->request_seq;
		if (gc->pressure_wave) {
			gc->stats.pressure_waves++;
			io_opaque_count(IO_OPAQUE_STAT_GC_PRESSURE_WAVES, 1);
			gc->scan_requested = false;
		}
		zcrx_diag(gc_diag(gc), GC_WAVE_UNLOCK, 0);
		spin_unlock(&gc->lock);
		gc->wave_slots = gc->nr_slots;
		if (gc->held_wave) {
			gc->held_seq++;
			list_splice_tail_init(&gc->visited, &gc->active);
			list_splice_tail_init(&gc->checked, &gc->zone);
		}
		gc->sweep_progress = false;
		gc->held_progress = false;
		gc->wave_seq++;
		gc->sweeping = true;
	}
	gc->stats.passes++;
	gc->stats.pending_slots_peak = max_t(u64, gc->stats.pending_slots_peak, gc->nr_slots);
	/*
	 * Unchanged members are visited once per sweep; only actual one-shot token
	 * progress retries a member. New arrivals cannot extend this finite wave.
	 */
	while (slots < OPAQUE_GC_BATCH && !list_empty(&gc->active)) {
		u32 batch_nr = 0;

		while (batch_nr < OPAQUE_GC_SLOT_BATCH &&
		       slots + batch_nr < OPAQUE_GC_BATCH &&
		       !list_empty(&gc->active)) {
			slot = list_first_entry(&gc->active, struct io_opaque_gc_slot, active);
			if (slot->retry_seq != gc->wave_seq) {
				slot->retry_seq = gc->wave_seq;
				slot->begin_retries = 0;
			}
			list_move_tail(&slot->active, &gc->visited);
			slot->held = true;
			slot->held_seq = gc->held_seq;
			gc->batch_slots[batch_nr++] = slot;
		}
		progress |= opaque_gc_release_batch(gc, batch_nr);
		slots += batch_nr;
		cond_resched();
	}
	/* Do not classify a ready large version as held before visiting its last
	 * slot. Fresh waves are finite; arrivals cannot postpone this check.
	 */
	for (n = 0; list_empty(&gc->active) && n < OPAQUE_GC_BATCH &&
	     !list_empty(&gc->zone); n++) {
		data = list_first_entry(&gc->zone, struct io_opaque_data, gc_link);
		list_move_tail(&data->gc_link, &gc->checked);
		if (opaque_gc_walk(gc, data, opaque_gc_root_done)) {
			list_move_tail(&data->gc_link, &done_versions);
			progress = true;
		}
	}
	if (!list_empty(&done_versions))
		opaque_gc_finish_batch(gc, &done_versions);
	if (slots == OPAQUE_GC_BATCH) {
		gc->stats.full_batches++;
		io_opaque_count(IO_OPAQUE_STAT_GC_FULL_BATCHES, 1);
	}
	gc->sweep_progress |= progress;
	prompt = !list_empty(&gc->active) || !list_empty(&gc->zone);
	if (!prompt) {
		gc->sweeping = false;
		if (!gc->sweep_progress) {
			gc->stats.held_only++;
			io_opaque_count(IO_OPAQUE_STAT_GC_HELD_ONLY, 1);
		}
	}
	spin_lock(&gc->lock);
	zcrx_diag(gc_diag(gc), GC_SCHEDULE_LOCK, 0);
	gc->stats.pending_versions_peak = gc->pending_peak;
	gc->stats.early += gc->early;
	io_opaque_count(IO_OPAQUE_STAT_GC_EARLY, gc->early);
	gc->early = 0;
	gc->stats.budget_kicks += gc->budget_kicks;
	io_opaque_count(IO_OPAQUE_STAT_GC_BUDGET_KICKS, gc->budget_kicks);
	gc->budget_kicks = 0;
	gc->stats.watermark_kicks += gc->watermark_kicks;
	io_opaque_count(IO_OPAQUE_STAT_GC_WATERMARK_KICKS, gc->watermark_kicks);
	gc->watermark_kicks = 0;
	if (!prompt && (gc->held_wave || gc->held_progress || !gc->scan_valid)) {
		now = opaque_gc_now(gc);
		gc->pressure_base = opaque_gc_pressure_delay(max(gc->wave_slots, gc->nr_slots));
		if (gc->held_progress)
			opaque_gc_set_backoff(gc, 0);
		else if (gc->pressure_wave && gc->wave_request_seq == gc->request_seq &&
			 opaque_gc_backoff_delay(gc) < msecs_to_jiffies(OPAQUE_GC_DELAY_MS))
			opaque_gc_set_backoff(gc, gc->backoff_level + 1);
		gc->next_scan = now + msecs_to_jiffies(OPAQUE_GC_DELAY_MS);
		gc->pressure_end = now;
		gc->pressure_after = now + opaque_gc_backoff_delay(gc);
		gc->scan_valid = true;
		opaque_gc_pressure_prune(gc);
		gc->scan_requested |= !list_empty(&gc->pressure);
		if (!gc->scan_requested)
			opaque_gc_set_backoff(gc, 0);
	}
	if (gc->pending) {
		now = opaque_gc_now(gc);
		delay = 0;
		if (!prompt && list_empty(&gc->fresh) && list_empty(&gc->next_zone) &&
		    list_empty(&gc->arrivals)) {
			delay = time_before(now, gc->next_scan) ? gc->next_scan - now : 0;
			if (gc->scan_requested)
				delay = min(delay, time_before(now, gc->pressure_after) ?
					    gc->pressure_after - now : 0);
		}
		if (delay) {
			gc->stats.delayed++;
			io_opaque_count(IO_OPAQUE_STAT_GC_DELAYED, 1);
		} else {
			gc->stats.prompt++;
			io_opaque_count(IO_OPAQUE_STAT_GC_PROMPT, 1);
		}
		opaque_gc_schedule(gc, delay);
	} else {
		put = gc->armed;
		gc->armed = false;
		gc->sweeping = false;
		gc->scan_valid = false;
		gc->scan_requested = false;
		opaque_gc_set_backoff(gc, 0);
	}
	gc->running = false;
	zcrx_diag(gc_diag(gc), GC_SCHEDULE_UNLOCK, 0);
	spin_unlock(&gc->lock);
	io_opaque_count(IO_OPAQUE_STAT_GC_PASSES, 1);
	gc->stats.slot_visits += slots;
	gc->stats.last_slot_visits = slots;
	io_opaque_count(IO_OPAQUE_STAT_GC_SLOT_VISITS, slots);
	io_opaque_count(IO_OPAQUE_STAT_GC_VERSION_WALKS, gc->stats.version_walks - walks);
	io_opaque_count(IO_OPAQUE_STAT_GC_BEGIN_RETRIES, gc->stats.begin_retries - retries);
	io_opaque_count(IO_OPAQUE_STAT_GC_PERMANENT_ERRORS, gc->stats.permanent_errors - errors);
	io_opaque_gc_publish_peaks(epoch, gc->stats.pending_versions_peak,
				   gc->stats.pending_slots_peak, slots);
unlock:
	zcrx_diag_do(gc_diag(gc), GC_WORK_RUN_UNLOCK, mutex_unlock(&gc->run_lock));
	/* Last use of gc: dropping this reference may free the embedded work. */
	if (put)
		io_put_zcrx_ifq(ifq);
}

int io_opaque_gc_init(struct io_zcrx_area *area)
{
	struct io_opaque_gc *gc;
	u32 i;

	gc = kvzalloc(struct_size(gc, slots, area->nia.num_niovs), GFP_KERNEL_ACCOUNT);
	if (!gc)
		return -ENOMEM;
	gc->area = area;
	zcrx_diag(gc_diag(gc), GC_INIT, 0);
	gc->pressure_base = opaque_gc_pressure_delay(0);
	zcrx_diag_do(gc_diag(gc), GC_RUN_LOCK_INIT, mutex_init(&gc->run_lock));
	zcrx_diag_do(gc_diag(gc), GC_LEAF_LOCK_INIT, spin_lock_init(&gc->lock));
	INIT_LIST_HEAD(&gc->arrivals);
	INIT_LIST_HEAD(&gc->zone);
	INIT_LIST_HEAD(&gc->checked);
	INIT_LIST_HEAD(&gc->active);
	INIT_LIST_HEAD(&gc->visited);
	INIT_LIST_HEAD(&gc->fresh);
	INIT_LIST_HEAD(&gc->next_zone);
	INIT_LIST_HEAD(&gc->pressure);
	INIT_DELAYED_WORK(&gc->work, opaque_gc_work);
	for (i = 0; i < area->nia.num_niovs; i++) {
		INIT_LIST_HEAD(&gc->slots[i].roots);
		INIT_LIST_HEAD(&gc->slots[i].active);
	}
	zcrx_diag_migrate_begin(gc_diag(gc));
	scoped_guard(mutex, &opaque_gc_areas_lock) {
		zcrx_diag(gc_diag(gc), GC_REGISTRY_ADD_LOCK, 0);
		zcrx_diag_migrate_end(gc_diag(gc));
		list_add_tail(&gc->gauge_link, &opaque_gc_areas);
	}
	area->opaque_gc = gc;
	return 0;
}

void io_opaque_gc_destroy(struct io_zcrx_area *area)
{
	struct io_opaque_gc *gc = area->opaque_gc;

	if (!gc)
		return;
	zcrx_diag(gc_diag(gc), GC_DESTROY, 0);
	/* A pending/running work owns ifq. Final destruction can only follow
	 * its last statement, or a setup failure with no work ever queued. */
	WARN_ON_ONCE(gc->armed || gc->pending || gc->nr_slots || !list_empty(&gc->pressure));
	zcrx_diag_migrate_begin(gc_diag(gc));
	scoped_guard(mutex, &opaque_gc_areas_lock) {
		zcrx_diag(gc_diag(gc), GC_REGISTRY_DEL_LOCK, 0);
		zcrx_diag_migrate_end(gc_diag(gc));
		list_del(&gc->gauge_link);
	}
	mutex_destroy(&gc->run_lock);
	kvfree(gc);
	area->opaque_gc = NULL;
}

bool io_opaque_gc_enqueue(struct io_opaque_store *store, struct io_opaque_data *data,
			  bool damaged)
{
	struct io_opaque_gc *gc = store->maio->areas[0]->opaque_gc;
	bool budget;
	bool crossing = false;
	if (!gc)
		return false;
	guard(spinlock)(&gc->lock);
	zcrx_diag(gc_diag(gc), GC_ENQUEUE_LOCK, 0);
	if (zcrx_diag_read(gc_diag(gc), GC_ENQUEUE_DEAD_READ, READ_ONCE(store->dead)))
		return false;
	/* The closing store takes this same lock before removing its arrivals. */
	zcrx_diag_do(gc_diag(gc), GC_STORE_GET, refcount_inc(&store->refs));
	data->gc_damaged = damaged;
	data->gc_enrolled = false;
	list_add_tail(&data->gc_link, &gc->arrivals);
	gc->pending++;
	store->gc_pending++;
	gc->pending_peak = max(gc->pending_peak, gc->pending);
	if (gc->frees < OPAQUE_GC_FREES)
		gc->frees++;
	/*
	 * Extents may share a slot. This is deliberately only an early hint,
	 * never ownership evidence or the amount credited to a store.
	 */
	/* Own-head pointer only, no waiter is dereferenced. This scheduling hint
	 * closes park-before-retire; the explicit park kick closes retire-before-park.
	 */
	budget = opaque_gc_waiting(store);
	gc->retired_slots = min(OPAQUE_GC_EARLY_SLOTS,
				gc->retired_slots + min(data->owned, OPAQUE_GC_EARLY_SLOTS));
	if (!gc->armed) {
		gc->armed = true;
		zcrx_diag_do(gc_diag(gc), GC_WORK_GET, refcount_inc(&store->maio->refs));
		opaque_gc_schedule(gc, msecs_to_jiffies(OPAQUE_GC_DELAY_MS));
	}
	/* The legacy 1000-version fallback is moot for ordinary mapped versions:
	 * each owns >=1 extent, so the clamped slot hint always wins first.
	 */
	if (!gc->kick && (gc->frees == OPAQUE_GC_FREES ||
			  gc->retired_slots >= store->gc_retire_threshold)) {
		gc->kick = true;
		gc->early++;
		opaque_gc_expedite(gc, 0);
	}
	/* First retirement, then at most one bytes load per 16 enqueues.
	 * The real-park backstop never depends on observing a sampled crossing.
	 */
	if (!store->gc_credit_sample) {
		bool low = opaque_gc_low_credit(store);

		crossing = low && !store->gc_low;
		store->gc_low = low;
		store->gc_credit_sample = OPAQUE_GC_CREDIT_SAMPLE - 1;
	} else {
		store->gc_credit_sample--;
	}
	if (budget || store->gc_low)
		opaque_gc_pressure_request(gc, store, budget, crossing);
	return true;
}

static void opaque_gc_kick(struct io_opaque_store *store, bool enroll, bool reset)
{
	struct io_opaque_gc *gc;

	if (!store->maio || !store->maio->nr_areas)
		return;
	gc = store->maio->areas[0]->opaque_gc;
	if (!gc)
		return;
	/* Actual enrollments must list their store even if another request is
	 * latched. Allocation-timer enrollments do not reset pressure backoff.
	 */
	if (!enroll && zcrx_diag_read(gc_diag(gc), GC_SCAN_HINT,
				      /* Scheduling hint, never ownership evidence. */
				      data_race(READ_ONCE(gc->scan_requested))))
		return;
	guard(spinlock)(&gc->lock);
	zcrx_diag(gc_diag(gc), GC_KICK_LOCK, 0);
	if (gc->pending && !zcrx_diag_read(gc_diag(gc), GC_KICK_DEAD_READ,
					   READ_ONCE(store->dead)) && opaque_gc_waiting(store))
		opaque_gc_pressure_request(gc, store, true, reset);
}

void io_opaque_gc_kick(struct io_opaque_store *store)
{
	opaque_gc_kick(store, false, false);
}

void io_opaque_gc_kick_waiter(struct io_opaque_store *store)
{
	opaque_gc_kick(store, true, false);
}

void io_opaque_gc_park(struct io_opaque_store *store)
{
	opaque_gc_kick(store, true, true);
}

void io_opaque_gc_store_init(struct io_opaque_store *store)
{
	u64 capacity = store->config.hard_limit - store->config.reply_reserve -
		       store->config.compact_headroom;
	u32 slots = store->maio ? store->maio->areas[0]->nia.num_niovs : 0;
	u32 threshold = min_t(u64, OPAQUE_GC_EARLY_SLOTS, capacity >> (PAGE_SHIFT + 2));

	INIT_LIST_HEAD(&store->gc_pressure);
	store->gc_low_credit = capacity - capacity / 4;
	store->gc_retire_threshold = max(1U, min(threshold, slots / 4));
}

void io_opaque_gc_drain_store(struct io_opaque_store *store)
{
	struct io_opaque_gc *gc;
	struct io_opaque_data *data, *next;
	u64 walks;
	LIST_HEAD(cancel);

	if (!store->maio || !store->maio->nr_areas)
		return;
	gc = store->maio->areas[0]->opaque_gc;
	if (!gc)
		return;
	zcrx_diag_migrate_begin(gc_diag(gc));
	mutex_lock(&gc->run_lock);
	zcrx_diag(gc_diag(gc), GC_DRAIN_RUN_LOCK, 0);
	zcrx_diag_migrate_end(gc_diag(gc));
	walks = gc->stats.version_walks;
	spin_lock(&gc->lock);
	zcrx_diag(gc_diag(gc), GC_DRAIN_LOCK, 0);
	list_for_each_entry_safe(data, next, &gc->arrivals, gc_link)
		if (data->chain_store == store)
			list_move_tail(&data->gc_link, &cancel);
	zcrx_diag(gc_diag(gc), GC_DRAIN_UNLOCK, 0);
	spin_unlock(&gc->lock);
	list_for_each_entry_safe(data, next, &gc->zone, gc_link)
		if (data->chain_store == store)
			list_move_tail(&data->gc_link, &cancel);
	list_for_each_entry_safe(data, next, &gc->checked, gc_link)
		if (data->chain_store == store)
			list_move_tail(&data->gc_link, &cancel);
	list_for_each_entry_safe(data, next, &gc->next_zone, gc_link)
		if (data->chain_store == store)
			list_move_tail(&data->gc_link, &cancel);
	opaque_gc_finish_batch(gc, &cancel);
	io_opaque_count(IO_OPAQUE_STAT_GC_VERSION_WALKS, gc->stats.version_walks - walks);
	zcrx_diag_do(gc_diag(gc), GC_DRAIN_RUN_UNLOCK, mutex_unlock(&gc->run_lock));
	/* An already scheduled callback only retires its work reference if the
	 * zone is now empty. No periodic empty-zone scan or ACK wait is needed. */
}
