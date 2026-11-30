/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_OPAQUE_GC_H
#define IO_URING_OPAQUE_GC_H

struct io_zcrx_area;
struct io_zcrx_ifq;
struct io_opaque_store;
struct io_opaque_data;
struct io_opaque_backing;
struct page;

#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_OBJ) && IS_ENABLED(CONFIG_IO_URING_ZCRX)
struct io_opaque_gc_stats {
	u64 passes, full_batches, held_only;
	u64 prompt, delayed, early;
	u64 pending_versions_peak, pending_slots_peak;
	u64 slot_visits, last_slot_visits, budget_kicks;
	u64 watermark_kicks, pressure_waves, version_walks;
	u64 begin_retries, permanent_errors;
};

int io_opaque_gc_init(struct io_zcrx_area *area);
void io_opaque_gc_destroy(struct io_zcrx_area *area);
bool io_opaque_gc_enqueue(struct io_opaque_store *store, struct io_opaque_data *data,
			  bool damaged);
void io_opaque_gc_drain_store(struct io_opaque_store *store);
void io_opaque_gc_kick(struct io_opaque_store *store);
void io_opaque_gc_kick_waiter(struct io_opaque_store *store);
void io_opaque_gc_park(struct io_opaque_store *store);
void io_opaque_gc_store_init(struct io_opaque_store *store);
u32 io_opaque_gc_backoff_level(void);
#else
static inline int io_opaque_gc_init(struct io_zcrx_area *area) { return 0; }
static inline void io_opaque_gc_destroy(struct io_zcrx_area *area) { }
static inline bool io_opaque_gc_enqueue(struct io_opaque_store *store,
				       struct io_opaque_data *data, bool damaged)
{
	return false;
}
static inline void io_opaque_gc_drain_store(struct io_opaque_store *store) { }
static inline void io_opaque_gc_kick(struct io_opaque_store *store) { }
static inline void io_opaque_gc_kick_waiter(struct io_opaque_store *store) { }
static inline void io_opaque_gc_park(struct io_opaque_store *store) { }
static inline void io_opaque_gc_store_init(struct io_opaque_store *store) { }
static inline u32 io_opaque_gc_backoff_level(void) { return 0; }
#endif

/* The collector retains logical refs/metadata while relinquishing physical refs. */
void io_opaque_gc_release_backing(struct io_opaque_store *store,
				  struct io_opaque_backing *backing);
u64 io_opaque_gc_finish_data_charge(struct io_opaque_store *store,
				    struct io_opaque_data *data);
void io_opaque_gc_flush_budget(struct io_opaque_store *store, u64 charge);
void io_opaque_gc_finish_data(struct io_opaque_store *store, struct io_opaque_data *data);

#endif
