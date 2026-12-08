/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_OPAQUE_RX_H
#define IO_URING_OPAQUE_RX_H

#include "opaque_internal.h"

#define IO_OPAQUE_RX_DOMAINS	1024U
#define IO_OPAQUE_RX_INDEX_SHIFT	16

/* Setup-owned ranges recycle; this high-water mark never wraps in a ring. */
struct io_opaque_rx_ids {
	u32 epoch;
	bool used[IO_OPAQUE_RX_DOMAINS];
};

/* Entirely separate from legacy versions/chunks/magazines and their locks. */
enum io_opaque_rx_ref {
	IO_OPAQUE_RX_PAGE,
	IO_OPAQUE_RX_POOL,
	IO_OPAQUE_RX_COPY,
	/* Bound-area references, never generic pool or private-copy releases. */
	IO_OPAQUE_RX_MAIO_PAGE,
	IO_OPAQUE_RX_MAIO_POOL,
	IO_OPAQUE_RX_MAIO_COPY,
};

#define IO_OPAQUE_RX_MAIO_REFS 3U

struct io_opaque_rx_root {
	struct list_head free;
	struct page *page;
	u32 refs;
	u32 copy_index;
	enum io_opaque_rx_ref kind;
	bool writable;
	bool ref_stolen;
};

struct io_opaque_rx_extent {
	struct list_head link;
	struct io_opaque_rx_root *root;
	u64 start;
	u32 offset;
	u32 length;
};

struct io_opaque_rx_object {
	struct list_head link;
	struct list_head extents;
	u64 free_mark;
	u32 generation;
	u32 length;
	u32 nr;
	bool published;
	bool has_writable;
	u16 gso_size;
};

struct io_opaque_rx_stream;
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
enum io_opaque_rx_copy_cause {
	RX_COPY_LINEAR = IORING_OPAQUE_RX_COPY_LINEAR,
	RX_COPY_SHARED = IORING_OPAQUE_RX_COPY_SHARED,
	RX_COPY_COMPOUND = IORING_OPAQUE_RX_COPY_COMPOUND,
	RX_COPY_WRONG_AREA = IORING_OPAQUE_RX_COPY_WRONG_AREA,
	RX_COPY_OUTSIDE = IORING_OPAQUE_RX_COPY_OUTSIDE,
	RX_COPY_BUDGET,
	RX_COPY_REPLAY,
	RX_COPY_UNKNOWN,
	RX_COPY_CAUSES,
};

struct io_opaque_rx_copy_diag {
	u64 captured;
	u64 cause[RX_COPY_CAUSES];
	/* Disjoint subsets of BUDGET, not additional copied bytes. */
	u64 root_only;
	u64 extent_only;
	u64 both;
	pid_t creator_tgid;
	bool overflow;
	bool registered;
	bool emitted;
};
#endif

struct io_opaque_rx_cmd {
	/* Must be first: core OPAQUE cancellation walks io_opaque_req::cancel. */
	struct io_opaque_req op;
	struct list_head free;
	struct list_head ready;
	struct list_head tx_link;
	struct io_opaque_rx_stream *stream;
	struct io_opaque_rx_object *builder;
	struct io_opaque_rx_object *tx_object;
	struct io_uring_opaque_recv_vector config;
	u64 handles[IORING_OPAQUE_RX_VEC_MAX];
	u64 generation;
	u64 last_sequence;
	u64 committed;
	u64 record_start;
	u64 episode;
	u64 notified_episode;
	u32 nr_ready;
	u32 roots_reserved;
	u32 extents_reserved;
	u32 copies_reserved;
	u32 park;
	bool record_reserved;
	bool queued;
	bool poll_armed;
	bool terminal;
	bool tx_head;
};

struct io_opaque_rx_stream {
	struct sock_rx_owner owner;
	struct io_opaque_rx *domain;
	struct file *file;
	struct io_opaque_rx_cmd *arm;
	struct list_head retained;
	u64 token;
	u64 next;
	u64 frontier;
	u64 arm_generation;
	u64 status_version;
	u64 terminal_generation;
	u64 last_sequence;
	u32 index;
	u32 token_generation;
	int error;
	atomic_t terminal_error;
	bool eof;
	bool drained;
	bool closed;
	bool datagram;
};

struct io_opaque_rx {
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	u64 copy_cause_bytes[IORING_OPAQUE_RX_COPY_CAUSES];
	u64 fallback_source_bytes;
	u64 root_gets[IORING_OPAQUE_RX_ROOT_KINDS];
	u64 root_puts[IORING_OPAQUE_RX_ROOT_KINDS];
	u64 root_reuses[IORING_OPAQUE_RX_ROOT_KINDS];
	u64 root_local_puts[IORING_OPAQUE_RX_ROOT_KINDS];
#endif
	struct io_ring_ctx *ctx;
	struct io_opaque_store *store;
	struct io_uring_opaque_rx_register config;
	struct io_mapped_region results;
	struct io_mapped_region acknowledgments;
	struct io_uring_opaque_rx_ring *ring;
	struct io_uring_opaque_rx_ack *ack;
	struct io_opaque_rx_stream *streams;
	struct io_opaque_rx_object *objects;
	struct io_opaque_rx_root *roots;
	struct io_opaque_rx_root *last_root;
	/* Owner-local [area slot][reference kind], allocated only for mapped RX. */
	struct io_opaque_rx_root **root_index;
	struct io_opaque_rx_extent *extents;
	struct io_opaque_rx_cmd *commands;
	struct io_opaque_rx_cmd *executing;
	void *shadow;
	struct page **copy_pages;
	u32 *copy_stack;
	struct list_head free_objects;
	struct list_head free_roots;
	struct list_head free_extents;
	struct list_head free_commands;
	struct list_head free_receivers;
	struct list_head tx_heads;
	struct list_head tx_waiters;
	u64 head;
	u64 tail;
	u64 metadata_bytes;
	u64 copied_bytes;
	u64 page_gets;
	u64 page_puts;
	u64 objects_built;
	u64 vectors;
	u64 free_batches;
	u64 free_seq;
	u64 freed_objects;
	union {
		struct page *maio[32];
		netmem_ref pp[32];
	} free_batch;
	u64 parks;
	/* Owner-local, domain-lifetime history; not conditional diagnostics. */
	u64 park_reason_mask;
	u64 park_count[IORING_OPAQUE_RX_PARK_COUNTS];
	bool park_count_overflow;
	u64 kicks;
	u64 activations;
	u64 close_discarded;
	u64 forbidden_legacy;
	u64 cq_failures;
	u64 invariant_errors;
	u32 nr_roots;
	u32 object_base;
	u32 creation_epoch;
	u32 nr_extents;
	u32 roots_free;
	u32 peak_roots;
	u32 extents_free;
	u32 roots_reserved;
	u32 extents_reserved;
	u32 copy_free;
	u32 copy_capacity;
	u32 area_slots;
	u32 live;
	u32 record_reservations;
	u32 active_commands;
	u32 parked_idle;
	u32 retired_objects;
	u32 visits;
	u32 activation_bytes;
	int error;
	bool mutating;
	bool posting;
	bool closing;
	bool ready;
	bool draining_pin;
	bool index_held;
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	struct io_opaque_rx_copy_diag copy_diag;
#endif
};

#if IS_ENABLED(CONFIG_64BIT) && IS_ENABLED(CONFIG_MMU)
int io_opaque_rx_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe,
		      struct io_opaque_store *store);
int io_opaque_rx_issue(struct io_kiocb *req, unsigned int issue_flags);
int io_opaque_rx_send_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe,
			   struct io_opaque_store *store);
int io_opaque_rx_send_inline_issue(struct io_kiocb *req,
				   struct io_opaque_store *store,
				   const struct io_opaque_send_inline *cmd,
				   unsigned int issue_flags);
int io_opaque_rx_send(struct io_kiocb *req, unsigned int issue_flags);
void io_opaque_rx_cleanup(struct io_kiocb *req);
bool io_opaque_rx_cancel(struct io_opaque_req *op);
__poll_t io_opaque_rx_poll_mask(struct io_kiocb *req);
void io_opaque_rx_stop(struct io_opaque_store *store);
void io_opaque_rx_destroy(struct io_opaque_store *store);

/* Owner engine boundaries are also used directly by deterministic KUnit. */
int io_opaque_rx_head(struct io_opaque_rx *d);
int io_opaque_rx_admit(struct io_opaque_rx_cmd *cmd);
int io_opaque_rx_append(struct io_opaque_rx_cmd *cmd, struct page *page,
			u32 offset, u32 length, bool pool, bool copy);
int io_opaque_rx_publish(struct io_opaque_rx_cmd *cmd, u32 flags, int error);
int io_opaque_rx_free(struct io_opaque_rx *d, const u64 *handles, u32 nr,
		      u32 *bad);
int io_opaque_rx_finish(struct io_opaque_rx_cmd *cmd, int result, bool transport);
void io_opaque_rx_status(struct io_opaque_rx_cmd *cmd, int result, bool terminal);
void io_opaque_rx_kick(struct io_opaque_rx *d);
bool io_opaque_rx_post(struct io_kiocb *req, s32 res, u32 flags,
		       u64 extra1, u64 extra2, bool overflow);
void io_opaque_rx_schedule(struct io_kiocb *req);
void io_opaque_rx_complete(struct io_tw_req tw_req, io_tw_token_t tw);
int io_opaque_rx_ring_validate(struct io_ring_ctx *ctx);
int io_opaque_rx_attach_file(struct io_opaque_rx *d, struct file *file,
			     u64 *token, u32 *status_index);
int io_opaque_rx_setup(struct io_ring_ctx *ctx, struct io_opaque_store *store,
		       struct io_uring_opaque_rx_register *config);
int io_opaque_rx_run(struct io_opaque_rx_cmd *cmd);
#else
static inline __poll_t io_opaque_rx_poll_mask(struct io_kiocb *req)
{
	return 0;
}

static inline int io_opaque_rx_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe,
				    struct io_opaque_store *store)
{
	return -EOPNOTSUPP;
}

static inline int io_opaque_rx_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	return -EOPNOTSUPP;
}

static inline int io_opaque_rx_send_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe,
					 struct io_opaque_store *store)
{
	return -EOPNOTSUPP;
}

static inline int io_opaque_rx_send(struct io_kiocb *req, unsigned int issue_flags)
{
	return -EOPNOTSUPP;
}

static inline void io_opaque_rx_cleanup(struct io_kiocb *req)
{
}

static inline bool io_opaque_rx_cancel(struct io_opaque_req *op)
{
	return false;
}

static inline void io_opaque_rx_stop(struct io_opaque_store *store)
{
}

static inline void io_opaque_rx_destroy(struct io_opaque_store *store)
{
}
#endif

struct io_opaque_store *io_opaque_rx_store_alloc(struct io_ring_ctx *ctx,
						 u64 hard_limit, u32 max_object_size,
						 bool mapped);
void io_opaque_rx_store_free(struct io_opaque_store *store);

#endif
