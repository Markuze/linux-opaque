/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_OPAQUE_H
#define IO_URING_OPAQUE_H

#include <linux/io_uring_types.h>
#include <linux/bvec.h>
#include <linux/in.h>
#include <linux/rbtree.h>
#include <linux/uio.h>

struct io_opaque_store;
struct io_opaque_req;
struct io_opaque_block_io;
struct io_cancel_data;
struct io_uring_opaque_config;
struct seq_file;
struct io_mapped_region;

#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
void io_opaque_show_fdinfo(struct io_ring_ctx *ctx, struct seq_file *m);
#else
static inline void io_opaque_show_fdinfo(struct io_ring_ctx *ctx, struct seq_file *m)
{
}
#endif

#ifdef CONFIG_IO_URING_OPAQUE_OBJ
struct io_opaque_stream;
struct io_opaque_data;
struct io_opaque_tx;
struct io_opaque_vec;
struct io_opaque_extent;
struct io_opaque_registration;

void io_opaque_recv_prep_creds(struct io_kiocb *req);
int io_opaque_recv_authorize(struct io_kiocb *req, struct file *file,
			     size_t size);

#define IO_OPAQUE_SEND_WINDOW 8

enum io_opaque_phase {
	IO_OPAQUE_IDLE,
	IO_OPAQUE_RANGE_WAIT,
	IO_OPAQUE_BUDGET_POLL,
	IO_OPAQUE_SEND_WAIT,
	IO_OPAQUE_COPY_WORK,
	IO_OPAQUE_ATTACH_WAIT,
	IO_OPAQUE_QUEUED,
};

struct io_opaque_req {
	struct io_kiocb *req;
	struct io_opaque_store *store;
	struct io_opaque_registration *registration;
	struct io_opaque_stream *stream;
	struct io_opaque_data *data;
	/* Reserved end-boundary split, retained across partial stream captures. */
	struct io_opaque_extent *boundary_reserved;
	struct list_head wait;
	struct list_head cancel;
	u64 handle;
	u64 offset;
	u64 progress;
	u64 need_bytes;
	/* Unallocated CREATE charge; must coexist with the reserved slot. */
	u64 create_reserved;
	unsigned long retry_at;
	void __user *addr;
	u32 length;
	int result;
	u16 op;
	u16 collect_flags;
	u16 block_ioprio;
	bool block_consume;
	bool dense_recv, dense_reserve_tried;
	u8 nr_dense_pages, nr_dense_folios;
	struct page *dense_pages[16];
	struct page *dense_folios[4];
	struct io_opaque_block_io *block;
	struct cgroup_subsys_state *block_blkcg;
	enum io_opaque_phase phase;
	bool canceled;
	bool slot_reserved;
	bool consumed;
	bool resolved;
	bool budget_reported;
	/* wait_lock: one-shot provenance, not an allocation retry-timer wake. */
	bool gc_credit_wake;
	union {
		struct {
			struct rb_node decision;
			struct list_head read;
			u32 slot;
			u32 copied_bytes;
			u32 metadata_size;
			/* Fits inside the existing SEND-sized union; no per-unit allocation. */
			u64 recv_start;
			u64 recv_left;
			struct io_opaque_extent *recv_extent;
			u32 recv_cap;
			bool recv_limited;
		};
		struct {
			struct iov_iter iter;
			union {
				struct bio_vec window[IO_OPAQUE_SEND_WINDOW];
				struct sockaddr_in destination;
			};
			struct io_opaque_extent *cursor_extent;
			struct io_opaque_extent *window_extent;
			u32 cursor_offset;
			u32 cursor_remaining;
			u8 window_nr;
			struct list_head send;
			struct io_opaque_tx *tx;
			void *framing;
			u32 frame_charge;
			u32 prefix_length;
			u32 suffix_length;
			u32 total_length;
			u32 msg_flags;
			u16 send_flags;
			bool tx_started;
			bool frame_reserved;
		};
		struct {
			struct io_opaque_data *replacement;
			struct io_opaque_data *published;
			struct io_opaque_handoff *handoff;
			u64 reserved;
			u64 transient;
			bool copy_committed;
			bool copy_reserved;
		};
	};
	/*
	 * Block of a vectored send, kept when the request returns to the ring's
	 * cache so that the next one has none to allocate. It is not part of the
	 * union and is the last member: request initializers leave it alone.
	 * Only a request with IORING_OPAQUE_SEND_VECTOR uses it, whatever it holds.
	 */
	struct io_opaque_vec *vec;
};

int io_opaque_req_pool_init(struct io_ring_ctx *ctx);
void io_opaque_req_pool_drop_cache(struct io_ring_ctx *ctx);
void io_opaque_cache_free(struct io_ring_ctx *ctx);
struct io_opaque_store *io_opaque_alloc(struct io_ring_ctx *ctx,
					const struct io_uring_opaque_config *config);
void io_opaque_get(struct io_opaque_store *store);
void io_opaque_user_put(struct io_opaque_store *store);
void io_opaque_put(struct io_opaque_store *store);
struct io_opaque_registration *io_opaque_registration_get(struct io_ring_ctx *ctx, u32 id);
void io_opaque_registration_put(struct io_opaque_registration *registration);
int io_register_opaque(struct io_ring_ctx *ctx, void __user *arg);
void io_terminate_opaque(struct io_ring_ctx *ctx);
void io_unregister_opaque(struct io_ring_ctx *ctx);
void io_opaque_stop(struct io_opaque_store *store);
void io_opaque_free(struct io_opaque_store *store);
int io_opaque_recv_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe);
int io_opaque_recv(struct io_kiocb *req, unsigned int issue_flags);
__poll_t io_opaque_collect_poll(struct io_kiocb *req);
bool io_opaque_collect_hold(struct io_kiocb *req);
__poll_t io_opaque_poll_mask(struct io_kiocb *req);
int io_opaque_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe);
int io_opaque_issue(struct io_kiocb *req, unsigned int issue_flags);
int io_opaque_send_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe);
int io_opaque_send(struct io_kiocb *req, unsigned int issue_flags);
void io_opaque_cleanup(struct io_kiocb *req);
void io_opaque_send_cleanup(struct io_kiocb *req);
void io_opaque_fail(struct io_kiocb *req);
int io_opaque_cancel(struct io_ring_ctx *ctx, struct io_cancel_data *cd,
		     unsigned int issue_flags);
bool io_opaque_cancel_all(struct io_ring_ctx *ctx, struct io_uring_task *tctx,
			  bool cancel_all);
#else
static inline __poll_t io_opaque_collect_poll(struct io_kiocb *req)
{
	return 0;
}

static inline bool io_opaque_collect_hold(struct io_kiocb *req)
{
	return false;
}

static inline __poll_t io_opaque_poll_mask(struct io_kiocb *req)
{
	return 0;
}

static inline void io_opaque_cache_free(struct io_ring_ctx *ctx)
{
}

static inline int io_register_opaque(struct io_ring_ctx *ctx, void __user *arg)
{
	return -EOPNOTSUPP;
}

static inline void io_terminate_opaque(struct io_ring_ctx *ctx)
{
}

static inline void io_unregister_opaque(struct io_ring_ctx *ctx)
{
}

static inline void io_opaque_cleanup(struct io_kiocb *req)
{
}

static inline void io_opaque_send_cleanup(struct io_kiocb *req)
{
}

static inline int io_opaque_cancel(struct io_ring_ctx *ctx,
				   struct io_cancel_data *cd,
				   unsigned int issue_flags)
{
	return -ENOENT;
}

static inline bool io_opaque_cancel_all(struct io_ring_ctx *ctx,
					struct io_uring_task *tctx, bool cancel_all)
{
	return false;
}
#endif

/* The ledger's aligned u64 release/acquire operations require a 64-bit kernel. */
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_OBJ) && IS_ENABLED(CONFIG_64BIT) && IS_ENABLED(CONFIG_MMU)
int io_register_opaque_rx(struct io_ring_ctx *ctx, void __user *arg);
struct io_mapped_region *io_opaque_rx_region(struct io_ring_ctx *ctx, u32 id, bool ack);
bool io_opaque_rx_poll_finish(struct io_kiocb *req, int error);
void io_opaque_rx_ctx_free(struct io_ring_ctx *ctx);
#else
static inline int io_register_opaque_rx(struct io_ring_ctx *ctx, void __user *arg)
{
	return -EOPNOTSUPP;
}

static inline struct io_mapped_region *
io_opaque_rx_region(struct io_ring_ctx *ctx, u32 id, bool ack)
{
	return NULL;
}

static inline bool io_opaque_rx_poll_finish(struct io_kiocb *req, int error)
{
	return false;
}

static inline void io_opaque_rx_ctx_free(struct io_ring_ctx *ctx)
{
}
#endif

#ifdef CONFIG_IO_URING_OPAQUE_BLOCK
int io_register_opaque_block(struct io_ring_ctx *ctx, void __user *arg);
int io_opaque_block_read_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe);
int io_opaque_block_read_issue(struct io_kiocb *req, unsigned int issue_flags);
int io_opaque_block_write_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe);
int io_opaque_block_write_issue(struct io_kiocb *req, unsigned int issue_flags);
void io_opaque_block_cleanup(struct io_opaque_req *op);
bool io_opaque_block_admitted(struct io_kiocb *req);
bool io_opaque_block_timed_out(struct io_kiocb *req);
bool io_opaque_block_defer_timeout(struct io_kiocb *prev, struct io_kiocb *timeout);
void io_opaque_block_work_released(struct io_kiocb *req);
int io_opaque_block_commit(struct io_opaque_req *op);
#else
static inline int io_register_opaque_block(struct io_ring_ctx *ctx, void __user *arg)
{
	return -EOPNOTSUPP;
}
static inline void io_opaque_block_cleanup(struct io_opaque_req *op) { }
static inline bool io_opaque_block_admitted(struct io_kiocb *req) { return false; }
static inline bool io_opaque_block_timed_out(struct io_kiocb *req) { return false; }
static inline bool io_opaque_block_defer_timeout(struct io_kiocb *prev,
					       struct io_kiocb *timeout) { return false; }
static inline void io_opaque_block_work_released(struct io_kiocb *req) { }
#endif
#endif
