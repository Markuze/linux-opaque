// SPDX-License-Identifier: GPL-2.0
/* Kernel-resident immutable TCP payloads. See userspace-api/io_uring-opaque. */
#include <linux/bitmap.h>
#include <linux/bvec.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/folio_batch.h>
#include <linux/hash.h>
#include <linux/highmem.h>
#include <linux/io_uring/net.h>
#include <linux/jump_label.h>
#include <linux/kasan.h>
#include <linux/memcontrol.h>
#include <linux/moduleparam.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/rbtree.h>
#include <linux/sched/mm.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/skbuff_ref.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <net/hotdata.h>
#include <net/page_pool/helpers.h>
#include <net/page_pool/memory_provider.h>
#include <net/rps.h>
#include <net/tcp.h>
#include <net/udp.h>
#include <trace/events/sock.h>
#include <uapi/linux/io_uring/opaque.h>

#include "io_uring.h"
#include "cancel.h"
#include "opaque_internal.h"
#include "opaque_rx.h"
#include "opaque_gc.h"
#include "rsrc.h"
#include "tw.h"
#include "zcrx.h"

#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "io_uring."

#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
static DEFINE_STATIC_KEY_TRUE(io_opaque_stream_debug_key);
#else
static DEFINE_STATIC_KEY_FALSE(io_opaque_stream_debug_key);
#endif

static int io_opaque_stream_debug_set(const char *val, const struct kernel_param *kp)
{
	bool enabled;
	int ret = kstrtobool(val, &enabled);

	if (ret)
		return ret;
	if (enabled)
		static_branch_enable(&io_opaque_stream_debug_key);
	else
		static_branch_disable(&io_opaque_stream_debug_key);
	return 0;
}

static int io_opaque_stream_debug_get(char *buf, const struct kernel_param *kp)
{
	return sprintf(buf, "%c\n", static_key_enabled(&io_opaque_stream_debug_key) ? 'Y' : 'N');
}

static const struct kernel_param_ops io_opaque_stream_debug_ops = {
	.set = io_opaque_stream_debug_set,
	.get = io_opaque_stream_debug_get,
};
module_param_cb(opaque_stream_debug, &io_opaque_stream_debug_ops, NULL, 0644);
MODULE_PARM_DESC(opaque_stream_debug, "Walk the full opaque stream chain on every decision");

/* Observe at the real GFP argument, independently of failure injection. */
void *io_opaque_setup_alloc(enum io_opaque_setup_site site, size_t bytes,
			    enum io_opaque_setup_kind kind)
{
	void *ptr;

	switch (kind) {
	case IO_OPAQUE_SETUP_KVZERO:
		ptr = kvzalloc(bytes, IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP));
		break;
	case IO_OPAQUE_SETUP_KVRAW:
		ptr = kvmalloc(bytes, IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP));
		break;
	case IO_OPAQUE_SETUP_VZERO:
		ptr = __vmalloc(bytes,
				IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP) | __GFP_ZERO);
		break;
	case IO_OPAQUE_SETUP_KMZERO:
		ptr = kzalloc(bytes, IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP));
		break;
	case IO_OPAQUE_SETUP_KMRAW:
		ptr = kmalloc(bytes, IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP));
		break;
	case IO_OPAQUE_SETUP_ORDER0:
		ptr = alloc_page(IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP));
		break;
	default:
		return NULL;
	}
	return ptr;
}

void io_opaque_setup_free(void *ptr)
{
	kvfree(ptr);
}

void io_opaque_setup_put_page(struct page *page)
{
	put_page(page);
}

int io_opaque_setup_depot(enum io_opaque_setup_site site, struct magazine_depot *depot,
			  const unsigned long *seed, unsigned int nr, unsigned int size)
{
	return magazine_depot_init(depot, seed, nr, size,
				   IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP));
}

int io_opaque_setup_attach(enum io_opaque_setup_site site, struct magazine_depot *depot,
			   struct magazine_user *user)
{
	return magazine_user_attach(depot, user,
				    IO_OPAQUE_SETUP_GFP_AT(site, IO_OPAQUE_SETUP_GFP));
}

#define IO_OPAQUE_REQ_POOL_MIN		16U
#define IO_OPAQUE_REQ_POOL_MAX		131072U
#define IO_OPAQUE_REQ_FRAME_POOL_MAX	1024U
#define IO_OPAQUE_REQ_VEC_POOL_MAX	1024U

struct io_opaque_dgram_scratch;

struct io_opaque_req_pool {
	struct magazine_depot depot;
	struct magazine_user user;
	struct io_opaque_req *ops;
	struct io_opaque_dgram_scratch *dgram_scratch;
	void *frames;
	void *vectors;
	u32 *free_frames;
	u32 *free_vectors;
	unsigned int nr;
	unsigned int nr_frames;
	unsigned int frames_avail;
	unsigned int frames_used;
	unsigned int nr_vectors;
	unsigned int vectors_avail;
	unsigned int vectors_used;
	struct io_opaque_registration *last_reg;
	u32 last_reg_id;
};

struct io_opaque_cmd_inline {
	struct file *file;
	u64 handle;
	union {
		u64 offset;
		void __user *addr;
	};
	u32 store_id;
	u32 length;
	u16 cmd;
};

void io_opaque_req_pool_drop_cache(struct io_ring_ctx *ctx)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;

	lockdep_assert_held(&ctx->uring_lock);
	ctx->opaque_last_rx = NULL;
	if (pool)
		pool->last_reg = NULL;
}

static inline struct io_opaque_store *
io_opaque_rx_store_peek(struct io_ring_ctx *ctx, u32 id)
{
	struct io_opaque_store *store;

	lockdep_assert_held(&ctx->uring_lock);
	if (unlikely(ctx->opaque_stores_dying))
		return NULL;
	if (likely(ctx->opaque_last_rx && ctx->opaque_last_rx_id == id))
		return ctx->opaque_last_rx;
	store = xa_load(&ctx->opaque_stores, id);
	if (store && store->rx) {
		ctx->opaque_last_rx = store;
		ctx->opaque_last_rx_id = id;
	}
	return store;
}

static inline struct io_opaque_registration *
io_opaque_reg_peek(struct io_ring_ctx *ctx, u32 id)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;
	struct io_opaque_registration *reg;

	lockdep_assert_held(&ctx->uring_lock);
	if (unlikely(ctx->opaque_stores_dying))
		return NULL;
	if (likely(pool && pool->last_reg && pool->last_reg_id == id)) {
		reg = pool->last_reg;
		if (likely(!reg->closing))
			return reg;
		pool->last_reg = NULL;
		return NULL;
	}
	reg = xa_load(&ctx->opaque_registrations, id);
	if (!reg || reg->closing)
		return NULL;
	if (pool) {
		pool->last_reg_id = id;
		pool->last_reg = reg;
	}
	return reg;
}

/* Registered vectors hold entries and pins; their bvec cursor is request-local. */
#define IO_OPAQUE_VEC_SLOT_SIZE ALIGN(sizeof(struct io_opaque_vec) + \
	IORING_OPAQUE_SEND_VEC_MAX * (sizeof(struct io_uring_opaque_send_entry) + \
				      sizeof(struct io_opaque_data *)), \
	__alignof__(struct io_opaque_vec))

static int io_opaque_req_pool_attach(struct magazine_depot *depot,
				     struct magazine_user *user)
{
	return io_opaque_setup_attach(IO_OPAQUE_SETUP_REQ_USER, depot, user);
}

static void *io_opaque_frame_get(struct io_ring_ctx *ctx)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;
	u32 idx;

	lockdep_assert_held(&ctx->uring_lock);
	if (WARN_ON_ONCE(!pool) || !pool->frames_avail)
		return NULL;
	idx = pool->free_frames[--pool->frames_avail];
	pool->frames_used++;
	return pool->frames + (size_t)idx * IORING_OPAQUE_FRAME_MAX;
}

static void io_opaque_frame_put(struct io_ring_ctx *ctx, void *frame)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;
	unsigned long offset;
	u32 idx;

	lockdep_assert_held(&ctx->uring_lock);
	if (WARN_ON_ONCE(!pool || !frame))
		return;
	offset = (unsigned long)frame - (unsigned long)pool->frames;
	if (WARN_ON_ONCE(offset >= array_size(pool->nr_frames, IORING_OPAQUE_FRAME_MAX) ||
			 offset % IORING_OPAQUE_FRAME_MAX))
		return;
	idx = offset / IORING_OPAQUE_FRAME_MAX;
	if (WARN_ON_ONCE(!pool->frames_used || pool->frames_avail >= pool->nr_frames))
		return;
	pool->frames_used--;
	pool->free_frames[pool->frames_avail++] = idx;
}

static struct io_opaque_vec *io_opaque_vec_get(struct io_ring_ctx *ctx)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;
	u32 idx;

	lockdep_assert_held(&ctx->uring_lock);
	if (WARN_ON_ONCE(!pool) || !pool->vectors_avail)
		return NULL;
	idx = pool->free_vectors[--pool->vectors_avail];
	pool->vectors_used++;
	return pool->vectors + (size_t)idx * IO_OPAQUE_VEC_SLOT_SIZE;
}

static void io_opaque_vec_put(struct io_ring_ctx *ctx, struct io_opaque_vec *vec)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;
	unsigned long offset;
	u32 idx;

	lockdep_assert_held(&ctx->uring_lock);
	if (WARN_ON_ONCE(!pool || !vec))
		return;
	offset = (unsigned long)vec - (unsigned long)pool->vectors;
	if (WARN_ON_ONCE(offset >= array_size(pool->nr_vectors, IO_OPAQUE_VEC_SLOT_SIZE) ||
			 offset % IO_OPAQUE_VEC_SLOT_SIZE))
		return;
	idx = offset / IO_OPAQUE_VEC_SLOT_SIZE;
	if (WARN_ON_ONCE(!pool->vectors_used || pool->vectors_avail >= pool->nr_vectors))
		return;
	pool->vectors_used--;
	pool->free_vectors[pool->vectors_avail++] = idx;
}

/*
 * One fixed pool per submitting ring, shared by its registered stores.
 * Lightweight request descriptors scale with SQ entries (up to 4x, capped at
 * IO_OPAQUE_REQ_POOL_MAX) so rings can keep many persistent collectors and
 * arm requests in flight, while heavy framing and vector buffers live in
 * bounded decoupled sub-pools checked out on demand. Applications exceeding
 * any pool's capacity receive -ENOMEM and can retry after a completion.
 */
int io_opaque_req_pool_init(struct io_ring_ctx *ctx)
{
	struct io_opaque_req_pool *pool;
	unsigned long *seed;
	unsigned int nr = max_t(u32, IO_OPAQUE_REQ_POOL_MIN,
				min_t(u32, ctx->sq_entries,
				      IO_OPAQUE_REQ_POOL_MAX / 4U) * 4U);
	unsigned int nr_frames = clamp_t(u32, ctx->sq_entries,
					 IO_OPAQUE_REQ_POOL_MIN,
					 IO_OPAQUE_REQ_FRAME_POOL_MAX);
	unsigned int nr_vectors = clamp_t(u32, ctx->sq_entries,
					  IO_OPAQUE_REQ_POOL_MIN,
					  IO_OPAQUE_REQ_VEC_POOL_MAX);
	unsigned int i;
	int ret = -ENOMEM;

	lockdep_assert_held(&ctx->uring_lock);
	if (ctx->opaque_reqs)
		return 0;
	if (array_size(nr, sizeof(*pool->ops)) > INT_MAX ||
	    array_size(nr, sizeof(*seed)) > INT_MAX ||
	    array_size(nr_frames, IORING_OPAQUE_FRAME_MAX) > INT_MAX ||
	    array_size(nr_vectors, IO_OPAQUE_VEC_SLOT_SIZE) > INT_MAX)
		return -ENOMEM;
	pool = io_opaque_setup_alloc(IO_OPAQUE_SETUP_REQ_HEADER, sizeof(*pool),
				     IO_OPAQUE_SETUP_KMZERO);
	if (!pool)
		return -ENOMEM;
	pool->ops = io_opaque_setup_calloc(IO_OPAQUE_SETUP_REQ_OPS, nr,
					   sizeof(*pool->ops));
	if (!pool->ops)
		goto free_pool;
	pool->frames = io_opaque_setup_calloc(IO_OPAQUE_SETUP_REQ_FRAMES,
					      nr_frames, IORING_OPAQUE_FRAME_MAX);
	if (!pool->frames)
		goto free_ops;
	pool->vectors = io_opaque_setup_calloc(IO_OPAQUE_SETUP_REQ_VECTORS,
					       nr_vectors, IO_OPAQUE_VEC_SLOT_SIZE);
	if (!pool->vectors)
		goto free_frames;
	pool->free_frames = io_opaque_setup_array(IO_OPAQUE_SETUP_REQ_FRAME_STACK,
						  nr_frames,
						  sizeof(*pool->free_frames));
	if (!pool->free_frames)
		goto free_vectors;
	pool->free_vectors = io_opaque_setup_array(IO_OPAQUE_SETUP_REQ_VEC_STACK,
						   nr_vectors,
						   sizeof(*pool->free_vectors));
	if (!pool->free_vectors)
		goto free_frame_stack;
	seed = io_opaque_setup_array(IO_OPAQUE_SETUP_REQ_SEED, nr, sizeof(*seed));
	if (!seed)
		goto free_vec_stack;
	for (i = 0; i < nr; i++)
		seed[i] = i;
	for (i = 0; i < nr_frames; i++)
		pool->free_frames[i] = i;
	for (i = 0; i < nr_vectors; i++) {
		struct io_opaque_vec *vec = pool->vectors +
					    (size_t)i * IO_OPAQUE_VEC_SLOT_SIZE;

		vec->cap_nr = IORING_OPAQUE_SEND_VEC_MAX;
		vec->cap_segs = 0; /* No complete body array in a registered block. */
		vec->pooled = true;
		vec->ent = (void *)(vec + 1);
		vec->pin = (void *)(vec->ent + vec->cap_nr);
		vec->bv = NULL;
		pool->free_vectors[i] = i;
	}
	ret = io_opaque_setup_depot(IO_OPAQUE_SETUP_REQ_DEPOT, &pool->depot, seed, nr, 32);
	io_opaque_setup_free(seed);
	if (ret)
		goto free_vec_stack;
	ret = io_opaque_req_pool_attach(&pool->depot, &pool->user);
	if (ret)
		goto free_depot;
	pool->nr = nr;
	pool->nr_frames = nr_frames;
	pool->frames_avail = nr_frames;
	pool->frames_used = 0;
	pool->nr_vectors = nr_vectors;
	pool->vectors_avail = nr_vectors;
	pool->vectors_used = 0;
	ctx->opaque_reqs = pool;
	return 0;
free_depot:
	magazine_depot_destroy(&pool->depot);
free_vec_stack:
	io_opaque_setup_free(pool->free_vectors);
free_frame_stack:
	io_opaque_setup_free(pool->free_frames);
free_vectors:
	io_opaque_setup_free(pool->vectors);
free_frames:
	io_opaque_setup_free(pool->frames);
free_ops:
	io_opaque_setup_free(pool->ops);
free_pool:
	io_opaque_setup_free(pool);
	return ret;
}

void io_opaque_cache_free(struct io_ring_ctx *ctx)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;
	unsigned int i;

	if (!pool)
		return;
	WARN_ON_ONCE(magazine_local_available(&pool->user) +
		     magazine_depot_available(&pool->depot) != pool->nr);
	WARN_ON_ONCE(pool->frames_used != 0 || pool->vectors_used != 0 ||
		     pool->frames_avail != pool->nr_frames ||
		     pool->vectors_avail != pool->nr_vectors);
	magazine_user_detach(&pool->user);
	WARN_ON_ONCE(magazine_depot_destroy(&pool->depot));
	for (i = 0; i < pool->nr; i++)
		if (pool->ops[i].vec && !pool->ops[i].vec->pooled)
			kvfree(pool->ops[i].vec);
	io_opaque_setup_free(pool->free_vectors);
	io_opaque_setup_free(pool->free_frames);
	io_opaque_setup_free(pool->vectors);
	io_opaque_setup_free(pool->frames);
	io_opaque_setup_free(pool->ops);
	kfree(pool->dgram_scratch);
	io_opaque_setup_free(pool);
	ctx->opaque_reqs = NULL;
}

static void io_opaque_resume(struct io_tw_req tw_req, io_tw_token_t tw);
static void io_opaque_ready(struct io_tw_req tw_req, io_tw_token_t tw);
static void io_opaque_recv_stream_work(struct io_tw_req tw_req, io_tw_token_t tw);
static void io_opaque_vec_cleanup(struct io_opaque_req *op);
static void io_opaque_stream_close(struct io_opaque_stream *stream);
static void io_opaque_tx_put(struct io_opaque_req *op);
static struct io_opaque_ubuf_pool *io_opaque_ubuf_pool_new(void);
static void io_opaque_ubuf_pool_close(struct io_opaque_ubuf_pool *pool);

static bool io_opaque_budget_ready(struct io_opaque_req *op, unsigned long now)
{
	struct io_opaque_store *store = op->store;
	u64 limit = io_opaque_rx_limit(store);
	u64 used = atomic64_read(&store->bytes);

	lockdep_assert_held(&store->wait_lock);
	return !time_before(now, op->retry_at) && used <= limit &&
	       op->need_bytes <= limit - used;
}

/* Use core's request credential lifetime, including registered personalities. */
void io_opaque_recv_prep_creds(struct io_kiocb *req)
{
	if (!(req->flags & REQ_F_CREDS)) {
		req->creds = get_current_cred();
		req->flags |= REQ_F_CREDS;
	}
}

/* Task context only, before socket/BH locks and before private actor work. */
int io_opaque_recv_authorize(struct io_kiocb *req, struct file *file,
			     size_t size)
{
	struct socket *sock = sock_from_file(file);
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
	const struct cred *saved = NULL;
	int ret;

	if (!(req->flags & REQ_F_CREDS))
		return -EACCES;
	if (!sock)
		return -ENOTSOCK;
	/* The destination is kernel-owned retention or a consume-only sink. */
	iov_iter_discard(&msg.msg_iter, ITER_DEST, size);
	if (req->creds != current_cred())
		saved = override_creds(req->creds);
	ret = security_socket_recvmsg(sock, &msg, size, MSG_DONTWAIT);
	if (saved)
		revert_creds(saved);
	return ret;
}

/* Forced budget/demand/terminal wake: unlike data arrival, never filtered. */
static void io_opaque_collect_wake(struct io_opaque_stream *stream)
{
	struct socket *sock = sock_from_file(stream->file);

	atomic_set(&stream->collect_ready, 1);
	wake_up_interruptible_poll(sk_sleep(sock->sk), POLL_RX_OWNER);
}

static bool io_opaque_hold_open(struct io_opaque_stream *stream, struct sock *sk)
{
	if (!READ_ONCE(stream->hold) || READ_ONCE(stream->wanted) ||
	    READ_ONCE(stream->closed) || READ_ONCE(stream->error) ||
	    atomic_read(&stream->terminal_error) || READ_ONCE(sk->sk_err))
		return true;
	return (READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) &&
		!READ_ONCE(stream->fin_held);
}

static void io_opaque_hold_update(struct io_opaque_stream *stream)
{
	bool was = stream->wanted, wanted;

	lockdep_assert_held(&stream->lock);
	if (!stream->hold)
		return;
	wanted = stream->closed || !RB_EMPTY_ROOT(&stream->decisions.rb_root) ||
		 !list_empty(&stream->reads) || stream->recv_arm;
	WRITE_ONCE(stream->wanted, wanted);
	if (wanted && !was)
		io_opaque_collect_wake(stream);
}

/* Only an attached, validated collector may suppress native readiness. */
bool io_opaque_collect_hold(struct io_kiocb *req)
{
	struct io_opaque_req *op = req->async_data;

	return req->opcode == IORING_OP_OPAQUE_COLLECT && op && op->stream &&
		READ_ONCE(op->stream->hold) && !READ_ONCE(op->stream->wanted);
}

/* A DISCARD at the capture cursor consumes TCP bytes without allocating. */
static void io_opaque_data_ready(struct sock *sk, void *data)
{
	struct io_opaque_stream *stream = data;

	/* sk_callback_lock pins stream. Never take stream/socket locks here. */
	if (!io_opaque_hold_open(stream, sk))
		return;
	atomic_set(&stream->collect_ready, 1);
	wake_up_interruptible_poll(sk_sleep(sk), POLL_RX_OWNER);
}

static void io_opaque_receive_error(struct sock *sk, void *data, int error)
{
	struct io_opaque_stream *stream = data;

	atomic_cmpxchg(&stream->terminal_error, 0, error);
	io_opaque_collect_wake(stream);
}

__poll_t io_opaque_collect_poll(struct io_kiocb *req)
{
	struct io_opaque_req *op = req->async_data;
	struct socket *sock = sock_from_file(req->file);

	if (!op->stream) {
		if (!sock || sock->type != SOCK_STREAM ||
		    sock->sk->sk_protocol != IPPROTO_TCP || sock_rx_owned(sock->sk))
			return EPOLLIN;
		return op->collect_flags & IORING_RECVSEND_POLL_FIRST ? 0 : EPOLLIN;
	}
	if (atomic_read(&op->stream->collect_ready))
		return EPOLLIN;
	if (READ_ONCE(op->stream->hold) &&
	    !READ_ONCE(op->stream->wanted) && io_opaque_hold_open(op->stream, sock->sk))
		return EPOLLIN;
	return 0;
}

__poll_t io_opaque_poll_mask(struct io_kiocb *req)
{
	if (req->opcode == IORING_OP_OPAQUE_COLLECT)
		return io_opaque_collect_poll(req);
	if (req->opcode == IORING_OP_OPAQUE_OBJ)
		return io_opaque_rx_poll_mask(req);
	return 0;
}

static bool io_opaque_discard_ready(struct io_opaque_stream *stream)
{
	struct rb_node *node = rb_first_cached(&stream->decisions);
	struct io_opaque_req *op;

	lockdep_assert_held(&stream->lock);
	if (stream->recv_arm && stream->recv_arm->offset == stream->next)
		return true;
	if (!node)
		return false;
	op = rb_entry(node, struct io_opaque_req, decision);
	return op->op == IORING_OPAQUE_DISCARD &&
	       op->offset + op->progress == stream->next &&
	       op->progress < op->length;
}

static bool io_opaque_collect_blocked(struct io_opaque_req *op)
{
	lockdep_assert_held(&op->stream->lock);
	lockdep_assert_held(&op->store->wait_lock);
	return op->phase == IO_OPAQUE_BUDGET_POLL &&
	       !io_opaque_budget_ready(op, jiffies) &&
	       !io_opaque_discard_ready(op->stream);
}

#define IO_OPAQUE_BUDGET_WAKE()	((void)0)
#define IO_OPAQUE_BUDGET_SCAN()	((void)0)

/*
 * Let in the waiters for budget that the budget lets go on, at most
 * IO_OPAQUE_WAKE_BATCH of them in a hold of wait_lock. Those left over are for
 * the retry work, and that is why this says whether there were any: a caller
 * that wants them in now repeats it. The work comes a jiffy later, or as late
 * as a timer that is already pending, which queueing never moves earlier.
 */
static bool io_opaque_wake_budget(struct io_opaque_store *store)
{
	struct io_opaque_req *op, *next;
	unsigned long delay = MAX_JIFFY_OFFSET;
	unsigned long now = jiffies;
	unsigned int woken = 0;
	bool active, stopped, more = false;
	IO_OPAQUE_BUDGET_WAKE();
	/*
	 * Publish returned credit before the lockless waiter hint, as for
	 * waitqueue_active(). Enrollment publishes its node before rechecking
	 * credit through this same barrier: either we see it or it sees credit.
	 * The hint reads only the head; all waiter access still needs wait_lock.
	 */
	smp_mb();
	active = !list_empty(&store->budget_waits);
	if (!active)
		return false;
	IO_OPAQUE_BUDGET_SCAN();
	guard(spinlock)(&store->wait_lock);
	stopped = READ_ONCE(store->dead);
	list_for_each_entry_safe(op, next, &store->budget_waits, wait) {
		if (!stopped && !READ_ONCE(op->stream->closed)) {
			if (time_before(now, op->retry_at)) {
				delay = min(delay, op->retry_at - now);
				continue;
			}
			if (!io_opaque_budget_ready(op, now))
				continue;
			if (woken == IO_OPAQUE_WAKE_BATCH) {
				delay = 1;
				more = true;
				continue;
			}
		}
		op->gc_credit_wake = !stopped && !READ_ONCE(op->stream->closed) && op->need_bytes;
		list_del_init(&op->wait);
		/* A wake is not a reservation; the collector rechecks on entry. */
		woken++;
		/* Native multishot polling also observes FIN, RST and urgent data. */
		io_opaque_collect_wake(op->stream);
	}
	if (!stopped && delay != MAX_JIFFY_OFFSET)
		queue_delayed_work(system_dfl_wq, &store->retry_work, delay);
	return more;
}

/* As io_opaque_wake_budget(), until the batch leaves nobody behind. */
static void io_opaque_wake_budget_all(struct io_opaque_store *store)
{
	while (io_opaque_wake_budget(store))
		;
}

static void io_opaque_retry_work(struct work_struct *work)
{
	struct io_opaque_store *store = container_of(to_delayed_work(work),
						   struct io_opaque_store, retry_work);

	io_opaque_wake_budget(store);
}

static void io_opaque_wake_stream(struct io_opaque_stream *stream)
{
	struct io_opaque_req *op = stream->collector;
	struct socket *sock = sock_from_file(stream->file);
	bool coalesce;

	lockdep_assert_held(&stream->lock);
	if (!op)
		return;
	/* tcp_poll may hide a sub-lowat tail that tcp_read_sock can still capture. */
	coalesce = READ_ONCE(sock->sk->sk_rcvlowat) <= 1;
	/* Terminal state is not necessarily reflected by the socket's poll mask. */
	if (coalesce && stream->collector_wake_pending && !stream->eof && !stream->error &&
	    !stream->closed && !READ_ONCE(stream->store->dead))
		return;
	scoped_guard(spinlock, &stream->store->wait_lock) {
		if (!stream->closed && !READ_ONCE(stream->store->dead) &&
		    io_opaque_collect_blocked(op))
			return;
		if (!stream->closed && !READ_ONCE(stream->store->dead) &&
		    op->phase == IO_OPAQUE_BUDGET_POLL && !list_empty(&op->wait) &&
		    op->need_bytes && io_opaque_budget_ready(op, jiffies))
			op->gc_credit_wake = true;
		list_del_init(&op->wait);
	}
	/*
	 * A native multishot poll keeps its wait entry until terminal cleanup.
	 * Coalesce nudges only after an issue from that installed poll; POLLED
	 * alone is insufficient, since core sets it before installing the entry.
	 * The next collector issue clears the latch under this same stream lock
	 * before checking demand/credit, so it observes all coalesced decisions.
	 * With lowat <= 1, a duplicate event re-polled away has no TCP bytes to
	 * capture. Higher lowat and terminal nudges must not coalesce.
	 */
	stream->collector_wake_pending = stream->collector_polled && coalesce;
	io_opaque_collect_wake(stream);
}

int io_opaque_memory_mode(struct io_opaque_store *store)
{
	unsigned int seq;
	int mode, next;
	u64 used, transient;

	if (!store->config.high_watermark)
		return IORING_OPAQUE_MEMORY_NORMAL;
	for (;;) {
		mode = atomic_read(&store->memory_mode);
		/* Watermarks measure payload held: compaction copies and framing are not. */
		do {
			seq = read_seqcount_begin(&store->transient_seq);
			used = atomic64_read(&store->bytes);
			transient = atomic64_read(&store->transient);
		} while (read_seqcount_retry(&store->transient_seq, seq));
		used = used > transient ? used - transient : 0;
		next = mode;
		if (mode == IORING_OPAQUE_MEMORY_NORMAL && used >= store->config.high_watermark)
			next = IORING_OPAQUE_MEMORY_LOWMEM;
		else if (mode == IORING_OPAQUE_MEMORY_LOWMEM && used <= store->config.low_watermark)
			next = IORING_OPAQUE_MEMORY_NORMAL;
		if (next == mode)
			return mode;
		/* Recheck occupancy after winning a concurrent mode transition. */
		atomic_try_cmpxchg(&store->memory_mode, &mode, next);
	}
}

static u64 io_opaque_limit(const struct io_opaque_store *store, bool rx)
{
	u64 limit = store->config.hard_limit - store->config.reply_reserve;

	return rx ? limit - store->config.compact_headroom : limit;
}

/*
 * Whether @bytes fit now, which a charge finds out again. It is for a caller that would charge
 * one part, find that the rest does not fit, and give the part back, when each charge and each
 * give-back looks at the waiters for budget: it asks for the whole first, and a stall costs no
 * more than the look.
 */
static bool io_opaque_room(struct io_opaque_store *store, u64 bytes, bool rx)
{
	u64 limit = io_opaque_limit(store, rx);
	s64 used = atomic64_read(&store->bytes);

	return bytes <= limit && used <= limit - bytes;
}

bool io_opaque_charge(struct io_opaque_store *store, u64 bytes, bool rx)
{
	u64 limit = io_opaque_limit(store, rx);
	s64 used = atomic64_read(&store->bytes);
	for (;;) {
		if (bytes > limit || used > limit - bytes)
			return false;
		if (atomic64_try_cmpxchg(&store->bytes, &used, used + bytes)) {
			io_opaque_memory_mode(store);
			return true;
		}
	}
}

/*
 * Charge @bytes whatever the limit is. The records that draining the store needs are charged so:
 * the split of a take or a DISCARD, the copies of an INSPECT and the vector of an object that a
 * take has assembled. Capture stops at its limit and leaves the room for them above it, but the
 * room can be nothing (a store without headroom) or taken (by the copy of a compaction), and a
 * stream that is full must still be drained, by the operations that free it and by publishing what
 * it holds. They are counted in bytes, so that everything which looks at bytes sees them and
 * nothing more is let in while they are held; the memory cgroup bounds them, as it bounds the
 * allocations that they are. They are bounded in number: two splits for a take or a DISCARD, and
 * a snapshot's copies for the INSPECT, until their requests are done.
 */
static void io_opaque_charge_force(struct io_opaque_store *store, u64 bytes)
{
	atomic64_add(bytes, &store->bytes);
	io_opaque_memory_mode(store);
}

/* Give bytes back to the store, and let nobody in on them yet. */
static void io_opaque_uncharge_quiet(struct io_opaque_store *store, u64 bytes)
{
	atomic64_sub(bytes, &store->bytes);
	io_opaque_memory_mode(store);
}

void io_opaque_uncharge(struct io_opaque_store *store, u64 bytes)
{
	io_opaque_uncharge_quiet(store, bytes);
	io_opaque_wake_budget(store);
}

/* Charge bytes that watermarks ignore; bytes and transient change in one write. */
bool io_opaque_charge_transient(struct io_opaque_store *store, u64 bytes, u64 limit)
{
	s64 used;
	bool charged = false;
	spin_lock(&store->transient_lock);
	write_seqcount_begin(&store->transient_seq);
	used = atomic64_read(&store->bytes);
	for (;;) {
		if (bytes > limit || used > limit - bytes)
			break;
		if (atomic64_try_cmpxchg(&store->bytes, &used, used + bytes)) {
			atomic64_add(bytes, &store->transient);
			charged = true;
			break;
		}
	}
	write_seqcount_end(&store->transient_seq);
	spin_unlock(&store->transient_lock);
	return charged;
}

/* Uncharge and stop excluding transient bytes; the two amounts may differ. */
void io_opaque_release_transient(struct io_opaque_store *store, u64 uncharge,
				 u64 transient)
{
	spin_lock(&store->transient_lock);
	write_seqcount_begin(&store->transient_seq);
	atomic64_sub(uncharge, &store->bytes);
	atomic64_sub(transient, &store->transient);
	write_seqcount_end(&store->transient_seq);
	spin_unlock(&store->transient_lock);
	io_opaque_memory_mode(store);
	if (uncharge)
		io_opaque_wake_budget(store);
}

/* Framing uses ordinary capacity first and the reply reserve only when that is full. */
bool io_opaque_charge_frame(struct io_opaque_store *store, u64 bytes, bool *reserved)
{
	u64 limit = store->config.reply_reserve;
	s64 used;

	if (io_opaque_charge_transient(store, bytes, io_opaque_rx_limit(store))) {
		*reserved = false;
	} else {
		used = atomic64_read(&store->reserve_framing);
		for (;;) {
			if (bytes > limit || used > limit - bytes)
				return false;
			if (atomic64_try_cmpxchg(&store->reserve_framing, &used, used + bytes))
				break;
		}
		*reserved = true;
	}
	atomic64_add(bytes, &store->framing);
	return true;
}

void io_opaque_uncharge_frame(struct io_opaque_store *store, u64 bytes, bool reserved)
{
	atomic64_sub(bytes, &store->framing);
	if (reserved)
		atomic64_sub(bytes, &store->reserve_framing);
	else
		io_opaque_release_transient(store, bytes, bytes);
}

static int io_opaque_memcg_charge(struct io_opaque_store *store, u64 bytes)
{
#ifdef CONFIG_MEMCG
	if (store->objcg)
		return obj_cgroup_charge(store->objcg,
					GFP_KERNEL | __GFP_NORETRY | __GFP_NOWARN, bytes);
#endif
	return 0;
}

static void io_opaque_memcg_uncharge(struct io_opaque_store *store, u64 bytes)
{
#ifdef CONFIG_MEMCG
	if (store->objcg)
		obj_cgroup_uncharge(store->objcg, bytes);
#endif
}

static bool io_opaque_retention_has_owner(struct io_opaque_store *store)
{
	return !!store->objcg;
}

/* Keep objcg's byte-to-page conversions bounded on both 32- and 64-bit. */
static u64 io_opaque_retention_chunk(void)
{
	return SZ_16M;
}

static struct mem_cgroup *io_opaque_registrant_memcg(void)
{
	return get_mem_cgroup_from_current();
}

static void io_opaque_retention_uncharge(struct io_opaque_store *store)
{
	u64 chunk = io_opaque_retention_chunk();

	while (store->retention_charged) {
		u64 bytes = min(store->retention_charged, chunk);

		io_opaque_memcg_uncharge(store, bytes);
		store->retention_charged -= bytes;
	}
	store->retention_reserved = false;
}

static int io_opaque_retention_reserve(struct io_opaque_store *store)
{
	u64 chunk = io_opaque_retention_chunk();

	if (WARN_ON_ONCE(!chunk || !IS_ALIGNED(chunk, PAGE_SIZE) || chunk > SZ_16M))
		return -EINVAL;
	if (io_opaque_retention_has_owner(store)) {
		while (store->retention_charged < store->config.hard_limit) {
			u64 bytes = min(chunk, store->config.hard_limit - store->retention_charged);
			int ret = io_opaque_memcg_charge(store, bytes);

			if (ret)
				return ret;
			store->retention_charged += bytes;
			cond_resched();
		}
	}
	store->retention_reserved = true;
	return 0;
}

u32 io_opaque_block_bytes __ro_after_init;
u32 io_opaque_alone_bytes __ro_after_init;
u32 io_opaque_extent_bytes __ro_after_init;

static int __init io_opaque_records_init(void)
{
	size_t block = struct_size_t(struct io_opaque_block, chunk, IO_OPAQUE_BLOCK_CHUNKS);
	size_t alone = struct_size_t(struct io_opaque_block, chunk, 1);

	io_opaque_block_bytes = kmalloc_size_roundup(block);
	io_opaque_alone_bytes = kmalloc_size_roundup(alone);
	io_opaque_extent_bytes = kmalloc_size_roundup(sizeof(struct io_opaque_extent));
	return 0;
}
device_initcall(io_opaque_records_init);

/*
 * Let go of @refs of what keeps @block; the last frees it. The last also returns what the store
 * was charged for the block, for the caller to give back; the others return 0.
 */
static u64 io_opaque_block_put(struct io_opaque_block *block, unsigned int refs)
{
	u64 charge;

	if (!refcount_sub_and_test(refs, &block->live))
		return 0;
	charge = block->charge;
	kfree(block);
	return charge;
}

static struct io_opaque_chunk *io_opaque_chunk_pooled(struct io_opaque_store *store,
					      struct io_opaque_registration *registration)
{
	struct io_opaque_chunk *chunk;
	unsigned long flags, index;
	bool got;

	if (store->chunk_magazines.cpu) {
		got = io_opaque_mag_take(&store->chunk_magazines, &index);
	} else {
		spin_lock_irqsave(&store->chunk_lock, flags);
		got = magazine_take(&store->chunk_user, &index);
		spin_unlock_irqrestore(&store->chunk_lock, flags);
	}
	if (!got)
		return ERR_PTR(-ENOMEM);
	chunk = &((struct io_opaque_chunk *)store->chunk_pool)[index];
	/* A recovery scan may concurrently read owner in another free slot. */
	memset(chunk, 0, offsetof(struct io_opaque_chunk, extent.owner));
	memset((char *)chunk + offsetof(struct io_opaque_chunk, extent.stream_owner) +
	       sizeof(chunk->extent.stream_owner), 0,
	       sizeof(*chunk) - offsetof(struct io_opaque_chunk, extent.stream_owner) -
	       sizeof(chunk->extent.stream_owner));
	return chunk;
}

static void io_opaque_chunk_recycle(struct io_opaque_store *store,
				    struct io_opaque_chunk *chunk)
{
	unsigned long flags, index = chunk - (struct io_opaque_chunk *)store->chunk_pool;

	if (chunk->return_node.owner) {
		io_opaque_return_remote(&chunk->return_node);
	} else if (store->chunk_magazines.cpu) {
		WARN_ON_ONCE(!io_opaque_mag_give(&store->chunk_magazines, index));
	} else {
		spin_lock_irqsave(&store->chunk_lock, flags);
		WARN_ON_ONCE(!magazine_give(&store->chunk_user, index));
		spin_unlock_irqrestore(&store->chunk_lock, flags);
	}
}

/*
 * The stream hands out no more chunks of its current block: it lets go of the
 * ones that are left and of its hold. The chunks handed out keep the block. If
 * there are none, the block goes, and the store gets its charge back.
 */
static void io_opaque_block_retire(struct io_opaque_stream *stream)
{
	struct io_opaque_block *block = stream->block;
	u64 charge;

	if (!block)
		return;
	stream->block = NULL;
	charge = io_opaque_block_put(block, block->nr - block->used + 1);
	if (charge)
		io_opaque_uncharge(stream->store, charge);
}

/* Let go of everything that capture keeps in @stream: the block, and the room for a call. */
static void io_opaque_capture_release(struct io_opaque_stream *stream)
{
	io_opaque_block_retire(stream);
	io_opaque_setup_free(stream->pending);
	stream->pending = NULL;
}

/*
 * The next chunk of the current block of @stream, in a new block if that is used up. A new
 * block is charged to the store, as capture charges a page: against the limit that capture
 * stops at, and it is given back when the last chunk of the block is released. That is one
 * charge for IO_OPAQUE_BLOCK_CHUNKS captures. Returns an error pointer: -ENOBUFS if the
 * block does not fit, -ENOMEM if it cannot be allocated.
 */
static struct io_opaque_chunk *io_opaque_chunk_take(struct io_opaque_stream *stream,
					    struct io_opaque_registration *registration)
{
	struct io_opaque_block *block = stream->block;
	struct io_opaque_chunk *chunk;

	if (stream->store->chunk_pool)
		return io_opaque_chunk_pooled(stream->store, registration);

	if (!block) {
		u32 charge = io_opaque_block_bytes;

		if (!io_opaque_charge(stream->store, charge, true))
			return ERR_PTR(-ENOBUFS);
		block = kzalloc_flex(*block, chunk, IO_OPAQUE_BLOCK_CHUNKS, GFP_KERNEL_ACCOUNT);
		if (!block) {
			io_opaque_uncharge(stream->store, charge);
			return ERR_PTR(-ENOMEM);
		}
		block->nr = IO_OPAQUE_BLOCK_CHUNKS;
		block->charge = charge;
		/* Every chunk, to be handed out or released, and the hold of the stream. */
		refcount_set(&block->live, block->nr + 1);
		stream->block = block;
		io_opaque_count(IO_OPAQUE_STAT_CHUNK_BLOCKS, 1);
	}
	chunk = &block->chunk[block->used++];
	chunk->block = block;
	if (block->used == block->nr)
		io_opaque_block_retire(stream);
	return chunk;
}

/*
 * A chunk in a block of its own, for the callers that make one extent at a time. The block is
 * charged to the store as it is: against the hard limit, not the capture limit, which is how
 * CREATE uses the room that capture leaves it. A compaction has charged the store for the
 * block already, in the reservation for its copy, and says so with @covered. It is given back
 * when the chunk is released. Returns an error pointer as io_opaque_chunk_take() does.
 */
static struct io_opaque_chunk *io_opaque_chunk_alone(struct io_opaque_store *store, bool covered,
						     struct io_opaque_registration *registration)
{
	u32 charge = io_opaque_alone_bytes;
	struct io_opaque_block *block;

	if (store->chunk_pool)
		return io_opaque_chunk_pooled(store, registration);

	if (!covered && !io_opaque_charge(store, charge, false))
		return ERR_PTR(-ENOBUFS);
	block = kzalloc_flex(*block, chunk, 1, GFP_KERNEL_ACCOUNT);
	if (!block) {
		if (!covered)
			io_opaque_uncharge(store, charge);
		return ERR_PTR(-ENOMEM);
	}
	block->nr = 1;
	block->used = 1;
	block->charge = charge;
	refcount_set(&block->live, 1);
	block->chunk[0].block = block;
	return &block->chunk[0];
}

static struct io_opaque_extent *io_opaque_extent_make(struct io_opaque_store *store,
						      struct io_opaque_stream *stream,
						      struct io_opaque_registration *registration,
						      struct page *page, u32 offset,
						      u32 length, u64 start,
						      unsigned int flags)
{
	bool reserved = flags & IO_OPAQUE_EXT_RESERVED;
	/* The memory cgroup pays for a page only if no other owner does. */
	bool memcg = !store->retention_reserved &&
		!(flags & (IO_OPAQUE_EXT_RESERVED | IO_OPAQUE_EXT_NO_MEMCG));
	struct io_opaque_chunk *chunk;
	u64 charge = page_size(compound_head(page));
	int err = -ENOMEM;

	/*
	 * A page and the block of its chunk are asked for together: a stream without a block that
	 * has room for the page and not for the block would charge the page, and the memory
	 * cgroup, to give them back, and wake the waiters for it.
	 */
	if (stream && !store->chunk_pool && !stream->block && !reserved &&
	    !io_opaque_room(store, charge + io_opaque_block_bytes, true))
		return ERR_PTR(-ENOBUFS);
	if (!reserved && !io_opaque_charge(store, charge, true))
		return ERR_PTR(-ENOBUFS);
	if (memcg && io_opaque_memcg_charge(store, charge))
		goto uncharge;
	chunk = stream ? io_opaque_chunk_take(stream, registration) :
			 io_opaque_chunk_alone(store, flags & IO_OPAQUE_EXT_COVERED, registration);
	if (IS_ERR(chunk)) {
		err = PTR_ERR(chunk);
		goto uncharge_memcg;
	}
	refcount_set(&chunk->backing.refs, 1);
	atomic64_set(&chunk->backing.release_state, 0);
	chunk->backing.page = compound_head(page);
	chunk->backing.charge = charge;
	/* The reference of the caller passes to the backing; the caller may set another kind. */
	chunk->backing.ref = IO_OPAQUE_REF_PAGE;
	chunk->backing.units = 1;
	chunk->backing.accounted = memcg && store->objcg;
	chunk->extent.backing = &chunk->backing;
	chunk->extent.start = start;
	chunk->extent.offset = offset + (page - compound_head(page)) * PAGE_SIZE;
	chunk->extent.length = length;
	chunk->extent.embedded = true;
	INIT_LIST_HEAD(&chunk->extent.list);
	percpu_counter_inc(&store->extents);
	return &chunk->extent;
uncharge_memcg:
	if (memcg)
		io_opaque_memcg_uncharge(store, charge);
uncharge:
	if (!reserved)
		io_opaque_uncharge(store, charge);
	return ERR_PTR(err);
}

struct io_opaque_extent *io_opaque_extent_new(struct io_opaque_store *store,
					      struct page *page, u32 offset,
					      u32 length, u64 start,
					      unsigned int flags)
{
	return io_opaque_extent_make(store, NULL, NULL, page, offset, length, start, flags);
}

struct io_opaque_extent *io_opaque_extent_new_owned(struct io_opaque_store *store,
			struct io_opaque_registration *registration, struct page *page,
			u32 offset, u32 length, u64 start, unsigned int flags)
{
	return io_opaque_extent_make(store, NULL, registration, page, offset, length, start, flags);
}

/* As io_opaque_extent_new(), for capture: the chunk comes from a block of the stream. */
static struct io_opaque_extent *
io_opaque_stream_extent_new(struct io_opaque_stream *stream, struct page *page,
			    u32 offset, u32 length, u64 start, unsigned int flags)
{
	return io_opaque_extent_make(stream->store, stream, stream->capture_registration,
		page, offset, length, start, flags);
}

/*
 * Drop the @units references of a page pool page, the way napi_pp_put_page()
 * drops the one of an skb fragment: the last one hands the page back to its
 * pool, which recycles it unless somebody else still holds a page reference.
 */
static void io_opaque_pp_put(struct page *page, unsigned int units)
{
	netmem_ref netmem = page_to_netmem(page);

	if (!IS_ENABLED(CONFIG_PAGE_POOL)) {
		WARN_ON_ONCE(1);
		return;
	}
	if (page_pool_unref_netmem(netmem, units))
		return;
	page_pool_put_unrefed_netmem(netmem_get_pp(netmem), netmem, -1, false);
}

/*
 * Give back what a backing holds of its page, as its kind says. The last
 * extent of the backing is gone, so nobody reads the page through it any more.
 */
static void io_opaque_backing_put(struct io_opaque_store *store,
				  struct io_opaque_backing *backing)
{
	unsigned int units = backing->units;

	if (backing->gc_released || !units)
		return;
	switch (backing->ref) {
	case IO_OPAQUE_REF_PAGE:
		/* An outsider reference to a page of the area is a page reference too. */
		folio_put_refs(page_folio(backing->page), units);
		break;
	case IO_OPAQUE_REF_PP:
		io_opaque_pp_put(backing->page, units);
		break;
	case IO_OPAQUE_REF_MAIO:
		/*
		 * A pool reference of a bound store ends in the instance. The
		 * store holds its own reference to the instance until every
		 * backing is gone, so the call is valid here.
		 */
		while (units--)
			io_zcrx_maio_page_put(store->maio, backing->page);
		break;
	case IO_OPAQUE_REF_UNIT:
		/* A cached unit leaves the object charge; it is not payload held. */
		io_opaque_unit_put(store, backing->page);
		break;
	default:
		/* A pending backing holds nothing: the skb still owns its reference. */
		WARN_ON_ONCE(1);
	}
}

void io_opaque_gc_release_backing(struct io_opaque_store *store,
				  struct io_opaque_backing *backing)
{
	io_opaque_backing_put(store, backing);
	backing->gc_released = true;
}

/*
 * Let go of @extent, and of its backing if it was the last to use it. Returns
 * what the store was charged for what went, for the caller to give back to the
 * store: the extent, if it was a record of its own; the page of the backing, if
 * that was the last extent to use it; and the block of the chunk, if that was
 * the last chunk of its block. Giving it back lets those waiting for budget in,
 * which one free does once and a list of them once, not once per extent.
 */
/* Registered stores use setup-owned slots; only synthetic KUnit stores use kmalloc. */
static struct io_opaque_extent *
io_opaque_standalone_get(struct io_opaque_store *store,
			 struct io_opaque_registration *registration)
{
	struct io_opaque_chunk *chunk;

	chunk = io_opaque_chunk_pooled(store, registration);
	return IS_ERR(chunk) ? NULL : &chunk->extent;
}

static void io_opaque_standalone_put(struct io_opaque_store *store,
				     struct io_opaque_extent *extent)
{
	io_opaque_chunk_recycle(store, container_of(extent, struct io_opaque_chunk, extent));
}

/*
 * A live source extent prevents zero/reuse until the new reference is taken.
 * Serialize before publishing sharing, including sharing that later ends.
 * The same-word RMW makes an in-flight fast pin/finisher either precede this
 * transition or retry under transient_lock. Never turn this root fast again.
 */
static void io_opaque_backing_get(struct io_opaque_backing *backing)
{
	atomic64_or(IO_OPAQUE_RELEASE_SERIALIZED | IO_OPAQUE_RELEASE_SHARED,
		    &backing->release_state);
	refcount_inc(&backing->refs);
}

/*
 * Fast lockless metadata-pin release is valid for any non-MAIO, non-area,
 * settled root with a single extent reference.  Concurrent sharing
 * (io_opaque_backing_get) or handoff tagging (io_opaque_handoff_tags) sets
 * IO_OPAQUE_RELEASE_SERIALIZED in release_state before publishing, forcing
 * prepare and done onto transient_lock.
 */
static bool io_opaque_release_fast(struct io_opaque_store *store,
				   struct io_opaque_backing *backing)
{
	return !store->maio && !backing->area &&
	       backing->ref != IO_OPAQUE_REF_PENDING &&
	       refcount_read(&backing->refs) == 1;
}

static u64 io_opaque_backing_recycle(struct io_opaque_store *store,
				     struct io_opaque_backing *backing)
{
	struct io_opaque_chunk *chunk = container_of(backing, struct io_opaque_chunk, backing);

	if (store->chunk_pool) {
		io_opaque_chunk_recycle(store, chunk);
		return 0;
	}
	return io_opaque_block_put(chunk->block, 1);
}

static u64 io_opaque_backing_done_locked(struct io_opaque_store *store,
					 struct io_opaque_backing *backing,
					 bool released,
					 struct io_opaque_handoff **wake_out,
					 struct io_opaque_handoff **handoff_out,
					 bool *recycle_out)
{
	struct io_opaque_handoff *handoff;
	u64 charge = released ? backing->charge : 0;
	s64 state;

	lockdep_assert_held(&store->transient_lock);
	*wake_out = NULL;
	*handoff_out = NULL;
	*recycle_out = false;
	/* Corrupt pin accounting must not borrow into the mode bits or owner count. */
	if (WARN_ON_ONCE(!io_opaque_release_pins(backing)))
		return charge;
	handoff = backing->handoff;
	if (released)
		atomic64_or(IO_OPAQUE_RELEASE_DONE, &backing->release_state);
	if (handoff && handoff->active) {
		handoff->released += charge;
		charge = 0;
		if (!--handoff->pending) {
			refcount_inc(&handoff->refs);
			*wake_out = handoff;
		}
	}
	state = atomic64_dec_return(&backing->release_state);
	if (!(state & IO_OPAQUE_RELEASE_PINS) && (state & IO_OPAQUE_RELEASE_DONE)) {
		*handoff_out = handoff;
		*recycle_out = true;
	}
	return charge;
}

/* A prepared put pins root metadata until all prepared puts have finished. */
static u64 io_opaque_backing_done(struct io_opaque_store *store,
				  struct io_opaque_backing *backing, bool released)
{
	struct io_opaque_handoff *handoff = NULL, *wake = NULL;
	u64 charge = released ? backing->charge : 0;
	bool recycle;
	s64 state = atomic64_read(&backing->release_state);

	while (!(state & IO_OPAQUE_RELEASE_SERIALIZED)) {
		s64 next;

		if (WARN_ON_ONCE(!(state & IO_OPAQUE_RELEASE_PINS)))
			return charge;
		next = (state - 1) | (released ? IO_OPAQUE_RELEASE_DONE : 0);
		/* Publish physical return before DONE and acquire prior finishers
		 * before recycle. Our pin prevents reuse across a failed CAS.
		 */
		if (!atomic64_try_cmpxchg(&backing->release_state, &state, next))
			continue;
		/* A nonfinal finisher must never touch the root after dropping its pin. */
		if (next != IO_OPAQUE_RELEASE_DONE)
			return charge;
		return charge + io_opaque_backing_recycle(store, backing);
	}

	spin_lock(&store->transient_lock);
	charge = io_opaque_backing_done_locked(store, backing, released,
					       &wake, &handoff, &recycle);
	spin_unlock(&store->transient_lock);
	if (wake) {
		wake_up_all(&wake->wait);
		io_opaque_handoff_put(store, wake);
	}
	if (!recycle)
		return charge;
	io_opaque_handoff_put(store, handoff);
	return charge + io_opaque_backing_recycle(store, backing);
}

static u64 io_opaque_extent_release(struct io_opaque_store *store, struct io_opaque_extent *extent)
{
	struct io_opaque_backing *backing = extent->backing;
	struct io_opaque_block *own = NULL;
	u64 charge = 0;
	bool last = false;

	list_del(&extent->list);
	io_opaque_extent_owner(extent, NULL);
	if (!extent->embedded) {
		if (extent->pooled) {
			io_opaque_standalone_put(store, extent);
		} else {
			kfree(extent);
			charge = io_opaque_extent_bytes;
		}
	} else if (extent->secondary) {
		struct io_opaque_chunk *chunk = container_of(extent, struct io_opaque_chunk, extent);

		if (store->chunk_pool)
			io_opaque_chunk_recycle(store, chunk);
		else
			own = chunk->block;
	}
	/*
	 * The chunk of a secondary extent is all that the extent was. The backing is another
	 * chunk's, and this extent still holds it.
	 */
	if (own)
		charge += io_opaque_block_put(own, 1);
	if (!refcount_dec_not_one(&backing->refs)) {
		if ((atomic64_read(&backing->release_state) & IO_OPAQUE_RELEASE_SERIALIZED) &&
		    backing->gc_released && backing->ref != IO_OPAQUE_REF_PENDING) {
			struct io_opaque_handoff *wake = NULL, *handoff = NULL;
			u64 memcg_charge, done_charge;
			bool recycle;

			spin_lock(&store->transient_lock);
			last = refcount_dec_and_test(&backing->refs);
			memcg_charge = (last && backing->accounted) ?
				       backing->charge : 0;
			done_charge = io_opaque_backing_done_locked(store, backing, last,
								    &wake, &handoff,
								    &recycle);
			spin_unlock(&store->transient_lock);
			if (memcg_charge)
				io_opaque_memcg_uncharge(store, memcg_charge);
			if (wake) {
				wake_up_all(&wake->wait);
				io_opaque_handoff_put(store, wake);
			}
			charge += done_charge;
			if (recycle) {
				io_opaque_handoff_put(store, handoff);
				charge += io_opaque_backing_recycle(store, backing);
			}
			return charge;
		}
		/*
		 * Our prepared metadata pin protects the root until done() joins
		 * serialized accounting; dropping backing->refs needs no lock.
		 */
		last = refcount_dec_and_test(&backing->refs);
	}
	if (last) {
		if (backing->accounted)
			io_opaque_memcg_uncharge(store, backing->charge);
		/*
		 * A call of the actor has not settled a pending backing yet, and it
		 * will. Nobody else may release one. If it happens, leak the chunk and
		 * the page reference that the call will give it, rather than free the
		 * chunk under the call. The block stays charged with the chunk.
		 */
		if (WARN_ON_ONCE(backing->ref == IO_OPAQUE_REF_PENDING)) {
			io_opaque_backing_done(store, backing, false);
			return charge + backing->charge;
		}
		io_opaque_backing_put(store, backing);
	}
	charge += io_opaque_backing_done(store, backing, last);
	return charge;
}

static void io_opaque_extent_free(struct io_opaque_store *store,
				  struct io_opaque_extent *extent)
{
	u64 charge;

	io_opaque_release_prepare(store, extent->backing);
	charge = io_opaque_extent_release(store, extent);
	percpu_counter_dec(&store->extents);

	if (charge)
		io_opaque_uncharge(store, charge);
	else
		io_opaque_wake_budget(store);
}

/*
 * Free the extents of @list, and give the store back @extra bytes besides what they
 * held. What they held is returned to the store in one step, and the waiters for
 * budget are looked at in one go: each look takes wait_lock and walks the list of
 * them, which for the 700 extents of a 1 MB object that is not a single mapping was
 * 700 times. The look is repeated while it leaves ready waiters behind, as the many
 * that it replaces would have, so that they are let in by the free and not by the
 * retry work.
 */
static void io_opaque_extents_free_more(struct io_opaque_store *store,
					struct list_head *list, u64 extra, bool prepared)
{
	struct io_opaque_extent *extent, *next;
	bool any = extra != 0;
	u64 charge = extra;
	u32 freed = 0;

	if (!prepared)
		list_for_each_entry(extent, list, list)
			io_opaque_release_prepare(store, extent->backing);
	list_for_each_entry_safe(extent, next, list, list) {
		charge += io_opaque_extent_release(store, extent);
		freed++;
		any = true;
	}
	if (freed)
		percpu_counter_sub(&store->extents, freed);
	if (charge)
		io_opaque_uncharge_quiet(store, charge);
	if (any)
		io_opaque_wake_budget_all(store);
}

static void io_opaque_extents_free(struct io_opaque_store *store,
					     struct list_head *list)
{
	io_opaque_extents_free_more(store, list, 0, false);
}

/* Fixed store metadata, shared by all importing rings and outside hard_limit. */
static int io_opaque_tx_pool_init(struct io_opaque_store *store, u32 nr)
{
	struct io_opaque_tx *pool;
	unsigned long *seed;
	u32 i;
	int ret;

	if (array_size(nr, sizeof(*pool)) > INT_MAX ||
	    array_size(nr, sizeof(*seed)) > INT_MAX)
		return -ENOMEM;
	pool = io_opaque_setup_calloc(IO_OPAQUE_SETUP_TX, nr, sizeof(*pool));
	if (!pool)
		return -ENOMEM;
	seed = io_opaque_setup_array(IO_OPAQUE_SETUP_TX_SEED, nr, sizeof(*seed));
	if (!seed) {
		io_opaque_setup_free(pool);
		return -ENOMEM;
	}
	for (i = 0; i < nr; i++)
		seed[i] = i;
	ret = io_opaque_setup_depot(IO_OPAQUE_SETUP_TX_DEPOT, &store->tx_depot, seed, nr, 32);
	io_opaque_setup_free(seed);
	if (ret)
		goto free_pool;
	ret = io_opaque_setup_attach(IO_OPAQUE_SETUP_TX_USER, &store->tx_depot, &store->tx_user);
	if (ret) {
		magazine_depot_destroy(&store->tx_depot);
		goto free_pool;
	}
	store->nr_tx_pool = nr;
	store->tx_pool = pool;
	return 0;
free_pool:
	io_opaque_setup_free(pool);
	return ret;
}

struct io_opaque_handoff *io_opaque_handoff_pool_alloc(u32 nr)
{
	return io_opaque_setup_calloc(IO_OPAQUE_SETUP_HANDOFF,
				      nr, sizeof(struct io_opaque_handoff));
}

/* One active copy plus one retained inactive tag per backing root. */
int io_opaque_handoffs_init(struct io_opaque_store *store, u32 nr_roots)
{
	struct io_opaque_handoff *pool;
	u32 nr, i;

	if (check_add_overflow(nr_roots, 1U, &nr) ||
	    array_size(nr, sizeof(*pool)) > INT_MAX)
		return -ENOMEM;
	pool = io_opaque_handoff_pool_alloc(nr);
	if (!pool)
		return -ENOMEM;
	INIT_LIST_HEAD(&store->handoff_free);
	for (i = 0; i < nr; i++) {
		init_waitqueue_head(&pool[i].wait);
		list_add(&pool[i].free, &store->handoff_free);
		if (!(i & 4095))
			cond_resched();
	}
	store->handoff_pool = pool;
	store->nr_handoffs = store->free_handoffs = nr;
	return 0;
}

void io_opaque_handoffs_free(struct io_opaque_store *store)
{
	if (!store->handoff_pool)
		return;
	WARN_ON_ONCE(store->free_handoffs != store->nr_handoffs);
	io_opaque_setup_free(store->handoff_pool);
	store->handoff_pool = NULL;
	store->nr_handoffs = store->free_handoffs = 0;
}

struct io_opaque_handoff *io_opaque_handoff_get(struct io_opaque_store *store)
{
	struct io_opaque_handoff *handoff = NULL;

	spin_lock(&store->transient_lock);
	if (!list_empty(&store->handoff_free)) {
		handoff = list_first_entry(&store->handoff_free, struct io_opaque_handoff, free);
		list_del_init(&handoff->free);
		store->free_handoffs--;
		refcount_set(&handoff->refs, 1);
		handoff->released = 0;
		handoff->pending = 0;
		handoff->active = true;
	}
	spin_unlock(&store->transient_lock);
	return handoff;
}

void io_opaque_handoff_put(struct io_opaque_store *store, struct io_opaque_handoff *handoff)
{
	if (!handoff || !refcount_dec_and_test(&handoff->refs))
		return;
	spin_lock(&store->transient_lock);
	WARN_ON_ONCE(handoff->active || handoff->pending);
	list_add(&handoff->free, &store->handoff_free);
	store->free_handoffs++;
	spin_unlock(&store->transient_lock);
}

/* The caller's live extent protects the root until its metadata pin is installed. */
void io_opaque_release_prepare(struct io_opaque_store *store, struct io_opaque_backing *backing)
{
	s64 state = atomic64_read(&backing->release_state);

	if (io_opaque_release_fast(store, backing)) {
		while (!(state & IO_OPAQUE_RELEASE_SERIALIZED)) {
			if (atomic64_try_cmpxchg(&backing->release_state, &state, state + 1))
				return;
		}
	}
	spin_lock(&store->transient_lock);
	/* Unknown/provider/mapped roots and every prior serializer stay slow.
	 * A tagger uses this same word before adopting the prepared pin count.
	 */
	atomic64_or(IO_OPAQUE_RELEASE_SERIALIZED, &backing->release_state);
	atomic64_inc(&backing->release_state);
	if (backing->handoff && backing->handoff->active)
		backing->handoff->pending++;
	spin_unlock(&store->transient_lock);
}

void io_opaque_release_unprepare(struct io_opaque_store *store, struct io_opaque_backing *backing)
{
	WARN_ON_ONCE(io_opaque_backing_done(store, backing, false));
}

static void io_opaque_chunks_free(struct io_opaque_store *store);

static int io_opaque_chunks_init(struct io_opaque_store *store, u32 nr)
{
	size_t stride = sizeof(struct io_opaque_chunk);
	unsigned long *seed;
	void *pool;
	u32 i;
	int ret;

	if (array_size(nr, stride) > INT_MAX ||
	    array_size(nr, sizeof(*seed)) > INT_MAX)
		return -ENOMEM;
	pool = io_opaque_setup_calloc(IO_OPAQUE_SETUP_CHUNKS, nr, stride);
	if (!pool)
		return -ENOMEM;
	seed = io_opaque_setup_array(IO_OPAQUE_SETUP_CHUNK_SEED, nr, sizeof(*seed));
	if (!seed) {
		io_opaque_setup_free(pool);
		return -ENOMEM;
	}
	for (i = 0; i < nr; i++) {
		seed[i] = i;
		if (!(i & 4095))
			cond_resched();
	}
	spin_lock_init(&store->chunk_lock);
	ret = io_opaque_setup_depot(IO_OPAQUE_SETUP_CHUNK_DEPOT, &store->chunk_depot,
				    seed, nr, IO_OPAQUE_MAG_DEPTH);
	io_opaque_setup_free(seed);
	if (ret)
		goto free_pool;
	ret = io_opaque_setup_attach(IO_OPAQUE_SETUP_CHUNK_USER,
				     &store->chunk_depot, &store->chunk_user);
	if (ret) {
		magazine_depot_destroy(&store->chunk_depot);
		goto free_pool;
	}
	store->nr_chunk_pool = nr;
	store->chunk_pool = pool;
	ret = io_opaque_mag_init(&store->chunk_magazines, &store->chunk_depot);
	if (ret) {
		io_opaque_chunks_free(store);
		return ret;
	}
	return 0;
free_pool:
	io_opaque_setup_free(pool);
	return ret;
}

static void io_opaque_chunks_free(struct io_opaque_store *store)
{
	if (!store->chunk_pool)
		return;
	io_opaque_mag_destroy(&store->chunk_magazines);
	WARN_ON_ONCE(magazine_local_available(&store->chunk_user) +
		     magazine_depot_available(&store->chunk_depot) != store->nr_chunk_pool);
	magazine_user_detach(&store->chunk_user);
	WARN_ON_ONCE(magazine_depot_destroy(&store->chunk_depot));
	io_opaque_setup_free(store->chunk_pool);
	store->chunk_pool = NULL;
}

int io_opaque_versions_init(struct io_opaque_store *store, u32 nr)
{
	struct io_opaque_data *versions;
	unsigned long *seed;
	u32 i;
	int ret;
	if (!nr)
		return -EINVAL;
	/* kvmalloc rejects larger arrays; fail without triggering its size warning. */
	if (array_size(nr, sizeof(*versions)) > INT_MAX ||
	    array_size(nr, sizeof(*seed)) > INT_MAX)
		return -ENOMEM;
	versions = io_opaque_setup_calloc(IO_OPAQUE_SETUP_VERSIONS, nr, sizeof(*versions));
	if (!versions)
		return -ENOMEM;
	seed = io_opaque_setup_array(IO_OPAQUE_SETUP_VERSION_SEED, nr, sizeof(*seed));
	if (!seed) {
		io_opaque_setup_free(versions);
		return -ENOMEM;
	}
	for (i = 0; i < nr; i++) {
		seed[i] = i;
		if (!(i & 4095))
			cond_resched();
	}
	spin_lock_init(&store->version_lock);
	ret = io_opaque_setup_depot(IO_OPAQUE_SETUP_VERSION_DEPOT, &store->version_depot,
				    seed, nr, IO_OPAQUE_MAG_DEPTH);
	io_opaque_setup_free(seed);
	if (ret)
		goto free_versions;
	ret = io_opaque_setup_attach(IO_OPAQUE_SETUP_VERSION_USER,
				     &store->version_depot, &store->version_user);
	if (ret) {
		magazine_depot_destroy(&store->version_depot);
		goto free_versions;
	}
	store->nr_versions = nr;
	store->versions = versions;
	ret = io_opaque_mag_init(&store->version_magazines, &store->version_depot);
	if (ret) {
		io_opaque_versions_free(store);
		return ret;
	}
	return 0;
free_versions:
	io_opaque_setup_free(versions);
	return ret;
}

void io_opaque_versions_free(struct io_opaque_store *store)
{
	if (!store->versions)
		return;
	io_opaque_mag_destroy(&store->version_magazines);
	WARN_ON_ONCE(magazine_local_available(&store->version_user) +
		     magazine_depot_available(&store->version_depot) != store->nr_versions);
	magazine_user_detach(&store->version_user);
	WARN_ON_ONCE(magazine_depot_destroy(&store->version_depot));
	io_opaque_setup_free(store->versions);
	store->versions = NULL;
	store->nr_versions = 0;
}

/* A NULL registration is the serialized coordinator / synthetic-test path. */
struct io_opaque_data *io_opaque_data_new_owned(struct io_opaque_store *store,
					       struct io_opaque_registration *registration)
{
	struct io_opaque_data *data;
	unsigned long flags, index;
	bool got;
	if (WARN_ON_ONCE(!store->versions))
		return NULL;
	if (store->version_magazines.cpu) {
		got = io_opaque_mag_take(&store->version_magazines, &index);
	} else {
		spin_lock_irqsave(&store->version_lock, flags);
		got = magazine_take(&store->version_user, &index);
		spin_unlock_irqrestore(&store->version_lock, flags);
	}
	if (!got)
		return NULL;
	data = &store->versions[index];
	memset(data, 0, sizeof(*data));
	data->pooled = true;
	refcount_set(&data->refs, 1);
	refcount_set(&data->tx_inline_uarg.uarg.refcnt, 1);
	data->tx_inline_uarg.data = data;
	INIT_LIST_HEAD(&data->extents);
	return data;
}

struct io_opaque_data *io_opaque_data_new(struct io_opaque_store *store)
{
	return io_opaque_data_new_owned(store, NULL);
}

/* A private CREATE/COMPACT builder owns pool indices from its first extent. */
void io_opaque_builder_index_init(struct io_opaque_store *store, struct io_opaque_data *data)
{
	if (!store->chunk_pool)
		return;
	data->extent_indexed = true;
	data->chain_store = store;
	data->first = data->last = IO_OPAQUE_CHAIN_END;
	data->nr = 0;
}

void io_opaque_builder_index_append(struct io_opaque_store *store, struct io_opaque_data *data,
				    struct io_opaque_extent *extent)
{
	struct io_opaque_chunk *pool = store->chunk_pool;
	struct io_opaque_chunk *chunk = container_of(extent, struct io_opaque_chunk, extent);
	u32 index = chunk - pool;

	if (WARN_ON_ONCE(!data->extent_indexed || data->chain_store != store ||
			 index >= store->nr_chunk_pool))
		return;
	io_opaque_extent_owner(extent, data);
	INIT_LIST_HEAD(&extent->list);
	extent->next = IO_OPAQUE_CHAIN_END;
	if (data->nr)
		io_opaque_chain_at(data, data->last)->next = index;
	else
		data->first = index;
	data->last = index;
	data->nr++;
}

/* All registered PAGE/PP/MAIO/UNIT backings are roots in the same pool. */
static bool io_opaque_backing_in_pool(const struct io_opaque_store *store,
				       const struct io_opaque_backing *backing)
{
	struct io_opaque_chunk *pool = store->chunk_pool;
	unsigned long off;

	if (!pool)
		return false;
	/* Unsigned offsets retain the exactness test for interior pointers. */
	off = (unsigned long)backing - (unsigned long)&pool[0].backing;
	return off < array_size(store->nr_chunk_pool, sizeof(*pool)) &&
		!(off % sizeof(*pool));
}

/* Check membership before dereferencing a builder link; no foreign node is owned. */
static bool io_opaque_builder_valid(struct io_opaque_store *store,
				    struct io_opaque_data *data)
{
	struct io_opaque_chunk *pool = store->chunk_pool;
	struct list_head *head = &data->extents, *node = head->next, *prev = head;
	unsigned long base = (unsigned long)pool;
	size_t bytes = array_size(store->nr_chunk_pool, sizeof(*pool));
	u32 count = 0;

	while (node != head) {
		unsigned long addr = (unsigned long)node, off;
		struct io_opaque_extent *extent;

		if (count++ >= store->nr_chunk_pool ||
		    addr < base + offsetof(struct io_opaque_chunk, extent.list))
			return false;
		off = addr - base - offsetof(struct io_opaque_chunk, extent.list);
		if (off >= bytes || off % sizeof(*pool))
			return false;
		extent = &pool[off / sizeof(*pool)].extent;
		if (READ_ONCE(extent->owner) != data || node->prev != prev)
			return false;
		prev = node;
		node = node->next;
	}
	return head->prev == prev && count == data->owned;
}

/* Only used on malformed membership. The zero-ref data cannot be reused until
 * this scan ends; ownership tags identify records, not shared backing roots.
 * Backing pointers and live pool allocation are trusted, not arbitrary memory
 * corruption. Never follow the damaged list or indexed links during recovery.
 */
static bool io_opaque_recover_owned(struct io_opaque_store *store,
				    struct io_opaque_data *data, u64 *charge)
{
	struct io_opaque_chunk *pool = store->chunk_pool;
	u32 i, freed = 0;

	for (i = 0; i < store->nr_chunk_pool; i++) {
		struct io_opaque_extent *extent = &pool[i].extent;

		if (READ_ONCE(extent->owner) != data)
			continue;
		/* The list neighbours may be foreign, stale, or a cycle. */
		INIT_LIST_HEAD(&extent->list);
		*charge += io_opaque_extent_release(store, extent);
		freed++;
	}
	if (freed)
		percpu_counter_sub(&store->extents, freed);
	return !data->owned;
}

int io_opaque_chain_validate(const struct io_opaque_data *data)
{
	u64 length = 0;
	u32 index = data->first, last = IO_OPAQUE_CHAIN_END, i;

	if (!data->extent_indexed)
		return 0;
	if (!data->chain_store || !data->chain_store->chunk_pool || data->nr != data->owned ||
	    data->nr > data->chain_store->nr_chunk_pool)
		return -EIO;
	for (i = 0; i < data->nr; i++) {
		struct io_opaque_extent *extent = io_opaque_chain_at(data, index);

		if (!extent || READ_ONCE(extent->owner) != data ||
		    !io_opaque_backing_in_pool(data->chain_store, extent->backing) ||
		    !extent->length || extent->start != length ||
		    check_add_overflow(length, (u64)extent->length, &length))
			return -EIO;
		last = index;
		index = extent->next;
	}
	return index == IO_OPAQUE_CHAIN_END && last == data->last &&
	       length == data->length ? 0 : -EIO;
}

static inline int io_opaque_chain_check(const struct io_opaque_data *data)
{
	if (!data->extent_indexed)
		return 0;
	if (likely(data->chain_validated) &&
	    !static_branch_unlikely(&io_opaque_stream_debug_key))
		return 0;
	return io_opaque_chain_validate(data);
}

static void io_opaque_data_prepare_extent(struct io_opaque_store *store,
					  struct io_opaque_extent *extent, bool undo, bool gc)
{
	/* sent may have changed since prepare: undo must also fence GC roots. */
	if (gc)
		atomic64_or(IO_OPAQUE_RELEASE_SERIALIZED | IO_OPAQUE_RELEASE_GC,
			    &extent->backing->release_state);
	if (undo)
		io_opaque_release_unprepare(store, extent->backing);
	else
		io_opaque_release_prepare(store, extent->backing);
}

/* Owner tags remain stable while the caller's version reference is held.
 * Scanning them also covers unreachable records in malformed builders/chains.
 */
static void io_opaque_data_prepare(struct io_opaque_store *store,
				   struct io_opaque_data *data, bool undo, bool damaged)
{
	struct io_opaque_extent *extent;
	bool gc = store->maio && data->pooled && data->mapped && READ_ONCE(data->sent);

	if (store->chunk_pool && damaged) {
		struct io_opaque_chunk *pool = store->chunk_pool;
		u32 i, found = 0;

		for (i = 0; i < store->nr_chunk_pool && found < data->owned; i++) {
			extent = &pool[i].extent;
			if (READ_ONCE(extent->owner) != data)
				continue;
			io_opaque_data_prepare_extent(store, extent, undo, gc);
			found++;
		}
		WARN_ON_ONCE(found != data->owned);
		return;
	}
	if (data->extent_indexed) {
		if (!undo && store->maio) {
			u64 bits = IO_OPAQUE_RELEASE_SERIALIZED |
				   (gc ? IO_OPAQUE_RELEASE_GC : 0);

			spin_lock(&store->transient_lock);
			for (extent = io_opaque_data_first(data); extent;
			     extent = io_opaque_data_next(data, extent)) {
				struct io_opaque_backing *backing = extent->backing;

				if ((atomic64_read(&backing->release_state) & bits) != bits)
					atomic64_or(bits, &backing->release_state);
				atomic64_inc(&backing->release_state);
				if (backing->handoff && backing->handoff->active)
					backing->handoff->pending++;
			}
			spin_unlock(&store->transient_lock);
			return;
		}
		for (extent = io_opaque_data_first(data); extent;
		     extent = io_opaque_data_next(data, extent))
			io_opaque_data_prepare_extent(store, extent, undo, gc);
		return;
	}
	list_for_each_entry(extent, &data->extents, list)
		io_opaque_data_prepare_extent(store, extent, undo, gc);
}

static u64 io_opaque_data_destroy_prepared(struct io_opaque_store *store,
					  struct io_opaque_data *data, bool damaged)
{
	u64 charge = data->vec_bytes;

	if (unlikely(data->tx_shards)) {
		kfree(data->tx_shards);
		data->tx_shards = NULL;
	}

	{
		/* Never revisit a recycled slot after following a damaged cycle. */
		if (damaged) {
			if (!io_opaque_recover_owned(store, data, &charge))
				return charge; /* Owner/counter corruption is outside recovery's bound. */
			goto recycle_version;
		}

		/* The vector was charged to the store with the object, and goes back with it. */
		if (data->extent_indexed) {
			struct io_opaque_extent *extent = io_opaque_data_first(data);
			u32 freed = 0;

			while (extent) {
				struct io_opaque_extent *next = io_opaque_data_next(data, extent);

				charge += io_opaque_extent_release(store, extent);
				freed++;
				extent = next;
			}
			if (freed)
				percpu_counter_sub(&store->extents, freed);
		} else {
			struct io_opaque_extent *extent, *next;
			u32 freed = 0;

			list_for_each_entry_safe(extent, next, &data->extents, list) {
				charge += io_opaque_extent_release(store, extent);
				freed++;
			}
			if (freed)
				percpu_counter_sub(&store->extents, freed);
		}
		/* No unpinned table reader can retain the descriptor. */
recycle_version:
		if (WARN_ON_ONCE(data->owned))
			return charge;
		if (data->pooled) {
			unsigned long flags;
			unsigned long index = data - store->versions;

			if (data->return_node.owner) {
				io_opaque_return_remote(&data->return_node);
			} else if (store->version_magazines.cpu) {
				WARN_ON_ONCE(!io_opaque_mag_give(&store->version_magazines, index));
			} else {
				spin_lock_irqsave(&store->version_lock, flags);
				WARN_ON_ONCE(!magazine_give(&store->version_user, index));
				spin_unlock_irqrestore(&store->version_lock, flags);
			}
		}
	}
	return charge;
}

u64 io_opaque_gc_finish_data_charge(struct io_opaque_store *store,
				    struct io_opaque_data *data)
{
	io_opaque_data_prepare(store, data, false, data->gc_damaged);
	return io_opaque_data_destroy_prepared(store, data, data->gc_damaged);
}

void io_opaque_gc_flush_budget(struct io_opaque_store *store, u64 charge)
{
	if (charge)
		io_opaque_uncharge_quiet(store, charge);
	io_opaque_wake_budget_all(store);
}

void io_opaque_gc_finish_data(struct io_opaque_store *store, struct io_opaque_data *data)
{
	u64 charge;

	charge = io_opaque_gc_finish_data_charge(store, data);
	io_opaque_gc_flush_budget(store, charge);
}

static u64 io_opaque_data_release(struct io_opaque_store *store,
				  struct io_opaque_data *data, bool *extents)
{
	bool damaged;

	if (!data)
		return 0;
retry:
	if (refcount_dec_not_one(&data->refs))
		return 0;
	damaged = store->chunk_pool &&
		(data->extent_indexed ? io_opaque_chain_check(data) :
		 !io_opaque_builder_valid(store, data));
	io_opaque_data_prepare(store, data, false, damaged);
	/* Only a successful atomic 1->0 excludes new inc-not-zero pins.
	 * Failure leaves our reference live, covering every root through undo.
	 */
	if (!refcount_dec_if_one(&data->refs)) {
		io_opaque_data_prepare(store, data, true, damaged);
		goto retry;
	}
	smp_acquire__after_ctrl_dep();
	/*
	 * Drop the embedded tx_inline_uarg (and any lazy tx_shards) base
	 * references. If any in-flight TX skb still holds a uarg ref, defer
	 * version destruction until the last skb completes.
	 */
	if (unlikely(data->tx_shards ||
		     !refcount_dec_if_one(&data->tx_inline_uarg.uarg.refcnt))) {
		struct io_opaque_ubuf_pool *pool = READ_ONCE(store->ubuf_pool);
		struct io_opaque_tx_shard *shards = data->tx_shards;

		io_opaque_data_prepare(store, data, true, damaged);
		if (WARN_ON_ONCE(!pool))
			return 0;
		refcount_inc(&store->refs);
		refcount_inc(&pool->refs);
		data->tx_defer_store = store;
		data->tx_defer_pool = pool;
		data->tx_defer_damaged = damaged;
		if (!shards) {
			atomic_set(&data->tx_pending_uargs, 1);
			if (!refcount_dec_and_test(&data->tx_inline_uarg.uarg.refcnt))
				return 0;
		} else {
			u32 i;

			/* 1 inline + IO_OPAQUE_TX_SHARDS + 1 local guard */
			atomic_set(&data->tx_pending_uargs,
				   2 + IO_OPAQUE_TX_SHARDS);
			if (refcount_dec_and_test(&data->tx_inline_uarg.uarg.refcnt))
				atomic_dec(&data->tx_pending_uargs);
			for (i = 0; i < IO_OPAQUE_TX_SHARDS; i++) {
				if (refcount_dec_and_test(&shards[i].uarg.refcnt))
					atomic_dec(&data->tx_pending_uargs);
			}
			if (!atomic_dec_and_test(&data->tx_pending_uargs))
				return 0;
		}
		/* All in-flight skbs completed during handoff; finish synchronously. */
		refcount_dec(&pool->refs);
		refcount_dec(&store->refs);
		io_opaque_data_prepare(store, data, false, damaged);
	}
	/* Enqueue before undoing the announcement would let the worker recycle
	 * metadata under this caller. Undo first; rejected enrollment prepares anew. */
	if (store->maio && data->pooled && data->mapped && READ_ONCE(data->sent)) {
		io_opaque_data_prepare(store, data, true, damaged);
		if (io_opaque_gc_enqueue(store, data, damaged))
			return 0;
		io_opaque_data_prepare(store, data, false, damaged);
	}
	*extents = true;
	return io_opaque_data_destroy_prepared(store, data, damaged);
}

void io_opaque_data_put(struct io_opaque_store *store, struct io_opaque_data *data)
{
	bool extents = false;
	u64 charge;
	charge = io_opaque_data_release(store, data, &extents);
	if (charge)
		io_opaque_uncharge_quiet(store, charge);
	if (extents)
		io_opaque_wake_budget_all(store);
}

/* Source membership is immutable under the transaction's version pin. */
static int io_opaque_handoff_tags(struct io_opaque_req *op, bool remove)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_handoff *handoff = op->handoff;
	struct io_opaque_data *data = op->data;
	struct io_opaque_extent *extent;
	u32 index = 0;

	if (!data)
		return 0;
	if (!store->chunk_pool ||
	    (data->extent_indexed ? io_opaque_chain_validate(data) :
	     !io_opaque_builder_valid(store, data)))
		return -EIO;
	extent = data->extent_indexed ? io_opaque_data_first(data) :
		list_first_entry_or_null(&data->extents, struct io_opaque_extent, list);
	while (extent) {
		struct io_opaque_backing *backing = extent->backing;
		struct io_opaque_handoff *old = NULL;
		bool conflict = false;

		spin_lock(&store->transient_lock);
		if (remove) {
			if (backing->handoff == handoff) {
				handoff->pending -= io_opaque_release_pins(backing);
				backing->handoff = NULL;
				old = handoff;
			}
		} else if (backing->handoff != handoff) {
			old = backing->handoff;
			if (old && old->active) {
				old = NULL;
				conflict = true;
			} else {
				/* Adopt all fast pins atomically before installing the owner tag.
				 * Serialization stays sticky even after the tag is inactive.
				 */
				s64 prev = atomic64_fetch_or(IO_OPAQUE_RELEASE_SERIALIZED,
							     &backing->release_state);

				refcount_inc(&handoff->refs);
				backing->handoff = handoff;
				handoff->pending += prev & IO_OPAQUE_RELEASE_PINS;
			}
		}
		spin_unlock(&store->transient_lock);
		io_opaque_handoff_put(store, old);
		if (conflict)
			return -EBUSY;
		if (data->extent_indexed)
			extent = io_opaque_data_next(data, extent);
		else if (list_is_last(&extent->list, &data->extents))
			extent = NULL;
		else
			extent = list_next_entry(extent, list);
		if (!(++index & 4095))
			cond_resched();
	}
	return 0;
}

int io_opaque_handoff_reserve(struct io_opaque_req *op, u64 charge)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_handoff *handoff;
	int ret;

	if (!op->data || op->handoff || op->reserved || op->transient)
		return -EINVAL;
	handoff = io_opaque_handoff_get(store);
	if (!handoff)
		return -ENOMEM;
	op->handoff = handoff;
	ret = io_opaque_handoff_tags(op, false);
	if (!ret && !io_opaque_charge_transient(store, charge,
			store->config.hard_limit - store->config.reply_reserve))
		ret = -ENOBUFS;
	if (ret) {
		io_opaque_handoff_tags(op, true);
		spin_lock(&store->transient_lock);
		handoff->active = false;
		spin_unlock(&store->transient_lock);
		op->handoff = NULL;
		io_opaque_handoff_put(store, handoff);
		return ret;
	}
	op->reserved = op->transient = charge;
	return 0;
}

void io_opaque_handoff_wait(struct io_opaque_handoff *handoff)
{
	wait_event(handoff->wait, !READ_ONCE(handoff->pending));
}

/* Sleepable: only already-announced releases are waited for, not live pins. */
void io_opaque_handoff_settle(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_handoff *handoff = op->handoff;
	u64 charge = op->reserved;
	bool extents = false;

	charge += io_opaque_data_release(store, op->data, &extents);
	op->data = NULL;
	charge += io_opaque_data_release(store, op->replacement, &extents);
	op->replacement = NULL;
	for (;;) {
		struct io_opaque_data *published;

		spin_lock(&store->transient_lock);
		if (handoff->pending) {
			spin_unlock(&store->transient_lock);
			io_opaque_handoff_wait(handoff);
			continue;
		}
		published = op->published;
		if (published) {
			op->published = NULL;
			if (!refcount_dec_not_one(&published->refs)) {
				spin_unlock(&store->transient_lock);
				charge += io_opaque_data_release(store, published, &extents);
				continue;
			}
		}
		charge += handoff->released;
		handoff->active = false;
		write_seqcount_begin(&store->transient_seq);
		atomic64_sub(charge, &store->bytes);
		atomic64_sub(op->transient, &store->transient);
		write_seqcount_end(&store->transient_seq);
		spin_unlock(&store->transient_lock);
		break;
	}
	if (charge || op->transient)
		io_opaque_memory_mode(store);
	op->handoff = NULL;
	op->reserved = op->transient = 0;
	io_opaque_handoff_put(store, handoff);
	if (charge || extents)
		io_opaque_wake_budget_all(store);
}

/*
 * The vector of a version of @nr extents is its segments, and for a version of more than
 * IO_OPAQUE_SEEK_STRIDE of them the anchors, which start at the next multiple of eight bytes after
 * the segments. Returns its size, with the number of anchors and where they start. An overflow
 * saturates, and the allocation fails.
 */
static size_t io_opaque_vector_layout(u32 nr, u32 *anchors, size_t *at)
{
	size_t bytes = size_add(array_size(nr, sizeof(struct bio_vec)), sizeof(u64) - 1);

	*anchors = nr > IO_OPAQUE_SEEK_STRIDE ? DIV_ROUND_UP(nr, IO_OPAQUE_SEEK_STRIDE) : 0;
	*at = bytes & ~(sizeof(u64) - 1);
	return size_add(*at, array_size(*anchors, sizeof(u64)));
}

/*
 * What the store is charged for a vector of @size bytes: the allocation it comes to, a size
 * class of kmalloc() or the pages of a larger one (kvmalloc() takes a vmalloc area of whole pages
 * if kmalloc() has none, which is less), as the records are charged.
 */
static u64 io_opaque_vector_charge(size_t size)
{
	return size > KMALLOC_MAX_SIZE ? PAGE_ALIGN(size) : kmalloc_size_roundup(size);
}

/* What the store is charged for the vector of a version of @nr extents. */
u64 io_opaque_vector_bytes(u32 nr)
{
	u32 anchors;
	size_t at;

	return io_opaque_vector_charge(io_opaque_vector_layout(nr, &anchors, &at));
}

/*
 * Build the version's segments, and for a version of more than
 * IO_OPAQUE_SEEK_STRIDE of them the anchors that find one without walking
 * from the first, in one allocation. Both are made once, when the version is,
 * and never change. The anchors follow the segments at the next multiple of
 * eight bytes: a segment is 16 bytes, but only 12 on 32 bits, where an odd
 * number of them would leave the anchors four-byte aligned.
 *
 * The allocation is memory of the store, as the records it is made from are: it is charged
 * once, for the whole version, at the size of the allocation (io_opaque_vector_charge()), and
 * io_opaque_data_put() gives it back with the version. The charge is against the hard limit and
 * not the capture limit, because the version holds its pages already and it is capture that the
 * limit is there to stop. Returns -ENOBUFS if it does not fit. The version of a take is charged
 * with @force, without the limit: publishing what capture holds must not fail for lack of room
 * (io_opaque_charge_force()). A compaction has charged the store for its vector in the
 * reservation for the copy, and passes what is left of that as @reserved: the vector comes out
 * of it while it lasts.
 */
/* The kind of reference a backing holds, or the kind that settles it if it is pending. */
static enum io_opaque_ref io_opaque_backing_kind(const struct io_opaque_backing *backing)
{
	return backing->ref == IO_OPAQUE_REF_PENDING ? backing->want : backing->ref;
}

/*
 * Build the pre-coalesced TX fragment table and initialize the embedded
 * reusable tx_uarg once at version publish. Physically contiguous order-0 pages
 * within the same 2 MiB PMD block (e.g. MAIO contiguous runs) are coalesced into
 * a single multipage bio_vec while keeping total expanded order-0 pages <=
 * MAX_SKB_FRAGS so __skb_zcopy_downgrade_managed() can always expand in place.
 */
static void io_opaque_data_build_tx_cache(struct io_opaque_store *store,
					  struct io_opaque_data *data)
{
	struct io_opaque_extent *extent;
	u32 nr = 0, order0_pages = 0;

	data->tx_inline_uarg.uarg.type = UBUF_TYPE_IO_OPAQUE_DATA;
	data->tx_inline_uarg.uarg.flags = SKBFL_ZEROCOPY_ENABLE | SKBFL_DONT_ORPHAN |
					  SKBFL_DONT_ORPHAN_RX |
					  READ_ONCE(store->send_ubuf_flags);
	data->tx_inline_uarg.data = data;
	data->tx_nr_frags = 0;
	data->tx_order0_pages = 0;
	data->tx_cache_built = true;

	if (!data->extent_indexed || !data->nr)
		return;

	for (extent = io_opaque_data_first(data); extent;
	     extent = io_opaque_data_next(data, extent)) {
		struct page *page = extent->backing->page;
		u32 off = extent->offset;
		u32 len = extent->length;
		bool compound = PageCompound(page);
		bool merged = false;

		if (nr) {
			struct bio_vec *prev = &data->tx_frags[nr - 1];
			struct page *ppage = prev->bv_page;
			u32 pend = prev->bv_offset + prev->bv_len;

			if (ppage == page && pend == off) {
				prev->bv_len += len;
				merged = true;
			} else if (!compound && !PageCompound(ppage) &&
				   !off && !(pend & (PAGE_SIZE - 1)) &&
				   order0_pages + 1 <= MAX_SKB_FRAGS) {
				u32 ppages = pend >> PAGE_SHIFT;

				if (page == ppage + ppages &&
				    page_to_pfn(page) == page_to_pfn(ppage) + ppages &&
				    (page_to_pfn(ppage) >> 9) == (page_to_pfn(page) >> 9)) {
					prev->bv_len += len;
					order0_pages++;
					merged = true;
				}
			}
		}
		if (!merged) {
			if (nr >= ARRAY_SIZE(data->tx_frags)) {
				data->tx_nr_frags = 0;
				data->tx_order0_pages = 0;
				return;
			}
			bvec_set_page(&data->tx_frags[nr++], page, len, off);
			if (!compound)
				order0_pages++;
		}
	}
	data->tx_nr_frags = nr;
	data->tx_order0_pages = order0_pages;
}

int io_opaque_vector(struct io_opaque_store *store, struct io_opaque_data *data, bool force,
		     u64 *reserved)
{
	struct io_opaque_extent *extent;
	struct io_opaque_backing *previous = NULL;
	bool mapped = true, maio_pooled = true, pp_pooled = true;
	u32 nr = 0;

	if (store->chunk_pool) {
		if (data->extent_indexed) {
			u64 charge = 0, length = 0;
			u32 index = data->first, last = IO_OPAQUE_CHAIN_END, i;

			if (!data->chain_store || !data->chain_store->chunk_pool ||
			    data->nr != data->owned ||
			    data->nr > data->chain_store->nr_chunk_pool)
				return -EIO;
			for (i = 0; i < data->nr; i++) {
				enum io_opaque_ref kind;

				extent = io_opaque_chain_at(data, index);
				if (!extent || READ_ONCE(extent->owner) != data ||
				    !io_opaque_backing_in_pool(data->chain_store,
							       extent->backing) ||
				    !extent->length || extent->start != length ||
				    check_add_overflow(length, (u64)extent->length, &length))
					return -EIO;
				if (extent->backing != previous &&
				    check_add_overflow(charge, extent->backing->charge, &charge))
					return -EIO;
				previous = extent->backing;
				kind = io_opaque_backing_kind(extent->backing);
				mapped &= extent->backing->area;
				maio_pooled &= kind == IO_OPAQUE_REF_MAIO;
				pp_pooled &= kind == IO_OPAQUE_REF_PP;
				last = index;
				index = extent->next;
			}
			if (index != IO_OPAQUE_CHAIN_END || last != data->last ||
			    length != data->length)
				return -EIO;
			data->charge = charge;
			data->mapped = data->nr && mapped;
			data->maio_pooled = data->nr && maio_pooled;
			data->pp_pooled = data->nr && pp_pooled;
			data->chain_validated = true;
			return 0;
		}
		struct io_opaque_extent *next, *prev = NULL;
		struct io_opaque_chunk *pool = store->chunk_pool;
		struct list_head *node = data->extents.next, *prior = &data->extents;
		unsigned long base = (unsigned long)pool;
		size_t bytes = array_size(store->nr_chunk_pool, sizeof(*pool));
		u64 charge = 0, length = 0;

		/* Validate the whole builder before changing a link or a charge. */
		while (node != &data->extents) {
			unsigned long addr = (unsigned long)node;
			unsigned long off;
			enum io_opaque_ref kind;

			if (nr >= store->nr_chunk_pool ||
			    addr < base + offsetof(struct io_opaque_chunk, extent.list))
				return -EIO;
			off = addr - base - offsetof(struct io_opaque_chunk, extent.list);
			if (off >= bytes || off % sizeof(*pool))
				return -EIO;
			extent = &pool[off / sizeof(*pool)].extent;
			if (READ_ONCE(extent->owner) != data || node->prev != prior ||
			    !io_opaque_backing_in_pool(store, extent->backing) || !extent->length ||
			    extent->start != length ||
			    check_add_overflow(length, (u64)extent->length, &length))
				return -EIO;
			if (extent->backing != previous &&
			    check_add_overflow(charge, extent->backing->charge, &charge))
				return -EIO;
			previous = extent->backing;
			kind = io_opaque_backing_kind(extent->backing);
			mapped &= extent->backing->area;
			maio_pooled &= kind == IO_OPAQUE_REF_MAIO;
			pp_pooled &= kind == IO_OPAQUE_REF_PP;
			nr++;
			prior = node;
			node = node->next;
		}
		if (data->extents.prev != prior || nr != data->owned || length != data->length)
			return -EIO;
		data->charge = charge;
		data->first = data->last = IO_OPAQUE_CHAIN_END;
		data->chain_store = store;
		list_for_each_entry_safe(extent, next, &data->extents, list) {
			u32 index = ((unsigned long)extent - base -
				     offsetof(struct io_opaque_chunk, extent)) / sizeof(*pool);

			list_del_init(&extent->list);
			extent->next = IO_OPAQUE_CHAIN_END;
			if (prev)
				prev->next = index;
			else
				data->first = index;
			data->last = index;
			prev = extent;
		}
		data->extent_indexed = true;
		data->chain_validated = true;
		data->nr = nr;
		data->mapped = nr && mapped;
		data->maio_pooled = nr && maio_pooled;
		data->pp_pooled = nr && pp_pooled;
		return 0;
	}
	data->charge = 0;
	list_for_each_entry(extent, &data->extents, list) {
		nr++;
		if (extent->backing != previous)
			data->charge += extent->backing->charge;
		previous = extent->backing;
		mapped &= extent->backing->area;
	}
	return -ENOMEM; /* Published stores always have fixed chunks. */
}

/* Handle encoding is internal; zero is never a published handle. */
u64 io_opaque_handle(u32 index, u64 generation)
{
	return generation << IO_OPAQUE_INDEX_BITS | index;
}

#define IO_OPAQUE_SEG_MADE()		((void)0)
#define IO_OPAQUE_SEG_GONE()		((void)0)
#define IO_OPAQUE_GROW_BEFORE(store)	((void)(store))
#define IO_OPAQUE_GROW_BETWEEN(store)	((void)(store))

/*
 * What a segment is allocated with. A table is as large as the memory it is given, so a segment can
 * be most of a memory cgroup, and growing it where the cgroup is at its limit must fail (the
 * caller's -ENOMEM) and not call the OOM killer, which charging a cgroup does for an allocation
 * that is not allowed to fail (try_charge_memcg()): the task it would kill is likely the one that
 * owns the store. __GFP_RETRY_MAYFAIL is that. It also asks kvmalloc() for the physically
 * contiguous block before it falls back to vmalloc, which a table that every send reads is the
 * better for (it is in the direct map, and not in a mapping of its own).
 */
#define IO_OPAQUE_SEG_GFP	IO_OPAQUE_SETUP_GFP

/* The bytes of segment @seg of a table whose slots are @size bytes: header, slots, bitmap. */
static size_t io_opaque_seg_bytes(unsigned int seg, size_t size)
{
	u32 nr = io_opaque_seg_slots(seg);

	return size_add(size_add(sizeof(struct io_opaque_seg), array_size(nr, size)),
			array_size(BITS_TO_LONGS(nr), sizeof(long)));
}

/*
 * Zeroed memory for a segment that kvmalloc() refuses, which is one of more than INT_MAX bytes.
 * Mapped by huge pages where it can be, as kvmalloc() maps its own: vmalloc() does not unless it
 * is asked, and a lookup is a random access into the segment, which would miss the TLB on most of
 * them with 4 KiB pages. A seam, so that a test can stand in for it: the segments that need it
 * are gigabytes.
 */
static void *io_opaque_seg_vmalloc(size_t bytes, gfp_t gfp)
{
	return vmalloc_huge(bytes,
		IO_OPAQUE_SETUP_GFP_AT(IO_OPAQUE_SETUP_SEGMENT, IO_OPAQUE_SETUP_GFP) | __GFP_ZERO);
}

/*
 * Segment @seg of a table whose slots are @size bytes: zeroed, with every slot free and the bitmap
 * of the taken ones after the slots. The caller makes the slots what they are for. Memory is the
 * only bound of a table, and a segment can be most of it, so it is allocated like a large array
 * and a failure is the caller's -ENOMEM.
 */
static struct io_opaque_seg *io_opaque_seg_alloc(unsigned int seg, size_t size)
{
	u32 nr = io_opaque_seg_slots(seg);
	size_t slots = array_size(nr, size);
	size_t bytes = io_opaque_seg_bytes(seg, size);
	struct io_opaque_seg *new;
	/*
	 * kvmalloc() refuses more than INT_MAX bytes: the segments of the objects from the 17th and
	 * of the streams from the 18th.
	 */
	if (bytes > INT_MAX)
		new = io_opaque_seg_vmalloc(bytes, IO_OPAQUE_SETUP_GFP);
	else
		new = kvzalloc(bytes,
			       IO_OPAQUE_SETUP_GFP_AT(IO_OPAQUE_SETUP_SEGMENT,
						      IO_OPAQUE_SETUP_GFP));
	if (!new)
		return NULL;
	new->free = nr;
	new->used = (void *)new + sizeof(*new) + slots;
	IO_OPAQUE_SEG_MADE();
	return new;
}

static void io_opaque_seg_free(struct io_opaque_seg *seg)
{
	if (seg) {
		io_opaque_setup_free(seg);
		IO_OPAQUE_SEG_GONE();
	}
}

/*
 * Segment @seg of the table of objects: every slot knows where it is, and is on no list. Not made
 * with a lock held, so the slots of a large segment are done in turns.
 */
static struct io_opaque_seg *io_opaque_object_seg(unsigned int seg)
{
	struct io_opaque_seg *new = io_opaque_seg_alloc(seg, sizeof(*new->object));
	u32 first = io_opaque_seg_first(seg), nr = io_opaque_seg_slots(seg), i;

	if (!new)
		return NULL;
	for (i = 0; i < nr; i++) {
		new->object[i].index = first + i;
		INIT_LIST_HEAD(&new->object[i].candidate);
		if (!(i % SZ_4K))
			cond_resched();
	}
	return new;
}

/* Segment @seg of the table of streams. */
static struct io_opaque_seg *io_opaque_stream_seg(unsigned int seg)
{
	return io_opaque_seg_alloc(seg, sizeof(struct io_opaque_stream_slot));
}

/*
 * The first segment of each table, and the lock of their growth, for a store that nothing else
 * can see yet.
 */
static int io_opaque_tables_init(struct io_opaque_store *store)
{
	struct io_opaque_seg *objects = io_opaque_object_seg(0);
	struct io_opaque_seg *streams = io_opaque_stream_seg(0);

	if (!objects || !streams) {
		io_opaque_seg_free(objects);
		io_opaque_seg_free(streams);
		return -ENOMEM;
	}
	RCU_INIT_POINTER(store->objects[0], objects);
	RCU_INIT_POINTER(store->streams[0], streams);
	mutex_init(&store->grow);
	return 0;
}

/* Allocate all slot segments before publishing the store; mark padding unavailable. */
static int io_opaque_tables_init_fixed(struct io_opaque_store *store, u32 objects, u32 streams)
{
	struct io_opaque_seg __rcu **tables[] = { store->objects, store->streams };
	struct io_opaque_seg *(*make[])(unsigned int) = {
		io_opaque_object_seg, io_opaque_stream_seg,
	};
	u32 caps[] = { objects, streams };
	unsigned int t, s;
	int ret;

	ret = io_opaque_tables_init(store);
	if (ret)
		return ret;
	for (t = 0; t < ARRAY_SIZE(tables); t++) {
		for (s = 0; s < IO_OPAQUE_SEGS; s++) {
			u32 first = io_opaque_seg_first(s), nr, valid;
			struct io_opaque_seg *seg;

			if (first >= caps[t])
				break;
			nr = io_opaque_seg_slots(s);
			if (s) {
				seg = make[t](s);
				if (!seg)
					return -ENOMEM;
				RCU_INIT_POINTER(tables[t][s], seg);
			} else {
				seg = rcu_dereference_raw(tables[t][s]);
			}
			valid = min(nr, caps[t] - first);
			if (valid < nr) {
				bitmap_set(seg->used, valid, nr - valid);
				seg->free = valid;
			}
		}
	}
	store->fixed_tables = true;
	return 0;
}

/* Every segment of both tables, for a store that nothing looks at any more. */
static void io_opaque_tables_free(struct io_opaque_store *store)
{
	unsigned int s;

	for (s = 0; s < IO_OPAQUE_SEGS; s++) {
		io_opaque_seg_free(rcu_dereference_protected(store->objects[s], true));
		RCU_INIT_POINTER(store->objects[s], NULL);
		io_opaque_seg_free(rcu_dereference_protected(store->streams[s], true));
		RCU_INIT_POINTER(store->streams[s], NULL);
	}
}

/*
 * Find a slot of a table that is not taken, from the cursor on and then from the start, with
 * tables held. Returns whether there is one, and its index, and moves the cursor after it, so that
 * a slot that is freed is taken again when the cursor comes round to it, and not at once. A segment
 * with no free slot is passed without looking at its slots. The slot is not taken: the caller
 * decides that with io_opaque_use_slot(), because it may find that the slot cannot be used.
 */
static bool io_opaque_find_slot(struct io_opaque_store *store,
					  struct io_opaque_seg __rcu **segs, u32 *cursor,
					  u32 *index)
{
	u32 off, nr, bit;
	unsigned int from = io_opaque_seg_split(*cursor, &off), s;
	struct io_opaque_seg *seg;

	lockdep_assert_held(&store->tables);
	/* From the cursor to the end of the segments there are... */
	for (s = from; s < IO_OPAQUE_SEGS; s++) {
		seg = rcu_dereference_protected(segs[s], lockdep_is_held(&store->tables));
		if (!seg)
			break;
		nr = io_opaque_seg_slots(s);
		if (!seg->free)
			continue;
		bit = find_next_zero_bit(seg->used, nr, s == from ? off : 0);
		if (bit < nr)
			goto found;
	}
	/* ...and from the start to the cursor. */
	for (s = 0; s <= from; s++) {
		seg = rcu_dereference_protected(segs[s], lockdep_is_held(&store->tables));
		if (!seg)
			break;
		nr = s == from ? off : io_opaque_seg_slots(s);
		if (!seg->free)
			continue;
		bit = find_first_zero_bit(seg->used, nr);
		if (bit < nr)
			goto found;
	}
	return false;
found:
	*index = io_opaque_seg_first(s) + bit;
	*cursor = *index + 1;
	return true;
}

/* Count the slot at @index of a table as taken, with tables held. */
static void io_opaque_use_slot(struct io_opaque_seg __rcu **segs, u32 index)
{
	struct io_opaque_seg *seg;
	u32 off;

	seg = rcu_dereference_raw(segs[io_opaque_seg_split(index, &off)]);
	if (!__test_and_set_bit(off, seg->used))
		seg->free--;
}

/*
 * Give the slot at @index of a table back, with tables held, unless it was on its last
 * generation: it is retired then, and stays taken.
 */
static void io_opaque_release_slot(struct io_opaque_seg __rcu **segs, u32 index,
					     u64 generation)
{
	struct io_opaque_seg *seg;
	u32 off;

	if (generation == IO_OPAQUE_GENERATION_MAX)
		return;
	seg = rcu_dereference_raw(segs[io_opaque_seg_split(index, &off)]);
	if (__test_and_clear_bit(off, seg->used))
		seg->free++;
}

struct io_opaque_slot *io_opaque_lookup(struct io_opaque_store *store,
					u64 handle)
{
	return io_opaque_lookup_inline(store, handle);
}

/* Drop handle visibility, transferring the table reference to the caller. */
static struct io_opaque_data *io_opaque_detach(struct io_opaque_store *store,
							 struct io_opaque_slot *slot)
{
	struct io_opaque_data *data;

	lockdep_assert_held(&store->tables);
	if (!slot)
		return NULL;
	data = io_opaque_slot_data(store, slot);
	if (!data)
		return NULL;
	slot->data = NULL;
	store->nr_objects--;
	io_opaque_release_slot(store->objects, slot->index, slot->generation);
	slot->compacting = false;
	list_del_init(&slot->candidate);
	return data;
}

/*
 * Test-only legacy table growth. Registered stores do not call this.
 * Add the next segment to a table that has no free slot. Called with no lock held, because making
 * a segment sleeps, and takes as long as the segment is large, and nothing may wait for that: a
 * send takes tables. One request makes a segment at a time, for the store, under its own lock
 * (grow): rings that share a store do not share a ring lock, and without it each that found the
 * table full would make the same segment. The one that comes second finds, once it has the lock,
 * that the segment it saw missing is there, makes nothing and says there is room to look in.
 * The store may stop meanwhile: the stop walks the segments that exist once it has set dead, so
 * none is added after, and the request is told (-ESHUTDOWN). No lookup waits for the segment: it
 * is published with one pointer, and the slots of the others do not move. Returns 0 when there is
 * room to look again, or why there is none; a table that has all the segments there are, or no
 * memory for the next, is -ENOMEM.
 */

static int io_opaque_slot_cache_init(struct io_opaque_store *store)
{
	int cpu;

	store->slot_cache = alloc_percpu_gfp(struct io_opaque_slot_cache,
					     IO_OPAQUE_SETUP_GFP_AT(IO_OPAQUE_SETUP_PERCPU,
								    IO_OPAQUE_SETUP_GFP) |
					     __GFP_ZERO);
	if (!store->slot_cache)
		return -ENOMEM;
	for_each_possible_cpu(cpu)
		spin_lock_init(&per_cpu_ptr(store->slot_cache, cpu)->lock);
	return 0;
}

static void io_opaque_slot_cache_drain_all(struct io_opaque_store *store)
{
	int cpu;

	if (!store->slot_cache)
		return;
	for_each_possible_cpu(cpu) {
		struct io_opaque_slot_cache *cache = per_cpu_ptr(store->slot_cache, cpu);
		u32 i;

		spin_lock(&cache->lock);
		if (cache->count || cache->nr_objects_delta) {
			spin_lock(&store->tables);
			store->nr_objects += cache->nr_objects_delta;
			cache->nr_objects_delta = 0;
			for (i = 0; i < cache->count; i++) {
				u32 idx = cache->slots[i];
				struct io_opaque_slot *slot = io_opaque_slot_at(store, idx);

				if (slot)
					io_opaque_release_slot(store->objects, idx,
							       slot->generation);
			}
			cache->count = 0;
			spin_unlock(&store->tables);
		}
		spin_unlock(&cache->lock);
	}
}

static void io_opaque_slot_cache_push_batch(struct io_opaque_store *store,
					    const u32 *batch, u32 nr)
{
	struct io_opaque_slot_cache *cache;
	u32 fit, rem, i;

	cache = get_cpu_ptr(store->slot_cache);
	if (!atomic_read(&store->ever_shared)) {
		fit = min_t(u32, nr, IO_OPAQUE_SLOT_CACHE_MAX - cache->count);
		if (fit) {
			memcpy(&cache->slots[cache->count], batch, fit * sizeof(batch[0]));
			cache->count += fit;
		}
		put_cpu_ptr(store->slot_cache);
	} else {
		spin_lock(&cache->lock);
		fit = min_t(u32, nr, IO_OPAQUE_SLOT_CACHE_MAX - cache->count);
		if (fit) {
			memcpy(&cache->slots[cache->count], batch, fit * sizeof(batch[0]));
			cache->count += fit;
		}
		spin_unlock(&cache->lock);
		put_cpu_ptr(store->slot_cache);
	}
	rem = nr - fit;
	if (unlikely(rem)) {
		spin_lock(&store->tables);
		for (i = fit; i < nr; i++) {
			struct io_opaque_slot *slot = io_opaque_slot_at(store, batch[i]);

			if (slot)
				io_opaque_release_slot(store->objects, batch[i],
						       slot->generation);
		}
		spin_unlock(&store->tables);
	}
}

static void io_opaque_slot_cache_put(struct io_opaque_store *store,
				     u32 index, bool dec_delta)
{
	struct io_opaque_slot_cache *cache;
	u32 spill[IO_OPAQUE_SLOT_CACHE_BATCH];
	u32 nr_spill = 0;
	s32 delta = 0;

	cache = get_cpu_ptr(store->slot_cache);
	if (!atomic_read(&store->ever_shared)) {
		if (dec_delta)
			cache->nr_objects_delta--;
		if (likely(cache->count < IO_OPAQUE_SLOT_CACHE_MAX)) {
			cache->slots[cache->count++] = index;
			put_cpu_ptr(store->slot_cache);
			return;
		}
		nr_spill = IO_OPAQUE_SLOT_CACHE_BATCH;
		cache->count -= nr_spill;
		memcpy(spill, &cache->slots[cache->count], nr_spill * sizeof(spill[0]));
		cache->slots[cache->count++] = index;
		delta = cache->nr_objects_delta;
		cache->nr_objects_delta = 0;
		put_cpu_ptr(store->slot_cache);
	} else {
		spin_lock(&cache->lock);
		if (likely(cache->count < IO_OPAQUE_SLOT_CACHE_MAX)) {
			cache->slots[cache->count++] = index;
			spin_unlock(&cache->lock);
			put_cpu_ptr(store->slot_cache);
			return;
		}
		nr_spill = IO_OPAQUE_SLOT_CACHE_BATCH;
		cache->count -= nr_spill;
		memcpy(spill, &cache->slots[cache->count], nr_spill * sizeof(spill[0]));
		cache->slots[cache->count++] = index;
		spin_unlock(&cache->lock);
		put_cpu_ptr(store->slot_cache);
	}

	if (nr_spill || delta) {
		u32 i;

		spin_lock(&store->tables);
		store->nr_objects += delta;
		for (i = 0; i < nr_spill; i++) {
			struct io_opaque_slot *slot = io_opaque_slot_at(store, spill[i]);

			if (slot)
				io_opaque_release_slot(store->objects, spill[i],
						       slot->generation);
		}
		spin_unlock(&store->tables);
	}
}

static int io_opaque_free_handle(struct io_opaque_store *store, u64 handle)
{
	struct io_opaque_data *data = NULL;
	struct io_opaque_slot *slot;

	if (likely(store->slot_cache &&
		   !atomic_read(&store->ever_shared) &&
		   !atomic_read(&store->bg_writers) &&
		   !(READ_ONCE(store->policy.flags) & IORING_OPAQUE_POLICY_F_AUTO_COMPACT))) {
		if (unlikely(!handle))
			return -ESTALE;
		slot = io_opaque_slot_at(store, io_opaque_index(handle));
		if (unlikely(!slot ||
			     READ_ONCE(slot->generation) != handle >> IO_OPAQUE_INDEX_BITS))
			return -ESTALE;
		data = READ_ONCE(slot->data);
		if (unlikely(!data))
			return -ESTALE;
		if (likely(!slot->compacting && list_empty(&slot->candidate) &&
			   slot->generation < IO_OPAQUE_GENERATION_MAX)) {
			WRITE_ONCE(slot->data, NULL);
			io_opaque_slot_cache_put(store, slot->index, true);
			io_opaque_data_put(store, data);
			return 0;
		}
	}

	if (store->slot_cache) {
		u32 cached_idx = U32_MAX;

		spin_lock(&store->tables);
		slot = io_opaque_lookup_inline(store, handle);
		if (slot) {
			data = io_opaque_slot_data(store, slot);
			if (data) {
				WRITE_ONCE(slot->data, NULL);
				store->nr_objects--;
				slot->compacting = false;
				list_del_init(&slot->candidate);
				if (slot->generation < IO_OPAQUE_GENERATION_MAX)
					cached_idx = slot->index;
			}
		}
		spin_unlock(&store->tables);
		if (!data)
			return -ESTALE;
		if (cached_idx != U32_MAX)
			io_opaque_slot_cache_put(store, cached_idx, false);
		io_opaque_data_put(store, data);
		return 0;
	}

	spin_lock(&store->tables);
	data = io_opaque_detach(store, io_opaque_lookup_inline(store, handle));
	spin_unlock(&store->tables);
	if (!data)
		return -ESTALE;
	io_opaque_data_put(store, data);
	return 0;
}

static int io_opaque_slot_pop_cached(struct io_opaque_store *store, u32 *out_index)
{
	struct io_opaque_slot_cache *cache;
	struct io_opaque_slot *slot;
	u32 index;
	bool got = false;

	cache = get_cpu_ptr(store->slot_cache);
	if (!atomic_read(&store->ever_shared)) {
		if (likely(cache->count)) {
			index = cache->slots[--cache->count];
			got = true;
		}
	} else {
		spin_lock(&cache->lock);
		if (likely(cache->count)) {
			index = cache->slots[--cache->count];
			got = true;
		}
		spin_unlock(&cache->lock);
	}
	put_cpu_ptr(store->slot_cache);

	if (unlikely(!got)) {
		u32 batch[IO_OPAQUE_SLOT_CACHE_BATCH];
		u32 nr = 0;
		bool drained = false;

		for (;;) {
			spin_lock(&store->tables);
			if (unlikely(store->dead)) {
				spin_unlock(&store->tables);
				return -ESHUTDOWN;
			}
			while (nr < IO_OPAQUE_SLOT_CACHE_BATCH) {
				u32 idx;

				if (!io_opaque_find_slot(store, store->objects,
							 &store->object_cursor, &idx))
					break;
				slot = io_opaque_slot_at(store, idx);
				io_opaque_use_slot(store->objects, idx);
				if (slot->generation != IO_OPAQUE_GENERATION_MAX)
					batch[nr++] = idx;
			}
			spin_unlock(&store->tables);
			if (nr)
				break;
			if (drained)
				return -ENOMEM;
			io_opaque_slot_cache_drain_all(store);
			drained = true;
		}
		index = batch[--nr];
		if (nr)
			io_opaque_slot_cache_push_batch(store, batch, nr);
	}
	*out_index = index;
	return 0;
}

/* Reserve a slot for a new handle, or fail immediately when the fixed table is full. */
int io_opaque_slot_reserve(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_slot *slot;
	u32 index;
	int ret;

	if (likely(store->slot_cache && !READ_ONCE(store->dead))) {
		ret = io_opaque_slot_pop_cached(store, &index);
		if (unlikely(ret))
			return ret;

		slot = io_opaque_slot_at(store, index);
		slot->reserved = true;
		WRITE_ONCE(slot->generation, slot->generation + 1);
		if (op->data)
			op->data->forward_only =
				io_opaque_memory_mode(store) == IORING_OPAQUE_MEMORY_LOWMEM;
		op->slot = index;
		op->handle = io_opaque_handle(index, slot->generation);
		op->slot_reserved = true;
		return 0;
	}

	spin_lock(&store->tables);
	for (;;) {
		if (store->dead) {
			spin_unlock(&store->tables);
			return -ESHUTDOWN;
		}
		if (!io_opaque_find_slot(store, store->objects, &store->object_cursor, &index)) {
			spin_unlock(&store->tables);
			return -ENOMEM;
		}
		slot = io_opaque_slot_at(store, index);
		io_opaque_use_slot(store->objects, index);
		if (slot->generation != IO_OPAQUE_GENERATION_MAX)
			break;
	}
	slot->reserved = true;
	WRITE_ONCE(slot->generation, slot->generation + 1);
	if (op->data)
		op->data->forward_only =
			io_opaque_memory_mode(store) == IORING_OPAQUE_MEMORY_LOWMEM;
	op->slot = index;
	op->handle = io_opaque_handle(index, slot->generation);
	op->slot_reserved = true;
	spin_unlock(&store->tables);
	return 0;
}

static struct io_opaque_extent *io_opaque_stream_at(struct io_opaque_stream *stream, u32 index)
{
	struct io_opaque_chunk *pool = stream->store->chunk_pool;

	if (!pool || index >= stream->store->nr_chunk_pool)
		return NULL;
	return &pool[index].extent;
}

static struct io_opaque_extent *io_opaque_stream_first(struct io_opaque_stream *stream)
{
	if (stream->store && stream->store->chunk_pool)
		return stream->owned ? io_opaque_stream_at(stream, stream->first) : NULL;
	return list_first_entry_or_null(&stream->extents, struct io_opaque_extent, list);
}

static struct io_opaque_extent *io_opaque_stream_next(struct io_opaque_stream *stream,
						      struct io_opaque_extent *extent)
{
	if (stream->store && stream->store->chunk_pool)
		return io_opaque_stream_at(stream, extent->next);
	return list_is_last(&extent->list, &stream->extents) ? NULL :
		list_next_entry(extent, list);
}

static struct io_opaque_extent *io_opaque_stream_last(struct io_opaque_stream *stream)
{
	if (stream->store && stream->store->chunk_pool)
		return stream->owned ? io_opaque_stream_at(stream, stream->last) : NULL;
	return list_last_entry_or_null(&stream->extents, struct io_opaque_extent, list);
}

static u32 io_opaque_stream_index(struct io_opaque_stream *stream,
				  struct io_opaque_extent *extent)
{
	struct io_opaque_chunk *pool = stream->store->chunk_pool;

	return container_of(extent, struct io_opaque_chunk, extent) - pool;
}

static void io_opaque_stream_visit(struct io_opaque_stream *stream)
{
}

static bool io_opaque_stream_corrupt(struct io_opaque_stream *stream)
{
	stream->corrupt = true;
	return false;
}

static bool io_opaque_stream_valid(struct io_opaque_stream *stream)
{
	u32 i, index, previous = IO_OPAQUE_CHAIN_END;
	u64 end = 0;

	if (stream->corrupt)
		return false;
	if (!stream->store || !stream->store->chunk_pool)
		return true;
	if (stream->owned > stream->store->nr_chunk_pool)
		return io_opaque_stream_corrupt(stream);
	index = stream->owned ? stream->first : IO_OPAQUE_CHAIN_END;
	for (i = 0; i < stream->owned; i++) {
		struct io_opaque_extent *extent = io_opaque_stream_at(stream, index);

		io_opaque_stream_visit(stream);
		if (!extent || READ_ONCE(extent->stream_owner) != stream ||
		    READ_ONCE(extent->owner) || extent->prev != previous || !extent->length ||
		    !io_opaque_backing_in_pool(stream->store, extent->backing) ||
		    (i && extent->start < end) ||
		    check_add_overflow(extent->start, (u64)extent->length, &end))
			return io_opaque_stream_corrupt(stream);
		previous = index;
		index = extent->next;
	}
	return (index == IO_OPAQUE_CHAIN_END && (!stream->owned || previous == stream->last)) ||
		io_opaque_stream_corrupt(stream);
}

/* Outside-chain pointers need an exact membership proof before dereferencing. */
static bool io_opaque_stream_pointer(struct io_opaque_stream *stream,
				     struct io_opaque_extent *extent, u32 *index)
{
	struct io_opaque_chunk *pool = stream->store->chunk_pool;
	unsigned long off = (unsigned long)extent - (unsigned long)&pool[0].extent;

	/* Pointer subtraction would let the compiler assume exact divisibility. */
	if (off >= array_size(stream->store->nr_chunk_pool, sizeof(*pool)) ||
	    off % sizeof(*pool))
		return false;
	*index = off / sizeof(*pool);
	return true;
}

/* @extent was reached through the bounds-checked index, not an arbitrary pointer. */
static bool io_opaque_stream_record(struct io_opaque_stream *stream, u32 index,
				    struct io_opaque_extent *extent, u64 *end)
{
	return index < stream->store->nr_chunk_pool && extent &&
		READ_ONCE(extent->stream_owner) == stream && !READ_ONCE(extent->owner) &&
		extent->length && io_opaque_backing_in_pool(stream->store, extent->backing) &&
		!check_add_overflow(extent->start, (u64)extent->length, end);
}

/* Mutation guards check neighbours' links; their backing is not used here. */
static bool io_opaque_stream_links(struct io_opaque_stream *stream,
				   struct io_opaque_extent *extent, u32 index, u64 end)
{
	struct io_opaque_extent *prev, *next;
	u64 previous_end;

	if (stream->corrupt || !stream->owned)
		return io_opaque_stream_corrupt(stream);
	if ((stream->first == index && extent->prev != IO_OPAQUE_CHAIN_END) ||
	    (stream->last == index && extent->next != IO_OPAQUE_CHAIN_END) ||
	    (stream->owned == 1 && stream->first != stream->last) ||
	    (stream->owned > 1 && stream->first == stream->last))
		return io_opaque_stream_corrupt(stream);
	if (extent->prev == IO_OPAQUE_CHAIN_END) {
		if (stream->first != index)
			return io_opaque_stream_corrupt(stream);
	} else {
		prev = io_opaque_stream_at(stream, extent->prev);
		if (!prev || prev == extent || READ_ONCE(prev->stream_owner) != stream ||
		    READ_ONCE(prev->owner) || prev->next != index ||
		    check_add_overflow(prev->start, (u64)prev->length, &previous_end) ||
		    previous_end > extent->start)
			return io_opaque_stream_corrupt(stream);
	}
	if (extent->next == IO_OPAQUE_CHAIN_END)
		return stream->last == index || io_opaque_stream_corrupt(stream);
	next = io_opaque_stream_at(stream, extent->next);
	return (next && next != extent && READ_ONCE(next->stream_owner) == stream &&
		!READ_ONCE(next->owner) && next->prev == index && end <= next->start) ||
		io_opaque_stream_corrupt(stream);
}

static bool io_opaque_stream_extent_at_valid(struct io_opaque_stream *stream,
					     struct io_opaque_extent *extent, u32 index)
{
	u64 end;

	io_opaque_stream_visit(stream);
	if (stream->corrupt)
		return false;
	if (!stream->store || !stream->store->chunk_pool)
		return true;
	if (!io_opaque_stream_record(stream, index, extent, &end))
		return io_opaque_stream_corrupt(stream);
	return io_opaque_stream_links(stream, extent, index, end);
}

/* Arbitrary-pointer mutation entry: prove membership once, then check links. */
static bool io_opaque_stream_extent_valid(struct io_opaque_stream *stream,
					  struct io_opaque_extent *extent)
{
	u32 index;

	if (!io_opaque_stream_pointer(stream, extent, &index))
		return io_opaque_stream_corrupt(stream);
	return io_opaque_stream_extent_at_valid(stream, extent, index);
}

/* Request-local proof: no persistent flag can outlive a stream-lock interval. */
struct io_opaque_stream_walk {
	u32 remaining;
	u32 index;
	u32 previous;
	u64 end;
};

static struct io_opaque_stream_walk io_opaque_stream_walk_begin(struct io_opaque_stream *stream)
{
	return (struct io_opaque_stream_walk) {
		.remaining = stream->store->nr_chunk_pool,
		.index = stream->first, .previous = IO_OPAQUE_CHAIN_END,
	};
}

static bool io_opaque_stream_walk_valid(struct io_opaque_stream *stream,
					struct io_opaque_stream_walk *walk,
					struct io_opaque_extent *extent, bool prevalidated)
{
	u64 end;

	io_opaque_stream_visit(stream);
	if (stream->corrupt)
		return false;
	if (!stream->store || !stream->store->chunk_pool)
		return true;
	if (!walk->remaining)
		return io_opaque_stream_corrupt(stream);
	walk->remaining--;
	/* Only a same-request, unchanged prefix may reuse its own-record proof. */
	if (prevalidated)
		end = extent->start + extent->length;
	else if (!io_opaque_stream_record(stream, walk->index, extent, &end))
		return io_opaque_stream_corrupt(stream);
	if (extent->prev != walk->previous ||
	    (walk->previous != IO_OPAQUE_CHAIN_END && walk->end > extent->start) ||
	    (extent->next != IO_OPAQUE_CHAIN_END && extent->next >= stream->store->nr_chunk_pool) ||
	    extent->next == walk->index)
		return io_opaque_stream_corrupt(stream);
	if (extent->next == IO_OPAQUE_CHAIN_END) {
		if (walk->index != stream->last)
			return io_opaque_stream_corrupt(stream);
	} else if (walk->index == stream->last) {
		return io_opaque_stream_corrupt(stream);
	}
	walk->previous = walk->index;
	walk->index = extent->next;
	walk->end = end;
	return true;
}

/* No chain walk unless requested; every traversal checks its current record. */
static bool io_opaque_stream_check(struct io_opaque_stream *stream)
{
	if (stream->corrupt)
		return false;
	if (!stream->store || !stream->store->chunk_pool)
		return true;
	if (stream->owned > stream->store->nr_chunk_pool)
		return io_opaque_stream_corrupt(stream);
	if (stream->owned && (stream->first >= stream->store->nr_chunk_pool ||
			      stream->last >= stream->store->nr_chunk_pool ||
			      (stream->owned == 1 && stream->first != stream->last) ||
			      (stream->owned > 1 && stream->first == stream->last)))
		return io_opaque_stream_corrupt(stream);
	return !static_branch_unlikely(&io_opaque_stream_debug_key) ||
		io_opaque_stream_valid(stream);
}

static bool io_opaque_stream_bad_mutation(struct io_opaque_stream *stream, bool valid)
{
	if (likely(valid))
		return false;
	stream->corrupt = true;
	WARN_ONCE(1, "io_uring: corrupt opaque stream links\n");
	return true;
}

static bool io_opaque_stream_insert_valid(struct io_opaque_stream *stream,
					  struct io_opaque_extent *before)
{
	struct io_opaque_extent *prev;

	if (stream->corrupt || stream->owned >= stream->store->nr_chunk_pool)
		return false;
	if (before)
		return io_opaque_stream_extent_valid(stream, before);
	if (!stream->owned)
		return true;
	prev = io_opaque_stream_last(stream);
	return io_opaque_stream_extent_at_valid(stream, prev, stream->last) &&
		prev->next == IO_OPAQUE_CHAIN_END;
}

static bool io_opaque_stream_insertion_member(struct io_opaque_stream *stream,
					      struct io_opaque_extent *extent,
					      struct io_opaque_extent *before, u64 start)
{
	struct io_opaque_extent *prev;
	u64 end, prev_end;

	if (!io_opaque_stream_insert_valid(stream, before) ||
	    READ_ONCE(extent->stream_owner) || !extent->length ||
	    !io_opaque_backing_in_pool(stream->store, extent->backing) ||
	    check_add_overflow(start, (u64)extent->length, &end))
		return false;
	prev = before ? io_opaque_stream_at(stream, before->prev) : io_opaque_stream_last(stream);
	if (prev && (check_add_overflow(prev->start, (u64)prev->length, &prev_end) ||
		     prev_end > start))
		return false;
	return !before || end <= before->start;
}

static bool io_opaque_stream_insertion(struct io_opaque_stream *stream,
				       struct io_opaque_extent *extent,
				       struct io_opaque_extent *before, u64 start)
{
	u32 index;

	return io_opaque_stream_pointer(stream, extent, &index) &&
		io_opaque_stream_insertion_member(stream, extent, before, start);
}

/* Commit an already validated insertion while the stream lock remains held. */
static void io_opaque_stream_link(struct io_opaque_stream *stream,
				  struct io_opaque_extent *extent,
				  struct io_opaque_extent *before)
{
	u32 index = io_opaque_stream_index(stream, extent);
	u32 previous = before ? before->prev :
		(stream->owned ? stream->last : IO_OPAQUE_CHAIN_END);

	INIT_LIST_HEAD(&extent->list);
	extent->prev = previous;
	extent->next = before ? io_opaque_stream_index(stream, before) : IO_OPAQUE_CHAIN_END;
	if (previous != IO_OPAQUE_CHAIN_END)
		io_opaque_stream_at(stream, previous)->next = index;
	else
		stream->first = index;
	if (before)
		before->prev = index;
	else
		stream->last = index;
	WRITE_ONCE(extent->stream_owner, stream);
	stream->owned++;
#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
	stream->peak_owned_extents = max_t(u64, stream->peak_owned_extents, stream->owned);
#endif
}

/* The stream lock protects links, ownership and the independent count. */
static void io_opaque_stream_insert(struct io_opaque_stream *stream,
					      struct io_opaque_extent *extent,
					      struct io_opaque_extent *before)
{
	u32 index;
	bool valid = io_opaque_stream_pointer(stream, extent, &index) &&
		!READ_ONCE(extent->owner) &&
		io_opaque_stream_insertion_member(stream, extent, before, extent->start);

	if (!io_opaque_stream_bad_mutation(stream, valid))
		io_opaque_stream_link(stream, extent, before);
}

static bool io_opaque_stream_remove_checked(struct io_opaque_stream *stream,
					    struct io_opaque_extent *extent, u32 index, u64 end)
{
	if (io_opaque_stream_bad_mutation(stream,
					  io_opaque_stream_links(stream, extent, index, end)))
		return false;
	if (extent->prev != IO_OPAQUE_CHAIN_END)
		io_opaque_stream_at(stream, extent->prev)->next = extent->next;
	else
		stream->first = extent->next;
	if (extent->next != IO_OPAQUE_CHAIN_END)
		io_opaque_stream_at(stream, extent->next)->prev = extent->prev;
	else
		stream->last = extent->prev;
	WRITE_ONCE(extent->stream_owner, NULL);
	stream->owned--;
	INIT_LIST_HEAD(&extent->list);
	return true;
}

static void io_opaque_stream_extents_free(struct io_opaque_stream *stream)
{
	struct io_opaque_store *store = stream->store;
	struct io_opaque_chunk *pool = store->chunk_pool;
	u64 charge = 0;
	bool any = false;
	u32 i, freed = 0;

	if (!pool) {
		io_opaque_extents_free(store, &stream->extents);
		return;
	}
	if (!stream->owned && !stream->corrupt &&
	    stream->first == IO_OPAQUE_CHAIN_END && stream->last == IO_OPAQUE_CHAIN_END) {
		stream->first = stream->last = IO_OPAQUE_CHAIN_END;
		return;
	}
	if (io_opaque_stream_valid(stream)) {
		struct io_opaque_extent *extent, *next;

		for (extent = io_opaque_stream_first(stream); extent;
		     extent = io_opaque_stream_next(stream, extent)) {
			io_opaque_release_prepare(store, extent->backing);
			any = true;
		}
		for (extent = io_opaque_stream_first(stream); extent; extent = next) {
			next = io_opaque_stream_next(stream, extent);
			WRITE_ONCE(extent->stream_owner, NULL);
			stream->owned--;
			charge += io_opaque_extent_release(store, extent);
			freed++;
		}
		goto out;
	}
	/* Owner scan never follows malformed links and announces the whole batch first. */
	for (i = 0; i < store->nr_chunk_pool; i++)
		if (READ_ONCE(pool[i].extent.stream_owner) == stream) {
			io_opaque_release_prepare(store, pool[i].extent.backing);
			any = true;
		}
	for (i = 0; i < store->nr_chunk_pool; i++) {
		struct io_opaque_extent *extent = &pool[i].extent;

		if (READ_ONCE(extent->stream_owner) != stream)
			continue;
		WRITE_ONCE(extent->stream_owner, NULL);
		stream->owned--;
		INIT_LIST_HEAD(&extent->list);
		charge += io_opaque_extent_release(store, extent);
		freed++;
	}
out:
	if (freed)
		percpu_counter_sub(&store->extents, freed);
	WARN_ON_ONCE(stream->owned);
	stream->first = stream->last = IO_OPAQUE_CHAIN_END;
	if (charge)
		io_opaque_uncharge_quiet(store, charge);
	if (any)
		io_opaque_wake_budget_all(store);
}

static void io_opaque_stream_put(struct io_opaque_stream *stream)
{
	if (stream && refcount_dec_and_test(&stream->refs)) {
		io_opaque_stream_extents_free(stream);
		io_opaque_capture_release(stream);
		fput(stream->file);
		mutex_destroy(&stream->lock);
		io_opaque_setup_free(stream);
	}
}

#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
/* Unstable diagnostics only. Never hold tables while acquiring a stream lock. */
void io_opaque_show_fdinfo(struct io_ring_ctx *ctx, struct seq_file *m)
{
	struct io_opaque_store *store;
	unsigned long id;

	lockdep_assert_held(&ctx->uring_lock);
	xa_for_each(&ctx->opaque_stores, id, store) {
		u64 index;

		if (store->rx)
			continue;
		for (index = 0; ; index++) {
			struct io_opaque_stream_slot *slot;
			struct io_opaque_stream *stream;

			spin_lock(&store->tables);
			slot = io_opaque_stream_slot_at(store, index);
			stream = slot ? slot->stream : NULL;
			if (stream)
				refcount_inc(&stream->refs);
			spin_unlock(&store->tables);
			if (!slot)
				break;
			if (!stream)
				continue;
			mutex_lock(&stream->lock);
			seq_printf(m, "OpaqueDebug:\t%lu %llu %u %llu %llu %llu %llu %llu %llu\n",
				   id, stream->token, stream->owned, stream->peak_owned_extents,
				   stream->arm_runs, stream->arm_wakes, stream->collector_runs,
				   stream->collector_nudges, stream->posts_flushing);
			mutex_unlock(&stream->lock);
			io_opaque_stream_put(stream);
		}
	}
}
#endif

struct io_opaque_store *io_opaque_alloc(struct io_ring_ctx *ctx,
					const struct io_uring_opaque_config *config)
{
	struct io_uring_opaque_config cfg = *config;
	struct io_zcrx_ifq *maio = NULL;
	struct io_opaque_store *store;
	struct mem_cgroup *old;
	u64 version_pages, inventory_pages, lock_bytes, lock_pages, dense_pages = 0;
	u32 version_count, head_count, chunk_count, inventory_count, dense_count = 0;
	int ret;

	if ((cfg.flags & ~IORING_OPAQUE_CFG_MAIO) || cfg.__resv1 ||
	    cfg.__resv2 || cfg.__resv3 || cfg.max_objects ||
	    cfg.max_streams || cfg.max_extents || cfg.max_requests ||
	    (cfg.zcrx_id && !(cfg.flags & IORING_OPAQUE_CFG_MAIO)) ||
	    !mem_is_zero(cfg.__resv, sizeof(cfg.__resv)))
		return ERR_PTR(-EINVAL);
	if (!!cfg.dense_order != !!cfg.dense_bytes ||
	    cfg.dense_order > IO_OPAQUE_MAX_ORDER ||
	    (cfg.dense_order && !IS_ALIGNED(cfg.dense_bytes, PAGE_SIZE << cfg.dense_order)))
		return ERR_PTR(-EINVAL);
	if (cfg.dense_order && (cfg.flags & IORING_OPAQUE_CFG_MAIO))
		return ERR_PTR(-EOPNOTSUPP);
	/* Fixed capacities derive from hard_limit; setup is charged to memcg. */
	if (!cfg.hard_limit ||
	    !IS_ALIGNED(cfg.hard_limit, PAGE_SIZE) ||
	    !IS_ALIGNED(cfg.compact_headroom, PAGE_SIZE) ||
	    cfg.compact_headroom >= cfg.hard_limit ||
	    !cfg.max_object_size || cfg.max_object_size > INT_MAX)
		return ERR_PTR(-EINVAL);
	if (!IS_ALIGNED(cfg.reply_reserve, PAGE_SIZE) ||
	    cfg.reply_reserve >= cfg.hard_limit - cfg.compact_headroom ||
	    (!cfg.high_watermark && cfg.low_watermark) ||
	    (cfg.high_watermark &&
	     (!cfg.reply_reserve ||
	      !IS_ALIGNED(cfg.high_watermark, PAGE_SIZE) ||
	      !IS_ALIGNED(cfg.low_watermark, PAGE_SIZE) ||
	      cfg.low_watermark >= cfg.high_watermark ||
	      cfg.high_watermark > cfg.hard_limit - cfg.compact_headroom - cfg.reply_reserve)))
		return ERR_PTR(-EINVAL);
	/*
	 * The least that capture takes is a page and the block that records it (io_opaque_need()),
	 * and the capture limit is what is left of the hard limit when the headroom and the
	 * reserve are taken out. A store with less could never capture: its collector would wait
	 * for room that cannot be there, and nothing would tell it so. This is a structural
	 * minimum, not a limit on how much a store can hold.
	 */
	if (cfg.hard_limit - cfg.compact_headroom - cfg.reply_reserve <
	    PAGE_SIZE + io_opaque_block_bytes)
		return ERR_PTR(-EINVAL);
	/* Versions include detached pins, inspection snapshots and replacement copies. */
	version_pages = cfg.hard_limit >> PAGE_SHIFT;
	inventory_pages = (cfg.hard_limit - cfg.reply_reserve) >> PAGE_SHIFT;
	if (cfg.dense_order) {
		u64 floor = max_t(u64, 16, DIV_ROUND_UP_ULL(cfg.max_object_size, PAGE_SIZE) + 1);

		dense_pages = cfg.dense_bytes >> PAGE_SHIFT;
		if (dense_pages >= inventory_pages || inventory_pages - dense_pages < floor)
			return ERR_PTR(-EINVAL);
		if (io_opaque_page_mag_capacity(dense_pages >> cfg.dense_order, &dense_count))
			return ERR_PTR(-ENOMEM);
	}
	/* Physical inventories include the full possible-CPU cache-stock bound.
	 * Logical byte admission still uses hard_limit/reply_reserve/headroom via
	 * io_opaque_charge(): surplus pages never enlarge the data budget. They
	 * are nevertheless real resident pages, charged to memcg and RLIMIT_MEMLOCK
	 * here, in addition to the existing retention reservation. TCP-held cooling
	 * pages count as physically in use, not as free magazine stock.
	 */
	if (check_add_overflow(cfg.hard_limit, cfg.hard_limit - cfg.reply_reserve,
			       &lock_bytes) ||
	    check_add_overflow(lock_bytes, io_opaque_page_mag_stock() << PAGE_SHIFT, &lock_bytes) ||
	    (dense_pages && check_add_overflow(lock_bytes,
		io_opaque_page_mag_stock() << (PAGE_SHIFT + cfg.dense_order), &lock_bytes)))
		return ERR_PTR(-EOVERFLOW);
	lock_pages = lock_bytes >> PAGE_SHIFT;
	if (lock_pages > ULONG_MAX)
		return ERR_PTR(-EOVERFLOW);
	if (version_pages > U32_MAX / 2)
		return ERR_PTR(-ENOMEM);
	version_count = max_t(u32, 16, version_pages * 2);
	/* Expand each cached pool independently, not twice the expanded head pool.
	 * TX ordering descriptors and handoffs are not per-CPU cached pools.
	 */
	if (io_opaque_mag_capacity(version_count, &head_count) ||
	    io_opaque_mag_capacity((u64)version_count * 2, &chunk_count) ||
	    io_opaque_page_mag_capacity(inventory_pages - dense_pages, &inventory_count))
		return ERR_PTR(-ENOMEM);
	/* Reject impossible version arrays before allocating any table segment. */
	if (array_size(head_count, sizeof(struct io_opaque_data)) > INT_MAX ||
	    array_size(head_count, sizeof(unsigned long)) > INT_MAX)
		return ERR_PTR(-ENOMEM);
	/*
	 * The caller holds the lock of the ring, which io_zcrx_maio_get()
	 * needs. The store keeps the reference to the instance until
	 * io_opaque_free(), and so it outlives every page of the store.
	 */
	if (cfg.flags & IORING_OPAQUE_CFG_MAIO) {
		if (!IS_ENABLED(CONFIG_IO_URING_ZCRX))
			return ERR_PTR(-EOPNOTSUPP);
		maio = io_zcrx_maio_get(ctx, cfg.zcrx_id);
		if (!maio)
			return ERR_PTR(-ENXIO);
	}
	store = io_opaque_setup_alloc(IO_OPAQUE_SETUP_STORE_HEADER, sizeof(*store),
				      IO_OPAQUE_SETUP_KMZERO);
	if (!store) {
		ret = -ENOMEM;
		goto put_maio;
	}
	refcount_set(&store->refs, 1);
	refcount_set(&store->users, 1);
	store->config = cfg;
	/* Registered stores use their fixed order-0 inventory, not the unit cache. */
	io_opaque_unit_cache_init(store, 0, 0);
	store->maio = maio;
	io_opaque_gc_store_init(store);
	/* The binding never changes, nor does the mark it gives the sends of the store. */
	if (maio)
		store->send_ubuf_flags = SKBFL_SHARED_FRAG;
	ret = io_account_mem(ctx->user, ctx->mm_account, lock_pages);
	if (ret)
		goto free_store;
	store->memlock_pages = lock_pages;
	store->user = ctx->user ? get_uid(ctx->user) : NULL;
	store->mm = ctx->mm_account;
	if (store->mm)
		mmgrab(store->mm);
	store->memcg = io_opaque_registrant_memcg();
#ifdef CONFIG_MEMCG
	if (store->memcg && !mem_cgroup_is_root(store->memcg)) {
		old = set_active_memcg(store->memcg);
		store->objcg = get_obj_cgroup_from_current();
		set_active_memcg(old);
	}
#endif
	spin_lock_init(&store->tables);
	spin_lock_init(&store->wait_lock);
	spin_lock_init(&store->tx_lock);
	spin_lock_init(&store->transient_lock);
	seqcount_spinlock_init(&store->transient_seq, &store->transient_lock);
	INIT_LIST_HEAD(&store->budget_waits);
	INIT_LIST_HEAD(&store->copies);
	INIT_LIST_HEAD(&store->candidates);
	store->txs = RB_ROOT;
	INIT_LIST_HEAD(&store->txs_idle);
	INIT_DELAYED_WORK(&store->retry_work, io_opaque_retry_work);
	INIT_DELAYED_WORK(&store->compact_work, io_opaque_compact_work);
	/*
	 * Reserve the fixed tables and version pool under the store's memcg. These are last to
	 * be made so that normal store destruction unwinds a partial setup.
	 */
	old = set_active_memcg(store->memcg);
	ret = percpu_counter_init(&store->extents, 0,
				  IO_OPAQUE_SETUP_GFP_AT(IO_OPAQUE_SETUP_PERCPU,
							 IO_OPAQUE_SETUP_GFP));
	if (!ret)
		ret = io_opaque_retention_reserve(store);
	if (!ret)
		ret = io_opaque_inventory_init(store, inventory_count);
	if (!ret && dense_count)
		ret = io_opaque_dense_inventory_init(store, dense_count, cfg.dense_order);
	if (!ret)
		ret = io_opaque_tables_init_fixed(store, max_t(u32, 16, version_pages),
					 max_t(u32, 1024, version_pages));
	if (!ret)
		ret = io_opaque_slot_cache_init(store);
	if (!ret)
		ret = io_opaque_versions_init(store, head_count);
	if (!ret)
		ret = io_opaque_chunks_init(store, chunk_count);
	if (!ret)
		/* Each physical backing root can retain a handoff tag. Match the
		 * expanded chunk pool; this is dependent lifetime storage, not a
		 * second independent per-CPU stock allowance.
		 */
		ret = io_opaque_handoffs_init(store, chunk_count);
	if (!ret)
		ret = io_opaque_tx_pool_init(store, version_count);
	if (!ret) {
		store->ubuf_pool = io_opaque_ubuf_pool_fixed(head_count);
		if (!store->ubuf_pool) {
			ret = -ENOMEM;
		} else if (store->maio) {
			store->ubuf_pool->maio = io_zcrx_maio_get(ctx, cfg.zcrx_id);
			if (!store->ubuf_pool->maio)
				ret = -ENXIO;
		}
	}
	set_active_memcg(old);
	if (ret) {
		io_opaque_free(store);
		return ERR_PTR(ret);
	}
	return store;
free_store:
	io_opaque_setup_free(store);
put_maio:
	if (maio)
		io_zcrx_maio_put(maio);
	return ERR_PTR(ret);
}

/* Exclusive stores do not initialize or borrow the legacy mutable pools. */
struct io_opaque_store *io_opaque_rx_store_alloc(struct io_ring_ctx *ctx,
						 u64 hard_limit, u32 max_object_size,
						 bool mapped)
{
	struct io_opaque_store *store;
	struct mem_cgroup *old;
	int ret;

	store = io_opaque_setup_alloc(IO_OPAQUE_SETUP_STORE_HEADER, sizeof(*store),
				      IO_OPAQUE_SETUP_KMZERO);
	if (!store)
		return ERR_PTR(-ENOMEM);
	refcount_set(&store->refs, 1);
	refcount_set(&store->users, 1);
	store->config.hard_limit = hard_limit;
	store->config.max_object_size = max_object_size;
	store->config.flags = mapped ? IORING_OPAQUE_CFG_MAIO : 0;
	if (mapped)
		store->send_ubuf_flags = SKBFL_SHARED_FRAG;
	store->memcg = io_opaque_registrant_memcg();
	store->user = ctx->user ? get_uid(ctx->user) : NULL;
	store->mm = ctx->mm_account;
	if (store->mm)
		mmgrab(store->mm);
#ifdef CONFIG_MEMCG
	if (store->memcg && !mem_cgroup_is_root(store->memcg)) {
		old = set_active_memcg(store->memcg);
		store->objcg = get_obj_cgroup_from_current();
		set_active_memcg(old);
	}
#endif
	/* Area pages are already charged to their MAIO instance. Metadata uses
	 * accounted setup allocations; mapped retention is a capacity credit,
	 * not a second physical-page charge against the registering memcg.
	 */
	if (!mapped) {
		old = set_active_memcg(store->memcg);
		ret = io_opaque_retention_reserve(store);
		set_active_memcg(old);
		if (ret) {
			io_opaque_rx_store_free(store);
			return ERR_PTR(ret);
		}
	}
	return store;
}

void io_opaque_rx_store_free(struct io_opaque_store *store)
{
	if (store->rx) {
		io_opaque_rx_stop(store);
		io_opaque_rx_destroy(store);
	}
	io_opaque_ubuf_pool_close(store->ubuf_pool);
	store->ubuf_pool = NULL;
	/* Last: every live/restored root and unused copy credit is back first. */
	if (store->maio)
		io_zcrx_maio_put(store->maio);
	io_unaccount_mem(store->user, store->mm, store->memlock_pages);
	io_opaque_retention_uncharge(store);
	obj_cgroup_put(store->objcg);
	mem_cgroup_put(store->memcg);
	if (store->mm)
		mmdrop(store->mm);
	free_uid(store->user);
	io_opaque_setup_free(store);
}

void io_opaque_stop(struct io_opaque_store *store)
{
	struct io_opaque_stream_slot *sslot;
	struct io_opaque_slot *slot;
	u64 i;

	if (!store)
		return;
	if (store->rx) {
		io_opaque_rx_stop(store);
		return;
	}
	/* Close enrollment before draining the compaction dispatcher. */
	scoped_guard(spinlock, &store->tables) {
		guard(spinlock)(&store->wait_lock);

		if (store->dead)
			return;
		WRITE_ONCE(store->dead, 1);
	}
	flush_delayed_work(&store->compact_work);
	/* A running batch may have requeued its remaining copies just as dead was set. */
	flush_delayed_work(&store->compact_work);
	io_opaque_slot_cache_drain_all(store);
	/* Retirement refuses units once dead is visible under the cache lock. */
	io_opaque_unit_drain(store);
	cancel_delayed_work_sync(&store->retry_work);
	/*
	 * No segment is added once dead is set (io_opaque_table_grow()), so the walks end at the
	 * last segment there is, and the tables are not changed by them.
	 */
	io_opaque_for_each_stream_slot(store, i, sslot) {
		struct io_opaque_stream *stream;

		spin_lock(&store->tables);
		stream = sslot->stream;
		sslot->stream = NULL;
		if (stream) {
			store->nr_streams--;
			io_opaque_release_slot(store->streams, i, sslot->generation);
		}
		spin_unlock(&store->tables);
		if (stream) {
			io_opaque_stream_close(stream);
			io_opaque_stream_put(stream);
		}
		cond_resched();
	}
	io_opaque_for_each_slot(store, i, slot) {
		struct io_opaque_data *data;

		spin_lock(&store->tables);
		data = io_opaque_detach(store, slot);
		spin_unlock(&store->tables);
		io_opaque_data_put(store, data);
		cond_resched();
	}
	/* Closing drains this store's retired metadata without waiting for ACKs.
	 * New final puts see dead and use ordinary teardown instead of enrollment. */
	io_opaque_gc_drain_store(store);
	io_opaque_wake_budget(store);
}

/* Return a queue with no request or admission holding it, under tx_lock. */
static void io_opaque_tx_recycle(struct io_opaque_store *store, struct io_opaque_tx *tx)
{
	lockdep_assert_held(&store->tx_lock);
	if (store->tx_pool)
		WARN_ON_ONCE(!magazine_give(&store->tx_user, tx - store->tx_pool));
}

/* Free every queue; the last store reference follows all request cleanup. */
static void io_opaque_txs_free(struct io_opaque_store *store)
{
	struct io_opaque_tx *tx, *next;

	scoped_guard(spinlock, &store->tx_lock) {
		rbtree_postorder_for_each_entry_safe(tx, next, &store->txs, node) {
			WARN_ON_ONCE(!list_empty(&tx->requests) || tx->admitting);
			io_opaque_tx_recycle(store, tx);
		}
		store->txs = RB_ROOT;
		INIT_LIST_HEAD(&store->txs_idle);
		store->nr_txs_idle = 0;
	}
	WARN_ON_ONCE(atomic_read(&store->tx_active));
	if (!store->tx_pool)
		return;
	WARN_ON_ONCE(magazine_local_available(&store->tx_user) +
		     magazine_depot_available(&store->tx_depot) != store->nr_tx_pool);
	magazine_user_detach(&store->tx_user);
	WARN_ON_ONCE(magazine_depot_destroy(&store->tx_depot));
	io_opaque_setup_free(store->tx_pool);
	store->tx_pool = NULL;
	store->nr_tx_pool = 0;
}

void io_opaque_free(struct io_opaque_store *store)
{
	if (!store)
		return;
	if (store->rx) {
		io_opaque_rx_store_free(store);
		return;
	}
	io_opaque_stop(store);
	WARN_ON_ONCE(atomic64_read(&store->bytes));
	if (percpu_counter_initialized(&store->extents)) {
		WARN_ON_ONCE(percpu_counter_sum(&store->extents));
		percpu_counter_destroy(&store->extents);
	}
	WARN_ON_ONCE(store->cache.nr_idle || store->cache.nr_cooling);
	io_opaque_txs_free(store);
	io_opaque_ubuf_pool_close(store->ubuf_pool);
	store->ubuf_pool = NULL;
	/*
	 * Every backing is gone. The last ones released their pages into the
	 * instance, so the reference ends after them.
	 */
	if (store->maio)
		io_zcrx_maio_put(store->maio);
	io_opaque_inventory_destroy(store);
	io_unaccount_mem(store->user, store->mm, store->memlock_pages);
	io_opaque_retention_uncharge(store);
	obj_cgroup_put(store->objcg);
	mem_cgroup_put(store->memcg);
	if (store->mm)
		mmdrop(store->mm);
	free_uid(store->user);
	io_opaque_tables_free(store);
	free_percpu(store->slot_cache);
	store->slot_cache = NULL;
	io_opaque_versions_free(store);
	io_opaque_handoffs_free(store);
	io_opaque_chunks_free(store);
	io_opaque_setup_free(store);
}

void io_opaque_get(struct io_opaque_store *store)
{
	if (!atomic_xchg(&store->ever_shared, 1))
		io_opaque_slot_cache_drain_all(store);
	refcount_inc(&store->refs);
	refcount_inc(&store->users);
}

void io_opaque_user_put(struct io_opaque_store *store)
{
	if (refcount_dec_and_test(&store->users))
		io_opaque_stop(store);
}

void io_opaque_put(struct io_opaque_store *store)
{
	if (refcount_dec_and_test(&store->refs))
		io_opaque_free(store);
}

/*
 * A request from the ring's fixed pool, with nothing set but the flag
 * that the core cleans it up: a recycled one is what the last request left. The
 * caller sets what it reads, not the retained vector block. FREE, AVAILABLE
 * and sends leave the unused parts of the request alone.
 */
static struct io_opaque_req *io_opaque_req_get(struct io_kiocb *req,
					       struct io_opaque_store *store)
{
	struct io_opaque_req *op;
	struct io_opaque_req_pool *pool = req->ctx->opaque_reqs;
	unsigned long index;

	lockdep_assert_held(&req->ctx->uring_lock);
	if (req->ctx->opaque_stores_dying || READ_ONCE(store->dead))
		return ERR_PTR(-ESHUTDOWN);
	if (!pool || !magazine_take(&pool->user, &index))
		return ERR_PTR(-ENOMEM);
	op = &pool->ops[index];
	req->async_data = op;
	req->flags |= REQ_F_ASYNC_DATA | REQ_F_NEED_CLEANUP;
	return op;
}

struct io_opaque_req *io_opaque_req_alloc(struct io_kiocb *req,
						 struct io_opaque_store *store, u32 id,
						 u16 cmd)
{
	struct io_opaque_req *op = io_opaque_req_get(req, store);

	if (IS_ERR(op))
		return op;
	if (cmd == IORING_OPAQUE_FREE || cmd == IORING_OPAQUE_AVAILABLE) {
		/*
		 * These commands use no SEND/COMPACT state. Set every member that
		 * issue, cancellation and cleanup read before writing it, including
		 * cleanup after a failed prep. The list/RB sentinels are set by prep.
		 */
		op->stream = NULL;
		op->data = NULL;
		op->boundary_reserved = NULL;
		op->progress = 0;
		op->phase = IO_OPAQUE_IDLE;
		op->canceled = false;
		op->slot_reserved = false;
		op->consumed = false;
		op->resolved = false;
		op->block = NULL;
		op->block_blkcg = NULL;
	} else {
		/* Not the vector block, which a recycled request brings along. */
		memset(op, 0, offsetof(struct io_opaque_req, vec));
	}
	op->op = U16_MAX;
	op->req = req;
	op->store = store;
	{
		struct io_opaque_registration *reg = io_opaque_reg_peek(req->ctx, id);

		if (reg)
			refcount_inc(&reg->refs);
		op->registration = reg;
	}
	op->retry_at = jiffies;
	INIT_LIST_HEAD(&op->wait);
	INIT_LIST_HEAD(&op->cancel);
	return op;
}

/*
 * Cleanup, including io-wq completions, is serialized by the submitting ring's
 * uring_lock. Pooled frame and vector buffers are returned to their decoupled
 * sub-pools before releasing the request descriptor.
 */
static void io_opaque_req_free(struct io_ring_ctx *ctx, struct io_opaque_req *op)
{
	struct io_opaque_req_pool *pool = ctx->opaque_reqs;

	lockdep_assert_held(&ctx->uring_lock);
	if (WARN_ON_ONCE(op->vec && op->vec->pooled)) {
		io_opaque_vec_put(ctx, op->vec);
		op->vec = NULL;
	}
	io_opaque_registration_put(op->registration);
	op->registration = NULL;
	WARN_ON_ONCE(!magazine_give(&pool->user, op - pool->ops));
}

/* The ring lock protects enrollment; wait_lock arbitrates remote wakeups. */
static __always_inline void io_opaque_enroll(struct io_opaque_req *op)
{
	lockdep_assert_held(&op->req->ctx->uring_lock);
	if (list_empty(&op->cancel))
		list_add_tail(&op->cancel, &op->req->ctx->opaque_waits);
}

void io_opaque_wait(struct io_opaque_req *op, enum io_opaque_phase phase)
{
	io_opaque_enroll(op);
	guard(spinlock)(&op->store->wait_lock);
	op->phase = phase;
}

void io_opaque_queue_ready(struct io_opaque_req *op, int result)
{
	guard(spinlock)(&op->store->wait_lock);
	op->result = result;
	op->phase = IO_OPAQUE_QUEUED;
	op->req->io_task_work.func = io_opaque_ready;
	io_req_task_work_add(op->req);
}

static void io_opaque_resume(struct io_tw_req tw_req, io_tw_token_t tw)
{
	struct io_kiocb *req = tw_req.req;
	struct io_opaque_req *op = req->async_data;

	io_tw_lock(req->ctx, tw);
	list_del_init(&op->cancel);
	op->phase = IO_OPAQUE_IDLE;
	if (tw.cancel || READ_ONCE(op->canceled) || READ_ONCE(op->store->dead))
		io_req_defer_failed(req, -ECANCELED);
	else
		io_req_task_submit(tw_req, tw);
}

/*
 * Split @extent at @at. The new standalone record comes from the fixed pool;
 * exhaustion returns -ENOMEM before the extent or its backing is changed.
 */
static struct io_opaque_extent *
io_opaque_split_checked(struct io_opaque_store *store, struct io_opaque_extent *extent, u64 at,
			struct io_opaque_extent *right, struct io_opaque_registration *registration,
			bool prevalidated)
{
	u32 left = at - extent->start;

	if (!prevalidated && store->chunk_pool && READ_ONCE(extent->stream_owner) &&
	    !io_opaque_stream_extent_valid(READ_ONCE(extent->stream_owner), extent)) {
		/* A supplied reservation is consumed on every return path. */
		if (right)
			io_opaque_standalone_put(store, right);
		return ERR_PTR(-EIO);
	}
	if (!right)
		right = io_opaque_standalone_get(store, registration);
	if (!right)
		return ERR_PTR(-ENOMEM);
	if (!store->chunk_pool)
		io_opaque_charge_force(store, io_opaque_extent_bytes);
	percpu_counter_inc(&store->extents);
	memcpy(right, extent, offsetof(struct io_opaque_extent, owner));
	io_opaque_extent_owner(right, READ_ONCE(extent->owner));
	right->embedded = false;
	right->pooled = !!store->chunk_pool;
	right->secondary = false;
	io_opaque_backing_get(right->backing);
	right->start = at;
	right->offset += left;
	right->length -= left;
	extent->length = left;
	if (store->chunk_pool && READ_ONCE(extent->stream_owner)) {
		struct io_opaque_stream *stream = READ_ONCE(extent->stream_owner);
		struct io_opaque_extent *before = io_opaque_stream_next(stream, extent);

		io_opaque_stream_insert(stream, right, before);
		if (stream->corrupt) {
			extent->length += right->length;
			INIT_LIST_HEAD(&right->list);
			io_opaque_extent_free(store, right);
			return ERR_PTR(-EIO);
		}
	} else {
		list_add(&right->list, &extent->list);
	}
	return right;
}

static int io_opaque_available(struct io_opaque_stream *stream, u64 off, u64 len)
{
	struct io_opaque_extent *extent;
	struct io_opaque_stream_walk walk = io_opaque_stream_walk_begin(stream);
	u64 end = off + len;
	u64 start = off;

	if (!io_opaque_stream_check(stream))
		return -EIO;
	for (extent = io_opaque_stream_first(stream); extent;
	     extent = io_opaque_stream_next(stream, extent)) {
		if (!io_opaque_stream_walk_valid(stream, &walk, extent, false))
			return -EIO;
		if (extent->start + extent->length <= off)
			continue;
		if (extent->start > off)
			break;
		off = min(end, extent->start + extent->length);
		if (off == end)
			break;
	}
	if (off != start)
		return off - start;
	return off < stream->next ? -ENODATA : 0;
}

/* AVAILABLE must not count bytes reserved by a pending decision, even if
 * pressure has left that decision's prefix in the stream extents. */
static int io_opaque_unclassified(struct io_opaque_stream *stream, u64 off, u64 len)
{
	struct rb_node *node;

	for (node = rb_first_cached(&stream->decisions); node; node = rb_next(node)) {
		struct io_opaque_req *decision = rb_entry(node, struct io_opaque_req, decision);

		if (decision->offset > off) {
			len = min(len, decision->offset - off);
			break;
		}
	}
	return io_opaque_available(stream, off, len);
}

/*
 * Copy the extents that INSPECT spans into the version of @op. The copies are records of
 * their own. Pool exhaustion fails the snapshot; request cleanup releases any
 * copies already made. Synthetic KUnit stores retain their legacy accounting.
 */
static int io_opaque_snapshot_owned(struct io_opaque_req *op,
				    struct io_opaque_registration *registration)
{
	struct io_opaque_extent *extent;
	int ret = io_opaque_available(op->stream, op->offset, op->length);
	u64 end, left = 0;

	if (ret <= 0)
		return ret;
	if (op->store->chunk_pool && !op->data->extent_indexed)
		io_opaque_builder_index_init(op->store, op->data);
	end = op->offset + ret;
	for (extent = io_opaque_stream_first(op->stream); extent;
	     extent = io_opaque_stream_next(op->stream, extent)) {
		if (extent->start >= end)
			break;
		if (max(op->offset, extent->start) < min(end, extent->start + extent->length))
			left++;
	}
	if (!op->store->chunk_pool)
		io_opaque_charge_force(op->store, left * io_opaque_extent_bytes);
	for (extent = io_opaque_stream_first(op->stream); extent;
	     extent = io_opaque_stream_next(op->stream, extent)) {
		u64 first = max(op->offset, extent->start);
		u64 last = min(end, extent->start + extent->length);
		struct io_opaque_extent *copy;

		if (extent->start >= end)
			break;
		if (first >= last)
			continue;
		copy = io_opaque_standalone_get(op->store, registration);
		if (!copy) {
			if (!op->store->chunk_pool)
				io_opaque_uncharge(op->store, left * io_opaque_extent_bytes);
			return -ENOMEM;
		}
		left--;
		percpu_counter_inc(&op->store->extents);
		memcpy(copy, extent, offsetof(struct io_opaque_extent, owner));
		copy->embedded = false;
		copy->pooled = !!op->store->chunk_pool;
		copy->secondary = false;
	io_opaque_backing_get(copy->backing);
		copy->start = first - op->offset;
		copy->offset += first - extent->start;
		copy->length = last - first;
		if (op->data->extent_indexed)
			io_opaque_builder_index_append(op->store, op->data, copy);
		else {
			io_opaque_extent_owner(copy, op->data);
			list_add_tail(&copy->list, &op->data->extents);
		}
	}
	op->data->length = ret;
	return ret;
}
static void io_opaque_boundary_put(struct io_opaque_req *op)
{
	if (op->boundary_reserved) {
		io_opaque_standalone_put(op->store, op->boundary_reserved);
		op->boundary_reserved = NULL;
	}
}

/* A preceding decision may split the arm's initial retained boundary. */
static void io_opaque_recv_split(struct io_opaque_stream *stream,
				 struct io_opaque_extent *left,
				 struct io_opaque_extent *right)
{
	struct io_opaque_req *arm = stream->recv_arm;

	if (arm && arm->recv_extent == left && right->start <= arm->offset + arm->progress)
		arm->recv_extent = right;
}

/*
 * Non-cursor requests use the request-local walk. A multishot cursor crossed
 * an unlock, so each step re-proves that pointer; a proof is never reused
 * across arms, and the cursor path does not walk from the head.
 */

static u64 io_opaque_dense_left(struct io_opaque_req *op);
static struct io_opaque_req *io_opaque_capture_keep(struct io_opaque_stream *stream);
static struct io_opaque_extent *io_opaque_capture_tail(struct io_opaque_stream *stream);
static struct page *io_opaque_capture_alloc_page(void);

/* Bytes a copied backing (an order-0 page or a dense folio) still has room for. */
static u32 io_opaque_backing_room(const struct io_opaque_backing *backing)
{
	u32 size = page_size(backing->page);

	return backing->filled < size ? size - backing->filled : 0;
}

/* The dense pool's folio size, or 0 without one. */
static u32 io_opaque_dense_folio(struct io_opaque_store *store)
{
	return store->dense_inventory ? PAGE_SIZE << store->dense_inventory->order : 0;
}

/*
 * What io_opaque_copy_page() took, for io_opaque_copy_page_put(): the page,
 * its charge, always page_size(page) once taken, and how much of that came
 * from the request's reservation. After -ENOBUFS, @need is the budget the
 * copy waits for: PAGE_SIZE, or a dense folio's size.
 */
struct io_opaque_copy_take {
	struct page *page;
	u32 charged;
	u32 reserved;
	u32 need;
};

static void io_opaque_copy_page_put(struct io_opaque_store *store, struct io_opaque_req *op,
				    struct io_opaque_copy_take *t);

/* Charge @size more: from a dense @op's reservation if it holds that much, else the store. */
static bool io_opaque_copy_charge(struct io_opaque_store *store, struct io_opaque_req *op,
				  bool dense, u32 size, struct io_opaque_copy_take *t)
{
	if (dense && op->create_reserved >= size) {
		op->create_reserved -= size;
		t->reserved += size;
	} else if (!io_opaque_charge(store, size, true)) {
		return false;
	}
	t->charged += size;
	return true;
}

static void io_opaque_copy_uncharge(struct io_opaque_store *store, struct io_opaque_req *op,
				    struct io_opaque_copy_take *t)
{
	if (t->reserved)
		op->create_reserved += t->reserved;
	if (t->charged > t->reserved)
		io_opaque_uncharge(store, t->charged - t->reserved);
	t->charged = 0;
	t->reserved = 0;
}

/* A folio for dense @op: its cache, refilled in bulk on the @head path, or the pool. */
static struct page *io_opaque_take_folio(struct io_opaque_store *store,
					 struct io_opaque_req *op, bool head)
{
	unsigned int order = store->dense_inventory->order;

	if (head && !op->nr_dense_folios) {
		u64 want = min_t(u64, io_opaque_dense_left(op) >> (PAGE_SHIFT + order),
				 ARRAY_SIZE(op->dense_folios));

		op->nr_dense_folios = io_opaque_inventory_take_bulk_order(store, order,
									  op->dense_folios, want);
	}
	if (op->nr_dense_folios)
		return op->dense_folios[--op->nr_dense_folios];
	return io_opaque_inventory_take_order(store, order);
}

/*
 * An order-0 page: a dense @op's cache, refilled in bulk on the @head path,
 * or the pool. A dense object reaches here for its tail (under one folio
 * left), so the bulk is the tail's pages; or when it could not have a folio
 * (no dense pool, budget, or an empty dense pool), and then up to 16 as
 * before the dense pool existed.
 */
static struct page *io_opaque_take_page(struct io_opaque_store *store,
					struct io_opaque_req *op, bool dense, bool head)
{
	if (dense && head && !op->nr_dense_pages) {
		u64 want = min_t(u64, io_opaque_dense_left(op) >> PAGE_SHIFT,
				 ARRAY_SIZE(op->dense_pages));

		op->nr_dense_pages = io_opaque_inventory_take_bulk(store, op->dense_pages, want);
	}
	if (dense && op->nr_dense_pages)
		return op->dense_pages[--op->nr_dense_pages];
	return io_opaque_inventory_take(store);
}

/*
 * A fresh, charged page for a copy, in @t. Without a dense RECV_OBJECT this
 * is one PAGE_SIZE charge and one order-0 take, as always. A dense one:
 * - the @head (capture) path first makes its one reservation of the object's
 *   remaining pages, best effort;
 * - while a whole dense folio of the object remains, a folio charged its
 *   size; a folio charge that does not fit, or an empty dense pool, falls
 *   back to an order-0 page (rev 4 §7.5);
 * - otherwise an order-0 page charged PAGE_SIZE.
 * Charges come from the reservation while it holds them. An order-0 need
 * that finds the order-0 pool empty takes a dense folio instead, charged
 * whole. -ENOBUFS when a PAGE_SIZE charge fails, or when that folio's charge
 * does not fit but could once budget is released (@t->need is then the
 * folio's size, and a dense request's unused reservation is released: the
 * budget wait waits for it and a held prefix is returned, as for any budget
 * failure); -ENOMEM when no pool can supply a page (after
 * the single take's sweep), or the folio exceeds the receive limit.
 */
static bool io_opaque_dense_request(const struct io_opaque_store *store,
				    const struct io_opaque_req *op)
{
	return op && op->store == store && op->op == IORING_OPAQUE_RECV_OBJECT &&
		op->dense_recv && !store->rx && !store->maio &&
		!(store->config.flags & IORING_OPAQUE_CFG_MAIO) &&
		store->fixed_tables && store->inventory && store->chunk_pool;
}

/* Exact setup-inventory identity, not a guess from page flags or a plain pin. */
static bool io_opaque_dense_page(const struct io_opaque_store *store, struct page *page)
{
	const struct io_opaque_inventory *inv;
	unsigned long index;

	if (!page || compound_head(page) != page || page_pool_page_is_pp(page))
		return false;
	inv = compound_order(page) ? store->dense_inventory : store->inventory;
	index = page_private(page) - 1;
	return inv && inv->order == compound_order(page) && index < inv->nr &&
		inv->entries[index].page == page;
}

static int io_opaque_copy_page(struct io_opaque_store *store, struct io_opaque_req *op,
			       bool head, struct io_opaque_copy_take *t)
{
	bool dense = op && op->dense_recv;
	u32 folio;
	struct page *page = NULL;

	memset(t, 0, sizeof(*t));
	/* Reject inconsistent internal state before charging or taking a provider page. */
	if (op && !io_opaque_dense_request(store, op))
		return -EOPNOTSUPP;
	folio = dense ? io_opaque_dense_folio(store) : 0;
	if (store->maio) {
		u64 off;

		t->need = PAGE_SIZE;
		if (!io_opaque_copy_charge(store, op, false, PAGE_SIZE, t))
			return -ENOBUFS;
		page = io_zcrx_maio_copy_page(store->maio, &off);
		if (!page) {
			io_opaque_copy_uncharge(store, op, t);
			return -ENOMEM;
		}
		goto taken;
	}
	if (dense && head && !op->dense_reserve_tried) {
		u64 left = io_opaque_dense_left(op);

		op->dense_reserve_tried = true;
		if (left > PAGE_SIZE && io_opaque_charge(store, left, true)) {
			op->create_reserved = left;
		}
	}
	if (folio && io_opaque_dense_left(op) >= folio) {
		if (io_opaque_copy_charge(store, op, true, folio, t)) {
			page = io_opaque_take_folio(store, op, head);
			if (page) {
				goto taken;
			}
			io_opaque_copy_uncharge(store, op, t);
		}
	}
	t->need = PAGE_SIZE;
	if (!io_opaque_copy_charge(store, op, dense, PAGE_SIZE, t))
		return -ENOBUFS;
	if (store->inventory) {
		page = io_opaque_take_page(store, op, dense, head);
		if (!page && store->dense_inventory) {
			u32 size = PAGE_SIZE << store->dense_inventory->order;

			/* The folio first: only an existing one makes this a budget shortfall. */
			page = dense ? io_opaque_take_folio(store, op, false) :
			       io_opaque_inventory_take_order(store, store->dense_inventory->order);
			if (page && !io_opaque_copy_charge(store, op, dense, size - PAGE_SIZE, t)) {
				t->page = page;
				io_opaque_copy_page_put(store, op, t);
				if (size > io_opaque_rx_limit(store))
					return -ENOMEM;
				/*
				 * The budget wait counts this request's unused reservation
				 * as used, so with it held a folio's need might never be
				 * met. It is best effort: give it back, as a failed head
				 * reservation leaves it (a prefix holder's restore would).
				 */
				if (dense && op->create_reserved) {
					io_opaque_uncharge(store, op->create_reserved);
					op->create_reserved = 0;
				}
				t->need = size;
				return -ENOBUFS;
			}
		}
	} else if (!store->retention_reserved) {
		page = io_opaque_capture_alloc_page();
	}
	if (!page) {
		io_opaque_copy_uncharge(store, op, t);
		return -ENOMEM;
	}
taken:
	/* The backing will be charged page_size(page) at release: it must match. */
	WARN_ON_ONCE(t->charged != page_size(page));
	t->page = page;
	return 0;
}


/*
 * skb_copy_bits() for @len bytes at @offset of @skb's linear part and page
 * fragments, each piece through copy_mc_to_kernel(). A frag_list child is
 * never reached here: capture recurses into it. -EFAULT, as skb_copy_bits()
 * gives, if the range is outside the head and fragments or a copy was cut
 * short; the caller then appends nothing.
 */
static int io_opaque_skb_copy(const struct sk_buff *skb, u32 offset, void *to, u32 len)
{
	u32 head = skb_headlen(skb), start = head, n;
	int i;

	if (len > skb_pagelen(skb) || offset > skb_pagelen(skb) - len)
		return -EFAULT;
	if (offset < head) {
		n = min(head - offset, len);
		if (copy_mc_to_kernel(to, skb->data + offset, n))
			return -EFAULT;
		to += n;
		offset += n;
		len -= n;
	}
	for (i = 0; len && i < skb_shinfo(skb)->nr_frags; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
		u32 size = skb_frag_size(frag), p_off, p_len, copied;
		struct page *p;

		if (offset >= start + size) {
			start += size;
			continue;
		}
		n = min(start + size - offset, len);
		skb_frag_foreach_page(frag, skb_frag_off(frag) + offset - start, n,
				      p, p_off, p_len, copied) {
			void *vaddr = kmap_local_page(p);
			unsigned long left = copy_mc_to_kernel(to + copied, vaddr + p_off, p_len);

			kunmap_local(vaddr);
			if (left)
				return -EFAULT;
		}
		to += n;
		offset += n;
		len -= n;
		start += size;
	}
	return 0;
}

/*
 * @len bytes at @offset of @skb into @page, a page or a folio's head, at
 * byte @pos: one subpage at a time, each through io_opaque_skb_copy().
 */
static int io_opaque_copy_to_backing(struct page *page, u32 pos, const struct sk_buff *skb,
				     u32 offset, u32 len)
{
	u64 size = page_size(page);

	if (pos > size || len > size - pos)
		return -EFAULT;
	while (len) {
		u32 n = min_t(u32, len, PAGE_SIZE - offset_in_page(pos));
		void *to = kmap_local_page(page + (pos >> PAGE_SHIFT));
		int ret = io_opaque_skb_copy(skb, offset, to + offset_in_page(pos), n);

		kunmap_local(to);
		if (ret)
			return ret;
		pos += n;
		offset += n;
		len -= n;
	}
	return 0;
}

/*
 * Undo io_opaque_copy_page() for a page that was not appended: back to a
 * dense request's cache of its order, or its pool; then the charge.
 */
static void io_opaque_copy_page_put(struct io_opaque_store *store, struct io_opaque_req *op,
				    struct io_opaque_copy_take *t)
{
	struct page *page = t->page;
	bool dense = op && op->dense_recv && store->inventory;

	if (store->maio) {
		io_zcrx_maio_page_put(store->maio, page);
		io_opaque_copy_uncharge(store, op, t);
		t->page = NULL;
		return;
	}
	if (dense && compound_order(page) &&
	    op->nr_dense_folios < ARRAY_SIZE(op->dense_folios))
		op->dense_folios[op->nr_dense_folios++] = page;
	else if (dense && !compound_order(page) &&
		 op->nr_dense_pages < ARRAY_SIZE(op->dense_pages))
		op->dense_pages[op->nr_dense_pages++] = page;
	else if (store->inventory)
		io_opaque_unit_put(store, page);
	else
		put_page(page);
	io_opaque_copy_uncharge(store, op, t);
	t->page = NULL;
}

/*
 * Give back a dense RECV_OBJECT's unused reservation and cached pages and
 * folios, each to its own pool. Idempotent: at restore, and unconditionally
 * at cleanup (cancellation, close, ring exit and store death all reach it),
 * while the request still holds its store.
 */
static void io_opaque_dense_unreserve(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;

	if (op->op != IORING_OPAQUE_RECV_OBJECT)
		return;
	while (op->nr_dense_pages) {
		struct page *page = op->dense_pages[--op->nr_dense_pages];

		if (store->inventory)
			io_opaque_unit_put(store, page);
		else
			put_page(page);
	}
	while (op->nr_dense_folios)
		io_opaque_unit_put(store, op->dense_folios[--op->nr_dense_folios]);
	if (op->create_reserved) {
		io_opaque_uncharge(store, op->create_reserved);
		op->create_reserved = 0;
	}
}


/* The only DENSE builder: private UNIT roots, indexed versions, no borrowed DMA. */
static int io_opaque_dense_append(struct io_opaque_req *op, struct page *page, u32 pos, u32 len, bool stable)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_extent *tail, *extent;

	/* Failure consumes no page reference and creates no UNIT metadata. */
	if (!io_opaque_dense_request(store, op) || !op->data ||
	    !io_opaque_dense_page(store, page))
		return -EOPNOTSUPP;
	if (!len || pos > page_size(page) || len > page_size(page) - pos)
		return -EIO;
	tail = io_opaque_data_first(op->data);
	if (!op->data->extent_indexed) {
		if (op->data->owned || !store->chunk_pool)
			return -EIO;
		io_opaque_builder_index_init(store, op->data);
	}
	if (op->data->nr)
		tail = io_opaque_chain_at(op->data, op->data->last);
	if (tail && tail->backing->page == page &&
	    tail->offset + tail->length == pos) {
		if (tail->backing->ref != IO_OPAQUE_REF_UNIT ||
		    tail->backing->area || !tail->backing->copied)
			return -EIO;
		tail->length += len;
		tail->backing->block_private &= stable;
		tail->backing->content_stable &= stable;
		extent = tail;
	} else {
		extent = io_opaque_extent_new_owned(store, op->registration, page, pos, len,
				op->progress, IO_OPAQUE_EXT_RESERVED);
		if (IS_ERR(extent))
			return PTR_ERR(extent);
		extent->backing->ref = IO_OPAQUE_REF_UNIT;
		extent->backing->copied = true;
		extent->backing->block_private = stable;
		extent->backing->content_stable = stable;
		io_opaque_builder_index_append(store, op->data, extent);
		op->data->charge += extent->backing->charge;
		op->data->chunks++;
	}
	extent->backing->filled = pos + len;
	op->progress += len;
	op->data->length += len;
	atomic64_add(len, &store->copied);
	return len;
}

/* Copy one validated undecided extent, and detach only the copied prefix. */
static int io_opaque_dense_claim(struct io_opaque_req *op, struct io_opaque_extent *x,
				u64 end, struct io_opaque_registration *registration)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_stream *stream = op->stream;
	struct io_opaque_extent *tail = io_opaque_chain_at(op->data, op->data->last);
	struct io_opaque_copy_take t = {};
	struct page *page;
	u32 pos = 0, len, done = 0;
	bool stable = !x->backing->area &&
		(x->backing->content_stable || x->backing->block_private);
	int ret;

	if (!io_opaque_dense_request(store, op))
		return -EOPNOTSUPP;
	if (x->start >= end || !x->length ||
	    !x->backing->page || x->offset > page_size(x->backing->page) ||
	    x->length > page_size(x->backing->page) - x->offset)
		return -EIO;
	if (tail && tail->backing->copied &&
	    io_opaque_backing_room(tail->backing)) {
		if (tail->backing->ref != IO_OPAQUE_REF_UNIT || tail->backing->area ||
		    !io_opaque_dense_page(store, tail->backing->page))
			return -EIO;
		page = tail->backing->page;
		pos = tail->backing->filled;
	} else {
		ret = io_opaque_copy_page(store, op, false, &t);
		if (ret) {
			stream->need_bytes = t.need;
			return ret;
		}
		page = t.page;
	}
	len = min_t(u64, min_t(u64, x->length, end - x->start), page_size(page) - pos);
	if (len < x->length) {
		struct io_opaque_extent *right = io_opaque_split_checked(store, x,
				x->start + len, op->boundary_reserved, registration, true);

		op->boundary_reserved = NULL;
		if (IS_ERR(right)) {
			ret = PTR_ERR(right);
			goto fail;
		}
		io_opaque_recv_split(stream, x, right);
	}
	while (done < len) {
		u32 src = x->offset + done, dst = pos + done;
		u32 n = min3(len - done, (u32)(PAGE_SIZE - offset_in_page(src)),
			     (u32)(PAGE_SIZE - offset_in_page(dst)));
		void *to = kmap_local_page(page + (dst >> PAGE_SHIFT));
		void *from = kmap_local_page(x->backing->page + (src >> PAGE_SHIFT));
		unsigned long left = copy_mc_to_kernel(to + offset_in_page(dst),
						from + offset_in_page(src), n);

		kunmap_local(from);
		kunmap_local(to);
		if (left) {
			ret = -EFAULT;
			goto fail;
		}
		done += n;
	}
	ret = io_opaque_dense_append(op, page, pos, len, stable);
	if (ret < 0)
		goto fail;
	if (!io_opaque_stream_remove_checked(stream, x, io_opaque_stream_index(stream, x),
					    x->start + x->length))
		return -EIO;
	stream->undecided -= len;
	io_opaque_extent_free(store, x);
	return len;
fail:
	if (t.page)
		io_opaque_copy_page_put(store, op, &t);
	return ret;
}

static int io_opaque_take_step(struct io_opaque_req *op,
			       struct io_opaque_registration *registration, bool use_cursor)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_opaque_stream_walk walk = io_opaque_stream_walk_begin(stream);
	struct io_opaque_extent *search;
	bool prevalidated = false;
	u64 off = op->offset + op->progress;
	u64 end = op->offset + op->length;

	if (!io_opaque_stream_check(stream))
		return -EIO;
	if (op->op == IORING_OPAQUE_RECV_OBJECT && op->store->chunk_pool &&
	    !op->data->extent_indexed && !op->data->owned)
		io_opaque_builder_index_init(op->store, op->data);
	/* TAKE keeps its prefix; DISCARD may recycle a cut as it makes progress. */
	if (!use_cursor && op->op == IORING_OPAQUE_RECV_OBJECT &&
	    op->store->chunk_pool && !op->progress && off < stream->next &&
	    !op->boundary_reserved) {
		struct io_opaque_extent *e;
		bool need = end > stream->next;

		for (e = io_opaque_stream_first(stream); e; e = io_opaque_stream_next(stream, e)) {
			if (!io_opaque_stream_walk_valid(stream, &walk, e, false))
				return -EIO;
			if (e->start >= end)
				break;
			if (end < e->start + e->length) {
				need = true;
				break;
			}
		}
		if (need) {
			op->boundary_reserved = io_opaque_standalone_get(op->store, registration);
			if (!op->boundary_reserved)
				return -ENOMEM;
		}
		prevalidated = true;
	}
	walk = io_opaque_stream_walk_begin(stream);
	search = io_opaque_stream_first(stream);
	while (off < end && off < stream->next) {
		struct io_opaque_extent *extent, *found = NULL;
		u64 last, previous_end = walk.end;
		u32 previous = walk.previous;

		if (use_cursor) {
			extent = op->recv_extent;
			if (extent) {
				if (!io_opaque_stream_extent_valid(stream, extent))
					return -EIO;
				if (extent->start <= off &&
				    off < extent->start + extent->length)
					found = extent;
			}
		} else {
			for (extent = search; extent;
			     extent = io_opaque_stream_next(stream, extent)) {
				previous = walk.previous;
				previous_end = walk.end;
				if (!io_opaque_stream_walk_valid(stream, &walk, extent,
								 prevalidated))
					return -EIO;
				if (extent->start + extent->length <= off)
					continue;
				if (extent->start <= off)
					found = extent;
				break;
			}
		}
		if (!found) {
			io_opaque_boundary_put(op);
			return -ENODATA;
		}
		extent = found;
		if (extent->start < off) {
			extent = io_opaque_split_checked(op->store, extent, off, NULL,
							 registration, true);
			if (IS_ERR(extent)) {
				io_opaque_boundary_put(op);
				return PTR_ERR(extent);
			}
			io_opaque_recv_split(stream, found, extent);
			/* The shortened left record stays in the stream. */
			previous = walk.previous;
			previous_end = off;
		}
		if (op->op == IORING_OPAQUE_RECV_OBJECT && op->dense_recv) {
			int claimed = io_opaque_dense_claim(op, extent, end, registration);

			if (claimed < 0)
				return claimed;
			if (!claimed)
				return -EIO;
			off += claimed;
			walk.previous = previous;
			walk.end = previous_end;
			walk.index = previous == IO_OPAQUE_CHAIN_END ? stream->first :
				io_opaque_stream_at(stream, previous)->next;
			search = io_opaque_stream_at(stream, walk.index);
			continue;
		}
		last = min(end, extent->start + extent->length);
		if (last < extent->start + extent->length) {
			struct io_opaque_extent *right;

			right = io_opaque_split_checked(op->store, extent, last,
							op->boundary_reserved, registration, true);
			op->boundary_reserved = NULL;
			if (IS_ERR(right)) {
				/* Undo the first boundary before reporting exhaustion. */
				if (extent != found) {
					if (stream->store->chunk_pool &&
					    !io_opaque_stream_remove_checked(stream, extent,
						io_opaque_stream_index(stream, extent),
						extent->start + extent->length))
						return -EIO;
					found->length += extent->length;
					if (stream->recv_arm &&
					    stream->recv_arm->recv_extent == extent)
						stream->recv_arm->recv_extent = found;
					io_opaque_extent_free(op->store, extent);
				}
				return PTR_ERR(right);
			}
			io_opaque_recv_split(stream, extent, right);
		}
		{
			struct io_opaque_extent *next = io_opaque_stream_next(stream, extent);

			/* Save the forward cursor before removal frees the record. */
			if (!use_cursor)
				search = next;
			if (stream->store->chunk_pool &&
			    !io_opaque_stream_remove_checked(stream, extent,
					io_opaque_stream_index(stream, extent), last))
				return -EIO;
			if (stream->recv_arm && stream->recv_arm->recv_extent == extent)
				stream->recv_arm->recv_extent = next;
		}
		if (!use_cursor) {
			walk.previous = previous;
			walk.end = previous_end;
			walk.index = stream->store->chunk_pool ?
				(previous == IO_OPAQUE_CHAIN_END ? stream->first :
				 io_opaque_stream_at(stream, previous)->next) :
				IO_OPAQUE_CHAIN_END;
		}
		stream->undecided -= last - off;
		if (op->op == IORING_OPAQUE_RECV_OBJECT) {
			struct io_opaque_extent *tail;

			tail = op->data->extent_indexed ?
				io_opaque_chain_at(op->data, op->data->last) :
				list_last_entry_or_null(&op->data->extents,
							struct io_opaque_extent, list);
			if (!tail || tail->backing != extent->backing) {
				op->data->charge += extent->backing->charge;
				op->data->chunks++;
			}
			if (extent->secondary)
				op->data->chunks++;
			extent->start -= op->offset;
			if (op->data->extent_indexed) {
				if (!stream->store->chunk_pool)
					list_del_init(&extent->list);
				io_opaque_builder_index_append(op->store, op->data, extent);
			} else {
				io_opaque_extent_owner(extent, op->data);
				list_move_tail(&extent->list, &op->data->extents);
			}
			op->data->length += last - off;
		} else {
			io_opaque_extent_free(op->store, extent);
		}
		op->progress += last - off;
		off = last;
	}
	if (off == end)
		io_opaque_boundary_put(op);
	return off == end;
}

static int io_opaque_take_owned(struct io_opaque_req *op,
				struct io_opaque_registration *registration)
{
	return io_opaque_take_step(op, registration, false);
}

static int io_opaque_recv_stream_take(struct io_opaque_req *op)
{
	lockdep_assert_held(&op->stream->lock);
	return io_opaque_take_step(op, op->registration, true);
}
/* Validate the entire prospective batch, not just each member against the gap. */
static bool io_opaque_restore_valid(struct io_opaque_req *op,
				    struct io_opaque_extent *position)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_opaque_data *data = op->data;
	struct io_opaque_extent *extent;
	u64 previous_end = 0, bytes = 0, undecided;
	u32 count = 0, capacity = op->store->nr_chunk_pool - stream->owned;

	if (data->owned > capacity ||
	    check_add_overflow(stream->undecided, data->length, &undecided))
		return io_opaque_stream_corrupt(stream);
	for (extent = io_opaque_data_first(data); extent;
	     extent = io_opaque_data_next(data, extent)) {
		u64 start, end;

		if (count >= capacity ||
		    check_add_overflow(extent->start, op->offset, &start) ||
		    check_add_overflow(start, (u64)extent->length, &end) ||
		    (count && start < previous_end) ||
		    check_add_overflow(bytes, (u64)extent->length, &bytes) ||
		    !io_opaque_stream_insertion(stream, extent, position, start))
			return io_opaque_stream_corrupt(stream);
		previous_end = end;
		count++;
	}
	return (count == data->owned && (!data->extent_indexed || count == data->nr) &&
		bytes == data->length) || io_opaque_stream_corrupt(stream);
}

/* Failure leaves this record and the remaining private prefix owned by data. */
static bool io_opaque_restore_insert(struct io_opaque_req *op,
					       struct io_opaque_extent *extent,
					       struct io_opaque_extent *before)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_opaque_data *data = op->data;
	u64 start;
	bool valid;
	valid = data->owned && (!data->extent_indexed || data->nr) &&
		extent == io_opaque_data_first(data) &&
		READ_ONCE(extent->owner) == data &&
		!check_add_overflow(extent->start, op->offset, &start) &&
		io_opaque_stream_insertion(stream, extent, before, start);
	if (io_opaque_stream_bad_mutation(stream, valid))
		return false;
	if (data->extent_indexed) {
		data->first = extent->next;
		if (!--data->nr)
			data->last = IO_OPAQUE_CHAIN_END;
	} else {
		list_del_init(&extent->list);
	}
	extent->start = start;
	io_opaque_extent_owner(extent, NULL);
	/* Nothing fallible remains after detaching the private record. */
	io_opaque_stream_link(stream, extent, before);
	return true;
}

/* An unsuccessful KEEP returns its private prefix to the undecided stream. */
static void io_opaque_restore(struct io_opaque_req *op)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_opaque_extent *extent, *next;
	struct list_head *before = &stream->extents;

	lockdep_assert_held(&stream->lock);
	io_opaque_boundary_put(op);
	io_opaque_dense_unreserve(op);
	if (!op->data || stream->closed)
		return;
	if (op->store->chunk_pool && !op->data->extent_indexed &&
	    !io_opaque_builder_valid(op->store, op->data)) {
		io_opaque_stream_corrupt(stream);
		return;
	}
	if (op->data->extent_indexed && io_opaque_chain_validate(op->data)) {
		io_opaque_stream_corrupt(stream);
		return; /* No bytes were restored; do not increase undecided. */
	}
	if (op->store->chunk_pool) {
		struct io_opaque_extent *position;
		struct io_opaque_stream_walk walk = io_opaque_stream_walk_begin(stream);

		if (!io_opaque_stream_check(stream))
			return;
		for (position = io_opaque_stream_first(stream); position;
		     position = io_opaque_stream_next(stream, position)) {
			if (!io_opaque_stream_walk_valid(stream, &walk, position, false))
				return;
			if (position->start > op->offset)
				break;
		}
		if (!io_opaque_restore_valid(op, position))
			return;
		extent = io_opaque_data_first(op->data);
		while (extent) {
			u32 length = extent->length;

			next = io_opaque_data_next(op->data, extent);
			/* Failure retains the rest of the prefix and its conservative quota. */
			if (!io_opaque_restore_insert(op, extent, position))
				return;
			stream->undecided += length;
			op->data->length -= length;
			extent = next;
		}
		op->data->first = op->data->last = IO_OPAQUE_CHAIN_END;
		op->data->chain_validated = false;
		op->data->nr = 0;
		op->data->length = 0;
		op->data->charge = 0;
		op->data->chunks = 0;
		op->progress = 0;
		return;
	}
	/* Assembly can have converted the private prefix before publish fails. */
	if (op->data->extent_indexed) {
		extent = io_opaque_data_first(op->data);
		while (extent) {
			next = io_opaque_data_next(op->data, extent);
			list_add_tail(&extent->list, &op->data->extents);
			extent = next;
		}
		op->data->extent_indexed = false;
		op->data->chain_validated = false;
		op->data->first = op->data->last = IO_OPAQUE_CHAIN_END;
		op->data->chain_store = NULL;
		op->data->nr = 0;
	}
	if (!op->data->length)
		return;
	list_for_each_entry(extent, &stream->extents, list) {
		if (extent->start > op->offset) {
			before = &extent->list;
			break;
		}
	}
	list_for_each_entry_safe(extent, next, &op->data->extents, list) {
		extent->start += op->offset;
		io_opaque_extent_owner(extent, NULL);
		list_move_tail(&extent->list, before);
	}
	stream->undecided += op->data->length;
	op->data->length = 0;
	op->data->charge = 0;
	op->data->chunks = 0;
	op->progress = 0;
}

static u64 io_opaque_dense_left(struct io_opaque_req *op)
{
	struct io_opaque_extent *tail;
	u64 left = op->length - op->progress;

	tail = op->data->extent_indexed ? io_opaque_chain_at(op->data, op->data->last) :
		list_last_entry_or_null(&op->data->extents, struct io_opaque_extent, list);
	if (tail && tail->backing->copied &&
	    tail->offset + tail->length == tail->backing->filled) {
		u32 room = page_size(tail->backing->page) - tail->backing->filled;

		left -= min_t(u64, left, room);
	}
	return ALIGN(left, PAGE_SIZE);
}

static bool io_opaque_overlap(u64 a, u64 alen, u64 b, u64 blen)
{
	return a < b + blen && b < a + alen;
}

/* The original suffix stays claimed even after its reported cursor advances. */
static bool io_opaque_recv_overlap(struct io_opaque_stream *stream, u64 off, u32 len)
{
	return stream->recv_arm && off + len > stream->recv_arm->recv_start;
}

static void io_opaque_recv_stream_wake(struct io_opaque_stream *stream, bool readable)
{
	struct io_opaque_req *op = stream->recv_arm;
	lockdep_assert_held(&stream->lock);
	if (!op)
		return;
	if (!readable && op->offset >= stream->next && !stream->eof &&
	    !stream->error && !stream->closed && !READ_ONCE(op->store->dead))
		return;
	scoped_guard(spinlock, &op->store->wait_lock) {
		if (op->phase != IO_OPAQUE_RANGE_WAIT || op->canceled)
			return;
		op->phase = IO_OPAQUE_QUEUED;
		op->req->io_task_work.func = io_opaque_recv_stream_work;
#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
		stream->arm_wakes++;
#endif
		io_req_task_work_add(op->req);
	}
}

static int io_opaque_range_insert(struct io_opaque_req *op)
{
	struct io_opaque_stream *stream = op->stream;
	struct rb_node **link = &stream->decisions.rb_root.rb_node, *parent = NULL;
	struct io_opaque_req *other;
	bool leftmost = true;

	if (io_opaque_recv_overlap(stream, op->offset, op->length))
		return -EBUSY;
	while (*link) {
		parent = *link;
		other = rb_entry(parent, struct io_opaque_req, decision);
		if (io_opaque_overlap(op->offset, op->length, other->offset, other->length))
			return -EBUSY;
		if (op->offset < other->offset) {
			link = &parent->rb_left;
		} else {
			link = &parent->rb_right;
			leftmost = false;
		}
	}
	list_for_each_entry(other, &stream->reads, read)
		if (io_opaque_overlap(op->offset, op->length, other->offset, 1))
			return -EBUSY;
	rb_link_node(&op->decision, parent, link);
	rb_insert_color_cached(&op->decision, &stream->decisions, leftmost);
	return 0;
}

/*
 * What a version that a take assembles holds of the store at the least, if it is of @pages bytes
 * of pages in @chunks chunks: the pages, and the blocks that its chunks sit in, one for each
 * IO_OPAQUE_BLOCK_CHUNKS of them. Capture stops at the capture limit, and a take whose version
 * holds more than that of it can never be completed, even in an empty store. It is refused where
 * it is made and not left to wait for what cannot come: the check counted pages only, and a take
 * that needed the last page and a block was accepted, failed, and was accepted again.
 */
static u64 io_opaque_keep_bytes(struct io_opaque_store *store, u64 pages, u64 chunks)
{
	if (store->chunk_pool)
		return pages;
	return pages + DIV_ROUND_UP(chunks, IO_OPAQUE_BLOCK_CHUNKS) * (u64)io_opaque_block_bytes;
}

/* Validate a blocked TAKE without taking and restoring its retained prefix. */
static int io_opaque_defer_take(struct io_opaque_req *op)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_opaque_extent *extent, *tail = NULL;
	struct io_opaque_stream_walk walk = io_opaque_stream_walk_begin(stream);
	u64 off = op->offset, end = min(off + op->length, stream->next);
	u64 charge = 0, chunks = 0, left;

	if (stream->corrupt)
		return -EIO;
	/* Allocation backoff can leave an already private prefix in place. */
	if (op->progress)
		return 0;
	if (!io_opaque_stream_check(stream))
		return -EIO;
	for (extent = io_opaque_stream_first(stream); extent;
	     extent = io_opaque_stream_next(stream, extent)) {
		if (!io_opaque_stream_walk_valid(stream, &walk, extent, false))
			return -EIO;
		if (extent->start + extent->length <= off)
			continue;
		if (extent->start > off)
			break;
		if (!tail || tail->backing != extent->backing) {
			charge += extent->backing->charge;
			chunks++;
		}
		if (extent->secondary)
			chunks++;
		tail = extent;
		off = min(end, extent->start + extent->length);
		if (off == end)
			break;
	}
	if (off < end)
		return -ENODATA;
	left = op->length - (off - op->offset);
	if (tail && tail->backing->copied &&
	    tail->offset + tail->length == tail->backing->filled)
		left -= min_t(u64, left, page_size(tail->backing->page) - tail->backing->filled);
	left = ALIGN(left, PAGE_SIZE);
	return io_opaque_keep_bytes(op->store, charge + left, chunks + left / PAGE_SIZE) >
	       io_opaque_rx_limit(op->store) ? -ENOBUFS : 0;
}

static void io_opaque_stream_process(struct io_opaque_stream *stream,
				     struct io_opaque_registration *registration)
{
	struct io_opaque_req *op, *next;
	struct rb_node *node, *after;
	int ret;

	io_opaque_recv_stream_wake(stream, false);
	list_for_each_entry_safe(op, next, &stream->reads, read) {
		ret = stream->closed ? -ECANCELED :
			op->op == IORING_OPAQUE_AVAILABLE ?
			io_opaque_unclassified(stream, op->offset, op->length) :
			io_opaque_snapshot_owned(op, registration);
		if (!ret && !stream->eof && !stream->closed && !stream->error)
			continue;
		list_del_init(&op->read);
		if (!ret && stream->error)
			ret = stream->error;
		io_opaque_queue_ready(op, ret);
	}
	for (node = rb_first_cached(&stream->decisions); node; node = after) {
		op = rb_entry(node, struct io_opaque_req, decision);
		after = rb_next(node);
		if (op->op == IORING_OPAQUE_RECV_OBJECT &&
		    op->offset + op->length > stream->next &&
		    !op->dense_recv && stream->collector &&
		    stream->collector->phase == IO_OPAQUE_BUDGET_POLL &&
		    !stream->closed && !stream->eof && !stream->error) {
			ret = io_opaque_defer_take(op);
		} else {
			u64 before = op->progress;

			ret = stream->closed ? -ECANCELED : io_opaque_take_owned(op, registration);
			if (op->op == IORING_OPAQUE_DISCARD)
				stream->retained_discard_bytes += op->progress - before;
		}
		if (!ret && op->op == IORING_OPAQUE_RECV_OBJECT) {
			u64 dense = io_opaque_dense_left(op);

			if (io_opaque_keep_bytes(op->store, op->data->charge + dense,
						 op->data->chunks + dense / PAGE_SIZE) >
			    io_opaque_rx_limit(op->store))
				ret = -ENOBUFS;
		}
		if (!ret && !stream->eof && !stream->closed && !stream->error)
			continue;
		rb_erase_cached(node, &stream->decisions);
		RB_CLEAR_NODE(node);
		if (!ret)
			ret = stream->error ?: -ENODATA;
		if (ret < 0 && op->op == IORING_OPAQUE_RECV_OBJECT)
			io_opaque_restore(op);
		io_opaque_queue_ready(op, ret == 1 ? op->length : ret);
	}
	io_opaque_hold_update(stream);
}

/* Only the earliest undecided range is consulted on the capture hot path. */
static struct io_opaque_req *io_opaque_next_decision(struct io_opaque_stream *stream)
{
	struct rb_node *node = rb_first_cached(&stream->decisions);

	return node ? rb_entry(node, struct io_opaque_req, decision) : NULL;
}

/* Undecided bytes are collected only when nothing is pending or a request needs later bytes. */
static bool io_opaque_collect_demand(struct io_opaque_stream *stream)
{
	struct io_opaque_req *op = io_opaque_next_decision(stream);

	lockdep_assert_held(&stream->lock);
	return (!stream->hold && !stream->undecided) || !list_empty(&stream->reads) ||
	       (stream->recv_arm && stream->recv_arm->offset >= stream->next) ||
	       (op && op->offset > stream->next);
}

static struct io_opaque_req *io_opaque_capture_keep(struct io_opaque_stream *stream)
{
	struct io_opaque_req *op = io_opaque_next_decision(stream);

	if (op && (op->op == IORING_OPAQUE_RECV_OBJECT ||
		   op->op == IORING_OPAQUE_RECV_DATAGRAM) && stream->next >= op->offset &&
	    stream->next < op->offset + op->length)
		return op;
	return NULL;
}

static struct io_opaque_extent *io_opaque_capture_tail(struct io_opaque_stream *stream)
{
	struct io_opaque_req *op = io_opaque_capture_keep(stream);
	struct list_head *list = op ? &op->data->extents : &stream->extents;

	if (op && op->data->extent_indexed)
		return io_opaque_chain_at(op->data, op->data->last);
	if (!op)
		return io_opaque_stream_last(stream);
	return list_last_entry_or_null(list, struct io_opaque_extent, list);
}

/*
 * Whether the reference that @skb holds to @page is a page pool fragment
 * reference. That is what the stack drops for a page pool page of an skb that is
 * marked for recycling, see skb_page_unref(). It takes any other page of the
 * skb by a page reference.
 */
static bool io_opaque_pp_page(const struct sk_buff *skb, struct page *page)
{
	return IS_ENABLED(CONFIG_PAGE_POOL) && skb->pp_recycle &&
	       page_pool_page_is_pp(compound_head(page));
}

/* A copied snapshot is coherent only when the stack excludes external writers. */
static bool io_opaque_capture_stable(struct sk_buff *skb, struct page *page)
{
	if (skb_zcopy(skb) || skb_has_shared_frag(skb))
		return false;
	if (PageSlab(compound_head(page)))
		return true;
	/* Plain non-slab pages have no trustworthy origin after pool detachment. */
	if (!page_pool_page_is_pp(compound_head(page)) || !io_opaque_pp_page(skb, page))
		return false;
	if (static_branch_unlikely(&page_pool_mem_providers) &&
	    io_zcrx_maio_pool_area_page(page))
		return false;
	return !folio_test_anon(page_folio(page)) && !folio_mapping(page_folio(page));
}

/*
 * Note that a store without an instance holds a page of the area of one. The
 * instance opens every receive queue of its device, so the page pool of a queue
 * gives the pages of the area to the driver, and an skb from the queue carries them.
 * The store holds such a page by a pool reference, as it holds the page of any pool
 * (io_opaque_retain()), and the process that maps the area can write it. The managed
 * sends of the store are marked from then on, as those of a bound store are
 * (io_opaque_send_ubuf_flags()). Set once: the mark is the store's, not the object's,
 * and a store does not go back.
 *
 * The look asks send_ubuf_flags, which the sends read, and not maio_pages, and sets both.
 * A capture that finds the store marked goes on to publish an object that the sends of
 * the store will send, and it has found there what they will read, with no order between
 * two flags to give it.
 *
 * The caller's skb holds a pool reference to @page. That keeps its pool, and with it
 * the instance and its area, for the look. A page that an unmarked skb holds by a
 * plain reference is not looked at, because the pool can let go of it at any time.
 */
static void io_opaque_note_area_page(struct io_opaque_store *store, struct page *page)
{
	/* The key is off until a pool binds a provider, so a host that has none pays a branch. */
	if (IS_ENABLED(CONFIG_PAGE_POOL) && static_branch_unlikely(&page_pool_mem_providers) &&
	    !READ_ONCE(store->send_ubuf_flags) && io_zcrx_maio_pool_area_page(page)) {
		WRITE_ONCE(store->send_ubuf_flags, SKBFL_SHARED_FRAG);
		WRITE_ONCE(store->maio_pages, true);
	}
}

/*
 * Decide how a store holds a page that an skb carries. Return false if the
 * capture must copy the bytes.
 *
 * A store without an instance holds a page pool page of an skb that is marked
 * for recycling by a page pool fragment reference, and every other page by a
 * page reference. The skb holds a reference of the same kind, and its pool
 * reference keeps the pool fields of the page stable while the store takes its
 * own. The last release hands the page back to its pool, wherever the skb is by
 * then. A page reference would make the pool give the page up when the skb is
 * freed before the store lets go. A page of the area of a MAIO instance, which a
 * pool of the instance owns, is one that the process that maps the area can write,
 * and the store notes it (io_opaque_note_area_page()).
 *
 * A reference of the pool keeps the pool alive for as long as an object holds
 * it. After the device is removed, or when its driver creates its pools again,
 * the old pool stays until the objects that hold its pages are freed, and the
 * page pool code warns of a stalled shutdown every minute meanwhile.
 *
 * A store with an instance keeps all the bytes that it captures in the area, so
 * that the process sees them through its mapping:
 *
 * - A page outside the area is copied. This includes a fallback page, which
 *   a pool of the instance got from the page allocator.
 * - An area page that a pool of the instance owns is held by a pool reference.
 *   The pool reference keeps the page out of the pool. When the last holder
 *   drops it, the page goes back to the pool and not to limbo. A pool
 *   reference is valid only if the skb holds one too. The pool then owns the
 *   page for as long as the skb lives, and a concurrent release cannot happen
 *   between the test and the reference. An skb that is not marked for page pool
 *   recycling holds a page reference. The pool can release the page at any
 *   time, so the page counts as an outsider page.
 * - Any other area page is held by a page reference.
 *
 * The kernel never parses the bytes of an object, and nothing in this file
 * relies on them staying constant. The process can write them through the
 * mapping. A length or a checksum is never read from them.
 */
static bool io_opaque_retain(struct io_opaque_store *store,
			     const struct sk_buff *skb, struct page *page,
			     enum io_opaque_hold *hold)
{
	u64 off;

	if (!store->maio) {
		if (io_opaque_pp_page(skb, page)) {
			*hold = IO_OPAQUE_HOLD_PP;
			io_opaque_note_area_page(store, page);
		} else {
			*hold = IO_OPAQUE_HOLD_PAGE;
		}
		return true;
	}
	if (!io_zcrx_maio_page_off(store->maio, page, &off))
		return false;
	if (skb->pp_recycle && io_zcrx_maio_page_owned(store->maio, page))
		*hold = IO_OPAQUE_HOLD_POOL;
	else
		*hold = IO_OPAQUE_HOLD_AREA;
	return true;
}

/* The kind of reference that a backing holds on a page that the capture got this way. */
static enum io_opaque_ref io_opaque_hold_ref(const struct io_opaque_store *store,
					     enum io_opaque_hold hold)
{
	if (hold == IO_OPAQUE_HOLD_PP)
		return IO_OPAQUE_REF_PP;
	/* A copy page of a bound store has a pool reference, of the area. */
	if (hold == IO_OPAQUE_HOLD_POOL || (hold == IO_OPAQUE_HOLD_COPY && store->maio))
		return IO_OPAQUE_REF_MAIO;
	if (hold == IO_OPAQUE_HOLD_COPY && store->inventory)
		return IO_OPAQUE_REF_UNIT;
	return IO_OPAQUE_REF_PAGE;
}

/*
 * What the memory cgroup of the store pays for. The caller charged a copy page.
 * The memory cgroup does not pay for an area page, because the area was
 * allocated and accounted when the instance was registered. It pays for every
 * other page the store holds.
 */
static unsigned int io_opaque_hold_flags(enum io_opaque_hold hold)
{
	if (hold == IO_OPAQUE_HOLD_COPY)
		return IO_OPAQUE_EXT_RESERVED;
	if (hold == IO_OPAQUE_HOLD_AREA || hold == IO_OPAQUE_HOLD_POOL)
		return IO_OPAQUE_EXT_NO_MEMCG;
	return 0;
}

/* Take a reference of the kind of @backing to its page. */
static void io_opaque_ref_take(struct io_opaque_store *store, struct io_opaque_backing *backing)
{
	switch (backing->ref) {
	case IO_OPAQUE_REF_PP:
		page_pool_ref_netmem(page_to_netmem(backing->page));
		break;
	case IO_OPAQUE_REF_MAIO:
		io_zcrx_maio_page_get(store->maio, backing->page);
		break;
	default:
		get_page(backing->page);
	}
}

/*
 * Give @backing the reference that an entry of the pass needs. The skb holds a
 * reference of the kind of the backing to every fragment it carries. If @move,
 * that reference passes to the backing, and nothing is taken. Otherwise the
 * backing takes a reference of its own, unless it holds one already: the page
 * is pinned then, and its units do not depend on the fragment. Return whether
 * the reference of the skb passed. The counters count pages: a backing counts
 * once, however many fragments of its page it holds.
 */
static bool io_opaque_settle_ref(struct io_opaque_store *store, struct io_opaque_backing *backing,
				 bool move)
{
	if (backing->ref == IO_OPAQUE_REF_PENDING) {
		backing->ref = backing->want;
		backing->units = 1;
		if (!move) {
			io_opaque_ref_take(store, backing);
			io_opaque_count(IO_OPAQUE_STAT_PAGES_HELD, 1);
			return false;
		}
		io_opaque_count(IO_OPAQUE_STAT_PAGES_STOLEN, 1);
		return true;
	}
	if (move && backing->units < U16_MAX) {
		backing->units++;
		return true;
	}
	return false;
}

/*
 * Settle the oldest @n entries of the pass at once, each with a reference of its
 * own: the pass has more fragments to remember than the stream has room for.
 * Their fragments stay with the skb, which drops its references to them as it
 * would have.
 */
static void io_opaque_settle_oldest(struct io_opaque_stream *stream, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		io_opaque_settle_ref(stream->store, stream->pending[i].backing, false);
	stream->nr_pending -= n;
	memmove(stream->pending, stream->pending + n,
		stream->nr_pending * sizeof(*stream->pending));
}

/* Remember that @backing holds, or will hold, bytes of the fragment @src. */
static void io_opaque_note(struct io_opaque_stream *stream, struct io_opaque_backing *backing,
			   const struct io_opaque_src *src)
{
	struct io_opaque_pending *last = stream->nr_pending ?
					 &stream->pending[stream->nr_pending - 1] : NULL;

	/* More bytes of the fragment and the backing that the last entry names. */
	if (last && last->backing == backing && last->src.skb == src->skb &&
	    last->src.frag == src->frag)
		return;
	if (stream->nr_pending == IO_OPAQUE_PENDING_MAX)
		io_opaque_settle_oldest(stream, IO_OPAQUE_PENDING_MAX / 2);
	stream->pending[stream->nr_pending++] = (struct io_opaque_pending) {
		.backing = backing, .src = *src,
	};
}

/*
 * Settle the entries @n of one skb. @take says the pass may pass on the references
 * of the skb: it consumed the skb to its end, so TCP frees it as soon as the actor
 * returns, and nobody else can read the skb in the meantime.
 *
 * Only a fragment gives its reference away, and only the first backing that
 * names it, and only when the fragment lies wholly at or after the offset at
 * which the pass began. The skb ends at the first fragment that it gave away:
 * the references to the later ones that no backing took go back now, as the
 * free of the skb would drop them, and the skb forgets all of them. The
 * length of the skb and its accounting stay as they are.
 */
static void io_opaque_settle_skb(struct io_opaque_stream *stream, struct io_opaque_pending *entry,
				 u32 n, bool take)
{
	struct sk_buff *skb = entry->src.skb;
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	int cut = -1, previous = -2;
	u32 i, f;

	for (i = 0; i < n; i++) {
		struct io_opaque_pending *p = &entry[i];
		bool first = p->src.frag != previous;

		previous = p->src.frag;
		p->moved = io_opaque_settle_ref(stream->store, p->backing,
						take && first && p->src.frag >= 0 &&
						p->src.from_entry);
		if (p->moved && cut < 0)
			cut = p->src.frag;
	}
	if (cut < 0)
		return;
	i = 0;
	for (f = cut; f < shinfo->nr_frags; f++) {
		bool moved = false;

		for (; i < n && entry[i].src.frag <= (int)f; i++)
			moved |= entry[i].src.frag == (int)f && entry[i].moved;
		if (!moved)
			skb_netmem_unref(skb_frag_netmem(&shinfo->frags[f]), skb->pp_recycle);
	}
	shinfo->nr_frags = cut;
}

/*
 * The actor has consumed @consumed bytes of @skb from @entry on. Settle every
 * reference that the call left open.
 */
static void io_opaque_settle_call(struct io_opaque_stream *stream, struct sk_buff *skb,
				  u32 entry, u32 consumed)
{
	bool whole = (u64)entry + consumed == skb->len;
	u32 i = 0;

	stream->in_call = false;
	while (i < stream->nr_pending) {
		struct sk_buff *part = stream->pending[i].src.skb;
		u32 j = i;

		while (j < stream->nr_pending && stream->pending[j].src.skb == part)
			j++;
		io_opaque_settle_skb(stream, &stream->pending[i], j - i,
				     whole && !skb_zcopy(part));
		i = j;
	}
	stream->nr_pending = 0;
}

/*
 * Take a page for the bytes that the capture copies. A bound store takes a
 * free page of the area, and the area has none when it is empty. Another store
 * allocates a page. The caller owns the reference to the page.
 */
static struct page *io_opaque_capture_alloc_page(void)
{
	return alloc_page(GFP_KERNEL_ACCOUNT);
}

/*
 * What a stream needs below the capture limit to take a page of @bytes: the page and, if the
 * stream has no block to take a chunk from, the block, which is charged with it. A collector
 * that waits for budget is let in when this fits, and not when only the page does.
 */
static u64 io_opaque_need(const struct io_opaque_stream *stream, u64 bytes)
{
	if (!stream->store->chunk_pool && !stream->block)
		bytes += io_opaque_block_bytes;
	return bytes;
}

/* New stream records are preflighted before their allocation or page transfer. */
static bool io_opaque_stream_append_valid(struct io_opaque_stream *stream, u32 length)
{
	struct io_opaque_extent *tail;
	u64 end;

	/* append already checked the tail, under this same stream-lock interval. */
	if (stream->corrupt || stream->owned >= stream->store->nr_chunk_pool)
		return false;
	tail = io_opaque_stream_last(stream);
	return (!stream->owned || tail) && length &&
		(!tail || tail->start + tail->length <= stream->next) &&
		!check_add_overflow(stream->next, (u64)length, &end);
}

/*
 * Keep @length bytes of @page at @offset in the stream, in a backing that holds
 * the page. @src says where they come from, if the pass may take the reference of
 * the skb over: the backing is then left pending, and the pass settles it. Without
 * @src the backing takes its reference now.
 */
static int io_opaque_append(struct io_opaque_stream *stream, struct page *page,
			    u32 offset, u32 length, enum io_opaque_hold hold,
			    const struct io_opaque_src *src)
{
	bool copied = hold == IO_OPAQUE_HOLD_COPY;
	bool stable = src && !stream->store->maio &&
		io_opaque_capture_stable(src->skb, page);
	enum io_opaque_ref kind = io_opaque_hold_ref(stream->store, hold);
	bool defer = src && stream->in_call;
	struct io_opaque_req *op = io_opaque_capture_keep(stream);
	struct list_head *list = &stream->extents;
	struct io_opaque_extent *extent, *tail;
	u64 start = stream->next;
	bool new_backing = false, new_chunk = false;

	if (stream->corrupt)
		return -EIO;
	if (op) {
		if (stream->store->chunk_pool && !op->data->extent_indexed &&
		    !op->data->owned)
			io_opaque_builder_index_init(stream->store, op->data);
		list = &op->data->extents;
		start -= op->offset;
	}
	if (!op)
		tail = io_opaque_stream_last(stream);
	else if (op->data->extent_indexed)
		tail = io_opaque_chain_at(op->data, op->data->last);
	else
		tail = list_last_entry_or_null(list, struct io_opaque_extent, list);
	if (!op && tail &&
	    !io_opaque_stream_extent_at_valid(stream, tail, stream->last))
		return -EIO;
	offset += (page - compound_head(page)) * PAGE_SIZE;
	page = compound_head(page);
	/*
	 * Bytes of a page that a backing holds join it, if what the backing holds
	 * is what this capture would hold: units of another kind do not add up.
	 */
	if (tail && (tail->backing->page != page || io_opaque_backing_kind(tail->backing) != kind ||
		     (src && tail->backing->content_stable != stable)))
		tail = NULL;
	if (tail) {
		if (tail->start + tail->length == start &&
		    tail->offset + tail->length == offset) {
			tail->length += length;
			extent = tail;
			goto accounted;
		}
	}
	/* Validate before taking a record, a backing, or ownership of the caller's page. */
	if (!op && stream->store->chunk_pool) {
		/* Before allocation, owning every record is retryable exhaustion. */
		if (stream->owned == stream->store->nr_chunk_pool)
			return -ENOMEM;
		if (io_opaque_stream_bad_mutation(stream,
						  io_opaque_stream_append_valid(stream, length)))
			return -EIO;
	}
	stream->need_bytes = page_size(page);
	if (tail) {
		struct io_opaque_chunk *chunk;

		/*
		 * The page is held already, so this is a record and no more. It takes a chunk
		 * of the block of the stream, as the record of a page does, and costs what the
		 * block does: one charge for IO_OPAQUE_BLOCK_CHUNKS of them, against the limit
		 * that capture stops at. If the stream has no block, that is what the waiter
		 * needs.
		 */
		stream->need_bytes = io_opaque_need(stream, 0);
		chunk = io_opaque_chunk_take(stream, stream->capture_registration);
		if (IS_ERR(chunk))
			return PTR_ERR(chunk);
		extent = &chunk->extent;
		extent->backing = tail->backing;
		extent->start = start;
		extent->offset = offset;
		extent->length = length;
		extent->embedded = true;
		extent->secondary = true;
		percpu_counter_inc(&stream->store->extents);
		io_opaque_backing_get(extent->backing);
		new_chunk = true;
	} else {
		u64 left = op ? ALIGN(op->length - op->progress - length, PAGE_SIZE) : 0;
		bool bound = !!stream->store->maio;
		unsigned int flags = io_opaque_hold_flags(hold);

		/*
		 * Leave room for dense copies of a private KEEP's remaining bytes, and for the
		 * blocks that the chunks of the version sit in.
		 */
		if (!copied && op &&
		    io_opaque_keep_bytes(op->store, op->data->charge + stream->need_bytes + left,
					 op->data->chunks + 1 + left / PAGE_SIZE) >
		    io_opaque_rx_limit(stream->store))
			return -ENOBUFS;
		stream->need_bytes = io_opaque_need(stream, stream->need_bytes);
		extent = io_opaque_stream_extent_new(stream, page, offset, length, start, flags);
		if (IS_ERR(extent))
			return PTR_ERR(extent);
		extent->backing->copied = copied;
		extent->backing->content_stable = stable;
		/* A bound store copies every byte outside the area into it. */
		extent->backing->area = hold == IO_OPAQUE_HOLD_AREA ||
					hold == IO_OPAQUE_HOLD_POOL || (copied && bound);
		extent->backing->ref = kind;
		if (defer) {
			/* The reference is the skb's until the pass has consumed the skb. */
			extent->backing->ref = IO_OPAQUE_REF_PENDING;
			extent->backing->want = kind;
			extent->backing->units = 0;
		} else if (!copied) {
			io_opaque_ref_take(stream->store, extent->backing);
			io_opaque_count(IO_OPAQUE_STAT_PAGES_HELD, 1);
		} else {
			io_opaque_count(IO_OPAQUE_STAT_PAGES_COPIED, 1);
		}
		new_backing = true;
	}
	if (op && op->data->extent_indexed) {
		io_opaque_builder_index_append(stream->store, op->data, extent);
	} else if (!op && stream->store->chunk_pool) {
		/* The preflight and this non-fallible commit share the stream lock. */
		io_opaque_stream_link(stream, extent, NULL);
	} else {
		if (op)
			io_opaque_extent_owner(extent, op->data);
		list_add_tail(&extent->list, list);
	}
accounted:
	if (defer)
		io_opaque_note(stream, extent->backing, src);
	if (op) {
		op->progress += length;
		op->data->length += length;
		if (new_backing)
			op->data->charge += extent->backing->charge;
		if (new_backing || new_chunk)
			op->data->chunks++;
	} else {
		stream->undecided += length;
	}
	if (copied) {
		extent->backing->filled = offset + length;
		atomic64_add(length, &stream->store->copied);
		if (op && op->op == IORING_OPAQUE_RECV_DATAGRAM)
			op->copied_bytes += length;
	}
	return length;
}

/*
 * @base is where @skb begins in the skb that TCP handed to the actor, which is
 * not 0 for a child on its frag_list.
 */
static int io_opaque_capture_part(struct io_opaque_stream *stream, struct sk_buff *skb,
				  u32 offset, u32 len, bool shared, u32 base, bool borrowed)
{
	u64 orig_next = stream->next;
	u32 consumed = 0, head = skb_headlen(skb), start = head;
	struct io_opaque_req *keep = io_opaque_capture_keep(stream);
	bool dense = keep && keep->dense_recv;
	bool copy_frags;
	struct sk_buff *child;
	struct io_opaque_src src = { .skb = skb };
	u64 retain_limit = io_opaque_rx_limit(stream->store);
	enum io_opaque_hold hold;
	u32 chunk;
	int i = 0, ret = -EFAULT;

	if (dense && !io_opaque_dense_request(stream->store, keep))
		return -EOPNOTSUPP;
	/* A queued UDP peek adds one reference, not another payload owner. */
	shared |= borrowed ? refcount_read(&skb->users) > 2 : skb_shared(skb);
	copy_frags = dense || shared || skb_cloned(skb) || skb_has_shared_frag(skb);
	if (!skb_frags_readable(skb))
		return -EIO;
	if (offset < head) {
		chunk = min(head - offset, len);
		if (!dense && !shared && !skb_head_is_locked(skb)) {
			void *data = skb->data + offset;
			struct page *page = virt_to_page(data);

			/* A compound allocation larger than the limit can never fit. */
			if (io_opaque_need(stream, page_size(compound_head(page))) > retain_limit ||
			    !io_opaque_retain(stream->store, skb, page, &hold))
				goto copy;
			src.frag = -1;
			ret = io_opaque_append(stream, page, offset_in_page(data),
					       chunk, hold, &src);
		} else {
			goto copy;
		}
		if (ret == -ENOBUFS)
			goto copy;
		if (ret <= 0)
			goto out;
		consumed += ret;
		stream->next += ret;
		offset += ret;
		len -= ret;
		if (!len || offset < head)
			goto out;
	}
	for (i = 0; i < skb_shinfo(skb)->nr_frags && len; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
		u32 size = skb_frag_size(frag);

		if (offset >= start + size) {
			start += size;
			continue;
		}
		chunk = min(start + size - offset, len);
		if (copy_frags ||
		    io_opaque_need(stream, page_size(compound_head(skb_frag_page(frag)))) >
		    retain_limit ||
		    !io_opaque_retain(stream->store, skb, skb_frag_page(frag), &hold)) {
			if (consumed)
				goto out;
			goto copy;
		}
		src.frag = i;
		src.from_entry = base + start >= stream->call_entry;
		ret = io_opaque_append(stream, skb_frag_page(frag),
				       skb_frag_off(frag) + offset - start, chunk, hold, &src);
		if (ret == -ENOBUFS) {
			if (consumed)
				goto out;
			goto copy;
		}
		if (ret <= 0)
			goto out;
		consumed += ret;
		stream->next += ret;
		offset += ret;
		len -= ret;
		if (offset < start + size)
			goto out;
		start += size;
	}
	if (consumed || !len)
		goto out;
	skb_walk_frags(skb, child) {
		if (offset >= start + child->len) {
			start += child->len;
			continue;
		}
		return io_opaque_capture_part(stream, child, offset - start,
					      min(start + child->len - offset, len),
					      copy_frags, base + start, false);
	}
	return -EFAULT;
copy:
	{
		struct io_opaque_extent *tail = io_opaque_capture_tail(stream);
		struct io_opaque_copy_take t = {};
		struct page *page, *source;
		u32 pos = 0;
		bool stable;

		/* Head or current frag: skb retains its reference throughout the copy. */
		source = offset < head ? virt_to_page(skb->data + offset) : skb_frag_page(&skb_shinfo(skb)->frags[i]);
		stable = !stream->store->maio && io_opaque_capture_stable(skb, source);
		if (tail && tail->backing->copied &&
		    (dense || tail->backing->block_private == stable) &&
		    io_opaque_backing_room(tail->backing) &&
		    tail->offset + tail->length == tail->backing->filled) {
			if (dense && (tail->backing->ref != IO_OPAQUE_REF_UNIT ||
			    tail->backing->area || !io_opaque_dense_page(stream->store,
								 tail->backing->page)))
				return -EIO;
			page = tail->backing->page;
			pos = tail->backing->filled;
		} else {
			ret = io_opaque_copy_page(stream->store, dense ? keep : NULL, true, &t);
			stream->need_bytes = io_opaque_need(stream, t.need);
			if (ret)
				return ret;
			page = t.page;
		}
		chunk = min_t(u32, chunk, page_size(page) - pos);
		ret = io_opaque_copy_to_backing(page, pos, skb, offset, chunk);
		if (!ret) {
			if (dense) {
				ret = io_opaque_dense_append(keep, page, pos, chunk, stable);
			} else {
				ret = io_opaque_append(stream, page, pos, chunk, IO_OPAQUE_HOLD_COPY, NULL);
				if (ret > 0 && t.page) {
					struct io_opaque_backing *root = io_opaque_capture_tail(stream)->backing;

					root->block_private = stable;
					root->content_stable = stable;
				}
			}
		}
		if (ret < 0 && t.page)
			io_opaque_copy_page_put(stream->store, dense ? keep : NULL, &t);
	}
	if (ret > 0)
		consumed += ret;
out:
	stream->next = orig_next;
	return consumed ?: ret;
}

/*
 * Capture up to @len bytes of @skb from @offset on, from one fragment, or from the
 * head, or copied. Outside a call of the actor the backings take the references
 * they need at once.
 */
static int io_opaque_capture(struct io_opaque_stream *stream, struct sk_buff *skb,
				       u32 offset, u32 len, bool shared)
{
	return io_opaque_capture_part(stream, skb, offset, len, shared, 0, false);
}

/*
 * The sk_read_actor_t of a collector pass. A call consumes the rest of @skb from
 * @offset on, unless a decision, a budget or a gate stops it. The batch of the
 * pass is soft: a call that begins with batch left finishes its skb, and the
 * pass ends after it with none, so that the call can take over the references to
 * the fragments of the skb. One that begins without any consumes nothing.
 *
 * While the call runs, the backings it creates hold nothing, because the
 * reference of the skb to the fragment is the one that they will hold, if the call
 * consumes the skb to its end. TCP frees the skb at once then, with its
 * fragments, and the call has taken them out of the skb before it returns: those
 * that a backing holds are no longer the skb's to drop, see io_opaque_settle_skb().
 * Otherwise the backings take references of their own.
 */
static int io_opaque_actor(read_descriptor_t *desc, struct sk_buff *skb,
				     unsigned int offset, size_t length)
{
	struct io_opaque_stream *stream = desc->arg.data;
	struct io_opaque_req *ready, *next;
	unsigned int entry = offset;
	LIST_HEAD(done);
	u32 consumed = 0;
	int ret = 0;

	length = min_t(u64, length, U64_MAX - stream->next);
	length = min_t(size_t, length, desc->count);
	/*
	 * A stream that attached has the room for the call. One without it, which
	 * only a test makes, takes the references at once.
	 */
	stream->in_call = !!stream->pending;
	stream->call_entry = entry;
	stream->nr_pending = 0;
	while (length) {
		struct io_opaque_req *op = io_opaque_next_decision(stream);
		struct io_opaque_req *arm = stream->recv_arm;
		u32 chunk = length;

		if (stream->hold)
			stream->hold_undecided = !io_opaque_collect_demand(stream);
		if (arm && stream->next >= arm->offset) {
			/* Only the arm's task work may commit its units to its ring. */
			if (!stream->recv_driving || !desc->count ||
			    arm->progress == arm->length) {
				io_opaque_recv_stream_wake(stream, true);
				break;
			}
			chunk = min_t(u64, chunk, arm->length - arm->progress);
			arm->progress += chunk;
			stream->direct_discard_bytes += chunk;
			ret = chunk;
			goto consumed;
		}
		if (arm)
			chunk = min_t(u64, chunk, arm->offset - stream->next);
		if (op && stream->next >= op->offset) {
			chunk = min_t(u64, chunk, op->offset + op->length - stream->next);
			if (op->op == IORING_OPAQUE_DISCARD) {
				op->progress += chunk;
				stream->direct_discard_bytes += chunk;
				ret = chunk;
				goto consumed;
			}
		} else {
			/*
			 * Undecided bytes stay on the socket until someone asks for them.
			 * A decision further in the stream asks for the gap before it,
			 * including one that became the earliest during this pass.
			 */
			if (stream->hold_undecided && !op)
				break;
			if (op)
				chunk = min_t(u64, chunk, op->offset - stream->next);
		}
		ret = io_opaque_capture(stream, skb, offset, chunk, false);
		if (ret <= 0) {
			desc->error = ret;
			break;
		}
consumed:
		stream->next += ret;
		consumed += ret;
		offset += ret;
		length -= ret;
		desc->count -= min_t(size_t, desc->count, ret);
		if (arm && stream->recv_driving && arm->progress == arm->length)
			break;
		if (op && op->progress == op->length) {
			rb_erase_cached(&op->decision, &stream->decisions);
			RB_CLEAR_NODE(&op->decision);
			/* Reported below, when nothing the range holds is pending. */
			list_add_tail(&op->read, &done);
		}
	}
	io_opaque_settle_call(stream, skb, entry, consumed);
	/*
	 * The completion of a range is task work of the ring of its request. That
	 * can be another ring than the one that runs the pass, if the store is
	 * shared, and then it runs at once, on another CPU, and does not take the
	 * lock of the stream: it publishes the object, and the application may
	 * free it. The backings of the range must have their references by then.
	 */
	list_for_each_entry_safe(ready, next, &done, read) {
		list_del_init(&ready->read);
		io_opaque_queue_ready(ready, ready->length);
	}
	if (!length && stream->next == U64_MAX)
		stream->error = -EOVERFLOW;
	return consumed ?: ret;
}

static void io_opaque_stream_close(struct io_opaque_stream *stream)
{
	struct socket *sock = sock_from_file(stream->file);

	guard(mutex)(&stream->lock);
	stream->closed = true;
	stream->error = -ECANCELED;
	lock_sock(sock->sk);
	write_lock_bh(&sock->sk->sk_callback_lock);
	if (stream->datagram)
		spin_lock(&udp_sk(sock->sk)->reader_queue.lock);
	if (sock->sk->sk_rx_owner == &stream->owner)
		WRITE_ONCE(sock->sk->sk_rx_owner, NULL);
	if (stream->datagram)
		spin_unlock(&udp_sk(sock->sk)->reader_queue.lock);
	write_unlock_bh(&sock->sk->sk_callback_lock);
	release_sock(sock->sk);
	io_opaque_stream_extents_free(stream);
	/* No capture will follow: the chunks that are left in the block can go. */
	io_opaque_block_retire(stream);
	stream->undecided = 0;
	io_opaque_stream_process(stream, NULL);
	atomic_set(&stream->collect_ready, 1);
	if (stream->datagram && stream->collector &&
	    stream->collector->phase == IO_OPAQUE_ATTACH_WAIT)
		io_opaque_queue_ready(stream->collector, -ECANCELED);
	wake_up_interruptible_poll(sk_sleep(sock->sk), EPOLLIN | EPOLLHUP);
	io_opaque_wake_budget(stream->store);
}

int io_opaque_recv_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
	u32 id = READ_ONCE(sqe->opaque_store_id);
	struct io_opaque_store *store = xa_load(&req->ctx->opaque_stores, id);
	struct io_opaque_req *op;
	u16 flags = READ_ONCE(sqe->ioprio);

	if (!store)
		return -ENXIO;
	if (store->rx)
		return -EOPNOTSUPP;
	if (READ_ONCE(sqe->addr) || READ_ONCE(sqe->off) || READ_ONCE(sqe->addr3) ||
	    READ_ONCE(sqe->len) || READ_ONCE(sqe->msg_flags) ||
	    READ_ONCE(sqe->buf_index) || READ_ONCE(sqe->__pad2[0]) ||
	    (flags & ~(IORING_RECVSEND_POLL_FIRST | IORING_OPAQUE_COLLECT_F_HOLD)) ||
	    (req->flags & (REQ_F_CQE_SKIP | REQ_F_FORCE_ASYNC)))
		return -EINVAL;
	op = io_opaque_req_alloc(req, store, id, U16_MAX - 1);
	if (IS_ERR(op))
		return PTR_ERR(op);
	op->op = U16_MAX - 1;
	op->collect_flags = flags;
	io_opaque_recv_prep_creds(req);
	req->flags |= REQ_F_APOLL_MULTISHOT;
	return 0;
}

/*
 * Make @op the collector of its socket. The socket is taken before tables,
 * which is the order a send admits in, with the socket owned. Nothing may wait
 * for a socket lock while it holds tables. A table with no free slot grows,
 * which takes neither: the stream table gets its next segment with the socket
 * released, since packets for it wait in its backlog meanwhile, and what the
 * attach checked about the socket is checked again, and so is whether the store has stopped.
 */
static int io_opaque_attach(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_stream *stream;
	size_t bytes = array_size(IO_OPAQUE_PENDING_MAX, sizeof(*stream->pending));
	struct socket *sock = sock_from_file(op->req->file);
	struct io_uring_cqe cqe[2] = {};
	bool full;
	bool datagram = sock && sock->type == SOCK_DGRAM &&
			sock->sk->sk_protocol == IPPROTO_UDP &&
			sock->sk->sk_family == AF_INET;
	u32 i;
	int ret;

	if (!sock)
		return -EOPNOTSUPP;
	if (!datagram && (sock->type != SOCK_STREAM || sock->sk->sk_protocol != IPPROTO_TCP))
		return -EOPNOTSUPP;
	/*
	 * First COLLECT is per-connection setup, outside steady-state RUN. These
	 * allocations precede the stream slot check, so a full stream table does
	 * not prevent them; at the memcg limit they fail with -ENOMEM.
	 */
	stream = io_opaque_setup_alloc(IO_OPAQUE_SETUP_STREAM, sizeof(*stream),
				       IO_OPAQUE_SETUP_KMZERO);
	if (!stream)
		return -ENOMEM;
	/* The room that a call of the actor remembers its backings in, see io_opaque_actor(). */
	stream->pending = io_opaque_setup_alloc(IO_OPAQUE_SETUP_PENDING,
						bytes, IO_OPAQUE_SETUP_KMRAW);
	if (!stream->pending) {
		io_opaque_setup_free(stream);
		return -ENOMEM;
	}
	refcount_set(&stream->refs, 1);
	atomic_set(&stream->collect_ready, 0);
	atomic_set(&stream->terminal_error, 0);
	mutex_init(&stream->lock);
	INIT_LIST_HEAD(&stream->extents);
	INIT_LIST_HEAD(&stream->reads);
	stream->decisions = RB_ROOT_CACHED;
	stream->first = stream->last = IO_OPAQUE_CHAIN_END;
	stream->store = store;
	stream->datagram = datagram;
	stream->file = get_file(op->req->file);
	stream->hold = op->collect_flags & IORING_OPAQUE_COLLECT_F_HOLD;
	stream->owner.actor = io_opaque_actor;
	stream->owner.data = stream;
	stream->owner.data_ready = io_opaque_data_ready;
	stream->owner.error = io_opaque_receive_error;
	if (datagram) {
		/* UDP COLLECT holds a claim; it is not a TCP draining poll actor. */
		stream->owner.data_ready = NULL;
		stream->owner.error = NULL;
	}
	stream->collector = op;
	stream->capture_registration = op->registration;
	full = false;
	lock_sock(sock->sk);
	spin_lock(&store->tables);
	/*
	 * The stop has walked the table of streams once it has set dead, and puts what it finds;
	 * a stream that is added after is not found by anything, and with its socket is lost.
	 */
	if (store->dead) {
		ret = -ESHUTDOWN;
		goto unlock;
	}
	if (sock->sk->sk_rx_owner || sock->sk->sk_prot != sock->sk->sk_prot_creator ||
	    (datagram ? (udp_test_bit(ZCRX_MAPPED, sock->sk) ||
			udp_sk(sock->sk)->encap_type || store->maio) :
			(tcp_sk(sock->sk)->repair || tcp_sk(sock->sk)->urg_data))) {
		ret = -EBUSY;
		goto unlock;
	}
	if (!datagram && sock->sk->sk_state != TCP_ESTABLISHED &&
	    sock->sk->sk_state != TCP_CLOSE_WAIT) {
		ret = -ENOTCONN;
		goto unlock;
	}
	for (;;) {
		struct io_opaque_stream_slot *slot;

		if (!io_opaque_find_slot(store, store->streams, &store->stream_cursor, &i)) {
			full = true;
			break;
		}
		slot = io_opaque_stream_slot_at(store, i);
		if (slot->generation == IO_OPAQUE_GENERATION_MAX) {
			io_opaque_use_slot(store->streams, i);
			continue;
		}
		write_lock_bh(&sock->sk->sk_callback_lock);
		if (sock->sk->sk_user_data) {
			write_unlock_bh(&sock->sk->sk_callback_lock);
			ret = -EBUSY;
			break;
		}
		slot->generation++;
		stream->token = io_opaque_handle(i, slot->generation);
		cqe[0].user_data = op->req->cqe.user_data;
		cqe[0].flags = IORING_CQE_F_MORE | ctx_cqe32_flags(op->req->ctx);
		memcpy(&cqe[1], &stream->token, sizeof(stream->token));
		if (!io_req_post_cqe32(op->req, cqe)) {
			write_unlock_bh(&sock->sk->sk_callback_lock);
			ret = -ENOSPC;
			break;
		}
		if (datagram)
			spin_lock(&udp_sk(sock->sk)->reader_queue.lock);
		WRITE_ONCE(sock->sk->sk_rx_owner, &stream->owner);
		if (datagram)
			spin_unlock(&udp_sk(sock->sk)->reader_queue.lock);
		write_unlock_bh(&sock->sk->sk_callback_lock);
		slot->stream = stream;
		io_opaque_use_slot(store->streams, i);
		store->nr_streams++;
		refcount_inc(&stream->refs);
		op->stream = stream;
		ret = 0;
		break;
	}
unlock:
	spin_unlock(&store->tables);
	release_sock(sock->sk);
	if (full) {
			ret = -ENOMEM;
	}
	if (!ret)
		wake_up_interruptible_poll(sk_sleep(sock->sk), EPOLLIN);
	if (ret)
		io_opaque_stream_put(stream);
	return ret;
}

/* Report a budget stall once per unread offset, without ending collection. */
static int io_opaque_budget_cqe(struct io_opaque_req *op)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_uring_cqe cqe[2] = {};
	u64 extra[2] = { stream->token, stream->next };

	if (op->budget_reported && op->offset == stream->next)
		return 0;
	cqe[0].res = -ENOBUFS;
	cqe[0].flags = IORING_CQE_F_MORE | ctx_cqe32_flags(op->req->ctx);
	memcpy(&cqe[1], extra, sizeof(extra));
	if (!io_req_post_cqe32(op->req, cqe))
		return -ENOSPC;
	io_opaque_count(IO_OPAQUE_STAT_BUDGET_ENOBUFS, 1);
	op->budget_reported = true;
	op->offset = stream->next;
	return 0;
}

static void io_opaque_budget_wait(struct io_opaque_req *op, int error)
{
	bool reset;

	lockdep_assert_held(&op->stream->lock);
	scoped_guard(spinlock, &op->store->wait_lock) {
		reset = error == -ENOBUFS || op->gc_credit_wake;
		op->gc_credit_wake = false;
		op->need_bytes = error == -ENOMEM ? 0 : op->stream->need_bytes;
		if (error == -ENOMEM && !time_before(jiffies, op->retry_at))
			op->retry_at = jiffies + msecs_to_jiffies(IO_OPAQUE_ALLOC_RETRY_MS);
		else if (error == -ENOBUFS)
			op->retry_at = jiffies;
		op->phase = IO_OPAQUE_BUDGET_POLL;
		list_add_tail(&op->wait, &op->store->budget_waits);
		io_opaque_count(IO_OPAQUE_STAT_BUDGET_PARKS, 1);
	}
	/* Recheck after enrollment to close the release/enrollment race. */
	if (reset)
		io_opaque_gc_park(op->store);
	else
		io_opaque_gc_kick_waiter(op->store);
	io_opaque_wake_budget(op->store);
}

/*
 * COLLECT's sole TCP reader, also driven by a receive arm's bounded task work.
 * Both callers hold stream->lock; the socket owner and actor never change.
 * No ring lock of the collector is needed here, nor any per-CPU allocator state.
 */
static int io_opaque_collect_read(struct io_opaque_stream *stream,
				  read_descriptor_t *desc, bool blocked,
				  struct io_kiocb *req)
{
	struct socket *sock = sock_from_file(stream->file);
	int ret;

	lockdep_assert_held(&stream->lock);
	if (!blocked) {
		ret = io_opaque_recv_authorize(req, stream->file, desc->count);
		if (ret)
			return ret;
	}
	desc->arg.data = stream;
	lock_sock(sock->sk);
	if (tcp_sk(sock->sk)->urg_data) {
		ret = -EOPNOTSUPP;
	} else if (blocked) {
		ret = 0;
		if (sock->sk->sk_shutdown & RCV_SHUTDOWN) {
			desc->count = 0;
			ret = tcp_read_sock(sock->sk, desc, io_opaque_actor);
		}
	} else {
		ret = tcp_read_sock(sock->sk, desc, io_opaque_actor);
	}
	if (desc->error)
		ret = desc->error;
	if (sock->sk->sk_err)
		atomic_cmpxchg(&stream->terminal_error, 0, sock_error(sock->sk));
	/* Deliver queued payload before the latched transport terminal. */
	if (skb_queue_empty(&sock->sk->sk_receive_queue)) {
		if (atomic_read(&stream->terminal_error))
			stream->error = atomic_read(&stream->terminal_error);
		if (sock->sk->sk_shutdown & RCV_SHUTDOWN)
			stream->eof = true;
	}
	if (stream->hold)
		WRITE_ONCE(stream->fin_held,
			(sock->sk->sk_shutdown & RCV_SHUTDOWN) && !stream->eof);
	release_sock(sock->sk);
	if (ret < 0 && ret != -ENOBUFS && ret != -ENOMEM)
		stream->error = ret;
	return ret;
}

/* Intercept before core can flush deferred completions or publish the MORE. */
static bool io_opaque_recv_stream_post(struct io_kiocb *req, s32 res, u32 flags)
{
	return io_req_post_cqe(req, res, flags);
}

static void io_opaque_recv_stream_work(struct io_tw_req tw_req, io_tw_token_t tw)
{
	struct io_kiocb *req = tw_req.req;
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_stream *stream = op->stream;
	u32 units = 0, bytes = 0;
	int ret = 0;

	io_tw_lock(req->ctx, tw);
	mutex_lock(&stream->lock);
#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
	stream->arm_runs++;
#endif
	if (tw.cancel || op->canceled || READ_ONCE(op->store->dead) || stream->closed) {
		ret = -ECANCELED;
		goto complete;
	}
	while (units < 64 && bytes < IO_OPAQUE_RX_BATCH) {
		read_descriptor_t desc = {};
		bool notify_collector = false;
		u32 cap = min_t(u32, op->recv_cap, IO_OPAQUE_RX_BATCH - bytes);
		u64 before;
		int error = 0;

		if (op->recv_limited)
			cap = min_t(u64, cap, op->recv_left);
		if (op->offset > U64_MAX - cap) {
			ret = -EOVERFLOW;
			goto complete;
		}
		op->length = cap;
		op->progress = 0;
		ret = io_opaque_recv_authorize(req, stream->file, cap);
		if (ret)
			goto complete;
		before = op->progress;
		ret = io_opaque_recv_stream_take(op);
		stream->retained_discard_bytes += op->progress - before;
		if (ret < 0)
			error = ret;
		/* Cap/short: a retained positive prefix is committed immediately. */
		if (!error && !op->progress && !stream->error && !stream->eof &&
		    op->offset == stream->next && stream->collector) {
			struct mem_cgroup *old = set_active_memcg(op->store->memcg);

			desc.count = cap;
			stream->recv_driving = true;
			ret = io_opaque_collect_read(stream, &desc, false, req);
			stream->recv_driving = false;
			set_active_memcg(old);
			notify_collector = stream->eof || stream->error;
			if (ret < 0)
				error = ret;
		}
		if (op->progress) {
			ret = op->progress;
			op->offset += ret;
			bytes += ret;
			units++;
		}
		/*
		 * Advance first: a budget-parked collector recognizes DISCARD at the
		 * frontier, not its unit's old offset, and must deliver its terminal.
		 */
		if (notify_collector)
			io_opaque_wake_stream(stream);
		if (op->progress) {
			if (op->recv_limited) {
				op->recv_left -= ret;
				if (!op->recv_left)
					goto complete;
			}
			/*
			 * State is committed, but posting can flush other requests' cleanup.
			 * Never post with a stream mutex held, even a different stream's.
			 * CQ-full uses the normal terminal/overflow path for this unit.
			 * If its overflow allocation fails, userspace loses this CQE and
			 * sees CQ overflow accounting / -EBADR on a completion wait. In
			 * particular rx_next cannot recover a retained unit's cursor.
			 */
#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
			if (!wq_list_empty(&req->ctx->submit_state.compl_reqs))
				stream->posts_flushing++;
#endif
			io_opaque_hold_update(stream);
			mutex_unlock(&stream->lock);
			lockdep_assert_not_held(&stream->lock);
			ret = io_opaque_recv_stream_post(req, ret, IORING_CQE_F_MORE) ?
				0 : op->progress;
			mutex_lock(&stream->lock);
			if (ret)
				goto complete;
			if (stream->corrupt) {
				ret = -EIO;
				goto complete;
			}
			if (op->canceled || READ_ONCE(op->store->dead) || stream->closed) {
				ret = -ECANCELED;
				goto complete;
			}
		}
		/* EOF can precede admission with more than one retained unit left. */
		if (error || stream->error || (stream->eof && op->offset >= stream->next)) {
			ret = error ?: stream->error;
			goto complete;
		}
		if (!op->progress) {
			scoped_guard(spinlock, &op->store->wait_lock)
				op->phase = IO_OPAQUE_RANGE_WAIT;
			io_opaque_hold_update(stream);
			mutex_unlock(&stream->lock);
			return;
		}
	}
	stream->multishot_yields++;
	io_req_task_work_add(req);
	io_opaque_hold_update(stream);
	mutex_unlock(&stream->lock);
	return;
complete:
	if (stream->recv_arm == op)
		stream->recv_arm = NULL;
	op->phase = IO_OPAQUE_IDLE;
	list_del_init(&op->cancel);
	io_opaque_hold_update(stream);
	mutex_unlock(&stream->lock);
	if (ret < 0)
		req_set_fail(req);
	/* Extra words are zero when the ring uses CQE32 completions. */
	req->big_cqe.extra1 = 0;
	req->big_cqe.extra2 = 0;
	io_req_set_res(req, ret, 0);
	io_req_task_complete(tw_req, tw);
}

int io_opaque_recv(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_req *op = req->async_data;
	struct socket *sock = sock_from_file(req->file);
	struct io_opaque_stream *stream;
	read_descriptor_t desc = { .count = IO_OPAQUE_RX_BATCH };
	struct mem_cgroup *old;
	bool blocked, parked = false, reset_park = false;
	int ret;
	io_ring_submit_lock(req->ctx, issue_flags);
	if (!op->stream && (issue_flags & IO_URING_F_UNLOCKED)) {
		io_req_task_queue(req);
		ret = IOU_ISSUE_SKIP_COMPLETE;
		goto out;
	}
	if (!op->stream) {
		ret = io_opaque_attach(op);
		if (ret)
			goto out;
	}
	if (sock && sock->type == SOCK_DGRAM && sock->sk->sk_protocol == IPPROTO_UDP) {
		req->flags &= ~REQ_F_APOLL_MULTISHOT;
	} else if (!(req->flags & REQ_F_POLLED) &&
		   (op->collect_flags & IORING_RECVSEND_POLL_FIRST)) {
		ret = -EAGAIN;
		goto out;
	}
	stream = op->stream;
	mutex_lock(&stream->lock);
	/* A callback after this exchange belongs to the next collection pass. */
	atomic_xchg(&stream->collect_ready, 0);
	stream->collector_wake_pending = false;
	stream->collector_polled = issue_flags & IO_URING_F_MULTISHOT;
#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
	stream->collector_runs++;
#endif
	if (stream->closed || READ_ONCE(op->store->dead)) {
		ret = -ECANCELED;
		goto unlock_stream;
	}
	if (stream->datagram) {
		io_opaque_wait(op, IO_OPAQUE_ATTACH_WAIT);
		ret = IOU_ISSUE_SKIP_COMPLETE;
		goto unlock_stream;
	}
	scoped_guard(spinlock, &op->store->wait_lock) {
		/* Do not carry a credit wake through a successful earlier attempt. */
		if (op->phase != IO_OPAQUE_BUDGET_POLL)
			op->gc_credit_wake = false;
		blocked = io_opaque_collect_blocked(op);
		if (blocked) {
			/* Capacity may have been taken since the wake removed us. */
			if (list_empty(&op->wait)) {
				list_add_tail(&op->wait, &op->store->budget_waits);
				io_opaque_count(IO_OPAQUE_STAT_BUDGET_PARKS, 1);
				parked = true;
				reset_park = op->gc_credit_wake;
				op->gc_credit_wake = false;
			}
		} else {
			list_del_init(&op->wait);
			op->phase = IO_OPAQUE_IDLE;
		}
	}
	desc.arg.data = stream;
	old = set_active_memcg(op->store->memcg);
	if (!blocked) {
		/* Retained prefixes precede bytes captured directly into a TAKE. */
		io_opaque_stream_process(stream, op->registration);
		stream->hold_undecided = !io_opaque_collect_demand(stream);
	}
	ret = io_opaque_collect_read(stream, &desc, blocked, req);
	set_active_memcg(old);
	if (ret < 0 && ret != -ENOBUFS && ret != -ENOMEM)
		stream->error = ret;
	if (blocked && !stream->error && !stream->eof) {
		/* Close release/reenrollment races without retrying TCP capture. */
		if (parked && reset_park)
			io_opaque_gc_park(op->store);
		else if (parked)
			io_opaque_gc_kick_waiter(op->store);
		else
			io_opaque_gc_kick(op->store);
		io_opaque_wake_budget(op->store);
		ret = IOU_RETRY;
		goto unlock_stream;
	}
	if (blocked) {
		guard(spinlock)(&op->store->wait_lock);

		list_del_init(&op->wait);
		op->phase = IO_OPAQUE_IDLE;
	}
	io_opaque_stream_process(stream, op->registration);
	if (ret == -ENOBUFS) {
		struct io_opaque_req *keep = io_opaque_capture_keep(stream);

		/* A private prefix must not pin quota indefinitely awaiting itself. */
		if (keep && keep->progress) {
			rb_erase_cached(&keep->decision, &stream->decisions);
			RB_CLEAR_NODE(&keep->decision);
			io_opaque_restore(keep);
			io_opaque_queue_ready(keep, -ENOBUFS);
		}
	}
	if (ret == -ENOBUFS && !stream->error && !stream->eof) {
		int err = io_opaque_budget_cqe(op);

		if (err) {
			/* Retain the token and captured prefix for explicit recovery. */
			stream->error = err;
			io_opaque_stream_process(stream, op->registration);
		}
	}
	if (stream->error || stream->eof) {
		ret = stream->error;
	} else if (ret == -ENOBUFS || ret == -ENOMEM) {
		io_opaque_budget_wait(op, ret);
		ret = IOU_RETRY;
	} else if (!desc.count && (issue_flags & IO_URING_F_MULTISHOT)) {
		/* Drain another bounded batch without waiting for a new TCP edge. */
		ret = IOU_REQUEUE;
	} else {
		ret = IOU_RETRY;
	}
unlock_stream:
	mutex_unlock(&stream->lock);
out:
	if (ret >= 0 && ret != IOU_ISSUE_SKIP_COMPLETE) {
		io_req_set_res(req, ret, 0);
		ret = IOU_COMPLETE;
	}
	io_ring_submit_unlock(req->ctx, issue_flags);
	return ret;
}

static int io_opaque_copy(struct io_opaque_data *data, u64 off, u32 length,
			  void __user *dest)
{
	struct io_opaque_extent *extent;
	u64 end = off + length, done = off;

	if (end > data->length)
		return -ENODATA;
	if (data->extent_indexed && io_opaque_chain_validate(data))
		return -EIO;

	for (extent = io_opaque_data_first(data); extent;
	     extent = io_opaque_data_next(data, extent)) {
		u64 first = max(off, extent->start);
		u64 last = min(end, extent->start + extent->length);
		u32 pos = extent->offset + first - extent->start;

		if (first >= last)
			continue;
		if (first != done)
			return -ENODATA;
		while (first < last) {
			u32 offset = offset_in_page(pos);
			u32 chunk = min_t(u64, last - first, PAGE_SIZE - offset);
			void *mapped = kmap_local_page(extent->backing->page +
						      (pos >> PAGE_SHIFT));
			unsigned long left;

			left = copy_to_user(dest + first - off, mapped + offset, chunk);
			kunmap_local(mapped);
			if (left)
				return -EFAULT;
			pos += chunk;
			first += chunk;
		}
		done = last;
	}
	return done == end ? length : -ENODATA;
}

int io_opaque_publish_locked(struct io_opaque_req *op, u64 *object_flags)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_slot *slot;
	struct io_opaque_data *data = op->data;

	lockdep_assert_held(&store->tables);
	slot = io_opaque_slot_at(store, op->slot);
	if (store->dead || READ_ONCE(op->canceled))
		return -ECANCELED;
	if (!slot || !slot->reserved ||
	    slot->generation != op->handle >> IO_OPAQUE_INDEX_BITS)
		return -ESTALE;
	/* Test-only identity used to check cross-generation races. */
	slot->data = data;
	if (data->forward_only)
		*object_flags = IORING_OPAQUE_OBJECT_F_FORWARD_ONLY;
	if (data->mapped)
		*object_flags |= IORING_OPAQUE_OBJECT_F_MAPPED;
	store->nr_objects++;
	op->data = NULL;
	slot->reserved = false;
	op->slot_reserved = false;
	slot->born = jiffies;
	slot->retry = jiffies;
	if (!data->dense && !data->forward_only && !data->mapped && !data->datagram &&
	    (store->policy.flags & IORING_OPAQUE_POLICY_F_AUTO_COMPACT)) {
		list_add_tail(&slot->candidate, &store->candidates);
		queue_delayed_work(system_dfl_wq, &store->compact_work,
				   msecs_to_jiffies(100));
	}
	return op->length;
}

static int io_opaque_publish(struct io_opaque_req *op, u64 *object_flags)
{
	struct io_opaque_store *store = op->store;

	if (likely(store->slot_cache &&
		   !atomic_read(&store->ever_shared) &&
		   !READ_ONCE(store->dead) &&
		   !READ_ONCE(op->canceled) &&
		   !atomic_read(&store->bg_writers) &&
		   !(READ_ONCE(store->policy.flags) & IORING_OPAQUE_POLICY_F_AUTO_COMPACT))) {
		struct io_opaque_slot *slot = io_opaque_slot_at(store, op->slot);
		struct io_opaque_data *data = op->data;

		if (likely(slot && slot->reserved &&
			   slot->generation == op->handle >> IO_OPAQUE_INDEX_BITS)) {
			struct io_opaque_slot_cache *cache;

			if (data->forward_only)
				*object_flags = IORING_OPAQUE_OBJECT_F_FORWARD_ONLY;
			if (data->mapped)
				*object_flags |= IORING_OPAQUE_OBJECT_F_MAPPED;
			op->data = NULL;
			slot->reserved = false;
			op->slot_reserved = false;
			slot->born = jiffies;
			slot->retry = jiffies;
			/* Publish version after generation and metadata writes. */
			smp_store_release(&slot->data, data);
			cache = get_cpu_ptr(store->slot_cache);
			cache->nr_objects_delta++;
			put_cpu_ptr(store->slot_cache);
			return op->length;
		}
	}
	guard(spinlock)(&store->tables);
	return io_opaque_publish_locked(op, object_flags);
}

/* Roll back a private builder. No allocation, sleep or version put under tables. */
void io_opaque_slot_unreserve(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_slot *slot;

	if (!op->slot_reserved)
		return;
	guard(spinlock)(&store->tables);
	slot = io_opaque_slot_at(store, op->slot);
	if (slot && slot->reserved &&
	    slot->generation == op->handle >> IO_OPAQUE_INDEX_BITS) {
		slot->reserved = false;
		io_opaque_release_slot(store->objects, op->slot, slot->generation);
	}
	op->slot_reserved = false;
}

/* Pinning metadata is not proof that an external mapping cannot write bytes. */
int io_opaque_block_source_check(const struct io_opaque_data *data)
{
	struct io_opaque_extent *extent;

	if (!data->extent_indexed || io_opaque_chain_validate(data))
		return -EIO;
	for (extent = io_opaque_data_first(data); extent;
	     extent = io_opaque_data_next(data, extent)) {
		struct io_opaque_backing *root = extent->backing;

		if (!root->block_private || root->area ||
		    (root->ref != IO_OPAQUE_REF_UNIT &&
		     root->ref != IO_OPAQUE_REF_PAGE))
			return -EOPNOTSUPP;
	}
	return 0;
}

/* Stable input permits an atomic private copy; a metadata pin alone does not. */
bool io_opaque_content_stable(const struct io_opaque_data *data)
{
	struct io_opaque_extent *extent;

	if (!data->extent_indexed || io_opaque_chain_validate(data))
		return false;
	for (extent = io_opaque_data_first(data); extent;
	     extent = io_opaque_data_next(data, extent)) {
		struct io_opaque_backing *root = extent->backing;

		if (root->area || (!root->block_private && !root->content_stable))
			return false;
	}
	return true;
}

/* Success consumes the still-matching generation; a prior FREE is a no-op. */
bool io_opaque_block_consume(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_data *data = NULL;
	struct io_opaque_slot *slot;

	scoped_guard(spinlock, &store->tables) {
		slot = io_opaque_lookup(store, op->handle);
		if (slot)
			data = io_opaque_detach(store, slot);
	}
	io_opaque_data_put(store, data);
	return data != NULL;
}

/*
 * The version that a take assembled becomes an object, and needs its vector. It is the last
 * of what the take costs, and it is charged without the limit: it does not fail for lack of room.
 */
static int io_opaque_assemble(struct io_opaque_req *op)
{
	if (op->data->length != op->length)
		return -ENODATA;
	return io_opaque_vector(op->store, op->data, true, NULL);
}

static bool io_opaque_dense_layout(struct io_opaque_data *data)
{
	struct io_opaque_extent *x;
	u64 at = 0;

	if (!data->extent_indexed || io_opaque_chain_check(data))
		return false;

	for (x = io_opaque_data_first(data); x; x = io_opaque_data_next(data, x)) {
		u64 size = page_size(x->backing->page);

		if (x->start != at || x->offset || !x->backing->copied ||
		    !x->length || x->length > size ||
		    (x->length != size && at + x->length != data->length))
			return false;
		at += x->length;
	}
	return at == data->length;
}


static void io_opaque_ready(struct io_tw_req tw_req, io_tw_token_t tw)
{
	struct io_kiocb *req = tw_req.req;
	struct io_opaque_req *op = req->async_data;
	struct io_opaque_store *store = op->store;
	int ret = op->result;
	u64 object_flags = 0;

	io_tw_lock(req->ctx, tw);
	list_del_init(&op->cancel);
	op->phase = IO_OPAQUE_IDLE;
	if ((tw.cancel || READ_ONCE(op->canceled) || READ_ONCE(store->dead)) &&
	    !(op->op == IORING_OPAQUE_COMPACT && op->copy_committed))
		ret = -ECANCELED;
	if (ret >= 0 && op->op == IORING_OPAQUE_INSPECT)
		ret = io_opaque_copy(op->data, 0, op->data->length, op->addr);
	if (ret >= 0 && op->op == IORING_OPAQUE_RECV_OBJECT) {
		ret = io_opaque_assemble(op);
		if (!ret && op->dense_recv) {
			if (!io_opaque_dense_layout(op->data))
				ret = -EIO;
			else
				op->data->dense = true;
		}
		if (!ret)
			ret = io_opaque_publish(op, &object_flags);
	}
	if (ret < 0 && op->op == IORING_OPAQUE_RECV_OBJECT) {
		mutex_lock(&op->stream->lock);
		io_opaque_restore(op);
		io_opaque_stream_process(op->stream, op->registration);
		mutex_unlock(&op->stream->lock);
	}
	if (ret < 0)
		req_set_fail(req);
	if (ret < 0 && req->opcode == IORING_OP_OPAQUE_OBJ_SEND && op->progress)
		ret = op->progress;
	if (ret >= 0 && op->op == IORING_OPAQUE_RECV_OBJECT)
		io_req_set_res32(req, ret, 0, op->handle, object_flags);
	else
		io_req_set_res(req, ret, op->consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0);
	io_req_task_complete(tw_req, tw);
}

static struct io_opaque_store *io_opaque_get_store(struct io_kiocb *req, u32 id)
{
	return xa_load(&req->ctx->opaque_stores, id);
}

static bool io_opaque_stream_op(u16 op)
{
	return op == IORING_OPAQUE_INSPECT || op == IORING_OPAQUE_AVAILABLE ||
	       op == IORING_OPAQUE_DISCARD_MULTISHOT ||
	       op == IORING_OPAQUE_RECV_OBJECT ||
	       op == IORING_OPAQUE_DISCARD || op == IORING_OPAQUE_STREAM_STAT ||
	       op == IORING_OPAQUE_STREAM_CLOSE || op == IORING_OPAQUE_RECV_DATAGRAM;
}

static int
io_opaque_recv_stream_validate(const struct io_uring_opaque_recv_stream *cfg,
			       u64 offset, u32 cap)
{
	u64 end;

	if (!cap || cap > INT_MAX || cfg->flags || cfg->max_live_objects ||
	    cfg->reserved || cfg->reserved2)
		return -EINVAL;
	if (check_add_overflow(offset, (u64)cap, &end) ||
	    (cfg->byte_limit && check_add_overflow(offset, cfg->byte_limit, &end)))
		return -EOVERFLOW;
	return 0;
}

static int io_opaque_recv_stream_import(struct io_opaque_req *op)
{
	struct io_uring_opaque_recv_stream cfg = {};
	u32 size;
	int ret;

	if (op->addr) {
		if (get_user(size, (u32 __user *)op->addr))
			return -EFAULT;
		if (size < sizeof(cfg) || size > PAGE_SIZE)
			return -EINVAL;
		ret = copy_struct_from_user(&cfg, sizeof(cfg), op->addr, size);
		if (ret)
			return ret;
		if (cfg.size != size)
			return -EINVAL;
	}
	ret = io_opaque_recv_stream_validate(&cfg, op->offset, op->length);
	if (ret)
		return ret;
	op->recv_start = op->offset;
	op->recv_cap = op->length;
	op->recv_left = cfg.byte_limit;
	op->recv_limited = !!cfg.byte_limit;
	op->addr = NULL;
	return 0;
}

int io_opaque_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
	u32 id = READ_ONCE(sqe->opaque_store_id);
	u32 rw_flags = READ_ONCE(sqe->rw_flags);
	struct io_opaque_registration *reg = io_opaque_reg_peek(req->ctx, id);
	struct io_opaque_store *store = reg ? reg->store : io_opaque_get_store(req, id);
	struct io_opaque_req *op;
	u64 end;
	u16 cmd = READ_ONCE(sqe->ioprio);

	if (!store)
		return -ENXIO;
	if (store->rx)
		return io_opaque_rx_prep(req, sqe, store);
	if (READ_ONCE(sqe->fd) != -1 || (rw_flags &&
	     (cmd != IORING_OPAQUE_RECV_OBJECT ||
	      rw_flags & ~IORING_OPAQUE_RECV_F_DENSE)) ||
	    READ_ONCE(sqe->buf_index) || READ_ONCE(sqe->__pad2[0]) ||
	    (cmd > IORING_OPAQUE_RECV_DATAGRAM &&
	     cmd != IORING_OPAQUE_DISCARD_MULTISHOT) ||
	    (req->flags & (REQ_F_CQE_SKIP | REQ_F_FIXED_FILE)))
		return -EINVAL;
	if (cmd == IORING_OPAQUE_DISCARD_MULTISHOT && READ_ONCE(sqe->flags))
		return -EINVAL;
	if ((cmd == IORING_OPAQUE_STAT &&
	     READ_ONCE(sqe->len) != sizeof(struct io_uring_opaque_stat)) ||
	    (cmd == IORING_OPAQUE_OBJECT_STAT &&
	     READ_ONCE(sqe->len) != sizeof(struct io_uring_opaque_object_stat)) ||
	    (cmd == IORING_OPAQUE_STREAM_STAT &&
	     READ_ONCE(sqe->len) != sizeof(struct io_uring_opaque_stream_stat)))
		return -EINVAL;
	if (rw_flags && (store->maio || !store->fixed_tables))
		return -EOPNOTSUPP;
	if (likely(cmd == IORING_OPAQUE_FREE && reg)) {
		struct io_opaque_cmd_inline *ic;

		if (unlikely(READ_ONCE(sqe->off) || READ_ONCE(sqe->len) ||
			     READ_ONCE(sqe->addr3)))
			return -EINVAL;
		if (unlikely(READ_ONCE(store->dead)))
			return -ESHUTDOWN;
		BUILD_BUG_ON(sizeof(*ic) > sizeof(req->cmd));
		ic = io_kiocb_to_cmd(req, struct io_opaque_cmd_inline);
		ic->handle = READ_ONCE(sqe->addr);
		ic->store_id = id;
		ic->cmd = IORING_OPAQUE_FREE;
		return 0;
	}
	if (likely(cmd == IORING_OPAQUE_RECV_OBJECT && reg && !rw_flags &&
		   store->chunk_pool && store->slot_cache)) {
		struct io_opaque_cmd_inline *ic;
		u64 offset = READ_ONCE(sqe->off);
		u32 length = READ_ONCE(sqe->len);

		if (unlikely(check_add_overflow(offset, (u64)length, &end)))
			return -EOVERFLOW;
		if (unlikely(!length || length > INT_MAX || READ_ONCE(sqe->addr3)))
			return -EINVAL;
		if (unlikely(length > store->config.max_object_size ||
			     length > io_opaque_rx_limit(store)))
			return -EMSGSIZE;
		if (unlikely(READ_ONCE(store->dead)))
			return -ESHUTDOWN;
		BUILD_BUG_ON(sizeof(*ic) > sizeof(req->cmd));
		ic = io_kiocb_to_cmd(req, struct io_opaque_cmd_inline);
		ic->handle = READ_ONCE(sqe->addr);
		ic->offset = offset;
		ic->store_id = id;
		ic->length = length;
		ic->cmd = IORING_OPAQUE_RECV_OBJECT;
		return 0;
	}
	if (likely(cmd == IORING_OPAQUE_RECV_DATAGRAM && reg && !rw_flags &&
		   store->chunk_pool && store->slot_cache)) {
		struct io_opaque_cmd_inline *ic;
		u64 offset = READ_ONCE(sqe->off);
		u32 length = READ_ONCE(sqe->len);
		void __user *addr = u64_to_user_ptr(READ_ONCE(sqe->addr3));

		if (unlikely(offset || length < IORING_OPAQUE_DATAGRAM_SIZE ||
			     length > PAGE_SIZE || !addr))
			return -EINVAL;
		if (unlikely(READ_ONCE(store->dead)))
			return -ESHUTDOWN;
		BUILD_BUG_ON(sizeof(*ic) > sizeof(req->cmd));
		ic = io_kiocb_to_cmd(req, struct io_opaque_cmd_inline);
		ic->handle = READ_ONCE(sqe->addr);
		ic->addr = addr;
		ic->store_id = id;
		ic->length = length;
		ic->cmd = IORING_OPAQUE_RECV_DATAGRAM;
		return 0;
	}
	op = io_opaque_req_alloc(req, store, id, cmd);
	if (IS_ERR(op))
		return PTR_ERR(op);
	op->op = cmd;
	op->dense_recv = rw_flags & IORING_OPAQUE_RECV_F_DENSE;
	if (cmd <= IORING_OPAQUE_DISCARD || cmd == IORING_OPAQUE_AVAILABLE ||
	    cmd == IORING_OPAQUE_FREE ||
	    cmd == IORING_OPAQUE_DISCARD_MULTISHOT) {
		INIT_LIST_HEAD(&op->read);
		RB_CLEAR_NODE(&op->decision);
	}
	op->handle = READ_ONCE(sqe->addr);
	op->offset = READ_ONCE(sqe->off);
	op->length = READ_ONCE(sqe->len);
	op->addr = u64_to_user_ptr(READ_ONCE(sqe->addr3));
	if (cmd == IORING_OPAQUE_RECV_DATAGRAM) {
		op->metadata_size = op->length;
		return op->offset || op->length < IORING_OPAQUE_DATAGRAM_SIZE ||
		       op->length > PAGE_SIZE || !op->addr ? -EINVAL : 0;
	}
	if (cmd == IORING_OPAQUE_DISCARD_MULTISHOT) {
		io_opaque_recv_prep_creds(req);
		return io_opaque_recv_stream_import(op);
	}
	if (cmd == IORING_OPAQUE_CREATE) {
		u64 pointer = READ_ONCE(sqe->addr3);

		if (op->handle || op->offset || !op->length ||
		    op->length > INT_MAX || !pointer)
			return -EINVAL;
		if (op->length > store->config.max_object_size ||
		    ALIGN((u64)op->length, PAGE_SIZE) > io_opaque_rx_limit(store))
			return -EMSGSIZE;
		if (check_add_overflow(pointer, (u64)op->length, &end) ||
		    pointer > ULONG_MAX || end > ULONG_MAX ||
		    !access_ok(op->addr, op->length))
			return -EFAULT;
		return 0;
	}
	if (check_add_overflow(op->offset, (u64)op->length, &end))
		return -EOVERFLOW;
	if (cmd <= IORING_OPAQUE_READ_OBJECT || cmd == IORING_OPAQUE_AVAILABLE) {
		if (!op->length || op->length > INT_MAX)
			return -EINVAL;
		if ((cmd == IORING_OPAQUE_INSPECT || cmd == IORING_OPAQUE_READ_OBJECT) &&
		    (op->length > IO_OPAQUE_READ_MAX || !op->addr))
			return -EINVAL;
		if ((cmd == IORING_OPAQUE_RECV_OBJECT || cmd == IORING_OPAQUE_DISCARD ||
		     cmd == IORING_OPAQUE_AVAILABLE) && op->addr)
			return -EINVAL;
		if (cmd == IORING_OPAQUE_RECV_OBJECT &&
		    (op->length > store->config.max_object_size ||
		     op->length > io_opaque_rx_limit(store)))
			return -EMSGSIZE;
	} else if (op->offset) {
		return -EINVAL;
	}
	if (cmd == IORING_OPAQUE_FREE || cmd == IORING_OPAQUE_STREAM_CLOSE ||
	    cmd == IORING_OPAQUE_COMPACT) {
		if (op->length || op->addr)
			return -EINVAL;
	}
	if (cmd == IORING_OPAQUE_STAT || cmd == IORING_OPAQUE_SET_POLICY) {
		if (op->handle || !op->addr)
			return -EINVAL;
	}
	if (cmd == IORING_OPAQUE_OBJECT_EXTENTS) {
		/* A buffer of size 0 asks for the size that the vector needs. */
		if (op->length && !op->addr)
			return -EINVAL;
		if (!store->maio)
			return -EOPNOTSUPP;
	}
	return 0;
}

/* Resolve resources when links permit execution, never while preparing SQEs. */
static int io_opaque_resolve(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_data *data;
	struct io_opaque_slot *slot;
	u16 cmd = op->op;
	int ret = 0;

	if (op->resolved)
		return 0;
	if (io_opaque_stream_op(cmd)) {
		struct io_opaque_stream_slot *sslot = NULL;

		if (likely(!atomic_read(&store->ever_shared))) {
			if (op->handle)
				sslot = io_opaque_stream_slot_at(store,
								 io_opaque_index(op->handle));
			if (!sslot || sslot->generation != op->handle >> IO_OPAQUE_INDEX_BITS ||
			    !sslot->stream) {
				ret = -ESTALE;
			} else {
				op->stream = sslot->stream;
				refcount_inc(&op->stream->refs);
				op->req->file = get_file(op->stream->file);
			}
		} else {
			guard(spinlock)(&store->tables);
			if (op->handle)
				sslot = io_opaque_stream_slot_at(store,
								 io_opaque_index(op->handle));
			if (!sslot || sslot->generation != op->handle >> IO_OPAQUE_INDEX_BITS ||
			    !sslot->stream) {
				ret = -ESTALE;
			} else {
				op->stream = sslot->stream;
				refcount_inc(&op->stream->refs);
				op->req->file = get_file(op->stream->file);
			}
		}
	} else if (cmd == IORING_OPAQUE_READ_OBJECT || cmd == IORING_OPAQUE_OBJECT_STAT ||
		   cmd == IORING_OPAQUE_OBJECT_EXTENTS) {
		guard(spinlock)(&store->tables);
		slot = io_opaque_lookup(store, op->handle);
		data = slot ? io_opaque_slot_data(store, slot) : NULL;
		if (!data) {
			ret = -ESTALE;
		} else {
			op->data = data;
			refcount_inc(&data->refs);
			if (cmd == IORING_OPAQUE_READ_OBJECT &&
			    (op->offset > data->length || op->length > data->length - op->offset))
				ret = -ERANGE;
		}
	}
	if (ret)
		return ret;
	if (op->stream && op->stream->datagram &&
	    cmd != IORING_OPAQUE_RECV_DATAGRAM &&
	    cmd != IORING_OPAQUE_STREAM_CLOSE && cmd != IORING_OPAQUE_STREAM_STAT)
		return -EOPNOTSUPP;
	if (cmd == IORING_OPAQUE_INSPECT || cmd == IORING_OPAQUE_RECV_OBJECT) {
		op->data = io_opaque_data_new_owned(store, op->registration);
		if (!op->data)
			return -ENOMEM;
	}
	if (cmd == IORING_OPAQUE_RECV_OBJECT) {
		ret = io_opaque_slot_reserve(op);
		if (ret)
			return ret;
	}
	op->resolved = true;
	return 0;
}

static int io_opaque_range_start(struct io_opaque_req *op)
{
	struct io_opaque_stream *stream = op->stream;
	struct rb_node *node;
	int ret = 0;

	guard(mutex)(&stream->lock);
	if (stream->closed)
		return -ECANCELED;
	if (io_opaque_recv_overlap(stream, op->offset, op->length))
		return -EBUSY;
	if (op->op == IORING_OPAQUE_INSPECT || op->op == IORING_OPAQUE_AVAILABLE) {
		for (node = rb_first_cached(&stream->decisions); node; node = rb_next(node)) {
			struct io_opaque_req *other;

			other = rb_entry(node, struct io_opaque_req, decision);

			if (io_opaque_overlap(op->offset, 1, other->offset, other->length))
				return -EBUSY;
		}
		list_add_tail(&op->read, &stream->reads);
	} else {
		ret = io_opaque_range_insert(op);
		if (ret)
			return ret;
	}
	io_opaque_wait(op, IO_OPAQUE_RANGE_WAIT);
	io_opaque_hold_update(stream);
	io_opaque_stream_process(stream, op->registration);
	/* A decision, or an INSPECT still waiting for bytes, may let collection continue. */
	if ((op->op != IORING_OPAQUE_INSPECT && op->op != IORING_OPAQUE_AVAILABLE) ||
	    !list_empty(&op->read))
		io_opaque_wake_stream(stream);
	return IOU_ISSUE_SKIP_COMPLETE;
}

static int io_opaque_recv_stream_admit(struct io_opaque_req *op)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_opaque_req *other;
	struct rb_node *node;
	struct io_opaque_extent *extent, *first = NULL;
	u64 cursor = op->offset;

	lockdep_assert_held(&stream->lock);
	if (stream->closed)
		return -ECANCELED;
	if (stream->recv_arm)
		return -EBUSY;
	for (node = rb_first_cached(&stream->decisions); node; node = rb_next(node)) {
		other = rb_entry(node, struct io_opaque_req, decision);
		if (other->offset + other->length > cursor)
			return -EBUSY;
	}
	list_for_each_entry(other, &stream->reads, read)
		if (other->offset + other->length > cursor)
			return -EBUSY;
	/* Validate once, then seek/check suffix continuity once, only at admission. */
	if (!io_opaque_stream_valid(stream))
		return -EIO;
	for (extent = io_opaque_stream_first(stream); extent;
	     extent = io_opaque_stream_next(stream, extent)) {
		if (extent->start + extent->length <= cursor)
			continue;
		if (extent->start > cursor)
			return -ENODATA;
		if (!first)
			first = extent;
		cursor = extent->start + extent->length;
	}
	if (cursor < stream->next)
		return -ENODATA;
	op->recv_extent = first;
	stream->recv_arm = op;
	io_opaque_hold_update(stream);
	return 0;
}

static int io_opaque_recv_stream_start(struct io_opaque_req *op)
{
	int ret;

	guard(mutex)(&op->stream->lock);
	ret = io_opaque_recv_stream_admit(op);
	if (ret)
		return ret;
	io_opaque_wait(op, IO_OPAQUE_RANGE_WAIT);
	/* One admission nudge; an idle collector must not bounce task work back. */
	if (op->offset > op->stream->next) {
#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
		op->stream->collector_nudges++;
#endif
		io_opaque_wake_stream(op->stream);
	}
	io_opaque_recv_stream_wake(op->stream, op->offset == op->stream->next);
	return IOU_ISSUE_SKIP_COMPLETE;
}

static int io_opaque_stat_copy(struct io_opaque_req *op, const void *stat, u32 size)
{
	if (!op->addr || op->length != size)
		return -EINVAL;
	return copy_struct_to_user(op->addr, op->length, stat, size, NULL);
}

/*
 * The pair that names the bytes of an extent in the area of the instance of
 * the store: the area offset of the page, plus the offset of the extent in the
 * page. An extent outside the area gets IORING_OPAQUE_EXTENT_UNMAPPED. Capture
 * copies every byte outside the area into it, so a captured object has none.
 * IORING_OPAQUE_CREATE copies into ordinary pages even in a bound store, so
 * all the extents of a created object are of this kind. The mark and the lookup
 * together keep the answer true for both.
 */
static struct io_uring_opaque_extent
io_opaque_extent_pair(struct io_opaque_store *store, const struct io_opaque_extent *extent)
{
	struct io_uring_opaque_extent pair = {
		.area_off = IORING_OPAQUE_EXTENT_UNMAPPED,
		.len = extent->length,
	};
	u64 page_off;

	if (extent->backing->area &&
	    io_zcrx_maio_page_off(store->maio, extent->backing->page, &page_off))
		pair.area_off = page_off + extent->offset;
	return pair;
}

/*
 * Write the extents of the object of @op to the user buffer, and return the
 * number of bytes. *@needed is the size of the whole vector. The list of
 * extents does not change after the object is published, and nr counts it.
 */
static int io_opaque_extents(struct io_opaque_req *op, u64 *needed)
{
	struct io_opaque_extent *extent;
	u64 done = 0;

	if (op->data->extent_indexed && io_opaque_chain_validate(op->data))
		return -EIO;
	*needed = (u64)op->data->nr * sizeof(struct io_uring_opaque_extent);
	if (op->length < *needed)
		return -EOVERFLOW;
	for (extent = io_opaque_data_first(op->data); extent;
	     extent = io_opaque_data_next(op->data, extent)) {
		struct io_uring_opaque_extent pair = io_opaque_extent_pair(op->store, extent);

		/* Never write past the vector that the buffer was checked for. */
		if (WARN_ON_ONCE(done == *needed))
			break;
		if (copy_to_user(op->addr + done, &pair, sizeof(pair)))
			return -EFAULT;
		done += sizeof(pair);
	}
	return done;
}

static int io_opaque_stat(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_uring_opaque_stat stat = {
		.size = sizeof(stat),
		.backing_bytes = atomic64_read(&store->bytes),
		.hard_limit = store->config.hard_limit,
		.copied_bytes = atomic64_read(&store->copied),
		.compacted_bytes = atomic64_read(&store->compacted),
		.compact_count = atomic64_read(&store->compactions),
		.extents = io_opaque_stat_extents(store),
		.framing_bytes = atomic64_read(&store->framing),
		.framing_copied_bytes = atomic64_read(&store->framing_copied),
		.memory_mode = io_opaque_memory_mode(store),
	};

	if (op->length != sizeof(stat))
		return -EINVAL;
	/* Framing in the reply reserve is charged outside bytes. */
	stat.backing_bytes += atomic64_read(&store->reserve_framing);
	if (store->slot_cache) {
		int cpu;

		for_each_possible_cpu(cpu) {
			struct io_opaque_slot_cache *cache = per_cpu_ptr(store->slot_cache, cpu);

			if (!READ_ONCE(cache->nr_objects_delta))
				continue;
			spin_lock(&cache->lock);
			if (cache->nr_objects_delta) {
				spin_lock(&store->tables);
				store->nr_objects += cache->nr_objects_delta;
				cache->nr_objects_delta = 0;
				spin_unlock(&store->tables);
			}
			spin_unlock(&cache->lock);
		}
	}
	spin_lock(&store->tables);
	stat.objects = store->nr_objects;
	stat.streams = store->nr_streams;
	spin_unlock(&store->tables);
	return io_opaque_stat_copy(op, &stat, sizeof(stat));
}

/* Construction is synchronous under the ring lock, like READ_OBJECT copies. */
static int io_opaque_create_build(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct mem_cgroup *old = set_active_memcg(store->memcg);
	u64 done = 0;
	int ret = 0;

	io_opaque_builder_index_init(store, op->data);
	if (store->maio) {
		while (done < op->length) {
			u64 pages_left = DIV_ROUND_UP_ULL(op->length - done, PAGE_SIZE);
			u32 want = min_t(u64, pages_left, 16);
			u32 got = 0, k;
			u64 area_off = 0;
			struct page *base;

			base = io_zcrx_maio_alloc_run(store->maio, want, &got, &area_off);
			if (!base || !got) {
				ret = -ENOMEM;
				goto out;
			}
			for (k = 0; k < got && done < op->length; k++) {
				struct page *page = base + k;
				struct io_opaque_extent *extent;
				u32 bytes = min_t(u64, op->length - done, PAGE_SIZE);
				unsigned long left;
				void *mapped;

				extent = io_opaque_extent_new_owned(store, op->registration,
								    page, 0, bytes, done,
								    IO_OPAQUE_EXT_RESERVED);
				if (IS_ERR(extent)) {
					u32 r;

					for (r = k; r < got; r++)
						io_zcrx_maio_page_put(store->maio, base + r);
					ret = PTR_ERR(extent);
					goto out;
				}
				op->create_reserved -= PAGE_SIZE;
				extent->backing->area = true;
				extent->backing->copied = true;
				extent->backing->ref = IO_OPAQUE_REF_MAIO;
				extent->backing->units = 1;
				extent->backing->block_private = true;
				if (op->data->extent_indexed)
					io_opaque_builder_index_append(store, op->data, extent);
				else {
					io_opaque_extent_owner(extent, op->data);
					list_add_tail(&extent->list, &op->data->extents);
				}
				mapped = kmap_local_page(page);
				left = copy_from_user(mapped, op->addr + done, bytes);
				kunmap_local(mapped);
				atomic64_add(bytes - left, &store->copied);
				if (left) {
					u32 r;

					for (r = k + 1; r < got; r++)
						io_zcrx_maio_page_put(store->maio, base + r);
					ret = -EFAULT;
					goto out;
				}
				done += bytes;
				op->data->length = done;
			}
			cond_resched();
		}
		ret = io_opaque_vector(store, op->data, false, NULL);
		if (!ret) {
			op->data->dense = true;
			io_opaque_data_build_tx_cache(store, op->data);
		}
		goto out;
	}
	while (done < op->length) {
		u64 pages_left = DIV_ROUND_UP_ULL(op->length - done, PAGE_SIZE);
		struct io_opaque_extent *extent;
		unsigned int order;
		struct page *page = NULL;
		bool owned_folio = false;
		u32 chunk, written = 0;

		if (pages_left >= 2 &&
		    (!store->dense_inventory ||
		     pages_left < (1ULL << store->dense_inventory->order))) {
			order = min_t(unsigned int, IO_OPAQUE_MAX_ORDER, ilog2(pages_left));
			page = io_opaque_owned_page(&order);
			if (page && order > 0) {
				owned_folio = true;
			} else if (page) {
				put_page(page);
				page = NULL;
			}
		}
		if (!page)
			page = io_opaque_dest_page(store, pages_left, &order);
		if (!page) {
			ret = -ENOMEM;
			goto out;
		}
		chunk = min_t(u64, op->length - done, PAGE_SIZE << order);
		extent = io_opaque_extent_new_owned(store, op->registration, page, 0, chunk, done,
					      IO_OPAQUE_EXT_RESERVED);
		if (IS_ERR(extent)) {
			if (owned_folio)
				put_page(page);
			else
				io_opaque_unit_put(store, page);
			ret = PTR_ERR(extent);
			goto out;
		}
		op->create_reserved -= page_size(page);
		extent->backing->copied = true;
		extent->backing->ref = owned_folio ? IO_OPAQUE_REF_PAGE : IO_OPAQUE_REF_UNIT;
		extent->backing->units = 1;
		extent->backing->block_private = true;
		if (op->data->extent_indexed)
			io_opaque_builder_index_append(store, op->data, extent);
		else {
			io_opaque_extent_owner(extent, op->data);
			list_add_tail(&extent->list, &op->data->extents);
		}
		while (written < chunk) {
			u32 bytes = min_t(u32, chunk - written, PAGE_SIZE);
			unsigned long left;
			void *mapped;

			mapped = kmap_local_page(page + (written >> PAGE_SHIFT));
			left = copy_from_user(mapped, op->addr + done + written, bytes);
			kunmap_local(mapped);
			atomic64_add(bytes - left, &store->copied);
			if (left) {
				ret = -EFAULT;
				goto out;
			}
			written += bytes;
		}
		done += chunk;
		op->data->length = done;
		cond_resched();
	}
	ret = io_opaque_vector(store, op->data, false, NULL);
	if (!ret) {
		op->data->dense = true;
		io_opaque_data_build_tx_cache(store, op->data);
	}
out:
	set_active_memcg(old);
	return ret;
}

struct io_opaque_dgram_ctx {
	struct io_opaque_req *op;
	struct io_opaque_stream capture;
};

struct io_opaque_dgram_scratch {
	struct io_opaque_req op;
	struct io_opaque_dgram_ctx dgram;
};

static int io_opaque_datagram_capture(struct sk_buff *skb,
				      struct io_opaque_dgram_ctx *dgram)
{
	struct io_opaque_req *op = dgram->op;
	struct io_opaque_store *store = op->store;
	struct io_opaque_stream *capture = &dgram->capture;
	int ret;

	op->length = udp_skb_len(skb);
	if (op->length > 65507 || op->length > store->config.max_object_size ||
	    op->length > io_opaque_rx_limit(store))
		return -EMSGSIZE;
	op->data = io_opaque_data_new_owned(store, op->registration);
	if (!op->data)
		return -ENOMEM;
	ret = io_opaque_slot_reserve(op);
	if (ret)
		return ret;
	INIT_LIST_HEAD(&capture->extents);
	INIT_LIST_HEAD(&capture->reads);
	capture->decisions = RB_ROOT_CACHED;
	capture->next = 0;
	capture->nr_pending = 0;
	capture->call_entry = 0;
	capture->in_call = !!capture->pending;
	op->offset = 0;
	op->progress = 0;
	op->copied_bytes = 0;
	rb_link_node(&op->decision, NULL, &capture->decisions.rb_root.rb_node);
	rb_insert_color_cached(&op->decision, &capture->decisions, true);
	while (capture->next < op->length) {
		ret = io_opaque_capture_part(capture, skb, capture->next,
					     op->length - capture->next, false, 0, true);
		if (ret <= 0) {
			ret = ret ?: -ENODATA;
			goto done;
		}
		capture->next += ret;
	}
	if (op->data->length != op->length) {
		ret = -ENODATA;
		goto done;
	}
	ret = io_opaque_vector(store, op->data, false, NULL);
	if (!ret)
		op->data->datagram = true;
done:
	RB_CLEAR_NODE(&op->decision);
	io_opaque_block_retire(capture);
	if (ret)
		io_opaque_settle_call(capture, skb, 0, 0);
	return ret;
}

static int io_opaque_datagram_build(struct sk_buff *skb, void *arg)
{
	struct io_opaque_dgram_ctx *dgram = arg;
	struct io_opaque_req *op = dgram->op;
	struct socket *sock __maybe_unused = sock_from_file(op->stream->file);
	struct sockaddr_in peer = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = ip_hdr(skb)->saddr,
		.sin_port = udp_hdr(skb)->source,
	};
	int peer_len __maybe_unused = sizeof(peer);
	struct io_uring_opaque_datagram meta = {
		.size = sizeof(meta),
		.gso_size = (skb_is_gso(skb) &&
			     (skb_shinfo(skb)->gso_type & SKB_GSO_UDP_L4)) ?
			    skb_shinfo(skb)->gso_size : 0,
		.peer_addr = ip_hdr(skb)->saddr,
		.local_addr = ip_hdr(skb)->daddr,
		.peer_port = udp_hdr(skb)->source,
		.local_port = udp_hdr(skb)->dest,
		.ifindex = inet_iif(skb),
	};
	int ret;

	ret = io_opaque_datagram_capture(skb, dgram);
	if (ret)
		return ret;
	/* Socket lock is held, as for the mapped receive's address hook. */
	BPF_CGROUP_RUN_SA_PROG(sock->sk, (struct sockaddr_unsized *)&peer,
			       &peer_len, CGROUP_UDP4_RECVMSG);
	meta.peer_addr = peer.sin_addr.s_addr;
	meta.peer_port = peer.sin_port;
	meta.copied_bytes = op->copied_bytes;
	meta.retained_bytes = op->length - op->copied_bytes;
	if (likely(op->metadata_size == sizeof(meta)))
		ret = copy_to_user(op->addr, &meta, sizeof(meta)) ? -EFAULT : 0;
	else
		ret = copy_struct_to_user(op->addr, op->metadata_size, &meta,
					  sizeof(meta), NULL);
	if (ret)
		io_opaque_settle_call(&dgram->capture, skb, 0, 0);
	return ret;
}

static void io_opaque_datagram_settle(struct sk_buff *skb, void *arg, bool commit)
{
	struct io_opaque_dgram_ctx *dgram = arg;

	io_opaque_settle_call(&dgram->capture, skb, 0,
			      commit ? dgram->op->length : 0);
}

static int io_opaque_datagram_read_with_ctx(struct io_opaque_req *op,
					    struct io_opaque_stream *stream,
					    struct socket *sock,
					    struct udp_named_drops *drops,
					    struct io_opaque_dgram_ctx *dgram)
{
	int ret;

	dgram->op = op;
	dgram->capture.store = op->store;
	dgram->capture.capture_registration = op->registration;
	dgram->capture.pending = stream->pending;
	dgram->capture.block = NULL;
	dgram->capture.corrupt = false;
	dgram->capture.owned = 0;
	dgram->capture.undecided = 0;
	dgram->capture.error = 0;
	ret = udp_read_owned_named(sock->sk, &stream->owner,
				   io_opaque_datagram_build,
				   io_opaque_datagram_settle,
				   dgram, drops);
	WARN_ON_ONCE(dgram->capture.nr_pending);
	return ret;
}

static noinline_for_stack int
io_opaque_datagram_read_locked(struct io_opaque_req *op,
			       struct io_opaque_stream *stream,
			       struct socket *sock,
			       struct udp_named_drops *drops)
{
	struct io_opaque_dgram_ctx dgram = {};

	return io_opaque_datagram_read_with_ctx(op, stream, sock, drops, &dgram);
}

static int io_opaque_datagram_recv_with_ctx(struct io_opaque_req *op,
					    struct io_opaque_dgram_ctx *dgram)
{
	struct io_opaque_stream *stream = op->stream;
	struct io_uring_opaque_datagram meta;
	struct socket *sock = sock_from_file(stream->file);
	struct udp_named_drops drops = {};
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
	struct mem_cgroup *old;
	u32 bound = min_t(u64, 65507, min_t(u64, op->store->config.max_object_size,
					   io_opaque_rx_limit(op->store)));
	u64 flags = 0;
	int ret;

	if (!stream->datagram)
		return -EOPNOTSUPP;
	/*
	 * The issue core installs the request credentials, not the COLLECT creator's.
	 * Authorize this real nonblocking receive, not its metadata buffer size.
	 */
	ret = security_socket_recvmsg(sock, &msg, bound, MSG_DONTWAIT);
	if (ret)
		return ret;
	if (likely(op->metadata_size == sizeof(meta))) {
		if (unlikely(copy_from_user(&meta, op->addr, sizeof(meta))))
			return -EFAULT;
	} else {
		ret = copy_struct_from_user(&meta, sizeof(meta), op->addr,
					    op->metadata_size);
		if (ret)
			return ret;
	}
	if (meta.size != op->metadata_size || meta.reserved)
		return -EINVAL;
	guard(mutex)(&stream->lock);
	if (stream->closed)
		return -ECANCELED;
	if (skb_queue_empty_lockless(&sock->sk->sk_receive_queue) &&
	    skb_queue_empty_lockless(&udp_sk(sock->sk)->reader_queue) &&
	    READ_ONCE(sock->sk->sk_rx_owner) == &stream->owner &&
	    sock->sk->sk_prot == sock->sk->sk_prot_creator &&
	    !udp_sk(sock->sk)->encap_type)
		return -EAGAIN;
	old = set_active_memcg(op->store->memcg);
	lock_sock(sock->sk);
	if (sock->sk->sk_prot != sock->sk->sk_prot_creator ||
	    udp_sk(sock->sk)->encap_type)
		ret = -EOPNOTSUPP;
	else if (dgram)
		ret = io_opaque_datagram_read_with_ctx(op, stream, sock, &drops, dgram);
	else
		ret = io_opaque_datagram_read_locked(op, stream, sock, &drops);
	release_sock(sock->sk);
	set_active_memcg(old);
	if (!ret)
		ret = io_opaque_publish(op, &flags);
	if (ret >= 0)
		io_req_set_res32(op->req, ret, 0, op->handle, flags);
	return ret < 0 ? ret : IOU_ISSUE_SKIP_COMPLETE;
}

static int io_opaque_datagram_recv(struct io_opaque_req *op)
{
	return io_opaque_datagram_recv_with_ctx(op, NULL);
}

static int io_opaque_create(struct io_opaque_req *op, unsigned int issue_flags)
{
	struct io_ring_ctx *ctx = op->req->ctx;
	u64 charge = ALIGN((u64)op->length, PAGE_SIZE);
	u64 object_flags = 0;
	struct mem_cgroup *old;
	int ret;

	io_ring_submit_lock(ctx, issue_flags);
	if (READ_ONCE(op->store->dead)) {
		ret = -ESHUTDOWN;
		goto unlock;
	}
	old = set_active_memcg(op->store->memcg);
	op->data = io_opaque_data_new_owned(op->store, op->registration);
	set_active_memcg(old);
	if (!op->data) {
		ret = -ENOMEM;
		goto unlock;
	}
	ret = io_opaque_slot_reserve(op);
	if (ret)
		goto unlock;
	if (!io_opaque_charge(op->store, charge, true)) {
		ret = -ENOBUFS;
		goto unlock;
	}
	op->create_reserved = charge;
	ret = io_opaque_create_build(op);
	if (!ret)
		ret = io_opaque_publish(op, &object_flags);
unlock:
	io_req_set_res32(op->req, ret, 0, ret >= 0 ? op->handle : 0, object_flags);
	if (ret < 0)
		req_set_fail(op->req);
	io_ring_submit_unlock(ctx, issue_flags);
	return IOU_COMPLETE;
}

static int io_opaque_free_inline_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_cmd_inline *ic = io_kiocb_to_cmd(req, struct io_opaque_cmd_inline);
	struct io_opaque_registration *reg;
	struct io_opaque_store *store;
	int ret;

	io_ring_submit_lock(req->ctx, issue_flags);
	reg = io_opaque_reg_peek(req->ctx, ic->store_id);
	if (unlikely(!reg)) {
		ret = -ENXIO;
		goto out;
	}
	store = reg->store;
	if (unlikely(READ_ONCE(store->dead))) {
		ret = -ESHUTDOWN;
		goto out;
	}
	ret = io_opaque_free_handle(store, ic->handle);
out:
	if (ret < 0)
		req_set_fail(req);
	io_req_set_res(req, ret, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

static struct io_opaque_req *
io_opaque_recv_promote(struct io_kiocb *req, struct io_opaque_registration *reg,
		       const struct io_opaque_cmd_inline *ic)
{
	struct io_opaque_req *op;

	op = io_opaque_req_alloc(req, reg->store, ic->store_id,
				 IORING_OPAQUE_RECV_OBJECT);
	if (IS_ERR(op))
		return op;
	op->op = IORING_OPAQUE_RECV_OBJECT;
	op->dense_recv = false;
	INIT_LIST_HEAD(&op->read);
	RB_CLEAR_NODE(&op->decision);
	op->handle = ic->handle;
	op->offset = ic->offset;
	op->length = ic->length;
	op->addr = NULL;
	return op;
}

/*
 * Synchronously slice [offset, offset + length) from the head of @stream into
 * a newly published object when all bytes are already buffered and no decision
 * or read is pending. Returns 1 on synchronous completion (caller completes
 * @req with @handle_out/@flags_out), 0 to fall back to async promotion, or a
 * negative errno on hard failure.
 */
static int io_opaque_recv_inline_take(struct io_opaque_store *store,
				      struct io_opaque_registration *reg,
				      struct io_opaque_stream *stream,
				      u64 offset, u32 length,
				      u64 *handle_out, u64 *flags_out)
{
	struct io_opaque_extent *first = io_opaque_stream_first(stream);
	struct io_opaque_extent *tail_ext = NULL;
	struct io_opaque_backing *prev_backing = NULL;
	struct io_opaque_chunk *pool = store->chunk_pool;
	struct io_opaque_data *data;
	struct io_opaque_slot *slot;
	struct io_opaque_slot_cache *cache;
	bool contig = false, need_tail = false;
	bool mapped = true, maio_pooled = true, pp_pooled = true;
	u64 charge = 0, handle, object_flags = 0;
	u32 slot_idx, done = 0;
	int ret;

	if (unlikely(!first || first->start != offset ||
		     READ_ONCE(first->stream_owner) != stream ||
		     !io_opaque_backing_in_pool(store, first->backing)))
		return 0;

	if (likely(first->length >= length)) {
		contig = true;
		need_tail = first->length > length;
	} else {
		struct io_opaque_extent *cur = first;
		u64 pos = offset;
		u64 end = offset + length;

		while (cur && cur->start == pos && cur->length &&
		       READ_ONCE(cur->stream_owner) == stream &&
		       io_opaque_backing_in_pool(store, cur->backing)) {
			u64 step = min_t(u64, end - pos, cur->length);

			pos += step;
			if (pos == end) {
				contig = true;
				need_tail = cur->start + cur->length > end;
				break;
			}
			cur = io_opaque_stream_next(stream, cur);
		}
	}
	if (unlikely(!contig))
		return 0;

	data = io_opaque_data_new_owned(store, reg);
	if (unlikely(!data))
		return -ENOMEM;
	ret = io_opaque_slot_pop_cached(store, &slot_idx);
	if (unlikely(ret)) {
		io_opaque_data_put(store, data);
		return ret;
	}
	if (need_tail) {
		tail_ext = io_opaque_standalone_get(store, reg);
		if (unlikely(!tail_ext)) {
			io_opaque_slot_cache_put(store, slot_idx, false);
			io_opaque_data_put(store, data);
			return -ENOMEM;
		}
	}

	data->extent_indexed = true;
	data->chain_store = store;
	data->first = IO_OPAQUE_CHAIN_END;
	data->last = IO_OPAQUE_CHAIN_END;
	while (done < length) {
		struct io_opaque_extent *cur = io_opaque_stream_first(stream);
		struct io_opaque_extent *ext;
		enum io_opaque_ref kind;
		u32 rem = length - done;
		u32 ext_idx;

		if (cur->length <= rem) {
			u32 next_idx = cur->next;

			stream->first = next_idx;
			if (next_idx != IO_OPAQUE_CHAIN_END)
				io_opaque_stream_at(stream, next_idx)->prev = IO_OPAQUE_CHAIN_END;
			else
				stream->last = IO_OPAQUE_CHAIN_END;
			WRITE_ONCE(cur->stream_owner, NULL);
			stream->owned--;
			INIT_LIST_HEAD(&cur->list);
			cur->start = done;
			ext = cur;
			done += cur->length;
		} else {
			percpu_counter_inc(&store->extents);
			tail_ext->backing = cur->backing;
			tail_ext->start = done;
			tail_ext->offset = cur->offset;
			tail_ext->length = rem;
			tail_ext->embedded = false;
			tail_ext->pooled = true;
			tail_ext->secondary = false;
			INIT_LIST_HEAD(&tail_ext->list);
			WRITE_ONCE(tail_ext->stream_owner, NULL);
			io_opaque_backing_get(tail_ext->backing);
			cur->start += rem;
			cur->offset += rem;
			cur->length -= rem;
			ext = tail_ext;
			done += rem;
		}
		ext_idx = container_of(ext, struct io_opaque_chunk, extent) - pool;
		io_opaque_extent_owner(ext, data);
		ext->next = IO_OPAQUE_CHAIN_END;
		if (data->nr)
			io_opaque_chain_at(data, data->last)->next = ext_idx;
		else
			data->first = ext_idx;
		data->last = ext_idx;
		data->nr++;
		if (ext->backing != prev_backing) {
			charge += ext->backing->charge;
			data->chunks++;
			prev_backing = ext->backing;
		}
		if (ext->secondary)
			data->chunks++;
		kind = io_opaque_backing_kind(ext->backing);
		mapped &= ext->backing->area;
		maio_pooled &= kind == IO_OPAQUE_REF_MAIO;
		pp_pooled &= kind == IO_OPAQUE_REF_PP;
	}
	stream->undecided -= length;
	data->length = length;
	data->charge = charge;
	data->mapped = mapped;
	data->maio_pooled = maio_pooled;
	data->pp_pooled = pp_pooled;
	data->forward_only = io_opaque_memory_mode(store) == IORING_OPAQUE_MEMORY_LOWMEM;
	data->chain_validated = true;

	slot = io_opaque_slot_at(store, slot_idx);
	slot->reserved = false;
	WRITE_ONCE(slot->generation, slot->generation + 1);
	handle = io_opaque_handle(slot_idx, slot->generation);
	if (data->forward_only)
		object_flags = IORING_OPAQUE_OBJECT_F_FORWARD_ONLY;
	if (data->mapped)
		object_flags |= IORING_OPAQUE_OBJECT_F_MAPPED;
	slot->born = jiffies;
	slot->retry = jiffies;
	/* Publish version after generation and metadata writes. */
	smp_store_release(&slot->data, data);
	cache = get_cpu_ptr(store->slot_cache);
	cache->nr_objects_delta++;
	put_cpu_ptr(store->slot_cache);

	io_opaque_hold_update(stream);
	if (!stream->undecided ||
	    (stream->collector && stream->collector->phase == IO_OPAQUE_BUDGET_POLL))
		io_opaque_wake_stream(stream);
	*handle_out = handle;
	*flags_out = object_flags;
	return 1;
}

static int io_opaque_recv_inline_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_cmd_inline *ic = io_kiocb_to_cmd(req, struct io_opaque_cmd_inline);
	struct io_opaque_registration *reg;
	struct io_opaque_store *store;
	struct io_opaque_req *op;
	int ret;

	io_ring_submit_lock(req->ctx, issue_flags);
	reg = io_opaque_reg_peek(req->ctx, ic->store_id);
	if (unlikely(!reg)) {
		ret = -ENXIO;
		goto fail_unlock;
	}
	store = reg->store;
	if (unlikely(READ_ONCE(store->dead))) {
		ret = -ESHUTDOWN;
		goto fail_unlock;
	}

	if (likely(store->slot_cache && store->chunk_pool &&
		   !atomic_read(&store->ever_shared) &&
		   !atomic_read(&store->bg_writers) &&
		   !(READ_ONCE(store->policy.flags) & IORING_OPAQUE_POLICY_F_AUTO_COMPACT) &&
		   !static_branch_unlikely(&io_opaque_stream_debug_key))) {
		struct io_opaque_stream_slot *sslot = NULL;
		struct io_opaque_stream *stream;

		if (ic->handle)
			sslot = io_opaque_stream_slot_at(store, io_opaque_index(ic->handle));
		if (unlikely(!sslot ||
			     sslot->generation != ic->handle >> IO_OPAQUE_INDEX_BITS ||
			     !sslot->stream)) {
			ret = -ESTALE;
			goto fail_unlock;
		}
		stream = sslot->stream;
		if (unlikely(stream->datagram)) {
			ret = -EOPNOTSUPP;
			goto fail_unlock;
		}

		mutex_lock(&stream->lock);
		if (likely(!stream->closed && !stream->corrupt &&
			   RB_EMPTY_ROOT(&stream->decisions.rb_root) &&
			   list_empty(&stream->reads) && !stream->recv_arm &&
			   ic->offset + ic->length <= stream->next)) {
			u64 handle = 0, object_flags = 0;

			ret = io_opaque_recv_inline_take(store, reg, stream,
							 ic->offset, ic->length,
							 &handle, &object_flags);
			mutex_unlock(&stream->lock);
			if (likely(ret > 0)) {
				io_req_set_res32(req, ic->length, 0, handle, object_flags);
				io_ring_submit_unlock(req->ctx, issue_flags);
				return IOU_COMPLETE;
			}
			if (ret < 0)
				goto fail_unlock;
		} else {
			mutex_unlock(&stream->lock);
		}
	}

	op = io_opaque_recv_promote(req, reg, ic);
	if (IS_ERR(op)) {
		ret = PTR_ERR(op);
		goto fail_unlock;
	}
	io_ring_submit_unlock(req->ctx, issue_flags);
	return io_opaque_issue(req, issue_flags);

fail_unlock:
	req_set_fail(req);
	io_req_set_res(req, ret, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

static struct io_opaque_req *
io_opaque_datagram_recv_promote(struct io_kiocb *req,
				struct io_opaque_registration *reg,
				const struct io_opaque_cmd_inline *ic)
{
	struct io_opaque_req *op;

	op = io_opaque_req_alloc(req, reg->store, ic->store_id,
				 IORING_OPAQUE_RECV_DATAGRAM);
	if (IS_ERR(op))
		return op;
	op->op = IORING_OPAQUE_RECV_DATAGRAM;
	op->dense_recv = false;
	op->handle = ic->handle;
	op->offset = 0;
	op->length = ic->length;
	op->metadata_size = ic->length;
	op->addr = ic->addr;
	return op;
}

static int io_opaque_datagram_recv_inline_issue(struct io_kiocb *req,
						unsigned int issue_flags)
{
	struct io_opaque_cmd_inline *ic = io_kiocb_to_cmd(req, struct io_opaque_cmd_inline);
	struct io_opaque_registration *reg;
	struct io_opaque_store *store;
	struct io_opaque_req_pool *pool;
	struct io_opaque_dgram_scratch *scratch;
	struct io_opaque_stream_slot *sslot = NULL;
	struct io_opaque_stream *stream;
	struct io_opaque_req *op;
	int ret;

	io_ring_submit_lock(req->ctx, issue_flags);
	reg = io_opaque_reg_peek(req->ctx, ic->store_id);
	if (unlikely(!reg)) {
		ret = -ENXIO;
		goto fail_unlock;
	}
	store = reg->store;
	if (unlikely(READ_ONCE(store->dead))) {
		ret = -ESHUTDOWN;
		goto fail_unlock;
	}
	pool = req->ctx->opaque_reqs;
	if (unlikely((issue_flags & IO_URING_F_UNLOCKED) || !pool ||
		     !store->slot_cache || !store->chunk_pool ||
		     atomic_read(&store->ever_shared) ||
		     atomic_read(&store->bg_writers) ||
		     (READ_ONCE(store->policy.flags) & IORING_OPAQUE_POLICY_F_AUTO_COMPACT))) {
		op = io_opaque_datagram_recv_promote(req, reg, ic);
		if (IS_ERR(op)) {
			ret = PTR_ERR(op);
			goto fail_unlock;
		}
		io_ring_submit_unlock(req->ctx, issue_flags);
		return io_opaque_issue(req, issue_flags);
	}
	if (ic->handle)
		sslot = io_opaque_stream_slot_at(store, io_opaque_index(ic->handle));
	if (unlikely(!sslot ||
		     sslot->generation != ic->handle >> IO_OPAQUE_INDEX_BITS ||
		     !sslot->stream)) {
		ret = -ESTALE;
		goto fail_unlock;
	}
	stream = sslot->stream;
	scratch = pool->dgram_scratch;
	if (unlikely(!scratch)) {
		scratch = kzalloc_obj(*scratch, GFP_KERNEL_ACCOUNT);
		if (!scratch) {
			ret = -ENOMEM;
			goto fail_unlock;
		}
		pool->dgram_scratch = scratch;
	}
	op = &scratch->op;
	op->req = req;
	op->store = store;
	op->registration = reg;
	op->stream = stream;
	op->data = NULL;
	op->slot_reserved = false;
	op->canceled = false;
	op->dense_recv = false;
	op->op = IORING_OPAQUE_RECV_DATAGRAM;
	op->addr = ic->addr;
	op->metadata_size = ic->length;
	op->handle = 0;
	op->offset = 0;
	op->progress = 0;
	op->need_bytes = 0;
	op->length = 0;
	op->copied_bytes = 0;
	RB_CLEAR_NODE(&op->decision);

	ret = io_opaque_datagram_recv_with_ctx(op, &scratch->dgram);
	if (unlikely(op->data)) {
		io_opaque_data_put(store, op->data);
		op->data = NULL;
	}
	if (unlikely(op->slot_reserved))
		io_opaque_slot_unreserve(op);
	if (ret == IOU_ISSUE_SKIP_COMPLETE) {
		io_ring_submit_unlock(req->ctx, issue_flags);
		return IOU_COMPLETE;
	}
fail_unlock:
	if (ret < 0)
		req_set_fail(req);
	io_req_set_res(req, ret, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

int io_opaque_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_req *op;
	struct io_opaque_store *store;
	u64 needed = 0;
	int ret;

	if (likely(!(req->flags & REQ_F_ASYNC_DATA))) {
		struct io_opaque_cmd_inline *ic =
			io_kiocb_to_cmd(req, struct io_opaque_cmd_inline);

		if (ic->cmd == IORING_OPAQUE_FREE)
			return io_opaque_free_inline_issue(req, issue_flags);
		if (ic->cmd == IORING_OPAQUE_RECV_DATAGRAM)
			return io_opaque_datagram_recv_inline_issue(req, issue_flags);
		return io_opaque_recv_inline_issue(req, issue_flags);
	}
	op = req->async_data;
	store = op->store;

	if (store->rx)
		return io_opaque_rx_issue(req, issue_flags);
	if (op->op == IORING_OPAQUE_CREATE)
		return io_opaque_create(op, issue_flags);
	io_ring_submit_lock(req->ctx, issue_flags);
	if (READ_ONCE(store->dead)) {
		ret = -ESHUTDOWN;
		goto out;
	}
	ret = io_opaque_resolve(op);
	if (ret)
		goto out;
	switch (op->op) {
	case IORING_OPAQUE_INSPECT:
	case IORING_OPAQUE_AVAILABLE:
	case IORING_OPAQUE_RECV_OBJECT:
	case IORING_OPAQUE_DISCARD:
		ret = io_opaque_range_start(op);
		break;
	case IORING_OPAQUE_DISCARD_MULTISHOT:
		ret = io_opaque_recv_stream_start(op);
		break;
	case IORING_OPAQUE_READ_OBJECT:
		ret = io_opaque_copy(op->data, op->offset, op->length, op->addr);
		break;
	case IORING_OPAQUE_RECV_DATAGRAM:
		ret = io_opaque_datagram_recv(op);
		if (ret == IOU_ISSUE_SKIP_COMPLETE) {
			io_ring_submit_unlock(req->ctx, issue_flags);
			return IOU_COMPLETE;
		}
		break;
	case IORING_OPAQUE_FREE:
		ret = io_opaque_free_handle(store, op->handle);
		break;
	case IORING_OPAQUE_STAT:
		ret = io_opaque_stat(op);
		break;
	case IORING_OPAQUE_OBJECT_STAT:
		{
			struct io_uring_opaque_object_stat stat = {
				.size = sizeof(stat),
				.length = op->data->length,
				.backing_bytes = op->data->charge,
				.extents = op->data->nr,
				.flags = op->data->dense ? IORING_OPAQUE_OBJECT_F_COMPACTED : 0,
			};
			struct io_opaque_slot *slot;

			if (op->data->extent_indexed && io_opaque_chain_validate(op->data)) {
				ret = -EIO;
				break;
			}
			if (op->data->forward_only)
				stat.flags |= IORING_OPAQUE_OBJECT_F_FORWARD_ONLY;
			if (op->data->mapped)
				stat.flags |= IORING_OPAQUE_OBJECT_F_MAPPED;
			spin_lock(&store->tables);
			slot = io_opaque_lookup(store, op->handle);
			if (slot && slot->compacting)
				stat.flags |= IORING_OPAQUE_OBJECT_F_COMPACTING;
			spin_unlock(&store->tables);
			ret = io_opaque_stat_copy(op, &stat, sizeof(stat));
		}
		break;
	case IORING_OPAQUE_OBJECT_EXTENTS:
		ret = io_opaque_extents(op, &needed);
		break;
	case IORING_OPAQUE_STREAM_STAT:
		{
			struct io_uring_opaque_stream_stat stat = { .size = sizeof(stat) };
			mutex_lock(&op->stream->lock);
			stat.rx_next = op->stream->next;
			stat.undecided_bytes = op->stream->undecided;
			stat.flags = op->stream->eof ? IORING_OPAQUE_STREAM_F_EOF : 0;
			stat.error = op->stream->error;
			stat.direct_discard_bytes = op->stream->direct_discard_bytes;
			stat.retained_discard_bytes = op->stream->retained_discard_bytes;
			stat.multishot_yields = op->stream->multishot_yields;
			mutex_unlock(&op->stream->lock);
			ret = io_opaque_stat_copy(op, &stat, sizeof(stat));
		}
		break;
	case IORING_OPAQUE_STREAM_CLOSE:
		{
			struct io_opaque_stream_slot *sslot;

			spin_lock(&store->tables);
			sslot = io_opaque_stream_slot_at(store, io_opaque_index(op->handle));
			if (sslot && sslot->stream == op->stream) {
				sslot->stream = NULL;
				store->nr_streams--;
				io_opaque_release_slot(store->streams, io_opaque_index(op->handle),
						       op->handle >> IO_OPAQUE_INDEX_BITS);
				spin_unlock(&store->tables);
				io_opaque_stream_close(op->stream);
				io_opaque_stream_put(op->stream);
				ret = 0;
			} else {
				spin_unlock(&store->tables);
				ret = -ESTALE;
			}
		}
		break;
	case IORING_OPAQUE_COMPACT:
		ret = io_opaque_compact_start(op);
		break;
	case IORING_OPAQUE_SET_POLICY:
		ret = io_opaque_set_policy(op);
		break;
	default:
		ret = -EINVAL;
	}
out:
	if (ret != IOU_ISSUE_SKIP_COMPLETE) {
		if (ret < 0)
			req_set_fail(req);
		/* An EXTENTS buffer that is too small learns the size it needs. */
		if (ret == -EOVERFLOW && op->op == IORING_OPAQUE_OBJECT_EXTENTS)
			io_req_set_res32(req, ret, 0, needed, 0);
		else
			io_req_set_res(req, ret, 0);
		ret = IOU_COMPLETE;
	}
	io_ring_submit_unlock(req->ctx, issue_flags);
	return ret;
}

static bool io_opaque_cancel_req(struct io_opaque_req *op)
{
	enum io_opaque_phase phase;
	bool queue;

	if (op->store->rx)
		return io_opaque_rx_cancel(op);
	if (io_opaque_block_admitted(op->req))
		return false;
	if (op->stream)
		mutex_lock(&op->stream->lock);
	spin_lock(&op->store->wait_lock);
	phase = op->phase;
	if (op->canceled || phase == IO_OPAQUE_IDLE ||
	    (op->op == IORING_OPAQUE_COMPACT && op->copy_committed)) {
		spin_unlock(&op->store->wait_lock);
		if (op->stream) {
			io_opaque_hold_update(op->stream);
			mutex_unlock(&op->stream->lock);
		}
		return false;
	}
	WRITE_ONCE(op->canceled, true);
	/* A queued copy is owned by the shared worker until it reports readiness. */
	if (phase != IO_OPAQUE_COPY_WORK)
		list_del_init(&op->wait);
	/* Claim task work before a remote TX head can promote this waiter. */
	queue = phase != IO_OPAQUE_QUEUED && phase != IO_OPAQUE_COPY_WORK;
	if (queue)
		op->phase = IO_OPAQUE_QUEUED;
	spin_unlock(&op->store->wait_lock);
	if (phase == IO_OPAQUE_RANGE_WAIT) {
		list_del_init(&op->read);
		if (!RB_EMPTY_NODE(&op->decision)) {
			rb_erase_cached(&op->decision, &op->stream->decisions);
			RB_CLEAR_NODE(&op->decision);
		}
	}
	if (op->stream) {
		if (op->stream->recv_arm == op)
			op->stream->recv_arm = NULL;
		if (op->op == IORING_OPAQUE_RECV_OBJECT)
			io_opaque_restore(op);
		io_opaque_hold_update(op->stream);
		mutex_unlock(&op->stream->lock);
	}
	if (queue)
		io_opaque_queue_ready(op, -ECANCELED);
	return true;
}

int io_opaque_cancel(struct io_ring_ctx *ctx, struct io_cancel_data *cd,
		     unsigned int issue_flags)
{
	struct io_opaque_req *op, *next;
	int nr = 0;

	io_ring_submit_lock(ctx, issue_flags);
	list_for_each_entry_safe(op, next, &ctx->opaque_waits, cancel) {
		if (!io_cancel_req_match(op->req, cd))
			continue;
		if (io_opaque_block_admitted(op->req)) {
			io_ring_submit_unlock(ctx, issue_flags);
			return -EALREADY;
		}
		if (!io_opaque_cancel_req(op))
			continue;
		nr++;
		break;
	}
	io_ring_submit_unlock(ctx, issue_flags);
	return nr ? 0 : -ENOENT;
}

bool io_opaque_cancel_all(struct io_ring_ctx *ctx, struct io_uring_task *tctx,
			  bool cancel_all)
{
	struct io_opaque_req *op, *next;
	bool found = false;

	lockdep_assert_held(&ctx->uring_lock);
	list_for_each_entry_safe(op, next, &ctx->opaque_waits, cancel)
		if (io_match_task_safe(op->req, tctx, cancel_all))
			found |= io_opaque_cancel_req(op);
	return found;
}

void io_opaque_create_release(struct io_opaque_req *op)
{
	io_opaque_data_put(op->store, op->data);
	op->data = NULL;
	if (op->create_reserved) {
		io_opaque_uncharge(op->store, op->create_reserved);
		op->create_reserved = 0;
	}
}

void io_opaque_cleanup(struct io_kiocb *req)
{
	struct io_opaque_req *op = req_has_async_data(req) ? req->async_data : NULL;
	struct io_opaque_store *store;
	bool close = false;

	if (!op)
		return;
	if (op->store->rx) {
		io_opaque_rx_cleanup(req);
		return;
	}
	/*
	 * FREE is synchronous and never enrolled for cancellation or exposed to
	 * a remote waker. It holds only its registration and request-pool slot;
	 * any retained vector block was settled by its previous user's cleanup.
	 * Do not infer the same ownership from an unlinked generic wait entry.
	 */
	if (op->op == IORING_OPAQUE_FREE)
		goto free_req;
	store = op->store;
	io_opaque_block_cleanup(op);
	io_opaque_dense_unreserve(op);
	io_opaque_boundary_put(op);
	list_del_init(&op->cancel);
	/*
	 * Taking wait_lock is how cleanup waits out a waker that is still in
	 * its hold: budget_waits and copies are walked under it, using the
	 * stream's pinned file after its entry has been unlinked.
	 */
	scoped_guard(spinlock, &store->wait_lock)
		list_del_init(&op->wait);
	/* Waiters have stopped accessing this request before cleanup. */
	if (op->stream) {
		mutex_lock(&op->stream->lock);
		if (op->stream->recv_arm == op)
			op->stream->recv_arm = NULL;
		if (op->op <= IORING_OPAQUE_DISCARD || op->op == IORING_OPAQUE_AVAILABLE) {
			list_del_init(&op->read);
			if (!RB_EMPTY_NODE(&op->decision)) {
				rb_erase_cached(&op->decision, &op->stream->decisions);
				RB_CLEAR_NODE(&op->decision);
			}
			if (op->op == IORING_OPAQUE_RECV_OBJECT)
				io_opaque_restore(op);
		}
		if (op->stream->collector == op) {
			op->stream->collector = NULL;
			op->stream->capture_registration = NULL;
			close = !op->stream->eof && !op->stream->closed && !op->stream->error;
		}
		io_opaque_hold_update(op->stream);
		mutex_unlock(&op->stream->lock);
		if (close)
			io_opaque_stream_close(op->stream);
	}
	if (op->slot_reserved) {
		struct io_opaque_slot *slot;

		spin_lock(&store->tables);
		slot = io_opaque_slot_at(store, op->slot);
		slot->reserved = false;
		io_opaque_release_slot(store->objects, op->slot, slot->generation);
		spin_unlock(&store->tables);
	}
	if (unlikely(op->vec))
		io_opaque_vec_cleanup(op);
	if (op->op == IORING_OPAQUE_CREATE || op->op == IORING_OPAQUE_RECV_DATAGRAM ||
	    req->opcode == IORING_OP_OPAQUE_BLOCK_READ)
		io_opaque_create_release(op);
	else if (op->data)
		io_opaque_data_put(store, op->data);
	if (op->op == IORING_OPAQUE_COMPACT) {
		io_opaque_data_put(store, op->replacement);
		io_opaque_compact_end(op);
	}
	if (op->stream)
		io_opaque_stream_put(op->stream);
free_req:
	lockdep_assert_held(&req->ctx->uring_lock);
	io_opaque_req_free(req->ctx, op);
	io_req_async_data_clear(req, 0);
}

/*
 * Request cleanup of a send, which holds only what a send can hold: a place in
 * a queue, a frame and its charge, references (a version, and those of a vector in
 * its block), and the block. A send that ended with its socket owned has given
 * back all but the frame and the decision about the block (io_opaque_send()); any
 * other has all of them to give back here, once, and each is given back only if it
 * is there: a call that is made to find that out is a call for nothing. A vector
 * whose admission failed, with the socket owned or not, is one of those: it left the
 * references it had taken for this (io_opaque_vec_acquire()). So is a frame that a queue
 * which failed refused after it had taken its references (io_opaque_tx_settle()).
 *
 * A send is on neither list that a waker walks under wait_lock, budget_waits and
 * copies, so it has no waker to wait out, and takes the lock only if its entry is
 * linked. What reaches a send from outside comes through its TX queue, which
 * io_opaque_tx_put() waits for, or from cancellation, which holds the ring lock as
 * cleanup does. Its stream is none, and it reserves no slot.
 */
void io_opaque_send_cleanup(struct io_kiocb *req)
{
	struct io_opaque_req *op = req_has_async_data(req) ? req->async_data : NULL;
	struct io_opaque_store *store;

	if (!op)
		return;
	store = op->store;
	if (store->rx) {
		io_opaque_rx_cleanup(req);
		return;
	}
	if (!list_empty(&op->cancel))
		list_del_init(&op->cancel);
	if (!list_empty(&op->wait)) {
		scoped_guard(spinlock, &store->wait_lock)
			list_del_init(&op->wait);
	}
	if (op->tx)
		io_opaque_tx_put(op);
	if (op->framing) {
		io_opaque_frame_put(req->ctx, op->framing);
		op->framing = NULL;
	}
	if (op->frame_charge)
		io_opaque_uncharge_frame(store, op->frame_charge, op->frame_reserved);
	if (unlikely(op->vec))
		io_opaque_vec_cleanup(op);
	if (op->data)
		io_opaque_data_put(store, op->data);
	lockdep_assert_held(&req->ctx->uring_lock);
	io_opaque_req_free(req->ctx, op);
	io_req_async_data_clear(req, 0);
}

void io_opaque_fail(struct io_kiocb *req)
{
	struct io_opaque_req *op = req_has_async_data(req) ? req->async_data : NULL;

	if (!op)
		return;

	if (op && op->store->rx && req->opcode != IORING_OP_OPAQUE_OBJ_SEND) {
		io_opaque_rx_poll_finish(req, req->cqe.res);
		return;
	}
	if (op && req->opcode == IORING_OP_OPAQUE_OBJ_SEND) {
		if (op->progress)
			req->cqe.res = op->progress;
		if (op->consumed)
			req->cqe.flags |= IORING_CQE_F_OPAQUE_CONSUMED;
		if (op->store->rx) {
			req->big_cqe.extra1 = 0;
			req->big_cqe.extra2 = 0;
		}
	}
}

/*
 * pool->frames and pool->ops are kvzalloc()-allocated and typically vmalloc-backed.
 * Under CONFIG_HARDENED_USERCOPY, copy_from_user() into a vmalloc address acquires
 * the global vmap busy spinlock on every call. Bounce through a small stack buffer
 * so the usercopy target is a stack object and only memcpy() writes into vmalloc.
 */
static int io_opaque_copy_from_user_vm(void *dst, const void __user *src, u32 len)
{
	u8 buf[256];

	while (len) {
		u32 chunk = min_t(u32, len, sizeof(buf));

		if (copy_from_user(buf, src, chunk))
			return -EFAULT;
		memcpy(dst, buf, chunk);
		dst += chunk;
		src += chunk;
		len -= chunk;
	}
	return 0;
}

/*
 * Snapshot framing before TX admission can consume a LAST handle. Only a send
 * with a frame gets here: one without is resolved at prep.
 */
static int io_opaque_frame_import(struct io_opaque_req *op)
{
	struct io_uring_opaque_frame frame = {};
	u32 size, bytes, charge;
	int ret;

	op->total_length = op->length;
	if (op->addr) {
		if (get_user(size, (u32 __user *)op->addr))
			return -EFAULT;
		if (size < offsetof(struct io_uring_opaque_frame, __resv) ||
		    size > PAGE_SIZE)
			return -EINVAL;
		ret = copy_struct_from_user(&frame, sizeof(frame), op->addr, size);
		if (ret)
			return ret;
		if (frame.size != size || frame.flags ||
		    !mem_is_zero(frame.__resv, sizeof(frame.__resv)) ||
		    (!frame.prefix_length && frame.prefix) ||
		    (!frame.suffix_length && frame.suffix) ||
		    check_add_overflow(frame.prefix_length, frame.suffix_length, &bytes) ||
		    bytes > IORING_OPAQUE_FRAME_MAX ||
		    check_add_overflow(op->length, bytes, &op->total_length) ||
		    op->total_length > INT_MAX)
			return -EINVAL;
		if (bytes) {
			void *framing;

			if (WARN_ON_ONCE(op->framing))
				return -EIO;
			charge = kmalloc_size_roundup(bytes);
			if (!io_opaque_charge_frame(op->store, charge, &op->frame_reserved))
				return -ENOBUFS;
			/* Never fall back to a runtime allocation for a registered ring. */
			framing = io_opaque_frame_get(op->req->ctx);
			if (!framing) {
				io_opaque_uncharge_frame(op->store, charge,
							 op->frame_reserved);
				return -ENOMEM;
			}
			op->frame_charge = charge;
			op->framing = framing;
			if ((frame.prefix_length &&
			     io_opaque_copy_from_user_vm(op->framing,
							 u64_to_user_ptr(frame.prefix),
							 frame.prefix_length)) ||
			    (frame.suffix_length &&
			     io_opaque_copy_from_user_vm(op->framing + frame.prefix_length,
							 u64_to_user_ptr(frame.suffix),
							 frame.suffix_length)))
				return -EFAULT;
			atomic64_add(bytes, &op->store->framing_copied);
			io_opaque_count(IO_OPAQUE_STAT_FRAMING_COPIED, bytes);
		}
		op->prefix_length = frame.prefix_length;
		op->suffix_length = frame.suffix_length;
	}
	if (!op->total_length ||
	    (!op->length && (op->handle || op->offset ||
			    (op->send_flags & IORING_OPAQUE_SEND_LAST))))
		return -EINVAL;
	op->resolved = true;
	return 0;
}

/*
 * A send without a frame reads nothing from user memory at first issue: its
 * total is its body, which prep already checked to be positive.
 */
static void io_opaque_send_resolve(struct io_opaque_req *op)
{
	if (op->addr)
		return;
	op->total_length = op->length;
	op->resolved = true;
}

#define IO_OPAQUE_VEC_SEGS_LIMIT	IO_OPAQUE_SEND_VEC_SEGS
#define IO_OPAQUE_VEC_SEEKED()		((void)0)
#define IO_OPAQUE_VEC_STEPPED(n)	((void)(n))
#define IO_OPAQUE_VEC_COUNTED(n)	((void)(n))

/* Whether the request's block, if it has one, holds @nr entries and @segs segments already. */
static inline bool io_opaque_vec_fits(const struct io_opaque_vec *vec, u32 nr, u32 segs)
{
	return vec && vec->cap_nr >= nr &&
	       (vec->pooled ? segs <= IO_OPAQUE_SEND_VEC_SEGS : vec->cap_segs >= segs);
}

/*
 * Make room in the request's block for @nr entries and @segs segments, keeping its first @keep
 * entries and the references that admission took on them: the new block holds the versions
 * that the old one did, and admission walks the entries again over them (see
 * io_opaque_vec_acquire()). A reference on an entry that is not kept would be lost, which is
 * what the warning says. A block that is big enough stays as it is, and a caller that can tell
 * (io_opaque_vec_fits()) does not call. This allocates, so tables must not be held.
 */
static int io_opaque_vec_grow(struct io_opaque_req *op, u32 nr, u32 segs, u32 keep)
{
	struct io_opaque_vec *old = op->vec, *vec;
	struct io_ring_ctx *ctx = op->req ? op->req->ctx : NULL;
	struct io_opaque_req_pool *pool = ctx ? ctx->opaque_reqs : NULL;
	unsigned long offset = pool ? (unsigned long)op - (unsigned long)pool->ops : 0;

	lockdep_assert_not_held(&op->store->tables);
	if (io_opaque_vec_fits(old, nr, segs))
		return 0;
	if (pool && offset < array_size(pool->nr, sizeof(*op)) && !(offset % sizeof(*op))) {
		if (WARN_ON_ONCE(old) || nr > IORING_OPAQUE_SEND_VEC_MAX ||
		    segs > IO_OPAQUE_SEND_VEC_SEGS)
			return -ENOMEM;
		vec = io_opaque_vec_get(ctx);
		if (!vec)
			return -ENOMEM;
		vec->nr = 0;
		vec->nr_segs = 0;
		vec->pinned = 0;
		vec->max_len = 0;
		vec->cursor_entry = 0;
		vec->cursor_offset = 0;
		vec->cursor_extent = NULL;
		vec->cursor_ext_off = 0;
		vec->cursor_ext_rem = 0;
		op->vec = vec;
		return 0;
	}
	return -ENOMEM;
}

/*
 * The @nr entries are in the block and add up to @total bytes, the largest being
 * @longest: make the request what its length and offset say about a send, a body
 * of their total at no offset.
 */
static void io_opaque_vec_commit(struct io_opaque_req *op, u32 nr, u32 total,
					   u32 longest)
{
	struct io_opaque_vec *vec = op->vec;

	vec->nr = nr;
	vec->nr_segs = 0;
	vec->pinned = 0;
	vec->max_len = longest;
	op->handle = 0;
	op->offset = 0;
	op->length = total;
}

/*
 * Read the @nr entries at @uent into the request's block and check them as they
 * are read, in the one pass that SEND_ZC makes over its iovecs
 * (copy_iovec_from_user()). A copy_from_user() would also check the block as a
 * heap object that the copy must not overrun, and a pass over the copy would
 * check the entries. Each field is read from user memory once and what is checked
 * is what is kept, so an array that changes meanwhile cannot make the block
 * differ from what was checked. @nr is from one to IORING_OPAQUE_SEND_VEC_MAX,
 * and the block holds that many.
 *
 * An entry must name a range: no reserved bits, at least a byte, and an end that
 * does not pass U64_MAX. The lengths add up to the body, which with the frame
 * must fit an int. A handle may repeat, and a range may too. All of the entries
 * are read before one that is not valid is refused, so that a fault is -EFAULT
 * whatever they hold, as it is when the copy comes first. Returns 0, with the
 * request made of the vector by io_opaque_vec_commit(), or an error, with the
 * block as far as it was read.
 */
static int io_opaque_vec_copy_in(struct io_opaque_req *op,
					   const struct io_uring_opaque_send_entry __user *uent,
					   u32 nr)
{
	struct io_uring_opaque_send_entry *ent = op->vec->ent;
	u32 longest = 0, i;
	bool bad = false;
	u64 sum = 0, end;

	BUILD_BUG_ON(sizeof(*ent) != 24);
	scoped_user_read_access_size(uent, array_size(nr, sizeof(*uent)), efault) {
		for (i = 0; i < nr; i++) {
			unsafe_get_user(ent[i].handle, &uent[i].handle, efault);
			unsafe_get_user(ent[i].off, &uent[i].off, efault);
			unsafe_get_user(ent[i].len, &uent[i].len, efault);
			unsafe_get_user(ent[i].__resv, &uent[i].__resv, efault);
			bad |= !!ent[i].__resv | !ent[i].len |
			       check_add_overflow(ent[i].off, (u64)ent[i].len, &end);
			sum += ent[i].len;
			longest = max(longest, ent[i].len);
		}
	}
	/* The sum only grows, and a thousand lengths of 32 bits cannot overflow it. */
	if (bad || sum > INT_MAX)
		return -EINVAL;
	io_opaque_vec_commit(op, nr, sum, longest);
	return 0;
efault:
	return -EFAULT;
}

/*
 * Whether entry @i of an admitted vector holds a reference of its own. A LAST
 * vector takes one per entry. Any other takes one per run of entries that name
 * the same handle: a run is one version, the one that its first entry pinned,
 * and the rest of it uses that pin and does not look the handle up again, for
 * the slot may hold another version by then. This looks at the entries, which
 * never change, and not at the pins, which may be freed by the time the run's
 * owner has been released.
 */
static bool io_opaque_vec_owns(const struct io_opaque_req *op, u32 i)
{
	const struct io_opaque_vec *vec = op->vec;

	return (op->send_flags & IORING_OPAQUE_SEND_LAST) || !i ||
	       vec->ent[i].handle != vec->ent[i - 1].handle;
}

/*
 * Drop every version reference the send holds; one that took none drops none. This puts the
 * last reference of a version if it is the send's, and it is for a context that does not own the
 * socket: the end of a send, after the socket is released, and request cleanup. That includes
 * the references that a failed admission leaves in the block (io_opaque_vec_acquire()).
 */
static void io_opaque_vec_release(struct io_opaque_req *op)
{
	struct io_opaque_vec *vec = op->vec;
	u32 i;

	for (i = 0; i < vec->pinned; i++)
		if (io_opaque_vec_owns(op, i))
			io_opaque_data_put(op->store, vec->pin[i]);
	vec->pinned = 0;
	vec->nr_segs = 0;
	vec->cursor_entry = 0;
	vec->cursor_offset = 0;
	vec->cursor_extent = NULL;
	vec->cursor_ext_off = 0;
	vec->cursor_ext_rem = 0;
}

/*
 * Request cleanup: release what a vectored send pinned and return a pooled
 * vector block to the ring's decoupled sub-pool so idle request descriptors do
 * not pin heavy vector buffers.
 */
static void io_opaque_vec_cleanup(struct io_opaque_req *op)
{
	struct io_opaque_vec *vec = op->vec;

	io_opaque_vec_release(op);
	if (vec->pooled) {
		io_opaque_vec_put(op->req->ctx, vec);
		op->vec = NULL;
		return;
	}
	if (IS_ENABLED(CONFIG_KASAN) || vec->cap_nr > IO_VEC_CACHE_SOFT_CAP ||
	    vec->cap_segs > IO_VEC_CACHE_SOFT_CAP) {
		kvfree(vec);
		op->vec = NULL;
	}
}

/* Registered chains have no seek tree: walk from the first index. Synthetic
 * KUnit vectors retain their anchor-based seek. Callers must validate a
 * registered chain before traversal and must not hold the tables lock. */
static u32 io_opaque_vec_seek(const struct io_opaque_data *data, u64 off, u32 *seg, u64 *pos)
{
	const struct bio_vec *src = data->bvec;
	u32 i = *seg, steps = 0;
	u64 at = *pos;

	IO_OPAQUE_VEC_SEEKED();
	if (data->extent_indexed) {
		struct io_opaque_extent *extent = io_opaque_data_first(data);
		u32 index = data->first;

		at = 0;
		while (extent && steps < data->nr && at + extent->length <= off) {
			at += extent->length;
			index = extent->next;
			extent = io_opaque_data_next(data, extent);
			steps++;
		}
		if (steps == data->nr)
			index = IO_OPAQUE_CHAIN_END;
		IO_OPAQUE_VEC_STEPPED(steps);
		*seg = index;
		*pos = at;
		return off - at;
	}
	while (steps < IO_OPAQUE_SEEK_STRIDE && i < data->nr && at + src[i].bv_len <= off) {
		at += src[i++].bv_len;
		steps++;
	}
	if (data->anchor && i < data->nr && at + src[i].bv_len <= off) {
		u32 lo = 0, hi = DIV_ROUND_UP(data->nr, IO_OPAQUE_SEEK_STRIDE) - 1;

		/* The last anchor that starts at or before @off; the first always does. */
		while (lo < hi) {
			u32 mid = lo + (hi - lo + 1) / 2;

			if (data->anchor[mid] <= off)
				lo = mid;
			else
				hi = mid - 1;
		}
		if (data->anchor[lo] > at) {
			i = lo * IO_OPAQUE_SEEK_STRIDE;
			at = data->anchor[lo];
		}
	}
	while (i < data->nr && at + src[i].bv_len <= off) {
		at += src[i++].bv_len;
		steps++;
	}
	IO_OPAQUE_VEC_STEPPED(steps);
	*seg = i;
	*pos = at;
	return off - at;
}

/*
 * The segments of the range of @len bytes that starts @skip bytes into segment
 * @seg of @data, as a cursor over the whole object would visit them: the first
 * starts inside its extent, the last ends inside its own. All of them are
 * counted and the first @fit stored at @bv, since a caller whose block is too
 * short has to learn how many segments it needs, and the ones stored are of no
 * use to it then. The count stops at @room + 1, since a caller that has room
 * for no more has no use for how many more there are. The range must lie
 * within the object.
 */
static u32 io_opaque_vec_span(const struct io_opaque_data *data, u32 seg, u32 skip, u32 len,
			      struct bio_vec *bv, u32 fit, u64 room)
{
	const struct bio_vec *src = data->bvec;
	u32 n = 0;

	if (data->extent_indexed) {
		struct io_opaque_extent *extent = io_opaque_chain_at(data, seg);

		while (len && extent) {
			u32 take = min(extent->length - skip, len);

			if (n < fit)
				bvec_set_page(&bv[n], extent->backing->page, take,
					      extent->offset + skip);
			n++;
			if (n > room)
				break;
			len -= take;
			skip = 0;
			extent = io_opaque_data_next(data, extent);
		}
		return n;
	}
	while (len && seg < data->nr) {
		u32 take = min(src[seg].bv_len - skip, len);

		if (n < fit) {
			bv[n] = src[seg];
			bv[n].bv_offset += skip;
			bv[n].bv_len = take;
		}
		n++;
		if (n > room)
			break;
		len -= take;
		skip = 0;
		seg++;
	}
	return n;
}

/* Refill only after the prior iterator is consumed; partial writes retain it. */
static void io_opaque_vec_window(struct io_opaque_req *op)
{
	struct io_opaque_vec *vec = op->vec;
	u32 n = 0, bytes = 0;

	op->window_extent = NULL;
	op->window_nr = 0;
	vec->cursor_extent = NULL;
	vec->cursor_ext_off = 0;
	vec->cursor_ext_rem = 0;
	while (vec->cursor_entry < vec->nr && n < IO_OPAQUE_SEND_WINDOW) {
		const struct io_uring_opaque_send_entry *ent = &vec->ent[vec->cursor_entry];
		const struct io_opaque_data *data = vec->pin[vec->cursor_entry];
		u32 seg = 0, skip, added, i, taken = 0;
		u64 pos = 0;

		skip = io_opaque_vec_seek(data, ent->off + vec->cursor_offset, &seg, &pos);
		added = io_opaque_vec_span(data, seg, skip, ent->len - vec->cursor_offset,
					   op->window + n, IO_OPAQUE_SEND_WINDOW - n,
					   IO_OPAQUE_SEND_WINDOW - n - 1);
		if (WARN_ON_ONCE(!added || added > IO_OPAQUE_SEND_WINDOW - n))
			break;
		for (i = 0; i < added; i++)
			taken += op->window[n + i].bv_len;
		n += added;
		bytes += taken;
		vec->cursor_offset += taken;
		if (vec->cursor_offset == ent->len) {
			vec->cursor_entry++;
			vec->cursor_offset = 0;
		}
	}
	iov_iter_bvec(&op->iter, ITER_SOURCE, op->window, n, bytes);
}

/* The range must lie within the version. */
static int io_opaque_send_range(const struct io_opaque_data *data, u64 off, u32 len)
{
	if (data->datagram)
		return -EOPNOTSUPP;
	if (off > data->length || len > data->length - off)
		return -ERANGE;
	return 0;
}

#define IO_OPAQUE_LOOKUP_BEFORE(store)	((void)(store))
#define IO_OPAQUE_LOOKUP_LOCKED(store)	((void)(store))
#define IO_OPAQUE_LOOKUP_AFTER(store)	((void)(store))
#define IO_OPAQUE_PIN_MISS() ((void)0)

/*
 * Lookup, range validation and pin are one transaction under the shared store's
 * tables lock. It serializes with FREE, LAST, compaction publication and stop,
 * including when the operations originate on different rings. A failed lookup
 * holds no reference: the caller may own the socket and must not perform a
 * potentially final put there.
 */
static struct io_opaque_data *io_opaque_pin_locked(struct io_opaque_store *store, u64 handle,
						   u64 off, u32 len)
{
	struct io_opaque_slot *slot;
	struct io_opaque_data *data;
	int ret;

	guard(spinlock)(&store->tables);
	IO_OPAQUE_LOOKUP_LOCKED(store);
	if (store->dead) {
		IO_OPAQUE_PIN_MISS();
		return ERR_PTR(-ESHUTDOWN);
	}
	slot = io_opaque_lookup(store, handle);
	data = slot ? io_opaque_slot_data(store, slot) : NULL;
	if (!data) {
		IO_OPAQUE_PIN_MISS();
		return ERR_PTR(-ESTALE);
	}
	ret = io_opaque_send_range(data, off, len);
	if (ret)
		return ERR_PTR(ret);
	refcount_inc(&data->refs);
	return data;
}

static struct io_opaque_data *io_opaque_pin(struct io_opaque_store *store, u64 handle,
					    u64 off, u32 len)
{
	struct io_opaque_data *data;

	IO_OPAQUE_LOOKUP_BEFORE(store);
	data = io_opaque_pin_locked(store, handle, off, len);
	if (IS_ERR(data))
		return data;
	IO_OPAQUE_LOOKUP_AFTER(store);
	return data;
}

/*
 * Drop the references a send took at admission; a no-op when it took none. The last of a version
 * is put here, so this is for the end of a send once its socket is released, and nothing that
 * has the socket calls it.
 */
static void io_opaque_send_unpin(struct io_opaque_req *op)
{
	if (op->send_flags & IORING_OPAQUE_SEND_VECTOR)
		io_opaque_vec_release(op);
	io_opaque_data_put(op->store, op->data);
	op->data = NULL;
}

/*
 * The part of io_opaque_send_unpin() that a socket lock can wait for: drop
 * every reference of the send that is not the last on its version, which is a
 * decrement and cannot free anything, and say whether any is left. What is
 * left is for io_opaque_send_unpin() once the socket is released, since the
 * last reference frees the version, every extent of it, and that is not for
 * the lock to wait out. Once the send is the only holder, the version has
 * left the table and no new lookup can pin it. A lookup puts nothing, a single
 * range that fails holds
 * no reference, and a vector that fails leaves what it pinned for its cleanup
 * (io_opaque_vec_acquire()). So does a frame that joins a queue which fails
 * meanwhile: it is refused with its references (io_opaque_tx_settle()), and
 * its cleanup puts them. A decrement never takes a count from one to zero. A
 * vector's entries that were put are cleared, so that the rest cannot put them
 * again. A send that consumed its object does not call it (see io_opaque_send()).
 */
static bool io_opaque_send_unpin_cheap(struct io_opaque_req *op)
{
	bool left = false;

	if (op->send_flags & IORING_OPAQUE_SEND_VECTOR) {
		struct io_opaque_vec *vec = op->vec;
		u32 i;

		for (i = 0; i < vec->pinned; i++) {
			if (!vec->pin[i] || !io_opaque_vec_owns(op, i))
				continue;
			if (refcount_dec_not_one(&vec->pin[i]->refs))
				vec->pin[i] = NULL;
			else
				left = true;
		}
		if (!left) {
			vec->pinned = 0;
			vec->nr_segs = 0;
		}
	}
	if (op->data) {
		if (refcount_dec_not_one(&op->data->refs))
			op->data = NULL;
		else
			left = true;
	}
	return left;
}

/* Non-LAST admission pins each run while looking it up, then traverses with
 * tables unlocked. The single-lock LAST path here is retained only for the
 * synthetic KUnit vector fallback; registered LAST uses two-phase admission. */
static int io_opaque_vec_acquire(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	bool last = op->send_flags & IORING_OPAQUE_SEND_LAST;
	struct io_opaque_vec *vec = op->vec;
	const struct io_opaque_data *prev = NULL;
	struct io_opaque_data *data = NULL;
	u64 segs = 0, pos = 0;
	u32 i, seg = 0;
	int ret;

	if (READ_ONCE(store->dead))
		return -ESHUTDOWN;
	for (i = 0; i < vec->nr; i++) {
		const struct io_uring_opaque_send_entry *ent = &vec->ent[i];
		u32 skip, n, stored;

		if (last) {
			struct io_opaque_slot *slot = io_opaque_lookup_inline(store, ent->handle);

			data = slot ? io_opaque_slot_data(store, slot) : NULL;
			if (!data)
				return -ESTALE;
		} else if (i < vec->pinned) {
			/* Pinned before the block grew. */
			data = vec->pin[i];
		} else if (io_opaque_vec_owns(op, i)) {
			data = io_opaque_pin(store, ent->handle, ent->off, ent->len);
			if (IS_ERR(data))
				return PTR_ERR(data);
		}
		/* A LAST vector takes the reference in pass two, and a repeated handle needs it. */
		vec->pin[i] = data;
		if (!last)
			vec->pinned = max(vec->pinned, i + 1);
		ret = io_opaque_send_range(data, ent->off, ent->len);
		if (ret)
			return ret;
		if (io_opaque_chain_check(data))
			return -EIO;
		if (vec->pooled && data->extent_indexed && data->chain_validated &&
		    !ent->off && ent->len == data->length) {
			n = data->nr;
		} else {
			if (data != prev || ent->off < pos) {
				prev = data;
				seg = 0;
				pos = 0;
			}
			/* Usually the walk is already at the range, with nothing to seek. */
			if (!data->extent_indexed && seg < data->nr &&
			    ent->off - pos < data->bvec[seg].bv_len)
				skip = ent->off - pos;
			else
				skip = io_opaque_vec_seek(data, ent->off, &seg, &pos);
			/* What the block holds so far; once it is full the rest is only counted. */
			stored = min_t(u64, segs, vec->cap_segs);
			n = io_opaque_vec_span(data, seg, skip, ent->len,
					       vec->pooled ? NULL : vec->bv + stored,
					       vec->pooled ? 0 : vec->cap_segs - stored,
					       IO_OPAQUE_VEC_SEGS_LIMIT - segs);
		}
		IO_OPAQUE_VEC_COUNTED(n);
		segs += n;
		if (segs > IO_OPAQUE_VEC_SEGS_LIMIT)
			return -EMSGSIZE;
	}
	/* Within the limit, so it fits an int. */
	if (!vec->pooled && segs > vec->cap_segs)
		return segs;
	vec->nr_segs = segs;
	if (last) {
		for (i = 0; i < vec->nr; i++) {
			struct io_opaque_slot *slot = io_opaque_lookup_inline(store, vec->ent[i].handle);

			if (!io_opaque_slot_data(store, slot))
				refcount_inc(&vec->pin[i]->refs);
			else
				vec->pin[i] = io_opaque_detach(store, slot);
		}
		vec->pinned = vec->nr;
		op->consumed = true;
	}
	if (vec->pooled) {
		vec->cursor_entry = 0;
		vec->cursor_offset = 0;
		vec->cursor_extent = NULL;
		vec->cursor_ext_off = 0;
		vec->cursor_ext_rem = 0;
		op->window_extent = NULL;
		op->window_nr = 0;
		iov_iter_bvec(&op->iter, ITER_SOURCE, op->window, 0, 0);
	} else {
		iov_iter_bvec(&op->iter, ITER_SOURCE, vec->bv, segs, op->length);
	}
	return 0;
}

/*
 * Registered LAST vectors pin every entry in a bounded table pass. Traversal
 * can visit the whole chain for each reordered range, so it must not run with
 * tables held. The caller may own the socket; do not reschedule here.
 * Revalidate every pin before detaching any handle. Each detached table ref
 * is redundant with the pins and can be decremented without freeing under the
 * lock. Failed admissions leave their pins for ordinary out-of-socket cleanup.
 */

static int io_opaque_vec_last_pooled(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_vec *vec = op->vec;
	u64 segs = 0;
	u32 i;
	int ret = 0;

	spin_lock(&store->tables);
	if (store->dead || READ_ONCE(op->canceled)) {
		ret = store->dead ? -ESHUTDOWN : -ECANCELED;
		goto unlock_resolve;
	}
	for (i = 0; i < vec->nr; i++) {
		struct io_opaque_slot *slot = io_opaque_lookup_inline(store, vec->ent[i].handle);
		struct io_opaque_data *data = slot ? io_opaque_slot_data(store, slot) : NULL;

		if (!data) {
			ret = -ESTALE;
			goto unlock_resolve;
		}
		refcount_inc(&data->refs);
		vec->pin[i] = data;
		vec->pinned = i + 1;
	}
unlock_resolve:
	spin_unlock(&store->tables);
	if (ret)
		return ret;
	for (i = 0; i < vec->nr; i++) {
		const struct io_uring_opaque_send_entry *ent = &vec->ent[i];
		struct io_opaque_data *data = vec->pin[i];
		u32 seg = 0, skip, n;
		u64 pos = 0;

		ret = io_opaque_send_range(data, ent->off, ent->len);
		if (ret)
			return ret;
		ret = io_opaque_chain_check(data);
		if (ret)
			return ret;
		if (data->extent_indexed && data->chain_validated &&
		    !ent->off && ent->len == data->length) {
			n = data->nr;
		} else {
			skip = io_opaque_vec_seek(data, ent->off, &seg, &pos);
			n = io_opaque_vec_span(data, seg, skip, ent->len, NULL, 0,
					       IO_OPAQUE_VEC_SEGS_LIMIT - segs);
		}
		if (!n)
			return -EIO;
		IO_OPAQUE_VEC_COUNTED(n);
		segs += n;
		if (segs > IO_OPAQUE_VEC_SEGS_LIMIT)
			return -EMSGSIZE;
	}
	spin_lock(&store->tables);
	if (store->dead || READ_ONCE(op->canceled)) {
		ret = store->dead ? -ESHUTDOWN : -ECANCELED;
		goto unlock_commit;
	}
	for (i = 0; i < vec->nr; i++) {
		struct io_opaque_slot *slot = io_opaque_lookup_inline(store, vec->ent[i].handle);

		if (!slot || io_opaque_slot_data(store, slot) != vec->pin[i]) {
			ret = -ESTALE;
			goto unlock_commit;
		}
	}
	for (i = 0; i < vec->nr; i++) {
		struct io_opaque_slot *slot = io_opaque_lookup_inline(store, vec->ent[i].handle);
		struct io_opaque_data *data = io_opaque_detach(store, slot);

		if (data)
			refcount_dec(&data->refs); /* the entry pins keep it alive */
	}
	op->consumed = true;
unlock_commit:
	spin_unlock(&store->tables);
	if (ret)
		return ret;
	vec->nr_segs = segs;
	vec->cursor_entry = 0;
	vec->cursor_offset = 0;
	vec->cursor_extent = NULL;
	vec->cursor_ext_off = 0;
	vec->cursor_ext_rem = 0;
	op->window_extent = NULL;
	op->window_nr = 0;
	iov_iter_bvec(&op->iter, ITER_SOURCE, op->window, 0, 0);
	return 0;
}

/*
 * The cursor of a single send over the range it names in its version, which it holds a
 * reference on, found as a vector's ranges are.
 */
static void io_opaque_send_window(struct io_opaque_req *op)
{
	struct io_opaque_extent *extent = op->cursor_extent;
	u32 n = 0, bytes = 0;
	bool whole = !op->cursor_offset;

	op->window_extent = whole ? extent : NULL;
	/* op->iter may refer to this array until every byte of its window is sent. */
	while (op->cursor_remaining && n < IO_OPAQUE_SEND_WINDOW) {
		u32 take = min(extent->length - op->cursor_offset, op->cursor_remaining);

		bvec_set_page(&op->window[n++], extent->backing->page, take,
			      extent->offset + op->cursor_offset);
		bytes += take;
		op->cursor_remaining -= take;
		op->cursor_offset += take;
		if (op->cursor_offset == extent->length) {
			op->cursor_offset = 0;
			if (op->cursor_remaining)
				extent = io_opaque_data_next(op->data, extent);
		} else {
			whole = false;
		}
	}
	op->window_nr = whole ? n : 0;
	op->cursor_extent = extent;
	iov_iter_bvec(&op->iter, ITER_SOURCE, op->window, n, bytes);
}

static void io_opaque_send_cursor(struct io_opaque_req *op)
{
	struct io_opaque_extent *extent;
	u64 off = op->offset;

	for (extent = io_opaque_data_first(op->data); extent;
	     extent = io_opaque_data_next(op->data, extent)) {
		if (off < extent->length)
			break;
		off -= extent->length;
	}
	op->cursor_extent = extent;
	op->cursor_offset = off;
	op->cursor_remaining = op->length;
	op->window_extent = NULL;
	op->window_nr = 0;
	iov_iter_bvec(&op->iter, ITER_SOURCE, op->window, 0, 0);
}

static void io_opaque_cursor_advance(struct io_opaque_req *op, u32 bytes)
{
	struct io_opaque_extent *extent = op->cursor_extent;

	if (bytes >= op->cursor_remaining) {
		op->cursor_remaining = 0;
		op->cursor_offset = 0;
		return;
	}
	while (bytes && extent) {
		u32 take = min(extent->length - op->cursor_offset, bytes);

		bytes -= take;
		op->cursor_remaining -= take;
		op->cursor_offset += take;
		if (op->cursor_offset == extent->length) {
			op->cursor_offset = 0;
			if (op->cursor_remaining)
				extent = io_opaque_data_next(op->data, extent);
		}
	}
	op->cursor_extent = extent;
}

/*
 * A send of one range. A LAST send takes the table's reference, which also removes the handle,
 * under tables; any other sends the version that the handle names now, and takes a reference
 * of its own under tables (io_opaque_pin()), which has checked the range by then and holds
 * nothing if it refuses it. The cursor is made once the version is held.
 */
static int io_opaque_send_acquire_one(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_data *data;
	int ret;

	/*
	 * A send that consumes what it names looks under tables, and has the answer. Any other
	 * is told again by its lookup, if it finds no version to take (io_opaque_pin()).
	 */
	if (READ_ONCE(store->dead))
		return -ESHUTDOWN;
	if (!op->length)
		return 0;
	if (op->send_flags & IORING_OPAQUE_SEND_LAST) {
		struct io_opaque_slot *slot = io_opaque_lookup_inline(store, op->handle);

		data = slot ? io_opaque_slot_data(store, slot) : NULL;
		if (!data)
			return -ESTALE;
		ret = io_opaque_send_range(data, op->offset, op->length);
		if (ret)
			return ret;
		op->data = io_opaque_detach(store, slot);
		op->consumed = true;
	} else {
		data = io_opaque_pin(store, op->handle, op->offset, op->length);
		if (IS_ERR(data))
			return PTR_ERR(data);
		op->data = data;
	}
	return 0;
}

/* The references of a send, as io_opaque_send_acquire() takes them, with tables if it needs it. */
static int io_opaque_acquire(struct io_opaque_req *op)
{
	if (unlikely(op->send_flags & IORING_OPAQUE_SEND_VECTOR))
		return io_opaque_vec_acquire(op);
	return io_opaque_send_acquire_one(op);
}

/* A registered scalar LAST must validate its chain before consuming the slot. */
static int io_opaque_scalar_registered(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_data *data;
	int ret = 0;

	data = io_opaque_pin(store, op->handle, op->offset, op->length);
	if (IS_ERR(data))
		return PTR_ERR(data);
	op->data = data; /* Cleanup owns this pin even when validation fails. */
	if (io_opaque_chain_check(data))
		return -EIO;
	if (op->send_flags & IORING_OPAQUE_SEND_LAST) {
		struct io_opaque_slot *slot;

		spin_lock(&store->tables);
		slot = io_opaque_lookup_inline(store, op->handle);
		if (store->dead)
			ret = -ESHUTDOWN;
		else if (READ_ONCE(op->canceled))
			ret = -ECANCELED;
		else if (!slot || io_opaque_slot_data(store, slot) != data)
			ret = -ESTALE;
		else {
			io_opaque_detach(store, slot);
			refcount_dec(&data->refs); /* op's pin retains the version */
			op->consumed = true;
		}
		spin_unlock(&store->tables);
	}
	if (!ret)
		io_opaque_send_cursor(op);
	return ret;
}

static void io_opaque_send_mark_sent(struct io_opaque_req *op)
{
	if (!op->store->maio)
		return;
	if (op->send_flags & IORING_OPAQUE_SEND_VECTOR) {
		u32 i;

		for (i = 0; i < op->vec->pinned; i++)
			WRITE_ONCE(op->vec->pin[i]->sent, true);
	} else if (op->data) {
		WRITE_ONCE(op->data->sent, true);
	}
}

static bool io_opaque_send_maio_refs(const struct io_opaque_req *op)
{
	if (!op->store->maio)
		return false;
	if (op->send_flags & IORING_OPAQUE_SEND_VECTOR) {
		u32 i;

		if (!op->vec->pinned)
			return false;
		for (i = 0; i < op->vec->pinned; i++) {
			if (!op->vec->pin[i]->maio_pooled)
				return false;
		}
		return true;
	}
	return op->data && op->data->maio_pooled;
}

static bool io_opaque_send_pp_refs(const struct io_opaque_req *op)
{
	if (!IS_ENABLED(CONFIG_PAGE_POOL) || op->store->maio)
		return false;
	if (op->send_flags & IORING_OPAQUE_SEND_VECTOR) {
		u32 i;

		if (!op->vec->pinned)
			return false;
		for (i = 0; i < op->vec->pinned; i++) {
			if (!op->vec->pin[i]->pp_pooled)
				return false;
		}
		return true;
	}
	return op->data && op->data->pp_pooled;
}

/* Pooled LAST admission pins under tables, validates outside it and
 * revalidates before detaching. Pins on failure belong to request cleanup,
 * since callers may own the socket and must not perform a final put there. */
static int io_opaque_send_acquire(struct io_opaque_req *op)
{
	int ret;
	if (!(op->send_flags & IORING_OPAQUE_SEND_VECTOR) && op->length &&
	    op->store->chunk_pool) {
		ret = io_opaque_scalar_registered(op);
		goto acquired;
	}
	if ((op->send_flags & (IORING_OPAQUE_SEND_LAST | IORING_OPAQUE_SEND_VECTOR)) ==
	    (IORING_OPAQUE_SEND_LAST | IORING_OPAQUE_SEND_VECTOR) && op->vec->pooled) {
		ret = io_opaque_vec_last_pooled(op);
		goto acquired;
	}
	if (op->send_flags & IORING_OPAQUE_SEND_LAST) {
		spin_lock(&op->store->tables);
		ret = io_opaque_acquire(op);
		spin_unlock(&op->store->tables);
	} else {
		ret = io_opaque_acquire(op);
	}
	if (!ret && !(op->send_flags & IORING_OPAQUE_SEND_VECTOR) && op->length)
		io_opaque_send_cursor(op);
acquired:
	/* Only fall back to opaque_gc eagerly if the ubuf pool cannot hold MAIO refs. */
	if (!ret && op->store->maio &&
	    (!op->store->ubuf_pool || !op->store->ubuf_pool->maio))
		io_opaque_send_mark_sent(op);
	return ret;
}

/*
 * What admission of a vector does after io_opaque_send_acquire() has returned @ret. A block with
 * too few segments (@ret of them are needed) is grown here, where allocating is fine, and the
 * vector is resolved again. A vector that consumes what it names holds nothing between the
 * attempts, the versions may have changed meanwhile, so every entry is looked at again, and the
 * block may still be short. Any other keeps the references of the first attempt, and the second
 * walks the entries over the versions they pinned, in a block that holds all the segments they
 * span. A vector that goes at the first attempt is counted as a fast admission, and one that
 * needed the block grown, however often, as a slow one.
 */
static int io_opaque_vec_finish(struct io_opaque_req *op, int ret)
{
	bool slow = ret > 0;

	while (ret > 0) {
		ret = io_opaque_vec_grow(op, op->vec->nr, ret, op->vec->nr);
		if (ret)
			return ret;
		ret = io_opaque_send_acquire(op);
	}
	if (!ret)
		io_opaque_count(slow ? IO_OPAQUE_STAT_SEND_ADMIT_SLOW :
				       IO_OPAQUE_STAT_SEND_ADMIT_FAST, 1);
	return ret;
}

/*
 * A vectored send: addr names len entries and off is zero. They are copied
 * now, like SEND_ZC's iovecs, and the array need not stay valid. The request
 * still holds the SQE's addr, off and len in handle, offset and length; the
 * commit turns them into the body, whose handle and offset are none.
 */
static int io_opaque_send_vec_prep(struct io_opaque_req *op)
{
	u32 nr = op->length;
	int ret;

	if (op->offset || !nr || nr > IORING_OPAQUE_SEND_VEC_MAX)
		return -EINVAL;
	/* A request that is made ready for a vector holds no reference in its block. */
	WARN_ON_ONCE(op->vec && op->vec->pinned);
	/* Every entry spans a segment; admission grows the block if some span more. */
	if (!io_opaque_vec_fits(op->vec, nr, nr)) {
		ret = io_opaque_vec_grow(op, nr, nr, 0);
		if (ret)
			return ret;
	}
	return io_opaque_vec_copy_in(op, u64_to_user_ptr(op->handle), nr);
}

#define IO_OPAQUE_SEND_POISON_REQ(op)	((void)(op))

/*
 * A send sets the members of its request that it reads before it writes them,
 * and no more: the request is shared with the receives and the control operations,
 * whose members it never looks at, and a recycled one is what the last request
 * left, apart from the block of a vector that it keeps. What a send writes
 * before it reads is left alone: iter (admission), send (the join, which links
 * it into the queue), frame_reserved (the charge that sets frame_charge) and
 * result (the wakeup that sets it). The stream is none because cancellation looks
 * at it for every request that waits, and the total is none until the request is
 * resolved, by this prep or by the import of its frame.
 */
int io_opaque_send_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
	u32 id = READ_ONCE(sqe->opaque_store_id);
	struct io_opaque_registration *reg = io_opaque_reg_peek(req->ctx, id);
	struct io_opaque_store *store = reg ? reg->store :
					io_opaque_rx_store_peek(req->ctx, id);
	struct io_opaque_req *op;
	u16 send_flags = READ_ONCE(sqe->ioprio);
	u32 msg_flags = READ_ONCE(sqe->msg_flags);
	u64 end;
	int ret;

	if (unlikely(!store))
		return -ENXIO;
	if (unlikely(store->rx))
		return io_opaque_rx_send_prep(req, sqe, store);
	if (unlikely((send_flags & ~(IORING_OPAQUE_SEND_LAST | IORING_OPAQUE_SEND_VECTOR |
				     IORING_OPAQUE_SEND_DATAGRAM)) ||
		     ((send_flags & IORING_OPAQUE_SEND_LAST) && (req->flags & REQ_F_CQE_SKIP)) ||
		     READ_ONCE(sqe->buf_index) || READ_ONCE(sqe->__pad2[0]) ||
		     (msg_flags & ~(MSG_MORE | MSG_DONTWAIT))))
		return -EINVAL;

	/*
	 * Zero-allocation inline command fast path for unframed scalar sends
	 * (reuse and small SEND_LAST copybreak): store 40 bytes directly in
	 * req->cmd with no async_data pool checkout, no registration->refs
	 * atomic, and no REQ_F_NEED_CLEANUP.
	 */
	if (likely(reg && !(send_flags & ~IORING_OPAQUE_SEND_LAST) &&
		   !READ_ONCE(sqe->addr3) && store->chunk_pool)) {
		u32 length = READ_ONCE(sqe->len);
		u64 offset = READ_ONCE(sqe->off);
		struct io_opaque_send_inline *cmd;

		if (unlikely(!length || length > INT_MAX ||
			     check_add_overflow(offset, (u64)length, &end)))
			return -EINVAL;
		if (unlikely(READ_ONCE(store->dead)))
			return -ESHUTDOWN;
		cmd = io_kiocb_to_cmd(req, struct io_opaque_send_inline);
		cmd->handle = READ_ONCE(sqe->addr);
		cmd->offset = offset;
		cmd->store_id = id;
		cmd->length = length;
		cmd->msg_flags = msg_flags;
		cmd->send_flags = send_flags;
		cmd->rx_store = false;
		if (msg_flags & MSG_DONTWAIT)
			req->flags |= REQ_F_NOWAIT;
		return 0;
	}
	if (reg && (send_flags & IORING_OPAQUE_SEND_DATAGRAM) &&
	    !(send_flags & IORING_OPAQUE_SEND_VECTOR) && store->chunk_pool) {
		u64 handle = READ_ONCE(sqe->addr);
		u64 offset = READ_ONCE(sqe->off);
		u32 length = READ_ONCE(sqe->len);
		void __user *uaddr = u64_to_user_ptr(READ_ONCE(sqe->addr3));
		struct sockaddr_in dst = {};
		struct io_opaque_send_inline *cmd;

		if (unlikely(!handle || length > 65507 ||
			     (msg_flags & MSG_MORE) ||
			     check_add_overflow(offset, (u64)length, &end)))
			return -EINVAL;
		if (unlikely(READ_ONCE(store->dead)))
			return -ESHUTDOWN;
		if (uaddr) {
			if (unlikely(copy_from_user(&dst, uaddr, sizeof(dst))))
				return -EFAULT;
			if (unlikely(dst.sin_family != AF_INET || !dst.sin_port))
				return -EINVAL;
		}
		BUILD_BUG_ON(sizeof(*cmd) > sizeof(req->cmd));
		cmd = io_kiocb_to_cmd(req, struct io_opaque_send_inline);
		cmd->handle = handle;
		cmd->offset = offset;
		cmd->store_id = id;
		cmd->length = length;
		cmd->msg_flags = msg_flags;
		cmd->dst_addr = dst.sin_addr.s_addr;
		cmd->dst_port = dst.sin_port;
		cmd->send_flags = send_flags;
		cmd->rx_store = false;
		if (msg_flags & MSG_DONTWAIT)
			req->flags |= REQ_F_NOWAIT;
		return 0;
	}

	if (reg)
		refcount_inc(&reg->refs);
	op = io_opaque_req_get(req, store);
	if (IS_ERR(op)) {
		io_opaque_registration_put(reg);
		return PTR_ERR(op);
	}
	IO_OPAQUE_SEND_POISON_REQ(op);
	op->req = req;
	op->store = store;
	op->registration = reg;
	op->stream = NULL;
	op->data = NULL;
	INIT_LIST_HEAD(&op->wait);
	INIT_LIST_HEAD(&op->cancel);
	op->progress = 0;
	op->op = U16_MAX;
	op->phase = IO_OPAQUE_IDLE;
	op->canceled = false;
	op->consumed = false;
	op->resolved = false;
	op->tx = NULL;
	op->framing = NULL;
	op->frame_charge = 0;
	op->prefix_length = 0;
	op->suffix_length = 0;
	op->total_length = 0;
	op->tx_started = false;
	op->send_flags = send_flags;
	op->handle = READ_ONCE(sqe->addr);
	op->offset = READ_ONCE(sqe->off);
	op->length = READ_ONCE(sqe->len);
	op->addr = u64_to_user_ptr(READ_ONCE(sqe->addr3));
	op->msg_flags = msg_flags;
	if (op->msg_flags & MSG_DONTWAIT)
		req->flags |= REQ_F_NOWAIT;
	if (send_flags & IORING_OPAQUE_SEND_DATAGRAM) {
		if ((send_flags & IORING_OPAQUE_SEND_VECTOR) || !op->handle ||
		    op->length > 65507 || (msg_flags & MSG_MORE) ||
		    check_add_overflow(op->offset, (u64)op->length, &end))
			return -EINVAL;
		if (op->addr) {
			struct sockaddr_in dst;

			if (copy_from_user(&dst, op->addr, sizeof(dst)))
				return -EFAULT;
			op->destination = dst;
			if (op->destination.sin_family != AF_INET ||
			    !op->destination.sin_port)
				return -EINVAL;
		} else {
			memset(&op->destination, 0, sizeof(op->destination));
		}
		op->addr = NULL;
		op->total_length = op->length;
		op->resolved = true;
		return 0;
	}
	if (unlikely(send_flags & IORING_OPAQUE_SEND_VECTOR)) {
		ret = io_opaque_send_vec_prep(op);
		if (ret)
			return ret;
	}
	if ((!op->length && !op->addr) || op->length > INT_MAX ||
	    check_add_overflow(op->offset, (u64)op->length, &end))
		return -EINVAL;
	io_opaque_send_resolve(op);
	return 0;
}

static struct io_opaque_req *io_opaque_tx_head(struct io_opaque_tx *tx)
{
	return list_first_entry_or_null(&tx->requests, struct io_opaque_req, send);
}

/* Set under tx_lock, so that a release cannot pass a queued request by. */
static void io_opaque_tx_park(struct io_opaque_req *op)
{
	guard(spinlock)(&op->store->wait_lock);
	op->phase = IO_OPAQUE_SEND_WAIT;
}

static struct io_opaque_tx *io_opaque_tx_find(struct io_opaque_store *store,
					      struct sock *sk,
					      struct rb_node ***linkp,
					      struct rb_node **parentp)
{
	struct rb_node **link = &store->txs.rb_node, *parent = NULL;
	struct io_opaque_tx *tx = NULL;

	lockdep_assert_held(&store->tx_lock);
	while (*link) {
		parent = *link;
		tx = rb_entry(parent, struct io_opaque_tx, node);
		if ((unsigned long)sk < (unsigned long)tx->sk)
			link = &parent->rb_left;
		else if ((unsigned long)sk > (unsigned long)tx->sk)
			link = &parent->rb_right;
		else
			break;
	}
	/* On a miss these are the insertion point. */
	*linkp = link;
	*parentp = parent;
	return *link ? tx : NULL;
}

/* A queue nobody uses stays for the next frame on its socket, up to a cap. */
static void io_opaque_tx_unused(struct io_opaque_store *store, struct io_opaque_tx *tx)
{
	lockdep_assert_held(&store->tx_lock);
	if (!list_empty(&tx->requests) || tx->admitting)
		return;
	if (tx->active) {
		tx->active = false;
		atomic_dec(&store->tx_active);
	}
	/* A failed queue starts clean: the followers it canceled are gone. */
	tx->failed = false;
	list_add_tail(&tx->idle, &store->txs_idle);
	if (++store->nr_txs_idle <= IO_OPAQUE_TX_IDLE_MAX)
		return;
	tx = list_first_entry(&store->txs_idle, struct io_opaque_tx, idle);
	list_del(&tx->idle);
	store->nr_txs_idle--;
	rb_erase(&tx->node, &store->txs);
	io_opaque_tx_recycle(store, tx);
}

/* A queue that is about to hold a request is not idle. */
static void io_opaque_tx_busy(struct io_opaque_store *store, struct io_opaque_tx *tx)
{
	lockdep_assert_held(&store->tx_lock);
	if (!tx->active) {
		tx->active = true;
		atomic_inc(&store->tx_active);
	}
	if (!list_empty(&tx->idle)) {
		list_del_init(&tx->idle);
		store->nr_txs_idle--;
	}
}

static void io_opaque_tx_claim(struct io_opaque_store *store, struct io_opaque_tx *tx)
{
	io_opaque_tx_busy(store, tx);
	tx->admitting++;
}

/*
 * Resolve what @op names and take its references, and make its cursor. A send that consumes
 * what it names does it under tables, which io_opaque_send_acquire() takes; any other takes no
 * lock. A vector whose block is too small grows it and is resolved again. A send that fails
 * gives nothing back here, and the socket may be owned: what a vector took before it failed is
 * left to the cleanup of the request.
 */
static int io_opaque_tx_acquire(struct io_opaque_req *op)
{
	int ret = io_opaque_send_acquire(op);

	if (unlikely(op->send_flags & IORING_OPAQUE_SEND_VECTOR))
		ret = io_opaque_vec_finish(op, ret);
	return ret;
}

/*
 * The admission of a request that found frames ahead of it. It takes its
 * references before it waits, so that a LAST send parked behind another has
 * consumed its object, and joins the queue afterwards, in a second tx_lock
 * hold: a queue that fails in between cancels it. It holds no lock but the one that
 * a LAST send takes for its references (tables, alone), and the socket if its caller
 * owns it. Returns as io_opaque_tx_join() does.
 *
 * A request that is refused, because admission failed or the queue did, keeps the
 * references it took, and a LAST send stays consumed: the socket may be owned, where a
 * send puts no version, and a reference of the request may be the last one on its version
 * (another ring frees the object once the request has it). The cleanup of the request gives
 * them back, with the socket released and the ring locked, as it does for any send that ends
 * without having the socket (io_opaque_vec_acquire()).
 */
static int io_opaque_tx_settle(struct io_opaque_req *op, struct io_opaque_tx *tx)
{
	struct io_opaque_store *store = op->store;
	int ret = io_opaque_tx_acquire(op);

	spin_lock(&store->tx_lock);
	tx->admitting--;
	if (ret || tx->failed) {
		io_opaque_tx_unused(store, tx);
		spin_unlock(&store->tx_lock);
		return ret ?: -ECANCELED;
	}
	op->tx = tx;
	list_add_tail(&op->send, &tx->requests);
	ret = io_opaque_tx_head(tx) == op;
	if (!ret)
		io_opaque_tx_park(op);
	spin_unlock(&store->tx_lock);
	return ret;
}

/*
 * io_opaque_send() joins in two places, for an io-wq issue and for an inline one. The join
 * is part of it, not a call, as it was when it had one place: both are inlined, except
 * in a test, which calls the join and has it as a function.
 */
#define IO_OPAQUE_JOIN_INLINE	__always_inline

/*
 * Queue @op behind the frames already admitted for @sk. Returns
 * IO_OPAQUE_TX_WAIT when it waits for one (its phase is set before tx_lock is
 * dropped, so a release cannot miss it), IO_OPAQUE_TX_HEAD when it is the head
 * and holds its references, IO_OPAQUE_TX_SETTLE when it is the head and has
 * not taken them yet, or a negative errno, with the references that the request took
 * before it was refused still its own, for its cleanup to give back.
 *
 * A request that finds its queue empty links itself as the head in the one
 * tx_lock hold that finds out, and takes its references later, from
 * io_opaque_tx_settle_head(), with the socket owned. Nothing can join the
 * queue ahead of it, and a head cannot fail the queue, so nothing that
 * settling does is undone by the queue. A request that finds frames ahead
 * takes its references now, and may find itself the head when it is done
 * (io_opaque_tx_settle()). A queue that has failed refuses it.
 *
 * A send that is issued inline on a plain TCP socket joins with the socket
 * owned (io_opaque_send()): tx_lock is taken under the socket, wait_lock under
 * tx_lock to park, and tables under the socket and not with tx_lock. An io-wq
 * issue joins before it takes the socket. tx_lock and tables are never held
 * when the socket is taken.
 *
 * @op->req is not used; the caller enrolls a waiting request for cancellation.
 */
static IO_OPAQUE_JOIN_INLINE int
io_opaque_tx_join(struct io_opaque_req *op, struct sock *sk)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_tx *tx;
	struct rb_node **link, *parent;
	unsigned long index;
	int ret = 0;
	spin_lock(&store->tx_lock);
	tx = op->tx;
	if (tx) {
		/* A resumed or retried request keeps its place. */
		ret = io_opaque_tx_head(tx) == op;
		if (!ret)
			io_opaque_tx_park(op);
		spin_unlock(&store->tx_lock);
		return ret;
	}
	tx = io_opaque_tx_find(store, sk, &link, &parent);
	if (!tx) {
		if (store->tx_pool) {
			if (magazine_take(&store->tx_user, &index)) {
				tx = &store->tx_pool[index];
			} else if (!list_empty(&store->txs_idle)) {
				/* Only an idle queue has no outstanding pointer. */
				tx = list_first_entry(&store->txs_idle, struct io_opaque_tx, idle);
				list_del_init(&tx->idle);
				store->nr_txs_idle--;
				rb_erase(&tx->node, &store->txs);
				io_opaque_tx_find(store, sk, &link, &parent);
			} else {
				spin_unlock(&store->tx_lock);
				return -ENOMEM;
			}
			memset(tx, 0, sizeof(*tx));
		} else {
			spin_unlock(&store->tx_lock);
			return -ENOMEM;
		}
		if (!tx->sk) {
			tx->sk = sk;
			INIT_LIST_HEAD(&tx->requests);
			INIT_LIST_HEAD(&tx->idle);
			rb_link_node(&tx->node, parent, link);
			rb_insert_color(&tx->node, &store->txs);
		}
	}
	if (tx->failed) {
		ret = -ECANCELED;
	} else if (list_empty(&tx->requests)) {
		io_opaque_tx_busy(store, tx);
		op->tx = tx;
		list_add_tail(&op->send, &tx->requests);
		ret = IO_OPAQUE_TX_SETTLE;
	} else {
		io_opaque_tx_claim(store, tx);
	}
	spin_unlock(&store->tx_lock);
	/* Only a queue that another ring made first leaves one. */
	if (ret)
		return ret;
	return io_opaque_tx_settle(op, tx);
}

/*
 * Take the references of a head that io_opaque_tx_join() left to settle, with
 * the socket owned where it can be. Nothing is removed when this fails, and
 * the request is still the head: it leaves the queue through io_opaque_tx_put(),
 * which hands the queue to whoever waits behind it and does not fail it, since
 * nothing of this frame was sent. A vector that pinned versions before it failed
 * still holds them, for the cleanup of the request: nothing is put with the socket
 * owned (io_opaque_vec_acquire()).
 */
static int io_opaque_tx_settle_head(struct io_opaque_req *op)
{
	return io_opaque_tx_acquire(op);
}

/*
 * Cancel and wake the frames admitted behind @op, a head that attempted TCP and
 * ended short. @op has left @tx, which has failed already, and goes back in for
 * the walk. At most IO_OPAQUE_WAKE_BATCH followers are looked at in a hold of
 * tx_lock, and they are woken after it: how many there are is up to the process,
 * and every socket and ring of the store takes tx_lock.
 *
 * The followers stay in the queue and leave it as they always did, each when its
 * request is cleaned up, so the queue stays failed until the last has gone. @op
 * is where the walk has got to. It moves behind each batch and leaves with the
 * last, and nobody else moves it: the followers after it have not been looked at,
 * whoever leaves meanwhile. It is not parked, and a release hands the queue only
 * to a parked follower, so a canceled follower that is released as the first of
 * the queue cannot promote one that is not canceled yet.
 *
 * A follower is touched in a hold of tx_lock, where it cannot be cleaned up, for
 * its cleanup leaves the queue first. After the hold the walk touches only those
 * it made queued: nobody else will wake them, and a request ends only once it is
 * woken. A follower that was queued before is a cancellation's to wake. It is
 * marked here, as it always was, and left alone.
 */
static noinline_for_stack void io_opaque_tx_fail(struct io_opaque_store *store,
						 struct io_opaque_tx *tx,
						 struct io_opaque_req *op)
{
	struct io_opaque_req *woken[IO_OPAQUE_WAKE_BATCH];

	lockdep_assert_held(&store->tx_lock);
	op->tx = tx;
	list_add(&op->send, &tx->requests);
	while (op->send.next != &tx->requests) {
		struct list_head *pos = op->send.next;
		unsigned int seen, nr = 0, i;

		for (seen = 0; seen < IO_OPAQUE_WAKE_BATCH && pos != &tx->requests; seen++) {
			struct io_opaque_req *next = list_entry(pos, struct io_opaque_req, send);
			bool queue;

			scoped_guard(spinlock, &store->wait_lock) {
				WRITE_ONCE(next->canceled, true);
				queue = next->phase == IO_OPAQUE_SEND_WAIT;
				if (queue)
					next->phase = IO_OPAQUE_QUEUED;
			}
			if (queue)
				woken[nr++] = next;
			pos = pos->next;
		}
		/* Behind the ones looked at: what follows is what is left to do. */
		list_move(&op->send, pos->prev);
		spin_unlock(&store->tx_lock);
		for (i = 0; i < nr; i++)
			io_opaque_queue_ready(woken[i], -ECANCELED);
		spin_lock(&store->tx_lock);
	}
	list_del_init(&op->send);
	op->tx = NULL;
	/* The followers may all have gone while the walk was out of the lock. */
	io_opaque_tx_unused(store, tx);
}

/*
 * Remove @op from its queue. A head that attempted TCP and ended short fails
 * the queue: every follower is canceled and woken (io_opaque_tx_fail()), and
 * nothing is returned. Otherwise the follower that becomes head is returned with
 * its phase already queued, for the caller to wake. Only the failure wakeups
 * reach an io_kiocb.
 */
static struct io_opaque_req *io_opaque_tx_release(struct io_opaque_req *op)
{
	struct io_opaque_store *store = op->store;
	struct io_opaque_tx *tx = op->tx;
	struct io_opaque_req *next;
	bool head;

	guard(spinlock)(&store->tx_lock);
	head = io_opaque_tx_head(tx) == op;
	list_del_init(&op->send);
	op->tx = NULL;
	if (list_empty(&tx->requests)) {
		io_opaque_tx_unused(store, tx);
		return NULL;
	}
	if (!head)
		return NULL;
	/* Only a send that attempted TCP can break the following frames. */
	if (op->tx_started && op->progress != op->total_length) {
		tx->failed = true;
		io_opaque_tx_fail(store, tx, op);
		return NULL;
	}
	next = io_opaque_tx_head(tx);
	guard(spinlock)(&store->wait_lock);
	if (next->phase != IO_OPAQUE_SEND_WAIT)
		return NULL;
	next->phase = IO_OPAQUE_QUEUED;
	return next;
}

static void io_opaque_tx_put(struct io_opaque_req *op)
{
	struct io_opaque_req *next;

	if (!op->tx)
		return;
	next = io_opaque_tx_release(op);
	if (next) {
		next->req->io_task_work.func = io_opaque_resume;
		io_req_task_work_add(next->req);
	}
}

/*
 * Managed fragments. Spliced, a body costs TCP a page reference for every
 * fragment, taken and dropped by whichever CPU gets to it, and a charge of
 * socket memory for every byte. SEND_ZC does without both: its skbs have
 * managed fragments (SKBFL_MANAGED_FRAG_REFS), which take no page reference
 * and, in a pure zerocopy skb, no socket memory, and the ubuf_info of the skb
 * keeps alive what they point to. That ubuf_info holds a notification, which
 * holds the registered buffer. This one holds the pages, and nothing else.
 *
 * It is made for each skb that gets fragments (io_opaque_link_skb()), owns one
 * reference on every distinct folio that the fragments of the skbs sharing it
 * use, and drops them when the last of those is freed, from whatever context
 * that is: the ACK that frees a sent skb, the sender's own backlog, the
 * completion of a device, a tap that held a clone (io_opaque_ubuf_complete()).
 * It has no pointer to the request, the store or the version; it points to a
 * pool that the store made, which it keeps alive. A send gives
 * back its references on its version as it did, and a LAST send hands the
 * extents back to the store as it did: what holds the pages then is the
 * ubuf, as it was TCP's references before, and the unit cache keeps a unit
 * cooling until it completes. What the store has charged, the handles and the
 * lifetime of the request do not depend on it.
 *
 * Nor can a consumer be left with a page that is recycled: a clone shares the
 * shinfo, the shinfo holds the ubuf, and the ubuf holds the folios. An skb that
 * gets a shinfo of its own, by a split, a segmentation or the copy of a clone,
 * takes references on the pages for itself first and one on the ubuf. The
 * completion is not a notification that anyone waits for, so the ubuf asks not to
 * be copied on the receive path (SKBFL_DONT_ORPHAN_RX): a packet socket, or a
 * socket of this host, may hold the skb for as long as it likes, as it may hold a
 * spliced page. What the page holds can change meanwhile for a store that binds an
 * instance or holds a page of one, as it can for a spliced page, and those skbs
 * say so (see the flags below).
 */

/*
 * The flags of the ubuf of every store. Not SKBFL_MANAGED_FRAG_REFS, which belongs
 * to the shinfo and is set by the fill: were it the ubuf's, an skb derived from
 * this one with skb_zerocopy_clone() would take no references of its own.
 *
 * And not SKBFL_SHARED_FRAG, which the stack takes to mean that someone else may
 * write the fragments while the skb is queued, as after vmsplice() or sendfile(),
 * and so copies them before it sums them in software or changes them in place
 * (skb_checksum_help(), skb_segment(), ESP). The pages of an ordinary store cannot
 * change once their object is published, and no process maps them. An ordinary
 * store is one that binds no MAIO instance and holds no page of one. The pages of
 * a store that binds an instance are the area's, which a process maps read-write
 * and may write at any time, and so are the area pages that a store without an
 * instance keeps when it captures from a queue that the instance owns
 * (io_opaque_note_area_page()). The splice path that took such pages before
 * managed fragments (tcp_sendmsg_locked()) marked every page it took. So the skbs
 * of these stores get the flag as well, io_opaque_send_ubuf_flags(): a copy where
 * the stack sums in software, and nothing where the device does. It is the store's
 * and not the object's: an object that CREATE or compaction made in such a store
 * is in ordinary pages, and is marked too.
 *
 * A store without an instance gets the mark from a flag that the capture sets when
 * it keeps an area page. Copying such a page at the capture instead would cost a
 * copy per page on the path that exists to avoid one, where the mark costs a copy
 * only when the stack must sum in software.
 */
#define IO_OPAQUE_UBUF_FLAGS \
	(SKBFL_ZEROCOPY_ENABLE | SKBFL_DONT_ORPHAN | SKBFL_DONT_ORPHAN_RX)

static struct kmem_cache *io_opaque_ubuf_cache __ro_after_init;

static u8 io_opaque_ubuf_flags(void)
{
	return IO_OPAQUE_UBUF_FLAGS;
}

/*
 * What a store adds to those flags for the ubufs of its sends: one byte of the store
 * (send_ubuf_flags), so that a send tests neither the binding nor the flag of the
 * capture. The binding is set when the store is made and never changes, and the byte of
 * a bound store with it. The byte of a store without an instance goes from off to on,
 * once, when the capture keeps a page of an area, and never back: a send that races it
 * sees either, as it saw either value of the flag. A ubuf that the store's pool kept is
 * made whole again by link_skb() with the flags of the send that has it now, so the
 * ubufs of a send all have the same, whether they are new or were kept, and whenever
 * they were made.
 */
static u8 io_opaque_send_ubuf_flags(const struct io_opaque_store *store)
{
	return READ_ONCE(store->send_ubuf_flags);
}

#define IO_OPAQUE_UBUF_TAKEN()		((void)0)
#define IO_OPAQUE_UBUF_GIVEN()		((void)0)
#define IO_OPAQUE_UBUF_POOL_MADE()	((void)0)
#define IO_OPAQUE_UBUF_POOL_GONE()	((void)0)
#define IO_OPAQUE_UBUF_FIXED_MISS()	((void)0)

/*
 * Registered stores use fixed records with one pool reference per checked-out
 * record. The store drops its own reference on close, and the last completion
 * releases the pool without waiting for TCP. Legacy synthetic KUnit fixtures
 * exercise the older slab cache described below.
 *
 * A legacy ubuf is made for each skb that gets fragments and freed where the last skb
 * that shares it is, which is an ACK on whatever CPU gets it: the sender takes
 * from the cache what other CPUs give back to it. A store keeps the ubufs that
 * have completed, up to IO_OPAQUE_UBUF_POOL_MAX of them on a list that any context
 * can push to and a few more that the send side holds, and a send takes one of
 * those before it asks the cache. Nothing about what a ubuf holds changes: it
 * drops its folios when its last skb goes, whole until then for as long as an skb,
 * a clone, a split or a tap of one holds it, and it is not kept longer than the
 * pool has room for.
 *
 * The pool is the store's, because that is what a send is accounted to, but no skb
 * has a pointer to the store or to the ring, and either may be gone while an
 * skb waits in a queue for an ACK or at a tap. So the ubuf points to the pool, and
 * the pool is freed by the last ubuf that points to it: the count of its
 * references is one for the store and one for each ubuf made by the cache for it
 * and not yet given back, which a ubuf that is only reused does not touch. A store
 * that goes closes the pool: the ubufs it holds are freed, and a ubuf that
 * completes later is refused and freed to the cache as it would be with no pool.
 *
 * The two ends. A completion pushes with a compare-and-exchange, and nothing else:
 * it runs in softirq, in the context of a task closing a socket, or with interrupts
 * off, on any CPU. The send side runs with the socket owned, but for any socket and
 * any ring of the store, in a task that may be preempted: it takes whatever has
 * been pushed in one exchange, into a stock that it hands out of under a lock that
 * no completion takes, so that the head of the list is touched once for each batch
 * and not once for each skb. Closing a pool takes the list with a sentinel in its
 * place, so that a ubuf that completes after it finds the pool closed on its own
 * push and is not left on a list that nobody takes. The nr that bounds the list is
 * not exact: it is set to nothing when the list is taken, and a ubuf that completes
 * at that moment may be on the list and not counted. A pool therefore holds at most
 * twice IO_OPAQUE_UBUF_POOL_MAX ubufs and a few more, in done and in stock, and no
 * more than the skbs of the store ever had in flight.
 *
 * KASAN. A ubuf in the pool is poisoned, as an entry of io_alloc_cache is, so that an
 * access through a pointer that an skb kept to a ubuf that has completed is reported
 * where it happens. It is poisoned before it is pushed, which is when the send side
 * may take it, and unpoisoned when it is taken out or freed. The link is not: the
 * lists are read and written while the ubufs on them are poisoned. KASAN keeps the
 * track of the free in the first bytes of the object, where the count is: a ubuf in
 * the pool has a count of zero only in a build without KASAN, and with it the access
 * that would have read the count is reported first. Without KASAN none of this is
 * code.
 */
#define IO_OPAQUE_UBUF_POOL_CLOSED	((struct llist_node *)1UL)

/*
 * A ubuf goes into the pool poisoned, but for its link. False is KASAN's word that it
 * was freed already, which it has reported; the ubuf is not the pool's.
 */
static __always_inline bool io_opaque_ubuf_poison(struct io_opaque_ubuf *u)
{
	if (!kasan_mempool_poison_object(u))
		return false;
	kasan_unpoison_range(&u->node, sizeof(u->node));
	return true;
}

/* It comes out of the pool, to be used by a skb or freed to the cache. */
static __always_inline void io_opaque_ubuf_unpoison(struct io_opaque_ubuf *u)
{
	kasan_mempool_unpoison_object(u, sizeof(*u));
}

static void io_opaque_ubuf_finish(struct io_opaque_ubuf *u);
static void io_opaque_ubuf_recycle(struct io_opaque_ubuf *u);
static void io_opaque_ubuf_pool_unref(struct io_opaque_ubuf_pool *pool);

static void io_opaque_ubuf_data_defer_work(struct work_struct *work)
{
	struct io_opaque_ubuf_pool *pool =
		container_of(work, struct io_opaque_ubuf_pool, data_defer_work);
	struct llist_node *node = llist_del_all(&pool->data_deferred);
	struct llist_node *dnode = llist_del_all(&pool->tx_data_deferred);

	while (node) {
		struct llist_node *next = node->next;
		struct io_opaque_ubuf *u =
			llist_entry(node, struct io_opaque_ubuf, node);
		struct io_opaque_store *store = u->store;
		u32 mask = u->data_mask;

		u->data_mask = 0;
		u->store = NULL;
		while (mask) {
			unsigned int bit = __ffs(mask);

			mask &= ~BIT(bit);
			io_opaque_data_put(store, u->refs[bit].data);
		}
		io_opaque_put(store);
		io_opaque_ubuf_recycle(u);
		node = next;
	}
	while (dnode) {
		struct llist_node *next = dnode->next;
		struct io_opaque_data *data =
			llist_entry(dnode, struct io_opaque_data, tx_defer_node);
		struct io_opaque_store *store = data->tx_defer_store;
		bool damaged = data->tx_defer_damaged;
		u64 charge;

		if (store->maio && data->pooled && data->mapped &&
		    READ_ONCE(data->sent) &&
		    io_opaque_gc_enqueue(store, data, damaged)) {
			io_opaque_put(store);
			io_opaque_ubuf_pool_unref(pool);
			dnode = next;
			continue;
		}
		io_opaque_data_prepare(store, data, false, damaged);
		charge = io_opaque_data_destroy_prepared(store, data, damaged);
		if (charge)
			io_opaque_uncharge_quiet(store, charge);
		io_opaque_wake_budget_all(store);
		io_opaque_put(store);
		io_opaque_ubuf_pool_unref(pool);
		dnode = next;
	}
	io_opaque_ubuf_pool_unref(pool);
}

static void io_opaque_ubuf_maio_defer_tasklet(struct tasklet_struct *t)
{
	struct io_opaque_ubuf_pool *pool =
		from_tasklet(pool, t, maio_defer_tasklet);
	struct llist_node *node = llist_del_all(&pool->maio_deferred);

	while (node) {
		struct llist_node *next = node->next;
		struct io_opaque_ubuf *u =
			llist_entry(node, struct io_opaque_ubuf, node);

		io_opaque_ubuf_finish(u);
		node = next;
	}
}

static void io_opaque_ubuf_maio_defer_work(struct irq_work *work)
{
	struct io_opaque_ubuf_pool *pool =
		container_of(work, struct io_opaque_ubuf_pool, maio_defer_work);

	tasklet_schedule(&pool->maio_defer_tasklet);
}

static void io_opaque_ubuf_pool_destroy_sync(struct io_opaque_ubuf_pool *pool)
{
	irq_work_sync(&pool->maio_defer_work);
	tasklet_kill(&pool->maio_defer_tasklet);
	WARN_ON_ONCE(!llist_empty(&pool->data_deferred));
	WARN_ON_ONCE(!llist_empty(&pool->tx_data_deferred));
	if (pool->fixed) {
		io_opaque_mag_destroy(&pool->magazines);
		WARN_ON_ONCE(magazine_depot_destroy(&pool->depot));
		io_opaque_setup_free(pool->records);
	}
	if (pool->maio)
		io_zcrx_maio_put(pool->maio);
	IO_OPAQUE_UBUF_POOL_GONE();
	io_opaque_setup_free(pool);
}

static void io_opaque_ubuf_pool_destroy_work(struct work_struct *work)
{
	struct io_opaque_ubuf_pool *pool =
		container_of(work, struct io_opaque_ubuf_pool, destroy_work);

	io_opaque_ubuf_pool_destroy_sync(pool);
}

static struct io_opaque_ubuf_pool *io_opaque_ubuf_pool_new(void)
{
	struct io_opaque_ubuf_pool *pool;

	pool = io_opaque_setup_alloc(IO_OPAQUE_SETUP_UBUF_HEADER, sizeof(*pool),
				     IO_OPAQUE_SETUP_KMZERO);
	if (!pool)
		return NULL;
	refcount_set(&pool->refs, 1);
	spin_lock_init(&pool->lock);
	INIT_WORK(&pool->destroy_work, io_opaque_ubuf_pool_destroy_work);
	init_llist_head(&pool->maio_deferred);
	init_irq_work(&pool->maio_defer_work, io_opaque_ubuf_maio_defer_work);
	tasklet_setup(&pool->maio_defer_tasklet, io_opaque_ubuf_maio_defer_tasklet);
	init_llist_head(&pool->data_deferred);
	init_llist_head(&pool->tx_data_deferred);
	INIT_WORK(&pool->data_defer_work, io_opaque_ubuf_data_defer_work);
	IO_OPAQUE_UBUF_POOL_MADE();
	return pool;
}

struct io_opaque_ubuf_pool *io_opaque_ubuf_pool_rx_create(struct io_ring_ctx *ctx,
							  u32 zcrx_id, bool mapped)
{
	struct io_opaque_ubuf_pool *pool;

	pool = io_opaque_ubuf_pool_new();
	if (!pool)
		return NULL;
	if (mapped) {
		pool->maio = io_zcrx_maio_get(ctx, zcrx_id);
		if (!pool->maio) {
			IO_OPAQUE_UBUF_POOL_GONE();
			io_opaque_setup_free(pool);
			return NULL;
		}
	}
	return pool;
}

static void *io_opaque_ubuf_records_alloc(size_t bytes)
{
	return io_opaque_setup_alloc(IO_OPAQUE_SETUP_UBUFS, bytes,
				     IO_OPAQUE_SETUP_VZERO);
}

struct io_opaque_ubuf_pool *io_opaque_ubuf_pool_fixed(u32 nr)
{
	struct io_opaque_ubuf_pool *pool;
	size_t bytes = array_size(nr, sizeof(struct io_opaque_ubuf));
	unsigned long *seed;
	u32 i;
	int ret;

	if (!nr || bytes > INT_MAX || array_size(nr, sizeof(u32)) > INT_MAX)
		return NULL;
	pool = io_opaque_ubuf_pool_new();
	if (!pool)
		return NULL;
	pool->records = io_opaque_ubuf_records_alloc(bytes);
	seed = io_opaque_setup_array(IO_OPAQUE_SETUP_UBUF_INDICES, nr, sizeof(*seed));
	if (!pool->records || !seed)
		goto fail;
	for (i = 0; i < nr; i++) {
		seed[i] = i;
		kasan_poison_vmalloc(&pool->records[i], sizeof(pool->records[i]));
		if (!(i & 4095))
			cond_resched();
	}
	ret = magazine_depot_init(&pool->depot, seed, nr, IO_OPAQUE_MAG_DEPTH,
				  IO_OPAQUE_SETUP_GFP);
	if (ret)
		goto fail;
	ret = io_opaque_mag_init(&pool->magazines, &pool->depot);
	if (ret) {
		magazine_depot_destroy(&pool->depot);
		goto fail;
	}
	pool->fixed = true;
	pool->capacity = nr;
	io_opaque_setup_free(seed);
	return pool;
fail:
	io_opaque_setup_free(seed);
	io_opaque_setup_free(pool->records);
	IO_OPAQUE_UBUF_POOL_GONE();
	io_opaque_setup_free(pool);
	return NULL;
}

static void io_opaque_ubuf_pool_unref(struct io_opaque_ubuf_pool *pool)
{
	if (refcount_dec_and_test(&pool->refs)) {
		/* Final completion may run in softirq, under sk_lock, or in data_defer_work. */
		queue_work(system_dfl_wq, &pool->destroy_work);
	}
}

/* Give a ubuf that nothing holds back to the cache, and let go of the pool that it was made for. */
static void io_opaque_ubuf_free(struct io_opaque_ubuf *u)
{
	struct io_opaque_ubuf_pool *pool = u->pool;

	kmem_cache_free(io_opaque_ubuf_cache, u);
	IO_OPAQUE_UBUF_GIVEN();
	if (pool)
		io_opaque_ubuf_pool_unref(pool);
}

/* Free a chain of ubufs that were in a pool. */
static void io_opaque_ubuf_free_chain(struct llist_node *node)
{
	while (node) {
		struct llist_node *next = node->next;
		struct io_opaque_ubuf *u = llist_entry(node, struct io_opaque_ubuf, node);

		io_opaque_ubuf_unpoison(u);
		io_opaque_ubuf_free(u);
		node = next;
	}
}

/*
 * Keep a ubuf that has completed, if its pool is open and has room: true, and it is
 * the pool's, to be taken by the send side. False, and it is the caller's to free.
 * Any context, any CPU, and nothing but atomics.
 */
static bool io_opaque_ubuf_pool_push(struct io_opaque_ubuf_pool *pool, struct io_opaque_ubuf *u)
{
	struct llist_node *first;

	if (atomic_inc_return(&pool->nr) > IO_OPAQUE_UBUF_POOL_MAX)
		goto refused;
	/* Before the exchange that lets the send side have it, not after. */
	if (!io_opaque_ubuf_poison(u))
		goto refused;
	first = READ_ONCE(pool->done.first);
	do {
		if (first == IO_OPAQUE_UBUF_POOL_CLOSED) {
			io_opaque_ubuf_unpoison(u);
			goto refused;
		}
		u->node.next = first;
	} while (!try_cmpxchg(&pool->done.first, &first, &u->node));
	return true;
refused:
	atomic_dec(&pool->nr);
	return false;
}

/*
 * A ubuf for a new skb from the pool, or none. The send side takes everything that
 * the completions have pushed in one exchange when its stock has run out, and hands
 * out of the stock one at a time. pool->lock is for the sends of the store, which
 * run on many sockets and rings; the completions never take it.
 */
static struct io_opaque_ubuf *io_opaque_ubuf_pool_get(struct io_opaque_ubuf_pool *pool)
{
	struct io_opaque_ubuf *u;
	struct llist_node *node;
	unsigned long flags;
	unsigned long index;

	if (pool->fixed) {
		/* link_skb's send holds op->store, hence the pool's base reference.
		 * io_opaque_free() cannot close it while that store holder exists.
		 * Thus the base pin protects take -> refcount_inc, and closed is an
		 * admission check, not the lifetime synchronization. Synthetic tests
		 * must likewise retain the base pin across get; completions own their
		 * checked-out ubuf's independent pool reference until after give.
		 */
		if (READ_ONCE(pool->closed) || !io_opaque_mag_take(&pool->magazines, &index))
			return NULL;
		refcount_inc(&pool->refs);
		u = &pool->records[index];
		kasan_unpoison_vmalloc(u, sizeof(*u),
				       KASAN_VMALLOC_PROT_NORMAL | KASAN_VMALLOC_KEEP_TAG);
		memset(u, 0, sizeof(*u));
		u->pool = pool;
		IO_OPAQUE_UBUF_TAKEN();
		return u;
	}

	spin_lock_irqsave(&pool->lock, flags);
	node = pool->stock;
	if (!node) {
		node = READ_ONCE(pool->done.first);
		while (node && node != IO_OPAQUE_UBUF_POOL_CLOSED &&
		       !try_cmpxchg(&pool->done.first, &node, NULL))
			;
		if (node == IO_OPAQUE_UBUF_POOL_CLOSED)
			node = NULL;
		if (node)
			atomic_set(&pool->nr, 0);
	}
	if (node)
		pool->stock = node->next;
	spin_unlock_irqrestore(&pool->lock, flags);
	if (!node)
		return NULL;
	/* After the link is read, and out of the lock: KASAN has a stack to save. */
	u = llist_entry(node, struct io_opaque_ubuf, node);
	io_opaque_ubuf_unpoison(u);
	return u;
}

/*
 * The store has gone, with no send running: free what the pool holds, and refuse what
 * completes from now on, which is freed as it would be without a pool. The pool
 * itself goes with the last of the ubufs that skbs still hold, if there are any, for
 * which the store's reference is dropped last.
 */
static void io_opaque_ubuf_pool_close(struct io_opaque_ubuf_pool *pool)
{
	struct llist_node *done, *stock;
	unsigned long flags;

	if (!pool)
		return;
	if (pool->fixed) {
		WARN_ON_ONCE(pool->closed);
		WRITE_ONCE(pool->closed, true);
		if (refcount_dec_and_test(&pool->refs))
			io_opaque_ubuf_pool_destroy_sync(pool);
		return;
	}
	done = xchg(&pool->done.first, IO_OPAQUE_UBUF_POOL_CLOSED);
	if (WARN_ON_ONCE(done == IO_OPAQUE_UBUF_POOL_CLOSED))
		done = NULL;
	spin_lock_irqsave(&pool->lock, flags);
	stock = pool->stock;
	pool->stock = NULL;
	spin_unlock_irqrestore(&pool->lock, flags);
	io_opaque_ubuf_free_chain(done);
	io_opaque_ubuf_free_chain(stock);
	if (refcount_dec_and_test(&pool->refs))
		io_opaque_ubuf_pool_destroy_sync(pool);
}

static void io_opaque_pp_put_batch(netmem_ref *netmems, u32 nr)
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

static void io_opaque_ubuf_recycle(struct io_opaque_ubuf *u)
{
	if (u->pool && u->pool->fixed) {
		struct io_opaque_ubuf_pool *pool = u->pool;
		u32 index = u - pool->records;

		kasan_poison_vmalloc(u, sizeof(*u));
		if (!READ_ONCE(pool->closed)) {
			WARN_ON_ONCE(!io_opaque_mag_give(&pool->magazines, index));
		}
		IO_OPAQUE_UBUF_GIVEN();
		io_opaque_ubuf_pool_unref(pool);
		return;
	}
	/* Whole until here, and nothing holds it from here: another skb may have it at once. */
	if (u->pool && io_opaque_ubuf_pool_push(u->pool, u))
		return;
	io_opaque_ubuf_free(u);
}

static void io_opaque_ubuf_finish(struct io_opaque_ubuf *u)
{
	if (u->nr && ((1U << u->nr) - 1) != u->data_mask) {
		struct page *maio_pages[MAX_SKB_FRAGS];
		netmem_ref pp_netmems[MAX_SKB_FRAGS];
		struct folio_batch fbatch;
		unsigned int i, nr_maio = 0, nr_pp = 0;

		folio_batch_init(&fbatch);
		for (i = 0; i < u->nr; i++) {
			if (u->data_mask & BIT(i))
				continue;
			if (u->maio_mask & BIT(i)) {
				maio_pages[nr_maio++] = folio_page(u->refs[i].folio, 0);
				continue;
			}
			if (IS_ENABLED(CONFIG_PAGE_POOL) && (u->pp_mask & BIT(i))) {
				netmem_ref netmem =
					page_to_netmem(folio_page(u->refs[i].folio, 0));

				if (!page_pool_unref_netmem(netmem, 1))
					pp_netmems[nr_pp++] = netmem;
				continue;
			}
			if (!folio_batch_add(&fbatch, u->refs[i].folio))
				folios_put(&fbatch);
		}
		if (nr_maio)
			io_zcrx_maio_page_put_batch(u->pool->maio, maio_pages, nr_maio);
		if (nr_pp)
			io_opaque_pp_put_batch(pp_netmems, nr_pp);
		if (fbatch.nr == 1)
			folio_put(fbatch.folios[0]);
		else if (fbatch.nr > 1)
			folios_put(&fbatch);
	}
	if (u->data_mask) {
		u32 mask = u->data_mask;

		while (mask) {
			unsigned int bit = __ffs(mask);
			struct io_opaque_data *d = u->refs[bit].data;

			mask &= ~BIT(bit);
			if (likely(refcount_dec_not_one(&d->refs)))
				u->data_mask &= ~BIT(bit);
		}
		if (unlikely(u->data_mask || !refcount_dec_not_one(&u->store->refs))) {
			struct io_opaque_ubuf_pool *pool = u->pool;

			/* Non-data refs were already released above; defer 1->0 teardown. */
			u->nr = 0;
			u->maio_mask = 0;
			u->pp_mask = 0;
			refcount_inc(&pool->refs);
			llist_add(&u->node, &pool->data_deferred);
			if (!queue_work(system_dfl_wq, &pool->data_defer_work))
				io_opaque_ubuf_pool_unref(pool);
			return;
		}
		u->store = NULL;
	}
	io_opaque_ubuf_recycle(u);
}

/* The pages go back, whichever context frees the last skb that shares the ubuf. */
void io_opaque_ubuf_complete(struct sk_buff *skb, struct ubuf_info *uarg, bool success)
{
	struct io_opaque_ubuf *u = container_of(uarg, struct io_opaque_ubuf, uarg);

	/*
	 * Told by skb_copy_ubufs() that the data was copied: a consumer did not wait. Or by
	 * __pskb_pull_tail(), which says it when the last fragment of an skb is pulled into the
	 * head, as the stack does to sum the skb of a bound store in software.
	 */
	if (!success)
		io_opaque_count(IO_OPAQUE_STAT_SEND_UBUF_COPIED, 1);
	if (!refcount_dec_and_test(&uarg->refcnt))
		return;
	if (unlikely((u->maio_mask || u->pp_mask || u->data_mask) &&
		     (in_hardirq() || in_nmi()))) {
		struct io_opaque_ubuf_pool *pool = u->pool;

		llist_add(&u->node, &pool->maio_deferred);
		irq_work_queue(&pool->maio_defer_work);
		return;
	}
	io_opaque_ubuf_finish(u);
}

/*
 * Completion of an embedded per-version reusable tx_uarg. In steady-state
 * reuse, refcnt stays >= 1 (pinned by the live object), so softirq does a
 * single atomic decrement and returns immediately. Only when the object was
 * already freed and the last in-flight skb completes does refcnt hit 0 and
 * schedule deferred teardown on pool->data_defer_work.
 */
static noinline struct io_opaque_tx_shard *
io_opaque_data_alloc_shards(struct io_opaque_data *data)
{
	struct io_opaque_tx_shard *shards, *prev;
	u8 flags = data->tx_inline_uarg.uarg.flags;
	u32 i;

	shards = kmalloc_array(IO_OPAQUE_TX_SHARDS, sizeof(*shards),
			       GFP_ATOMIC | __GFP_ZERO);
	if (!shards)
		return NULL;
	for (i = 0; i < IO_OPAQUE_TX_SHARDS; i++) {
		shards[i].uarg.type = UBUF_TYPE_IO_OPAQUE_DATA;
		shards[i].uarg.flags = flags;
		refcount_set(&shards[i].uarg.refcnt, 1);
		shards[i].data = data;
	}
	prev = cmpxchg(&data->tx_shards, NULL, shards);
	if (unlikely(prev)) {
		kfree(shards);
		return prev;
	}
	return shards;
}

static inline struct ubuf_info *
io_opaque_data_pick_uarg(struct io_opaque_data *data, struct sock *sk)
{
	struct io_opaque_tx_shard *shards = READ_ONCE(data->tx_shards);

	if (likely(!shards)) {
		struct sock *last = READ_ONCE(data->tx_last_sk);

		if (likely(last == sk))
			return &data->tx_inline_uarg.uarg;
		if (!last) {
			WRITE_ONCE(data->tx_last_sk, sk);
			return &data->tx_inline_uarg.uarg;
		}
		shards = io_opaque_data_alloc_shards(data);
		if (unlikely(!shards))
			return &data->tx_inline_uarg.uarg;
	}
	return &shards[hash_ptr(sk, ilog2(IO_OPAQUE_TX_SHARDS))].uarg;
}

void io_opaque_data_uarg_complete(struct sk_buff *skb, struct ubuf_info *uarg,
				  bool success)
{
	struct io_opaque_tx_shard *shard =
		container_of(uarg, struct io_opaque_tx_shard, uarg);
	struct io_opaque_data *data;
	struct io_opaque_ubuf_pool *pool;

	if (unlikely(!success))
		io_opaque_count(IO_OPAQUE_STAT_SEND_UBUF_COPIED, 1);
	if (likely(!refcount_dec_and_test(&uarg->refcnt)))
		return;
	data = shard->data;
	if (!atomic_dec_and_test(&data->tx_pending_uargs))
		return;
	pool = data->tx_defer_pool;
	refcount_inc(&pool->refs);
	llist_add(&data->tx_defer_node, &pool->tx_data_deferred);
	if (!queue_work(system_dfl_wq, &pool->data_defer_work))
		io_opaque_ubuf_pool_unref(pool);
}

/*
 * Give @skb a ubuf of its own, called by TCP before it fills a skb and with
 * the socket owned, where it may sleep. The new ubuf has the one reference
 * that the skb's shinfo owns; the skbs that share the shinfo and the ones
 * derived from it take theirs. A skb that has one of ours joins it, for the
 * price of the comparison: a send appends to the tail of the write queue, and
 * it does not matter whose send began that skb. Another provider's skb is a
 * boundary, as io_uring's own link_skb() makes it for the provider it does not
 * mix with: TCP pushes it and starts a new one.
 *
 * So is a skb of ours that has all the fragments it may have. -EEXIST makes
 * TCP push it and start another, which is what is wanted of a skb that is
 * full, and it does so before the fill: a fill that is let in finds no room,
 * adds nothing and says -EMSGSIZE, and skb_zerocopy_iter_stream() then takes
 * back what it did, ___pskb_trim() walking every fragment of the skb, for TCP
 * to do the same. A range that would have extended the last fragment starts
 * the next skb instead.
 *
 * A registered send takes a fixed pool record. Exhaustion returns -ENOMEM before
 * attaching anything or consuming input; the caller retries with splice-page refs.
 * Legacy synthetic callers can still use the cache. Its flags are set here
 * whichever way it was got: those of every ubuf, and what the flags of the msg_ubuf
 * add, which is SKBFL_SHARED_FRAG for a store that binds an instance or holds a page of
 * one. A skb of ours is joined only by a send that adds the same, so that the fragments of
 * such a store are never in a skb that is not marked, nor those of another store in
 * one that is: when a bound store and another store send on one socket, the skb is
 * a boundary, as another provider's is. So it is for a store whose flag turned on
 * behind its own skbs in the queue. TCP does not set skb->sk on a skb of its write
 * queue, so the allocation has no socket to take its mask from. GFP_KERNEL is what
 * a user's socket allocates its skbs with.
 */
static struct io_opaque_ubuf *io_opaque_ubuf_legacy_alloc(void)
{
	return kmem_cache_alloc(io_opaque_ubuf_cache, GFP_KERNEL);
}

int io_opaque_link_skb(struct sk_buff *skb, struct ubuf_info *uarg)
{
	struct io_opaque_ubuf_pool *pool = NULL;
	struct io_opaque_store *store = NULL;
	struct ubuf_info *cur = skb_zcopy(skb);
	struct io_opaque_ubuf *u;
	bool maio_refs = false, pp_refs = false, stream = false, pin_data = false;
	u8 flags = 0;

	/* TCP passes the msg_ubuf of the send; a caller that is not a send passes none. */
	if (uarg && uarg->type == UBUF_TYPE_IO_OPAQUE_MSG) {
		const struct io_opaque_msg_ubuf *mub =
			container_of(uarg, struct io_opaque_msg_ubuf, uarg);

		if (likely(mub->direct_data)) {
			struct ubuf_info *du = mub->data_uarg;

			if (skb_shinfo(skb)->nr_frags && !skb_zcopy_managed(skb))
				return -EEXIST;
			if (cur) {
				if (cur != du ||
				    skb_shinfo(skb)->nr_frags >=
				    READ_ONCE(net_hotdata.sysctl_max_skb_frags))
					return -EEXIST;
				return 0;
			}
			refcount_inc(&du->refcnt);
			skb_zcopy_init(skb, du);
			io_opaque_count(IO_OPAQUE_STAT_SEND_MANAGED_SKBS, 1);
			return 0;
		}
		pool = mub->pool;
		flags = uarg->flags;
		maio_refs = mub->maio_refs;
		pp_refs = mub->pp_refs;
		stream = mub->stream;
		pin_data = mub->pin_data;
		if (stream && mub->op)
			store = mub->op->store;
	}
	if ((maio_refs || pp_refs || stream) && skb_shinfo(skb)->nr_frags &&
	    !skb_zcopy_managed(skb))
		return -EEXIST;
	if (cur) {
		struct io_opaque_ubuf *cu;

		if (cur->type != UBUF_TYPE_IO_OPAQUE ||
		    ((cur->flags ^ flags) & SKBFL_SHARED_FRAG) ||
		    skb_shinfo(skb)->nr_frags >= READ_ONCE(net_hotdata.sysctl_max_skb_frags))
			return -EEXIST;
		cu = container_of(cur, struct io_opaque_ubuf, uarg);
		if (maio_refs && (!cu->pool || cu->pool != pool))
			return -EEXIST;
		if (pp_refs && !cu->pool)
			return -EEXIST;
		if (pin_data && (!cu->pool || cu->pool != pool ||
				 (cu->store && cu->store != store)))
			return -EEXIST;
		return 0;
	}
	u = pool ? io_opaque_ubuf_pool_get(pool) : NULL;
	if (u) {
		io_opaque_count(IO_OPAQUE_STAT_SEND_UBUF_REUSED, 1);
	} else if (pool && pool->fixed) {
		IO_OPAQUE_UBUF_FIXED_MISS();
		container_of(uarg, struct io_opaque_msg_ubuf, uarg)->exhausted = true;
		return -ENOMEM;
	} else {
		u = io_opaque_ubuf_legacy_alloc();
		if (!u)
			return -ENOMEM;
		IO_OPAQUE_UBUF_TAKEN();
		/* The pool lasts as long as a ubuf made for it does. */
		if (pool)
			refcount_inc(&pool->refs);
		u->pool = pool;
	}
	u->uarg.type = UBUF_TYPE_IO_OPAQUE;
	u->uarg.flags = io_opaque_ubuf_flags() | flags;
	refcount_set(&u->uarg.refcnt, 1);
	u->nr = 0;
	u->maio_mask = 0;
	u->pp_mask = 0;
	u->data_mask = 0;
	u->store = NULL;
	skb_zcopy_init(skb, &u->uarg);
	io_opaque_count(IO_OPAQUE_STAT_SEND_MANAGED_SKBS, 1);
	return 0;
}

/*
 * What msg_ubuf points at during a managed send is a struct
 * io_opaque_msg_ubuf on the stack of io_opaque_send(), for
 * skb_zerocopy_iter_stream() to dispatch by type. TCP never links it to
 * an skb, because link_skb has given each skb its own, and it must not: it
 * lives for the one call. The one path that would is fast open, whose SYN
 * takes the msg_ubuf of its first send; a socket that could take that path is
 * not sent managed, and a send never has MSG_FASTOPEN.
 */
static bool io_opaque_ubuf_holds(const struct io_opaque_ubuf *u, const struct folio *folio)
{
	unsigned int i = u->nr;

	/* Ranges come in the order they are stored, so the last entry is nearly always the one. */
	while (i--)
		if (!(u->data_mask & BIT(i)) && u->refs[i].folio == folio)
			return true;
	return false;
}

static int io_opaque_ubuf_add_framing_folio(struct io_opaque_ubuf *u,
					    struct page *page)
{
	struct folio *folio = page_folio(page);
	u32 plain_mask = ((1U << u->nr) - 1) &
			 ~(u->maio_mask | u->pp_mask | u->data_mask);

	while (plain_mask) {
		unsigned int bit = __ffs(plain_mask);

		if (u->refs[bit].folio == folio)
			return 0;
		plain_mask &= ~BIT(bit);
	}
	if (unlikely(u->nr == ARRAY_SIZE(u->refs)))
		return -EMSGSIZE;
	folio_get(folio);
	u->refs[u->nr++].folio = folio;
	return 1;
}

static int io_opaque_ubuf_add_data(struct io_opaque_ubuf *u,
				   struct io_opaque_data *data,
				   struct io_opaque_store *store)
{
	u32 mask = u->data_mask;

	if (unlikely(u->store && u->store != store))
		return -EMSGSIZE;
	while (mask) {
		unsigned int bit = __ffs(mask);

		if (u->refs[bit].data == data)
			return 0;
		mask &= ~BIT(bit);
	}
	if (unlikely(u->nr == ARRAY_SIZE(u->refs)))
		return -EMSGSIZE;
	if (!u->store) {
		refcount_inc(&store->refs);
		u->store = store;
	}
	refcount_inc(&data->refs);
	u->data_mask |= BIT(u->nr);
	u->refs[u->nr++].data = data;
	return 1;
}

/*
 * The page of a segment of a send's cursor. It is the first page of its folio,
 * and the offset counts from it: io_opaque_extent_new() and io_opaque_append()
 * keep the compound head of a backing and the offset from the head, compaction
 * and CREATE fill whole compound pages from offset 0, and the cursor only moves
 * the offset up and the length down inside a segment (io_opaque_vec_span(),
 * io_opaque_send_iter() and the fill itself). So a segment is a fragment as it
 * stands, with no lookup of its folio and no cut where the folio ends; a kernel
 * with CONFIG_DEBUG_VM checks both.
 */
static inline struct page *io_opaque_seg_page(const struct bio_vec *bv)
{
	VM_WARN_ON_ONCE_PAGE(PageTail(bv->bv_page), bv->bv_page);
	VM_WARN_ON_ONCE((size_t)bv->bv_offset + bv->bv_len > page_size(bv->bv_page));
	return bv->bv_page;
}

/*
 * Add the bytes of @from to @skb as managed fragments, at most @length of
 * them: what a splice would add, with a folio's reference taken once for the
 * ubuf and not once for each fragment, and no page reference in the skb. A
 * fragment starts where the previous one ends if it continues in the same
 * folio (skb_can_coalesce() refuses zerocopy skbs). The fragment limit is
 * the splice's, and so is what a fragment weighs, its bytes, for a skb that
 * owns no page. A reference is taken together with the fragment that needs
 * it, before the fragment is published, so that every fragment of the skb
 * has its folio in the ubuf. The list can hold as many folios as an skb has
 * fragments, which it does if the skb is the only one to use the ubuf, as it
 * is while the skb is managed; one that is full ends the fill like a full skb.
 *
 * Per fragment, the loop is io_sg_from_iter()'s: the segment is the fragment
 * (io_opaque_seg_page()), to which the fill adds the test against the last
 * fragment and, when the folio is not that fragment's, a look at the ubuf's
 * list. The cursor is advanced here, as io_sg_from_iter() advances it, and not
 * walked again by iov_iter_advance().
 *
 * A skb that has fragments of its own cannot be managed: the fill takes a
 * reference for each, as a splice does (a framed send's prefix is copied into
 * the skb first). Returns 0 with the bytes added, or -EMSGSIZE if the skb
 * cannot take any more, in which case TCP starts another when nothing was added.
 */
enum io_opaque_sg_mode {
	IO_OPAQUE_SG_FOLIO,
	IO_OPAQUE_SG_MAIO,
	IO_OPAQUE_SG_PP,
};

static bool io_opaque_msg_try_steal(struct io_opaque_msg_ubuf *mub,
				    const struct bio_vec *bv)
{
	unsigned long idx;

	if (!mub || !mub->steal_in || bv < mub->steal_base)
		return false;
	idx = bv - mub->steal_base;
	if (idx >= mub->steal_nr || !(mub->steal_in & BIT(idx)) ||
	    (mub->steal_out & BIT(idx)))
		return false;
	mub->steal_out |= BIT(idx);
	return true;
}

static int io_opaque_ubuf_add_folio(struct io_opaque_ubuf *u,
				    struct io_opaque_msg_ubuf *mub,
				    const struct bio_vec *bv,
				    struct page *page, bool end_of_seg,
				    bool use_maio, bool use_pp)
{
	struct folio *folio = page_folio(page);
	bool stolen;

	if (unlikely(u->nr == ARRAY_SIZE(u->refs)))
		return io_opaque_ubuf_holds(u, folio) ? 0 : -EMSGSIZE;
	stolen = (use_maio || use_pp) && end_of_seg &&
		 io_opaque_msg_try_steal(mub, bv);
	if (use_maio) {
		if (!stolen)
			io_zcrx_maio_page_get(u->pool->maio, page);
		u->maio_mask |= BIT(u->nr);
	} else if (use_pp) {
		if (!stolen)
			page_pool_ref_netmem(page_to_netmem(page));
		u->pp_mask |= BIT(u->nr);
	} else {
		folio_get(folio);
	}
	u->refs[u->nr++].folio = folio;
	return 1;
}

static int io_opaque_ubuf_add_body_extent(struct io_opaque_ubuf *u,
					  struct io_opaque_msg_ubuf *mub,
					  struct io_opaque_extent *extent,
					  bool end_of_extent)
{
	struct page *page = extent->backing->page;
	struct folio *folio = page_folio(page);
	bool use_maio = mub->maio_refs && u->pool && u->pool->maio;
	bool use_pp = IS_ENABLED(CONFIG_PAGE_POOL) && mub->pp_refs && u->pool;
	bool stolen = false;

	if (unlikely(u->nr == ARRAY_SIZE(u->refs)))
		return io_opaque_ubuf_holds(u, folio) ? 0 : -EMSGSIZE;
	if ((use_maio || use_pp) && end_of_extent && mub->can_steal) {
		struct io_opaque_backing *b = extent->backing;
		enum io_opaque_ref want_ref = use_maio ? IO_OPAQUE_REF_MAIO :
							 IO_OPAQUE_REF_PP;

		if (b->ref == want_ref && b->units == 1 && !b->gc_released &&
		    refcount_read(&b->refs) == 1 &&
		    !(atomic64_read(&b->release_state) &
		      IO_OPAQUE_RELEASE_SERIALIZED)) {
			b->units = 0;
			stolen = true;
		}
	}
	if (use_maio) {
		if (!stolen)
			io_zcrx_maio_page_get(u->pool->maio, page);
		u->maio_mask |= BIT(u->nr);
	} else if (use_pp) {
		if (!stolen)
			page_pool_ref_netmem(page_to_netmem(page));
		u->pp_mask |= BIT(u->nr);
	} else {
		folio_get(folio);
	}
	u->refs[u->nr++].folio = folio;
	return 1;
}

static int io_opaque_stream_frame_bytes(struct sk_buff *skb,
					struct io_opaque_ubuf *u,
					struct io_opaque_msg_ubuf *mub,
					unsigned int limit, unsigned int *nrp,
					unsigned int *refsp,
					struct page **held_framep,
					skb_frag_t **lastp,
					const u8 *src, size_t want,
					size_t *donep)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct sock *sk = mub->sk;
	struct page_frag *pfrag = sk_page_frag(sk);
	size_t done = 0;

	while (want) {
		u32 chunk = min_t(size_t, want, PAGE_SIZE);
		struct page *page;
		size_t off;
		bool coalesce;

		if (unlikely(!skb_page_frag_refill(chunk, pfrag, sk->sk_allocation))) {
			mub->alloc_fail = true;
			*donep = done;
			return done ? 0 : -EFAULT;
		}
		page = pfrag->page;
		off = pfrag->offset;
		chunk = min_t(size_t, want, pfrag->size - off);
		coalesce = *lastp && skb_frag_page(*lastp) == page &&
			   skb_frag_off(*lastp) + skb_frag_size(*lastp) == off;
		if (!coalesce) {
			if (*nrp >= limit) {
				*donep = done;
				return -EMSGSIZE;
			}
			if (page != *held_framep) {
				int add = io_opaque_ubuf_add_framing_folio(u, page);

				if (add < 0) {
					*donep = done;
					return add;
				}
				*refsp += add;
				*held_framep = page;
			}
		}
		memcpy_to_folio(page_folio(page), off, src + done, chunk);
		pfrag->offset = off + chunk;
		if (coalesce) {
			skb_frag_size_add(*lastp, chunk);
		} else {
			*lastp = &shinfo->frags[*nrp];
			__skb_fill_page_desc_noacc(shinfo, (*nrp)++, page, off, chunk);
		}
		done += chunk;
		want -= chunk;
	}
	*donep = done;
	return 0;
}

static int io_opaque_stream_body_vec(struct sk_buff *skb,
				     struct io_opaque_ubuf *u,
				     struct io_opaque_msg_ubuf *mub,
				     unsigned int limit, unsigned int *nrp,
				     unsigned int *refsp,
				     struct page **held_bodyp,
				     skb_frag_t **lastp, size_t *leftp,
				     u32 *posp, u32 body_end, size_t *addedp)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct io_opaque_req *op = mub->op;
	struct io_opaque_vec *vec = op->vec;
	struct io_opaque_data *pinned_d = NULL;

	while (*leftp && *posp < body_end) {
		struct io_opaque_data *d;
		struct io_opaque_extent *extent;
		struct page *page;
		size_t off, part;

		if (unlikely(vec->cursor_entry >= vec->nr))
			return -EFAULT;
		d = vec->pin[vec->cursor_entry];
		if (!vec->cursor_extent) {
			const struct io_uring_opaque_send_entry *ent =
				&vec->ent[vec->cursor_entry];
			u32 seg = 0, skip;
			u64 at = 0;

			skip = io_opaque_vec_seek(d, ent->off + vec->cursor_offset,
						  &seg, &at);
			vec->cursor_extent = d->extent_indexed ?
				io_opaque_chain_at(d, seg) : NULL;
			vec->cursor_ext_off = skip;
			vec->cursor_ext_rem = ent->len - vec->cursor_offset;
			if (unlikely(!vec->cursor_extent || !vec->cursor_ext_rem))
				return -EFAULT;
		}
		extent = vec->cursor_extent;
		part = min_t(size_t, extent->length - vec->cursor_ext_off,
			     min_t(size_t, vec->cursor_ext_rem, *leftp));
		page = extent->backing->page;
		VM_WARN_ON_ONCE_PAGE(PageTail(page), page);
		off = extent->offset + vec->cursor_ext_off;
		VM_WARN_ON_ONCE(off + part > page_size(page));

		if (*lastp && skb_frag_page(*lastp) == page &&
		    skb_frag_off(*lastp) + skb_frag_size(*lastp) == off) {
			skb_frag_size_add(*lastp, part);
		} else {
			if (*nrp >= limit)
				return -EMSGSIZE;
			if (mub->pin_data) {
				if (d != pinned_d) {
					int add = io_opaque_ubuf_add_data(u, d, op->store);

					if (add < 0)
						return add;
					pinned_d = d;
				}
			} else if (page != *held_bodyp) {
				int add = io_opaque_ubuf_add_body_extent(u, mub, extent, false);

				if (add < 0)
					return add;
				*refsp += add;
				*held_bodyp = page;
			}
			*lastp = &shinfo->frags[*nrp];
			__skb_fill_page_desc_noacc(shinfo, (*nrp)++, page, off, part);
		}
		*addedp += part;
		*leftp -= part;
		*posp += part;
		vec->cursor_offset += part;
		vec->cursor_ext_off += part;
		vec->cursor_ext_rem -= part;
		if (!vec->cursor_ext_rem) {
			vec->cursor_entry++;
			vec->cursor_offset = 0;
			vec->cursor_extent = NULL;
		} else if (vec->cursor_ext_off == extent->length) {
			vec->cursor_extent = io_opaque_data_next(d, extent);
			vec->cursor_ext_off = 0;
		}
	}
	return 0;
}

static int io_opaque_stream_body_scalar(struct sk_buff *skb,
					struct io_opaque_ubuf *u,
					struct io_opaque_msg_ubuf *mub,
					unsigned int limit, unsigned int *nrp,
					unsigned int *refsp,
					struct page **held_bodyp,
					skb_frag_t **lastp, size_t *leftp,
					u32 *posp, u32 body_end, size_t *addedp)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct io_opaque_req *op = mub->op;

	if (mub->pin_data) {
		int add;

		if (unlikely(!op->cursor_extent || !op->cursor_remaining))
			return -EFAULT;
		if (*nrp >= limit)
			return -EMSGSIZE;
		add = io_opaque_ubuf_add_data(u, op->data, op->store);
		if (add < 0)
			return add;
	}
	while (*leftp && *posp < body_end) {
		struct io_opaque_extent *extent = op->cursor_extent;
		struct page *page;
		size_t off, part;

		if (unlikely(!extent || !op->cursor_remaining))
			return -EFAULT;
		part = min_t(size_t, extent->length - op->cursor_offset,
			     min_t(size_t, op->cursor_remaining, *leftp));
		page = extent->backing->page;
		VM_WARN_ON_ONCE_PAGE(PageTail(page), page);
		off = extent->offset + op->cursor_offset;
		VM_WARN_ON_ONCE(off + part > page_size(page));

		if (*lastp && skb_frag_page(*lastp) == page &&
		    skb_frag_off(*lastp) + skb_frag_size(*lastp) == off) {
			skb_frag_size_add(*lastp, part);
		} else {
			if (*nrp >= limit)
				return -EMSGSIZE;
			if (!mub->pin_data && page != *held_bodyp) {
				bool end = op->cursor_offset + part == extent->length;
				int add = io_opaque_ubuf_add_body_extent(u, mub, extent, end);

				if (add < 0)
					return add;
				*refsp += add;
				*held_bodyp = page;
			}
			*lastp = &shinfo->frags[*nrp];
			__skb_fill_page_desc_noacc(shinfo, (*nrp)++, page, off, part);
		}
		*addedp += part;
		*leftp -= part;
		*posp += part;
		op->cursor_remaining -= part;
		op->cursor_offset += part;
		if (op->cursor_offset == extent->length) {
			op->cursor_offset = 0;
			if (op->cursor_remaining)
				op->cursor_extent = io_opaque_data_next(op->data, extent);
		}
	}
	return 0;
}

static u32 io_opaque_skb_expanded_frags(const struct skb_shared_info *shinfo,
					unsigned int nr)
{
	u32 i, total = 0;

	for (i = 0; i < nr; i++) {
		const skb_frag_t *f = &shinfo->frags[i];
		struct page *p = skb_frag_page(f);

		if (PageCompound(p))
			total++;
		else
			total += DIV_ROUND_UP((skb_frag_off(f) & (PAGE_SIZE - 1)) +
					      skb_frag_size(f), PAGE_SIZE);
	}
	return total;
}

/*
 * Fast-path managed fragment fill for reusable (!SEND_LAST) unframed objects
 * using the embedded data->tx_uarg and pre-coalesced data->tx_frags[].
 */
static int io_opaque_sg_from_iter_data(struct sk_buff *skb,
				       struct iov_iter *from, size_t length)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct msghdr *msg = container_of(from, struct msghdr, msg_iter);
	struct io_opaque_msg_ubuf *mub =
		container_of(msg->msg_ubuf, struct io_opaque_msg_ubuf, uarg);
	struct io_opaque_data *data = mub->data;
	unsigned int limit = READ_ONCE(net_hotdata.sysctl_max_skb_frags);
	unsigned int nr = shinfo->nr_frags;
	size_t left = min(from->count, length), added = 0;
	u32 pos = mub->data_pos;
	u32 used_order0 = 0;
	bool check_order0 = data->tx_order0_pages > 1;
	skb_frag_t *last = NULL;
	u32 seg_start = 0, i;
	int ret = 0;

	if (!nr) {
		shinfo->flags |= SKBFL_MANAGED_FRAG_REFS;
	} else {
		if (unlikely(!skb_zcopy_managed(skb)))
			return -EFAULT;
		last = &shinfo->frags[nr - 1];
		if (unlikely(check_order0))
			used_order0 = io_opaque_skb_expanded_frags(shinfo, nr);
	}

	/* Common single-frag fast path (all 64B-64KiB dense/contiguous objects). */
	if (likely(data->tx_nr_frags == 1)) {
		const struct bio_vec *bv = &data->tx_frags[0];
		u32 off = bv->bv_offset + pos;
		size_t part = min_t(size_t, left, bv->bv_len - pos);
		unsigned long truesize;

		if (last && skb_frag_page(last) == bv->bv_page &&
		    skb_frag_off(last) + skb_frag_size(last) == off) {
			if (unlikely(check_order0)) {
				u32 old_p = DIV_ROUND_UP((skb_frag_off(last) & (PAGE_SIZE - 1)) +
							 skb_frag_size(last), PAGE_SIZE);
				u32 new_p = DIV_ROUND_UP((skb_frag_off(last) & (PAGE_SIZE - 1)) +
							 skb_frag_size(last) + part, PAGE_SIZE);

				if (used_order0 - old_p + new_p > limit)
					return -EMSGSIZE;
			}
			skb_frag_size_add(last, part);
			truesize = part;
		} else {
			if (nr >= limit)
				return -EMSGSIZE;
			if (unlikely(check_order0)) {
				u32 add_p = DIV_ROUND_UP((off & (PAGE_SIZE - 1)) + part, PAGE_SIZE);

				if (used_order0 + add_p > limit)
					return -EMSGSIZE;
			}
			__skb_fill_page_desc_noacc(shinfo, nr++, bv->bv_page, off, part);
			/*
			 * Charge PAGE_ALIGN on the first >=512B frag so
			 * tcp_should_autocork() matches upstream zerocopy,
			 * without 4x truesize inflation on multi-frag 1 KiB skbs.
			 */
			truesize = (nr == 1 && part >= 512) ?
				   PAGE_ALIGN(part) : part;
		}
		shinfo->nr_frags = nr;
		skb->data_len += part;
		skb->len += part;
		skb->truesize += truesize;
		from->iov_offset += part;
		from->count -= part;
		mub->data_pos = pos + part;
		return 0;
	}

	{
		unsigned long truesize = 0;

		for (i = 0; i < data->tx_nr_frags && left; i++) {
			const struct bio_vec *bv = &data->tx_frags[i];
			u32 seg_end = seg_start + bv->bv_len;
			u32 in_seg, off;
			size_t part;

			if (pos >= seg_end) {
				seg_start = seg_end;
				continue;
			}
			in_seg = pos - seg_start;
			part = min_t(size_t, left, bv->bv_len - in_seg);
			off = bv->bv_offset + in_seg;

			if (last && skb_frag_page(last) == bv->bv_page &&
			    skb_frag_off(last) + skb_frag_size(last) == off) {
				if (unlikely(check_order0 && !PageCompound(bv->bv_page))) {
					u32 old_p = DIV_ROUND_UP((skb_frag_off(last) & (PAGE_SIZE - 1)) +
								 skb_frag_size(last), PAGE_SIZE);
					u32 new_p = DIV_ROUND_UP((skb_frag_off(last) & (PAGE_SIZE - 1)) +
								 skb_frag_size(last) + part, PAGE_SIZE);

					if (used_order0 - old_p + new_p > limit) {
						ret = -EMSGSIZE;
						break;
					}
					used_order0 = used_order0 - old_p + new_p;
				}
				skb_frag_size_add(last, part);
				truesize += part;
			} else {
				if (nr >= limit) {
					ret = -EMSGSIZE;
					break;
				}
				if (unlikely(check_order0)) {
					u32 add_p = PageCompound(bv->bv_page) ? 1 :
						    DIV_ROUND_UP((off & (PAGE_SIZE - 1)) + part, PAGE_SIZE);

					if (used_order0 + add_p > limit) {
						ret = -EMSGSIZE;
						break;
					}
					used_order0 += add_p;
				}
				last = &shinfo->frags[nr];
				__skb_fill_page_desc_noacc(shinfo, nr++, bv->bv_page, off, part);
				truesize += (nr == 1 && part >= 512) ?
					    PAGE_ALIGN(part) : part;
			}
			added += part;
			left -= part;
			pos += part;
			seg_start = seg_end;
		}
		shinfo->nr_frags = nr;
		skb->data_len += added;
		skb->len += added;
		skb->truesize += truesize;
		if (unlikely(iov_iter_is_bvec(from))) {
			iov_iter_advance(from, added);
		} else {
			from->iov_offset += added;
			from->count -= added;
		}
		mub->data_pos = pos;
		return ret;
	}
}

static int io_opaque_sg_from_iter_stream(struct sk_buff *skb,
					 struct iov_iter *from, size_t length)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct ubuf_info *uarg = skb_zcopy(skb);
	struct msghdr *msg = container_of(from, struct msghdr, msg_iter);
	struct io_opaque_msg_ubuf *mub;
	struct io_opaque_ubuf *u;
	struct io_opaque_req *op;
	unsigned int limit = READ_ONCE(net_hotdata.sysctl_max_skb_frags);
	unsigned int start_nr = shinfo->nr_frags, nr = start_nr, refs = 0;
	size_t left = min(from->count, length), added = 0;
	struct page *held_frame = NULL, *held_body = NULL;
	skb_frag_t *last = NULL;
	u32 pos, body_end;
	int ret = 0;

	if (WARN_ON_ONCE(!uarg || uarg->type != UBUF_TYPE_IO_OPAQUE ||
			 !msg->msg_ubuf ||
			 msg->msg_ubuf->type != UBUF_TYPE_IO_OPAQUE_MSG))
		return -EFAULT;
	mub = container_of(msg->msg_ubuf, struct io_opaque_msg_ubuf, uarg);
	if (WARN_ON_ONCE(!mub->stream || !mub->op || !mub->sk))
		return -EFAULT;
	if (unlikely(mub->alloc_fail))
		return -EFAULT;
	if (WARN_ON_ONCE(nr && !skb_zcopy_managed(skb)))
		return -EFAULT;

	u = container_of(uarg, struct io_opaque_ubuf, uarg);
	op = mub->op;
	pos = mub->pos;
	body_end = op->prefix_length + op->length;
	if (!nr)
		shinfo->flags |= SKBFL_MANAGED_FRAG_REFS;
	else
		last = &shinfo->frags[nr - 1];

	/* Phase 1: Prefix framing bytes copied into sk_page_frag as managed frags. */
	if (left && pos < op->prefix_length) {
		size_t want = min_t(size_t, left, op->prefix_length - pos);
		size_t done = 0;

		ret = io_opaque_stream_frame_bytes(skb, u, mub, limit, &nr,
						   &refs, &held_frame, &last,
						   (const u8 *)op->framing + pos,
						   want, &done);
		added += done;
		left -= done;
		pos += done;
		if (ret)
			goto out;
	}

	/* Phase 2: Body extents streamed directly without fixed-window chopping. */
	if (left && pos < body_end) {
		if (unlikely(op->send_flags & IORING_OPAQUE_SEND_VECTOR))
			ret = io_opaque_stream_body_vec(skb, u, mub, limit, &nr,
							&refs, &held_body, &last,
							&left, &pos, body_end,
							&added);
		else
			ret = io_opaque_stream_body_scalar(skb, u, mub, limit, &nr,
							   &refs, &held_body, &last,
							   &left, &pos, body_end,
							   &added);
		if (ret)
			goto out;
	}

	/* Phase 3: Suffix framing bytes copied into sk_page_frag as managed frags. */
	if (left && pos >= body_end && pos < op->total_length) {
		size_t soff = pos - body_end;
		size_t want = min_t(size_t, left, op->total_length - pos);
		size_t done = 0;

		ret = io_opaque_stream_frame_bytes(skb, u, mub, limit, &nr,
						   &refs, &held_frame, &last,
						   (const u8 *)op->framing +
						   op->prefix_length + soff,
						   want, &done);
		added += done;
		left -= done;
		pos += done;
	}

out:
	{
		unsigned long truesize = added;

		if (!start_nr && nr) {
			u32 first = skb_frag_size(&shinfo->frags[0]);

			if (first >= 512)
				truesize += PAGE_ALIGN(first) - first;
		}
		shinfo->nr_frags = nr;
		skb->data_len += added;
		skb->len += added;
		skb->truesize += truesize;
	}
	from->iov_offset += added;
	from->count -= added;
	mub->pos = pos;
	if (refs)
		io_opaque_count(IO_OPAQUE_STAT_SEND_FOLIO_REFS, refs);
	if (ret == -EFAULT && added)
		ret = 0;
	return ret;
}

static int __io_opaque_sg_from_iter(struct sk_buff *skb, struct iov_iter *from,
				    size_t length, enum io_opaque_sg_mode mode)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct ubuf_info *uarg = skb_zcopy(skb);
	struct msghdr *msg = container_of(from, struct msghdr, msg_iter);
	struct io_opaque_msg_ubuf *mub = NULL;
	unsigned int limit = READ_ONCE(net_hotdata.sysctl_max_skb_frags);
	unsigned int nr = shinfo->nr_frags, refs = 0;
	const struct bio_vec *bv = from->bvec;
	unsigned long segs = from->nr_segs;
	size_t skip = from->iov_offset;
	size_t left = min(from->count, length), added = 0;
	unsigned long truesize = 0;
	struct page *held = NULL;
	skb_frag_t *last = NULL;
	struct io_opaque_ubuf *u;
	bool use_maio, use_pp;
	int ret = 0;

	if (WARN_ON_ONCE(!uarg || uarg->type != UBUF_TYPE_IO_OPAQUE || !iov_iter_is_bvec(from)))
		return -EFAULT;
	if (msg->msg_ubuf && msg->msg_ubuf->type == UBUF_TYPE_IO_OPAQUE_MSG)
		mub = container_of(msg->msg_ubuf, struct io_opaque_msg_ubuf, uarg);
	if (nr && !skb_zcopy_managed(skb)) {
		ssize_t spliced;

		io_opaque_count(IO_OPAQUE_STAT_SEND_FRAG_FALLBACK, 1);
		spliced = skb_splice_from_iter(skb, from, left);
		if (spliced == -EMSGSIZE)
			return -EMSGSIZE;
		/* TCP takes -EFAULT as the end of the send, and no other error is worth more. */
		return spliced < 0 ? -EFAULT : 0;
	}
	u = container_of(uarg, struct io_opaque_ubuf, uarg);
	use_maio = mode == IO_OPAQUE_SG_MAIO && u->pool && u->pool->maio;
	use_pp = IS_ENABLED(CONFIG_PAGE_POOL) && mode == IO_OPAQUE_SG_PP && u->pool;
	if (!nr) {
		shinfo->flags |= SKBFL_MANAGED_FRAG_REFS;
	} else {
		/* Every fragment of a managed skb is the head of a folio that the ubuf holds. */
		last = &shinfo->frags[nr - 1];
		held = skb_frag_page(last);
	}

	while (left) {
		struct page *page;
		size_t off, part;

		/* The cursor holds as many bytes as its count says, or the count is wrong. */
		if (unlikely(!segs)) {
			ret = -EFAULT;
			break;
		}
		part = min(bv->bv_len - skip, left);
		if (unlikely(!part)) {
			bv++;
			segs--;
			skip = 0;
			continue;
		}
		page = io_opaque_seg_page(bv);
		off = bv->bv_offset + skip;

		if (last && skb_frag_page(last) == page &&
		    skb_frag_off(last) + skb_frag_size(last) == off) {
			skb_frag_size_add(last, part);
			truesize += part;
		} else {
			if (nr >= limit) {
				ret = -EMSGSIZE;
				break;
			}
			if (page != held) {
				int add = io_opaque_ubuf_add_folio(u, mub, bv, page,
								   skip + part == bv->bv_len,
								   use_maio, use_pp);

				if (add < 0) {
					ret = add;
					break;
				}
				refs += add;
				held = page;
			}
			last = &shinfo->frags[nr];
			__skb_fill_page_desc_noacc(shinfo, nr++, page, off, part);
			/*
			 * Charge PAGE_ALIGN on the first >=512B frag so
			 * tcp_should_autocork() matches upstream zerocopy,
			 * without 4x truesize inflation on multi-frag 1 KiB skbs.
			 */
			truesize += (nr == 1 && part >= 512) ?
				    PAGE_ALIGN(part) : part;
		}
		added += part;
		left -= part;
		skip += part;
		if (skip == bv->bv_len) {
			bv++;
			segs--;
			skip = 0;
		}
	}
	shinfo->nr_frags = nr;
	skb->data_len += added;
	skb->len += added;
	skb->truesize += truesize;
	/* What iov_iter_advance(from, added) comes to, without walking the segments again. */
	from->bvec = bv;
	from->nr_segs = segs;
	from->iov_offset = skip;
	from->count -= added;
	if (refs)
		io_opaque_count(IO_OPAQUE_STAT_SEND_FOLIO_REFS, refs);
	return ret;
}

static int io_opaque_sg_from_iter(struct sk_buff *skb, struct iov_iter *from,
				  size_t length)
{
	return __io_opaque_sg_from_iter(skb, from, length, IO_OPAQUE_SG_FOLIO);
}

static int io_opaque_sg_from_iter_maio(struct sk_buff *skb,
				       struct iov_iter *from, size_t length)
{
	return __io_opaque_sg_from_iter(skb, from, length, IO_OPAQUE_SG_MAIO);
}

static int io_opaque_sg_from_iter_pp(struct sk_buff *skb,
				     struct iov_iter *from, size_t length)
{
	return __io_opaque_sg_from_iter(skb, from, length, IO_OPAQUE_SG_PP);
}

/*
 * Whether a body that is spliced goes out as managed fragments: when the
 * send calls tcp_sendmsg_locked() itself, not on a socket that TCP fast open
 * could take (see io_opaque_link_skb), and unless the evaluation
 * parameter turned it off. Anywhere else the body is spliced as before.
 */
static bool io_opaque_sends_managed(const struct sock *sk)
{
	return READ_ONCE(io_opaque_send_managed) && io_opaque_ubuf_cache &&
	       !inet_test_bit(DEFER_CONNECT, sk);
}

static int __init io_opaque_ubuf_init(void)
{
	BUILD_BUG_ON(MAX_SKB_FRAGS > U8_MAX);
	BUILD_BUG_ON(MAX_SKB_FRAGS >= 31);
	BUILD_BUG_ON(sizeof_field(struct io_opaque_ubuf, maio_mask) * BITS_PER_BYTE <
		     MAX_SKB_FRAGS);
	BUILD_BUG_ON(sizeof_field(struct io_opaque_ubuf, pp_mask) * BITS_PER_BYTE <
		     MAX_SKB_FRAGS);
	BUILD_BUG_ON(sizeof_field(struct io_opaque_ubuf, data_mask) * BITS_PER_BYTE <
		     MAX_SKB_FRAGS);
	/* A cache that failed leaves every send spliced. */
	io_opaque_ubuf_cache = KMEM_CACHE(io_opaque_ubuf, 0);
	return 0;
}
device_initcall(io_opaque_ubuf_init);

/*
 * A body of up to send_copy_max bytes is copied by TCP: below that a page
 * reference and a fragment cost more than the copy. The object stays immutable
 * and TCP keeps no reference to it, so nothing else about the send changes.
 * A vector is spliced or copied whole; what the threshold weighs is a
 * fragment, so it is compared with the vector's largest range.
 */
static bool io_opaque_send_splices(const struct io_opaque_req *op)
{
	u32 max = READ_ONCE(io_opaque_send_copy_max);

	if (!max)
		return true;
	if (unlikely(op->send_flags & IORING_OPAQUE_SEND_VECTOR))
		return op->vec->max_len > max;
	return op->length > max;
}

#define IO_OPAQUE_SEND_LOCKED_CALL()	((void)0)
#define IO_OPAQUE_SEND_PART(msg, mub, owned)	((void)(msg), (void)(mub), (void)(owned))
#define IO_OPAQUE_SEND_POISON(p)	((void)(p))

/*
 * Whether a send may call tcp_sendmsg_locked() on @sk where sock_sendmsg()
 * would end up in tcp_sendmsg(): plain TCP, whose sendmsg no ULP (kTLS,
 * espintcp) or socket map has replaced, which they do with a copy of tcp_prot
 * that sk_prot_creator does not follow. A socket with no local port has not
 * connected. TCP's proto has inet_send_prepare() leave it unbound, so this
 * does not change what a send does, and only keeps such a socket on the
 * ordinary path.
 *
 * kTLS and espintcp install their proto under the socket lock, and a socket
 * map under the bottom-half lock alone, so the answer is a hint until the
 * socket is owned and is no more than true then. A swap that comes while
 * tcp_sendmsg_locked() is in progress is what it is for a stock tcp_sendmsg()
 * in flight: that call goes on with the proto it began with, and the next one
 * takes the new, here the next part of the frame, which asks again.
 */
bool io_opaque_send_direct(const struct sock *sk)
{
	const struct proto *prot;
	u16 port;
	prot = READ_ONCE(sk->sk_prot);
	/* Written when the socket binds or connects; a stale zero only spoils a hint. */
	port = data_race(inet_sk(sk)->inet_num);
	return prot->sendmsg == tcp_sendmsg && prot == sk->sk_prot_creator && port;
}

int io_opaque_tcp_send_bvec(struct io_opaque_store *store, struct sock *sk,
			    struct msghdr *msg, bool zero_copy, bool maio_refs,
			    bool pp_refs, const struct bio_vec *steal_base,
			    u32 steal_nr, u32 steal_in, u32 *steal_out)
{
	struct io_opaque_msg_ubuf mub = {};
	int ret;

	if (steal_out)
		*steal_out = 0;
	if (zero_copy && io_opaque_sends_managed(sk)) {
		mub.uarg = (struct ubuf_info) {
			.type = UBUF_TYPE_IO_OPAQUE_MSG,
			.flags = io_opaque_send_ubuf_flags(store),
		};
		mub.pool = READ_ONCE(store->ubuf_pool);
		mub.steal_base = steal_base;
		mub.steal_nr = steal_nr;
		mub.steal_in = steal_in;
		mub.steal_out = 0;
		mub.exhausted = false;
		mub.maio_refs = maio_refs && mub.pool && mub.pool->maio;
		mub.pp_refs = IS_ENABLED(CONFIG_PAGE_POOL) && !mub.maio_refs &&
			      mub.pool && pp_refs;
		msg->msg_flags |= MSG_ZEROCOPY;
		msg->msg_ubuf = &mub.uarg;
		msg->sg_from_iter = mub.maio_refs ? io_opaque_sg_from_iter_maio :
				    mub.pp_refs ? io_opaque_sg_from_iter_pp :
						  io_opaque_sg_from_iter;
		ret = tcp_sendmsg_locked(sk, msg, iov_iter_count(&msg->msg_iter));
		if (steal_out)
			*steal_out = mub.steal_out;
		if (ret == -ENOMEM && mub.exhausted && !mub.steal_out) {
			msg->msg_flags &= ~MSG_ZEROCOPY;
			msg->msg_flags |= MSG_SPLICE_PAGES;
			msg->msg_ubuf = NULL;
			msg->sg_from_iter = NULL;
			ret = tcp_sendmsg_locked(sk, msg, iov_iter_count(&msg->msg_iter));
		}
	} else {
		if (zero_copy)
			msg->msg_flags |= MSG_SPLICE_PAGES;
		ret = tcp_sendmsg_locked(sk, msg, iov_iter_count(&msg->msg_iter));
	}
	if (trace_sock_send_length_enabled())
		trace_sock_send_length(sk, ret, 0);
	return ret;
}

#if IS_ENABLED(CONFIG_PAGE_POOL)
static bool io_opaque_udp_can_pp_recycle(struct io_opaque_store *store,
					 const struct iov_iter *iter,
					 bool maio_refs, bool pp_refs)
{
	const struct bio_vec *bv = iter->bvec;
	size_t skip = iter->iov_offset, rem = iter->count;
	unsigned long seg;

	if (IS_ENABLED(CONFIG_HIGHMEM) || !iov_iter_is_bvec(iter) || !rem)
		return false;
	if (maio_refs) {
		struct io_zcrx_ifq *maio = store->maio;

		if (!maio || !maio->nr_areas || !maio->areas[0]->kmem)
			return false;
		io_zcrx_kmem_mark_rx(maio->areas[0]->kmem);
		if (unlikely(io_zcrx_kmem_has_managed_tx(maio->areas[0]->kmem)))
			return false;
	} else if (!pp_refs) {
		return false;
	}
	for (seg = 0; seg < iter->nr_segs && rem; seg++, skip = 0) {
		size_t boff = bv[seg].bv_offset + skip;
		size_t blen = min(bv[seg].bv_len - skip, rem);
		struct folio *folio;
		netmem_ref netmem;
		size_t pos;

		if (!blen)
			continue;
		folio = page_folio(bv[seg].bv_page);
		pos = ((size_t)folio_page_idx(folio, bv[seg].bv_page) << PAGE_SHIFT) +
		      boff;
		if (unlikely(pos + blen > folio_size(folio)))
			return false;
		netmem = page_to_netmem(&folio->page);
		if (unlikely(!page_pool_page_is_pp(&folio->page) ||
			     !netmem_get_pp(netmem)))
			return false;
		rem -= blen;
	}
	return !rem;
}

static int io_opaque_sg_from_iter_pp_recycle(struct sk_buff *skb,
					     struct iov_iter *from,
					     size_t length)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct msghdr *msg = container_of(from, struct msghdr, msg_iter);
	struct io_opaque_msg_ubuf *mub = NULL;
	unsigned int limit = READ_ONCE(net_hotdata.sysctl_max_skb_frags);
	unsigned int nr = shinfo->nr_frags;
	const struct bio_vec *bv = from->bvec;
	unsigned long segs = from->nr_segs;
	size_t skip = from->iov_offset;
	size_t left = min(from->count, length), copied = 0;
	skb_frag_t *last = nr ? &shinfo->frags[nr - 1] : NULL;
	int ret = 0;

	if (unlikely(!iov_iter_is_bvec(from)))
		return -EIO;
	if (unlikely(nr && !skb->pp_recycle))
		return skb_splice_from_iter(skb, from, length);
	if (msg->msg_ubuf && msg->msg_ubuf->type == UBUF_TYPE_IO_OPAQUE_MSG)
		mub = container_of(msg->msg_ubuf, struct io_opaque_msg_ubuf,
				   uarg);

	while (left) {
		struct folio *folio;
		struct page *page;
		size_t off, part;

		if (unlikely(!segs)) {
			ret = -EFAULT;
			break;
		}
		part = min(bv->bv_len - skip, left);
		if (unlikely(!part)) {
			bv++;
			segs--;
			skip = 0;
			continue;
		}
		folio = page_folio(bv->bv_page);
		page = &folio->page;
		off = ((size_t)folio_page_idx(folio, bv->bv_page) << PAGE_SHIFT) +
		      bv->bv_offset + skip;

		if (last && skb_frag_page(last) == page &&
		    skb_frag_off(last) + skb_frag_size(last) == off) {
			skb_frag_size_add(last, part);
		} else {
			bool stolen = false;

			if (unlikely(nr >= limit)) {
				ret = -EMSGSIZE;
				break;
			}
			if (mub && mub->steal_in &&
			    skip + part == bv->bv_len &&
			    bv >= mub->steal_base &&
			    bv < mub->steal_base + mub->steal_nr) {
				u32 idx = bv - mub->steal_base;

				if ((mub->steal_in & BIT(idx)) &&
				    !(mub->steal_out & BIT(idx))) {
					mub->steal_out |= BIT(idx);
					stolen = true;
				}
			}
			if (!stolen)
				page_pool_ref_netmem(page_to_netmem(page));
			last = &shinfo->frags[nr];
			__skb_fill_page_desc_noacc(shinfo, nr++, page, off,
						   part);
			skb->pp_recycle = 1;
		}
		if (unlikely(skb->ip_summed == CHECKSUM_NONE)) {
			struct page *cp = page + (off >> PAGE_SHIFT);
			size_t coff = off & (PAGE_SIZE - 1);
			size_t crem = part;
			unsigned int csum_off = skb->len + copied;

			while (crem) {
				size_t cpart = min_t(size_t, PAGE_SIZE - coff,
						     crem);
				const char *kaddr = kmap_local_page(cp++);
				__wsum csum = csum_partial(kaddr + coff,
							   cpart, 0);

				kunmap_local(kaddr);
				skb->csum = csum_block_add(skb->csum, csum,
							   csum_off);
				csum_off += cpart;
				crem -= cpart;
				coff = 0;
			}
		}
		copied += part;
		left -= part;
		skip += part;
		if (skip == bv->bv_len) {
			bv++;
			segs--;
			skip = 0;
		}
	}
	shinfo->nr_frags = nr;
	from->bvec = bv;
	from->nr_segs = segs;
	from->iov_offset = skip;
	from->count -= copied;
	skb_len_add(skb, copied);
	return copied ? (int)copied : ret;
}
#endif

int io_opaque_udp_send_bvec(struct io_opaque_store *store, struct sock *sk,
			    struct msghdr *msg, bool zero_copy, bool maio_refs,
			    bool pp_refs, const struct bio_vec *steal_base,
			    u32 steal_nr, u32 steal_in, u32 *steal_out,
			    bool *copied)
{
	struct io_opaque_msg_ubuf mub = {};
	size_t orig_len = iov_iter_count(&msg->msg_iter);
	int ret;

	if (steal_out)
		*steal_out = 0;
#if IS_ENABLED(CONFIG_PAGE_POOL)
	if (zero_copy && orig_len && io_opaque_sends_managed(sk) &&
	    io_opaque_udp_can_pp_recycle(store, &msg->msg_iter,
					 maio_refs, pp_refs)) {
		mub.uarg.type = UBUF_TYPE_IO_OPAQUE_MSG;
		mub.steal_base = steal_base;
		mub.steal_nr = steal_nr;
		mub.steal_in = steal_in;
		mub.steal_out = 0;
		msg->msg_flags |= MSG_SPLICE_PAGES;
		if (!(io_opaque_send_ubuf_flags(store) & SKBFL_SHARED_FRAG))
			msg->msg_flags |= MSG_NO_SHARED_FRAGS;
		msg->msg_ubuf = &mub.uarg;
		msg->sg_from_iter = io_opaque_sg_from_iter_pp_recycle;
		ret = udp_sendmsg_one_named(sk, msg, orig_len, copied);
		if (steal_out)
			*steal_out = mub.steal_out;
		if (trace_sock_send_length_enabled())
			trace_sock_send_length(sk, ret, 0);
		return ret;
	}
#endif
	if (zero_copy && orig_len && io_opaque_sends_managed(sk)) {
		mub.uarg = (struct ubuf_info) {
			.type = UBUF_TYPE_IO_OPAQUE_MSG,
			.flags = io_opaque_send_ubuf_flags(store),
		};
		mub.pool = READ_ONCE(store->ubuf_pool);
		mub.steal_base = steal_base;
		mub.steal_nr = steal_nr;
		mub.steal_in = steal_in;
		mub.steal_out = 0;
		mub.exhausted = false;
		mub.maio_refs = maio_refs && mub.pool && mub.pool->maio;
		mub.pp_refs = IS_ENABLED(CONFIG_PAGE_POOL) && !mub.maio_refs &&
			      mub.pool && pp_refs;
		msg->msg_flags |= MSG_ZEROCOPY;
		msg->msg_ubuf = &mub.uarg;
		msg->sg_from_iter = mub.maio_refs ? io_opaque_sg_from_iter_maio :
				    mub.pp_refs ? io_opaque_sg_from_iter_pp :
						  io_opaque_sg_from_iter;
		ret = udp_sendmsg_one_named(sk, msg, orig_len, copied);
		if (steal_out)
			*steal_out = mub.steal_out;
		if (unlikely(ret == -ENOMEM && mub.exhausted &&
			     !mub.steal_out &&
			     iov_iter_count(&msg->msg_iter) == orig_len)) {
			msg->msg_flags &= ~MSG_ZEROCOPY;
			msg->msg_flags |= MSG_SPLICE_PAGES;
			msg->msg_ubuf = NULL;
			msg->sg_from_iter = NULL;
			ret = udp_sendmsg_one_named(sk, msg, orig_len, copied);
		}
	} else {
		if (zero_copy && orig_len)
			msg->msg_flags |= MSG_SPLICE_PAGES;
		ret = udp_sendmsg_one_named(sk, msg, orig_len, copied);
	}
	if (trace_sock_send_length_enabled())
		trace_sock_send_length(sk, ret, 0);
	return ret;
}

/*
 * Join the queue of the destination for an issue, under the ring lock. Returns 0
 * when the request goes on, as the head (@fresh if it has still to take its
 * references), IOU_ISSUE_SKIP_COMPLETE when it has parked behind another frame
 * and is listed for cancellation, or the errno that ends the issue. Inlined, so
 * that the join stays part of io_opaque_send() in a profile, as it was.
 */
static __always_inline int io_opaque_send_join(struct io_opaque_req *op, struct sock *sk,
					       bool *fresh)
{
	int ret = io_opaque_tx_join(op, sk);

	if (ret < 0)
		return ret;
	if (ret == IO_OPAQUE_TX_WAIT) {
		/* The ring lock keeps the wakeup from running before the request is listed. */
		io_opaque_enroll(op);
		return IOU_ISSUE_SKIP_COMPLETE;
	}
	*fresh = ret == IO_OPAQUE_TX_SETTLE;
	return 0;
}

static u32 io_opaque_send_msg_flags(const struct io_opaque_req *op, unsigned int issue_flags)
{
	u32 flags = MSG_NOSIGNAL | op->msg_flags;

	if (issue_flags & IO_URING_F_NONBLOCK)
		flags |= MSG_DONTWAIT;
	return flags;
}

/*
 * The security hook, for an issue that sends on the socket directly. The
 * first sock_sendmsg() of an issue asks it for the part of the frame it sends,
 * and a refusal ends that call before any byte goes: a send that has taken its
 * references and started, so that LAST is consumed and a frame behind it fails
 * with it, or is told to try again if the hook says EAGAIN. Here it is asked
 * once, for what is left of the frame. The caller keeps the verdict and
 * applies it where the first sock_sendmsg() would have met it, so that the
 * issue ends in the same way. The ordinary path asks for every part, which a
 * policy that depends on the socket and not on the part cannot tell apart.
 *
 * It is asked with the socket not owned, because a hook may take the socket
 * lock itself: AppArmor's finds the address with getname(), which does, and
 * would wait for the owner of the socket for ever.
 *
 * @msg is the message of the issue, as it is before any part is made of it: the
 * flags of the issue, no address, no control data, no bytes. It is the one the
 * parts are sent with, as it is for the first sock_sendmsg() of the other path,
 * so the issue zeroes one message and not two.
 */
static int io_opaque_send_security(struct socket *sock, struct msghdr *msg,
					     const struct io_opaque_req *op)
{
	lockdep_assert_not_held(&sock->sk->sk_lock);
	return security_socket_sendmsg(sock, msg, op->total_length - op->progress);
}

/*
 * One issue of an object send. A request that is not the head of its
 * destination's queue parks. The head sends its frame, prefix, body and
 * suffix, from where it stopped, and the frame leaves the queue once all of it
 * is queued to TCP.
 *
 * On a plain TCP socket (io_opaque_send_direct()) the head asks the security
 * hook, and then does all of the rest under one lock_sock(): it joins the queue
 * if it is an inline issue, takes the references it has not taken yet, applies
 * what the hook said, calls tcp_sendmsg_locked() for each part of the frame,
 * hands the queue on, lets go of the references that are not the last and only
 * then releases the socket, and after it puts the last ones. While the socket
 * is unowned, ACKs and the transmit that autocorking left queued run under its
 * spinlock, for as long as they take, and the sender's next lock_sock() waits
 * for them; the less the sender does in that window, the less often it does.
 * Any other socket takes its references first and goes through sock_sendmsg()
 * for each part, with the ring lock dropped around it.
 *
 * An inline issue that finds a frame ahead of it, or its own place not at the
 * front, has asked the hook and taken the socket for nothing, and parks. The
 * join has set its phase under tx_lock (io_opaque_tx_join()), the request is
 * then listed for cancellation (io_opaque_enroll()), and only then is the
 * socket released. The head may hand the queue on, and queue the wakeup of the
 * request, as soon as tx_lock is dropped. The wakeup is task work, which runs
 * with the ring lock held, and an inline issue holds that throughout, so it
 * cannot run until the request is listed and the issue has returned. That is
 * the rare case, and the hook's verdict is dropped.
 *
 * Under IO_URING_F_UNLOCKED the ring lock is dropped before the socket is
 * taken, and an issue that owned the socket returns without taking it again,
 * as io-wq expects; an inline issue holds it throughout, as it holds it across
 * sock_sendmsg(). A request that waits is listed under the ring lock, before
 * the wakeup of its predecessor can run (io_opaque_enroll()), so an io-wq issue
 * joins the queue before it drops the ring lock, and parks without the hook or
 * the socket.
 */
#ifdef CONFIG_IO_URING_OPAQUE_UDP_KUNIT_TEST
#include "opaque_udp_test.c"
#endif

static u32 io_opaque_data_steal_mask_from(struct io_opaque_data *data,
					  struct io_opaque_extent *start,
					  u32 nr, enum io_opaque_ref want_ref)
{
	struct io_opaque_extent *extent;
	u32 idx = 0, mask = 0;

	if (!start || !nr || nr > 32 || refcount_read(&data->refs) != 1 ||
	    READ_ONCE(data->sent))
		return 0;
	for (extent = start; extent && idx < nr;
	     extent = io_opaque_data_next(data, extent), idx++) {
		struct io_opaque_backing *b = extent->backing;

		if (b->ref == want_ref && b->units == 1 && !b->gc_released &&
		    refcount_read(&b->refs) == 1 &&
		    !(atomic64_read(&b->release_state) &
		      IO_OPAQUE_RELEASE_SERIALIZED))
			mask |= BIT(idx);
	}
	return mask;
}

static void io_opaque_data_apply_steal_from(struct io_opaque_data *data,
					    struct io_opaque_extent *start,
					    u32 nr, u32 stolen)
{
	struct io_opaque_extent *extent;
	u32 idx = 0;

	if (!start || !stolen)
		return;
	for (extent = start; extent && idx < nr && stolen;
	     extent = io_opaque_data_next(data, extent), idx++) {
		if (stolen & BIT(idx)) {
			extent->backing->units = 0;
			stolen &= ~BIT(idx);
		}
	}
}

static int io_opaque_datagram_send(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_req *op = req->async_data;
	struct socket *sock = sock_from_file(req->file);
	struct bio_vec inline_bv[DIV_ROUND_UP(65507, PAGE_SIZE) + 1], *bv = inline_bv;
	void *frame_buf = NULL;
	struct sockaddr_in destination = op->destination;
	struct msghdr msg = {};
	struct io_opaque_msg_ubuf mub = {};
	struct io_opaque_ubuf_pool *ubuf_pool;
	struct io_opaque_extent *extent;
	struct io_opaque_data *data;
	struct io_opaque_slot *slot;
	u64 off, pos = 0;
	u32 nr = 0, done = 0, steal_in = 0, steal_out = 0;
	u32 capacity = ARRAY_SIZE(inline_bv);
	bool last = !!(op->send_flags & IORING_OPAQUE_SEND_LAST);
	bool copied = false, direct_zc = false, maio_refs = false, pp_refs = false;
	bool zero_copy;
	int ret;

	io_ring_submit_lock(req->ctx, issue_flags);
	if (!sock || sock->type != SOCK_DGRAM || sock->sk->sk_family != AF_INET ||
	    sock->sk->sk_protocol != IPPROTO_UDP ||
	    sock->sk->sk_prot != sock->sk->sk_prot_creator) {
		ret = -EOPNOTSUPP;
		goto finish;
	}
	if (READ_ONCE(op->store->dead)) {
		ret = -ESHUTDOWN;
		goto finish;
	}
	if (!op->data) {
		spin_lock(&op->store->tables);
		slot = io_opaque_lookup(op->store, op->handle);
		data = slot ? io_opaque_slot_data(op->store, slot) : NULL;
		if (!data) {
			ret = -ESTALE;
		} else if (data->datagram) {
			ret = (op->offset || op->length != data->length) ?
			      -EINVAL : 0;
		} else if (op->offset > data->length ||
			   op->length > data->length - op->offset) {
			ret = -ERANGE;
		} else {
			ret = 0;
		}
		if (!ret) {
			op->data = data;
			refcount_inc(&data->refs);
		}
		spin_unlock(&op->store->tables);
		if (ret)
			goto finish;
	}
	data = op->data;
	if (unlikely(!data->chain_validated && io_opaque_chain_check(data))) {
		ret = -EIO;
		goto finish;
	}
	if (destination.sin_port) {
		msg.msg_name = &destination;
		msg.msg_namelen = sizeof(destination);
	}
	msg.msg_flags = MSG_NOSIGNAL | op->msg_flags;
	if (issue_flags & IO_URING_F_NONBLOCK)
		msg.msg_flags |= MSG_DONTWAIT;

	ubuf_pool = READ_ONCE(op->store->ubuf_pool);
	if (!last && !op->progress && op->length && ubuf_pool &&
	    data->tx_nr_frags > 0 && io_opaque_sends_managed(sock->sk) &&
	    !((data->tx_inline_uarg.uarg.flags ^
	       io_opaque_send_ubuf_flags(op->store)) & SKBFL_SHARED_FRAG)) {
		unsigned int max_frags =
			READ_ONCE(net_hotdata.sysctl_max_skb_frags);

		iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, data->tx_frags,
			      data->tx_nr_frags, op->offset + op->length);
		if (op->offset)
			iov_iter_advance(&msg.msg_iter, op->offset);
		if (data->tx_nr_frags == 1 ||
		    iov_iter_npages(&msg.msg_iter, max_frags + 1) <= max_frags) {
			mub.uarg = (struct ubuf_info) {
				.type = UBUF_TYPE_IO_OPAQUE_MSG,
				.flags = io_opaque_send_ubuf_flags(op->store),
			};
			mub.data_uarg = io_opaque_data_pick_uarg(data, sock->sk);
			mub.data = data;
			mub.data_pos = op->offset;
			mub.direct_data = true;
			msg.msg_flags |= MSG_ZEROCOPY;
			msg.msg_ubuf = &mub.uarg;
			msg.sg_from_iter = io_opaque_sg_from_iter_data;
			direct_zc = true;
		}
	}

	if (!direct_zc) {
		if (data->nr > capacity) {
			if (!req->ctx->opaque_reqs) {
				ret = -EMSGSIZE;
				goto finish;
			}
			frame_buf = io_opaque_frame_get(req->ctx);
			if (!frame_buf) {
				ret = -ENOMEM;
				goto finish;
			}
			bv = frame_buf;
			capacity = IORING_OPAQUE_FRAME_MAX / sizeof(*bv);
		}
		off = op->offset;
		for (extent = io_opaque_data_first(data);
		     extent && done < op->length;
		     extent = io_opaque_data_next(data, extent)) {
			u32 start, bytes;

			if (off >= pos + extent->length) {
				pos += extent->length;
				continue;
			}
			if (nr == capacity) {
				ret = -EMSGSIZE;
				goto finish;
			}
			start = off - pos;
			bytes = min(op->length - done, extent->length - start);
			bvec_set_page(&bv[nr++], extent->backing->page, bytes,
				      extent->offset + start);
			done += bytes;
			off += bytes;
			pos += extent->length;
		}
		if (done != op->length) {
			ret = -EIO;
			goto finish;
		}
		if (last && !op->consumed) {
			spin_lock(&op->store->tables);
			slot = io_opaque_lookup(op->store, op->handle);
			if (!slot || io_opaque_slot_data(op->store, slot) != data) {
				ret = -ESTALE;
			} else {
				io_opaque_detach(op->store, slot);
				refcount_dec(&data->refs); /* request keeps its pin */
				op->consumed = true;
				ret = 0;
			}
			spin_unlock(&op->store->tables);
			if (ret)
				goto finish;
		}
		iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, bv, nr, op->length);
		if (op->progress)
			iov_iter_advance(&msg.msg_iter, op->progress);
		zero_copy = !!op->length;
		maio_refs = zero_copy && op->store->maio && data->maio_pooled &&
			    ubuf_pool && ubuf_pool->maio;
		pp_refs = zero_copy && IS_ENABLED(CONFIG_PAGE_POOL) &&
			  !op->store->maio && data->pp_pooled && ubuf_pool;
		if (last && !op->offset && !op->progress &&
		    op->length == data->length && (maio_refs || pp_refs)) {
			enum io_opaque_ref ref_kind = maio_refs ?
				IO_OPAQUE_REF_MAIO : IO_OPAQUE_REF_PP;

			steal_in = io_opaque_data_steal_mask_from(data,
								  io_opaque_data_first(data),
								  nr, ref_kind);
		}
	}
	io_ring_submit_unlock(req->ctx, issue_flags);
	ret = op->progress ? 0 : io_opaque_send_security(sock, &msg, op);
	if (!ret) {
		if (direct_zc) {
			ret = udp_sendmsg_one_named(sock->sk, &msg,
						    op->length - op->progress,
						    &copied);
			if (trace_sock_send_length_enabled())
				trace_sock_send_length(sock->sk, ret, 0);
		} else {
			ret = io_opaque_udp_send_bvec(op->store, sock->sk, &msg,
						      zero_copy, maio_refs,
						      pp_refs, bv, nr, steal_in,
						      &steal_out, &copied);
			if (steal_out)
				io_opaque_data_apply_steal_from(data,
								io_opaque_data_first(data),
								nr, steal_out);
		}
		if (unlikely(op->store->maio && data->mapped && !msg.msg_ubuf &&
			     !copied && ret > 0))
			WRITE_ONCE(data->sent, true);
	}
	io_ring_submit_lock(req->ctx, issue_flags);
	if (frame_buf) {
		io_opaque_frame_put(req->ctx, frame_buf);
		frame_buf = NULL;
	}
	if (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK) &&
	    !(req->flags & REQ_F_NOWAIT)) {
		io_ring_submit_unlock(req->ctx, issue_flags);
		return -EAGAIN;
	}
	if (ret > 0) {
		if (copied)
			io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
		op->progress += ret;
		if (op->progress < op->length) {
			if ((issue_flags & IO_URING_F_NONBLOCK) &&
			    !(req->flags & REQ_F_NOWAIT)) {
				io_ring_submit_unlock(req->ctx, issue_flags);
				return -EAGAIN;
			}
			ret = op->progress;
			req_set_fail(req);
		} else {
			ret = op->length;
		}
	} else if (ret == 0 && op->length) {
		WARN_ON_ONCE(1);
		ret = -EIO;
	}
finish:
	if (frame_buf)
		io_opaque_frame_put(req->ctx, frame_buf);
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (ret < 0)
		req_set_fail(req);
	io_req_set_res(req, ret, op->consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

#define IO_OPAQUE_COALESCE_BODY_MAX	PAGE_SIZE
#define IO_OPAQUE_COALESCE_KVECS	10

/*
 * Coalesce a small framed TCP send (prefix + body + suffix) into a single
 * kvec array so tcp_sendmsg_locked() packs all three parts into one skb
 * without per-part locking, MSG_ZEROCOPY ubuf tracking, or extra segments.
 */
static u32 io_opaque_send_build_coalesced(const struct io_opaque_req *op,
					  struct kvec *kvecs)
{
	u32 nr = 0, i, rem, max_body;
	bool framed = op->prefix_length || op->suffix_length;

	if (op->progress || !op->length)
		return 0;
	if (framed) {
		if (op->length > IO_OPAQUE_COALESCE_BODY_MAX)
			return 0;
	} else {
		u32 copy_max = READ_ONCE(io_opaque_send_copy_max);

		if (!copy_max || op->length > copy_max)
			return 0;
	}

	max_body = IO_OPAQUE_COALESCE_KVECS - (op->prefix_length ? 1 : 0) -
		   (op->suffix_length ? 1 : 0);
	if (op->prefix_length) {
		kvecs[nr].iov_base = op->framing;
		kvecs[nr].iov_len = op->prefix_length;
		nr++;
	}
	rem = op->length;
	if (!(op->send_flags & IORING_OPAQUE_SEND_VECTOR) &&
	    !iov_iter_count(&op->iter)) {
		struct io_opaque_extent *extent = op->cursor_extent;
		u32 off = op->cursor_offset;

		if (op->cursor_remaining != op->length)
			return 0;
		for (i = 0; rem && extent; i++) {
			u32 len;

			if (i >= max_body || PageHighMem(extent->backing->page))
				return 0;
			len = min(extent->length - off, rem);
			kvecs[nr].iov_base = page_address(extent->backing->page) +
					     extent->offset + off;
			kvecs[nr].iov_len = len;
			nr++;
			rem -= len;
			off = 0;
			if (rem)
				extent = io_opaque_data_next(op->data, extent);
		}
	} else {
		if (!iov_iter_is_bvec(&op->iter) ||
		    iov_iter_count(&op->iter) != op->length ||
		    op->iter.iov_offset || op->iter.nr_segs > max_body)
			return 0;
		for (i = 0; i < op->iter.nr_segs && rem; i++) {
			const struct bio_vec *bv = &op->iter.bvec[i];
			u32 len = min(bv->bv_len, rem);

			if (PageHighMem(bv->bv_page))
				return 0;
			kvecs[nr].iov_base = page_address(bv->bv_page) + bv->bv_offset;
			kvecs[nr].iov_len = len;
			nr++;
			rem -= len;
		}
	}
	if (rem)
		return 0;
	if (op->suffix_length) {
		kvecs[nr].iov_base = op->framing + op->prefix_length;
		kvecs[nr].iov_len = op->suffix_length;
		nr++;
	}
	return nr;
}

static noinline struct io_opaque_req *
io_opaque_send_promote(struct io_kiocb *req, struct io_opaque_registration *reg,
		       const struct io_opaque_send_inline *cmd)
{
	struct io_opaque_store *store = reg->store;
	struct io_opaque_req *op;

	lockdep_assert_held(&req->ctx->uring_lock);
	op = io_opaque_req_get(req, store);
	if (IS_ERR(op))
		return op;
	refcount_inc(&reg->refs);
	IO_OPAQUE_SEND_POISON_REQ(op);
	op->req = req;
	op->store = store;
	op->registration = reg;
	op->stream = NULL;
	op->data = NULL;
	INIT_LIST_HEAD(&op->wait);
	INIT_LIST_HEAD(&op->cancel);
	op->progress = 0;
	op->op = U16_MAX;
	op->phase = IO_OPAQUE_IDLE;
	op->canceled = false;
	op->consumed = false;
	op->resolved = true;
	op->tx = NULL;
	op->framing = NULL;
	op->frame_charge = 0;
	op->prefix_length = 0;
	op->suffix_length = 0;
	op->total_length = cmd->length;
	op->tx_started = false;
	op->send_flags = cmd->send_flags;
	op->handle = cmd->handle;
	op->offset = cmd->offset;
	op->length = cmd->length;
	op->addr = NULL;
	op->msg_flags = cmd->msg_flags;
	return op;
}

static noinline struct io_opaque_req *
io_opaque_datagram_send_promote(struct io_kiocb *req,
				struct io_opaque_registration *reg,
				const struct io_opaque_send_inline *cmd,
				struct io_opaque_data *data, u32 progress,
				bool consumed)
{
	struct io_opaque_req *op = io_opaque_send_promote(req, reg, cmd);

	if (IS_ERR(op))
		return op;
	op->destination = (struct sockaddr_in) {
		.sin_family = AF_INET,
		.sin_addr.s_addr = cmd->dst_addr,
		.sin_port = cmd->dst_port,
	};
	if (data) {
		op->data = data;
		op->consumed = consumed;
		op->progress = progress;
	}
	return op;
}

static noinline_for_stack int
io_opaque_datagram_send_reuse_inline(struct io_kiocb *req,
				     struct io_opaque_send_inline *cmd,
				     unsigned int issue_flags)
{
	struct socket *sock = sock_from_file(req->file);
	struct sockaddr_in destination = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = cmd->dst_addr,
		.sin_port = cmd->dst_port,
	};
	struct io_opaque_registration *reg;
	struct io_opaque_store *store;
	struct io_opaque_data *data;
	struct io_opaque_msg_ubuf mub;
	struct msghdr msg __uninitialized;
	struct page *copy_page = NULL;
	struct kvec kv;
	u32 copy_max, copy_off = 0;
	bool copied = false, can_copy = false;
	int ret;

	io_ring_submit_lock(req->ctx, issue_flags);
	reg = io_opaque_reg_peek(req->ctx, cmd->store_id);
	if (unlikely(!reg)) {
		ret = -ENXIO;
		goto fail_unlock;
	}
	store = reg->store;
	if (unlikely(!sock || sock->type != SOCK_DGRAM ||
		     sock->sk->sk_family != AF_INET ||
		     sock->sk->sk_protocol != IPPROTO_UDP ||
		     sock->sk->sk_prot != sock->sk->sk_prot_creator)) {
		ret = -EOPNOTSUPP;
		goto fail_unlock;
	}
	if (unlikely(READ_ONCE(store->dead))) {
		ret = -ESHUTDOWN;
		goto fail_unlock;
	}
	if (unlikely((issue_flags & IO_URING_F_UNLOCKED) ||
		     !store->chunk_pool ||
		     refcount_read(&store->users) != 1 ||
		     atomic_read(&store->bg_writers) ||
		     (READ_ONCE(store->policy.flags) &
		      IORING_OPAQUE_POLICY_F_AUTO_COMPACT)))
		goto promote;

	data = io_opaque_lookup_data_unlocked(store, cmd->handle);
	if (unlikely(!data)) {
		ret = -ESTALE;
		goto fail_unlock;
	}
	if (unlikely(data->datagram)) {
		if (cmd->offset || cmd->length != data->length) {
			ret = -EINVAL;
			goto fail_unlock;
		}
	} else if (unlikely(cmd->offset > data->length ||
			    cmd->length > data->length - cmd->offset)) {
		ret = -ERANGE;
		goto fail_unlock;
	}
	if (unlikely(!data->chain_validated && io_opaque_chain_check(data))) {
		ret = -EIO;
		goto fail_unlock;
	}

	msg.msg_name = cmd->dst_port ? &destination : NULL;
	msg.msg_namelen = cmd->dst_port ? sizeof(destination) : 0;
	msg.msg_inq = 0;
	msg.msg_control = NULL;
	msg.msg_control_is_user = false;
	msg.msg_get_inq = false;
	msg.msg_controllen = 0;
	msg.msg_flags = MSG_NOSIGNAL | cmd->msg_flags |
			((issue_flags & IO_URING_F_NONBLOCK) ? MSG_DONTWAIT : 0);
	msg.msg_ubuf = NULL;
	msg.sg_from_iter = NULL;

	if (unlikely(!cmd->length)) {
		iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, NULL, 0, 0);
	} else {
		copy_max = READ_ONCE(io_opaque_send_copy_max);
		if (copy_max && cmd->length <= copy_max) {
			if (data->tx_cache_built) {
				if (data->tx_nr_frags == 1 &&
				    !PageHighMem(data->tx_frags[0].bv_page)) {
					copy_page = data->tx_frags[0].bv_page;
					copy_off = data->tx_frags[0].bv_offset;
				}
			} else if (data->nr == 1) {
				struct io_opaque_extent *ext =
					io_opaque_data_first(data);

				if (ext && !PageHighMem(ext->backing->page)) {
					copy_page = ext->backing->page;
					copy_off = ext->offset;
				}
			}
			can_copy = !!copy_page;
		}
		if (can_copy) {
			kv.iov_base = page_address(copy_page) + copy_off +
				      cmd->offset;
			kv.iov_len = cmd->length;
			iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &kv, 1,
				      cmd->length);
		} else {
			if (unlikely(!data->tx_cache_built))
				io_opaque_data_build_tx_cache(store, data);
			if (unlikely(!data->tx_nr_frags ||
				     !READ_ONCE(store->ubuf_pool) ||
				     !io_opaque_sends_managed(sock->sk) ||
				     ((data->tx_inline_uarg.uarg.flags ^
				       io_opaque_send_ubuf_flags(store)) &
				      SKBFL_SHARED_FRAG)))
				goto promote;
			iov_iter_bvec(&msg.msg_iter, ITER_SOURCE,
				      data->tx_frags, data->tx_nr_frags,
				      cmd->offset + cmd->length);
			if (unlikely(cmd->offset))
				iov_iter_advance(&msg.msg_iter, cmd->offset);
			if (unlikely(data->tx_nr_frags > 1)) {
				unsigned int max_frags =
					READ_ONCE(net_hotdata.sysctl_max_skb_frags);

				if (iov_iter_npages(&msg.msg_iter,
						    max_frags + 1) > max_frags)
					goto promote;
			}
			mub.uarg = (struct ubuf_info) {
				.type = UBUF_TYPE_IO_OPAQUE_MSG,
				.flags = io_opaque_send_ubuf_flags(store),
			};
			mub.pool = NULL;
			mub.data_uarg = io_opaque_data_pick_uarg(data, sock->sk);
			mub.data = data;
			mub.data_pos = cmd->offset;
			mub.direct_data = true;
			mub.exhausted = false;
			mub.alloc_fail = false;
			mub.stream = false;
			mub.pin_data = false;
			mub.maio_refs = false;
			mub.pp_refs = false;
			mub.can_steal = false;
			msg.msg_flags |= MSG_ZEROCOPY;
			msg.msg_ubuf = &mub.uarg;
			msg.sg_from_iter = io_opaque_sg_from_iter_data;
		}
	}

	ret = security_socket_sendmsg(sock, &msg, cmd->length);
	if (likely(!ret)) {
		ret = udp_sendmsg_one_named(sock->sk, &msg, cmd->length, &copied);
		if (unlikely(store->maio && data->mapped && !msg.msg_ubuf &&
			     !copied && ret > 0))
			WRITE_ONCE(data->sent, true);
		if (trace_sock_send_length_enabled())
			trace_sock_send_length(sock->sk, ret, 0);
	}

	if (likely(ret == cmd->length)) {
		if (copied)
			io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
		io_req_set_res(req, ret, 0);
		return IOU_COMPLETE;
	}
	if (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK) &&
	    !(req->flags & REQ_F_NOWAIT))
		return -EAGAIN;
	if (ret > 0) {
		if (copied)
			io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
		if ((issue_flags & IO_URING_F_NONBLOCK) &&
		    !(req->flags & REQ_F_NOWAIT)) {
			struct io_opaque_req *op;

			refcount_inc(&data->refs);
			op = io_opaque_datagram_send_promote(req, reg, cmd,
							     data, ret, false);
			if (!IS_ERR(op))
				return -EAGAIN;
			io_opaque_data_put(store, data);
		}
		req_set_fail(req);
		io_req_set_res(req, ret, 0);
		return IOU_COMPLETE;
	}
	if (ret == 0 && cmd->length) {
		WARN_ON_ONCE(1);
		ret = -EIO;
	}
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	req_set_fail(req);
	io_req_set_res(req, ret, 0);
	return IOU_COMPLETE;

promote:
	{
		struct io_opaque_req *op;

		op = io_opaque_datagram_send_promote(req, reg, cmd, NULL, 0,
						     false);
		if (IS_ERR(op)) {
			ret = PTR_ERR(op);
			goto fail_unlock;
		}
		io_ring_submit_unlock(req->ctx, issue_flags);
		return io_opaque_datagram_send(req, issue_flags);
	}
fail_unlock:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	req_set_fail(req);
	io_req_set_res(req, ret, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

static noinline_for_stack int
io_opaque_datagram_send_inline(struct io_kiocb *req,
			       struct io_opaque_send_inline *cmd,
			       unsigned int issue_flags)
{
	struct socket *sock = sock_from_file(req->file);
	struct bio_vec inline_bv[DIV_ROUND_UP(65507, PAGE_SIZE) + 1];
	struct sockaddr_in destination = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = cmd->dst_addr,
		.sin_port = cmd->dst_port,
	};
	struct io_opaque_registration *reg;
	struct io_opaque_store *store;
	struct io_opaque_slot *slot;
	struct io_opaque_data *data;
	struct io_opaque_extent *extent;
	struct io_opaque_ubuf_pool *ubuf_pool;
	struct msghdr msg;
	struct kvec kv;
	u64 off, pos = 0;
	u32 copy_max, nr = 0, done = 0, steal_in = 0, steal_out = 0;
	bool copied = false, can_copy = false, maio_refs = false, pp_refs = false;
	bool zero_copy = false;
	int ret;

	if (!(cmd->send_flags & IORING_OPAQUE_SEND_LAST))
		return io_opaque_datagram_send_reuse_inline(req, cmd, issue_flags);

	io_ring_submit_lock(req->ctx, issue_flags);
	reg = io_opaque_reg_peek(req->ctx, cmd->store_id);
	if (unlikely(!reg)) {
		ret = -ENXIO;
		goto fail_unlock;
	}
	store = reg->store;
	if (unlikely(!sock || sock->type != SOCK_DGRAM ||
		     sock->sk->sk_family != AF_INET ||
		     sock->sk->sk_protocol != IPPROTO_UDP ||
		     sock->sk->sk_prot != sock->sk->sk_prot_creator)) {
		ret = -EOPNOTSUPP;
		goto fail_unlock;
	}
	if (unlikely(READ_ONCE(store->dead))) {
		ret = -ESHUTDOWN;
		goto fail_unlock;
	}
	if (unlikely((issue_flags & IO_URING_F_UNLOCKED) ||
		     !store->slot_cache || !store->chunk_pool ||
		     atomic_read(&store->ever_shared) ||
		     refcount_read(&store->users) != 1 ||
		     atomic_read(&store->bg_writers) ||
		     (READ_ONCE(store->policy.flags) &
		      IORING_OPAQUE_POLICY_F_AUTO_COMPACT)))
		goto promote;

	slot = io_opaque_slot_at(store, io_opaque_index(cmd->handle));
	if (unlikely(!slot ||
		     READ_ONCE(slot->generation) != cmd->handle >> IO_OPAQUE_INDEX_BITS)) {
		ret = -ESTALE;
		goto fail_unlock;
	}
	data = READ_ONCE(slot->data);
	if (unlikely(!data)) {
		ret = -ESTALE;
		goto fail_unlock;
	}
	if (unlikely(data->datagram)) {
		if (cmd->offset || cmd->length != data->length) {
			ret = -EINVAL;
			goto fail_unlock;
		}
	} else if (unlikely(cmd->offset > data->length ||
			    cmd->length > data->length - cmd->offset)) {
		ret = -ERANGE;
		goto fail_unlock;
	}
	if (unlikely(!data->chain_validated && io_opaque_chain_check(data))) {
		ret = -EIO;
		goto fail_unlock;
	}
	if (unlikely(slot->compacting || !list_empty(&slot->candidate) ||
		     slot->generation == IO_OPAQUE_GENERATION_MAX ||
		     data->nr > ARRAY_SIZE(inline_bv)))
		goto promote;

	memset(&msg, 0, sizeof(msg));
	if (cmd->dst_port) {
		msg.msg_name = &destination;
		msg.msg_namelen = sizeof(destination);
	}
	msg.msg_flags = MSG_NOSIGNAL | cmd->msg_flags;
	if (issue_flags & IO_URING_F_NONBLOCK)
		msg.msg_flags |= MSG_DONTWAIT;

	copy_max = READ_ONCE(io_opaque_send_copy_max);
	if (copy_max && cmd->length && cmd->length <= copy_max && data->nr == 1) {
		extent = io_opaque_data_first(data);
		if (extent && !PageHighMem(extent->backing->page)) {
			kv.iov_base = page_address(extent->backing->page) +
				      extent->offset + cmd->offset;
			kv.iov_len = cmd->length;
			iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &kv, 1, cmd->length);
			can_copy = true;
		}
	}
	if (!can_copy) {
		off = cmd->offset;
		for (extent = io_opaque_data_first(data);
		     extent && done < cmd->length;
		     extent = io_opaque_data_next(data, extent)) {
			u32 start, bytes;

			if (off >= pos + extent->length) {
				pos += extent->length;
				continue;
			}
			if (unlikely(nr == ARRAY_SIZE(inline_bv)))
				goto promote;
			start = off - pos;
			bytes = min(cmd->length - done, extent->length - start);
			bvec_set_page(&inline_bv[nr++], extent->backing->page,
				      bytes, extent->offset + start);
			done += bytes;
			off += bytes;
			pos += extent->length;
		}
		if (unlikely(done != cmd->length)) {
			ret = -EIO;
			goto fail_unlock;
		}
		ubuf_pool = READ_ONCE(store->ubuf_pool);
		zero_copy = !!cmd->length;
		maio_refs = zero_copy && store->maio && data->maio_pooled &&
			    ubuf_pool && ubuf_pool->maio;
		pp_refs = zero_copy && IS_ENABLED(CONFIG_PAGE_POOL) &&
			  !store->maio && data->pp_pooled && ubuf_pool;
		if (!cmd->offset && cmd->length == data->length &&
		    (maio_refs || pp_refs)) {
			enum io_opaque_ref ref_kind = maio_refs ?
				IO_OPAQUE_REF_MAIO : IO_OPAQUE_REF_PP;

			steal_in = io_opaque_data_steal_mask_from(data,
								  io_opaque_data_first(data),
								  nr, ref_kind);
		}
		iov_iter_bvec(&msg.msg_iter, ITER_SOURCE, inline_bv, nr, cmd->length);
	}

	/* Transfer handle's reference directly to local @data (lockless). */
	WRITE_ONCE(slot->data, NULL);
	io_opaque_slot_cache_put(store, slot->index, true);

	ret = security_socket_sendmsg(sock, &msg, cmd->length);
	if (likely(!ret)) {
		if (can_copy) {
			ret = udp_sendmsg_one_named(sock->sk, &msg, cmd->length,
						    &copied);
			if (trace_sock_send_length_enabled())
				trace_sock_send_length(sock->sk, ret, 0);
		} else {
			ret = io_opaque_udp_send_bvec(store, sock->sk, &msg,
						      zero_copy, maio_refs,
						      pp_refs, inline_bv, nr,
						      steal_in, &steal_out,
						      &copied);
			if (steal_out)
				io_opaque_data_apply_steal_from(data,
								io_opaque_data_first(data),
								nr, steal_out);
			if (unlikely(store->maio && data->mapped &&
				     !msg.msg_ubuf && !copied && ret > 0))
				WRITE_ONCE(data->sent, true);
		}
	}

	if (likely(ret == cmd->length)) {
		if (copied)
			io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
		io_opaque_data_put(store, data);
		io_req_set_res(req, ret, IORING_CQE_F_OPAQUE_CONSUMED);
		return IOU_COMPLETE;
	}
	if (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK) &&
	    !(req->flags & REQ_F_NOWAIT)) {
		struct io_opaque_req *op;

		op = io_opaque_datagram_send_promote(req, reg, cmd, data, 0,
						     true);
		if (IS_ERR(op)) {
			io_opaque_data_put(store, data);
			ret = PTR_ERR(op);
			goto fail_consumed;
		}
		return -EAGAIN;
	}
	if (ret > 0) {
		if (copied)
			io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
		if ((issue_flags & IO_URING_F_NONBLOCK) &&
		    !(req->flags & REQ_F_NOWAIT)) {
			struct io_opaque_req *op;

			op = io_opaque_datagram_send_promote(req, reg, cmd,
							     data, ret, true);
			if (!IS_ERR(op))
				return -EAGAIN;
		}
		io_opaque_data_put(store, data);
		req_set_fail(req);
		io_req_set_res(req, ret, IORING_CQE_F_OPAQUE_CONSUMED);
		return IOU_COMPLETE;
	}
	if (ret == 0 && cmd->length) {
		WARN_ON_ONCE(1);
		ret = -EIO;
	}
	io_opaque_data_put(store, data);
fail_consumed:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (ret < 0)
		req_set_fail(req);
	io_req_set_res(req, ret, IORING_CQE_F_OPAQUE_CONSUMED);
	return IOU_COMPLETE;

promote:
	{
		struct io_opaque_req *op;

		op = io_opaque_datagram_send_promote(req, reg, cmd, NULL, 0,
						     false);
		if (IS_ERR(op)) {
			ret = PTR_ERR(op);
			goto fail_unlock;
		}
		io_ring_submit_unlock(req->ctx, issue_flags);
		return io_opaque_datagram_send(req, issue_flags);
	}
fail_unlock:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	req_set_fail(req);
	io_req_set_res(req, ret, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

static int io_opaque_send_inline_issue(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_send_inline *cmd = io_kiocb_to_cmd(req, struct io_opaque_send_inline);
	struct socket *sock = sock_from_file(req->file);
	struct io_opaque_registration *reg;
	struct io_opaque_store *store;
	struct io_opaque_data *data;
	struct io_opaque_req *op;
	struct msghdr msg __uninitialized;
	struct page *copy_page = NULL;
	struct sock *sk;
	u32 copy_max, copy_off = 0, cqe_flags;
	bool last, can_copy = false, can_direct_zc = false;
	int ret, sec;

	if (unlikely(cmd->rx_store)) {
		if (unlikely(issue_flags & (IO_URING_F_IOWQ | IO_URING_F_UNLOCKED)))
			return -EOPNOTSUPP;
		store = io_opaque_rx_store_peek(req->ctx, cmd->store_id);
		if (unlikely(!store || !store->rx)) {
			req_set_fail(req);
			io_req_set_res(req, -ENXIO, 0);
			return IOU_COMPLETE;
		}
		return io_opaque_rx_send_inline_issue(req, store, cmd, issue_flags);
	}
	if (unlikely(cmd->send_flags & IORING_OPAQUE_SEND_DATAGRAM))
		return io_opaque_datagram_send_inline(req, cmd, issue_flags);

	io_ring_submit_lock(req->ctx, issue_flags);
	reg = io_opaque_reg_peek(req->ctx, cmd->store_id);
	if (unlikely(!reg)) {
		ret = -ENXIO;
		goto fail_unlock;
	}
	store = reg->store;
	if (unlikely(READ_ONCE(store->dead))) {
		ret = -ESHUTDOWN;
		goto fail_unlock;
	}
	if (unlikely(!sock || sock->type != SOCK_STREAM ||
		     sock->sk->sk_protocol != IPPROTO_TCP)) {
		ret = -EOPNOTSUPP;
		goto fail_unlock;
	}
	sk = sock->sk;
	last = !!(cmd->send_flags & IORING_OPAQUE_SEND_LAST);
	cqe_flags = last ? IORING_CQE_F_OPAQUE_CONSUMED : 0;

	if (unlikely((issue_flags & IO_URING_F_UNLOCKED) ||
		     !store->chunk_pool ||
		     refcount_read(&store->users) != 1 ||
		     atomic_read(&store->tx_active) ||
		     atomic_read(&store->bg_writers) ||
		     !list_empty(&store->copies) ||
		     (READ_ONCE(store->policy.flags) &
		      IORING_OPAQUE_POLICY_F_AUTO_COMPACT) ||
		     !io_opaque_send_direct(sk)))
		goto promote;

	copy_max = READ_ONCE(io_opaque_send_copy_max);
	if (last && (!copy_max || cmd->length > copy_max))
		goto promote;

	data = io_opaque_lookup_data_unlocked(store, cmd->handle);
	if (unlikely(!data)) {
		ret = -ESTALE;
		goto fail_unlock;
	}
	ret = io_opaque_send_range(data, cmd->offset, cmd->length);
	if (unlikely(ret))
		goto fail_unlock;
	if (unlikely(!data->chain_validated && io_opaque_chain_check(data))) {
		ret = -EIO;
		goto fail_unlock;
	}
	if (copy_max && cmd->length <= copy_max) {
		if (data->tx_cache_built) {
			if (data->tx_nr_frags == 1 &&
			    !PageHighMem(data->tx_frags[0].bv_page)) {
				copy_page = data->tx_frags[0].bv_page;
				copy_off = data->tx_frags[0].bv_offset;
			}
		} else if (data->extent_indexed && data->nr == 1) {
			struct io_opaque_extent *ext = io_opaque_data_first(data);

			if (ext && !PageHighMem(ext->backing->page)) {
				copy_page = ext->backing->page;
				copy_off = ext->offset;
			}
		} else if (!data->extent_indexed && data->nr == 1 &&
			   !PageHighMem(data->bvec[0].bv_page)) {
			copy_page = data->bvec[0].bv_page;
			copy_off = data->bvec[0].bv_offset;
		}
		can_copy = !!copy_page;
	}
	if (!can_copy && !last) {
		if (unlikely(!data->tx_cache_built))
			io_opaque_data_build_tx_cache(store, data);
		can_direct_zc = data->tx_nr_frags > 0 &&
				READ_ONCE(store->ubuf_pool) &&
				io_opaque_sends_managed(sk) &&
				!((data->tx_inline_uarg.uarg.flags ^
				   io_opaque_send_ubuf_flags(store)) &
				  SKBFL_SHARED_FRAG);
	}
	if (unlikely(!can_copy && !can_direct_zc))
		goto promote;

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
	sec = security_socket_sendmsg(sock, &msg, cmd->length);
	if (unlikely(sec)) {
		if (last)
			goto promote;
		ret = sec;
		goto fail_unlock;
	}
	sock_rps_record_flow(sk);
	lock_sock(sk);
	if (unlikely(!io_opaque_send_direct(sk) ||
		     (!can_copy && (!(sk->sk_route_caps & NETIF_F_SG) ||
				    tcp_sk(sk)->repair)))) {
		release_sock(sk);
		goto promote;
	}
	if (can_copy) {
		struct kvec kv;

		kv.iov_base = page_address(copy_page) + copy_off + cmd->offset;
		kv.iov_len = cmd->length;
		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &kv, 1, cmd->length);
		ret = tcp_sendmsg_locked(sk, &msg, cmd->length);
		if (ret > 0)
			io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
	} else {
		struct io_opaque_msg_ubuf mub __uninitialized;

		mub.uarg = (struct ubuf_info) {
			.type = UBUF_TYPE_IO_OPAQUE_MSG,
			.flags = io_opaque_send_ubuf_flags(store),
		};
		mub.pool = NULL;
		mub.data_uarg = io_opaque_data_pick_uarg(data, sk);
		mub.data = data;
		mub.data_pos = cmd->offset;
		mub.direct_data = true;
		mub.exhausted = false;
		mub.alloc_fail = false;
		mub.stream = false;
		mub.pin_data = false;
		mub.maio_refs = false;
		mub.pp_refs = false;
		mub.can_steal = false;
		iov_iter_ubuf(&msg.msg_iter, ITER_SOURCE, NULL, cmd->length);
		msg.msg_flags |= MSG_ZEROCOPY;
		msg.msg_ubuf = &mub.uarg;
		msg.sg_from_iter = io_opaque_sg_from_iter_data;
		ret = tcp_sendmsg_locked(sk, &msg, cmd->length);
	}
	if (trace_sock_send_length_enabled())
		trace_sock_send_length(sk, ret, 0);
	if (likely(ret == cmd->length)) {
		release_sock(sk);
		if (last)
			io_opaque_free_handle(store, cmd->handle);
		io_req_set_res(req, ret, cqe_flags);
		return IOU_COMPLETE;
	}
	if (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK) &&
	    !(req->flags & REQ_F_NOWAIT)) {
		release_sock(sk);
		if (!last)
			return -EAGAIN;
		goto promote;
	}
	if (ret > 0 && ret < cmd->length) {
		op = io_opaque_send_promote(req, reg, cmd);
		if (IS_ERR(op)) {
			release_sock(sk);
			if (last)
				io_opaque_free_handle(store, cmd->handle);
			req_set_fail(req);
			io_req_set_res(req, ret, cqe_flags);
			return IOU_COMPLETE;
		}
		if (last) {
			struct io_opaque_slot *slot;

			spin_lock(&store->tables);
			slot = io_opaque_lookup_inline(store, cmd->handle);
			op->data = io_opaque_detach(store, slot);
			spin_unlock(&store->tables);
			op->consumed = true;
		} else {
			refcount_inc(&data->refs);
			op->data = data;
		}
		op->progress = ret;
		op->tx_started = true;
		io_opaque_send_cursor(op);
		io_opaque_cursor_advance(op, ret);
		if (!(req->flags & REQ_F_NOWAIT)) {
			int jret = io_opaque_tx_join(op, sk);

			if (jret >= 0) {
				release_sock(sk);
				return -EAGAIN;
			}
		}
		req_set_fail(req);
		io_req_set_res(req, ret, cqe_flags);
		release_sock(sk);
		io_opaque_send_unpin(op);
		return IOU_COMPLETE;
	}
	release_sock(sk);
	if (last)
		io_opaque_free_handle(store, cmd->handle);
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	req_set_fail(req);
	io_req_set_res(req, ret, cqe_flags);
	return IOU_COMPLETE;

promote:
	/* Fallback to full io_opaque_req path (io-wq, multi-user, tx_active, etc.). */
	op = io_opaque_send_promote(req, reg, cmd);
	if (IS_ERR(op)) {
		ret = PTR_ERR(op);
		goto fail_unlock;
	}
	io_ring_submit_unlock(req->ctx, issue_flags);
	return io_opaque_send(req, issue_flags);

fail_unlock:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	req_set_fail(req);
	io_req_set_res(req, ret, 0);
	io_ring_submit_unlock(req->ctx, issue_flags);
	return IOU_COMPLETE;
}

int io_opaque_send(struct io_kiocb *req, unsigned int issue_flags)
{
	struct io_opaque_req *op;
	struct socket *sock;
	/*
	 * Neither is zeroed on entry, as CONFIG_INIT_STACK_ALL_ZERO would: the message
	 * is zeroed once below, and the msg_ubuf is set when a body is managed.
	 */
	struct io_opaque_msg_ubuf mub __uninitialized;
	struct msghdr msg __uninitialized;
	struct kvec kvecs[IO_OPAQUE_COALESCE_KVECS] __uninitialized;
	struct sock *sk = NULL;
	u32 body_end;
	bool body = false, splice = false, fresh = false, left, owned = false;
	bool joined = false, coalesced = false, stream = false, no_stream = false;
	int ret, sec = 0;

	if (likely(!(req->flags & REQ_F_ASYNC_DATA)))
		return io_opaque_send_inline_issue(req, issue_flags);

	op = req->async_data;
	sock = sock_from_file(req->file);
	if (op->store->rx)
		return io_opaque_rx_send(req, issue_flags);
	if (op->send_flags & IORING_OPAQUE_SEND_DATAGRAM)
		return io_opaque_datagram_send(req, issue_flags);

	IO_OPAQUE_SEND_POISON(&mub);
	IO_OPAQUE_SEND_POISON(&msg);
	io_ring_submit_lock(req->ctx, issue_flags);
	if (!sock || sock->type != SOCK_STREAM || sock->sk->sk_protocol != IPPROTO_TCP) {
		ret = -EOPNOTSUPP;
		goto finish;
	}
	if (READ_ONCE(op->store->dead)) {
		ret = -ESHUTDOWN;
		goto finish;
	}
	if (!op->resolved) {
		ret = io_opaque_frame_import(op);
		if (ret)
			goto finish;
	}
	sk = sock->sk;
	if (likely(!(issue_flags & IO_URING_F_UNLOCKED) && !op->progress &&
		   op->resolved && op->length && !op->prefix_length &&
		   !op->suffix_length &&
		   !(op->send_flags & (IORING_OPAQUE_SEND_LAST | IORING_OPAQUE_SEND_VECTOR)) &&
		   op->store->chunk_pool &&
		   refcount_read(&op->store->users) == 1 &&
		   !atomic_read(&op->store->tx_active) &&
		   !atomic_read(&op->store->bg_writers) &&
		   list_empty(&op->store->copies) &&
		   !(READ_ONCE(op->store->policy.flags) & IORING_OPAQUE_POLICY_F_AUTO_COMPACT) &&
		   io_opaque_send_direct(sk))) {
		struct io_opaque_store *store = op->store;
		struct io_opaque_data *data = io_opaque_lookup_data_unlocked(store, op->handle);
		u32 copy_max = READ_ONCE(io_opaque_send_copy_max);
		bool can_copy, can_direct_zc;

		if (unlikely(!data)) {
			ret = -ESTALE;
			goto finish;
		}
		ret = io_opaque_send_range(data, op->offset, op->length);
		if (unlikely(ret))
			goto finish;
		if (unlikely(!data->chain_validated && io_opaque_chain_check(data))) {
			ret = -EIO;
			goto finish;
		}
		if (unlikely(!data->tx_cache_built))
			io_opaque_data_build_tx_cache(store, data);
		can_copy = copy_max && op->length <= copy_max &&
			   data->tx_nr_frags == 1 &&
			   !PageHighMem(data->tx_frags[0].bv_page);
		can_direct_zc = !can_copy && data->tx_nr_frags > 0 &&
				READ_ONCE(store->ubuf_pool) &&
				io_opaque_sends_managed(sk) &&
				!((data->tx_inline_uarg.uarg.flags ^
				   io_opaque_send_ubuf_flags(store)) &
				  SKBFL_SHARED_FRAG);
		if (likely(can_copy || can_direct_zc)) {
			memset(&msg, 0, sizeof(msg));
			msg.msg_flags = io_opaque_send_msg_flags(op, issue_flags);
			sec = io_opaque_send_security(sock, &msg, op);
			if (unlikely(sec)) {
				ret = sec;
				goto finish;
			}
			sock_rps_record_flow(sk);
			lock_sock(sk);
			if (likely(io_opaque_send_direct(sk) &&
				   (can_copy || ((sk->sk_route_caps & NETIF_F_SG) &&
						 !tcp_sk(sk)->repair)))) {
				if (can_copy) {
					const struct bio_vec *bv = &data->tx_frags[0];

					kvecs[0].iov_base = page_address(bv->bv_page) +
							    bv->bv_offset + op->offset;
					kvecs[0].iov_len = op->length;
					iov_iter_kvec(&msg.msg_iter, ITER_SOURCE,
						      &kvecs[0], 1, op->length);
					ret = tcp_sendmsg_locked(sk, &msg, op->length);
					if (ret > 0)
						io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
				} else {
					mub.uarg = (struct ubuf_info) {
						.type = UBUF_TYPE_IO_OPAQUE_MSG,
						.flags = io_opaque_send_ubuf_flags(store),
					};
					mub.pool = NULL;
					mub.data_uarg = io_opaque_data_pick_uarg(data, sk);
					mub.data = data;
					mub.data_pos = op->offset;
					mub.direct_data = true;
					mub.exhausted = false;
					mub.alloc_fail = false;
					mub.stream = false;
					mub.pin_data = false;
					mub.maio_refs = false;
					mub.pp_refs = false;
					mub.can_steal = false;
					iov_iter_ubuf(&msg.msg_iter, ITER_SOURCE, NULL,
						      op->length);
					msg.msg_flags |= MSG_ZEROCOPY;
					msg.msg_ubuf = &mub.uarg;
					msg.sg_from_iter = io_opaque_sg_from_iter_data;
					ret = tcp_sendmsg_locked(sk, &msg, op->length);
				}
				if (trace_sock_send_length_enabled())
					trace_sock_send_length(sk, ret, 0);
				if (likely(ret == op->length)) {
					io_req_set_res(req, ret, 0);
					release_sock(sk);
					return IOU_COMPLETE;
				}
				if (ret == -EAGAIN &&
				    (issue_flags & IO_URING_F_NONBLOCK) &&
				    !(req->flags & REQ_F_NOWAIT)) {
					release_sock(sk);
					return -EAGAIN;
				}
				if (ret > 0 && ret < op->length) {
					refcount_inc(&data->refs);
					op->data = data;
					op->progress = ret;
					op->tx_started = true;
					io_opaque_send_cursor(op);
					io_opaque_cursor_advance(op, ret);
					if (!(req->flags & REQ_F_NOWAIT)) {
						int jret = io_opaque_tx_join(op, sk);

						if (jret >= 0) {
							release_sock(sk);
							return -EAGAIN;
						}
					}
					req_set_fail(req);
					io_req_set_res(req, ret, 0);
					release_sock(sk);
					io_opaque_send_unpin(op);
					return IOU_COMPLETE;
				}
				if (ret == -ERESTARTSYS)
					ret = -EINTR;
				req_set_fail(req);
				io_req_set_res(req, ret, 0);
				release_sock(sk);
				return IOU_COMPLETE;
			}
			release_sock(sk);
		}
	}
	/*
	 * An issue that holds the ring lock throughout joins the queue once it owns the
	 * socket, below. io-wq drops the ring lock for the socket, and a request that
	 * waits is listed under the ring lock, before its wakeup can run: it joins
	 * here, as it always did, and never waits with the socket owned.
	 */
	if (unlikely(issue_flags & IO_URING_F_UNLOCKED)) {
		ret = io_opaque_send_join(op, sk, &fresh);
		if (ret)
			goto out;
		joined = true;
	}

	/*
	 * The one message of the issue, zeroed once: TCP and the security hooks read
	 * the address and the control data, which are none. Each part sets the fields
	 * it uses, and no other.
	 */
	memset(&msg, 0, sizeof(msg));
	msg.msg_flags = io_opaque_send_msg_flags(op, issue_flags);
	if (io_opaque_send_direct(sk)) {
		/*
		 * The hint says plain TCP; the socket decides once it is owned.
		 * The security hook is asked now, with it not owned, and what it
		 * says is applied below, after the references are taken.
		 */
		io_ring_submit_unlock(req->ctx, issue_flags);
		sec = io_opaque_send_security(sock, &msg, op);
		sock_rps_record_flow(sk);
		lock_sock(sk);
		owned = io_opaque_send_direct(sk);
		if (!owned) {
			release_sock(sk);
			io_ring_submit_lock(req->ctx, issue_flags);
		}
	}
	if (!joined) {
		/*
		 * A head finds its queue free under the socket, and goes on. One that finds a
		 * frame ahead, or its own place not at the front, is parked and listed by the
		 * join, and then lets the socket go with the ring lock still held.
		 */
		ret = io_opaque_send_join(op, sk, &fresh);
		if (ret) {
			if (owned)
				release_sock(sk);
			goto out;
		}
	}
	if (fresh) {
		ret = io_opaque_tx_settle_head(op);
		if (ret) {
			/* Nothing was sent or removed: the frame behind this one goes now. */
			io_opaque_tx_put(op);
			goto leave;
		}
	}
	op->tx_started = true;
	if (owned && sec) {
		/* As the first sock_sendmsg() would have ended with it. */
		ret = sec;
		goto sent;
	}

again:
	coalesced = false;
	stream = false;
	body_end = op->prefix_length + op->length;
	body = op->length && op->progress >= op->prefix_length &&
	       op->progress < body_end;
	if (owned && !op->progress) {
		u32 nr = io_opaque_send_build_coalesced(op, kvecs);

		if (nr) {
			iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, kvecs, nr, op->total_length);
			coalesced = true;
			body = false;
		}
	}
	if (!coalesced && !no_stream && owned && op->length &&
	    !iov_iter_count(&op->iter) && io_opaque_send_splices(op) &&
	    io_opaque_sends_managed(sk) && (sk->sk_route_caps & NETIF_F_SG) &&
	    !tcp_sk(sk)->repair &&
	    (!(op->send_flags & IORING_OPAQUE_SEND_VECTOR) ||
	     (op->vec->pooled && op->store->chunk_pool))) {
		const struct io_opaque_store *store = op->store;
		bool is_last = !!(op->send_flags & IORING_OPAQUE_SEND_LAST);
		bool is_vec = !!(op->send_flags & IORING_OPAQUE_SEND_VECTOR);
		bool pin_data = false, maio_refs = false, pp_refs = false;

		mub.uarg = (struct ubuf_info) {
			.type = UBUF_TYPE_IO_OPAQUE_MSG,
			.flags = io_opaque_send_ubuf_flags(store),
		};
		mub.pool = READ_ONCE(store->ubuf_pool);
		mub.exhausted = false;
		mub.alloc_fail = false;
		mub.direct_data = false;
		if (!is_last && !is_vec && !op->prefix_length && !op->suffix_length &&
		    mub.pool && op->data &&
		    unlikely(!op->data->tx_cache_built) &&
		    refcount_read(&op->store->users) == 1 &&
		    !atomic_read(&op->store->bg_writers))
			io_opaque_data_build_tx_cache(op->store, op->data);
		if (!is_last && !is_vec && !op->prefix_length && !op->suffix_length &&
		    mub.pool && op->data && op->data->tx_nr_frags > 0 &&
		    !((op->data->tx_inline_uarg.uarg.flags ^ mub.uarg.flags) &
		      SKBFL_SHARED_FRAG)) {
			mub.data_uarg = io_opaque_data_pick_uarg(op->data, sk);
			mub.data = op->data;
			mub.data_pos = op->offset + op->progress;
			mub.direct_data = true;
			mub.stream = false;
			mub.pin_data = false;
			mub.maio_refs = false;
			mub.pp_refs = false;
			mub.can_steal = false;
			iov_iter_ubuf(&msg.msg_iter, ITER_SOURCE, NULL,
				      op->total_length - op->progress);
			msg.msg_flags |= MSG_ZEROCOPY;
			msg.msg_ubuf = &mub.uarg;
			msg.sg_from_iter = io_opaque_sg_from_iter_data;
			stream = true;
			body = false;
		} else {
			mub.op = op;
			mub.sk = sk;
			mub.pos = op->progress;
			mub.stream = true;
			if (!is_last && mub.pool &&
			    (is_vec ? (op->store->chunk_pool != NULL) :
				      (op->data && op->data->chain_store == op->store))) {
				pin_data = true;
			} else {
				maio_refs = mub.pool && mub.pool->maio &&
					    io_opaque_send_maio_refs(op);
				pp_refs = !maio_refs && mub.pool &&
					  io_opaque_send_pp_refs(op);
			}
			mub.pin_data = pin_data;
			mub.maio_refs = maio_refs;
			mub.pp_refs = pp_refs;
			mub.can_steal = !pin_data && (maio_refs || pp_refs) && !is_vec &&
					op->consumed && op->data && !op->offset &&
					op->length == op->data->length &&
					refcount_read(&op->data->refs) == 1 &&
					!READ_ONCE(op->data->sent);
			if (!pin_data && !maio_refs && !pp_refs)
				io_opaque_send_mark_sent(op);
			iov_iter_ubuf(&msg.msg_iter, ITER_SOURCE, NULL,
				      op->total_length - op->progress);
			msg.msg_flags |= MSG_ZEROCOPY;
			msg.msg_ubuf = &mub.uarg;
			msg.sg_from_iter = io_opaque_sg_from_iter_stream;
			stream = true;
			body = false;
		}
	} else if (coalesced) {
		/* Prefix, small body, and suffix travel in one tcp_sendmsg_locked() call. */
	} else if (!op->length) {
		kvecs[0].iov_base = op->framing + op->progress;
		kvecs[0].iov_len = op->total_length - op->progress;
	} else if (op->progress < op->prefix_length) {
		kvecs[0].iov_base = op->framing + op->progress;
		kvecs[0].iov_len = op->prefix_length - op->progress;
		msg.msg_flags |= MSG_MORE;
	} else if (body) {
		if (!iov_iter_count(&op->iter)) {
			if ((op->send_flags & IORING_OPAQUE_SEND_VECTOR) && op->vec->pooled &&
			    op->vec->cursor_entry < op->vec->nr)
				io_opaque_vec_window(op);
			else if (!(op->send_flags & IORING_OPAQUE_SEND_VECTOR) &&
				 op->cursor_remaining)
				io_opaque_send_window(op);
		}
		msg.msg_iter = op->iter;
		splice = io_opaque_send_splices(op);
		if (!no_stream && splice && owned && io_opaque_sends_managed(sk)) {
			const struct io_opaque_store *store = op->store;
			bool maio_refs, pp_refs;

			/* The ubuf_info is whole: its type, no count, and the store's flags. */
			mub.uarg = (struct ubuf_info) {
				.type = UBUF_TYPE_IO_OPAQUE_MSG,
				.flags = io_opaque_send_ubuf_flags(store),
			};
			mub.pool = READ_ONCE(store->ubuf_pool);
			mub.steal_base = NULL;
			mub.steal_nr = 0;
			mub.steal_in = 0;
			mub.steal_out = 0;
			mub.exhausted = false;
			mub.alloc_fail = false;
			mub.stream = false;
			mub.direct_data = false;
			mub.pin_data = false;
			mub.can_steal = false;
			maio_refs = !op->suffix_length && !op->prefix_length &&
				    mub.pool && mub.pool->maio &&
				    io_opaque_send_maio_refs(op);
			pp_refs = !op->suffix_length && !op->prefix_length &&
				  !maio_refs && mub.pool &&
				  io_opaque_send_pp_refs(op);
			mub.maio_refs = maio_refs;
			mub.pp_refs = pp_refs;
			if ((maio_refs || pp_refs) &&
			    !(op->send_flags & IORING_OPAQUE_SEND_VECTOR) &&
			    op->consumed && op->data && !op->offset &&
			    op->length == op->data->length &&
			    op->window_extent && op->window_nr) {
				mub.steal_base = op->window;
				mub.steal_nr = op->window_nr;
				mub.steal_in = io_opaque_data_steal_mask_from(
					op->data, op->window_extent,
					op->window_nr,
					maio_refs ? IO_OPAQUE_REF_MAIO :
						    IO_OPAQUE_REF_PP);
			}
			if (!maio_refs && !pp_refs)
				io_opaque_send_mark_sent(op);
			msg.msg_flags |= MSG_ZEROCOPY;
			msg.msg_ubuf = &mub.uarg;
			msg.sg_from_iter = maio_refs ? io_opaque_sg_from_iter_maio :
					   pp_refs ? io_opaque_sg_from_iter_pp :
						     io_opaque_sg_from_iter;
		} else if (splice) {
			io_opaque_send_mark_sent(op);
			msg.msg_flags |= MSG_SPLICE_PAGES;
		}
		if (op->suffix_length ||
		    ((op->send_flags & IORING_OPAQUE_SEND_VECTOR) && op->vec->pooled &&
		     op->vec->cursor_entry < op->vec->nr) ||
		    (!(op->send_flags & IORING_OPAQUE_SEND_VECTOR) && op->cursor_remaining))
			msg.msg_flags |= MSG_MORE;
	} else {
		kvecs[0].iov_base = op->framing + op->prefix_length + op->progress - body_end;
		kvecs[0].iov_len = op->total_length - op->progress;
	}
	if (!body && !coalesced && !stream)
		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &kvecs[0], 1, kvecs[0].iov_len);
	if (owned) {
		IO_OPAQUE_SEND_LOCKED_CALL();
		IO_OPAQUE_SEND_PART(&msg, &mub, true);
		ret = tcp_sendmsg_locked(sk, &msg, iov_iter_count(&msg.msg_iter));
		if (stream && ((ret == -ENOMEM && mub.exhausted) ||
			       (ret == -EFAULT && mub.alloc_fail))) {
			no_stream = true;
			msg.msg_flags = io_opaque_send_msg_flags(op, issue_flags);
			msg.msg_ubuf = NULL;
			msg.sg_from_iter = NULL;
			goto again;
		}
		if (body && msg.msg_ubuf == &mub.uarg && mub.steal_out)
			io_opaque_data_apply_steal_from(op->data,
							op->window_extent,
							op->window_nr,
							mub.steal_out);
		if (ret == -ENOMEM && body && msg.msg_ubuf == &mub.uarg &&
		    mub.exhausted && !mub.steal_out) {
			/* link_skb failed before consuming input: use ordinary page refs. */
			io_opaque_send_mark_sent(op);
			msg.msg_flags &= ~MSG_ZEROCOPY;
			msg.msg_flags |= MSG_SPLICE_PAGES;
			msg.msg_ubuf = NULL;
			msg.sg_from_iter = NULL;
			ret = tcp_sendmsg_locked(sk, &msg, iov_iter_count(&msg.msg_iter));
		}
		if (trace_sock_send_length_enabled())
			trace_sock_send_length(sk, ret, 0);
	} else {
		/* io-wq may block in TCP; other requests must retain access to the ring. */
		io_ring_submit_unlock(req->ctx, issue_flags);
		IO_OPAQUE_SEND_PART(&msg, &mub, false);
		ret = sock_sendmsg(sock, &msg);
		io_ring_submit_lock(req->ctx, issue_flags);
	}
sent:
	if (ret > 0) {
		if (stream) {
			WARN_ON_ONCE((mub.direct_data ? mub.data_pos - op->offset : mub.pos) !=
				     op->progress + ret);
			if (mub.direct_data && op->progress + ret < op->total_length)
				io_opaque_cursor_advance(op, ret);
			op->progress += ret;
			if (op->progress < op->total_length &&
			    (mub.exhausted || mub.alloc_fail)) {
				if (owned && !io_opaque_send_direct(sk)) {
					release_sock(sk);
					io_ring_submit_lock(req->ctx, issue_flags);
					owned = false;
				}
				no_stream = true;
				msg.msg_flags = io_opaque_send_msg_flags(op, issue_flags);
				msg.msg_ubuf = NULL;
				msg.sg_from_iter = NULL;
				goto again;
			}
			if (op->progress < op->total_length && !(req->flags & REQ_F_NOWAIT)) {
				ret = -EAGAIN;
				goto leave;
			}
		} else {
			if (coalesced) {
				if (ret > op->prefix_length) {
					u32 body_sent = min_t(u32, ret - op->prefix_length,
							      op->length);

					if (iov_iter_count(&op->iter))
						iov_iter_advance(&op->iter, body_sent);
					else
						io_opaque_cursor_advance(op, body_sent);
					io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, body_sent);
				}
			} else if (body) {
				op->iter = msg.msg_iter;
				if (!splice)
					io_opaque_count(IO_OPAQUE_STAT_BODY_COPIED, ret);
			}
			op->progress += ret;
			if (op->progress < op->total_length && !iov_iter_count(&msg.msg_iter)) {
				/*
				 * TCP lets go of the socket while it waits for room, and a
				 * protocol may have taken it over by then: ask again.
				 */
				if (owned && !io_opaque_send_direct(sk)) {
					release_sock(sk);
					io_ring_submit_lock(req->ctx, issue_flags);
					owned = false;
				}
				/*
				 * The next part sets the fields it uses; it must not find the
				 * body's ubuf and fill, or its zerocopy flag.
				 */
				msg.msg_flags = io_opaque_send_msg_flags(op, issue_flags);
				msg.msg_ubuf = NULL;
				msg.sg_from_iter = NULL;
				goto again;
			}
			if (op->progress < op->total_length && !(req->flags & REQ_F_NOWAIT)) {
				ret = -EAGAIN;
				goto leave;
			}
		}
	} else if (ret == -EAGAIN && (issue_flags & IO_URING_F_NONBLOCK) &&
		   !(req->flags & REQ_F_NOWAIT)) {
		goto leave;
	}
finish:
	if (ret == -ERESTARTSYS)
		ret = -EINTR;
	if (ret < 0 || (op->progress && op->progress < op->total_length))
		req_set_fail(req);
	if (op->progress)
		ret = op->progress;
	/* The frame is queued or abandoned: the next send goes now, not at cleanup. */
	io_opaque_tx_put(op);
	/*
	 * The references go with the socket, the last of a version after it: what cleanup
	 * is left to give back for this send is the request itself. A send that consumed its
	 * object (LAST) has nothing for the socket to wait out. It holds the table's reference,
	 * which is the last one unless a send or a copy of the version is still under way, and
	 * an extra one for each entry of a vector that names a handle again, whose decrement
	 * frees nothing and is as good after the socket. All of them are for
	 * io_opaque_send_unpin(), and the call that would find the count at one and drop
	 * nothing is not made.
	 */
	left = false;
	if (owned)
		left = op->consumed || io_opaque_send_unpin_cheap(op);
	io_req_set_res(req, ret, op->consumed ? IORING_CQE_F_OPAQUE_CONSUMED : 0);
	if (owned) {
		/*
		 * Nothing is left for the ring lock, which an io-wq issue dropped
		 * for the socket and an inline one still holds: taking it only to
		 * give it up would be a round trip for the caller.
		 */
		release_sock(sk);
		if (left)
			io_opaque_send_unpin(op);
		return IOU_COMPLETE;
	}
	ret = IOU_COMPLETE;
	goto out;
leave:
	/* The request keeps whatever it still holds, and the ring lock is as the caller left it. */
	if (owned) {
		release_sock(sk);
		return ret;
	}
out:
	io_ring_submit_unlock(req->ctx, issue_flags);
	return ret;
}
