/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_OPAQUE_INTERNAL_H
#define IO_URING_OPAQUE_INTERNAL_H

#include <linux/bitmap.h>
#include <linux/bvec.h>
#include <linux/llist.h>
#include <linux/magazine.h>

#include <linux/net.h>
#include <linux/overflow.h>
#include <linux/percpu.h>
#include <linux/percpu_counter.h>
#include <linux/rcupdate.h>
#include <linux/sizes.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <uapi/linux/io_uring/opaque.h>

#include "opaque.h"
#include "opaque_mag.h"

/*
 * Like segment growth, ring/store/connection setup must return -ENOMEM at a memcg
 * limit, not invoke its OOM killer (design_spec.md section 2.10).
 */
#define IO_OPAQUE_SETUP_GFP (GFP_KERNEL_ACCOUNT | __GFP_RETRY_MAYFAIL | __GFP_NOWARN)

enum io_opaque_setup_site {
	IO_OPAQUE_SETUP_REQ_HEADER, IO_OPAQUE_SETUP_STORE_HEADER,
	IO_OPAQUE_SETUP_INVENTORY_HEADER, IO_OPAQUE_SETUP_UBUF_HEADER,
	IO_OPAQUE_SETUP_REG_HEADER,
	IO_OPAQUE_SETUP_REQ_OPS, IO_OPAQUE_SETUP_REQ_FRAMES,
	IO_OPAQUE_SETUP_REQ_VECTORS, IO_OPAQUE_SETUP_REQ_FRAME_STACK,
	IO_OPAQUE_SETUP_REQ_VEC_STACK, IO_OPAQUE_SETUP_REQ_SEED,
	IO_OPAQUE_SETUP_REQ_DEPOT, IO_OPAQUE_SETUP_REQ_USER,
	IO_OPAQUE_SETUP_TX, IO_OPAQUE_SETUP_TX_SEED,
	IO_OPAQUE_SETUP_TX_DEPOT, IO_OPAQUE_SETUP_TX_USER,
	IO_OPAQUE_SETUP_HANDOFF,
	IO_OPAQUE_SETUP_CHUNKS, IO_OPAQUE_SETUP_CHUNK_SEED,
	IO_OPAQUE_SETUP_CHUNK_DEPOT, IO_OPAQUE_SETUP_CHUNK_USER,
	IO_OPAQUE_SETUP_VERSIONS, IO_OPAQUE_SETUP_VERSION_SEED,
	IO_OPAQUE_SETUP_VERSION_DEPOT, IO_OPAQUE_SETUP_VERSION_USER,
	IO_OPAQUE_SETUP_SEGMENT,
	IO_OPAQUE_SETUP_UBUFS, IO_OPAQUE_SETUP_UBUF_INDICES,
	IO_OPAQUE_SETUP_INVENTORY, IO_OPAQUE_SETUP_INVENTORY_SEED,
	IO_OPAQUE_SETUP_PAGE, IO_OPAQUE_SETUP_INVENTORY_DEPOT,
	IO_OPAQUE_SETUP_INVENTORY_USER, IO_OPAQUE_SETUP_REG_USER,
	IO_OPAQUE_SETUP_STORE_MAP, IO_OPAQUE_SETUP_REG_MAP,
	IO_OPAQUE_SETUP_STREAM, IO_OPAQUE_SETUP_PENDING,
	IO_OPAQUE_SETUP_PERCPU,
	IO_OPAQUE_SETUP_MAG_DEFERRED,
	IO_OPAQUE_SETUP_SITES,
};

enum io_opaque_setup_kind {
	IO_OPAQUE_SETUP_KVZERO, IO_OPAQUE_SETUP_KVRAW,
	IO_OPAQUE_SETUP_VZERO, IO_OPAQUE_SETUP_KMZERO,
	IO_OPAQUE_SETUP_KMRAW, IO_OPAQUE_SETUP_ORDER0,
};

/* Deliberately discard the site outside KUnit: no production observer/cost. */
#define IO_OPAQUE_SETUP_GFP_AT(site, gfp) (gfp)

void *io_opaque_setup_alloc(enum io_opaque_setup_site site, size_t bytes,
			    enum io_opaque_setup_kind kind);
void io_opaque_setup_free(void *ptr);
void io_opaque_setup_put_page(struct page *page);
int io_opaque_setup_depot(enum io_opaque_setup_site site, struct magazine_depot *depot,
			  const unsigned long *seed, unsigned int nr, unsigned int size);
int io_opaque_setup_attach(enum io_opaque_setup_site site, struct magazine_depot *depot,
			   struct magazine_user *user);

#define io_opaque_setup_calloc(site, nr, size) \
	io_opaque_setup_alloc(site, array_size(nr, size), \
			     IO_OPAQUE_SETUP_KVZERO)
#define io_opaque_setup_array(site, nr, size) \
	io_opaque_setup_alloc(site, array_size(nr, size), \
			     IO_OPAQUE_SETUP_KVRAW)

struct io_opaque_return {
	struct list_head link;
	struct io_opaque_registration *owner;
	unsigned long index;
	bool chunk;
};

/* Issuer references cover the map and prepared requests. The issuer anchor,
 * owned entries, and scheduled workers independently pin lifetime. Once the
 * last issuer leaves, only the worker operates on the magazines. No late ring
 * pointer is retained; this reference pins the store, not a store user. */
struct io_opaque_registration {
	struct io_opaque_store *store;
	refcount_t refs;
	refcount_t lifetime;
	spinlock_t return_lock;
	atomic_t return_pending;
	struct list_head returned_heads, returned_chunks;
	struct work_struct return_work;
	bool issuer_gone, work_scheduled;
	bool closing;
	struct magazine_user heads;
	struct magazine_user chunks;
};

void io_opaque_return_init(struct io_opaque_registration *registration,
			   struct io_opaque_return *entry, unsigned long index, bool chunk);
void io_opaque_return_remote(struct io_opaque_return *entry);
void io_opaque_return_drain(struct io_opaque_registration *registration);
void io_opaque_return_local(struct io_opaque_return *entry);

#define IO_OPAQUE_HEAD_MAG_SIZE	32
#define IO_OPAQUE_CHUNK_MAG_SIZE	128

#define IO_OPAQUE_READ_MAX	SZ_64K
#define IO_OPAQUE_RX_BATCH	SZ_256K
#define IO_OPAQUE_MAX_ORDER	(PAGE_SHIFT < 16 ? 16 - PAGE_SHIFT : 0)
#define IO_OPAQUE_ALLOC_RETRY_MS	50
/* Waiters looked at in one hold of wait_lock, or followers of a failed queue in one of tx_lock. */
#define IO_OPAQUE_WAKE_BATCH	32
/* A handle is its generation above 32 bits of the index of its slot. */
#define IO_OPAQUE_INDEX_BITS	32
#define IO_OPAQUE_INDEX_MASK	((1ULL << IO_OPAQUE_INDEX_BITS) - 1)
#define IO_OPAQUE_GENERATION_MAX	(U64_MAX >> IO_OPAQUE_INDEX_BITS)
/* Default destination unit: 32 KiB, the largest per-CPU cached buddy order. */
#define IO_OPAQUE_UNIT_ORDER	(PAGE_SHIFT < 15 ? 15 - PAGE_SHIFT : 0)
/* Cooling units examined per take after the idle list runs dry. */
#define IO_OPAQUE_UNIT_PROBES	4
/* A cooling unit still referenced after this long is released, not reused. */
#define IO_OPAQUE_UNIT_COOL_MAX	HZ
/* Unused per-socket TX queues kept per store; the oldest is freed beyond this. */
#define IO_OPAQUE_TX_IDLE_MAX	64
/* Backing segments all ranges of one vectored send may span; more is EMSGSIZE. */
#define IO_OPAQUE_SEND_VEC_SEGS	4096
/*
 * A version of more segments than this records where every this-many-th of
 * them starts, so that a range is found with a walk of about this many steps
 * and a binary search, however large the version is and wherever the walk
 * began. A smaller one is walked, which is as short.
 */
#define IO_OPAQUE_SEEK_STRIDE	16
/* Slots of the table of handles that a policy change walks while it holds tables. */
#define IO_OPAQUE_POLICY_CHUNK	256
/* Backings that one call of the actor leaves undecided; more settle at once. */
#define IO_OPAQUE_PENDING_MAX	64

/* What io_opaque_tx_join() returns besides an error. */
/* Queued behind another frame and parked, with its references taken. */
#define IO_OPAQUE_TX_WAIT	0
/* The head of its queue, with its references taken. */
#define IO_OPAQUE_TX_HEAD	1
/* The head of its queue, still to take its references. */
#define IO_OPAQUE_TX_SETTLE	2

struct io_zcrx_ifq;

/*
 * What a backing holds of its page, which is how the last release gives it
 * back. The unit is one reference of that kind.
 */
enum io_opaque_ref {
	/*
	 * Nothing yet: capture has not decided whether the skb passes its
	 * reference on or the backing takes one. No backing is released in
	 * this state.
	 */
	IO_OPAQUE_REF_PENDING,
	/* A page reference, dropped with folio_put_refs(). */
	IO_OPAQUE_REF_PAGE,
	/*
	 * A page pool fragment reference, as the stack takes for an skb marked
	 * for recycling. The last one hands the page back to its pool.
	 */
	IO_OPAQUE_REF_PP,
	/*
	 * A pool reference of the MAIO instance that the store binds. The
	 * last one goes through io_zcrx_maio_page_put().
	 */
	IO_OPAQUE_REF_MAIO,
	/* A destination unit of compaction or CREATE, which the unit cache may keep. */
	IO_OPAQUE_REF_UNIT,
};

/* Mode bits are sticky until root recycle; low bits pin root metadata. */
#define IO_OPAQUE_RELEASE_SERIALIZED BIT_ULL(62)
#define IO_OPAQUE_RELEASE_DONE BIT_ULL(61)
#define IO_OPAQUE_RELEASE_GC BIT_ULL(60)
#define IO_OPAQUE_RELEASE_SHARED BIT_ULL(59)
#define IO_OPAQUE_RELEASE_PINS (IO_OPAQUE_RELEASE_SHARED - 1)

struct io_opaque_backing {
	refcount_t refs;
	u32 filled;
	struct page *page;
	u64 charge;
	/* How many references of kind @ref the backing holds on the page. */
	u16 units;
	/* An enum io_opaque_ref. */
	u8 ref;
	/* While @ref is pending, the kind of reference that settles it. */
	u8 want;
	bool copied;
	bool accounted;
	/* The page is in the area of the MAIO instance that the store binds. */
	bool area;
	/* Private CREATE/READ provenance, valid even with optional BLOCK disabled. */
	bool block_private;
	/* Capture proved immutable input, not merely a lifetime pin. */
	bool content_stable;
	/* Fast pins/DONE use one atomic word. Serialized accounting holds transient_lock. */
	atomic64_t release_state;
	struct io_opaque_handoff *handoff;
	/* Collector-owned while at least one retired extent retains this root. */
	struct list_head gc_link;
	struct io_opaque_store *gc_store;
	u32 gc_refs;
	u32 gc_slot;
	bool gc_released;
	bool gc_done;
};

static inline u32 io_opaque_release_pins(struct io_opaque_backing *backing)
{
	return atomic64_read(&backing->release_state) & IO_OPAQUE_RELEASE_PINS;
}

struct io_opaque_handoff {
	struct list_head free;
	refcount_t refs;
	wait_queue_head_t wait;
	u64 released;
	u32 pending;
	bool active;
};

struct io_opaque_extent {
	struct list_head list;
	/* Link in an immutable registered version. */
	u32 next;
	u32 prev;
	struct io_opaque_backing *backing;
	u64 start;
	u32 offset;
	u32 length;
	/* The extent is the one of a chunk, and was not allocated by itself. */
	bool embedded;
	/* Standalone descriptor belongs to the registration-time pool. */
	bool pooled;
	/*
	 * The chunk of an embedded extent holds no backing of its own: the extent is another
	 * range of a page that a backing in another chunk holds, and the chunk goes with the
	 * extent and not with that backing.
	 */
	bool secondary;
	/* Private/published version owning this pool record, not its backing root. */
	struct io_opaque_data *owner;
	/* A registered undecided-stream owner, mutually exclusive with owner. */
	struct io_opaque_stream *stream_owner;
};

struct io_opaque_block;

/*
 * The common capture: a backing and its first extent. A second range of the page that
 * a backing holds takes a chunk too, and uses its extent only. A split allocates only an
 * extent.
 */
struct io_opaque_chunk {
	struct io_opaque_return return_node;
	struct io_opaque_backing backing;
	struct io_opaque_extent extent;
	struct io_opaque_block *block;
};

/*
 * Chunks are allocated in blocks, so that a stream that keeps a page per
 * fragment allocates once per IO_OPAQUE_BLOCK_CHUNKS pages and not once per
 * page. @live counts what keeps the block: a chunk until its backing is
 * released (a chunk that holds only the extent of a second range of a page, until
 * its extent is), and in the current block of a stream the chunks that are still to
 * be handed out and the hold of the stream. The last to let go frees the block.
 * A chunk of CREATE or compaction is a block of its own.
 *
 * The block is memory of the store: @charge is what the store was charged for it
 * when it was allocated, and the last to let go gives that back.
 */
struct io_opaque_block {
	refcount_t live;
	u32 nr;
	/* Chunks handed out; changed by the stream that owns the block, under its lock. */
	u32 used;
	u32 charge;
	struct io_opaque_chunk chunk[];
};

/*
 * Chunks, and so backings, that a stream allocates at a time: as many as fit in
 * an object of 4 KiB with the header of the block. A smaller block leaves part of
 * the object unused, and the next size class is twice as large.
 */
#define IO_OPAQUE_BLOCK_CHUNKS \
	((int)((SZ_4K - sizeof(struct io_opaque_block)) / sizeof(struct io_opaque_chunk)))

/*
 * What the store is charged for the records that are not pages: the size class of the
 * allocation, which is what the allocator takes from the system. A block of a stream is
 * one of 4 KiB by construction (IO_OPAQUE_BLOCK_CHUNKS). A block of one chunk, which
 * CREATE and compaction make for each destination unit, and an extent of its own, which a
 * split or a snapshot allocates, are smaller. The allocator is asked once, when the kernel
 * boots (io_opaque_records_init()), and these are constants after that: a capture or a
 * release does not call it.
 */
extern u32 io_opaque_block_bytes;
extern u32 io_opaque_alone_bytes;
extern u32 io_opaque_extent_bytes;

#define IO_OPAQUE_TX_SHARDS	8

struct io_opaque_data;

struct io_opaque_tx_shard {
	struct ubuf_info uarg;
	struct io_opaque_data *data;
} ____cacheline_aligned_in_smp;

struct io_opaque_data {
	struct io_opaque_return return_node;
	refcount_t refs;
	/* Set for a descriptor owned by the store's fixed version pool. */
	bool pooled;
	bool extent_indexed;
	/* Chain was validated once at publish/finalization; immutable thereafter. */
	bool chain_validated;
	u32 first, last;
	struct io_opaque_store *chain_store;
	/*
	 * What the store was charged for @bvec and @anchor when io_opaque_vector() made them,
	 * which io_opaque_data_put() gives back with them; 0 while there is no vector.
	 */
	u32 vec_bytes;
	/* Race tests verify that pins cannot cross generations. */
	struct list_head extents;
	struct bio_vec *bvec;
	/*
	 * Where segments 0, IO_OPAQUE_SEEK_STRIDE, twice that and so on start,
	 * as bytes into the object, when it has more than that many segments;
	 * else NULL. It is allocated with bvec and freed with it.
	 */
	u64 *anchor;
	u64 length;
	u64 charge;
	u32 nr;
	/*
	 * While a take assembles the version: the chunks that its extents take, a backing's and a
	 * second range's, for the blocks that they sit in (io_opaque_keep_bytes()).
	 */
	u32 chunks;
	bool dense;
	bool datagram;
	bool forward_only;
	/*
	 * Every extent is in the area of the MAIO instance of the store. Set
	 * when the vector is built. A dense copy would move the bytes out of
	 * the area, so compaction skips these objects.
	 */
	bool mapped;
	/* Every extent holds an IO_OPAQUE_REF_MAIO pool reference. */
	bool maio_pooled;
	/* Every extent holds a non-MAIO IO_OPAQUE_REF_PP page_pool reference. */
	bool pp_pooled;
	/* Admission sets sent while holding a version pin; final put owns the rest. */
	bool sent;
	bool gc_enrolled;
	bool gc_damaged;
	struct list_head gc_link;
	/* Exact owned-record count, including private partial builders. */
	u32 owned;
	/* Pre-coalesced TX fragments built once at publish (<= 4 multipage frags). */
	u8 tx_nr_frags;
	/* Expanded order-0 pages across tx_frags (for safe downgrade cap <= MAX_SKB_FRAGS). */
	u8 tx_order0_pages;
	bool tx_defer_damaged;
	bool tx_cache_built;
	struct bio_vec tx_frags[4];
	/*
	 * Reusable embedded ubuf_info for !SEND_LAST zero-copy TX. Single-socket
	 * sends use tx_inline_uarg with zero extra memory; multi-socket reuse
	 * lazily allocates IO_OPAQUE_TX_SHARDS cache-line-padded shards indexed
	 * by socket hash to eliminate cross-IRQ atomic refcount ping-pong.
	 */
	struct sock *tx_last_sk;
	struct io_opaque_tx_shard *tx_shards;
	atomic_t tx_pending_uargs;
	struct io_opaque_tx_shard tx_inline_uarg;
	struct llist_node tx_defer_node;
	struct io_opaque_store *tx_defer_store;
	struct io_opaque_ubuf_pool *tx_defer_pool;
};

/* Owners change only while a builder is private or at its final put. */
static inline void io_opaque_extent_owner(struct io_opaque_extent *extent,
					  struct io_opaque_data *owner)
{
	struct io_opaque_data *old = READ_ONCE(extent->owner);

	if (old == owner)
		return;
	if (old)
		old->owned--;
	if (owner)
		owner->owned++;
	WRITE_ONCE(extent->owner, owner);
}

struct io_opaque_slot {
	/*
	 * The version that the handle names. Read and changed with tables held.
	 */
	struct io_opaque_data *data;
	u64 generation;
	bool reserved;
	bool compacting;
	/* Where the slot is in its table. Set when its segment is made, and never changed. */
	u32 index;
	struct list_head candidate;
	unsigned long born;
	unsigned long retry;
};

struct io_opaque_stream_slot {
	struct io_opaque_stream *stream;
	u64 generation;
};

/*
 * The fixed tables of objects and streams are arrays of segments made at registration.
 * The first segment has 2^IO_OPAQUE_SEG_BITS slots and so has the second;
 * each segment after has as many as all before it, so segment s >= 1 holds the indexes from
 * 2^(IO_OPAQUE_SEG_BITS + s - 1) to twice that, and IO_OPAQUE_SEGS segments hold all the indexes
 * that a handle can carry. A slot never moves and a segment is never freed before the store: the
 * pointer to a segment is published once, whole, with tables held, and what is read through it
 * stays what it is. So the slot of an index is found by two dependent loads, the pointer of its
 * segment (in the store) and the slot, with the position of the index's highest bit between them
 * (io_opaque_seg_split()). Padding slots in the last segment are permanently unavailable.
 */
#define IO_OPAQUE_SEG_BITS	10
#define IO_OPAQUE_SEGS		(IO_OPAQUE_INDEX_BITS - IO_OPAQUE_SEG_BITS + 1)

struct io_opaque_seg {
	/* Slots that are not taken, with tables held. */
	u32 free;
	/* A bit for each slot that is taken, with tables held. It follows the slots. */
	unsigned long *used;
	union {
		DECLARE_FLEX_ARRAY(struct io_opaque_slot, object);
		DECLARE_FLEX_ARRAY(struct io_opaque_stream_slot, stream);
	};
};

/*
 * The segment that holds @index, and the offset of the index in it. The highest set bit of the
 * index, but never below the tenth, names the segment: the indexes of segment s >= 1 have bit
 * IO_OPAQUE_SEG_BITS + s - 1 as their highest. The mask on the shift is the count's own limit,
 * which the processor applies anyway and which tells a kernel built with UBSAN's shift checks
 * that there is nothing to check.
 */
static inline unsigned int io_opaque_seg_split(u32 index, u32 *off)
{
	unsigned int bits = fls(index | (BIT(IO_OPAQUE_SEG_BITS) - 1));

	*off = index - ((1U << ((bits - 1) & 31)) & ~(BIT(IO_OPAQUE_SEG_BITS) - 1));
	return bits - IO_OPAQUE_SEG_BITS;
}

/* The index of the first slot of segment @seg, and how many slots the segment has. */
static inline u32 io_opaque_seg_first(unsigned int seg)
{
	return seg ? 1U << (IO_OPAQUE_SEG_BITS + seg - 1) : 0;
}

static inline u32 io_opaque_seg_slots(unsigned int seg)
{
	return 1U << (IO_OPAQUE_SEG_BITS + (seg ? seg - 1 : 0));
}

struct io_opaque_tx {
	struct rb_node node;
	struct sock *sk;
	/* Admitted requests that have not queued their whole frame; the head sends. */
	struct list_head requests;
	/* On store->txs_idle while no request is queued or arriving. */
	struct list_head idle;
	/* Requests between lookup and enqueue; the queue stays while any. */
	unsigned int admitting;
	bool active;
	bool failed;
};

/*
 * What a vectored send needs besides the request: its entries, copied at prep,
 * the version each pins and the segments of the combined cursor, which
 * admission stores as it finds the ranges. One block holds the header and the
 * three arrays, so that growing it is one allocation.
 */
struct io_opaque_vec {
	/* Entries, from the SQE. */
	u32 nr;
	/* Segments of the combined cursor, from admission. */
	u32 nr_segs;
	/*
	 * Entries of pin[] that admission has set. The version of each is kept
	 * alive by the send, by a reference of the entry's own or, unless the
	 * vector is LAST, by that of the entry before it when both name the
	 * same handle. They stay set when admission fails, for the cleanup of the
	 * request, and when it needs a bigger block, which takes them over.
	 */
	u32 pinned;
	u32 cap_nr;
	u32 cap_segs;
	bool pooled;
	/* Next range and bytes prepared into the persistent request window or stream cursor. */
	u32 cursor_entry;
	u32 cursor_offset;
	struct io_opaque_extent *cursor_extent;
	u32 cursor_ext_off;
	u32 cursor_ext_rem;
	/* The largest entry; the copy threshold applies to it. */
	u32 max_len;
	struct io_uring_opaque_send_entry *ent;
	struct io_opaque_data **pin;
	struct bio_vec *bv;
};

/*
 * Where the bytes of a capture come from, when the pass that captures them may
 * take over the reference of the skb to the page: the skb, which is the one
 * that TCP handed to the actor or a child on its frag_list, the index of the
 * fragment in it, or -1 for its head, and whether the fragment lies wholly at or
 * after the offset at which the pass began.
 */
struct io_opaque_src {
	struct sk_buff *skb;
	s16 frag;
	bool from_entry;
};

/*
 * A backing that a pass created or joined, and the fragment it did so for. The
 * pass settles them when it has consumed what it came for, see
 * io_opaque_actor().
 */
struct io_opaque_pending {
	struct io_opaque_backing *backing;
	struct io_opaque_src src;
	/* Settled: the reference of the skb to the fragment passed to the backing. */
	bool moved;
};

struct io_opaque_stream {
	refcount_t refs;
	/* Extents, range decisions and collector state. */
	struct mutex lock;
	struct io_opaque_store *store;
	struct file *file;
	struct sock_rx_owner owner;
	atomic_t collect_ready;
	atomic_t terminal_error;
	struct list_head extents;
	u32 first, last, owned;
	bool corrupt;
	/* The block that capture takes its next chunk from, or NULL. */
	struct io_opaque_block *block;
	struct list_head reads;
	struct rb_root_cached decisions;
	struct io_opaque_req *collector;
	/* Exclusive consuming suffix; all access under lock. */
	struct io_opaque_req *recv_arm;
	bool recv_driving;
	u64 direct_discard_bytes;
	u64 retained_discard_bytes;
	u64 multishot_yields;
#ifdef CONFIG_IO_URING_OPAQUE_STREAM_DEBUG
	u64 peak_owned_extents;
	u64 arm_runs;
	u64 arm_wakes;
	u64 collector_runs;
	u64 collector_nudges;
	u64 posts_flushing;
#endif
	/* Pinned by collector's prepared request; valid only while it is attached. */
	struct io_opaque_registration *capture_registration;
	u64 token;
	u64 next;
	u64 undecided;
	u64 need_bytes;
	int error;
	bool eof;
	bool datagram;
	bool closed;
	/* Collection pass may not take undecided bytes off the socket. */
	bool hold_undecided;
	bool hold, wanted, fin_held;
	/*
	 * The call of the actor that is under way, if any: the references that
	 * its captures have still to settle. Attaching the stream allocates the
	 * room for IO_OPAQUE_PENDING_MAX of them, and the last put frees it. Under
	 * lock, as everything else of the capture.
	 */
	bool in_call;
	/* The offset in the skb at which the call began. */
	u32 call_entry;
	u32 nr_pending;
	struct io_opaque_pending *pending;
	/* Stream lock: one nudge per installed native-poll collector issue. */
	bool collector_polled;
	bool collector_wake_pending;
};

/*
 * Whole destination units whose last extent reference has dropped. Units
 * are linked through page->lru of the compound head; page->private holds the
 * retirement time of a cooling unit. Idle units have no other reference and
 * are ready to write. Cooling units are still referenced elsewhere (TCP
 * fragments, clones, retransmissions) and become idle once only the cache
 * holds them. The cache keeps its units charged to the store owner's memcg
 * but outside the hard limit.
 */
struct io_opaque_unit_cache {
	spinlock_t lock;
	struct list_head idle;		/* LIFO: most recently written first */
	struct list_head cooling;	/* FIFO by retirement time */
	u32 nr_idle;
	u32 nr_cooling;
	/* Fixed at store creation; a zero limit disables the cache. */
	u32 limit;
	u32 order;
	/* Statistics, under lock. */
	u64 hits;
	u64 misses;
	u64 cooled;
	u64 cooling_hits;
	u64 probes_failed;
	u64 expired;
	u64 trimmed;
};

struct io_opaque_inventory_entry {
	struct page *page;
	struct list_head cooling;
	struct llist_node pending;
};

struct io_opaque_inventory {
	struct magazine_depot depot;
	struct magazine_user user;
	struct io_opaque_mag magazines;
	struct io_opaque_inventory_entry *entries;
	/* Producers (including softirq) only publish to pending. Only task-context
	 * takes consume it and touch cooling, serialized without masking IRQ/BH.
	 */
	struct llist_head pending;
	spinlock_t cooling_lock; /* Task consumers only; never taken by return. */
	struct list_head cooling;
	u32 nr;
	u32 order;
	atomic_t nr_cooling;
};

/* Global counters, exported read-only under /sys/module/io_uring_opaque/. */
enum io_opaque_stat_item {
	IO_OPAQUE_STAT_CACHE_HITS,
	IO_OPAQUE_STAT_CACHE_MISSES,
	IO_OPAQUE_STAT_CACHE_FALLBACKS,
	IO_OPAQUE_STAT_CACHE_REMOTE,
	IO_OPAQUE_STAT_CACHE_RETIRED,
	IO_OPAQUE_STAT_CACHE_COOLED,
	IO_OPAQUE_STAT_CACHE_COOLING_HITS,
	IO_OPAQUE_STAT_CACHE_PROBES_FAILED,
	IO_OPAQUE_STAT_CACHE_EXPIRED,
	IO_OPAQUE_STAT_CACHE_TRIMMED,
	IO_OPAQUE_STAT_CACHE_DRAINED,
	IO_OPAQUE_STAT_CACHED_BYTES,
	IO_OPAQUE_STAT_COMPACT_INLINE,
	IO_OPAQUE_STAT_COMPACT_WORKER,
	IO_OPAQUE_STAT_COMPACT_AUTO,
	IO_OPAQUE_STAT_COMPACT_BYTES,
	IO_OPAQUE_STAT_FRAMING_COPIED,
	IO_OPAQUE_STAT_BODY_COPIED,
	/* Pages that capture got by the reference of the skb, by its own reference, by a copy. */
	IO_OPAQUE_STAT_PAGES_STOLEN,
	IO_OPAQUE_STAT_PAGES_HELD,
	IO_OPAQUE_STAT_PAGES_COPIED,
	/* Blocks of chunks that streams allocated. */
	IO_OPAQUE_STAT_CHUNK_BLOCKS,
	IO_OPAQUE_STAT_SEND_MANAGED_SKBS,
	IO_OPAQUE_STAT_SEND_FOLIO_REFS,
	IO_OPAQUE_STAT_SEND_FRAG_FALLBACK,
	IO_OPAQUE_STAT_SEND_UBUF_COPIED,
	IO_OPAQUE_STAT_SEND_ADMIT_FAST,
	IO_OPAQUE_STAT_SEND_ADMIT_SLOW,
	IO_OPAQUE_STAT_SEND_UBUF_REUSED,
	IO_OPAQUE_STAT_GC_PASSES,
	IO_OPAQUE_STAT_GC_FULL_BATCHES,
	IO_OPAQUE_STAT_GC_HELD_ONLY,
	IO_OPAQUE_STAT_GC_PROMPT,
	IO_OPAQUE_STAT_GC_DELAYED,
	IO_OPAQUE_STAT_GC_EARLY,
	IO_OPAQUE_STAT_GC_PENDING_VERSIONS_PEAK,
	IO_OPAQUE_STAT_GC_PENDING_SLOTS_PEAK,
	IO_OPAQUE_STAT_GC_SLOT_VISITS,
	IO_OPAQUE_STAT_GC_SLOT_VISITS_PEAK,
	IO_OPAQUE_STAT_GC_BUDGET_KICKS,
	IO_OPAQUE_STAT_GC_WATERMARK_KICKS,
	IO_OPAQUE_STAT_GC_PRESSURE_WAVES,
	IO_OPAQUE_STAT_GC_VERSION_WALKS,
	IO_OPAQUE_STAT_GC_BEGIN_RETRIES,
	IO_OPAQUE_STAT_GC_PERMANENT_ERRORS,
	IO_OPAQUE_STAT_BUDGET_PARKS,
	IO_OPAQUE_STAT_BUDGET_ENOBUFS,
	IO_OPAQUE_STAT_NR,
};

struct io_opaque_stats {
	u64 item[IO_OPAQUE_STAT_NR];
	u64 gc_peak_epoch;
};

DECLARE_PER_CPU(struct io_opaque_stats, io_opaque_stats);

static inline void io_opaque_count(enum io_opaque_stat_item item, u64 delta)
{
	this_cpu_add(io_opaque_stats.item[item], delta);
}

u64 io_opaque_stat_read(enum io_opaque_stat_item item);
u64 io_opaque_gc_peak_epoch(void);
void io_opaque_gc_publish_peaks(u64 epoch, u64 versions, u64 slots, u64 visits);

/*
 * The ubuf_info of the skbs that carry a send's managed fragments (see
 * io_opaque_link_skb()): one per skb, shared by the skbs that are derived from it.
 */
struct io_opaque_ubuf {
	struct ubuf_info uarg;
	/* Entries of refs[]. */
	u8 nr;
	/* Bit i set: refs[i].folio holds a MAIO pool ref via pool->maio, not folio_get(). */
	u32 maio_mask;
	/* Bit i set: refs[i].folio holds a non-MAIO page_pool ref, not folio_get(). */
	u32 pp_mask;
	/* Bit i set: refs[i].data holds an object-level data->refs pin in @store. */
	u32 data_mask;
	/*
	 * Link in the pool of a ubuf that has completed and is waiting for a skb,
	 * or on pool->maio_deferred / pool->data_deferred.
	 * KASAN poisons a ubuf in the pool but for this (io_opaque_ubuf_poison()).
	 */
	struct llist_node node;
	/* Where the ubuf goes when its last skb is freed; none for one that is only freed. */
	struct io_opaque_ubuf_pool *pool;
	/* Store owning entries in data_mask; pinned via store->refs while data_mask != 0. */
	struct io_opaque_store *store;
	/* Distinct folios or pinned objects backing the managed fragments of the skb. */
	union {
		struct folio *folio;
		struct io_opaque_data *data;
	} refs[MAX_SKB_FRAGS];
} __aligned(16);

/*
 * The legacy synthetic pool keeps ubufs that have completed (see
 * io_opaque_ubuf_pool_get()). Completions, which run in any context on any CPU,
 * push to done with a compare-and-exchange; the send side, which runs under the
 * socket lock but for many sockets and rings at a time, takes all of done at once
 * into stock, and hands out of that, under lock. nr counts what was pushed since
 * done was last taken, so that done holds IO_OPAQUE_UBUF_POOL_MAX at most.
 *
 * For the fixed registered pool, refs is one for the store and one per checked-out
 * record; it outlives the store until every skb has completed. For the legacy pool,
 * refs is one for the store and one for every ubuf of the pool that has not been
 * freed to the cache, wherever it is (in an skb, in done, in stock): the pool
 * outlives the store and the ring for as long as an skb waits for an ACK.
 */
#define IO_OPAQUE_UBUF_POOL_MAX	128

struct io_opaque_ubuf_pool {
	struct magazine_depot depot;
	struct io_opaque_mag magazines;
	refcount_t refs;
	struct work_struct destroy_work;
	struct io_zcrx_ifq *maio;
	struct llist_head maio_deferred;
	struct irq_work maio_defer_work;
	struct tasklet_struct maio_defer_tasklet;
	struct llist_head data_deferred;
	struct llist_head tx_data_deferred;
	struct work_struct data_defer_work;
	struct llist_head done ____cacheline_aligned_in_smp;
	atomic_t nr;
	spinlock_t lock ____cacheline_aligned_in_smp;
	struct llist_node *stock;
	/* Fixed registered pool; legacy synthetic fixtures use done/stock. */
	struct io_opaque_ubuf *records;
	u32 capacity;
	bool fixed;
	bool closed;
};

/*
 * What a managed send hands to link_skb() through msg_ubuf: the ops, which
 * skb_zerocopy_iter_stream() finds link_skb() through, and what the send's store
 * gives the ubufs of the skbs that link_skb() makes: its pool and its flags. It
 * lives on the stack of io_opaque_send() for one tcp_sendmsg_locked().
 *
 * The flags are those of uarg: what the store adds to the flags of every ubuf
 * (io_opaque_ubuf_flags()), which is SKBFL_SHARED_FRAG if it binds a MAIO instance or
 * holds a page of one, else none. They are not in a field of their own, which would
 * make the struct larger, and the frame of io_opaque_send() with it. They reach no
 * shinfo from here: no skb is ever linked to this ubuf_info, because link_skb() gives
 * each skb a ubuf of its own, and skb_zcopy_set() then finds one there and does not
 * call skb_zcopy_init(). link_skb() reads them and puts them in the flags of the ubufs
 * it makes. They are not the pool's, because a store may have no pool.
 */
struct io_opaque_msg_ubuf {
	struct ubuf_info uarg;
	/* The pool of the send's store, for the ubufs of its skbs; or none. */
	struct io_opaque_ubuf_pool *pool;
	union {
		struct {
			const struct bio_vec *steal_base;
			u32 steal_nr;
			u32 steal_in;
			u32 steal_out;
		};
		struct {
			struct io_opaque_req *op;
			struct sock *sk;
			u32 pos;
		};
		struct {
			struct ubuf_info *data_uarg;
			struct io_opaque_data *data;
			u32 data_pos;
		};
	};
	bool exhausted;
	bool alloc_fail;
	bool maio_refs;
	bool pp_refs;
	bool stream;
	bool pin_data;
	bool can_steal;
	bool direct_data;
};

/* Evaluation tunables; module parameters, not ABI. */
extern unsigned long io_opaque_cache_bytes;
extern unsigned int io_opaque_unit_order;
extern unsigned int io_opaque_inline_compact_max;
extern bool io_opaque_copy_per_page;
extern unsigned int io_opaque_send_copy_max;
extern bool io_opaque_send_managed;

struct io_opaque_send_inline {
	struct file *file;
	u64 handle;
	u64 offset;
	u32 store_id;
	u32 length;
	u32 msg_flags;
	__be32 dst_addr;
	__be16 dst_port;
	u16 send_flags;
	bool rx_store;
};

#define IO_OPAQUE_SLOT_CACHE_MAX	32
#define IO_OPAQUE_SLOT_CACHE_BATCH	16

/*
 * Per-CPU handle slot cache. Cached indices remain marked used in store->objects
 * with slot->data == NULL and slot->generation < IO_OPAQUE_GENERATION_MAX so
 * reserve/free stay CPU-local (lockless for single-ring stores, per-CPU lock
 * for shared stores) without taking store->tables on the hot path.
 */
struct io_opaque_slot_cache {
	spinlock_t lock; /* Serializes cross-CPU drain/stat and shared-store access. */
	u32 count;
	s32 nr_objects_delta;
	u32 slots[IO_OPAQUE_SLOT_CACHE_MAX];
} ____cacheline_aligned_in_smp;

struct io_opaque_store {
	refcount_t refs;
	refcount_t users;
	struct io_uring_opaque_config config;
	/*
	 * Handles and candidates, and the pointers of the segments of the tables of handles,
	 * which are published with it held (io_opaque_table_grow()). A spinlock: nothing under
	 * it sleeps or allocates, and a version is put, a copy made, a socket locked and a
	 * segment made only after it is dropped. It is held for a time that the request
	 * bounds: what the admission of a send that consumes its object does under it is a
	 * lookup per entry, the segments its ranges span up to the limit, which it counts and
	 * stores in the request's block, and for each range a walk that the version's anchors
	 * keep to about two strides and a binary search. Attach and that admission take it
	 * with the socket owned, so a socket lock is never taken while holding it. Every
	 * change of a slot's version is made with it held, and a send that does not consume
	 * its object does not take it to read one (see io_opaque_pin()), but for the lookup
	 * that finds no version to take.
	 */
	spinlock_t tables;
	/*
	 * Where the pointers of the two tables and of their bitmaps were, before the tables grew
	 * in segments. Nothing reads or writes this. Its place is kept so that every field after
	 * it is where it was when the send path was measured (a70f5b29d), on the line it was on
	 * and beside the same fields: without it they are 32 bytes earlier, and the queue's tree,
	 * the locks of the queues and of the waiters and the flags that every send reads share
	 * lines with what is written under other locks, as they did not. The pointers of the
	 * segments are at the end, on lines that only a growth writes.
	 */
	unsigned long __hole[4];
	u32 object_cursor;
	u32 stream_cursor;
	u32 nr_objects;
	u32 nr_streams;
	struct rb_root txs;
	struct list_head txs_idle;
	u32 nr_txs_idle;
	struct user_struct *user;
	struct mm_struct *mm;
	struct mem_cgroup *memcg;
	struct obj_cgroup *objcg;
	/* Setup-owned external-retention charge, distinct from logical bytes. */
	u64 retention_charged;
	bool retention_reserved;
	/*
	 * The MAIO instance that the store binds, or NULL. A bound store keeps
	 * every byte in area pages. The store holds one reference to the
	 * instance until io_opaque_free(), which runs after the last backing is
	 * gone, so the area outlives all pages that a backing holds.
	 */
	struct io_zcrx_ifq *maio;
	/*
	 * Set once and never cleared: this store, which binds no instance, has kept a page
	 * of the area of a MAIO instance (io_opaque_retain()), because it captured from a
	 * queue that an instance owns. The process that maps the area can write that page,
	 * as it can write the pages of a bound store, so the managed sends of this store
	 * are marked as theirs are (io_opaque_send_ubuf_flags()). The mark is the store's,
	 * not the object's, as the binding is. Set by the capture, with send_ubuf_flags,
	 * which the sends read and the capture asks. This is the record that the tests
	 * hold send_ubuf_flags to.
	 */
	bool maio_pages;
	/*
	 * In the padding after maio_pages, which is where it shares a line with bytes, as the
	 * mode check reads both. extents is eight bytes now, and the place it left would have
	 * moved ubuf_pool, wait_lock and tx_lock and all after them.
	 */
	atomic_t memory_mode;
	atomic64_t bytes;
	atomic64_t copied;
	atomic64_t compacted;
	atomic64_t compactions;
	atomic64_t framing;
	atomic64_t framing_copied;
	/* Framing held in the reply reserve, outside bytes. */
	atomic64_t reserve_framing;
	/*
	 * Separate transient_lock/transient_seq/transient from bytes and extents so
	 * framing/handoff/serialized-release serialization never false-shares with
	 * hot byte-budget atomics or extent accounting.
	 */
	spinlock_t transient_lock ____cacheline_aligned_in_smp;
	seqcount_spinlock_t transient_seq;
	/*
	 * Charged in bytes but not payload held: unpublished compaction copies
	 * and framing in ordinary capacity. Watermarks subtract it. Changes
	 * that move bytes and transient together are one seqcount write.
	 */
	atomic64_t transient;
	/*
	 * Extent records alive: a count, for STAT and the leak check when the store is freed. Not
	 * a limit. The records are bounded as the pages are, by being charged to bytes.
	 */
	struct percpu_counter extents ____cacheline_aligned_in_smp;
	/* Completed ubufs of managed sends, for the next skbs; none if there was no memory. */
	struct io_opaque_ubuf_pool *ubuf_pool;
	/* Budget waiters and remote wakeup/cancellation arbitration. */
	spinlock_t wait_lock;
	/*
	 * TX queues: the tree, every queue's requests and failed flag. Never with tables;
	 * after the socket, which an inline send owns when it joins.
	 */
	spinlock_t tx_lock;
	struct list_head budget_waits;
	struct list_head copies;
	/* One dispatcher serializes manual and automatic copies. */
	struct delayed_work compact_work;
	struct delayed_work retry_work;
	struct list_head candidates;
	struct io_uring_opaque_policy policy;
	/* Counts policy changes; a walk of the table that is overtaken by another stops. */
	u32 policy_seq;
	u64 tokens;
	unsigned long token_time;
	unsigned long auto_at;
	int dead;
	/*
	 * What the managed sends add to the flags of every ubuf (io_opaque_ubuf_flags()):
	 * SKBFL_SHARED_FRAG if the store binds a MAIO instance or holds a page of one
	 * (maio || maio_pages), else none, as the one byte that a send reads
	 * (io_opaque_send_ubuf_flags()). Set when the store is made, if it binds an
	 * instance, and by the capture that first keeps an area page
	 * (io_opaque_note_area_page()); never cleared. It is in the padding after dead,
	 * which a send reads on entry: no field moved for it, and no line is read for it.
	 */
	u8 send_ubuf_flags;
	struct io_opaque_unit_cache cache;
	struct io_opaque_inventory *inventory;
	struct io_opaque_inventory *dense_inventory;
	unsigned long memlock_pages;
	/*
	 * The segments of the table of objects and of the table of streams, in lines of their own
	 * at the end: they are written during store setup and read by a send lookup under tables.
	 * A segment is NULL
	 * until it is added; they are added in order, so those that exist are the first ones.
	 */
	struct io_opaque_seg __rcu *objects[IO_OPAQUE_SEGS] ____cacheline_aligned_in_smp;
	struct io_opaque_seg __rcu *streams[IO_OPAQUE_SEGS];
	/*
	 * Used only by KUnit's legacy synthetic table-growth fixtures. Published stores are fixed.
	 */
	struct mutex grow;
	/* One serialized pair is shared by ring and worker contexts. */
	spinlock_t version_lock;
	struct magazine_depot version_depot;
	struct magazine_user version_user;
	struct io_opaque_mag version_magazines;
	struct io_opaque_data *versions;
	u32 nr_versions;
	spinlock_t chunk_lock;
	struct magazine_depot chunk_depot;
	struct magazine_user chunk_user;
	struct io_opaque_mag chunk_magazines;
	void *chunk_pool;
	u32 nr_chunk_pool;
	struct io_opaque_handoff *handoff_pool;
	struct list_head handoff_free;
	u32 nr_handoffs;
	u32 free_handoffs;
	/* TX queues are shared by all rings of the store, serialized by tx_lock. */
	struct magazine_depot tx_depot;
	struct magazine_user tx_user;
	struct io_opaque_tx *tx_pool;
	u32 nr_tx_pool;
	/* Count of sockets with active TX queues (parked/in-progress multi-step sends). */
	atomic_t tx_active;
	/* Count of active background slot writers (compaction work). */
	atomic_t bg_writers;
	/* Published stores never grow either slot table. */
	bool fixed_tables;
	/* Immutable GC hints, computed at setup; keep measured send fields unmoved. */
	u64 gc_low_credit;
	u32 gc_retire_threshold;
	/* Existing area GC lock owns these; pending versions supply the store pins. */
	u32 gc_pending;
	struct list_head gc_pressure;
	u8 gc_credit_sample;
	bool gc_low;
	/* Non-NULL only for a new, unexportable single-ring capture store. */
	struct io_opaque_rx *rx;
	/* Per-CPU slot index cache and single-ring lockless handle fast path. */
	struct io_opaque_slot_cache __percpu *slot_cache;
	atomic_t ever_shared;
};

int io_opaque_handoffs_init(struct io_opaque_store *store, u32 nr_roots);
struct io_opaque_handoff *io_opaque_handoff_pool_alloc(u32 nr);
void io_opaque_handoffs_free(struct io_opaque_store *store);
struct io_opaque_handoff *io_opaque_handoff_get(struct io_opaque_store *store);
void io_opaque_handoff_put(struct io_opaque_store *store, struct io_opaque_handoff *handoff);
void io_opaque_release_prepare(struct io_opaque_store *store, struct io_opaque_backing *backing);
void io_opaque_release_unprepare(struct io_opaque_store *store, struct io_opaque_backing *backing);

/* The index in the table that a handle carries. */
static inline u32 io_opaque_index(u64 handle)
{
	return handle & IO_OPAQUE_INDEX_MASK;
}

/*
 * The slot of @index in the table of objects or of streams, or NULL where the table has no
 * segment for it, which ends a walk of the table. A segment is never freed before the store,
 * so a slot that is found stays valid for as long as the store is; whether it is meaningful
 * is for the caller's lock: tables for what a slot holds.
 *
 * The segment pointers are read through a pointer to the first, not by the array's name: the
 * index is split below IO_OPAQUE_SEGS by construction, which the compiler cannot show, and a
 * kernel built with UBSAN's bounds checks would test it, on the path of every send.
 */
static inline struct io_opaque_slot *io_opaque_slot_at(struct io_opaque_store *store, u64 index)
{
	struct io_opaque_seg __rcu **segs = store->objects;
	struct io_opaque_seg *seg;
	u32 off;

	if (index > U32_MAX)
		return NULL;
	seg = rcu_dereference_raw(segs[io_opaque_seg_split(index, &off)]);
	return seg ? &seg->object[off] : NULL;
}

static inline struct io_opaque_stream_slot *io_opaque_stream_slot_at(struct io_opaque_store *store,
								     u64 index)
{
	struct io_opaque_seg __rcu **segs = store->streams;
	struct io_opaque_seg *seg;
	u32 off;

	if (index > U32_MAX)
		return NULL;
	seg = rcu_dereference_raw(segs[io_opaque_seg_split(index, &off)]);
	return seg ? &seg->stream[off] : NULL;
}

/*
 * The slot that @handle names, with tables held, or NULL if it names none now: no handle, no
 * segment for its index, or another generation. This is io_opaque_lookup() with its body in the
 * caller. The sends that consume what they name (LAST) look in the hold of tables, which every
 * other send waits for, and they do not pay a call and its frame there.
 */
static __always_inline struct io_opaque_slot *io_opaque_lookup_inline(struct io_opaque_store *store,
								      u64 handle)
{
	struct io_opaque_slot *slot;

	lockdep_assert_held(&store->tables);
	if (!handle)
		return NULL;
	slot = io_opaque_slot_at(store, io_opaque_index(handle));
	if (!slot || READ_ONCE(slot->generation) != handle >> IO_OPAQUE_INDEX_BITS)
		return NULL;
	return slot;
}

/*
 * Single-ring inline lookup when ctx->uring_lock serializes all table
 * mutations (store->users == 1 and no background compaction running).
 */
static __always_inline struct io_opaque_data *
io_opaque_lookup_data_unlocked(struct io_opaque_store *store, u64 handle)
{
	struct io_opaque_slot *slot;

	if (unlikely(!handle))
		return NULL;
	slot = io_opaque_slot_at(store, io_opaque_index(handle));
	if (unlikely(!slot || READ_ONCE(slot->generation) != handle >> IO_OPAQUE_INDEX_BITS))
		return NULL;
	return READ_ONCE(slot->data);
}

/*
 * Walk the slots of a table in order, to the end of the last segment that it has when the walk
 * gets there. @i is a u64, so that a table with every segment, which ends at the last index a
 * handle can carry, ends the walk as well.
 */
#define io_opaque_for_each_slot(store, i, slot) \
	for ((i) = 0; ((slot) = io_opaque_slot_at((store), (i))); (i)++)
#define io_opaque_for_each_stream_slot(store, i, slot) \
	for ((i) = 0; ((slot) = io_opaque_stream_slot_at((store), (i))); (i)++)

/* Locked-memory pages reserved for the unit cache at registration. */
static inline unsigned long io_opaque_cache_pages(struct io_opaque_store *store)
{
	return (unsigned long)store->cache.limit << store->cache.order;
}

/* The count of extent records as IORING_OPAQUE_STAT reports it: the field is 32 bits. */
static inline u32 io_opaque_stat_extents(struct io_opaque_store *store)
{
	if (!percpu_counter_initialized(&store->extents))
		return 0;
	return min_t(u64, percpu_counter_sum_positive(&store->extents), U32_MAX);
}

bool io_opaque_charge(struct io_opaque_store *store, u64 bytes, bool rx);
void io_opaque_uncharge(struct io_opaque_store *store, u64 bytes);
bool io_opaque_charge_transient(struct io_opaque_store *store, u64 bytes, u64 limit);
void io_opaque_release_transient(struct io_opaque_store *store, u64 uncharge,
				 u64 transient);
bool io_opaque_charge_frame(struct io_opaque_store *store, u64 bytes, bool *reserved);
void io_opaque_uncharge_frame(struct io_opaque_store *store, u64 bytes, bool reserved);
int io_opaque_memory_mode(struct io_opaque_store *store);

static inline u64 io_opaque_rx_limit(struct io_opaque_store *store)
{
	return store->config.hard_limit - store->config.compact_headroom -
	       store->config.reply_reserve;
}

/* Flags of io_opaque_extent_new(). */
#define IO_OPAQUE_EXT_RESERVED	BIT(0)	/* the caller charged the store for the page already */
#define IO_OPAQUE_EXT_NO_MEMCG	BIT(1)	/* another owner accounts for the memory */
#define IO_OPAQUE_EXT_COVERED	BIT(2)	/* the caller charged the store for the chunk too */

/*
 * How the capture holds the page of a new backing. AREA and POOL exist only for
 * a store that binds a MAIO instance, and PP only for one that does not.
 */
enum io_opaque_hold {
	/* A page reference, taken here. */
	IO_OPAQUE_HOLD_PAGE,
	/*
	 * A page pool fragment reference, taken here, to a page that a page
	 * pool owns, in an skb that is marked for recycling.
	 */
	IO_OPAQUE_HOLD_PP,
	/*
	 * A page reference to an area page, taken here, when no pool reference
	 * is possible. Either no pool of the instance owns the page, or the skb
	 * holds only a page reference to it. The page is an outsider page for
	 * the area. For example, the process may have passed it to a send as
	 * user memory, and the send came back over loopback. The bytes are
	 * visible through the mapping, so the backing counts as in the area.
	 * If a pool owns the page when it returns, the instance parks the page
	 * in limbo until this reference ends.
	 */
	IO_OPAQUE_HOLD_AREA,
	/*
	 * A pool reference to an area page, taken here. A pool of the instance
	 * owns the page.
	 */
	IO_OPAQUE_HOLD_POOL,
	/*
	 * A copy page. The reference of the caller passes to the backing. The
	 * page is a page of the area if the store binds an instance.
	 */
	IO_OPAQUE_HOLD_COPY,
};

#define IO_OPAQUE_CHAIN_END U32_MAX

static inline struct io_opaque_extent *
io_opaque_chain_at(const struct io_opaque_data *data, u32 index)
{
	struct io_opaque_chunk *pool;

	if (!data->chain_store || !data->chain_store->chunk_pool ||
	    index >= data->chain_store->nr_chunk_pool)
		return NULL;
	pool = data->chain_store->chunk_pool;
	return &pool[index].extent;
}

int io_opaque_chain_validate(const struct io_opaque_data *data);
int io_opaque_block_source_check(const struct io_opaque_data *data);
bool io_opaque_content_stable(const struct io_opaque_data *data);
struct io_opaque_req *io_opaque_req_alloc(struct io_kiocb *req,
		struct io_opaque_store *store, u32 id, u16 cmd);
int io_opaque_slot_reserve(struct io_opaque_req *op);
void io_opaque_slot_unreserve(struct io_opaque_req *op);
void io_opaque_create_release(struct io_opaque_req *op);
int io_opaque_publish_locked(struct io_opaque_req *op, u64 *object_flags);
bool io_opaque_block_consume(struct io_opaque_req *op);

static inline struct io_opaque_extent *io_opaque_data_first(const struct io_opaque_data *data)
{
	if (data->extent_indexed)
		return io_opaque_chain_at(data, data->first);
	return list_empty(&data->extents) ? NULL :
		list_entry(data->extents.next, struct io_opaque_extent, list);
}

static inline struct io_opaque_extent *
io_opaque_data_next(const struct io_opaque_data *data, struct io_opaque_extent *extent)
{
	if (data->extent_indexed)
		return io_opaque_chain_at(data, extent->next);
	return list_is_last(&extent->list, &data->extents) ? NULL :
		list_next_entry(extent, list);
}

struct io_opaque_extent *io_opaque_extent_new(struct io_opaque_store *store,
					      struct page *page, u32 offset,
					      u32 length, u64 start,
					      unsigned int flags);
struct io_opaque_data *io_opaque_data_new_owned(struct io_opaque_store *store,
					       struct io_opaque_registration *registration);
struct io_opaque_extent *io_opaque_extent_new_owned(
	struct io_opaque_store *store, struct io_opaque_registration *registration,
	struct page *page, u32 offset, u32 length, u64 start, unsigned int flags);
struct io_opaque_data *io_opaque_data_new(struct io_opaque_store *store);
void io_opaque_builder_index_init(struct io_opaque_store *store, struct io_opaque_data *data);
void io_opaque_builder_index_append(struct io_opaque_store *store, struct io_opaque_data *data,
				    struct io_opaque_extent *extent);
int io_opaque_versions_init(struct io_opaque_store *store, u32 nr);
void io_opaque_versions_free(struct io_opaque_store *store);
void io_opaque_data_put(struct io_opaque_store *store,
			struct io_opaque_data *data);
int io_opaque_vector(struct io_opaque_store *store, struct io_opaque_data *data, bool force,
		     u64 *reserved);
u64 io_opaque_vector_bytes(u32 nr);
struct page *io_opaque_owned_page(unsigned int *order);
void io_opaque_unit_cache_init(struct io_opaque_store *store, u32 limit, u32 order);
void io_opaque_unit_cache_setup(struct io_opaque_store *store);
void io_opaque_unit_put(struct io_opaque_store *store, struct page *page);
int io_opaque_inventory_init(struct io_opaque_store *store, u64 nr);
void io_opaque_inventory_destroy(struct io_opaque_store *store);
struct page *io_opaque_inventory_take(struct io_opaque_store *store);
int io_opaque_dense_inventory_init(struct io_opaque_store *store, u64 nr, u32 order);
struct page *io_opaque_inventory_take_order(struct io_opaque_store *store, u32 order);
unsigned int io_opaque_inventory_take_bulk_order(struct io_opaque_store *store,
		u32 order, struct page **pages, unsigned int nr);
unsigned int io_opaque_inventory_take_bulk(struct io_opaque_store *store,
		struct page **pages, unsigned int nr);
void io_opaque_unit_drain(struct io_opaque_store *store);
struct page *io_opaque_dest_page(struct io_opaque_store *store, u64 pages_left,
				 unsigned int *order);
u64 io_opaque_handle(u32 index, u64 generation);
struct io_opaque_slot *io_opaque_lookup(struct io_opaque_store *store,
					u64 handle);

/* The version that @slot holds, for a caller that holds tables, which is what changes it. */
static inline struct io_opaque_data *io_opaque_slot_data(struct io_opaque_store *store,
							 const struct io_opaque_slot *slot)
{
	lockdep_assert_held(&store->tables);
	return slot->data;
}

void io_opaque_wait(struct io_opaque_req *op, enum io_opaque_phase phase);
void io_opaque_queue_ready(struct io_opaque_req *op, int result);
int io_opaque_compact_build(struct io_opaque_req *op);
int io_opaque_handoff_reserve(struct io_opaque_req *op, u64 charge);
void io_opaque_handoff_settle(struct io_opaque_req *op);
void io_opaque_handoff_wait(struct io_opaque_handoff *handoff);
int io_opaque_compact_publish(struct io_opaque_req *op);
void io_opaque_compact_before_publish(struct io_opaque_req *op);
void io_opaque_compact_after_publish(struct io_opaque_req *op);
void io_opaque_compact_end(struct io_opaque_req *op);
void io_opaque_compact_work(struct work_struct *work);
int io_opaque_compact_start(struct io_opaque_req *op);
int io_opaque_set_policy(struct io_opaque_req *op);
struct io_opaque_ubuf_pool *io_opaque_ubuf_pool_fixed(u32 nr);
struct io_opaque_ubuf_pool *io_opaque_ubuf_pool_rx_create(struct io_ring_ctx *ctx,
							  u32 zcrx_id, bool mapped);
bool io_opaque_send_direct(const struct sock *sk);
int io_opaque_tcp_send_bvec(struct io_opaque_store *store, struct sock *sk,
			    struct msghdr *msg, bool zero_copy, bool maio_refs,
			    bool pp_refs, const struct bio_vec *steal_base,
			    u32 steal_nr, u32 steal_in, u32 *steal_out);
int io_opaque_udp_send_bvec(struct io_opaque_store *store, struct sock *sk,
			    struct msghdr *msg, bool zero_copy, bool maio_refs,
			    bool pp_refs, const struct bio_vec *steal_base,
			    u32 steal_nr, u32 steal_in, u32 *steal_out,
			    bool *copied);

#endif
