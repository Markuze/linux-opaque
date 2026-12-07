/* SPDX-License-Identifier: MIT */
/*
 * The store's index: key -> entry {value, flags, expiry, cas}, with an LRU
 * list for eviction. Values are libdp values; the index owns one reference
 * per entry, and every staged send takes its own (DESIGN.md section 3.5).
 * Single-threaded.
 */
#ifndef OKVS_INDEX_H
#define OKVS_INDEX_H

#include <stdbool.h>
#include <stdint.h>

struct dp_value;
struct kv_index;
struct kv_entry;

/* A snapshot owns one value reference, independent of the entry's lifetime. */
struct kv_snapshot {
	struct dp_value *value;
	uint64_t bytes, cas;
	uint32_t flags;
};

enum kv_mode { KV_SET, KV_ADD, KV_REPLACE };

/* nbuckets rounds up to a power of two; the table grows by itself. */
struct kv_index *kv_index_new(uint32_t nbuckets);
/* Optional ownership observer. Set on an empty index before first publish.
 * Called immediately before each consumed reference is put, including failed
 * publishes and unlinked victim release. The callback must not put v itself.
 * It observes immutable values, not mutable entries; it must outlive victims. */
void kv_index_set_drop(struct kv_index *idx, void (*drop)(struct dp_value *v));
/* Paired completion after the consumed reference has been put. Set alongside
 * the observer, before the first publish. */
void kv_index_set_drop_done(struct kv_index *idx, void (*done)(void));
/* What an entry whose value is in userspace memory (dp_value_buf() != NULL) costs beyond its bytes: its records and
 * the allocator's overhead. kv_charge() counts it (the caller adds it to kv_entry_bytes() for an entry that is
 * not kv_entry_kern()); kv_bytes() and kv_entry_bytes() do not. Set on an empty index. 0 (the default): the
 * charge is the bytes. */
void kv_index_set_copy_overhead(struct kv_index *idx, uint32_t bytes);
/* Releases every entry's value reference. */
void kv_index_free(struct kv_index *idx);

/* NULL if absent or expired at now (an expired entry is removed and released). Moves the entry to the LRU head. */
struct kv_entry *kv_lookup(struct kv_index *idx, const char *key, uint16_t klen, int64_t now);

/* Caller serializes all index operations. Acquire the snapshot while holding
 * that same lock; release its value after use with dp_value_put(). Cross-thread
 * use additionally requires libdp's shared-value lifetime support. */
bool kv_lookup_snapshot(struct kv_index *idx, const char *key, uint16_t klen,
			int64_t now, struct kv_snapshot *out);

/*
 * Publish a value under key. Consumes one reference on v in every outcome.
 * exptime_abs is absolute seconds, 0 never, -1 already expired (publishes
 * nothing and releases v). Returns 0, -EEXIST (KV_ADD and present),
 * -ENOENT (KV_REPLACE and absent) or -ENOMEM. A replaced entry's old value
 * reference is released. *cas receives the new entry's cas.
 */
int kv_publish(struct kv_index *idx, const char *key, uint16_t klen, uint32_t flags,
	       int64_t exptime_abs, struct dp_value *v, enum kv_mode mode, int64_t now,
	       uint64_t *cas);
/* As kv_publish with KV_SET, but only if the entry's cas equals cas_expected: 0, -EEXIST (cas differs), -ENOENT. */
int kv_cas(struct kv_index *idx, const char *key, uint16_t klen, uint32_t flags,
	   int64_t exptime_abs, struct dp_value *v, uint64_t cas_expected, int64_t now,
	   uint64_t *cas);

int kv_delete(struct kv_index *idx, const char *key, uint16_t klen);		/* 0 or -ENOENT */
/* Expiry check and delete are one externally serialized operation. */
int kv_delete_at(struct kv_index *idx, const char *key, uint16_t klen, int64_t now);
int kv_touch(struct kv_index *idx, const char *key, uint16_t klen, int64_t exptime_abs, int64_t now);
/* Remove every entry (flush_all with no delay). */
void kv_flush(struct kv_index *idx);

/* Unlink and return the entry to evict, or NULL: the least recently used of the entries whose value is forwarding-only
 * (DP_EV_FORWARD_ONLY, which the kernel does not compact), and, with none of those, the least recently used entry. O(1): the
 * index keeps the forwarding-only entries in a list of their own, in the order of the LRU. The caller releases it. */
struct kv_entry *kv_lru_victim(struct kv_index *idx);
/* As kv_lru_victim, but the least recently used entry whose value the kernel holds (dp_value_buf() is NULL),
 * in plain LRU order (the forwarding-only preference is for bytes, and is not applied). Those are the entries
 * that hold the store's extents; the others, in okvs's memory, hold none. O(1): the index keeps them in a list
 * of their own, in the order of the LRU. NULL if there is none. */
struct kv_entry *kv_lru_victim_kern(struct kv_index *idx);
/* Release an unlinked entry: drops the index's value reference, frees the entry. */
void kv_entry_release(struct kv_entry *e);

/* Entry accessors; valid while the entry is in the index or unlinked but not released. */
struct dp_value *kv_entry_value(const struct kv_entry *e);
uint32_t kv_entry_flags(const struct kv_entry *e);
uint64_t kv_entry_cas(const struct kv_entry *e);
uint64_t kv_entry_bytes(const struct kv_entry *e);
bool kv_entry_kern(const struct kv_entry *e);		/* the kernel holds the value */
const char *kv_entry_key(const struct kv_entry *e, uint16_t *klen);

/*
 * The pages a value of len bytes holds in the kernel's store, by the model okvs charges it by: a page for each 4096 bytes and
 * one for the part page at the ends (len / 4096 + 1; a value of 0 bytes is a copy). The kernel's count is higher or lower by
 * how the NIC delivers the bytes, and okvs corrects the model by the store's own STAT (okvs.c, kern_charge).
 */
#define KV_KERN_PAGE	4096u
static inline uint64_t kv_kern_pages_of(uint64_t len)
{
	return len / KV_KERN_PAGE + 1;
}

/* Totals. */
uint64_t kv_bytes(const struct kv_index *idx);	/* sum of value lengths */
uint64_t kv_charge(const struct kv_index *idx);	/* ... and for the entries whose value is in userspace memory, their overhead */
uint32_t kv_items(const struct kv_index *idx);
uint32_t kv_kern_items(const struct kv_index *idx);	/* the entries whose value the kernel holds */
uint32_t kv_fwd_items(const struct kv_index *idx);	/* ... the entries whose value is forwarding-only (the ones kv_lru_victim takes first) */
uint64_t kv_kern_bytes(const struct kv_index *idx);	/* ... the sum of their lengths (kv_charge() counts it as bytes) */
uint64_t kv_kern_pages(const struct kv_index *idx);	/* ... and of kv_kern_pages_of() of them */
uint64_t kv_evictions(const struct kv_index *idx);

#endif
