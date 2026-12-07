// SPDX-License-Identifier: MIT
/*
 * The store's index (DESIGN.md section 4.5, okvs/index.h is normative).
 * Chained hash table with intrusive LRU. The index owns one value reference
 * per entry; every staged send takes its own. Expiry is lazy on lookup.
 * Single-threaded.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "../libdp/dp.h"
#include "index.h"

struct kv_entry {
	struct kv_entry *hnext;		/* hash chain, newest first */
	struct kv_entry *lru_prev, *lru_next;	/* head = most recently used */
	struct kv_entry *kern_prev, *kern_next;	/* the same order, of the entries the kernel holds only */
	struct kv_entry *fwd_prev, *fwd_next;	/* the same order, of the entries holding forwarding-only values only */
	struct dp_value *v;
	void (*drop)(struct dp_value *v);
	void (*drop_done)(void);
	uint64_t cas;
	uint64_t bytes;
	int64_t exptime;		/* absolute seconds; 0 = never */
	uint32_t flags;
	uint16_t klen;
	bool kern;			/* the kernel holds the value (dp_value_buf() is NULL): it is on the kern list */
	bool fwd;			/* the value is forwarding-only (DP_EV_FORWARD_ONLY): it is on the fwd list */
	char key[];			/* klen bytes, not NUL-terminated */
};

struct kv_index {
	void (*drop)(struct dp_value *v);
	void (*drop_done)(void);
	struct kv_entry **buckets;
	uint32_t nbuckets;		/* power of two */
	uint32_t count;
	uint64_t cas_next;
	uint64_t bytes_total;
	uint64_t charge_total;		/* bytes_total and the overhead of the entries in userspace memory */
	uint64_t kern_bytes, kern_pages;	/* the entries the kernel holds: their lengths, and the pages of them (kv_kern_pages_of) */
	uint32_t copy_overhead;
	uint64_t evictions;
	struct kv_entry *lru_head, *lru_tail;
	struct kv_entry *kern_head, *kern_tail;
	uint32_t kern_count;
	struct kv_entry *fwd_head, *fwd_tail;
	uint32_t fwd_count;
};

void kv_index_set_drop(struct kv_index *idx, void (*drop)(struct dp_value *v))
{
	idx->drop = drop;
}

void kv_index_set_drop_done(struct kv_index *idx, void (*done)(void))
{
	idx->drop_done = done;
}

void kv_index_set_copy_overhead(struct kv_index *idx, uint32_t bytes)
{
	idx->copy_overhead = bytes;
}

/* Whether the kernel holds v: the payload is in no buffer of userspace (dp.h). */
static bool kv_value_kern(const struct dp_value *v)
{
	return dp_value_buf(v) == NULL;
}

static uint64_t kv_charge_of(const struct kv_index *idx, const struct kv_entry *e)
{
	return e->bytes + (e->kern ? 0 : idx->copy_overhead);
}

/* e enters (add) or leaves the totals of the entries the kernel holds. */
static void kv_kern_account(struct kv_index *idx, const struct kv_entry *e, bool add)
{
	if (!e->kern)
		return;
	if (add) {
		idx->kern_bytes += e->bytes;
		idx->kern_pages += kv_kern_pages_of(e->bytes);
	} else {
		idx->kern_bytes -= e->bytes;
		idx->kern_pages -= kv_kern_pages_of(e->bytes);
	}
}

static void kv_put(struct kv_index *idx, struct dp_value *v)
{
	if (idx->drop)
		idx->drop(v);
	dp_value_put(v);
	if (idx->drop_done)
		idx->drop_done();
}

/* FNV-1a, 64 bit. */
static uint64_t kv_hash(const char *key, uint16_t klen)
{
	uint64_t h = 14695981039346656037ull;
	uint16_t i;

	for (i = 0; i < klen; i++) {
		h ^= (unsigned char)key[i];
		h *= 1099511628211ull;
	}
	return h;
}

/* An entry is expired when its nonzero expiry time has passed. exptime < 0
 * means already expired. */
static bool kv_expired(const struct kv_entry *e, int64_t now)
{
	return e->exptime != 0 && e->exptime <= now;
}

/* DESIGN.md 4.5: forwarding-only values are ordinary entries evicted first. The kernel does not compact them, and the mark is
 * fixed when the take completes. dp_value_flags() is the existing libdp API; no public header changes. */
static bool kv_value_fwd(const struct dp_value *v)
{
	return (dp_value_flags(v) & DP_EV_FORWARD_ONLY) != 0;
}

struct kv_index *kv_index_new(uint32_t nbuckets)
{
	struct kv_index *idx = calloc(1, sizeof(*idx));

	if (!idx)
		return NULL;
	{
		uint32_t p = 16;

		while (p < nbuckets)
			p <<= 1;		/* round up to a power of two */
		nbuckets = p;
	}
	idx->nbuckets = nbuckets;
	idx->buckets = calloc(nbuckets, sizeof(*idx->buckets));
	if (!idx->buckets) {
		free(idx);
		return NULL;
	}
	idx->cas_next = 1;
	return idx;
}

static void kv_lru_unlink(struct kv_index *idx, struct kv_entry *e)
{
	if (e->lru_prev)
		e->lru_prev->lru_next = e->lru_next;
	else
		idx->lru_head = e->lru_next;
	if (e->lru_next)
		e->lru_next->lru_prev = e->lru_prev;
	else
		idx->lru_tail = e->lru_prev;
	e->lru_prev = e->lru_next = NULL;
	if (e->kern) {
		if (e->kern_prev)
			e->kern_prev->kern_next = e->kern_next;
		else
			idx->kern_head = e->kern_next;
		if (e->kern_next)
			e->kern_next->kern_prev = e->kern_prev;
		else
			idx->kern_tail = e->kern_prev;
		e->kern_prev = e->kern_next = NULL;
		idx->kern_count--;
	}
	if (e->fwd) {
		if (e->fwd_prev)
			e->fwd_prev->fwd_next = e->fwd_next;
		else
			idx->fwd_head = e->fwd_next;
		if (e->fwd_next)
			e->fwd_next->fwd_prev = e->fwd_prev;
		else
			idx->fwd_tail = e->fwd_prev;
		e->fwd_prev = e->fwd_next = NULL;
		idx->fwd_count--;
	}
}

static void kv_lru_push_head(struct kv_index *idx, struct kv_entry *e)
{
	e->lru_prev = NULL;
	e->lru_next = idx->lru_head;
	if (idx->lru_head)
		idx->lru_head->lru_prev = e;
	idx->lru_head = e;
	if (!idx->lru_tail)
		idx->lru_tail = e;
	if (e->kern) {
		e->kern_prev = NULL;
		e->kern_next = idx->kern_head;
		if (idx->kern_head)
			idx->kern_head->kern_prev = e;
		idx->kern_head = e;
		if (!idx->kern_tail)
			idx->kern_tail = e;
		idx->kern_count++;
	}
	if (e->fwd) {
		e->fwd_prev = NULL;
		e->fwd_next = idx->fwd_head;
		if (idx->fwd_head)
			idx->fwd_head->fwd_prev = e;
		idx->fwd_head = e;
		if (!idx->fwd_tail)
			idx->fwd_tail = e;
		idx->fwd_count++;
	}
}

static void kv_hash_unlink(struct kv_index *idx, struct kv_entry *e)
{
	struct kv_entry **pp = &idx->buckets[kv_hash(e->key, e->klen) & (idx->nbuckets - 1)];

	while (*pp != e)
		pp = &(*pp)->hnext;
	*pp = e->hnext;
	e->hnext = NULL;
}

/* Drop an entry that is in both the table and the LRU list. */
static void kv_remove(struct kv_index *idx, struct kv_entry *e)
{
	kv_hash_unlink(idx, e);
	kv_lru_unlink(idx, e);
	idx->count--;
	idx->bytes_total -= e->bytes;
	idx->charge_total -= kv_charge_of(idx, e);
	kv_kern_account(idx, e, false);
}

static int kv_grow(struct kv_index *idx)
{
	uint32_t nb = idx->nbuckets * 2;
	struct kv_entry **b = calloc(nb, sizeof(*b));
	uint32_t i;

	if (!b)
		return -ENOMEM;		/* keep the old table; it still works */
	for (i = 0; i < idx->nbuckets; i++) {
		struct kv_entry *e = idx->buckets[i];

		while (e) {
			struct kv_entry *next = e->hnext;
			uint32_t h = (uint32_t)(kv_hash(e->key, e->klen) & (nb - 1));

			e->hnext = b[h];
			b[h] = e;
			e = next;
		}
	}
	free(idx->buckets);
	idx->buckets = b;
	idx->nbuckets = nb;
	return 0;
}

void kv_index_free(struct kv_index *idx)
{
	uint32_t i;

	if (!idx)
		return;
	for (i = 0; i < idx->nbuckets; i++) {
		struct kv_entry *e = idx->buckets[i];

		while (e) {
			struct kv_entry *next = e->hnext;

			kv_entry_release(e);
			e = next;
		}
	}
	free(idx->buckets);
	free(idx);
}

/* The entry for key, or NULL; expired entries are removed and released. */
static struct kv_entry *kv_find(struct kv_index *idx, const char *key,
				uint16_t klen, int64_t now)
{
	struct kv_entry *e = idx->buckets[kv_hash(key, klen) & (idx->nbuckets - 1)];

	while (e) {
		if (e->klen == klen && memcmp(e->key, key, klen) == 0) {
			if (kv_expired(e, now)) {
				kv_remove(idx, e);
				kv_entry_release(e);
				return NULL;
			}
			kv_lru_unlink(idx, e);
			kv_lru_push_head(idx, e);
			return e;
		}
		e = e->hnext;
	}
	return NULL;
}

struct kv_entry *kv_lookup(struct kv_index *idx, const char *key, uint16_t klen,
			   int64_t now)
{
	return kv_find(idx, key, klen, now);
}

bool kv_lookup_snapshot(struct kv_index *idx, const char *key, uint16_t klen,
			int64_t now, struct kv_snapshot *out)
{
	struct kv_entry *e = kv_find(idx, key, klen, now);

	if (!e) {
		*out = (struct kv_snapshot){0};
		return false;
	}
	dp_value_get(e->v);
	*out = (struct kv_snapshot){ .value = e->v, .bytes = e->bytes,
		.cas = e->cas, .flags = e->flags };
	return true;
}

/*
 * Publish for every mode. Consumes one reference on v in every outcome, so
 * the caller never puts v itself. An exptime_abs of -1 publishes nothing and
 * removes any replaced entry (the key ends up absent, as memcached's lazy
 * expiry of an already-expired store would leave it).
 */
static int kv_publish_common(struct kv_index *idx, const char *key, uint16_t klen,
			     uint32_t flags, int64_t exptime_abs, struct dp_value *v,
			     enum kv_mode mode, uint64_t cas_expected, bool check_cas,
			     int64_t now, uint64_t *cas)
{
	struct kv_entry *e = kv_find(idx, key, klen, now);
	uint64_t new_cas;

	if (check_cas && !e) {
		kv_put(idx, v);
		return -ENOENT;
	}
	if (mode == KV_ADD && e) {
		kv_put(idx, v);
		return -EEXIST;
	}
	if (mode == KV_REPLACE && !e) {
		kv_put(idx, v);
		return -ENOENT;
	}
	if (check_cas && e && e->cas != cas_expected) {
		kv_put(idx, v);
		return -EEXIST;
	}

	if (exptime_abs < 0) {
		/* Publish nothing. A replaced key must disappear. */
		if (e) {
			kv_remove(idx, e);
			kv_entry_release(e);
		}
		kv_put(idx, v);
		return 0;
	}

	new_cas = ++idx->cas_next;
	if (e) {
		idx->bytes_total -= e->bytes;
		idx->charge_total -= kv_charge_of(idx, e);
		kv_kern_account(idx, e, false);
		kv_lru_unlink(idx, e);		/* the new value may be of the other kinds: it is at the head of all its lists */
		kv_put(idx, e->v);
		e->v = v;
		e->kern = kv_value_kern(v);
		e->fwd = kv_value_fwd(v);
		kv_lru_push_head(idx, e);
		e->bytes = dp_value_len(v);
		e->flags = flags;
		e->exptime = exptime_abs;
		e->cas = new_cas;
		idx->bytes_total += e->bytes;
		idx->charge_total += kv_charge_of(idx, e);
		kv_kern_account(idx, e, true);
	} else {
		e = malloc(sizeof(*e) + klen);
		if (!e) {
			kv_put(idx, v);
			return -ENOMEM;
		}
		e->drop = idx->drop;
		e->drop_done = idx->drop_done;
		e->v = v;
		e->kern = kv_value_kern(v);
		e->kern_prev = e->kern_next = NULL;
		e->fwd = kv_value_fwd(v);
		e->fwd_prev = e->fwd_next = NULL;
		e->bytes = dp_value_len(v);
		e->flags = flags;
		e->exptime = exptime_abs;
		e->cas = new_cas;
		e->klen = klen;
		memcpy(e->key, key, klen);
		e->hnext = idx->buckets[kv_hash(key, klen) & (idx->nbuckets - 1)];
		idx->buckets[kv_hash(key, klen) & (idx->nbuckets - 1)] = e;
		kv_lru_push_head(idx, e);
		idx->count++;
		idx->bytes_total += e->bytes;
		idx->charge_total += kv_charge_of(idx, e);
		kv_kern_account(idx, e, true);
		if (kv_items(idx) > idx->nbuckets / 4 * 3)
			kv_grow(idx);	/* best effort; load stays bounded enough */
	}
	if (cas)
		*cas = new_cas;
	return 0;
}

int kv_publish(struct kv_index *idx, const char *key, uint16_t klen, uint32_t flags,
	       int64_t exptime_abs, struct dp_value *v, enum kv_mode mode, int64_t now,
	       uint64_t *cas)
{
	return kv_publish_common(idx, key, klen, flags, exptime_abs, v, mode,
				 0, false, now, cas);
}

int kv_cas(struct kv_index *idx, const char *key, uint16_t klen, uint32_t flags,
	   int64_t exptime_abs, struct dp_value *v, uint64_t cas_expected,
	   int64_t now, uint64_t *cas)
{
	return kv_publish_common(idx, key, klen, flags, exptime_abs, v, KV_SET,
				 cas_expected, true, now, cas);
}

int kv_delete(struct kv_index *idx, const char *key, uint16_t klen)
{
	struct kv_entry **pp = &idx->buckets[kv_hash(key, klen) & (idx->nbuckets - 1)];

	while (*pp) {
		struct kv_entry *e = *pp;

		if (e->klen == klen && memcmp(e->key, key, klen) == 0) {
			kv_remove(idx, e);
			kv_entry_release(e);
			return 0;
		}
		pp = &e->hnext;
	}
	return -ENOENT;
}

int kv_delete_at(struct kv_index *idx, const char *key, uint16_t klen, int64_t now)
{
	struct kv_entry *e = kv_find(idx, key, klen, now);

	if (!e)
		return -ENOENT;
	kv_remove(idx, e);
	kv_entry_release(e);
	return 0;
}

int kv_touch(struct kv_index *idx, const char *key, uint16_t klen,
	     int64_t exptime_abs, int64_t now)
{
	struct kv_entry *e = kv_find(idx, key, klen, now);

	if (!e)
		return -ENOENT;
	e->exptime = exptime_abs;
	return 0;
}

void kv_flush(struct kv_index *idx)
{
	uint32_t i;

	for (i = 0; i < idx->nbuckets; i++) {
		struct kv_entry *e = idx->buckets[i];

		while (e) {
			struct kv_entry *next = e->hnext;

			kv_remove(idx, e);
			kv_entry_release(e);
			e = next;
		}
	}
}

struct kv_entry *kv_lru_victim(struct kv_index *idx)
{
	struct kv_entry *e;

	/*
	 * Forwarding-only entries are evicted first, even when more recently used than an ordinary entry (DESIGN.md 4.5): the
	 * oldest of them, or the plain LRU tail when there is none. O(1) either way: the flagged entries are kept in a list of
	 * their own, in the order of the LRU, where a walk from the tail met every ordinary entry newer than the oldest flagged one.
	 */
	e = idx->fwd_tail ? idx->fwd_tail : idx->lru_tail;
	if (!e)
		return NULL;
	kv_remove(idx, e);
	idx->evictions++;
	return e;
}

struct kv_entry *kv_lru_victim_kern(struct kv_index *idx)
{
	struct kv_entry *e = idx->kern_tail;

	if (!e)
		return NULL;
	kv_remove(idx, e);
	idx->evictions++;
	return e;
}

void kv_entry_release(struct kv_entry *e)
{
	if (e->drop)
		e->drop(e->v);
	dp_value_put(e->v);
	if (e->drop_done)
		e->drop_done();
	free(e);
}

struct dp_value *kv_entry_value(const struct kv_entry *e)  { return e->v; }
uint32_t kv_entry_flags(const struct kv_entry *e)          { return e->flags; }
uint64_t kv_entry_cas(const struct kv_entry *e)            { return e->cas; }
uint64_t kv_entry_bytes(const struct kv_entry *e)          { return e->bytes; }
bool kv_entry_kern(const struct kv_entry *e)               { return e->kern; }

const char *kv_entry_key(const struct kv_entry *e, uint16_t *klen)
{
	*klen = e->klen;
	return e->key;
}

uint64_t kv_bytes(const struct kv_index *idx)   { return idx->bytes_total; }
uint64_t kv_charge(const struct kv_index *idx)  { return idx->charge_total; }
uint32_t kv_kern_items(const struct kv_index *idx) { return idx->kern_count; }
uint32_t kv_fwd_items(const struct kv_index *idx)  { return idx->fwd_count; }
uint64_t kv_kern_bytes(const struct kv_index *idx) { return idx->kern_bytes; }
uint64_t kv_kern_pages(const struct kv_index *idx) { return idx->kern_pages; }
uint32_t kv_items(const struct kv_index *idx)   { return idx->count; }
uint64_t kv_evictions(const struct kv_index *idx) { return idx->evictions; }
