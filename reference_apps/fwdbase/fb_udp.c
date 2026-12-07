/* SPDX-License-Identifier: MIT */
/* UDP flow and descriptor foundation; data paths are implemented separately. */
#include "fb_udp.h"

#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

static bool key_equal(const struct fb_udp_key *a, const struct fb_udp_key *b)
{
	return a->peer_addr == b->peer_addr && a->local_addr == b->local_addr &&
	       a->peer_port == b->peer_port && a->local_port == b->local_port &&
	       a->protocol == b->protocol;
}

/* Hash the wire-order bytes, not struct padding or host-order integers. */
static uint32_t key_hash(const struct fb_udp_key *k)
{
	uint32_t h = 2166136261U;
	const unsigned char *p;
	size_t i;

#define HASH_FIELD(field) do { \
	p = (const unsigned char *)&k->field; \
	for (i = 0; i < sizeof(k->field); i++) \
		h = (h ^ p[i]) * 16777619U; \
} while (0)
	HASH_FIELD(peer_addr);
	HASH_FIELD(peer_port);
	HASH_FIELD(local_addr);
	HASH_FIELD(local_port);
	HASH_FIELD(protocol);
#undef HASH_FIELD
	return h;
}

int fb_udp_flow_route(struct fb_udp_flow_table *table, const struct fb_udp_key *key,
		      uint32_t backend_count,
		      enum fb_udp_route_mode mode, int selector, uint64_t now_ns,
		      size_t *index, bool *created)
{
	size_t i, free_index;

	if (!table || !table->flows || !table->capacity || !key || !backend_count || !index || !created ||
	    key->protocol != IPPROTO_UDP ||
	    (mode == FB_UDP_ROUTE_HASH && selector != -1) ||
	    (mode == FB_UDP_ROUTE_PREFIX && (backend_count != 2 || selector < 0 || selector > 1)) ||
	    (mode != FB_UDP_ROUTE_HASH && mode != FB_UDP_ROUTE_PREFIX))
		return -EINVAL;
	free_index = table->capacity;
	for (i = 0; i < table->capacity; i++) {
		struct fb_udp_flow *f = &table->flows[i];

		if (!f->generation) {
			if (free_index == table->capacity)
				free_index = i;
			continue;
		}
		if (!key_equal(&f->key, key))
			continue;
		if (!f->active) {
			if (table->reuse_refused == UINT64_MAX)
				return -EOVERFLOW;
			table->reuse_refused++;
			return -EADDRINUSE;
		}
		if (f->mode != mode || f->backend_count != backend_count)
			return -ESTALE;
		if (mode == FB_UDP_ROUTE_PREFIX && f->selector != selector)
			return -EPROTO;
		if (now_ns < f->last_ns)
			return -ERANGE;
		f->last_ns = now_ns;
		*index = i;
		*created = false;
		return 0;
	}
	if (free_index == table->capacity)
		return -ENOSPC;
	{
		struct fb_udp_flow *f = &table->flows[free_index];

		*f = (struct fb_udp_flow){
			.key = *key, .last_ns = now_ns, .generation = 1,
			.backend = mode == FB_UDP_ROUTE_PREFIX ? (uint32_t)selector :
				key_hash(key) % backend_count,
			.backend_count = backend_count, .mode = mode,
			.selector = selector, .active = true,
		};
	}
	*index = free_index;
	*created = true;
	return 0;
}

int fb_udp_flow_ref(struct fb_udp_flow *flow, uint32_t generation)
{
	if (!flow || !flow->active || flow->generation != generation)
		return -ESTALE;
	if (flow->refs == UINT32_MAX)
		return -EOVERFLOW;
	flow->refs++;
	return 0;
}

int fb_udp_flow_unref(struct fb_udp_flow *flow, uint32_t generation)
{
	if (!flow || !flow->active || flow->generation != generation)
		return -ESTALE;
	if (!flow->refs)
		return -EINVAL;
	flow->refs--;
	return 0;
}

bool fb_udp_flow_expired(const struct fb_udp_flow *flow, uint64_t now_ns,
			 uint64_t idle_ns)
{
	return flow && flow->active && !flow->refs && now_ns >= flow->last_ns &&
	       now_ns - flow->last_ns >= idle_ns;
}

int fb_udp_flow_release(struct fb_udp_flow *flow, uint32_t generation)
{
	if (!flow || !flow->active || flow->generation != generation)
		return -ESTALE;
	if (flow->refs)
		return -EBUSY;
	flow->active = false;
	return 0;
}

int fb_udp_slot_arm(struct fb_udp_slot *slot, uint32_t index, uint8_t operation,
		    uint64_t *tag)
{
	if (!slot || !tag || index > FB_UDP_MAX_SLOT || !operation)
		return -EINVAL;
	if (slot->active)
		return -EBUSY;
	if (slot->generation == UINT32_MAX)
		return -EOVERFLOW;
	slot->generation++;
	slot->tag = ((uint64_t)slot->generation << 32) | ((uint64_t)index << 8) | operation;
	slot->active = true;
	*tag = slot->tag;
	return 0;
}

int fb_udp_slot_complete(struct fb_udp_slot *slot, uint64_t tag)
{
	if (!slot || !slot->active || slot->tag != tag)
		return -ESTALE;
	slot->active = false;
	return 0;
}

int fb_udp_named_validate(const struct io_uring_opaque_datagram *m, int res,
			  uint64_t handle)
{
	if (res < 0)
		return res;
	if (!m || !handle || (unsigned int)res > FB_UDP_MAX_PAYLOAD ||
	    m->size != sizeof(*m) || m->__reserved_hi ||
	    (uint64_t)m->copied_bytes + m->retained_bytes != (unsigned int)res)
		return -EPROTO;
	return 0;
}

int fb_udp_mapped_validate(const struct io_uring_zcrx_dgram *m, int res,
			   uint64_t area_token, uint64_t area_len, size_t page_size)
{
	struct sockaddr_in peer, local;
	uint64_t copied = 0, in_place = 0;
	uint32_t flags;
	unsigned int i;

	if (res < 0)
		return res;
	if (!m || !page_size || !area_len || area_len > (1ULL << IORING_ZCRX_AREA_SHIFT) ||
	    (area_token & ~IORING_ZCRX_AREA_MASK) ||
	    (unsigned int)res > FB_UDP_MAX_PAYLOAD || m->size != sizeof(*m) ||
	    ((m->flags & IORING_ZCRX_DGRAM_GSO) ? (!m->gso_size || m->__reserved1) : (m->reserved0 != 0)) ||
	    m->reserved || m->len != (unsigned int)res ||
	    m->nr_ranges > IORING_ZCRX_DGRAM_MAX_RANGES ||
	    (!!m->nr_ranges != !!res) || m->peer_len != sizeof(peer) ||
	    m->local_len != sizeof(local))
		return -EPROTO;
	memcpy(&peer, &m->peer, sizeof(peer));
	memcpy(&local, &m->local, sizeof(local));
	if (peer.sin_family != AF_INET || local.sin_family != AF_INET)
		return -EPROTO;
	for (i = 0; i < m->nr_ranges; i++) {
		const struct io_uring_zcrx_dgram_range *r = &m->ranges[i];
		uint64_t off = r->off & ~IORING_ZCRX_AREA_MASK;

		if ((r->off & IORING_ZCRX_AREA_MASK) != area_token || !r->len ||
		    (r->flags & ~IORING_ZCRX_RANGE_COPIED) || off >= area_len ||
		    r->len > area_len - off || r->len > page_size ||
		    off % page_size > page_size - r->len)
			return -EPROTO;
		if (r->flags & IORING_ZCRX_RANGE_COPIED)
			copied += r->len;
		else
			in_place += r->len;
	}
	flags = IORING_ZCRX_DGRAM_END | (copied ? IORING_ZCRX_DGRAM_COPIED : 0) |
		(in_place ? IORING_ZCRX_DGRAM_IN_PLACE : 0) |
		(m->flags & IORING_ZCRX_DGRAM_GSO);
	if (copied != m->copied_bytes || in_place != m->in_place_bytes ||
	    copied + in_place != (unsigned int)res || m->flags != flags)
		return -EPROTO;
	return 0;
}

#ifndef FB_UDP_TEST
int fb_udp_relay_main(int argc, char **argv);

int main(int argc, char **argv)
{
	return fb_udp_relay_main(argc, argv);
}
#endif
