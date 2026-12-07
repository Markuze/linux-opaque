/* SPDX-License-Identifier: MIT */
#ifndef OBENCH_FWD_BUFFER_H
#define OBENCH_FWD_BUFFER_H
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>

/* Metadata only: payload remains in the libdp stream / kernel object. */
struct fwd_buffer {
	uint64_t frontier, first_ns, deadline_ns;
	uint32_t used;
	bool eof, half_closed;
};
static inline int fwd_buffer_observe(struct fwd_buffer *b, uint32_t cap,
		uint64_t off, uint32_t n, uint64_t now, uint64_t delay)
{
	if (!n || b->used > cap || n > cap - b->used || off != b->frontier ||
	    UINT64_MAX - off < n || UINT64_MAX - now < delay)
		return -ERANGE;
	if (!b->used) { b->first_ns = now; b->deadline_ns = now + delay; }
	b->frontier += n;
	b->used += n;
	return 0;
}
static inline bool fwd_buffer_due(const struct fwd_buffer *b, uint32_t cap,
		uint64_t now)
{
	return b->used && (b->used == cap || b->eof || now >= b->deadline_ns);
}
#endif
