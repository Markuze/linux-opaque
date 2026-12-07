/* SPDX-License-Identifier: MIT */
#ifndef FB_OBJ_FRAG_H
#define FB_OBJ_FRAG_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* One entry is one CQE reference, not one unique slot. The same slot may
 * therefore legitimately appear more than once. A ref is returned exactly
 * once, only after its last logical consumer has completed. */
struct fb_obj_frag_ref {
	uint64_t off;
	uint32_t len;
};

struct fb_obj_frag {
	struct fb_obj_frag_ref *refs;
	size_t nref, cap;
	uint32_t obj, used;
};

typedef void (*fb_obj_frag_release)(uint64_t off, uint32_t len, void *arg);

static inline void fb_obj_frag_return(struct fb_obj_frag *f, bool keep_last,
				      fb_obj_frag_release release, void *arg)
{
	size_t count = f->nref - (keep_last ? 1u : 0u);

	for (size_t i = 0; i < count; i++)
		release(f->refs[i].off, f->refs[i].len, arg);
	if (keep_last)
		f->refs[0] = f->refs[f->nref - 1];
	f->nref -= count;
}

/* Feed a nonempty CQE in stream order. `completed` counts full L objects,
 * not fragments. cap >= obj is sufficient for any positive-byte CQEs: an
 * incomplete object contains fewer than obj fragments, plus this new one. */
static inline int fb_obj_frag_feed(struct fb_obj_frag *f, uint64_t off, uint32_t len,
				   uint64_t *completed, fb_obj_frag_release release, void *arg)
{
	uint32_t consumed = 0;

	if (!f || !f->refs || !f->obj || !len || !completed || !release || f->used >= f->obj)
		return -EINVAL;
	if (f->nref >= f->cap)
		return -ENOSPC;
	f->refs[f->nref++] = (struct fb_obj_frag_ref){ .off = off, .len = len };
	while (consumed < len) {
		uint32_t n = f->obj - f->used;

		if (n > len - consumed) n = len - consumed;
		f->used += n;
		consumed += n;
		if (f->used == f->obj) {
			f->used = 0;
			(*completed)++;
			/* The current CQE stays until its remaining bytes are used. */
			fb_obj_frag_return(f, consumed < len, release, arg);
		}
	}
	return 0;
}

/* EOF/cancellation: return every retained CQE once; the caller decides
 * whether the remaining byte count is an EOF tail or interrupted work. */
static inline uint32_t fb_obj_frag_finish(struct fb_obj_frag *f,
					  fb_obj_frag_release release, void *arg)
{
	uint32_t tail = f->used;

	fb_obj_frag_return(f, false, release, arg);
	f->used = 0;
	return tail;
}
#endif
