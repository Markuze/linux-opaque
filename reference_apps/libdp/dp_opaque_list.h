/* SPDX-License-Identifier: MIT */
/* Private OPAQUE SEND links. The caller serializes access per dp. */
#ifndef LIBDP_DP_OPAQUE_LIST_H
#define LIBDP_DP_OPAQUE_LIST_H

#include <stdlib.h>
#include "dp_internal.h"

/* Test-only accessors count list-field operations in the actual helpers. */
#ifdef OPAQUE_SEND_LIST_INSTRUMENT
#define OPAQUE_SEND_HEAD(h) (*opaque_test_head(h))
#define OPAQUE_SEND_NEXT(node) (*opaque_test_next(node))
#define OPAQUE_SEND_PREV(node) (*opaque_test_prev(node))
#define OPAQUE_SEND_OWNER(node) (*opaque_test_owner(node))
#else
#define OPAQUE_SEND_HEAD(h) (*(h))
#define OPAQUE_SEND_NEXT(node) ((node)->priv.r[1])
#define OPAQUE_SEND_PREV(node) ((node)->priv.r[2])
#define OPAQUE_SEND_OWNER(node) ((node)->priv.v[3])
#endif

/* priv.v[0] remains the frame (NULL for a body-only send; for a dp_sendv vector
 * the heap block above DP_REQ_VEC_INLINE ranges, NULL when r->vec holds it; for
 * a prepared send, DP_REQ_PREPARED, its struct dp_vsend);
 * priv.r[1] is the closing walk's next. priv.v[3] identifies the owning head
 * even for a non-head member. priv.v[4] is a dp_sendv vector's run array, in
 * r->vec, the heap block or the prepared vector, and priv.w[5] the number of
 * runs in it. */
static inline void opaque_send_link(struct dp_req **head, struct dp_req *r)
{
	struct dp_req *next = OPAQUE_SEND_HEAD(head);

	if (OPAQUE_SEND_OWNER(r))
		abort();
	OPAQUE_SEND_NEXT(r) = next;
	OPAQUE_SEND_PREV(r) = NULL;
	OPAQUE_SEND_OWNER(r) = head;
	if (next)
		OPAQUE_SEND_PREV(next) = r;
	OPAQUE_SEND_HEAD(head) = r;
}

static inline void opaque_send_unlink(struct dp_req **head, struct dp_req *r)
{
	struct dp_req *prev = OPAQUE_SEND_PREV(r);
	struct dp_req *next = OPAQUE_SEND_NEXT(r);

	/* A missing, wrong-list or locally inconsistent member is an invariant
	 * failure, including in NDEBUG builds; never replace an unrelated head. */
	if (OPAQUE_SEND_OWNER(r) != head ||
	    (prev ? (OPAQUE_SEND_HEAD(head) == r ||
		     OPAQUE_SEND_NEXT(prev) != r) : OPAQUE_SEND_HEAD(head) != r) ||
	    (next && OPAQUE_SEND_PREV(next) != r))
		abort();
	if (prev)
		OPAQUE_SEND_NEXT(prev) = next;
	else
		OPAQUE_SEND_HEAD(head) = next;
	if (next)
		OPAQUE_SEND_PREV(next) = prev;
	/* A cancel may still hold the logically completed request. */
	OPAQUE_SEND_NEXT(r) = NULL;
	OPAQUE_SEND_PREV(r) = NULL;
	OPAQUE_SEND_OWNER(r) = NULL;
}

#undef OPAQUE_SEND_HEAD
#undef OPAQUE_SEND_NEXT
#undef OPAQUE_SEND_PREV
#undef OPAQUE_SEND_OWNER
#endif /* LIBDP_DP_OPAQUE_LIST_H */
