/* SPDX-License-Identifier: MIT */
/* Owner-thread exact future TCP TAKEs. No payload inspection or checksum.
 * Credit = pending TAKEs + held references + aggregate pending cleanup <= depth.
 * A put requests release, never proves retirement. No caller buffers are used.
 */
#ifndef FB_OTAKE_EXACT_H
#define FB_OTAKE_EXACT_H
#include <limits.h>

enum { OE_MAX = 256, OE_BATCH = 32, OE_AUDIT = 2, OE_FIRST = 256 };
struct oe_slot {
	uint64_t tag, off;
	struct dp_value *value;
	bool pending;
};
struct oe_state {
	struct dp *dp;
	struct dp_conn *conn;
	struct oe_slot slot[OE_MAX];
	uint32_t size, depth, pending, held;
	uint64_t next, serial, end, first_failed;
	uint64_t bytes[2], objects[2], mapped, puts, batches, residual;
	uint64_t cutoff, audit_off, unread;
	bool mapped_required, ready, eof, stopped, closing, terminal;
	bool auditing, reconciled;
	bool close_called;
	int close_status;
	int error;
};

static void oe_fail(struct oe_state *s, int error)
{
	if (!s->error) s->error = error;
	s->stopped = true;
}

static void oe_release(struct oe_state *s)
{
	if (!s->held) return;
	s->batches++;
	if (s->held < OE_BATCH) s->residual++;
	for (unsigned int i = 0; i < OE_MAX; i++) {
		struct oe_slot *p = &s->slot[i];
		if (!p->value) continue;
		dp_value_put(p->value);
		p->value = NULL;
		s->puts++;
		s->held--;
	}
}

static void oe_event(struct oe_state *s, const struct dp_event *ev, uint64_t now)
{
	if (ev->tag == 1) { /* connection tag, also during cancellation/cleanup */
		if (!(ev->flags & DP_EV_MORE)) {
			s->terminal = true;
			if (!s->closing || ev->res) oe_fail(s, ev->res ? ev->res : -EPROTO);
		} else if (ev->flags & DP_EV_PRESSURE) {
			if (ev->res != -ENOBUFS) oe_fail(s, -EPROTO);
		} else if (ev->res < 0) oe_fail(s, ev->res);
		else if (ev->flags & DP_EV_EOF) s->eof = s->stopped = true;
		else s->ready = true;
		return;
	}
	if (ev->tag == OE_AUDIT && s->auditing) {
		s->auditing = false;
		if (ev->res < 0 || ev->res > (int32_t)s->size) {
			oe_fail(s, ev->res < 0 ? ev->res : -EPROTO);
		} else if (!ev->res) s->reconciled = true;
		else if (s->audit_off > UINT64_MAX - (uint32_t)ev->res) oe_fail(s, -EOVERFLOW);
		else {
			s->audit_off += (uint32_t)ev->res;
			s->unread += (uint32_t)ev->res;
		}
		return;
	}
	struct oe_slot *p = NULL;
	for (unsigned int i = 0; i < OE_MAX; i++)
		if (s->slot[i].pending && s->slot[i].tag == ev->tag) { p = &s->slot[i]; break; }
	if (!p) { oe_fail(s, -EPROTO); return; }
	p->pending = false;
	s->pending--;
	/* Any returned owned reference is released even on a malformed result. */
	p->value = (struct dp_value *)(uintptr_t)ev->extra[0];
	if (p->value) s->held++;
	if (ev->res == (int32_t)s->size && p->value && dp_value_len(p->value) == s->size &&
	    (!s->mapped_required || (ev->flags & DP_EV_MAPPED))) {
		unsigned int phase = now >= s->cutoff;
		s->objects[phase]++;
		s->bytes[phase] += s->size;
		if (p->off + s->size > s->end) s->end = p->off + s->size;
		if (ev->flags & DP_EV_MAPPED) s->mapped++;
	} else {
		if (p->off < s->first_failed) s->first_failed = p->off;
		if (p->value || (ev->res != -ENODATA && !(s->closing && ev->res == -ECANCELED)))
			oe_fail(s, ev->res < 0 ? ev->res : -EPROTO);
		/* ENODATA stops admission, but is only reconciled after observed EOF. */
		s->stopped = true;
	}
	if (s->held == OE_BATCH) oe_release(s);
}

static void oe_pump(struct oe_state *s, uint64_t now)
{
	unsigned int cleanup = dp_cleanup_pending(s->dp);
	int rc;
	if (now >= s->cutoff) s->stopped = true;
	if (cleanup == UINT_MAX) oe_fail(s, -EIO);
	if (s->stopped && !s->pending) oe_release(s);
	if (s->closing || s->error) return;
	if (s->eof && !s->pending && !s->held && !s->auditing && !s->reconciled) {
		/* All successful ranges must form a prefix before auditing its unread
		 * suffix. AVAILABLE is used ONLY for EOF accounting, never sizing objects.
		 * Unread bytes are not objects or successful delivery; close discards them. */
		if (s->end != s->bytes[0] + s->bytes[1] || s->first_failed < s->end) {
			oe_fail(s, -EPROTO); return;
		}
		if (!s->audit_off) s->audit_off = s->end;
		if (s->audit_off > UINT64_MAX - s->size) { oe_fail(s, -EOVERFLOW); return; }
		rc = dp_available(s->conn, s->audit_off, s->size, OE_AUDIT);
		if (!rc) s->auditing = true;
		else if (rc != -EBUSY) oe_fail(s, rc);
		return;
	}
	if (!s->ready || s->stopped) return;
	if ((uint64_t)s->pending + s->held + cleanup < s->depth) {
		struct oe_slot *p = NULL;
		for (unsigned int i = 0; i < OE_MAX; i++)
			if (!s->slot[i].pending && !s->slot[i].value) { p = &s->slot[i]; break; }
		if (!p || s->next > UINT64_MAX - s->size || s->serial > UINT64_MAX - OE_FIRST) {
			oe_fail(s, -EOVERFLOW); return;
		}
		/* One admission per pump lets the caller refresh the clock before every
		 * TAKE, without a completion wait between admissions. */
		p->tag = OE_FIRST + s->serial;
		rc = dp_take(s->conn, s->next, s->size, p->tag);
		if (rc == -EBUSY) return;
		if (rc) { oe_fail(s, rc); return; }
		p->off = s->next;
		p->pending = true;
		s->pending++;
		s->serial++;
		s->next += s->size;
	}
}

/* Never let checked-close internally swallow late value-producing events or
 * block on an unfinished request. On failure the worker exits, retaining dp
 * and all potentially live kernel memory. No physical backing-GC claim. */
static int oe_finish(struct oe_state *s)
{
	if (!s->terminal || s->pending || s->held || s->auditing || dp_cleanup_pending(s->dp))
		return -EINPROGRESS;
	s->close_called = true;
	int rc = s->close_status = dp_close_checked(s->dp);
	if (rc) return rc;
	return s->error ? s->error : s->reconciled ? 0 : -ENODATA;
}
#endif
