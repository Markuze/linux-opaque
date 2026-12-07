#include "native_engine.h"
#include <errno.h>
#include <string.h>

static int fail(struct nf_engine *e, int rc)
{
    if (!e->first_error)
        e->first_error = rc < 0 ? rc : -EIO;
    e->stopped = true;
    return e->first_error;
}

static struct nf_slot *by_read(struct nf_engine *e, uint64_t tag)
{
    for (unsigned i = 0; i < e->depth; ++i)
        if (e->slots[i].used && e->slots[i].read_pending && e->slots[i].read_tag == tag)
            return &e->slots[i];
    return NULL;
}

static struct nf_attempt_state *by_attempt(struct nf_engine *e, uint64_t tag)
{
    for (unsigned i = 0; i < NF_MAX_ATTEMPTS; ++i)
        if (e->attempts[i].live && e->attempts[i].tag == tag)
            return &e->attempts[i];
    return NULL;
}

static uint64_t new_tag(struct nf_engine *e)
{
    if (e->next_tag == UINT64_MAX) {
        e->tag_exhausted = true;
        fail(e, -EOVERFLOW);
        return 0;
    }
    return ++e->next_tag;
}

int nf_engine_init(struct nf_engine *e, uint64_t base, uint64_t total,
                   uint32_t chunk, uint32_t depth)
{
    if (!e || !total || base > UINT64_MAX - total || !chunk ||
        chunk > 1048576 || !depth || depth > NF_MAX_DEPTH ||
        total > (UINT64_C(1) << 40))
        return -EINVAL;
    memset(e, 0, sizeof(*e));
    e->base = base;
    e->total = total;
    e->chunk = chunk;
    e->depth = depth;
    e->next_tag = UINT64_C(0x4e46000000000000);
    return 0;
}

int nf_engine_next_read(struct nf_engine *e, struct nf_action *a)
{
    if (!e || !a)
        return -EINVAL;
    memset(a, 0, sizeof(*a));
    if (e->stopped || e->next_read >= e->total)
        return 0;
    unsigned i;
    for (i = 0; i < e->depth && e->slots[i].used; ++i)
        ;
    if (i == e->depth)
        return 0;
    struct nf_slot *s = &e->slots[i];
    uint32_t generation = s->generation + 1;
    if (!generation)
        return fail(e, -EOVERFLOW);
    memset(s, 0, sizeof(*s));
    s->used = true;
    s->generation = generation;
    s->sequence = e->next_read;
    s->length = (size_t)((e->total - e->next_read) < e->chunk ?
                         (e->total - e->next_read) : e->chunk);
    s->read_pending = true;
    s->read_tag = new_tag(e);
    if (!s->read_tag)
        return e->first_error;
    e->next_read += s->length;
    ++e->outstanding_reads;
    if (e->outstanding_reads > e->max_outstanding_reads)
        e->max_outstanding_reads = e->outstanding_reads;
    *a = (struct nf_action){NF_ACTION_READ, i, s->read_tag,
                            e->base + s->sequence, s->length};
    return 1;
}

int nf_engine_read_cqe(struct nf_engine *e, uint64_t tag, int result)
{
    if (!e)
        return -EINVAL;
    struct nf_slot *s = by_read(e, tag);
    if (!s) {
        e->ownership_unknown = true;
        return fail(e, -ESTALE);
    }
    s->read_pending = false;
    if (e->outstanding_reads)
        --e->outstanding_reads;
    ++e->read_completions;
    if (result != (int)s->length) {
        s->used = false;
        return fail(e, result < 0 ? result : -EIO);
    }
    s->read_ready = true;
    return 0;
}

int nf_engine_next_send(struct nf_engine *e, struct nf_action *a)
{
    if (!e || !a)
        return -EINVAL;
    memset(a, 0, sizeof(*a));
    if (e->stopped)
        return 0;
    for (unsigned i = 0; i < e->depth; ++i) {
        struct nf_slot *s = &e->slots[i];
        if (!s->used || s->sequence != e->send_sequence || !s->read_ready ||
            s->send_complete)
            continue;
        for (unsigned j = 0; j < NF_MAX_ATTEMPTS; ++j)
            if (e->attempts[j].live && e->attempts[j].slot == i &&
                !e->attempts[j].data_seen)
                return 0;
        if (s->send_offset >= s->length)
            return 0;
        unsigned j;
        for (j = 0; j < NF_MAX_ATTEMPTS && e->attempts[j].live; ++j)
            ;
        if (j == NF_MAX_ATTEMPTS)
            return 0;
        uint64_t tag = new_tag(e);
        if (!tag)
            return e->first_error;
        size_t n = s->length - s->send_offset;
        e->attempts[j] = (struct nf_attempt_state){
            .tag = tag, .slot = i, .generation = s->generation,
            .requested = n, .start = s->send_offset,
            .live = true,
        };
        ++e->outstanding_data;
        *a = (struct nf_action){NF_ACTION_SEND, i, tag,
                                e->base + s->sequence + s->send_offset, n};
        return 1;
    }
    return 0;
}

int nf_engine_send_cqe(struct nf_engine *e, uint64_t tag, int result,
                       bool more, bool notification)
{
    if (!e)
        return -EINVAL;
    struct nf_attempt_state *a = by_attempt(e, tag);
    if (!a) {
        e->ownership_unknown = true;
        return fail(e, -ESTALE);
    }
    if (notification) {
        if (a->notif_seen || (a->data_seen && !a->notif_due)) {
            e->ownership_unknown = true;
            return fail(e, -EPROTO);
        }
        a->notif_seen = true;
        if (a->notif_due && e->outstanding_notifs)
            --e->outstanding_notifs;
    } else {
        if (a->data_seen || (!more && a->notif_seen)) {
            e->ownership_unknown = true;
            return fail(e, -EPROTO);
        }
        a->data_seen = true;
        a->notif_due = more;
        if (more && !a->notif_seen) {
            ++e->outstanding_notifs;
            if (e->outstanding_notifs > e->max_outstanding_notifs)
                e->max_outstanding_notifs = e->outstanding_notifs;
        }
        if (e->outstanding_data)
            --e->outstanding_data;
        ++e->send_data_completions;
        if (result < 0) {
            a->data_error = true;
            fail(e, result);
        } else if (!result || (size_t)result > a->requested) {
            a->data_error = true;
            fail(e, -EIO);
        } else {
            struct nf_slot *s = &e->slots[a->slot];
            if (s->generation != a->generation || s->send_offset != a->start ||
                s->send_offset + (size_t)result > s->length) {
                e->ownership_unknown = true;
                return fail(e, -EPROTO);
            }
            s->send_offset += (size_t)result;
            e->useful_bytes += (uint64_t)result;
            if (s->send_offset == s->length) {
                if (s->send_complete) {
                    e->ownership_unknown = true;
                    return fail(e, -EPROTO);
                }
                s->send_complete = true;
                e->send_sequence += s->length;
            }
        }
    }
    if (a->data_seen && (!a->notif_due || a->notif_seen)) {
        struct nf_slot *s = &e->slots[a->slot];
        bool data_error = a->data_error;
        memset(a, 0, sizeof(*a));
        if (!data_error && !e->stopped && s->send_complete) {
            bool slot_attempt_live = false;
            for (unsigned i = 0; i < NF_MAX_ATTEMPTS; ++i)
                if (e->attempts[i].live && e->attempts[i].slot == (unsigned)(s - e->slots))
                    slot_attempt_live = true;
            if (!slot_attempt_live) {
                s->used = false;
                s->read_ready = false;
            }
        }
    }
    return e->first_error;
}

int nf_engine_cqe(struct nf_engine *e, uint64_t tag, int result,
                  bool more, bool notification)
{
    if (!e)
        return -EINVAL;
    if (by_read(e, tag)) {
        if (notification || more) {
            e->ownership_unknown = true;
            return fail(e, -EPROTO);
        }
        return nf_engine_read_cqe(e, tag, result);
    }
    return nf_engine_send_cqe(e, tag, result, more, notification);
}

void nf_engine_fail(struct nf_engine *e, int error)
{
    if (e)
        (void)fail(e, error);
}

void nf_engine_drain_fail(struct nf_engine *e, int error)
{
    if (!e)
        return;
    e->drain_error = error < 0 ? error : -EIO;
    (void)fail(e, e->drain_error);
}

bool nf_engine_drained(const struct nf_engine *e)
{
    if (!e || e->ownership_unknown || e->outstanding_reads ||
        e->outstanding_data || e->outstanding_notifs)
        return false;
    for (unsigned i = 0; i < e->depth; ++i)
        if (e->slots[i].used && e->slots[i].read_pending)
            return false;
    for (unsigned i = 0; i < NF_MAX_ATTEMPTS; ++i)
        if (e->attempts[i].live)
            return false;
    return true;
}

bool nf_engine_complete(const struct nf_engine *e)
{
    return e && !e->first_error && e->send_sequence == e->total &&
           e->next_read == e->total && nf_engine_drained(e);
}

bool nf_engine_can_release(const struct nf_engine *e)
{
    return nf_engine_drained(e);
}
