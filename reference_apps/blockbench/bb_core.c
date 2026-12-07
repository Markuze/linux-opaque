#include "bb.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

_Static_assert(INT_MAX == INT32_MAX, "fake-v1 requires 32-bit int results");

static bool valid_mode(enum bb_mode mode) { return mode >= BB_READ && mode <= BB_INGEST; }
static bool valid_policy(enum bb_policy policy) { return policy == BB_COPY || policy == BB_FIXED_ZC; }

static void add_stat(struct bb_engine *e, uint64_t *value, uint64_t amount)
{
    if (UINT64_MAX - *value < amount) { e->stats_invalid = true; return; }
    *value += amount;
}

#ifdef BB_TEST_STATS
#include "tests/accounting_test.h"
void bb_test_add_stat(struct bb_engine *e, uint64_t *value, uint64_t amount)
{
    add_stat(e, value, amount);
}
#endif

static void account_failure(struct bb_engine *e, struct bb_slot *s)
{
    if (!s->terminal) {
        add_stat(e, &e->failed, 1);
        add_stat(e, &e->failed_bytes, (uint64_t)s->length);
    }
    s->terminal = true;
    s->failed = true;
}

static bool conn_head(const struct bb_engine *e, const struct bb_slot *s, uint32_t index)
{
    const struct bb_fifo *q = &e->conn[s->connection];
    return q->count != 0 && q->ids[q->head] == index;
}

static void queue_pop(struct bb_engine *e, uint32_t c, uint32_t index)
{
    struct bb_fifo *q = &e->conn[c];
    if (q->count && q->ids[q->head] == index) {
        q->head = (q->head + 1u) % BB_FIFO;
        --q->count;
    }
}

static bool send_data_pending(const struct bb_engine *e, uint32_t index,
                              uint32_t generation)
{
    for (uint32_t i = 0; i < BB_MAX_ATTEMPTS; ++i) {
        const struct bb_attempt *a = &e->attempts[i];
        if (a->live && !a->data_seen && a->slot == index &&
            a->generation == generation)
            return true;
    }
    return false;
}

static bool cancel_pending(const struct bb_slot *s)
{
    return s->cancel_requested && !s->cancel_seen;
}

static void maybe_release(struct bb_engine *e, uint32_t index)
{
    struct bb_slot *s = &e->slots[index];
    if (!s->terminal) return;
    if (s->read_inflight) { s->state = BB_READING; return; }
    if (send_data_pending(e, index, s->generation)) { s->state = BB_SENDING; return; }
    if (s->pending_notifs || cancel_pending(s)) { s->state = BB_RETAINED; return; }
    s->state = s->failed ? BB_TERMINAL_FAILED : BB_FREE;
}

static void fail_connection(struct bb_engine *e, uint32_t connection, uint32_t current)
{
    struct bb_fifo *q = &e->conn[connection];
    q->failed = true;
    for (uint32_t n = 0; n < q->count; ++n) {
        uint32_t idx = q->ids[(q->head + n) % BB_FIFO];
        struct bb_slot *s = &e->slots[idx];
        if (idx == current || s->state != BB_FREE) {
            account_failure(e, s);
            if (s->read_inflight) s->state = BB_READING;
            else if (send_data_pending(e, idx, s->generation)) s->state = BB_SENDING;
            else if (s->pending_notifs || cancel_pending(s)) s->state = BB_RETAINED;
            else s->state = BB_TERMINAL_FAILED;
            maybe_release(e, idx);
        }
    }
    while (q->count) {
        uint32_t idx = q->ids[q->head];
        struct bb_slot *s = &e->slots[idx];
        account_failure(e, s);
        if (s->read_inflight) s->state = BB_READING;
        else if (send_data_pending(e, idx, s->generation)) s->state = BB_SENDING;
        else if (s->pending_notifs || cancel_pending(s)) s->state = BB_RETAINED;
        else s->state = BB_TERMINAL_FAILED;
        maybe_release(e, idx);
        queue_pop(e, connection, idx);
    }
}

int bb_init_limits(struct bb_engine *e, enum bb_mode mode, enum bb_policy policy,
                   uint32_t slots, uint32_t connections,
                   uint32_t generation_limit, uint64_t tag_limit)
{
    if (!e || !valid_mode(mode) || !valid_policy(policy) || slots == 0 ||
        slots > BB_MAX_SLOTS || connections == 0 || connections > BB_MAX_CONNECTIONS ||
        generation_limit == 0 || tag_limit == 0)
        return -EINVAL;
    if (mode != BB_SERVE) return -EOPNOTSUPP;
    memset(e, 0, sizeof(*e));
    e->mode = mode;
    e->policy = policy;
    e->nslots = slots;
    e->nconn = connections;
    e->generation_limit = generation_limit;
    e->tag_limit = tag_limit;
    e->next_tag = 1;
    return 0;
}

int bb_init(struct bb_engine *e, enum bb_mode mode, enum bb_policy policy,
            uint32_t slots, uint32_t connections)
{
    return bb_init_limits(e, mode, policy, slots, connections, UINT32_MAX, UINT64_MAX);
}

int bb_admit(struct bb_engine *e, uint32_t index, uint64_t id, uint64_t offset,
             size_t length, uint32_t connection)
{
    if (!e || index >= e->nslots || connection >= e->nconn || length == 0)
        return -EINVAL;
    if (length > (size_t)INT_MAX) return -EOVERFLOW;
    if (e->stopping) return -ESHUTDOWN;
    if (e->conn[connection].failed) return -EPIPE;
    if (e->admitted == UINT64_MAX || UINT64_MAX - e->admitted_bytes < (uint64_t)length)
        return -EOVERFLOW;
    struct bb_slot *s = &e->slots[index];
    struct bb_fifo *q = &e->conn[connection];
    if (s->state != BB_FREE || q->count == BB_FIFO) return -EAGAIN;
    if (s->generation >= e->generation_limit) return -EOVERFLOW;
    ++s->generation;
    s->connection = connection;
    s->id = id;
    s->offset = offset;
    s->length = length;
    s->progress = 0;
    s->send_requested = 0;
    s->pending_notifs = 0;
    s->read_inflight = true;
    s->cancel_requested = false;
    s->cancel_seen = false;
    s->cancel_result = 0;
    s->terminal = false;
    s->failed = false;
    s->state = BB_READING;
    q->ids[(q->head + q->count) % BB_FIFO] = index;
    ++q->count;
    ++e->admitted;
    add_stat(e, &e->admitted_bytes, (uint64_t)length);
    add_stat(e, &e->outstanding_reads, 1);
    return 0;
}

enum bb_action bb_next(const struct bb_engine *e, uint32_t index)
{
    if (!e || index >= e->nslots) return BB_ACT_NONE;
    const struct bb_slot *s = &e->slots[index];
    if (s->terminal) return BB_ACT_NONE;
    if (s->state == BB_READING) return BB_ACT_READ;
    if (s->state == BB_SENDABLE && conn_head(e, s, index)) return BB_ACT_SEND;
    return BB_ACT_NONE;
}

int bb_read_done(struct bb_engine *e, uint32_t index, uint32_t generation, int result)
{
    if (!e || index >= e->nslots) return -EINVAL;
    struct bb_slot *s = &e->slots[index];
    if (s->generation != generation || !s->read_inflight ||
        (s->state != BB_READING && s->state != BB_TERMINAL_FAILED))
        return -ESTALE;
    s->read_inflight = false;
    if (e->outstanding_reads) --e->outstanding_reads; else e->stats_invalid = true;
    if (result > 0) {
        if ((size_t)result <= s->length)
            add_stat(e, &e->read_bytes, (uint64_t)result);
        else
            e->stats_invalid = true;
    }
    if (s->terminal) {
        int rc = result < 0 ? result : ((size_t)result == s->length ? 0 : -EIO);
        maybe_release(e, index);
        return rc;
    }
    if (result != 0 && (result < 0 || (size_t)result != s->length)) {
        fail_connection(e, s->connection, index);
        return result < 0 ? result : -EIO;
    }
    if ((size_t)result != s->length) {
        fail_connection(e, s->connection, index);
        return -EIO;
    }
    s->state = BB_SENDABLE;
    return 0;
}

int bb_send_attempt(struct bb_engine *e, uint32_t index, size_t bytes, uint64_t *tag)
{
    if (!e || index >= e->nslots || !tag || bytes == 0) return -EINVAL;
    if (bytes > (size_t)INT_MAX) return -EOVERFLOW;
    struct bb_slot *s = &e->slots[index];
    if (s->terminal || s->state != BB_SENDABLE || !conn_head(e, s, index) ||
        s->read_inflight || bytes > s->length - s->progress)
        return -EAGAIN;
    if (e->next_tag == 0 || e->next_tag > e->tag_limit) {
        e->tag_exhausted = true;
        fail_connection(e, s->connection, index);
        return -EOVERFLOW;
    }
    uint32_t i;
    for (i = 0; i < BB_MAX_ATTEMPTS && e->attempts[i].live; ++i) {}
    if (i == BB_MAX_ATTEMPTS) return -ENOSPC;
    uint64_t new_tag = e->next_tag;
    e->next_tag = new_tag == e->tag_limit ? 0 : new_tag + 1;
    e->attempts[i] = (struct bb_attempt){
        .tag = new_tag, .slot = index, .generation = s->generation,
        .requested = bytes, .live = true
    };
    add_stat(e, &e->send_requested_bytes, (uint64_t)bytes);
    add_stat(e, &e->outstanding_data, 1);
    s->send_requested = bytes;
    s->state = BB_SENDING;
    *tag = new_tag;
    return 0;
}

int bb_send_data_cqe(struct bb_engine *e, uint64_t tag, int result, bool more)
{
    if (!e || tag == 0) return -EINVAL;
    struct bb_attempt *a = NULL;
    for (uint32_t i = 0; i < BB_MAX_ATTEMPTS; ++i)
        if (e->attempts[i].live && e->attempts[i].tag == tag) { a = &e->attempts[i]; break; }
    if (!a || a->data_seen) return -ESTALE;
    struct bb_slot *s = &e->slots[a->slot];
    if (s->generation != a->generation || s->state != BB_SENDING || s->read_inflight)
        return -ESTALE;
    a->data_seen = true;
    if (e->outstanding_data) --e->outstanding_data; else e->stats_invalid = true;
    if (result > 0 && (size_t)result <= a->requested)
        add_stat(e, &e->send_completed_bytes, (uint64_t)result);
    if (more && e->policy == BB_COPY) {
        a->live = false;
        if (!s->terminal) fail_connection(e, s->connection, a->slot);
        else maybe_release(e, a->slot);
        return -EPROTO;
    }
    a->promised = more;
    if (more) {
        ++s->pending_notifs; /* A promise exists even for error/zero CQEs. */
        add_stat(e, &e->promised_notifs, 1);
        add_stat(e, &e->outstanding_notifs, 1);
    }
    a->live = more;

    /* A prior connection failure closes delivery but not an issued CQE. */
    if (s->terminal) {
        int rc = result < 0 ? result : (result == 0 ? -EPIPE :
                 ((size_t)result > a->requested ? -EOVERFLOW : 0));
        maybe_release(e, a->slot);
        return rc;
    }

    if (result <= 0 || (size_t)result > a->requested) {
        fail_connection(e, s->connection, a->slot);
        return result < 0 ? result : (result == 0 ? -EPIPE : -EOVERFLOW);
    }
    s->progress += (size_t)result;
    if (s->progress > s->length) {
        fail_connection(e, s->connection, a->slot);
        return -EOVERFLOW;
    }
    if (s->progress == s->length) {
        s->terminal = true;
        add_stat(e, &e->completed, 1);
        add_stat(e, &e->completed_bytes, (uint64_t)s->length);
        queue_pop(e, s->connection, a->slot);
        s->state = BB_RETAINED;
        maybe_release(e, a->slot);
        return 0;
    }
    s->state = BB_SENDABLE; /* Retry same frame; older NOTIFs may still be pending. */
    return 0;
}

int bb_send_notif(struct bb_engine *e, uint64_t tag, uint32_t generation, uint32_t usage)
{
    (void)usage; /* COPIED is metadata, not a byte count or errno. */
    if (!e || tag == 0) return -EINVAL;
    for (uint32_t i = 0; i < BB_MAX_ATTEMPTS; ++i) {
        struct bb_attempt *a = &e->attempts[i];
        if (!a->live || a->tag != tag) continue;
        struct bb_slot *s = &e->slots[a->slot];
        if (!a->data_seen || !a->promised || generation != a->generation ||
            generation != s->generation || s->pending_notifs == 0)
            return -ESTALE;
        a->live = false;
        --s->pending_notifs;
        add_stat(e, &e->completed_notifs, 1);
        if (e->outstanding_notifs) --e->outstanding_notifs; else e->stats_invalid = true;
        if (s->terminal) maybe_release(e, a->slot);
        return 0;
    }
    return -ENOENT;
}

int bb_cancel_request(struct bb_engine *e, uint32_t index, uint32_t generation)
{
    if (!e || index >= e->nslots) return -EINVAL;
    struct bb_slot *s = &e->slots[index];
    if (s->generation == generation && s->cancel_requested) return -EALREADY;
    if (s->generation != generation || !s->read_inflight) return -ESTALE;
    s->cancel_requested = true;
    add_stat(e, &e->outstanding_cancels, 1);
    return 0;
}

int bb_cancel_cqe(struct bb_engine *e, uint32_t index, uint32_t generation, int result)
{
    if (!e || index >= e->nslots) return -EINVAL;
    struct bb_slot *s = &e->slots[index];
    if (s->generation != generation || !s->cancel_requested || s->cancel_seen) return -ESTALE;
    s->cancel_result = result;
    s->cancel_seen = true; /* Original READ remains in flight until bb_read_done. */
    if (e->outstanding_cancels) --e->outstanding_cancels; else e->stats_invalid = true;
    maybe_release(e, index);
    return 0;
}

int bb_stop(struct bb_engine *e)
{
    if (!e) return -EINVAL;
    e->stopping = true;
    return 0;
}

bool bb_drained(const struct bb_engine *e)
{
    if (!e) return false;
    for (uint32_t i = 0; i < e->nslots; ++i)
        if ((e->slots[i].state != BB_FREE && e->slots[i].state != BB_TERMINAL_FAILED) ||
            e->slots[i].read_inflight || cancel_pending(&e->slots[i]) ||
            e->slots[i].pending_notifs != 0 ||
            send_data_pending(e, i, e->slots[i].generation))
            return false;
    for (uint32_t i = 0; i < e->nconn; ++i)
        if (e->conn[i].count != 0) return false;
    for (uint32_t i = 0; i < BB_MAX_ATTEMPTS; ++i)
        if (e->attempts[i].live) return false;
    return true;
}

bool bb_successful(const struct bb_engine *e)
{
    return e && !e->stats_invalid && bb_drained(e) &&
           e->failed == 0 && e->completed == e->admitted;
}
