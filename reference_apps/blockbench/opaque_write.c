#include "opaque_write.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

_Static_assert(IORING_OP_OPAQUE_OBJ == 65, "candidate OPAQUE_OBJ opcode");
_Static_assert(IORING_OP_OPAQUE_COLLECT == 67, "candidate OPAQUE_COLLECT opcode");
_Static_assert(IORING_OP_OPAQUE_BLOCK_READ == 68, "candidate OPAQUE_BLOCK_READ opcode");
_Static_assert(IORING_OP_OPAQUE_BLOCK_WRITE == 69, "candidate OPAQUE_BLOCK_WRITE opcode");
_Static_assert(IORING_OPAQUE_RECV_OBJECT == 1 && IORING_OPAQUE_DISCARD == 2 &&
               IORING_OPAQUE_FREE == 4 && IORING_OPAQUE_STREAM_CLOSE == 8 &&
               IORING_OPAQUE_COMPACT == 9, "OPAQUE_OBJ commands");
_Static_assert(IORING_OPAQUE_BLOCK_RIGHT_READ == 1 && IORING_OPAQUE_BLOCK_RIGHT_WRITE == 4,
               "READ and WRITE rights");
_Static_assert(IORING_OPAQUE_BLOCK_FEAT_READ == 1 && IORING_OPAQUE_BLOCK_FEAT_WRITE == 2,
               "READ and WRITE features");
_Static_assert(IORING_OPAQUE_OBJECT_F_FORWARD_ONLY == 4, "FORWARD_ONLY object flag");
_Static_assert(IORING_CQE_F_MORE == 2 && IORING_CQE_F_NOTIF == 8, "CQE flags");

static void sqe_obj(struct io_uring_sqe *sqe, uint16_t command, uint64_t addr,
                    uint64_t offset, uint32_t length, uint32_t store, uint64_t tag)
{
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_OPAQUE_OBJ;
    sqe->fd = -1;
    sqe->ioprio = command;
    sqe->addr = addr;
    sqe->off = offset;
    sqe->len = length;
    sqe->opaque_store_id = store;
    sqe->user_data = tag;
}

void nwo_sqe_collect(struct io_uring_sqe *sqe, int sock, uint32_t store)
{
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_OPAQUE_COLLECT;
    sqe->fd = sock;
    sqe->opaque_store_id = store;
    sqe->user_data = NWO_TAG_COLLECT;
}

void nwo_sqe_recv_object(struct io_uring_sqe *sqe, uint64_t token, uint64_t offset,
                         uint32_t length, uint32_t store, uint64_t tag)
{
    sqe_obj(sqe, IORING_OPAQUE_RECV_OBJECT, token, offset, length, store, tag);
}

void nwo_sqe_compact(struct io_uring_sqe *sqe, uint64_t handle, uint32_t store, uint64_t tag)
{
    sqe_obj(sqe, IORING_OPAQUE_COMPACT, handle, 0, 0, store, tag);
}

void nwo_sqe_write(struct io_uring_sqe *sqe, int endpoint, uint64_t handle,
                   uint64_t offset, uint32_t length, uint32_t store, uint64_t tag)
{
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_OPAQUE_BLOCK_WRITE;
    sqe->fd = endpoint;
    sqe->addr = handle;
    sqe->off = offset;
    sqe->len = length;
    sqe->opaque_store_id = store;
    sqe->user_data = tag;
}

void nwo_sqe_discard(struct io_uring_sqe *sqe, uint64_t token, uint64_t offset, uint32_t store)
{
    sqe_obj(sqe, IORING_OPAQUE_DISCARD, token, offset, 1, store, NWO_TAG_DISCARD);
}

void nwo_sqe_stream_close(struct io_uring_sqe *sqe, uint64_t token, uint32_t store)
{
    sqe_obj(sqe, IORING_OPAQUE_STREAM_CLOSE, token, 0, 0, store, NWO_TAG_CLOSE);
}

void nwo_ctl_bind(struct io_uring_opaque_block_control *ctl, int auth, uint64_t offset,
                  uint64_t length, uint32_t chunk, uint32_t depth)
{
    nfo_ctl_bind(ctl, auth, offset, length, chunk, depth);
    ctl->rights = NWO_RIGHTS;
}

static bool ctl_reply_shape(const struct io_uring_opaque_block_control *ctl, int endpoint)
{
    return ctl->size == sizeof(*ctl) && ctl->command == IORING_OPAQUE_BLOCK_QUERY &&
           ctl->fd == endpoint && ctl->rights == NWO_RIGHTS &&
           (ctl->features & NWO_FEATURES) == NWO_FEATURES && !ctl->flags &&
           !ctl->__resv[0] && !ctl->__resv[1] && !ctl->__resv[2];
}

int nwo_query_bound_check(const struct io_uring_opaque_block_control *ctl, int endpoint,
                          uint64_t offset, uint64_t length, uint64_t capacity,
                          uint32_t lbs, uint32_t chunk, uint32_t depth)
{
    if (!ctl || !ctl_reply_shape(ctl, endpoint) || ctl->window_start != offset ||
        ctl->window_length != length || ctl->max_bytes != chunk ||
        ctl->depth != depth || ctl->capacity != capacity ||
        ctl->logical_block_size != lbs || ctl->state || ctl->inflight)
        return -EPROTO;
    return 0;
}

int nwo_query_drain_state(const struct io_uring_opaque_block_control *ctl, int endpoint)
{
    const uint32_t both = IORING_OPAQUE_BLOCK_STATE_SHUTDOWN |
                          IORING_OPAQUE_BLOCK_STATE_DRAINED;
    if (!ctl || !ctl_reply_shape(ctl, endpoint) || (ctl->state & ~both) ||
        !(ctl->state & IORING_OPAQUE_BLOCK_STATE_SHUTDOWN) ||
        ((ctl->state & IORING_OPAQUE_BLOCK_STATE_DRAINED) && ctl->inflight))
        return -EPROTO;
    return ctl->state == both && !ctl->inflight;
}

static void fail(struct nwo_adapter *a, int rc)
{
    if (!a->first_error)
        a->first_error = rc < 0 ? rc : -EIO;
    a->stopped = true;
}

static void unknown(struct nwo_adapter *a, int rc)
{
    if (!a->unknown_error)
        a->unknown_error = rc < 0 ? rc : -EPROTO;
    a->ownership_unknown = true;
    fail(a, a->unknown_error);
}

void nwo_fail(struct nwo_adapter *a, int error)
{
    if (a)
        fail(a, error);
}

/* An ambiguous submission or a failed wait: nothing can be retired. */
void nwo_drain_fail(struct nwo_adapter *a, int error)
{
    if (!a)
        return;
    a->drain_error = error < 0 ? error : -EIO;
    unknown(a, a->drain_error);
}

int nwo_init(struct nwo_adapter *a, uint64_t base, uint64_t total, uint32_t chunk,
             uint32_t depth, int endpoint, int sock, uint32_t store)
{
    if (!a || !total || base > UINT64_MAX - total || !chunk || chunk > 1048576 ||
        !depth || depth > NF_MAX_DEPTH || total > (UINT64_C(1) << 40))
        return -EINVAL;
    memset(a, 0, sizeof(*a));
    a->base = base;
    a->total = total;
    a->chunk = chunk;
    a->depth = depth;
    a->endpoint = endpoint;
    a->sock = sock;
    a->store = store;
    a->next_tag = NWO_TAG_BASE;
    a->next_free_tag = NWO_FREE_TAG_BASE;
    return 0;
}

static bool live(enum nwo_state s)
{
    return s == NWO_S_HELD || s == NWO_S_READY || s == NWO_S_DONE;
}

static bool in_flight(enum nwo_state s)
{
    return s == NWO_S_RECV || s == NWO_S_COMPACT || s == NWO_S_WRITE || s == NWO_S_FREEING;
}

/* Slot operations: exhaustion is an ordinary failure; FREEs keep their own range. */
static uint64_t op_tag(struct nwo_adapter *a)
{
    if (a->next_tag >= NWO_FREE_TAG_BASE - 1) {
        fail(a, -EOVERFLOW);
        return 0;
    }
    return ++a->next_tag;
}

static int issue(struct nwo_adapter *a, struct nwo_slot *s, enum nwo_state state, uint64_t tag)
{
    s->state = state;
    s->tag = tag;
    ++a->in_flight;
    return 1;
}

static int next_free(struct nwo_adapter *a, struct nwo_slot *s, struct io_uring_sqe *sqe)
{
    /* FREE tags have their own range, so slot-tag exhaustion still frees. */
    if (a->next_free_tag >= NWO_TAG_COLLECT - 1) {
        unknown(a, -EOVERFLOW);
        return 0;
    }
    uint64_t tag = ++a->next_free_tag;
    nfo_sqe_free(sqe, s->handle, a->store, tag);
    return issue(a, s, NWO_S_FREEING, tag);
}

static int next_close(struct nwo_adapter *a, struct io_uring_sqe *sqe)
{
    a->close_submitted = a->close_live = true;
    nwo_sqe_stream_close(sqe, a->token, a->store);
    return 1;
}

static uint64_t chunks(const struct nwo_adapter *a)
{
    return a->total / a->chunk + (a->total % a->chunk != 0);
}

static bool all_free(const struct nwo_adapter *a)
{
    for (unsigned i = 0; i < a->depth; ++i)
        if (a->slots[i].state != NWO_S_FREE)
            return false;
    return true;
}

/* Order: COLLECT; after a stop only CLOSE and FREEs; otherwise FREE written
 * objects, WRITE compacted ones, COMPACT received ones, then admit RECV_OBJECT
 * ranges, the end-of-stream DISCARD and the final CLOSE. */
int nwo_next_sqe(struct nwo_adapter *a, struct io_uring_sqe *sqe)
{
    if (!a || !sqe)
        return -EINVAL;
    if (a->ownership_unknown)
        return 0;
    if (!a->collect_submitted) {
        a->collect_submitted = a->collect_live = true;
        nwo_sqe_collect(sqe, a->sock, a->store);
        return 1;
    }
    if (a->stopped) {
        if (a->token && !a->close_submitted)
            return next_close(a, sqe);
        for (unsigned i = 0; i < a->depth; ++i)
            if (live(a->slots[i].state))
                return next_free(a, &a->slots[i], sqe);
        return 0;
    }
    for (unsigned i = 0; i < a->depth; ++i)
        if (a->slots[i].state == NWO_S_DONE)
            return next_free(a, &a->slots[i], sqe);
    for (unsigned i = 0; i < a->depth; ++i) {
        struct nwo_slot *s = &a->slots[i];
        if (s->state != NWO_S_READY)
            continue;
        uint64_t tag = op_tag(a);
        if (!tag)
            return nwo_next_sqe(a, sqe);
        nwo_sqe_write(sqe, a->endpoint, s->handle, s->sequence, s->length, a->store, tag);
        if (++a->outstanding_writes > a->max_outstanding_writes)
            a->max_outstanding_writes = a->outstanding_writes;
        return issue(a, s, NWO_S_WRITE, tag);
    }
    for (unsigned i = 0; i < a->depth; ++i) {
        struct nwo_slot *s = &a->slots[i];
        if (s->state != NWO_S_HELD)
            continue;
        uint64_t tag = op_tag(a);
        if (!tag)
            return nwo_next_sqe(a, sqe);
        nwo_sqe_compact(sqe, s->handle, a->store, tag);
        return issue(a, s, NWO_S_COMPACT, tag);
    }
    if (!a->token)
        return 0;
    if (a->next_fill < a->total) {
        for (unsigned i = 0; i < a->depth; ++i) {
            struct nwo_slot *s = &a->slots[i];
            if (s->state != NWO_S_FREE)
                continue;
            uint64_t tag = op_tag(a);
            if (!tag)
                return nwo_next_sqe(a, sqe);
            memset(s, 0, sizeof(*s));
            s->sequence = a->next_fill;
            s->length = (uint32_t)((a->total - a->next_fill) < a->chunk ?
                                   (a->total - a->next_fill) : a->chunk);
            a->next_fill += s->length;
            nwo_sqe_recv_object(sqe, a->token, s->sequence, s->length, a->store, tag);
            return issue(a, s, NWO_S_RECV, tag);
        }
        return 0;
    }
    if (!a->discard_submitted) {
        a->discard_submitted = a->discard_live = true;
        nwo_sqe_discard(sqe, a->token, a->total, a->store);
        return 1;
    }
    if (!a->close_submitted && a->eof_ok && !a->collect_live && !a->discard_live &&
        a->written == a->total && all_free(a))
        return next_close(a, sqe);
    return 0;
}

static void note(struct nwo_adapter *a, const char *op, const struct nwo_slot *s, int res)
{
    if (s)
        nfo_failure_note(&a->failure, op, (int64_t)(s->sequence / a->chunk), a->base + s->sequence, res);
    else
        nfo_failure_note(&a->failure, op, -1, 0, res);
}

static bool handle_known(const struct nwo_adapter *a, uint64_t handle)
{
    for (unsigned i = 0; i < a->depth; ++i)
        if ((live(a->slots[i].state) || a->slots[i].state == NWO_S_COMPACT ||
             a->slots[i].state == NWO_S_WRITE || a->slots[i].state == NWO_S_FREEING) &&
            a->slots[i].handle == handle)
            return true;
    return false;
}

static void retire(struct nwo_adapter *a, struct nwo_slot *s, enum nwo_state next)
{
    s->state = next;
    s->tag = 0;
    if (a->in_flight)
        --a->in_flight;
}

static int on_collect(struct nwo_adapter *a, const struct nfo_cqe *c)
{
    if (!a->collect_live || (c->flags & ~IORING_CQE_F_MORE)) {
        unknown(a, -EPROTO);
        return -EPROTO;
    }
    if (c->flags & IORING_CQE_F_MORE) {
        if (!a->token) {
            if (c->res || !c->big[0] || c->big[1]) {
                unknown(a, -EPROTO);
                return -EPROTO;
            }
            a->token = c->big[0];
            return 0;
        }
        /* A budget stall report; collection continues once objects are freed. */
        if (c->res != -ENOBUFS || c->big[0] != a->token) {
            unknown(a, -EPROTO);
            return -EPROTO;
        }
        ++a->budget_stalls;
        return 0;
    }
    if (c->res > 0 || c->big[0] || c->big[1]) {
        unknown(a, -EPROTO);
        return -EPROTO;
    }
    a->collect_live = false;
    a->collect_res = c->res;
    if (c->res < 0)
        fail(a, c->res);
    else if (!a->token)
        fail(a, -EPROTO); /* ended without attaching: no stream to own */
    return a->first_error;
}

static int on_control(struct nwo_adapter *a, const struct nfo_cqe *c, bool *flag)
{
    if (!*flag || c->flags || c->big[0] || c->big[1]) {
        unknown(a, -EPROTO);
        return -EPROTO;
    }
    *flag = false;
    return 0;
}

static int on_recv(struct nwo_adapter *a, struct nwo_slot *s, const struct nfo_cqe *c)
{
    if (c->flags) {
        unknown(a, -EPROTO);
        return -EPROTO;
    }
    if (c->res <= 0) {
        if (c->big[0] || c->big[1] || !c->res) {
            unknown(a, -EPROTO);
            return -EPROTO;
        }
        retire(a, s, NWO_S_FREE);
        fail(a, c->res);
        return c->res;
    }
    uint64_t handle = c->big[0];
    if (!handle || handle_known(a, handle)) {
        unknown(a, -EPROTO);
        return -EPROTO;
    }
    s->handle = handle;
    retire(a, s, NWO_S_HELD);
    ++a->live_handles;
    if ((uint32_t)c->res != s->length || (c->big[1] & ~(uint64_t)IORING_OPAQUE_OBJECT_F_FORWARD_ONLY)) {
        /* A fresh handle with the wrong shape: FREE it, then ownership-unknown. */
        if (!a->violation)
            a->violation = -EPROTO;
        fail(a, -EPROTO);
        return -EPROTO;
    }
    if (c->big[1])
        ++a->forward_only;
    ++a->recv_objects;
    a->received += s->length;
    return a->first_error;
}

static int on_compact(struct nwo_adapter *a, struct nwo_slot *s, const struct nfo_cqe *c)
{
    if (c->flags || c->big[0] || c->big[1] || c->res > 0 || c->res == -ESTALE) {
        unknown(a, c->res == -ESTALE ? -ESTALE : -EPROTO);
        return a->unknown_error;
    }
    if (c->res < 0) {
        retire(a, s, NWO_S_HELD); /* not consumed: still ours to FREE */
        fail(a, c->res);
        return c->res;
    }
    ++a->compacts;
    retire(a, s, NWO_S_READY);
    return a->first_error;
}

static int on_write(struct nwo_adapter *a, struct nwo_slot *s, const struct nfo_cqe *c)
{
    if (c->flags || c->big[0] || c->big[1] || c->res == -ESTALE) {
        unknown(a, c->res == -ESTALE ? -ESTALE : -EPROTO);
        return a->unknown_error;
    }
    if (a->outstanding_writes)
        --a->outstanding_writes;
    ++a->write_completions;
    retire(a, s, NWO_S_DONE); /* non-consuming: the handle is still live */
    if (c->res < 0 || (uint32_t)c->res != s->length) {
        fail(a, c->res < 0 ? c->res : -EIO);
        return a->first_error;
    }
    s->written = true;
    a->written += s->length;
    return a->first_error;
}

static int on_free(struct nwo_adapter *a, struct nwo_slot *s, const struct nfo_cqe *c)
{
    if (c->flags || c->res || c->big[0] || c->big[1]) {
        unknown(a, c->res < 0 ? c->res : -EPROTO);
        return a->unknown_error;
    }
    retire(a, s, NWO_S_FREE);
    s->handle = 0;
    --a->live_handles;
    ++a->frees;
    return 0;
}

static int on_cqe(struct nwo_adapter *a, const struct nfo_cqe *c);

/* Records the operation whose CQE first failed the run, then dispatches. */
int nwo_on_cqe(struct nwo_adapter *a, const struct nfo_cqe *c)
{
    if (!a || !c)
        return -EINVAL;
    const char *op = "CQE";
    const struct nwo_slot *slot = NULL;
    if (c->user_data == NWO_TAG_COLLECT)
        op = "COLLECT";
    else if (c->user_data == NWO_TAG_DISCARD)
        op = "DISCARD";
    else if (c->user_data == NWO_TAG_CLOSE)
        op = "STREAM_CLOSE";
    else
        for (unsigned i = 0; i < a->depth; ++i) {
            const struct nwo_slot *s = &a->slots[i];
            if (!in_flight(s->state) || s->tag != c->user_data)
                continue;
            slot = s;
            op = s->state == NWO_S_RECV ? "RECV_OBJECT" : s->state == NWO_S_COMPACT ? "COMPACT" :
                 s->state == NWO_S_WRITE ? "WRITE" : "FREE";
            break;
        }
    bool had = a->first_error || a->ownership_unknown || a->violation;
    int rc = on_cqe(a, c);
    if (!had && (a->first_error || a->ownership_unknown || a->violation))
        note(a, op, slot, c->res);
    return rc;
}

static int on_cqe(struct nwo_adapter *a, const struct nfo_cqe *c)
{
    if (a->ownership_unknown)
        return a->unknown_error;
    if (c->user_data == NWO_TAG_COLLECT)
        return on_collect(a, c);
    if (c->user_data == NWO_TAG_DISCARD) {
        int rc = on_control(a, c, &a->discard_live);
        if (rc)
            return rc;
        if (c->res == -ENODATA)
            a->eof_ok = true;
        else if (c->res == 1)
            fail(a, -EPROTO); /* a byte beyond the extent */
        else if (c->res < 0)
            fail(a, c->res);
        else
            unknown(a, -EPROTO);
        return a->first_error;
    }
    if (c->user_data == NWO_TAG_CLOSE) {
        int rc = on_control(a, c, &a->close_live);
        if (rc)
            return rc;
        if (c->res) {
            unknown(a, c->res < 0 ? c->res : -EPROTO);
            return a->unknown_error;
        }
        a->closed = true;
        return 0;
    }
    for (unsigned i = 0; i < a->depth; ++i) {
        struct nwo_slot *s = &a->slots[i];
        if (!in_flight(s->state) || s->tag != c->user_data)
            continue;
        switch (s->state) {
        case NWO_S_RECV:
            return on_recv(a, s, c);
        case NWO_S_COMPACT:
            return on_compact(a, s, c);
        case NWO_S_WRITE:
            return on_write(a, s, c);
        default:
            return on_free(a, s, c);
        }
    }
    unknown(a, -ESTALE);
    return -ESTALE;
}

bool nwo_idle(const struct nwo_adapter *a)
{
    if (!a || a->ownership_unknown)
        return true;
    if (a->in_flight || a->collect_live || a->discard_live || a->close_live)
        return false;
    if (a->stopped && (a->live_handles || (a->token && !a->closed)))
        return false;
    return true;
}

bool nwo_drained(const struct nwo_adapter *a)
{
    return a && !a->ownership_unknown && !a->violation && !a->in_flight &&
           !a->collect_live && !a->discard_live && !a->close_live &&
           !a->live_handles && all_free(a) && (!a->token || a->closed);
}

bool nwo_complete(const struct nwo_adapter *a)
{
    return nwo_drained(a) && !a->first_error && a->closed && a->eof_ok &&
           !a->collect_res && a->written == a->total && a->received == a->total &&
           a->write_completions == chunks(a) && a->recv_objects == chunks(a) &&
           a->compacts == chunks(a) && a->frees == chunks(a);
}

int nwo_run(struct nwo_adapter *a, const struct nwo_ops *ops, void *context)
{
    if (!a || !ops || !ops->submit || !ops->wait)
        return -EINVAL;
    for (;;) {
        struct io_uring_sqe sqe;
        int r;
        while ((r = nwo_next_sqe(a, &sqe)) > 0) {
            int sr = ops->submit(context, &sqe);
            if (sr) {
                nwo_drain_fail(a, sr);
                return NWO_UNDRAINED;
            }
        }
        if (r < 0)
            nwo_fail(a, r);
        if (a->ownership_unknown)
            return NWO_UNDRAINED;
        if (nwo_idle(a))
            break;
        struct nfo_cqe c;
        int wr = ops->wait(context, &c);
        if (wr) {
            nwo_drain_fail(a, wr);
            return NWO_UNDRAINED;
        }
        (void)nwo_on_cqe(a, &c);
        if (a->ownership_unknown)
            return NWO_UNDRAINED;
    }
    if (!nwo_drained(a))
        return NWO_UNDRAINED;
    if (a->first_error)
        return a->first_error;
    return nwo_complete(a) ? 0 : -EIO;
}

int nwo_endpoint_drain(const struct nwo_ctl_ops *ops, void *context, int endpoint,
                       struct io_uring_opaque_block_control *query)
{
    if (!ops || !ops->control || !ops->task_work || !query)
        return -EINVAL;
    struct io_uring_opaque_block_control ctl;
    nfo_ctl_unbind(&ctl, endpoint);
    int rc = ops->control(context, &ctl);
    if (rc)
        return rc < 0 ? rc : -EPROTO;
    for (unsigned i = 0; i < NFO_DRAIN_POLLS; ++i) {
        nfo_ctl_query(query, endpoint);
        rc = ops->control(context, query);
        if (rc)
            return rc < 0 ? rc : -EPROTO;
        rc = nwo_query_drain_state(query, endpoint);
        if (rc)
            return rc < 0 ? rc : 0;
        rc = ops->task_work(context);
        if (rc)
            return rc;
    }
    return -ETIMEDOUT;
}

int nwo_result_json(char *buffer, size_t size, const struct nwo_adapter *a,
                    const struct io_uring_opaque_block_control *query)
{
    if (!buffer || !size || !a || !query || !nwo_complete(a) ||
        nwo_query_drain_state(query, a->endpoint) != 1)
        return -EINVAL;
    int n = snprintf(buffer, size,
        "{\"mode\":\"opaque-recv_object-compact-write\",\"status\":\"WRITE_COMPLETED_UNVERIFIED\",\"durability\":\"none\",\"offset\":%llu,\"bytes\":%llu,\"logical_chunks\":%llu,\"chunk\":%u,\"depth\":%u,\"recv_objects\":%llu,\"compacts\":%llu,\"write_completions\":%llu,\"frees\":%llu,\"forward_only_objects\":%llu,\"budget_stalls\":%llu,\"max_outstanding_writes\":%u,\"errors\":0,\"drained\":true,\"live_handles\":0,\"endpoint_inflight\":%u,\"endpoint_state\":\"SHUTDOWN|DRAINED\"}\n",
        (unsigned long long)a->base, (unsigned long long)a->written,
        (unsigned long long)chunks(a), a->chunk, a->depth,
        (unsigned long long)a->recv_objects, (unsigned long long)a->compacts,
        (unsigned long long)a->write_completions, (unsigned long long)a->frees,
        (unsigned long long)a->forward_only, (unsigned long long)a->budget_stalls,
        a->max_outstanding_writes, query->inflight);
    if (n < 0 || (size_t)n >= size)
        return -ENOSPC;
    return n;
}
