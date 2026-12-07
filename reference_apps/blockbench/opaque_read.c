#include "opaque_read.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

_Static_assert(IORING_OP_OPAQUE_OBJ == 65, "candidate OPAQUE_OBJ opcode");
_Static_assert(IORING_OP_OPAQUE_OBJ_SEND == 66, "candidate OPAQUE_OBJ_SEND opcode");
_Static_assert(IORING_OP_OPAQUE_BLOCK_READ == 68, "candidate OPAQUE_BLOCK_READ opcode");
_Static_assert(IORING_REGISTER_OPAQUE_STORE == 38, "candidate store registration");
_Static_assert(IORING_REGISTER_OPAQUE_BLOCK == 39, "candidate block registration");
_Static_assert(sizeof(struct io_uring_opaque_block_control) == 96, "control size");
_Static_assert(offsetof(struct io_uring_opaque_block_control, __resv) == 72, "control reserved offset");
_Static_assert(sizeof(struct io_uring_opaque_config) == 112, "store config size");
_Static_assert(sizeof(struct io_uring_opaque_register) == 48, "store registration size");
_Static_assert(IORING_OPAQUE_SEND_LAST == 1, "SEND_LAST flag");
_Static_assert(IORING_OPAQUE_FREE == 4, "FREE command");
_Static_assert(IORING_CQE_F_OPAQUE_CONSUMED == (1U << 6), "CONSUMED flag");
_Static_assert(IORING_OPAQUE_BLOCK_BIND == 0 && IORING_OPAQUE_BLOCK_QUERY == 1 &&
               IORING_OPAQUE_BLOCK_UNBIND == 2, "block control commands");
_Static_assert(IORING_OPAQUE_BLOCK_RIGHT_READ == 1 && IORING_OPAQUE_BLOCK_FEAT_READ == 1,
               "READ right and feature");
_Static_assert(IORING_OPAQUE_BLOCK_STATE_SHUTDOWN == 1 && IORING_OPAQUE_BLOCK_STATE_DRAINED == 2,
               "endpoint state bits");
_Static_assert(sizeof(struct io_uring_sqe) == 64, "SQE size");
_Static_assert(offsetof(struct io_uring_sqe, ioprio) == 2, "SQE ioprio");
_Static_assert(offsetof(struct io_uring_sqe, fd) == 4, "SQE fd");
_Static_assert(offsetof(struct io_uring_sqe, off) == 8, "SQE offset");
_Static_assert(offsetof(struct io_uring_sqe, addr) == 16, "SQE address");
_Static_assert(offsetof(struct io_uring_sqe, len) == 24, "SQE length");
_Static_assert(offsetof(struct io_uring_sqe, msg_flags) == 28, "SQE op flags");
_Static_assert(offsetof(struct io_uring_sqe, user_data) == 32, "SQE tag");
_Static_assert(offsetof(struct io_uring_sqe, buf_index) == 40, "SQE buffer index");
_Static_assert(offsetof(struct io_uring_sqe, opaque_store_id) == 44, "SQE store id");
_Static_assert(offsetof(struct io_uring_sqe, addr3) == 48, "SQE addr3");
_Static_assert(sizeof(struct io_uring_cqe) == 16, "CQE base size");
_Static_assert(offsetof(struct io_uring_cqe, res) == 8, "CQE result");
_Static_assert(offsetof(struct io_uring_cqe, flags) == 12, "CQE flags");
_Static_assert(offsetof(struct io_uring_cqe, big_cqe) == 16, "CQE32 extra words");
_Static_assert(sizeof(struct nfo_cqe) == NFO_CQE_SIZE, "CQE32 copy size");

void nfo_cqe_from_raw(const void *raw32, struct nfo_cqe *out)
{
    const unsigned char *p = raw32;
    memcpy(&out->user_data, p + offsetof(struct io_uring_cqe, user_data), 8);
    memcpy(&out->res, p + offsetof(struct io_uring_cqe, res), 4);
    memcpy(&out->flags, p + offsetof(struct io_uring_cqe, flags), 4);
    memcpy(&out->big[0], p + offsetof(struct io_uring_cqe, big_cqe), 8);
    memcpy(&out->big[1], p + offsetof(struct io_uring_cqe, big_cqe) + 8, 8);
}

/* depth READs + the engine's attempt bound + depth FREEs + 1. */
unsigned nfo_ring_required(uint32_t depth)
{
    if (!depth || depth > NF_MAX_DEPTH)
        return 0;
    return 2 * depth + NF_MAX_ATTEMPTS + 1;
}

unsigned nfo_ring_entries(uint32_t depth)
{
    unsigned required = nfo_ring_required(depth), rounded = 1;
    if (!required)
        return 0;
    while (rounded < required)
        rounded <<= 1;
    return rounded;
}

int nfo_ring_setup_config(uint32_t depth, struct io_uring_params *params,
                          unsigned *requested_entries)
{
    if (!params || !requested_entries || !nfo_ring_entries(depth))
        return -EINVAL;
    memset(params, 0, sizeof(*params));
    params->flags = NFO_RING_FLAGS;
    params->cq_entries = nfo_ring_entries(depth);
    *requested_entries = depth * 2;
    return 0;
}

int nfo_ring_capacity_valid(uint32_t depth, unsigned returned_flags,
                            unsigned returned_sq_entries,
                            unsigned returned_cq_entries)
{
    if (!nfo_ring_required(depth) || returned_flags != NFO_RING_FLAGS ||
        returned_sq_entries < depth)
        return -EINVAL;
    if (returned_cq_entries < nfo_ring_required(depth))
        return -ENOSPC;
    return 0;
}

void nfo_store_cfg(struct io_uring_opaque_config *cfg, uint32_t chunk)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->hard_limit = NFO_STORE_HARD_LIMIT;
    cfg->max_object_size = chunk;
    /* Current kernel UAPI derives object/stream/extent/request capacity from
     * hard_limit and requires max_objects/max_streams/max_extents/max_requests
     * to be zero. */
}

void nfo_store_reg(struct io_uring_opaque_register *reg,
                   const struct io_uring_opaque_config *cfg)
{
    memset(reg, 0, sizeof(*reg));
    reg->size = sizeof(*reg);
    reg->fd = -1;
    reg->config = (uint64_t)(uintptr_t)cfg;
    reg->config_size = sizeof(*cfg);
}

void nfo_ctl_bind(struct io_uring_opaque_block_control *ctl, int auth,
                  uint64_t offset, uint64_t length, uint32_t chunk,
                  uint32_t depth)
{
    memset(ctl, 0, sizeof(*ctl));
    ctl->size = sizeof(*ctl);
    ctl->command = IORING_OPAQUE_BLOCK_BIND;
    ctl->fd = auth;
    ctl->rights = IORING_OPAQUE_BLOCK_RIGHT_READ;
    ctl->window_start = offset;
    ctl->window_length = length;
    ctl->max_bytes = chunk;
    ctl->depth = depth;
}

static void ctl_endpoint(struct io_uring_opaque_block_control *ctl,
                         uint32_t command, int endpoint)
{
    memset(ctl, 0, sizeof(*ctl));
    ctl->size = sizeof(*ctl);
    ctl->command = command;
    ctl->fd = endpoint;
}

void nfo_ctl_query(struct io_uring_opaque_block_control *ctl, int endpoint)
{
    ctl_endpoint(ctl, IORING_OPAQUE_BLOCK_QUERY, endpoint);
}

void nfo_ctl_unbind(struct io_uring_opaque_block_control *ctl, int endpoint)
{
    ctl_endpoint(ctl, IORING_OPAQUE_BLOCK_UNBIND, endpoint);
}

static bool ctl_reply_shape(const struct io_uring_opaque_block_control *ctl,
                            int endpoint)
{
    return ctl->size == sizeof(*ctl) && ctl->command == IORING_OPAQUE_BLOCK_QUERY &&
           ctl->fd == endpoint && ctl->rights == IORING_OPAQUE_BLOCK_RIGHT_READ &&
           (ctl->features & IORING_OPAQUE_BLOCK_FEAT_READ) && !ctl->flags &&
           !ctl->__resv[0] && !ctl->__resv[1] && !ctl->__resv[2];
}

int nfo_query_bound_check(const struct io_uring_opaque_block_control *ctl,
                          int endpoint, uint64_t offset, uint64_t length,
                          uint64_t capacity, uint32_t lbs, uint32_t chunk,
                          uint32_t depth)
{
    if (!ctl || !ctl_reply_shape(ctl, endpoint) || ctl->window_start != offset ||
        ctl->window_length != length || ctl->max_bytes != chunk ||
        ctl->depth != depth || ctl->capacity != capacity ||
        ctl->logical_block_size != lbs || ctl->state || ctl->inflight)
        return -EPROTO;
    return 0;
}

/* 1 drained, 0 not yet, -EPROTO for a reply no UNBINDed endpoint can give. */
int nfo_query_drain_state(const struct io_uring_opaque_block_control *ctl,
                          int endpoint)
{
    const uint32_t both = IORING_OPAQUE_BLOCK_STATE_SHUTDOWN |
                          IORING_OPAQUE_BLOCK_STATE_DRAINED;
    if (!ctl || !ctl_reply_shape(ctl, endpoint) || (ctl->state & ~both) ||
        !(ctl->state & IORING_OPAQUE_BLOCK_STATE_SHUTDOWN) ||
        ((ctl->state & IORING_OPAQUE_BLOCK_STATE_DRAINED) && ctl->inflight))
        return -EPROTO;
    return ctl->state == both && !ctl->inflight;
}

void nfo_sqe_read(struct io_uring_sqe *sqe, int endpoint, uint64_t offset,
                  uint32_t length, uint32_t store, uint64_t tag)
{
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_OPAQUE_BLOCK_READ;
    sqe->fd = endpoint;
    sqe->off = offset;
    sqe->len = length;
    sqe->opaque_store_id = store;
    sqe->user_data = tag;
}

void nfo_sqe_send_last(struct io_uring_sqe *sqe, int sock, uint64_t handle,
                       uint32_t length, uint32_t store, uint64_t tag)
{
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_OPAQUE_OBJ_SEND;
    sqe->fd = sock;
    sqe->ioprio = IORING_OPAQUE_SEND_LAST;
    sqe->addr = handle;
    sqe->len = length;
    sqe->opaque_store_id = store;
    sqe->user_data = tag;
}

void nfo_sqe_free(struct io_uring_sqe *sqe, uint64_t handle, uint32_t store,
                  uint64_t tag)
{
    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_OPAQUE_OBJ;
    sqe->fd = -1;
    sqe->ioprio = IORING_OPAQUE_FREE;
    sqe->addr = handle;
    sqe->opaque_store_id = store;
    sqe->user_data = tag;
}

enum nfo_read_class nfo_read_cqe(const struct nfo_cqe *cqe, uint32_t length,
                                 uint64_t *handle)
{
    *handle = 0;
    if (cqe->flags & (IORING_CQE_F_MORE | IORING_CQE_F_NOTIF))
        return NFO_READ_UNKNOWN;
    if (cqe->res < 0)
        return cqe->big[0] || cqe->big[1] || cqe->flags ? NFO_READ_UNKNOWN :
                                                          NFO_READ_ERROR;
    if (!cqe->big[0])
        return NFO_READ_UNKNOWN;
    *handle = cqe->big[0];
    if ((uint32_t)cqe->res != length || cqe->big[1] || cqe->flags)
        return NFO_READ_FREE_THEN_UNKNOWN;
    return NFO_READ_OK;
}

enum nfo_send_class nfo_send_cqe(const struct nfo_cqe *cqe, uint32_t requested,
                                 int *mapped)
{
    *mapped = -EPROTO;
    if (cqe->flags & (IORING_CQE_F_MORE | IORING_CQE_F_NOTIF))
        return NFO_SEND_UNKNOWN;
    if (!(cqe->flags & IORING_CQE_F_OPAQUE_CONSUMED)) {
        if (cqe->res > 0)
            return NFO_SEND_UNKNOWN;
        *mapped = cqe->res < 0 ? cqe->res : -EIO;
        return NFO_SEND_LIVE_FAIL;
    }
    if (requested && cqe->res >= 0 && (uint32_t)cqe->res == requested) {
        *mapped = cqe->res;
        return NFO_SEND_FULL;
    }
    *mapped = cqe->res < 0 ? cqe->res : -EIO;
    return NFO_SEND_CONSUMED_FAIL;
}

void nfo_failure_note(struct nfo_failure *f, const char *op, int64_t chunk, uint64_t offset, int res)
{
    if (!f || f->set)
        return;
    *f = (struct nfo_failure){ op, chunk, offset, res, true };
}

int nfo_failure_line(char *buf, size_t size, const struct nfo_failure *f)
{
    if (!buf || !size || !f)
        return -EINVAL;
    int n;
    if (!f->set)
        n = snprintf(buf, size, "blockbench: first failed operation: none recorded (no operation result)\n");
    else if (f->chunk < 0)
        n = snprintf(buf, size, "blockbench: first failed operation: op=%s chunk=none offset=none res=%d (%s)\n",
                     f->op, f->res, strerror(f->res < 0 ? -f->res : f->res));
    else
        n = snprintf(buf, size, "blockbench: first failed operation: op=%s chunk=%lld offset=%llu res=%d (%s)\n",
                     f->op, (long long)f->chunk, (unsigned long long)f->offset, f->res,
                     strerror(f->res < 0 ? -f->res : f->res));
    if (n < 0 || (size_t)n >= size)
        return -ENOSPC;
    return n;
}

static void note_slot(struct nfo_adapter *a, const char *op, unsigned slot, int res)
{
    const struct nf_engine *e = &a->engine;
    nfo_failure_note(&a->failure, op, (int64_t)(e->slots[slot].sequence / e->chunk),
                     e->base + e->slots[slot].sequence, res);
}

static void unknown(struct nfo_adapter *a, int error)
{
    if (!a->unknown_error)
        a->unknown_error = error < 0 ? error : -EPROTO;
    a->ownership_unknown = true;
    a->engine.ownership_unknown = true;
    nf_engine_fail(&a->engine, a->unknown_error);
}

int nfo_init(struct nfo_adapter *a, uint64_t base, uint64_t total,
             uint32_t chunk, uint32_t depth, int endpoint, int sock,
             uint32_t store)
{
    if (!a)
        return -EINVAL;
    memset(a, 0, sizeof(*a));
    int rc = nf_engine_init(&a->engine, base, total, chunk, depth);
    if (rc)
        return rc;
    a->endpoint = endpoint;
    a->sock = sock;
    a->store = store;
    a->next_free_tag = NFO_FREE_TAG_BASE;
    a->next_retry_tag = NFO_RETRY_TAG_BASE;
    a->backoff_ns = NFO_BACKOFF_MIN_NS;
    return 0;
}

static bool handle_known(const struct nfo_adapter *a, uint64_t handle)
{
    for (unsigned i = 0; i < a->engine.depth; ++i)
        if (a->hstate[i] != NFO_H_NONE && a->handle[i] == handle)
            return true;
    return false;
}

static void handle_live(struct nfo_adapter *a, unsigned slot, uint64_t handle)
{
    a->handle[slot] = handle;
    a->hstate[slot] = NFO_H_LIVE;
    ++a->live_handles;
}

static void handle_gone(struct nfo_adapter *a, unsigned slot)
{
    a->handle[slot] = 0;
    a->hstate[slot] = NFO_H_NONE;
    if (a->live_handles)
        --a->live_handles;
}

/* After a stop, every handle that was read but will not be sent is freed. */
int nfo_next_free(struct nfo_adapter *a, struct io_uring_sqe *sqe)
{
    if (!a || !sqe)
        return -EINVAL;
    if (a->ownership_unknown || !a->engine.stopped)
        return 0;
    for (unsigned i = 0; i < a->engine.depth; ++i) {
        if (a->hstate[i] != NFO_H_LIVE)
            continue;
        if (a->next_free_tag == UINT64_MAX) {
            unknown(a, -EOVERFLOW);
            return 0;
        }
        a->free_tag[i] = a->next_free_tag++;
        a->hstate[i] = NFO_H_FREEING;
        ++a->frees_out;
        nfo_sqe_free(sqe, a->handle[i], a->store, a->free_tag[i]);
        return 1;
    }
    return 0;
}

/* READs first, then the single in-order SEND_LAST, then FREEs. */
int nfo_next_sqe(struct nfo_adapter *a, struct io_uring_sqe *sqe)
{
    if (!a || !sqe)
        return -EINVAL;
    if (a->ownership_unknown)
        return 0;
    struct nf_engine *e = &a->engine;
    /* -ENOBUFS retries: after a stop, a waiting retry is retired as that
     * read's failure (no handle exists); otherwise a ready one is re-issued
     * for the same chunk, which keeps its sequence and so the send order. */
    for (unsigned i = 0; i < e->depth; ++i) {
        if (a->rstate[i] != NFO_R_WAIT && a->rstate[i] != NFO_R_READY)
            continue;
        if (e->stopped) {
            a->rstate[i] = NFO_R_NONE;
            (void)nf_engine_read_cqe(e, e->slots[i].read_tag, -ENOBUFS);
            continue;
        }
        if (a->rstate[i] != NFO_R_READY)
            continue;
        if (a->next_retry_tag == UINT64_MAX) {
            unknown(a, -EOVERFLOW);
            return 0;
        }
        a->retry_tag[i] = a->next_retry_tag++;
        a->rstate[i] = NFO_R_INFLIGHT;
        ++a->read_enobufs_retries;
        nfo_sqe_read(sqe, a->endpoint, e->slots[i].sequence, (uint32_t)e->slots[i].length,
                     a->store, a->retry_tag[i]);
        return 1;
    }
    struct nf_action act;
    int rc = nf_engine_next_read(e, &act);
    if (rc > 0) {
        nfo_sqe_read(sqe, a->endpoint, act.offset - e->base,
                     (uint32_t)act.length, a->store, act.tag);
        ++a->reads_submitted;
        return 1;
    }
    if (rc < 0)
        nf_engine_fail(e, rc);
    rc = nf_engine_next_send(e, &act);
    if (rc > 0) {
        struct nf_slot *s = &e->slots[act.slot];
        if (s->send_offset || act.length != s->length ||
            a->hstate[act.slot] != NFO_H_LIVE || !a->handle[act.slot]) {
            /* Never submitted: retire the attempt, then end ownership-unknown;
             * the slot's handle state no longer matches the engine. */
            note_slot(a, "SEND_LAST", act.slot, -EPROTO);
            (void)nf_engine_send_cqe(e, act.tag, -EPROTO, false, false);
            unknown(a, -EPROTO);
            return 0;
        } else {
            a->hstate[act.slot] = NFO_H_SENDING;
            nfo_sqe_send_last(sqe, a->sock, a->handle[act.slot],
                              (uint32_t)act.length, a->store, act.tag);
            ++a->sends_submitted;
            return 1;
        }
    } else if (rc < 0) {
        nf_engine_fail(e, rc);
    }
    return nfo_next_free(a, sqe);
}

/* tag is the engine's read tag for the slot (the CQE may carry a retry tag). */
static int on_read(struct nfo_adapter *a, unsigned slot, uint64_t tag, const struct nfo_cqe *cqe)
{
    struct nf_engine *e = &a->engine;
    uint64_t handle;
    switch (nfo_read_cqe(cqe, (uint32_t)e->slots[slot].length, &handle)) {
    case NFO_READ_ERROR:
        if (cqe->res == -ENOBUFS && !e->stopped) {
            a->rstate[slot] = NFO_R_WAIT; /* back-pressure: no handle, no partial state */
            return 0;
        }
        note_slot(a, "READ", slot, cqe->res);
        return nf_engine_read_cqe(e, tag, cqe->res);
    case NFO_READ_OK:
        if (a->hstate[slot] != NFO_H_NONE || handle_known(a, handle))
            break;
        handle_live(a, slot, handle);
        a->progress = true;
        a->backoff_ns = NFO_BACKOFF_MIN_NS;
        return nf_engine_read_cqe(e, tag, cqe->res);
    case NFO_READ_FREE_THEN_UNKNOWN:
        if (a->hstate[slot] != NFO_H_NONE || handle_known(a, handle))
            break;
        /* FREE the stray handle first; the run still ends ownership-unknown. */
        handle_live(a, slot, handle);
        if (!a->violation)
            a->violation = -EPROTO;
        note_slot(a, "READ", slot, cqe->res);
        (void)nf_engine_read_cqe(e, tag, -EPROTO);
        return -EPROTO;
    case NFO_READ_UNKNOWN:
        break;
    }
    note_slot(a, "READ", slot, cqe->res);
    unknown(a, -EPROTO);
    return -EPROTO;
}

static int on_send(struct nfo_adapter *a, unsigned attempt, const struct nfo_cqe *cqe)
{
    struct nf_engine *e = &a->engine;
    unsigned slot = e->attempts[attempt].slot;
    int mapped;
    if (slot >= e->depth || a->hstate[slot] != NFO_H_SENDING) {
        nfo_failure_note(&a->failure, "SEND_LAST", -1, 0, cqe->res);
        unknown(a, -EPROTO);
        return -EPROTO;
    }
    switch (nfo_send_cqe(cqe, (uint32_t)e->attempts[attempt].requested, &mapped)) {
    case NFO_SEND_FULL:
        handle_gone(a, slot);
        break;
    case NFO_SEND_CONSUMED_FAIL:
        note_slot(a, "SEND_LAST", slot, cqe->res);
        handle_gone(a, slot);
        break;
    case NFO_SEND_LIVE_FAIL:
        note_slot(a, "SEND_LAST", slot, cqe->res);
        a->hstate[slot] = NFO_H_LIVE;
        break;
    case NFO_SEND_UNKNOWN:
        note_slot(a, "SEND_LAST", slot, cqe->res);
        unknown(a, -EPROTO);
        return -EPROTO;
    }
    return nf_engine_send_cqe(e, cqe->user_data, mapped, false, false);
}

static int on_free(struct nfo_adapter *a, unsigned slot, const struct nfo_cqe *cqe)
{
    if (cqe->flags || cqe->res) {
        note_slot(a, "FREE", slot, cqe->res);
        unknown(a, cqe->res < 0 ? cqe->res : -EPROTO);
        return a->unknown_error;
    }
    handle_gone(a, slot);
    a->free_tag[slot] = 0;
    --a->frees_out;
    ++a->frees_completed;
    return 0;
}

int nfo_on_cqe(struct nfo_adapter *a, const struct nfo_cqe *cqe)
{
    if (!a || !cqe)
        return -EINVAL;
    struct nf_engine *e = &a->engine;
    uint64_t tag = cqe->user_data;
    /* Any CQE but another -ENOBUFS lets the retries already waiting go; an
     * -ENOBUFS frees nothing, and releasing on it would spin the retries. */
    if (cqe->res != -ENOBUFS)
        for (unsigned i = 0; i < e->depth; ++i)
            if (a->rstate[i] == NFO_R_WAIT)
                a->rstate[i] = NFO_R_READY;
    for (unsigned i = 0; i < e->depth; ++i)
        if (a->hstate[i] == NFO_H_FREEING && a->free_tag[i] == tag)
            return on_free(a, i, cqe);
    for (unsigned i = 0; i < e->depth; ++i)
        if (e->slots[i].used && e->slots[i].read_pending && a->rstate[i] == NFO_R_NONE &&
            e->slots[i].read_tag == tag)
            return on_read(a, i, tag, cqe);
    for (unsigned i = 0; i < e->depth; ++i)
        if (e->slots[i].used && e->slots[i].read_pending && a->rstate[i] == NFO_R_INFLIGHT &&
            a->retry_tag[i] == tag) {
            a->rstate[i] = NFO_R_NONE;
            a->retry_tag[i] = 0;
            return on_read(a, i, e->slots[i].read_tag, cqe);
        }
    for (unsigned j = 0; j < NF_MAX_ATTEMPTS; ++j)
        if (e->attempts[j].live && e->attempts[j].tag == tag)
            return on_send(a, j, cqe);
    /* Unknown tag (e.g. a cancel result, or a stale tag of a retried read). */
    nfo_failure_note(&a->failure, "CQE", -1, 0, cqe->res);
    unknown(a, -ESTALE);
    return -ESTALE;
}

unsigned nfo_kernel_inflight(const struct nfo_adapter *a)
{
    if (!a)
        return 0;
    const struct nf_engine *e = &a->engine;
    unsigned waiting = 0;
    for (unsigned i = 0; i < e->depth; ++i)
        waiting += a->rstate[i] == NFO_R_WAIT || a->rstate[i] == NFO_R_READY;
    unsigned reads = e->outstanding_reads > waiting ? e->outstanding_reads - waiting : 0;
    return reads + e->outstanding_data + e->outstanding_notifs + a->frees_out;
}

bool nfo_backoff_needed(const struct nfo_adapter *a)
{
    if (!a || a->ownership_unknown || a->engine.stopped || nfo_kernel_inflight(a))
        return false;
    for (unsigned i = 0; i < a->engine.depth; ++i)
        if (a->rstate[i] == NFO_R_WAIT)
            return true;
    return false;
}

void nfo_backoff_done(struct nfo_adapter *a, uint64_t waited_ns)
{
    if (!a)
        return;
    a->read_enobufs_backoff_ns += waited_ns;
    for (unsigned i = 0; i < a->engine.depth; ++i)
        if (a->rstate[i] == NFO_R_WAIT)
            a->rstate[i] = NFO_R_READY;
    a->backoff_ns = a->backoff_ns >= NFO_BACKOFF_MAX_NS / 2 ? NFO_BACKOFF_MAX_NS : 2 * a->backoff_ns;
}

int nfo_tick(struct nfo_adapter *a, uint64_t now)
{
    if (!a || a->ownership_unknown || a->engine.stopped)
        return 0;
    if (!a->clock_started || a->progress) {
        a->clock_started = true;
        a->progress = false;
        a->last_progress_ns = now;
        return 0;
    }
    for (unsigned i = 0; i < a->engine.depth; ++i)
        if (a->rstate[i] != NFO_R_NONE && now - a->last_progress_ns >= NFO_PROGRESS_LIMIT_NS) {
            note_slot(a, "READ", i, -ENOBUFS);
            nf_engine_fail(&a->engine, -ETIMEDOUT);
            return 1;
        }
    return 0;
}

bool nfo_idle(const struct nfo_adapter *a)
{
    if (!a || a->ownership_unknown)
        return true;
    if (!nf_engine_drained(&a->engine) || a->frees_out)
        return false;
    for (unsigned i = 0; i < a->engine.depth; ++i)
        if (a->hstate[i] == NFO_H_SENDING || a->hstate[i] == NFO_H_FREEING ||
            (a->hstate[i] == NFO_H_LIVE && a->engine.stopped))
            return false;
    return true;
}

bool nfo_drained(const struct nfo_adapter *a)
{
    if (!a || a->ownership_unknown || a->violation || a->live_handles ||
        a->frees_out || !nf_engine_drained(&a->engine))
        return false;
    for (unsigned i = 0; i < a->engine.depth; ++i)
        if (a->hstate[i] != NFO_H_NONE)
            return false;
    return true;
}

static uint64_t chunks(const struct nf_engine *e)
{
    return e->total / e->chunk + (e->total % e->chunk != 0);
}

bool nfo_complete(const struct nfo_adapter *a)
{
    return nfo_drained(a) && nf_engine_complete(&a->engine) &&
           a->engine.send_data_completions == chunks(&a->engine) &&
           a->sends_submitted == chunks(&a->engine) &&
           a->engine.useful_bytes == a->engine.total;
}

int nfo_result_json(char *buffer, size_t size, const struct nfo_adapter *a,
                    const struct io_uring_opaque_block_control *query)
{
    if (!buffer || !a || !query || !nfo_complete(a) ||
        nfo_query_drain_state(query, a->endpoint) != 1)
        return -EINVAL;
    int n = snprintf(buffer, size,
        "{\"mode\":\"opaque-read-send_last\",\"status\":\"FUNCTIONAL_ONLY_VERIFIED\",\"bytes\":%llu,\"logical_chunks\":%llu,\"send_data_completions\":%llu,\"errors\":0,\"drained\":true,\"outstanding_reads\":%u,\"outstanding_data\":%u,\"live_handles\":%u,\"outstanding_frees\":%u,\"endpoint_inflight\":%u,\"endpoint_state\":\"SHUTDOWN|DRAINED\",\"read_enobufs_retries\":%llu,\"read_enobufs_backoff_ns\":%llu}\n",
        (unsigned long long)a->engine.useful_bytes,
        (unsigned long long)chunks(&a->engine),
        (unsigned long long)a->engine.send_data_completions,
        a->engine.outstanding_reads, a->engine.outstanding_data,
        a->live_handles, a->frees_out, query->inflight,
        (unsigned long long)a->read_enobufs_retries,
        (unsigned long long)a->read_enobufs_backoff_ns);
    if (n < 0 || (size_t)n >= size)
        return -ENOSPC;
    return n;
}
