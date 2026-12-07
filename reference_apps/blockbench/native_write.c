#include "native_write.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int fail(struct nw_engine *e, int rc)
{
    if (!e->first_error)
        e->first_error = rc < 0 ? rc : -EIO;
    e->stopped = true;
    return e->first_error;
}

static int unknown(struct nw_engine *e, int rc)
{
    e->ownership_unknown = true;
    return fail(e, rc);
}

static uint64_t new_tag(struct nw_engine *e)
{
    if (e->next_tag == UINT64_MAX) {
        e->tag_exhausted = true;
        fail(e, -EOVERFLOW);
        return 0;
    }
    return ++e->next_tag;
}

int nw_engine_init(struct nw_engine *e, uint64_t base, uint64_t total,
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
    e->next_tag = UINT64_C(0x4e57000000000000);
    return 0;
}

/* Full slots are written first, in window order; then the single RECV. */
int nw_engine_next(struct nw_engine *e, struct nw_action *a)
{
    if (!e || !a)
        return -EINVAL;
    memset(a, 0, sizeof(*a));
    if (e->stopped || e->ownership_unknown)
        return 0;
    unsigned full = e->depth;
    for (unsigned i = 0; i < e->depth; ++i)
        if (e->slots[i].state == NW_SLOT_FULL &&
            (full == e->depth || e->slots[i].sequence < e->slots[full].sequence))
            full = i;
    if (full < e->depth) {
        struct nw_slot *s = &e->slots[full];
        uint64_t tag = new_tag(e);
        if (!tag)
            return e->first_error;
        s->state = NW_SLOT_WRITING;
        s->write_tag = tag;
        ++e->outstanding_writes;
        if (e->outstanding_writes > e->max_outstanding_writes)
            e->max_outstanding_writes = e->outstanding_writes;
        *a = (struct nw_action){NW_ACTION_WRITE, full, tag,
                                e->base + s->sequence, s->length};
        return 1;
    }
    if (e->recv_pending || e->received >= e->total)
        return 0;
    unsigned i;
    for (i = 0; i < e->depth && e->slots[i].state != NW_SLOT_FILLING; ++i)
        ;
    if (i == e->depth) {
        if (e->next_fill >= e->total)
            return 0;
        for (i = 0; i < e->depth && e->slots[i].state != NW_SLOT_FREE; ++i)
            ;
        if (i == e->depth)
            return 0;
        struct nw_slot *s = &e->slots[i];
        uint32_t generation = s->generation + 1;
        if (!generation)
            return fail(e, -EOVERFLOW);
        memset(s, 0, sizeof(*s));
        s->state = NW_SLOT_FILLING;
        s->generation = generation;
        s->sequence = e->next_fill;
        s->length = (size_t)((e->total - e->next_fill) < e->chunk ?
                             (e->total - e->next_fill) : e->chunk);
        e->next_fill += s->length;
    }
    struct nw_slot *s = &e->slots[i];
    uint64_t tag = new_tag(e);
    if (!tag)
        return e->first_error;
    e->recv_pending = true;
    e->recv_tag = tag;
    e->recv_slot = i;
    e->recv_requested = s->length - s->filled;
    *a = (struct nw_action){NW_ACTION_RECV, i, tag, s->filled, e->recv_requested};
    return 1;
}

int nw_engine_cqe(struct nw_engine *e, uint64_t tag, int result,
                  bool more, bool notification)
{
    if (!e)
        return -EINVAL;
    if (e->recv_pending && tag == e->recv_tag) {
        if (more || notification)
            return unknown(e, -EPROTO);
        struct nw_slot *s = &e->slots[e->recv_slot];
        e->recv_pending = false;
        ++e->recv_completions;
        if (s->state != NW_SLOT_FILLING || s->filled + e->recv_requested != s->length)
            return unknown(e, -EPROTO);
        if (result < 0)
            return fail(e, result);
        if (!result)
            return fail(e, -ECONNRESET);
        if ((size_t)result > e->recv_requested)
            return fail(e, -EIO);
        if ((size_t)result < e->recv_requested)
            ++e->short_recvs;
        s->filled += (size_t)result;
        e->received += (uint64_t)result;
        if (s->filled == s->length)
            s->state = NW_SLOT_FULL;
        return e->first_error;
    }
    for (unsigned i = 0; i < e->depth; ++i) {
        struct nw_slot *s = &e->slots[i];
        if (s->state != NW_SLOT_WRITING || s->write_tag != tag)
            continue;
        if (more || notification)
            return unknown(e, -EPROTO);
        if (e->outstanding_writes)
            --e->outstanding_writes;
        ++e->write_completions;
        size_t length = s->length;
        s->state = NW_SLOT_FREE;
        s->write_tag = 0;
        s->filled = 0;
        /* A short or failed write is fatal; it is never retried. */
        if (result < 0 || (size_t)result != length)
            return fail(e, result < 0 ? result : -EIO);
        e->written += length;
        return e->first_error;
    }
    return unknown(e, -ESTALE);
}

void nw_engine_fail(struct nw_engine *e, int error)
{
    if (e)
        (void)fail(e, error);
}

void nw_engine_drain_fail(struct nw_engine *e, int error)
{
    if (!e)
        return;
    e->drain_error = error < 0 ? error : -EIO;
    (void)fail(e, e->drain_error);
}

bool nw_engine_drained(const struct nw_engine *e)
{
    if (!e || e->ownership_unknown || e->recv_pending || e->outstanding_writes)
        return false;
    for (unsigned i = 0; i < e->depth; ++i)
        if (e->slots[i].state == NW_SLOT_WRITING)
            return false;
    return true;
}

bool nw_engine_complete(const struct nw_engine *e)
{
    return e && !e->first_error && e->next_fill == e->total &&
           e->received == e->total && e->written == e->total &&
           nw_engine_drained(e);
}

int nw_run(struct nw_engine *e, const struct nw_ops *ops, void *context)
{
    if (!e || !ops || !ops->submit || !ops->wait)
        return -EINVAL;
    for (;;) {
        struct nw_action a;
        int rc;
        while ((rc = nw_engine_next(e, &a)) > 0) {
            int sr = ops->submit(context, &a);
            if (sr) {
                nw_engine_drain_fail(e, sr);
                return NW_UNDRAINED;
            }
        }
        if (rc < 0)
            nw_engine_fail(e, rc);
        if (e->ownership_unknown)
            return NW_UNDRAINED;
        if (nw_engine_drained(e))
            break;
        uint64_t tag;
        int result;
        bool more, notification;
        rc = ops->wait(context, &tag, &result, &more, &notification);
        if (rc) {
            nw_engine_drain_fail(e, rc);
            return NW_UNDRAINED;
        }
        (void)nw_engine_cqe(e, tag, result, more, notification);
        if (e->ownership_unknown)
            return NW_UNDRAINED;
    }
    if (e->first_error)
        return e->first_error;
    return nw_engine_complete(e) ? 0 : -EIO;
}

int nw_session(struct nw_engine *e, const struct nw_ops *ops, void *ops_context,
               nf_frame_reader_fn reader, nf_frame_writer_fn writer,
               void *sock_context, uint64_t off, uint64_t len, uint64_t seed)
{
    return nw_timed_session(e, ops, ops_context, reader, writer, sock_context,
                            off, len, seed, NULL, NULL);
}

int nw_timed_session(struct nw_engine *e, const struct nw_ops *ops, void *ops_context,
                     nf_frame_reader_fn reader, nf_frame_writer_fn writer,
                     void *sock_context, uint64_t off, uint64_t len, uint64_t seed,
                     void (*drained)(void *), void *mark_context)
{
    if (!reader || !writer)
        return -EINVAL;
    int rc = nw_run(e, ops, ops_context);
    if (rc == NW_UNDRAINED)
        return rc;
    if (drained)
        drained(mark_context); /* S1: before the EOF check and the result frame */
    if (!rc)
        rc = nw_expect_eof(reader, sock_context);
    int wr = nw_server_result(writer, sock_context, rc ? 1 : 0, off, len, seed);
    return rc ? rc : wr;
}

int nw_geometry(uint64_t capacity, int sector, long page, uint64_t off,
                uint64_t len, uint32_t chunk, uint32_t depth)
{
    if (page <= 0 || sector <= 0)
        return -EINVAL;
    uint32_t align = (uint32_t)(sector > (int)sizeof(void *) ? sector : (int)sizeof(void *));
    int rc = nf_validate(off, len, capacity, align, depth, chunk);
    if (rc)
        return rc;
    /* Page-aligned buffers must also satisfy the logical block alignment. */
    if (chunk % (uint64_t)page || (uint64_t)page % align)
        return -EINVAL;
    return 0;
}

int nw_expect_eof(nf_frame_reader_fn reader, void *ctx)
{
    if (!reader)
        return -EINVAL;
    uint8_t extra;
    ssize_t n;
    do {
        n = reader(ctx, &extra, 1);
    } while (n == -EINTR);
    if (n != 0)
        return n < 0 ? (int)n : -EPROTO;
    return 0;
}

int nw_client_handshake(nf_frame_reader_fn reader, nf_frame_writer_fn writer,
                        void *ctx, uint64_t off, uint64_t len, uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE];
    int rc = nf_frame_read(reader, ctx, frame);
    if (rc || nf_frame_check(frame, "BBPG", 0, 0, 0, 0))
        return rc ? rc : -EPROTO;
    nf_frame_make(frame, "BBWQ", 0, off, len, seed);
    rc = nf_frame_write(writer, ctx, frame);
    if (rc)
        return rc;
    rc = nf_frame_read(reader, ctx, frame);
    if (rc)
        return rc;
    return nf_frame_check(frame, "BBWA", 0, off, len, seed);
}

int nw_server_handshake(nf_frame_reader_fn reader, nf_frame_writer_fn writer,
                        void *ctx, uint64_t off, uint64_t len, uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE];
    nf_frame_make(frame, "BBPG", 0, 0, 0, 0);
    int rc = nf_frame_write(writer, ctx, frame);
    if (rc)
        return rc;
    rc = nf_frame_read(reader, ctx, frame);
    bool accepted = !rc && !nf_frame_check(frame, "BBWQ", 0, off, len, seed);
    nf_frame_make(frame, "BBWA", accepted ? 0 : 1, off, len, seed);
    int wr = nf_frame_write(writer, ctx, frame);
    if (wr)
        return wr;
    return accepted ? 0 : (rc ? rc : -EPROTO);
}

int nw_server_result(nf_frame_writer_fn writer, void *ctx, uint8_t status,
                     uint64_t off, uint64_t len, uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE];
    nf_frame_make(frame, "BBWS", status, off, len, seed);
    return nf_frame_write(writer, ctx, frame);
}

int nw_client_result(nf_frame_reader_fn reader, void *ctx,
                     uint64_t off, uint64_t len, uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE];
    int rc = nf_frame_read(reader, ctx, frame);
    if (rc)
        return rc;
    rc = nf_frame_check(frame, "BBWS", 0, off, len, seed);
    if (rc)
        return rc;
    return nw_expect_eof(reader, ctx);
}

int nw_peer_source(nf_frame_writer_fn writer, void *ctx, uint8_t *scratch,
                   size_t chunk, uint64_t off, uint64_t len, uint64_t seed)
{
    if (!writer || !scratch || !chunk || !len || off > UINT64_MAX - len)
        return -EINVAL;
    uint64_t sent = 0;
    while (sent < len) {
        size_t n = (size_t)((len - sent) < chunk ? len - sent : chunk);
        nf_pattern_fill(seed, off + sent, scratch, n);
        size_t done = 0;
        while (done < n) {
            ssize_t w = writer(ctx, scratch + done, n - done);
            if (w == -EINTR)
                continue;
            if (w <= 0)
                return w < 0 ? (int)w : -EPIPE;
            if ((size_t)w > n - done)
                return -EPROTO;
            done += (size_t)w;
        }
        sent += n;
    }
    return 0;
}

int nw_peer_send(nf_frame_writer_fn writer, void *ctx, const uint8_t *buffer,
                 uint64_t len, size_t piece)
{
    if (!writer || !buffer || !len || !piece)
        return -EINVAL;
    uint64_t sent = 0;
    while (sent < len) {
        size_t n = (size_t)((len - sent) < piece ? len - sent : piece);
        ssize_t w = writer(ctx, buffer + sent, n);
        if (w == -EINTR)
            continue;
        if (w <= 0)
            return w < 0 ? (int)w : -EPIPE;
        if ((size_t)w > n)
            return -EPROTO;
        sent += (uint64_t)w;
    }
    return 0;
}

int nw_verify_extent(nw_pread_fn pread_fn, void *ctx, uint8_t *buffer,
                     size_t chunk, uint64_t off, uint64_t len, uint64_t seed,
                     struct nw_verify_result *out)
{
    if (!pread_fn || !buffer || !chunk || !len || off > UINT64_MAX - len || !out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    uint64_t pos = 0;
    while (pos < len) {
        size_t n = (size_t)((len - pos) < chunk ? len - pos : chunk);
        ssize_t r;
        do {
            r = pread_fn(ctx, buffer, n, off + pos);
        } while (r == -EINTR);
        if (r < 0)
            return (int)r;
        if ((size_t)r != n)
            return (size_t)r > n ? -EPROTO : -EIO;
        for (size_t i = 0; i < n; i += 64) {
            uint8_t expected[64];
            size_t m = n - i < sizeof(expected) ? n - i : sizeof(expected);
            nf_pattern_fill(seed, off + pos + i, expected, m);
            for (size_t j = 0; j < m; ++j)
                if (buffer[i + j] != expected[j]) {
                    if (!out->mismatches)
                        out->first_mismatch = off + pos + i + j;
                    ++out->mismatches;
                }
        }
        pos += n;
        out->bytes = pos;
    }
    return out->mismatches ? -EBADMSG : 0;
}

int nw_write_json(char *buffer, size_t size, const struct nw_engine *e)
{
    if (!buffer || !size || !nw_engine_complete(e))
        return -EINVAL;
    int n = snprintf(buffer, size,
        "{\"mode\":\"fixed-recv-write_fixed\",\"status\":\"WRITE_COMPLETED_UNVERIFIED\",\"durability\":\"none\",\"offset\":%llu,\"bytes\":%llu,\"logical_chunks\":%llu,\"chunk\":%u,\"depth\":%u,\"recv_completions\":%llu,\"short_recvs\":%llu,\"write_completions\":%llu,\"max_outstanding_writes\":%u,\"errors\":0,\"drained\":true,\"outstanding_recvs\":0,\"outstanding_writes\":0}\n",
        (unsigned long long)e->base, (unsigned long long)e->written,
        (unsigned long long)(e->total / e->chunk + (e->total % e->chunk != 0)),
        e->chunk, e->depth, (unsigned long long)e->recv_completions,
        (unsigned long long)e->short_recvs, (unsigned long long)e->write_completions,
        e->max_outstanding_writes);
    if (n < 0 || (size_t)n >= size)
        return -ENOSPC;
    return n;
}

int nw_verify_json(char *buffer, size_t size, uint64_t off, uint64_t seed,
                   const struct nw_verify_result *r)
{
    if (!buffer || !size || !r || !r->bytes)
        return -EINVAL;
    int n;
    if (r->mismatches)
        n = snprintf(buffer, size,
            "{\"mode\":\"readback-verify\",\"status\":\"READBACK_MISMATCH\",\"offset\":%llu,\"bytes\":%llu,\"seed\":%llu,\"mismatches\":%llu,\"first_mismatch\":%llu}\n",
            (unsigned long long)off, (unsigned long long)r->bytes,
            (unsigned long long)seed, (unsigned long long)r->mismatches,
            (unsigned long long)r->first_mismatch);
    else
        n = snprintf(buffer, size,
            "{\"mode\":\"readback-verify\",\"status\":\"READBACK_VERIFIED\",\"offset\":%llu,\"bytes\":%llu,\"seed\":%llu,\"mismatches\":0,\"first_mismatch\":null}\n",
            (unsigned long long)off, (unsigned long long)r->bytes,
            (unsigned long long)seed);
    if (n < 0 || (size_t)n >= size)
        return -ENOSPC;
    return n;
}
