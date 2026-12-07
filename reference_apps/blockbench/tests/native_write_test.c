#include "../native_write.h"
#include "test_guard.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static unsigned checks;
#define T(x) do { ++checks; if (!(x)) { fprintf(stderr,"native_write_test:%d\n",__LINE__); return 1; } } while (0)

#define DEV_SIZE (UINT64_C(1) << 20)
#define POOL_CHUNK 65536u
static uint8_t device[DEV_SIZE];
static uint8_t pool[NF_MAX_DEPTH][POOL_CHUNK];

/* Fake kernel for nw_ops: one in-order byte stream feeds RECVs (with a
 * configurable short-receive schedule); WRITEs copy their slot buffer into the
 * fake device at completion time, so a slot reused too early corrupts data. */
enum { MK_MAX = 64 };
enum mk_order { MK_FIFO, MK_LIFO, MK_RECV_FIRST, MK_WRITE_FIRST };
struct mock {
    struct nw_action ops[MK_MAX];
    unsigned n, depth;
    uint32_t chunk;
    uint64_t seed, base, stream_total, stream_pos, next_write_off;
    const size_t *frags;
    unsigned nfrag, frag_i;
    enum mk_order order;
    unsigned recvs_done, writes_done, submits, waits, completions;
    int recv_bad_at, write_bad_at, submit_fail_at, wait_fail_at;
    int recv_bad_res, write_bad_res, submit_fail_res;
    bool write_short;
    int stray_at, dup_at, more_at, notif_at;
    uint64_t last_tag;
    int last_res;
    unsigned bad, recv_inflight, write_inflight, max_writes, max_total;
    unsigned submits_after_fail;
    bool failed;
};

static void mk_init(struct mock *m, uint32_t depth, uint32_t chunk, uint64_t base,
                    uint64_t total, uint64_t seed, enum mk_order order,
                    const size_t *frags, unsigned nfrag)
{
    memset(m, 0, sizeof(*m));
    m->depth = depth;
    m->chunk = chunk;
    m->base = base;
    m->stream_total = total;
    m->seed = seed;
    m->order = order;
    m->frags = frags;
    m->nfrag = nfrag;
    m->next_write_off = base;
    m->recv_bad_at = m->write_bad_at = m->submit_fail_at = m->wait_fail_at = -1;
    m->stray_at = m->dup_at = m->more_at = m->notif_at = -1;
    memset(device, 0xee, sizeof(device));
    memset(pool, 0xcc, sizeof(pool));
}

static bool slot_busy(const struct mock *m, unsigned slot)
{
    for (unsigned i = 0; i < m->n; ++i)
        if (m->ops[i].slot == slot)
            return true;
    return false;
}

static int mk_submit(void *context, const struct nw_action *a)
{
    struct mock *m = context;
    if (m->submit_fail_at >= 0 && m->submits == (unsigned)m->submit_fail_at) {
        ++m->submits;
        m->failed = true;
        return m->submit_fail_res;
    }
    ++m->submits;
    if (m->failed)
        ++m->submits_after_fail;
    if (m->n == MK_MAX || a->slot >= m->depth || slot_busy(m, a->slot)) {
        ++m->bad;
        return -EFAULT;
    }
    if (a->kind == NW_ACTION_RECV) {
        if (m->recv_inflight || !a->length || a->offset + a->length > m->chunk)
            ++m->bad;
        ++m->recv_inflight;
    } else if (a->kind == NW_ACTION_WRITE) {
        /* Issued once each, in window order, aligned and inside the extent. */
        if (a->offset != m->next_write_off || a->offset % 512 || a->length % 512 ||
            !a->length || a->length > m->chunk ||
            a->offset + a->length > m->base + m->stream_total ||
            a->offset + a->length > DEV_SIZE)
            ++m->bad;
        m->next_write_off = a->offset + a->length;
        ++m->write_inflight;
        if (m->write_inflight > m->max_writes)
            m->max_writes = m->write_inflight;
    } else {
        ++m->bad;
    }
    if (m->recv_inflight + m->write_inflight > m->max_total)
        m->max_total = m->recv_inflight + m->write_inflight;
    if (m->recv_inflight + m->write_inflight > m->depth)
        ++m->bad;
    m->ops[m->n++] = *a;
    return 0;
}

static unsigned mk_pick(const struct mock *m)
{
    switch (m->order) {
    case MK_FIFO:
        return 0;
    case MK_LIFO:
        return m->n - 1;
    case MK_RECV_FIRST:
    case MK_WRITE_FIRST: {
        enum nw_action_kind want = m->order == MK_RECV_FIRST ? NW_ACTION_RECV : NW_ACTION_WRITE;
        for (unsigned i = 0; i < m->n; ++i)
            if (m->ops[i].kind == want)
                return i;
        return m->order == MK_RECV_FIRST ? m->n - 1 : 0;
    }
    }
    return 0;
}

static int mk_wait(void *context, uint64_t *tag, int *res, bool *more, bool *notif)
{
    struct mock *m = context;
    ++m->waits;
    if (m->wait_fail_at >= 0 && m->waits == (unsigned)m->wait_fail_at) {
        m->failed = true;
        return -EBADF;
    }
    unsigned c = m->completions++;
    *more = *notif = false;
    if (m->stray_at >= 0 && c == (unsigned)m->stray_at) {
        m->failed = true;
        *tag = 0xdeadbeefull;
        *res = 0;
        return 0;
    }
    if (m->dup_at >= 0 && c == (unsigned)m->dup_at && m->last_tag) {
        m->failed = true;
        *tag = m->last_tag;
        *res = m->last_res;
        return 0;
    }
    if (!m->n)
        return -EDEADLK;
    unsigned i = mk_pick(m);
    struct nw_action a = m->ops[i];
    memmove(&m->ops[i], &m->ops[i + 1], (m->n - i - 1) * sizeof(m->ops[0]));
    --m->n;
    int r;
    if (a.kind == NW_ACTION_RECV) {
        --m->recv_inflight;
        size_t got = a.length;
        if (m->nfrag) {
            size_t frag = m->frags[m->frag_i++ % m->nfrag];
            if (frag < got)
                got = frag; /* short receive */
        }
        if (got > m->stream_total - m->stream_pos)
            got = (size_t)(m->stream_total - m->stream_pos);
        r = (int)got;
        if (m->recv_bad_at >= 0 && m->recvs_done == (unsigned)m->recv_bad_at) {
            m->failed = true;
            r = m->recv_bad_res;
            got = 0;
        }
        nf_pattern_fill(m->seed, m->base + m->stream_pos, pool[a.slot] + a.offset, got);
        m->stream_pos += got;
        ++m->recvs_done;
    } else {
        --m->write_inflight;
        size_t put = a.length;
        r = (int)a.length;
        if (m->write_bad_at >= 0 && m->writes_done == (unsigned)m->write_bad_at) {
            m->failed = true;
            if (m->write_short) {
                put = a.length - 512;
                r = (int)put;
            } else {
                r = m->write_bad_res;
                put = 0;
            }
        }
        if (a.offset <= DEV_SIZE && put <= DEV_SIZE - a.offset)
            memcpy(device + a.offset, pool[a.slot], put);
        else
            ++m->bad;
        ++m->writes_done;
    }
    if (m->more_at >= 0 && c == (unsigned)m->more_at) {
        m->failed = true;
        *more = true;
    }
    if (m->notif_at >= 0 && c == (unsigned)m->notif_at) {
        m->failed = true;
        *notif = true;
    }
    *tag = m->last_tag = a.tag;
    *res = m->last_res = r;
    return 0;
}

static const struct nw_ops mock_ops = { mk_submit, mk_wait };

/* Socket side of the session: EOF (or an extra byte) after the data stream,
 * and the result frame. A frame written while operations are outstanding is
 * a drain violation. */
struct mock_sock {
    struct mock *m;
    uint8_t out[4 * NF_FRAME_SIZE];
    size_t out_len;
    bool extra;
    int read_error;
    unsigned frames_early;
};

static ssize_t sock_read(void *context, void *p, size_t n)
{
    struct mock_sock *s = context;
    if (!n)
        return 0;
    if (s->read_error)
        return s->read_error;
    if (s->extra) {
        s->extra = false;
        *(uint8_t *)p = 0x5a;
        return 1;
    }
    return 0;
}

static ssize_t sock_write(void *context, const void *p, size_t n)
{
    struct mock_sock *s = context;
    if (s->m->n || s->m->recv_inflight || s->m->write_inflight)
        ++s->frames_early;
    if (n > 5)
        n = 5;
    if (n > sizeof(s->out) - s->out_len)
        return -ENOSPC;
    memcpy(s->out + s->out_len, p, n);
    s->out_len += n;
    return (ssize_t)n;
}

struct mock_dev { const uint8_t *bytes; uint64_t size; int fail_at; ssize_t fail_res; unsigned calls; bool eintr_once; };

static ssize_t dev_pread(void *context, void *p, size_t n, uint64_t off)
{
    struct mock_dev *d = context;
    if (d->eintr_once) {
        d->eintr_once = false;
        return -EINTR;
    }
    unsigned call = d->calls++;
    if (d->fail_at >= 0 && call == (unsigned)d->fail_at) {
        if (d->fail_res > 0) {
            memcpy(p, d->bytes + off, (size_t)d->fail_res > n ? n : (size_t)d->fail_res);
        }
        return d->fail_res;
    }
    if (off > d->size || n > d->size - off)
        return -EINVAL;
    memcpy(p, d->bytes + off, n);
    return (ssize_t)n;
}

static uint8_t verify_buf[POOL_CHUNK];

static int extent_matches(uint64_t base, uint64_t total, uint64_t seed)
{
    struct mock_dev d = { device, DEV_SIZE, -1, 0, 0, false };
    struct nw_verify_result r;
    T(nw_verify_extent(dev_pread, &d, verify_buf, 12288, base, total, seed, &r) == 0);
    T(r.bytes == total && r.mismatches == 0);
    uint64_t outside = 0; /* bytes outside the extent stay untouched */
    for (uint64_t i = 0; i < DEV_SIZE; ++i)
        if ((i < base || i >= base + total) && device[i] != 0xee)
            ++outside;
    T(outside == 0);
    return 0;
}

static struct nw_engine E;

static int test_full_run(uint32_t depth, enum mk_order order, const size_t *frags,
                         unsigned nfrag)
{
    const uint32_t chunk = 16384;
    const uint64_t base = 8192, total = 37 * 16384 + 4096, seed = 0x5eed + depth;
    const uint64_t chunks = 38;
    struct mock m;
    mk_init(&m, depth, chunk, base, total, seed, order, frags, nfrag);
    struct mock_sock s = { .m = &m };
    T(nw_engine_init(&E, base, total, chunk, depth) == 0);
    T(nw_session(&E, &mock_ops, &m, sock_read, sock_write, &s, base, total, seed) == 0);
    T(m.bad == 0 && s.frames_early == 0 && m.n == 0);
    T(nw_engine_complete(&E) && nw_engine_drained(&E));
    T(E.written == total && E.received == total && E.write_completions == chunks);
    T(m.writes_done == chunks && m.next_write_off == base + total);
    T(E.recv_completions == m.recvs_done && E.recv_completions >= chunks);
    T(E.short_recvs == E.recv_completions - chunks);
    if (nfrag && frags[0] < chunk)
        T(E.short_recvs > 0);
    T(m.max_total <= depth && E.max_outstanding_writes == m.max_writes);
    if (depth == 1)
        T(m.max_writes == 1 && m.max_total == 1); /* strict RECV/WRITE alternation */
    if (order == MK_RECV_FIRST)
        T(m.max_writes == depth); /* depth admission reached */
    T(s.out_len == NF_FRAME_SIZE && nf_frame_check(s.out, "BBWS", 0, base, total, seed) == 0);
    T(extent_matches(base, total, seed) == 0);
    char json[512];
    int n = nw_write_json(json, sizeof(json), &E);
    T(n > 0 && (size_t)n == strlen(json) && json[n - 1] == '\n');
    T(strstr(json, "\"status\":\"WRITE_COMPLETED_UNVERIFIED\"") &&
      strstr(json, "\"durability\":\"none\"") && strstr(json, "\"bytes\":610304,") &&
      strstr(json, "\"logical_chunks\":38,") && strstr(json, "\"write_completions\":38,"));
    T(nw_write_json(json, 40, &E) == -ENOSPC);
    return 0;
}

/* Ordinary failure: stop admission, drain every issued op, then BBWS 1. */
static int fail_case(uint32_t depth, enum mk_order order, int recv_at, int recv_res,
                     int write_at, int write_res, bool write_short,
                     uint64_t stream_total, int want)
{
    const uint32_t chunk = 16384;
    const uint64_t base = 0, total = 24 * 16384, seed = 77;
    static const size_t frags[] = { 4096, 16384, 1000 };
    struct mock m;
    mk_init(&m, depth, chunk, base, stream_total, seed, order, frags, 3);
    m.recv_bad_at = recv_at;
    m.recv_bad_res = recv_res;
    m.write_bad_at = write_at;
    m.write_bad_res = write_res;
    m.write_short = write_short;
    struct mock_sock s = { .m = &m };
    T(nw_engine_init(&E, base, total, chunk, depth) == 0);
    T(nw_session(&E, &mock_ops, &m, sock_read, sock_write, &s, base, total, seed) == want);
    T(E.first_error == want && E.stopped && nw_engine_drained(&E) && !nw_engine_complete(&E));
    T(m.bad == 0 && m.n == 0 && m.submits_after_fail == 0 && s.frames_early == 0);
    T(s.out_len == NF_FRAME_SIZE && nf_frame_check(s.out, "BBWS", 1, base, total, seed) == 0);
    T(E.written < total && m.writes_done == E.write_completions);
    char json[512];
    T(nw_write_json(json, sizeof(json), &E) == -EINVAL);
    return 0;
}

static int test_failures(void)
{
    const uint32_t depths[] = { 1, NF_MAX_DEPTH };
    const enum mk_order orders[] = { MK_FIFO, MK_LIFO, MK_RECV_FIRST, MK_WRITE_FIRST };
    const uint64_t total = 24 * 16384;
    for (unsigned d = 0; d < 2; ++d)
        for (unsigned o = 0; o < 4; ++o) {
            uint32_t depth = depths[d];
            enum mk_order order = orders[o];
            const int at[] = { 0, 7, 30 };
            for (unsigned k = 0; k < 3; ++k) {
                T(fail_case(depth, order, at[k], -ECONNRESET, -1, 0, false, total, -ECONNRESET) == 0);
                T(fail_case(depth, order, at[k], 0, -1, 0, false, total, -ECONNRESET) == 0);
                T(fail_case(depth, order, at[k], 16385, -1, 0, false, total, -EIO) == 0);
            }
            const int wat[] = { 0, 5, 23 };
            for (unsigned k = 0; k < 3; ++k) {
                T(fail_case(depth, order, -1, 0, wat[k], 0, true, total, -EIO) == 0);
                T(fail_case(depth, order, -1, 0, wat[k], -EIO, false, total, -EIO) == 0);
                T(fail_case(depth, order, -1, 0, wat[k], -ENOSPC, false, total, -ENOSPC) == 0);
                T(fail_case(depth, order, -1, 0, wat[k], 0, false, total, -EIO) == 0);
                T(fail_case(depth, order, -1, 0, wat[k], 16384 + 512, false, total, -EIO) == 0);
            }
            /* Peer closes early: truncated stream is a receive failure. */
            T(fail_case(depth, order, -1, 0, -1, 0, false, total - 4096, -ECONNRESET) == 0);
            T(fail_case(depth, order, -1, 0, -1, 0, false, 1, -ECONNRESET) == 0);
        }
    return 0;
}

/* Ownership unknown or ambiguous submission/wait: NW_UNDRAINED, no frame. */
static int undrained_case(struct mock *m, int want_unknown_error)
{
    struct mock_sock s = { .m = m };
    T(nw_engine_init(&E, 0, 32 * 16384, 16384, m->depth) == 0);
    T(nw_session(&E, &mock_ops, m, sock_read, sock_write, &s, 0, 32 * 16384, 9) == NW_UNDRAINED);
    T(s.out_len == 0 && m->bad == 0 && m->submits_after_fail == 0);
    T(!nw_engine_drained(&E) && !nw_engine_complete(&E) && E.stopped);
    T(E.first_error == want_unknown_error);
    struct nw_action a;
    T(nw_engine_next(&E, &a) == 0 && a.kind == NW_ACTION_NONE);
    return 0;
}

static int test_undrained(void)
{
    static const size_t frags[] = { 3000, 16384 };
    const uint32_t depths[] = { 1, NF_MAX_DEPTH };
    for (unsigned d = 0; d < 2; ++d) {
        const int where[] = { 0, 3, 20 };
        for (unsigned w = 0; w < 3; ++w) {
            struct mock m;
            mk_init(&m, depths[d], 16384, 0, 32 * 16384, 9, MK_LIFO, frags, 2);
            m.stray_at = where[w];
            T(undrained_case(&m, -ESTALE) == 0 && E.ownership_unknown);
            mk_init(&m, depths[d], 16384, 0, 32 * 16384, 9, MK_FIFO, frags, 2);
            m.dup_at = where[w] + 1;
            T(undrained_case(&m, -ESTALE) == 0 && E.ownership_unknown);
            mk_init(&m, depths[d], 16384, 0, 32 * 16384, 9, MK_RECV_FIRST, frags, 2);
            m.more_at = where[w];
            T(undrained_case(&m, -EPROTO) == 0 && E.ownership_unknown);
            mk_init(&m, depths[d], 16384, 0, 32 * 16384, 9, MK_WRITE_FIRST, frags, 2);
            m.notif_at = where[w];
            T(undrained_case(&m, -EPROTO) == 0 && E.ownership_unknown);
            mk_init(&m, depths[d], 16384, 0, 32 * 16384, 9, MK_FIFO, frags, 2);
            m.submit_fail_at = where[w];
            m.submit_fail_res = -EAGAIN;
            T(undrained_case(&m, -EAGAIN) == 0 && E.drain_error == -EAGAIN && !E.ownership_unknown);
            mk_init(&m, depths[d], 16384, 0, 32 * 16384, 9, MK_FIFO, frags, 2);
            m.wait_fail_at = where[w] + 1;
            T(undrained_case(&m, -EBADF) == 0 && E.drain_error == -EBADF && !E.ownership_unknown);
        }
    }
    return 0;
}

static int test_session_eof(void)
{
    const uint64_t total = 4 * 16384;
    struct mock m;
    mk_init(&m, 4, 16384, 0, total, 3, MK_FIFO, NULL, 0);
    struct mock_sock s = { .m = &m, .extra = true };
    T(nw_engine_init(&E, 0, total, 16384, 4) == 0);
    T(nw_session(&E, &mock_ops, &m, sock_read, sock_write, &s, 0, total, 3) == -EPROTO);
    T(nw_engine_complete(&E) && s.frames_early == 0);
    T(s.out_len == NF_FRAME_SIZE && nf_frame_check(s.out, "BBWS", 1, 0, total, 3) == 0);
    mk_init(&m, 4, 16384, 0, total, 3, MK_FIFO, NULL, 0);
    s = (struct mock_sock){ .m = &m, .read_error = -ECONNRESET };
    T(nw_engine_init(&E, 0, total, 16384, 4) == 0);
    T(nw_session(&E, &mock_ops, &m, sock_read, sock_write, &s, 0, total, 3) == -ECONNRESET);
    T(nf_frame_check(s.out, "BBWS", 1, 0, total, 3) == 0);
    T(nw_session(&E, &mock_ops, &m, NULL, sock_write, &s, 0, total, 3) == -EINVAL);
    T(nw_run(&E, NULL, &m) == -EINVAL);
    return 0;
}

static int test_engine_steps(void)
{
    struct nw_action a;
    T(nw_engine_init(&E, 0, 4096, 4096, 0) == -EINVAL);
    T(nw_engine_init(&E, 0, 4096, 4096, NF_MAX_DEPTH + 1) == -EINVAL);
    T(nw_engine_init(&E, 0, 4096, 0, 1) == -EINVAL);
    T(nw_engine_init(&E, 0, 0, 4096, 1) == -EINVAL);
    T(nw_engine_init(&E, UINT64_MAX - 10, 4096, 4096, 1) == -EINVAL);
    T(nw_engine_init(&E, 0, 4096, 1048577, 1) == -EINVAL);
    T(nw_engine_init(&E, 0, (UINT64_C(1) << 40) + 4096, 4096, 1) == -EINVAL);
    T(nw_engine_next(NULL, &a) == -EINVAL && nw_engine_cqe(NULL, 1, 0, false, false) == -EINVAL);

    /* Depth 1: one RECV at a time, short receives fill the same slot. */
    T(nw_engine_init(&E, 4096, 8192, 4096, 1) == 0);
    T(nw_engine_next(&E, &a) == 1 && a.kind == NW_ACTION_RECV && a.slot == 0 &&
      a.offset == 0 && a.length == 4096);
    uint64_t r1 = a.tag;
    struct nw_action none;
    T(nw_engine_next(&E, &none) == 0 && none.kind == NW_ACTION_NONE);
    T(nw_engine_cqe(&E, r1, 1000, false, false) == 0 && E.short_recvs == 1);
    T(nw_engine_next(&E, &a) == 1 && a.kind == NW_ACTION_RECV && a.offset == 1000 &&
      a.length == 3096 && a.tag != r1);
    T(nw_engine_cqe(&E, r1, 3096, false, false) == -ESTALE && E.ownership_unknown);

    T(nw_engine_init(&E, 4096, 8192, 4096, 1) == 0);
    T(nw_engine_next(&E, &a) == 1 && nw_engine_cqe(&E, a.tag, 1000, false, false) == 0);
    T(nw_engine_next(&E, &a) == 1 && nw_engine_cqe(&E, a.tag, 3096, false, false) == 0);
    T(E.slots[0].state == NW_SLOT_FULL && E.received == 4096);
    T(nw_engine_next(&E, &a) == 1 && a.kind == NW_ACTION_WRITE && a.offset == 4096 &&
      a.length == 4096 && a.slot == 0);
    uint64_t w1 = a.tag;
    T(nw_engine_next(&E, &none) == 0); /* depth 1: the only slot is writing */
    T(!nw_engine_drained(&E));
    T(nw_engine_cqe(&E, w1, 4096, false, false) == 0 && E.written == 4096);
    T(nw_engine_next(&E, &a) == 1 && a.kind == NW_ACTION_RECV && a.offset == 0 && a.slot == 0);
    T(E.slots[0].generation == 2 && E.slots[0].sequence == 4096);
    T(nw_engine_cqe(&E, w1, 4096, false, false) == -ESTALE); /* stale write tag */

    /* Depth 16: sixteen writes outstanding, then a freed middle slot refills. */
    T(nw_engine_init(&E, 0, 20 * 4096, 4096, NF_MAX_DEPTH) == 0);
    uint64_t wt[NF_MAX_DEPTH];
    for (unsigned i = 0; i < NF_MAX_DEPTH; ++i) {
        T(nw_engine_next(&E, &a) == 1 && a.kind == NW_ACTION_RECV && a.slot == i);
        T(nw_engine_cqe(&E, a.tag, 4096, false, false) == 0);
        T(nw_engine_next(&E, &a) == 1 && a.kind == NW_ACTION_WRITE && a.offset == (uint64_t)i * 4096);
        wt[i] = a.tag;
    }
    T(E.outstanding_writes == NF_MAX_DEPTH && E.max_outstanding_writes == NF_MAX_DEPTH);
    T(nw_engine_next(&E, &none) == 0);
    T(nw_engine_cqe(&E, wt[7], 4096, false, false) == 0);
    T(nw_engine_next(&E, &a) == 1 && a.kind == NW_ACTION_RECV && a.slot == 7 &&
      E.slots[7].sequence == (uint64_t)NF_MAX_DEPTH * 4096);
    uint64_t rt = a.tag;
    /* A failed write stops admission; the RECV and 14 writes still drain. */
    T(nw_engine_cqe(&E, wt[3], 2048, false, false) == -EIO && E.stopped);
    T(nw_engine_next(&E, &none) == 0 && !nw_engine_drained(&E));
    T(nw_engine_cqe(&E, rt, 4096, false, false) == -EIO);
    T(nw_engine_next(&E, &none) == 0); /* full slot is never written after stop */
    for (unsigned i = 0; i < NF_MAX_DEPTH; ++i)
        if (i != 3 && i != 7) {
            T(!nw_engine_drained(&E));
            T(nw_engine_cqe(&E, wt[i], 4096, false, false) == -EIO);
        }
    T(nw_engine_drained(&E) && !nw_engine_complete(&E) && E.written == 15 * 4096);

    /* Tag exhaustion fails closed. */
    T(nw_engine_init(&E, 0, 4096, 4096, 1) == 0);
    E.next_tag = UINT64_MAX;
    T(nw_engine_next(&E, &a) == -EOVERFLOW && E.tag_exhausted && E.stopped);
    T(nw_engine_drained(&E));

    /* A RECV completion carrying MORE is an ownership violation. */
    T(nw_engine_init(&E, 0, 4096, 4096, 1) == 0);
    T(nw_engine_next(&E, &a) == 1);
    T(nw_engine_cqe(&E, a.tag, 4096, true, false) == -EPROTO && E.ownership_unknown);
    T(!nw_engine_drained(&E));
    nw_engine_drain_fail(&E, -EINTR);
    T(E.drain_error == -EINTR && E.first_error == -EPROTO);
    return 0;
}

static int test_geometry(void)
{
    const uint64_t cap = UINT64_C(1) << 30;
    T(nw_geometry(cap, 512, 4096, 0, 1 << 20, 65536, 1) == 0);
    T(nw_geometry(cap, 4096, 4096, 4096, 4096 * 3, 4096, 16) == 0);
    T(nw_geometry(cap, 512, 4096, 512, 1024, 4096, 1) == 0);        /* sector-aligned tail */
    T(nw_geometry(cap, 512, 4096, 256, 4096, 4096, 1) == -EINVAL);  /* offset */
    T(nw_geometry(cap, 512, 4096, 0, 4000, 4096, 1) == -EINVAL);    /* length */
    T(nw_geometry(cap, 512, 4096, 0, 8192, 2048, 1) == -EINVAL);    /* chunk vs page */
    T(nw_geometry(cap, 4096, 4096, 0, 8192, 6144, 1) == -EINVAL);   /* chunk vs sector */
    T(nw_geometry(cap, 512, 4096, cap - 4096, 8192, 4096, 1) == -EINVAL); /* capacity */
    T(nw_geometry(cap, 512, 4096, cap - 4096, 4096, 4096, 1) == 0);
    T(nw_geometry(cap, 512, 4096, UINT64_MAX - 4095, 4096, 4096, 1) == -EINVAL);
    T(nw_geometry(cap, 8192, 4096, 0, 8192, 8192, 1) == -EINVAL);   /* sector > page */
    T(nw_geometry(cap, 0, 4096, 0, 4096, 4096, 1) == -EINVAL);
    T(nw_geometry(cap, 512, 0, 0, 4096, 4096, 1) == -EINVAL);
    T(nw_geometry(cap, 512, 4096, 0, 4096, 4096, 0) == -EINVAL);
    T(nw_geometry(cap, 512, 4096, 0, 4096, 4096, NF_MAX_DEPTH + 1) == -EINVAL);
    T(nw_geometry(cap, 512, 4096, 0, 4096, 2u << 20, 1) == -EINVAL);
    T(nw_geometry(cap, 512, 4096, 0, 0, 4096, 1) == -EINVAL);
    return 0;
}

struct mock_stream { const uint8_t *bytes; size_t length, position, fragment; bool extra, disconnect, interrupt_once; };
struct mock_writer { uint8_t *bytes; size_t cap, length, fragment; bool interrupt_once, zero, over; int error; };
struct mock_duplex { struct mock_stream input; struct mock_writer output; };

static ssize_t ms_read(void *context, void *out, size_t n)
{
    struct mock_stream *m = context;
    if (m->interrupt_once) { m->interrupt_once = false; return -EINTR; }
    if (m->position == m->length) {
        if (m->extra) { m->extra = false; *(uint8_t *)out = 0x5a; return 1; }
        return m->disconnect ? -ECONNRESET : 0;
    }
    if (n > m->fragment) n = m->fragment;
    if (n > m->length - m->position) n = m->length - m->position;
    memcpy(out, m->bytes + m->position, n);
    m->position += n;
    return (ssize_t)n;
}

static ssize_t mw_write(void *context, const void *p, size_t n)
{
    struct mock_writer *m = context;
    if (m->interrupt_once) { m->interrupt_once = false; return -EINTR; }
    if (m->error) return -m->error;
    if (m->zero) return 0;
    if (m->over) return (ssize_t)n + 1;
    if (n > m->fragment) n = m->fragment;
    if (n > m->cap - m->length) return -ENOSPC;
    memcpy(m->bytes + m->length, p, n);
    m->length += n;
    return (ssize_t)n;
}

static ssize_t dx_read(void *c, void *p, size_t n) { return ms_read(&((struct mock_duplex *)c)->input, p, n); }
static ssize_t dx_write(void *c, const void *p, size_t n) { return mw_write(&((struct mock_duplex *)c)->output, p, n); }

static int test_protocol(void)
{
    uint8_t in[2 * NF_FRAME_SIZE], out[4 * NF_FRAME_SIZE];
    /* kc-block side. */
    nf_frame_make(in, "BBPG", 0, 0, 0, 0);
    nf_frame_make(in + NF_FRAME_SIZE, "BBWA", 0, 4096, 8192, 5);
    struct mock_duplex d = { { in, sizeof(in), 0, 3, false, false, true },
                             { out, sizeof(out), 0, 7, true, false, false, 0 } };
    T(nw_client_handshake(dx_read, dx_write, &d, 4096, 8192, 5) == 0);
    T(d.output.length == NF_FRAME_SIZE && nf_frame_check(out, "BBWQ", 0, 4096, 8192, 5) == 0);
    nf_frame_make(in + NF_FRAME_SIZE, "BBWA", 1, 4096, 8192, 5);  /* peer refused */
    d = (struct mock_duplex){ { in, sizeof(in), 0, 32, false, false, false },
                              { out, sizeof(out), 0, 32, false, false, false, 0 } };
    T(nw_client_handshake(dx_read, dx_write, &d, 4096, 8192, 5) == -EPROTO);
    nf_frame_make(in + NF_FRAME_SIZE, "BBPA", 0, 4096, 8192, 5);  /* READ peer */
    d = (struct mock_duplex){ { in, sizeof(in), 0, 32, false, false, false },
                              { out, sizeof(out), 0, 32, false, false, false, 0 } };
    T(nw_client_handshake(dx_read, dx_write, &d, 4096, 8192, 5) == -EPROTO);
    d = (struct mock_duplex){ { in, NF_FRAME_SIZE + 3, 0, 32, false, false, false },
                              { out, sizeof(out), 0, 32, false, false, false, 0 } };
    T(nw_client_handshake(dx_read, dx_write, &d, 4096, 8192, 5) == -ECONNRESET);
    nf_frame_make(in, "BBPX", 0, 0, 0, 0);
    d = (struct mock_duplex){ { in, sizeof(in), 0, 32, false, false, false },
                              { out, sizeof(out), 0, 32, false, false, false, 0 } };
    T(nw_client_handshake(dx_read, dx_write, &d, 4096, 8192, 5) == -EPROTO && d.output.length == 0);

    /* kc-1 peer side. */
    nf_frame_make(in, "BBWQ", 0, 4096, 8192, 5);
    d = (struct mock_duplex){ { in, NF_FRAME_SIZE, 0, 5, false, false, true },
                              { out, sizeof(out), 0, 4, true, false, false, 0 } };
    T(nw_server_handshake(dx_read, dx_write, &d, 4096, 8192, 5) == 0);
    T(d.output.length == 2 * NF_FRAME_SIZE && nf_frame_check(out, "BBPG", 0, 0, 0, 0) == 0);
    T(nf_frame_check(out + NF_FRAME_SIZE, "BBWA", 0, 4096, 8192, 5) == 0);
    const struct { const char *magic; uint64_t off, len, seed; } bad[] = {
        { "BBRQ", 4096, 8192, 5 }, { "BBWQ", 4097, 8192, 5 },
        { "BBWQ", 4096, 8193, 5 }, { "BBWQ", 4096, 8192, 6 },
    };
    for (unsigned k = 0; k < 4; ++k) {
        nf_frame_make(in, bad[k].magic, 0, bad[k].off, bad[k].len, bad[k].seed);
        d = (struct mock_duplex){ { in, NF_FRAME_SIZE, 0, 32, false, false, false },
                                  { out, sizeof(out), 0, 32, false, false, false, 0 } };
        T(nw_server_handshake(dx_read, dx_write, &d, 4096, 8192, 5) == -EPROTO);
        T(nf_frame_check(out + NF_FRAME_SIZE, "BBWA", 1, 4096, 8192, 5) == 0);
    }

    /* Result frame. */
    struct mock_writer w = { out, sizeof(out), 0, 3, true, false, false, 0 };
    T(nw_server_result(mw_write, &w, 0, 4096, 8192, 5) == 0 && w.length == NF_FRAME_SIZE);
    struct mock_stream m = { out, NF_FRAME_SIZE, 0, 5, false, false, true };
    T(nw_client_result(ms_read, &m, 4096, 8192, 5) == 0);
    m = (struct mock_stream){ out, NF_FRAME_SIZE, 0, 32, true, false, false };
    T(nw_client_result(ms_read, &m, 4096, 8192, 5) == -EPROTO);  /* extra byte */
    m = (struct mock_stream){ out, NF_FRAME_SIZE, 0, 32, false, true, false };
    T(nw_client_result(ms_read, &m, 4096, 8192, 5) == -ECONNRESET);
    m = (struct mock_stream){ out, NF_FRAME_SIZE - 1, 0, 32, false, false, false };
    T(nw_client_result(ms_read, &m, 4096, 8192, 5) == -ECONNRESET);
    m = (struct mock_stream){ out, NF_FRAME_SIZE, 0, 32, false, false, false };
    T(nw_client_result(ms_read, &m, 4096, 8192, 6) == -EPROTO);
    w = (struct mock_writer){ out, sizeof(out), 0, 32, false, false, false, 0 };
    T(nw_server_result(mw_write, &w, 1, 4096, 8192, 5) == 0);
    m = (struct mock_stream){ out, NF_FRAME_SIZE, 0, 32, false, false, false };
    T(nw_client_result(ms_read, &m, 4096, 8192, 5) == -EPROTO);  /* status 1 */
    nf_frame_make(out, "BBRS", 0, 4096, 8192, 5);
    m = (struct mock_stream){ out, NF_FRAME_SIZE, 0, 32, false, false, false };
    T(nw_client_result(ms_read, &m, 4096, 8192, 5) == -EPROTO);  /* READ result */
    w = (struct mock_writer){ out, sizeof(out), 0, 32, false, false, false, EPIPE };
    T(nw_server_result(mw_write, &w, 0, 4096, 8192, 5) == -EPIPE);
    m = (struct mock_stream){ out, 0, 0, 32, false, false, true };
    T(nw_expect_eof(ms_read, &m) == 0 && nw_expect_eof(NULL, &m) == -EINVAL);
    return 0;
}

static uint8_t sent[200000];

static int test_peer_source(void)
{
    for (uint64_t idx = 0; idx < 40; ++idx)
        for (size_t n = 0; n <= 37; ++n) {
            uint8_t got[40];
            nf_pattern_fill(0xabcdef + idx, UINT64_C(0xfffffff0) + idx, got, n);
            for (size_t i = 0; i < n; ++i)
                T(got[i] == nf_pattern_byte(0xabcdef + idx, UINT64_C(0xfffffff0) + idx + i));
        }
    uint8_t scratch[4099];
    const uint64_t offs[] = { 0, 4096, 4093, UINT64_C(1) << 33 };
    const size_t frs[] = { 1, 7, 4096, 100000 };
    for (unsigned o = 0; o < 4; ++o)
        for (unsigned f = 0; f < 4; ++f) {
            struct mock_writer w = { sent, sizeof(sent), 0, frs[f], f == 1, false, false, 0 };
            uint64_t len = f == 0 ? 9000 : 150001;
            T(nw_peer_source(mw_write, &w, scratch, sizeof(scratch), offs[o], len, 31) == 0);
            T(w.length == len && nf_peer_check(sent, (size_t)len, 31, offs[o]) == 0);
            T(nf_peer_check(sent, (size_t)len, 32, offs[o]) == -EBADMSG);
        }
    struct mock_writer w = { sent, sizeof(sent), 0, 100, false, false, false, ECONNRESET };
    T(nw_peer_source(mw_write, &w, scratch, sizeof(scratch), 0, 8192, 1) == -ECONNRESET);
    w = (struct mock_writer){ sent, sizeof(sent), 0, 100, false, true, false, 0 };
    T(nw_peer_source(mw_write, &w, scratch, sizeof(scratch), 0, 8192, 1) == -EPIPE);
    w = (struct mock_writer){ sent, sizeof(sent), 0, 100, false, false, true, 0 };
    T(nw_peer_source(mw_write, &w, scratch, sizeof(scratch), 0, 8192, 1) == -EPROTO);
    w = (struct mock_writer){ sent, 8191, 0, 100000, false, false, false, 0 };
    T(nw_peer_source(mw_write, &w, scratch, sizeof(scratch), 0, 8192, 1) == -ENOSPC);
    T(nw_peer_source(mw_write, &w, scratch, 0, 0, 8192, 1) == -EINVAL);
    T(nw_peer_source(mw_write, &w, scratch, 16, UINT64_MAX, 2, 1) == -EINVAL);
    T(nw_peer_source(NULL, &w, scratch, 16, 0, 2, 1) == -EINVAL);
    return 0;
}

static int test_verifier(void)
{
    const uint64_t base = 12288, len = 300 * 1024 + 512, seed = 4242;
    memset(device, 0, sizeof(device));
    nf_pattern_fill(seed, base, device + base, (size_t)len);
    struct nw_verify_result r;
    struct mock_dev d = { device, DEV_SIZE, -1, 0, 0, true };
    T(nw_verify_extent(dev_pread, &d, verify_buf, 65536, base, len, seed, &r) == 0);
    T(r.bytes == len && r.mismatches == 0 && d.calls == 5);
    char json[384];
    int n = nw_verify_json(json, sizeof(json), base, seed, &r);
    T(n > 0 && strstr(json, "\"status\":\"READBACK_VERIFIED\"") &&
      strstr(json, "\"bytes\":307712,") && strstr(json, "\"first_mismatch\":null}"));
    T(nw_verify_json(json, 30, base, seed, &r) == -ENOSPC);

    device[base + 70000] ^= 0x01;
    d = (struct mock_dev){ device, DEV_SIZE, -1, 0, 0, false };
    T(nw_verify_extent(dev_pread, &d, verify_buf, 65536, base, len, seed, &r) == -EBADMSG);
    T(r.bytes == len && r.mismatches == 1 && r.first_mismatch == base + 70000);
    device[base + len - 1] ^= 0x80;
    device[base] ^= 0x10;
    d = (struct mock_dev){ device, DEV_SIZE, -1, 0, 0, false };
    T(nw_verify_extent(dev_pread, &d, verify_buf, 4096, base, len, seed, &r) == -EBADMSG);
    T(r.mismatches == 3 && r.first_mismatch == base && r.bytes == len);
    n = nw_verify_json(json, sizeof(json), base, seed, &r);
    T(n > 0 && strstr(json, "\"status\":\"READBACK_MISMATCH\"") &&
      strstr(json, "\"mismatches\":3,") && strstr(json, "\"first_mismatch\":12288}"));
    device[base + len - 1] ^= 0x80;
    device[base] ^= 0x10;
    device[base + 70000] ^= 0x01;
    d = (struct mock_dev){ device, DEV_SIZE, -1, 0, 0, false };
    T(nw_verify_extent(dev_pread, &d, verify_buf, 4096, base, len, seed + 1, &r) == -EBADMSG);
    T(r.mismatches > len / 2 && r.first_mismatch == base);
    d = (struct mock_dev){ device, DEV_SIZE, -1, 0, 0, false };
    T(nw_verify_extent(dev_pread, &d, verify_buf, 4096, base + 512, len - 512, seed, &r) == 0);

    d = (struct mock_dev){ device, DEV_SIZE, 2, 4096, 0, false };   /* short */
    T(nw_verify_extent(dev_pread, &d, verify_buf, 65536, base, len, seed, &r) == -EIO);
    d = (struct mock_dev){ device, DEV_SIZE, 0, 0, 0, false };      /* zero */
    T(nw_verify_extent(dev_pread, &d, verify_buf, 65536, base, len, seed, &r) == -EIO);
    d = (struct mock_dev){ device, DEV_SIZE, 1, -EIO, 0, false };   /* error */
    T(nw_verify_extent(dev_pread, &d, verify_buf, 65536, base, len, seed, &r) == -EIO);
    d = (struct mock_dev){ device, DEV_SIZE, 1, 65537, 0, false };  /* oversized */
    T(nw_verify_extent(dev_pread, &d, verify_buf, 65536, base, len, seed, &r) == -EPROTO);
    T(nw_verify_extent(dev_pread, &d, verify_buf, 0, base, len, seed, &r) == -EINVAL);
    T(nw_verify_extent(dev_pread, &d, verify_buf, 4096, base, 0, seed, &r) == -EINVAL);
    T(nw_verify_extent(NULL, &d, verify_buf, 4096, base, len, seed, &r) == -EINVAL);
    r = (struct nw_verify_result){ 0, 0, 0 };
    T(nw_verify_json(json, sizeof(json), base, seed, &r) == -EINVAL);
    return 0;
}

static int test_parser(void)
{
    struct nf_config c;
    char *sw[] = { "serve-write", "--backend=fixed", "--device", "/dev/mock", "--host=h",
        "--port=9", "--offset=4096", "--length=8192", "--chunk=4096", "--depth=16", "--seed=3" };
    T(nf_parse_args(11, sw, &c) == 0 && c.role == NF_ROLE_SERVE_WRITE &&
      c.backend == NF_BACKEND_FIXED && c.depth == 16 && c.offset == 4096 &&
      c.length == 8192 && c.seed == 3 && !strcmp(c.device, "/dev/mock") && !strcmp(c.host, "h"));
    char *pw[] = { "peer", "--direction=write", "--port=9", "--offset=4096", "--length=8192",
        "--chunk=4096", "--seed=3" };
    T(nf_parse_args(7, pw, &c) == 0 && c.role == NF_ROLE_PEER && c.direction == NF_DIRECTION_WRITE);
    char *pr[] = { "peer", "--direction=read", "--port=9", "--offset=4096", "--length=8192",
        "--chunk=4096", "--seed=3" };
    T(nf_parse_args(7, pr, &c) == 0 && c.role == NF_ROLE_PEER && c.direction == NF_DIRECTION_READ);
    char *sr[] = { "serve", "--backend=fixed", "--device=/dev/mock", "--host=h", "--port=9",
        "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0" };
    T(nf_parse_args(10, sr, &c) == 0 && c.role == NF_ROLE_SERVE && c.direction == NF_DIRECTION_NONE);
    char *v[] = { "verify", "--device=/dev/mock", "--offset=4096", "--length=8192",
        "--chunk", "4096", "--seed=3" };
    T(nf_parse_args(7, v, &c) == 0 && c.role == NF_ROLE_VERIFY && c.chunk == 4096 &&
      c.length == 8192 && !strcmp(c.device, "/dev/mock"));
    char *sw_opaque[] = { "serve-write", "--backend=opaque", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0" };
    char *sw_nodepth[] = { "serve-write", "--backend=fixed", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0", "--seed=0" };
    char *sw_dir[] = { "serve-write", "--backend=fixed", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0",
        "--direction=write" };
    char *sw_deep[] = { "serve-write", "--backend=fixed", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=17", "--seed=0" };
    char *p_bad[] = { "peer", "--direction=readwrite", "--port=9", "--offset=0", "--length=4",
        "--chunk=4", "--seed=0" };
    char *p_dev[] = { "peer", "--direction=write", "--port=9", "--offset=0", "--length=4",
        "--chunk=4", "--seed=0", "--device=/dev/mock" };
    char *v_port[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096",
        "--chunk=4096", "--seed=0", "--port=9" };
    char *v_depth[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096",
        "--chunk=4096", "--seed=0", "--depth=1" };
    char *v_host[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096",
        "--chunk=4096", "--seed=0", "--host=h" };
    char *v_backend[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096",
        "--chunk=4096", "--seed=0", "--backend=fixed" };
    char *v_dir[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096",
        "--chunk=4096", "--seed=0", "--direction=write" };
    char *v_nodev[] = { "verify", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0" };
    char *v_noseed[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096" };
    char *s_dir[] = { "serve", "--backend=fixed", "--device=/dev/mock", "--host=h", "--port=9",
        "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0", "--direction=write" };
    char *other[] = { "write", "--device=/dev/mock" };
    /* serve-write --backend=opaque parses since the candidate opaque WRITE
     * backend; the baseline binary refuses it at dispatch (EOPNOTSUPP). */
    T(nf_parse_args(10, sw_opaque, &c) == 0 && c.role == NF_ROLE_SERVE_WRITE &&
      c.backend == NF_BACKEND_OPAQUE);
    T(nf_parse_args(10, sw_nodepth, &c) == -EEXIST);
    T(nf_parse_args(9, sw_nodepth, &c) == -EINVAL);
    T(nf_parse_args(11, sw_dir, &c) == -EINVAL);
    T(nf_parse_args(10, sw_deep, &c) == -EINVAL);
    T(nf_parse_args(7, p_bad, &c) == -EINVAL);
    T(nf_parse_args(8, p_dev, &c) == -EINVAL);
    T(nf_parse_args(7, v_port, &c) == -EINVAL);
    T(nf_parse_args(7, v_depth, &c) == -EINVAL);
    T(nf_parse_args(7, v_host, &c) == -EINVAL);
    T(nf_parse_args(7, v_backend, &c) == -EINVAL);
    T(nf_parse_args(7, v_dir, &c) == -EINVAL);
    T(nf_parse_args(5, v_nodev, &c) == -EINVAL);
    T(nf_parse_args(5, v_noseed, &c) == -EINVAL);
    T(nf_parse_args(11, s_dir, &c) == -EINVAL);
    T(nf_parse_args(2, other, &c) == -EINVAL);
    return 0;
}

/* Timed session: S1 is marked once nw_run has drained, before the EOF check
 * and the result frame; nothing is marked when ownership is unknown. */
struct timed_mark { struct mock *m; struct mock_sock *s; unsigned calls; bool drained_at_mark, frame_before; };

static void on_drained(void *context)
{
    struct timed_mark *t = context;
    ++t->calls;
    t->drained_at_mark = nw_engine_drained(&E) && !t->m->n && !t->m->recv_inflight &&
                         !t->m->write_inflight;
    t->frame_before = t->s->out_len != 0;
}

static int test_timed_session(void)
{
    static const size_t frags[] = { 5000, 16384 };
    const uint64_t total = 24 * 16384;
    for (unsigned k = 0; k < 4; ++k) {
        struct mock m;
        mk_init(&m, k & 1 ? NF_MAX_DEPTH : 1, 16384, 0, total, 5, k & 2 ? MK_LIFO : MK_FIFO, frags, 2);
        struct mock_sock s = { .m = &m };
        struct timed_mark t = { &m, &s, 0, false, false };
        T(nw_engine_init(&E, 0, total, 16384, m.depth) == 0);
        T(nw_timed_session(&E, &mock_ops, &m, sock_read, sock_write, &s, 0, total, 5,
                           on_drained, &t) == 0);
        T(t.calls == 1 && t.drained_at_mark && !t.frame_before && s.frames_early == 0);
        T(s.out_len == NF_FRAME_SIZE && nf_frame_check(s.out, "BBWS", 0, 0, total, 5) == 0);
        T(nw_engine_complete(&E) && extent_matches(0, total, 5) == 0);
    }
    /* Ordinary failure: still marked once, after drain; then BBWS 1. */
    struct mock m;
    mk_init(&m, NF_MAX_DEPTH, 16384, 0, total, 5, MK_FIFO, frags, 2);
    m.write_bad_at = 3;
    m.write_bad_res = -EIO;
    struct mock_sock s = { .m = &m };
    struct timed_mark t = { &m, &s, 0, false, false };
    T(nw_engine_init(&E, 0, total, 16384, NF_MAX_DEPTH) == 0);
    T(nw_timed_session(&E, &mock_ops, &m, sock_read, sock_write, &s, 0, total, 5, on_drained, &t) == -EIO);
    T(t.calls == 1 && t.drained_at_mark && !t.frame_before);
    T(nf_frame_check(s.out, "BBWS", 1, 0, total, 5) == 0);
    /* An extra byte after the stream: S1 is already taken, EOF fails afterwards. */
    mk_init(&m, 4, 16384, 0, 4 * 16384, 5, MK_FIFO, NULL, 0);
    s = (struct mock_sock){ .m = &m, .extra = true };
    t = (struct timed_mark){ &m, &s, 0, false, false };
    T(nw_engine_init(&E, 0, 4 * 16384, 16384, 4) == 0);
    T(nw_timed_session(&E, &mock_ops, &m, sock_read, sock_write, &s, 0, 4 * 16384, 5, on_drained, &t) == -EPROTO);
    T(t.calls == 1 && nf_frame_check(s.out, "BBWS", 1, 0, 4 * 16384, 5) == 0);
    /* Ownership unknown: no mark and no frame. */
    mk_init(&m, 4, 16384, 0, 8 * 16384, 5, MK_FIFO, NULL, 0);
    m.stray_at = 2;
    s = (struct mock_sock){ .m = &m };
    t = (struct timed_mark){ &m, &s, 0, false, false };
    T(nw_engine_init(&E, 0, 8 * 16384, 16384, 4) == 0);
    T(nw_timed_session(&E, &mock_ops, &m, sock_read, sock_write, &s, 0, 8 * 16384, 5, on_drained, &t) == NW_UNDRAINED);
    T(t.calls == 0 && s.out_len == 0);
    /* No hook: identical to nw_session. */
    mk_init(&m, 4, 16384, 0, 4 * 16384, 5, MK_FIFO, NULL, 0);
    s = (struct mock_sock){ .m = &m };
    T(nw_engine_init(&E, 0, 4 * 16384, 16384, 4) == 0);
    T(nw_timed_session(&E, &mock_ops, &m, sock_read, sock_write, &s, 0, 4 * 16384, 5, NULL, NULL) == 0);
    T(nf_frame_check(s.out, "BBWS", 0, 0, 4 * 16384, 5) == 0);
    T(nw_timed_session(&E, &mock_ops, &m, NULL, sock_write, &s, 0, 4 * 16384, 5, NULL, NULL) == -EINVAL);
    return 0;
}

/* Prefill peer: the extent generated up front equals the streamed pattern. */
static uint8_t prefilled[200000];

static int test_prefill_send(void)
{
    const uint64_t offs[] = { 0, 4093, UINT64_C(1) << 34 };
    const size_t pieces[] = { 1, 4096, NW_PREFILL_PIECE };
    const size_t frs[] = { 3, 1000, 300000 }; /* 1000 < piece 4096: short writes */
    for (unsigned o = 0; o < 3; ++o)
        for (unsigned p = 0; p < 3; ++p) {
            uint64_t len = p == 0 ? 5000 : 150001;
            nf_pattern_fill(77, offs[o], prefilled, (size_t)len);
            struct mock_writer w = { sent, sizeof(sent), 0, frs[p], p == 1, false, false, 0 };
            T(nw_peer_send(mw_write, &w, prefilled, len, pieces[p]) == 0 && w.length == len);
            T(nf_peer_check(sent, (size_t)len, 77, offs[o]) == 0);
            uint8_t scratch[4099];
            struct mock_writer v = { prefilled, sizeof(prefilled), 0, 100000, false, false, false, 0 };
            T(nw_peer_source(mw_write, &v, scratch, sizeof(scratch), offs[o], len, 77) == 0);
            T(memcmp(sent, prefilled, (size_t)len) == 0);
        }
    nf_pattern_fill(1, 0, prefilled, 8192);
    struct mock_writer w = { sent, sizeof(sent), 0, 100, false, false, false, EPIPE };
    T(nw_peer_send(mw_write, &w, prefilled, 8192, 4096) == -EPIPE);
    w = (struct mock_writer){ sent, sizeof(sent), 0, 100, false, true, false, 0 };
    T(nw_peer_send(mw_write, &w, prefilled, 8192, 4096) == -EPIPE);
    w = (struct mock_writer){ sent, sizeof(sent), 0, 100, false, false, true, 0 };
    T(nw_peer_send(mw_write, &w, prefilled, 8192, 4096) == -EPROTO);
    T(nw_peer_send(mw_write, &w, prefilled, 0, 4096) == -EINVAL);
    T(nw_peer_send(mw_write, &w, prefilled, 10, 0) == -EINVAL);
    T(nw_peer_send(NULL, &w, prefilled, 10, 1) == -EINVAL && nw_peer_send(mw_write, &w, NULL, 10, 1) == -EINVAL);
    T(NW_PREFILL_PIECE == 1048576);
    return 0;
}

int main(void)
{
    if (bb_test_guard_install(0) != 0)
        return 77;
    static const size_t whole[] = { 1u << 20 };
    static const size_t ragged[] = { 1, 4095, 7, 65536, 512, 16383 };
    static const size_t sector[] = { 512 };
    const enum mk_order orders[] = { MK_FIFO, MK_LIFO, MK_RECV_FIRST, MK_WRITE_FIRST };
    T(test_engine_steps() == 0);
    T(test_geometry() == 0);
    T(test_protocol() == 0);
    T(test_peer_source() == 0);
    T(test_verifier() == 0);
    T(test_parser() == 0);
    for (unsigned o = 0; o < 4; ++o) {
        T(test_full_run(1, orders[o], whole, 1) == 0);
        T(test_full_run(NF_MAX_DEPTH, orders[o], whole, 1) == 0);
        T(test_full_run(1, orders[o], ragged, 6) == 0);
        T(test_full_run(NF_MAX_DEPTH, orders[o], ragged, 6) == 0);
        T(test_full_run(NF_MAX_DEPTH, orders[o], sector, 1) == 0);
    }
    T(test_failures() == 0);
    T(test_undrained() == 0);
    T(test_session_eof() == 0);
    T(test_timed_session() == 0);
    T(test_prefill_send() == 0);
    printf("native_write_test: PASS checks=%u\n", checks);
    return 0;
}
