#include "../opaque_write.h"
#include "../native_fixed.h"
#include "test_guard.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static unsigned checks;
#define T(x) do { ++checks; if (!(x)) { fprintf(stderr,"opaque_write_test:%d\n",__LINE__); return 1; } } while (0)

#define EP 7
#define SOCK 9
#define STORE 3u
#define TOKEN UINT64_C(0x8000000100000005)

static bool zero_from(const void *p, size_t from, size_t to)
{
    for (size_t i = from; i < to; ++i)
        if (((const unsigned char *)p)[i])
            return false;
    return true;
}

static int test_encoding(void)
{
    struct io_uring_sqe s;
    nwo_sqe_collect(&s, SOCK, STORE);
    T(s.opcode == IORING_OP_OPAQUE_COLLECT && s.fd == SOCK && s.opaque_store_id == STORE &&
      s.user_data == NWO_TAG_COLLECT && !s.ioprio && !s.addr && !s.off && !s.len &&
      !s.msg_flags && !s.flags && !s.buf_index && !s.addr3 && !s.personality);
    nwo_sqe_recv_object(&s, TOKEN, 65536, 4096, STORE, 0x77);
    T(s.opcode == IORING_OP_OPAQUE_OBJ && s.fd == -1 && s.ioprio == IORING_OPAQUE_RECV_OBJECT &&
      s.addr == TOKEN && s.off == 65536 && s.len == 4096 && s.opaque_store_id == STORE &&
      s.user_data == 0x77 && !s.rw_flags && !s.addr3 && !s.buf_index && !s.flags);
    nwo_sqe_compact(&s, 0x1234, STORE, 0x78);
    T(s.opcode == IORING_OP_OPAQUE_OBJ && s.fd == -1 && s.ioprio == IORING_OPAQUE_COMPACT &&
      s.addr == 0x1234 && !s.off && !s.len && !s.addr3 && s.user_data == 0x78);
    nwo_sqe_write(&s, EP, 0x1234, 8192, 4096, STORE, 0x79);
    T(s.opcode == IORING_OP_OPAQUE_BLOCK_WRITE && s.fd == EP && s.addr == 0x1234 &&
      s.off == 8192 && s.len == 4096 && s.opaque_store_id == STORE && s.user_data == 0x79 &&
      !s.ioprio && !s.rw_flags && !s.addr3 && !s.buf_index && !s.flags && !s.__pad2[0]);
    nwo_sqe_discard(&s, TOKEN, 1 << 20, STORE);
    T(s.opcode == IORING_OP_OPAQUE_OBJ && s.fd == -1 && s.ioprio == IORING_OPAQUE_DISCARD &&
      s.addr == TOKEN && s.off == 1 << 20 && s.len == 1 && !s.addr3 && s.user_data == NWO_TAG_DISCARD);
    nwo_sqe_stream_close(&s, TOKEN, STORE);
    T(s.opcode == IORING_OP_OPAQUE_OBJ && s.fd == -1 && s.ioprio == IORING_OPAQUE_STREAM_CLOSE &&
      s.addr == TOKEN && !s.off && !s.len && !s.addr3 && s.user_data == NWO_TAG_CLOSE);
    /* Raw byte layout of the WRITE SQE against the vendored header. */
    unsigned char raw[64];
    nwo_sqe_write(&s, EP, 0x1122334455667788ull, 0x10000, 0x2000, STORE, 0xabcdull);
    memcpy(raw, &s, sizeof(raw));
    uint64_t v64; uint32_t v32; int32_t fd;
    T(raw[0] == IORING_OP_OPAQUE_BLOCK_WRITE && raw[0] == 69 && !raw[1] && !raw[2] && !raw[3]);
    memcpy(&fd, raw + 4, 4); T(fd == EP);
    memcpy(&v64, raw + 8, 8); T(v64 == 0x10000);
    memcpy(&v64, raw + 16, 8); T(v64 == 0x1122334455667788ull);
    memcpy(&v32, raw + 24, 4); T(v32 == 0x2000);
    memcpy(&v32, raw + 28, 4); T(v32 == 0);
    memcpy(&v64, raw + 32, 8); T(v64 == 0xabcd);
    memcpy(&v32, raw + 44, 4); T(v32 == STORE);
    T(zero_from(raw, 40, 44) && zero_from(raw, 48, 64));
    T(NWO_RIGHTS == 5 && NWO_FEATURES == 3);
    T(NWO_TAG_BASE < NWO_FREE_TAG_BASE && NWO_FREE_TAG_BASE < NWO_TAG_COLLECT &&
      NWO_TAG_COLLECT < NWO_TAG_DISCARD && NWO_TAG_DISCARD < NWO_TAG_CLOSE);
    return 0;
}

static void reply(struct io_uring_opaque_block_control *q, uint32_t state, uint32_t inflight)
{
    memset(q, 0, sizeof(*q));
    q->size = sizeof(*q); q->command = IORING_OPAQUE_BLOCK_QUERY; q->fd = EP;
    q->rights = NWO_RIGHTS; q->window_start = 4096; q->window_length = 1 << 20;
    q->max_bytes = 65536; q->depth = 16; q->features = NWO_FEATURES; q->capacity = 1 << 30;
    q->logical_block_size = 512; q->state = state; q->inflight = inflight;
}

static int test_control(void)
{
    struct io_uring_opaque_block_control c, q;
    nwo_ctl_bind(&c, 11, 4096, 1 << 20, 65536, 16);
    T(c.size == sizeof(c) && c.command == IORING_OPAQUE_BLOCK_BIND && c.fd == 11 &&
      c.rights == (IORING_OPAQUE_BLOCK_RIGHT_READ | IORING_OPAQUE_BLOCK_RIGHT_WRITE) &&
      c.window_start == 4096 && c.window_length == 1 << 20 && c.max_bytes == 65536 &&
      c.depth == 16 && !c.features && !c.capacity && !c.state && !c.inflight && !c.flags &&
      zero_from(&c, offsetof(struct io_uring_opaque_block_control, __resv), sizeof(c)));
    reply(&q, 0, 0);
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == 0);
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 4096, 65536, 16) == -EPROTO);
    T(nwo_query_bound_check(&q, EP + 1, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == -EPROTO);
    T(nwo_query_bound_check(&q, EP, 0, 1 << 20, 1 << 30, 512, 65536, 16) == -EPROTO);
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 1) == -EPROTO);
    q.rights = IORING_OPAQUE_BLOCK_RIGHT_READ; /* a READ-only endpoint */
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == -EPROTO);
    reply(&q, 0, 0); q.features = IORING_OPAQUE_BLOCK_FEAT_READ;
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == -EPROTO);
    reply(&q, 0, 0); q.features = NWO_FEATURES | 8; /* extra feature bits are fine */
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == 0);
    reply(&q, 0, 1);
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == -EPROTO);
    reply(&q, 0, 0); q.__resv[1] = 1;
    T(nwo_query_bound_check(&q, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == -EPROTO);
    T(nwo_query_bound_check(NULL, EP, 4096, 1 << 20, 1 << 30, 512, 65536, 16) == -EPROTO);
    const uint32_t S = IORING_OPAQUE_BLOCK_STATE_SHUTDOWN, D = IORING_OPAQUE_BLOCK_STATE_DRAINED;
    reply(&q, S | D, 0); T(nwo_query_drain_state(&q, EP) == 1);
    reply(&q, S, 2); T(nwo_query_drain_state(&q, EP) == 0);
    reply(&q, 0, 0); T(nwo_query_drain_state(&q, EP) == -EPROTO);
    reply(&q, S | D, 1); T(nwo_query_drain_state(&q, EP) == -EPROTO);
    reply(&q, S | D | 4, 0); T(nwo_query_drain_state(&q, EP) == -EPROTO);
    reply(&q, S | D, 0); q.rights = IORING_OPAQUE_BLOCK_RIGHT_READ;
    T(nwo_query_drain_state(&q, EP) == -EPROTO);
    return 0;
}

/* Fake kernel: validates every SQE against the candidate encoding, owns the
 * stream, the object table and endpoint depth, and completes FIFO or LIFO.
 * COLLECT is multishot: its CQEs are queued as events. */
enum { MK_MAX = 128, MK_OBJ = 512 };
struct mk_item { struct io_uring_sqe s; bool event; struct nfo_cqe ev; };
struct mock_kernel {
    struct mk_item q[MK_MAX];
    unsigned n;
    uint64_t total, stream_total, next_recv_off, next_handle;
    uint32_t chunk, depth;
    uint64_t obj_handle[MK_OBJ], obj_off[MK_OBJ];
    uint32_t obj_len[MK_OBJ];
    bool obj_live[MK_OBJ], obj_compacted[MK_OBJ], obj_written[MK_OBJ], obj_busy[MK_OBJ];
    unsigned objects, writes_per_off[MK_OBJ];
    bool lifo, collect_seen, collect_live, terminal_pushed, token_sent, closed, discard_seen;
    int stream_error;
    unsigned recvs, compacts, writes, frees, discards, closes;
    unsigned recv_inflight, writes_inflight, max_writes_inflight, max_pipeline;
    unsigned created, freed, bad, after_fail;
    bool fail_seen;
    unsigned budget_events, completions;
    /* injections: -1 none */
    int recv_at, compact_at, write_at, free_at, submit_at, wait_at, stray_at, dup_at;
    int recv_res, compact_res, write_res, free_res, submit_res, collect_err_at, collect_err;
    uint32_t recv_flags, write_flags, compact_flags;
    uint64_t recv_w0, recv_w1, compact_w0, write_w0;
    bool recv_dup, recv_zero, write_short, free_bad_any, close_bad, discard_word, collect_bad;
    int close_res;
    uint64_t object_flags;
    struct nfo_cqe last;
    bool have_last;
};

static void mk_init(struct mock_kernel *m, uint64_t total, uint32_t chunk, uint32_t depth, bool lifo)
{
    memset(m, 0, sizeof(*m));
    m->total = m->stream_total = total; m->chunk = chunk; m->depth = depth; m->lifo = lifo;
    m->next_handle = 0x1000;
    m->recv_at = m->compact_at = m->write_at = m->free_at = m->submit_at = m->wait_at = -1;
    m->stray_at = m->dup_at = m->collect_err_at = -1;
}

static int mk_obj(const struct mock_kernel *m, uint64_t h)
{
    for (unsigned i = 0; i < m->objects; ++i)
        if (m->obj_live[i] && m->obj_handle[i] == h)
            return (int)i;
    return -1;
}

static unsigned mk_live(const struct mock_kernel *m)
{
    unsigned n = 0;
    for (unsigned i = 0; i < m->objects; ++i)
        n += m->obj_live[i];
    return n;
}

static void push_event(struct mock_kernel *m, int32_t res, uint32_t flags, uint64_t w0, uint64_t w1)
{
    if (m->n == MK_MAX) { ++m->bad; return; }
    struct mk_item *it = &m->q[m->n++];
    memset(it, 0, sizeof(*it));
    it->event = true;
    it->ev = (struct nfo_cqe){ NWO_TAG_COLLECT, res, flags, { w0, w1 } };
}

static void collector_end(struct mock_kernel *m, int res)
{
    if (!m->collect_live || m->terminal_pushed)
        return;
    m->terminal_pushed = true;
    push_event(m, res, 0, 0, 0);
}

static int mk_submit(void *ctx, const struct io_uring_sqe *s)
{
    struct mock_kernel *m = ctx;
    if (m->submit_at >= 0 && (int)(m->recvs + m->compacts + m->writes + m->frees) == m->submit_at &&
        s->opcode != IORING_OP_OPAQUE_COLLECT) {
        m->submit_at = -1;
        return m->submit_res;
    }
    if (m->n == MK_MAX) { ++m->bad; return 0; }
    if (s->flags || s->buf_index || s->personality || s->addr3 || s->__pad2[0] ||
        s->opaque_store_id != STORE)
        ++m->bad;
    bool control_or_free = false;
    if (s->opcode == IORING_OP_OPAQUE_COLLECT) {
        if (m->collect_seen || s->fd != SOCK || s->ioprio || s->addr || s->off || s->len ||
            s->msg_flags || s->user_data != NWO_TAG_COLLECT)
            ++m->bad;
        m->collect_seen = m->collect_live = true;
        if (m->collect_bad)
            push_event(m, 0, IORING_CQE_F_MORE, 0, 0); /* a token CQE without a token */
        else
            push_event(m, 0, IORING_CQE_F_MORE, TOKEN, 0);
        for (unsigned i = 0; i < m->budget_events; ++i)
            push_event(m, -ENOBUFS, IORING_CQE_F_MORE, TOKEN, i);
        m->token_sent = true;
        return 0;
    }
    if (s->opcode == IORING_OP_OPAQUE_BLOCK_WRITE) {
        int o = mk_obj(m, s->addr);
        if (s->fd != EP || s->ioprio || s->rw_flags || o < 0 || !m->obj_compacted[o] ||
            m->obj_written[o] || m->obj_busy[o] || s->off != m->obj_off[o] ||
            s->len != m->obj_len[o] || s->off % 512 || s->len % 512)
            ++m->bad; /* COMPACT first, whole object, never retried */
        if (o >= 0)
            m->obj_busy[o] = true;
        if (++m->writes_inflight > m->depth)
            ++m->bad; /* the endpoint would refuse with -EAGAIN */
        if (m->writes_inflight > m->max_writes_inflight)
            m->max_writes_inflight = m->writes_inflight;
        ++m->writes;
    } else if (s->opcode == IORING_OP_OPAQUE_OBJ) {
        if (s->fd != -1 || s->rw_flags || s->msg_flags)
            ++m->bad;
        int o = mk_obj(m, s->addr);
        switch (s->ioprio) {
        case IORING_OPAQUE_RECV_OBJECT:
            if (!m->token_sent || m->closed || s->addr != TOKEN || !s->len || s->len > m->chunk ||
                s->off != m->next_recv_off || s->off + s->len > m->total)
                ++m->bad;
            m->next_recv_off = s->off + s->len;
            ++m->recv_inflight;
            ++m->recvs;
            break;
        case IORING_OPAQUE_COMPACT:
            if (o < 0 || s->off || s->len || m->obj_compacted[o] || m->obj_busy[o])
                ++m->bad;
            if (o >= 0)
                m->obj_busy[o] = true;
            ++m->compacts;
            break;
        case IORING_OPAQUE_FREE:
            if (o < 0 || s->off || s->len || m->obj_busy[o])
                ++m->bad;
            if (o >= 0)
                m->obj_busy[o] = true;
            ++m->frees;
            control_or_free = true;
            break;
        case IORING_OPAQUE_DISCARD:
            if (m->discard_seen || s->addr != TOKEN || s->len != 1 || s->off != m->total ||
                m->next_recv_off != m->total || s->user_data != NWO_TAG_DISCARD)
                ++m->bad;
            m->discard_seen = true;
            ++m->discards;
            break;
        case IORING_OPAQUE_STREAM_CLOSE:
            if (m->closes || s->addr != TOKEN || s->off || s->len || s->user_data != NWO_TAG_CLOSE)
                ++m->bad;
            ++m->closes;
            control_or_free = true;
            break;
        default:
            ++m->bad;
        }
    } else {
        ++m->bad;
    }
    if (m->fail_seen && !control_or_free)
        ++m->after_fail;
    unsigned pipeline = m->recv_inflight + mk_live(m);
    if (pipeline > m->depth)
        ++m->bad; /* more objects or ranges than slots */
    if (pipeline > m->max_pipeline)
        m->max_pipeline = pipeline;
    m->q[m->n].s = *s;
    m->q[m->n].event = false;
    ++m->n;
    return 0;
}

static void complete_sqe(struct mock_kernel *m, const struct io_uring_sqe *s, struct nfo_cqe *c)
{
    memset(c, 0, sizeof(*c));
    c->user_data = s->user_data;
    if (s->opcode == IORING_OP_OPAQUE_BLOCK_WRITE) {
        int o = mk_obj(m, s->addr);
        --m->writes_inflight;
        if (o < 0) { c->res = -ESTALE; return; }
        m->obj_busy[o] = false;
        c->res = (int32_t)s->len;
        if (m->write_at == 0) {
            m->write_at = -1;
            m->fail_seen = true;
            c->res = m->write_short ? (int32_t)s->len - 512 : m->write_res;
            c->flags = m->write_flags;
            c->big[0] = m->write_w0;
            return;
        }
        if (m->write_at > 0)
            --m->write_at;
        m->obj_written[o] = true;
        ++m->writes_per_off[s->off / m->chunk];
        return;
    }
    int o = mk_obj(m, s->addr);
    switch (s->ioprio) {
    case IORING_OPAQUE_RECV_OBJECT:
        --m->recv_inflight;
        if (m->closed) { c->res = -ECANCELED; return; }
        if (m->stream_error) { c->res = m->stream_error; return; }
        if (s->off + s->len > m->stream_total) {
            c->res = -ENODATA;
            m->fail_seen = true;
            collector_end(m, 0);
            return;
        }
        if (m->recv_at == 0) {
            m->recv_at = -1;
            m->fail_seen = true;
            c->res = m->recv_res;
            c->flags = m->recv_flags;
            c->big[1] = m->recv_w1;
            if (m->recv_dup) {
                unsigned d = 0;
                while (d < m->objects && !m->obj_live[d])
                    ++d;
                if (d == m->objects)
                    ++m->bad;
                c->big[0] = d < m->objects ? m->obj_handle[d] : 0;
                return;
            }
            if (m->recv_zero || m->recv_w0 || c->res < 0) {
                c->big[0] = m->recv_w0;
                return;
            }
        } else {
            if (m->recv_at > 0)
                --m->recv_at;
            c->res = (int32_t)s->len;
            c->big[1] = m->object_flags;
        }
        if (m->objects == MK_OBJ) { ++m->bad; return; }
        m->obj_handle[m->objects] = m->next_handle++;
        m->obj_off[m->objects] = s->off;
        m->obj_len[m->objects] = s->len;
        m->obj_live[m->objects] = true;
        c->big[0] = m->obj_handle[m->objects++];
        ++m->created;
        if (m->collect_err_at >= 0 && m->created == (unsigned)m->collect_err_at) {
            m->stream_error = m->collect_err;
            collector_end(m, m->collect_err);
        }
        return;
    case IORING_OPAQUE_COMPACT:
        if (o < 0) { c->res = -ESTALE; return; }
        m->obj_busy[o] = false;
        if (m->compact_at == 0) {
            m->compact_at = -1;
            m->fail_seen = true;
            c->res = m->compact_res;
            c->flags = m->compact_flags;
            c->big[0] = m->compact_w0;
            return;
        }
        if (m->compact_at > 0)
            --m->compact_at;
        m->obj_compacted[o] = true;
        return;
    case IORING_OPAQUE_FREE:
        if (m->free_at == 0) {
            m->free_at = -1;
            c->res = m->free_res;
            return;
        }
        if (m->free_at > 0)
            --m->free_at;
        if (o < 0) { c->res = -ESTALE; return; }
        m->obj_live[o] = false;
        m->obj_busy[o] = false;
        ++m->freed;
        return;
    case IORING_OPAQUE_DISCARD:
        if (m->discard_word)
            c->big[0] = 1;
        if (m->closed) { c->res = -ECANCELED; return; }
        if (m->stream_error) { c->res = m->stream_error; return; }
        if (m->stream_total > m->total) {
            c->res = 1; /* one byte beyond the extent was there to discard */
            m->fail_seen = true;
        } else {
            c->res = -ENODATA;
        }
        collector_end(m, 0);
        return;
    case IORING_OPAQUE_STREAM_CLOSE:
        c->res = m->close_res;
        m->closed = true;
        collector_end(m, -ECANCELED);
        return;
    default:
        ++m->bad;
    }
}

static int mk_wait(void *ctx, struct nfo_cqe *c)
{
    struct mock_kernel *m = ctx;
    unsigned k = m->completions++;
    if (m->wait_at >= 0 && k == (unsigned)m->wait_at)
        return -EBADF;
    if (m->stray_at >= 0 && k == (unsigned)m->stray_at) {
        memset(c, 0, sizeof(*c));
        c->user_data = 0xc4c4c4c4ull;
        c->res = -EALREADY;
        return 0;
    }
    if (m->dup_at >= 0 && k == (unsigned)m->dup_at && m->have_last) {
        *c = m->last;
        return 0;
    }
    if (!m->n)
        return -EDEADLK;
    unsigned i = m->lifo ? m->n - 1 : 0;
    if (m->q[i].event) /* a multishot request's CQEs keep their order */
        for (i = 0; !m->q[i].event; ++i)
            ;
    /* EOF is seen only after every earlier range has its bytes. */
    if (!m->q[i].event && m->q[i].s.opcode == IORING_OP_OPAQUE_OBJ &&
        m->q[i].s.ioprio == IORING_OPAQUE_DISCARD && m->recv_inflight && m->n > 1)
        i = i ? 0 : 1;
    struct mk_item it = m->q[i];
    memmove(&m->q[i], &m->q[i + 1], (m->n - i - 1) * sizeof(m->q[0]));
    --m->n;
    if (it.event) {
        *c = it.ev;
        if (!(c->flags & IORING_CQE_F_MORE)) {
            m->collect_live = false;
            if (c->res < 0 && c->res != -ECANCELED)
                m->fail_seen = true;
        }
    } else {
        complete_sqe(m, &it.s, c);
    }
    m->last = *c;
    m->have_last = true;
    return 0;
}

static const struct nwo_ops mock_ops = { mk_submit, mk_wait };
static struct nwo_adapter A;

static int check_retired(const struct mock_kernel *m)
{
    T(mk_live(m) == 0 && m->created == m->freed && m->n == 0 && m->closes == 1 && m->closed);
    T(!m->collect_live && m->bad == 0 && m->after_fail == 0);
    T(A.live_handles == 0 && A.in_flight == 0 && !A.collect_live && A.closed);
    for (unsigned i = 0; i < m->objects; ++i)
        T(m->writes_per_off[m->obj_off[i] / m->chunk] <= 1); /* never retried */
    return 0;
}

static int test_full_run(uint32_t depth, bool lifo, uint32_t chunk, uint64_t total,
                         unsigned budget, uint64_t oflags)
{
    struct mock_kernel m;
    mk_init(&m, total, chunk, depth, lifo);
    m.budget_events = budget;
    m.object_flags = oflags;
    uint64_t chunks = total / chunk + (total % chunk != 0);
    T(nwo_init(&A, 4096, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(nwo_run(&A, &mock_ops, &m) == 0);
    T(nwo_complete(&A) && nwo_drained(&A) && check_retired(&m) == 0);
    T(m.recvs == chunks && m.compacts == chunks && m.writes == chunks && m.frees == chunks);
    T(m.created == chunks && m.discards == 1 && m.next_recv_off == total);
    for (uint64_t i = 0; i < chunks; ++i)
        T(m.writes_per_off[i] == 1);
    T(A.written == total && A.write_completions == chunks && A.recv_objects == chunks);
    T(A.budget_stalls == budget && A.forward_only == (oflags ? chunks : 0));
    T(m.max_pipeline <= depth && A.max_outstanding_writes == m.max_writes_inflight);
    if (depth == 1)
        T(m.max_writes_inflight == 1 && m.max_pipeline == 1);
    if (depth == NF_MAX_DEPTH && chunks >= NF_MAX_DEPTH)
        T(m.max_pipeline == NF_MAX_DEPTH);
    struct io_uring_opaque_block_control q;
    reply(&q, IORING_OPAQUE_BLOCK_STATE_SHUTDOWN | IORING_OPAQUE_BLOCK_STATE_DRAINED, 0);
    char json[640];
    int n = nwo_result_json(json, sizeof(json), &A, &q);
    T(n > 0 && json[n - 1] == '\n' && strstr(json, "\"status\":\"WRITE_COMPLETED_UNVERIFIED\"") &&
      strstr(json, "\"durability\":\"none\"") && strstr(json, "\"endpoint_state\":\"SHUTDOWN|DRAINED\""));
    char want[64];
    snprintf(want, sizeof(want), "\"bytes\":%llu,", (unsigned long long)total);
    T(strstr(json, want) != NULL);
    T(nwo_result_json(json, 60, &A, &q) == -ENOSPC);
    reply(&q, IORING_OPAQUE_BLOCK_STATE_SHUTDOWN, 1);
    T(nwo_result_json(json, sizeof(json), &A, &q) == -EINVAL);
    return 0;
}

enum fk { F_RECV, F_COMPACT, F_WRITE, F_WRITE_SHORT, F_COLLECT, F_TRUNC, F_EXTRA };
/* Ordinary failure: stop, drain, FREE every live handle, close the stream. */
static int fail_case(uint32_t depth, bool lifo, enum fk kind, int at, int res)
{
    const uint32_t chunk = 65536;
    const uint64_t total = 40 * 65536 + 4096;
    struct mock_kernel m;
    mk_init(&m, total, chunk, depth, lifo);
    int want = res;
    switch (kind) {
    case F_RECV: m.recv_at = at; m.recv_res = res; break;
    case F_COMPACT: m.compact_at = at; m.compact_res = res; break;
    case F_WRITE: m.write_at = at; m.write_res = res; if (res >= 0) want = -EIO; break;
    case F_WRITE_SHORT: m.write_at = at; m.write_short = true; want = -EIO; break;
    case F_COLLECT: m.collect_err_at = at; m.collect_err = res; break;
    case F_TRUNC: m.stream_total = total - 4096; want = -ENODATA; break;
    case F_EXTRA: m.stream_total = total + 1; want = -EPROTO; break;
    }
    T(nwo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(nwo_run(&A, &mock_ops, &m) == want);
    T(A.first_error == want && A.stopped && nwo_drained(&A) && !nwo_complete(&A));
    T(check_retired(&m) == 0);
    /* A stream error after the last object, or an extra byte, may follow
     * complete writes; the run still fails. Other kinds lose a chunk. */
    if (kind != F_EXTRA && kind != F_COLLECT)
        T(A.written < total);
    /* The first failed operation, for the stderr diagnostic line. */
    const char *op = kind == F_RECV ? "RECV_OBJECT" : kind == F_COMPACT ? "COMPACT" :
                     kind == F_COLLECT ? "COLLECT" : kind == F_TRUNC || kind == F_EXTRA ? NULL : "WRITE";
    T(A.failure.set);
    if (op) {
        /* A stream error is reported by the CQE that carries it: an in-flight
         * RECV_OBJECT's, the COLLECT's, or after the last object the DISCARD's. */
        bool stream = !strcmp(A.failure.op, "COLLECT") || !strcmp(A.failure.op, "DISCARD");
        T(!strcmp(A.failure.op, op) ||
          (kind == F_COLLECT && (stream || !strcmp(A.failure.op, "RECV_OBJECT"))));
        if (stream)
            T(A.failure.chunk == -1);
        else
            T(A.failure.chunk >= 0 && A.failure.offset == (uint64_t)A.failure.chunk * chunk);
        if (kind != F_WRITE_SHORT)
            T(A.failure.res == res);
    }
    char diag[256];
    T(nfo_failure_line(diag, sizeof(diag), &A.failure) > 0 && !strncmp(diag, "blockbench: first failed operation: op=", 39));
    char json[640];
    struct io_uring_opaque_block_control q;
    reply(&q, IORING_OPAQUE_BLOCK_STATE_SHUTDOWN | IORING_OPAQUE_BLOCK_STATE_DRAINED, 0);
    T(nwo_result_json(json, sizeof(json), &A, &q) == -EINVAL);
    return 0;
}

static int test_failures(void)
{
    const uint32_t depths[] = { 1, NF_MAX_DEPTH };
    const int where[] = { 0, 7, 40 };
    for (unsigned d = 0; d < 2; ++d)
        for (unsigned lifo = 0; lifo < 2; ++lifo)
            for (unsigned w = 0; w < 3; ++w) {
                uint32_t dp = depths[d];
                const int recv_errs[] = { -ECONNRESET, -EOVERFLOW, -ENOBUFS, -ENOMEM };
                for (unsigned e = 0; e < 4; ++e)
                    T(fail_case(dp, lifo, F_RECV, where[w], recv_errs[e]) == 0);
                const int compact_errs[] = { -ENOMEM, -EBUSY, -EOVERFLOW, -EIO, -ECANCELED };
                for (unsigned e = 0; e < 5; ++e)
                    T(fail_case(dp, lifo, F_COMPACT, where[w], compact_errs[e]) == 0);
                const int write_errs[] = { -EIO, -EOVERFLOW, -ENOSPC, -EAGAIN, -ECANCELED,
                                           -EINVAL, -ERANGE, 0, 1, 65536 + 512 };
                for (unsigned e = 0; e < 10; ++e)
                    T(fail_case(dp, lifo, F_WRITE, where[w], write_errs[e]) == 0);
                T(fail_case(dp, lifo, F_WRITE_SHORT, where[w], 0) == 0);
                T(fail_case(dp, lifo, F_COLLECT, where[w] + 1, -ECONNRESET) == 0);
            }
    for (unsigned d = 0; d < 2; ++d)
        for (unsigned lifo = 0; lifo < 2; ++lifo) {
            T(fail_case(depths[d], lifo, F_TRUNC, 0, 0) == 0);
            T(fail_case(depths[d], lifo, F_EXTRA, 0, 0) == 0);
        }
    return 0;
}

/* Ownership cannot be determined: stop at once, retire nothing more. */
static int unknown_case(struct mock_kernel *m, int want)
{
    T(nwo_init(&A, 0, 40 * 65536, 65536, m->depth, EP, SOCK, STORE) == 0);
    T(nwo_run(&A, &mock_ops, m) == NWO_UNDRAINED);
    T(A.ownership_unknown && A.unknown_error == want && !nwo_drained(&A) && !nwo_complete(&A));
    T(m->bad == 0);
    /* A CQE caused it, so it is recorded; a failed submit or wait has no CQE to name. */
    T(A.failure.set == (want != -EAGAIN && want != -EBADF));
    struct io_uring_sqe sqe;
    T(nwo_next_sqe(&A, &sqe) == 0 && nwo_idle(&A));
    struct nfo_cqe c = { 1, 0, 0, { 0, 0 } };
    T(nwo_on_cqe(&A, &c) == A.unknown_error); /* nothing retires afterwards */
    return 0;
}

#define UK(setup, want) do { for (unsigned d_ = 0; d_ < 2; ++d_) for (unsigned l_ = 0; l_ < 2; ++l_) { \
    struct mock_kernel m; mk_init(&m, 40 * 65536, 65536, d_ ? NF_MAX_DEPTH : 1, l_); setup; \
    T(unknown_case(&m, want) == 0); } } while (0)

static int test_unknown(void)
{
    UK(m.stray_at = 5, -ESTALE);
    UK(m.dup_at = 6, -ESTALE);
    UK((m.recv_at = 3, m.recv_res = -EIO, m.recv_w0 = 0x777), -EPROTO);  /* error with a handle */
    UK((m.recv_at = 3, m.recv_res = -EIO, m.recv_w1 = 5), -EPROTO);      /* error with a flags word */
    UK((m.recv_at = 3, m.recv_res = 65536, m.recv_zero = true), -EPROTO); /* success, handle 0 */
    UK((m.recv_at = 3, m.recv_res = 65536, m.recv_flags = IORING_CQE_F_MORE), -EPROTO);
    UK((m.recv_at = 3, m.recv_res = 65536, m.recv_flags = IORING_CQE_F_NOTIF), -EPROTO);
    UK((m.compact_at = 2, m.compact_res = -ESTALE), -ESTALE);
    UK((m.compact_at = 2, m.compact_res = 1), -EPROTO);
    UK((m.compact_at = 2, m.compact_res = 0, m.compact_w0 = 9), -EPROTO);
    UK((m.compact_at = 2, m.compact_res = 0, m.compact_flags = IORING_CQE_F_MORE), -EPROTO);
    UK((m.write_at = 2, m.write_res = -ESTALE), -ESTALE);
    UK((m.write_at = 2, m.write_res = 65536, m.write_w0 = 0x55), -EPROTO);
    UK((m.write_at = 2, m.write_res = 65536, m.write_flags = IORING_CQE_F_NOTIF), -EPROTO);
    UK((m.write_at = 2, m.write_res = 65536, m.write_flags = IORING_CQE_F_OPAQUE_CONSUMED), -EPROTO);
    UK((m.free_at = 1, m.free_res = -ESTALE), -ESTALE);
    UK((m.free_at = 1, m.free_res = -EIO), -EIO);
    UK((m.free_at = 1, m.free_res = 1), -EPROTO);
    UK(m.collect_bad = true, -EPROTO);
    UK((m.submit_at = 4, m.submit_res = -EAGAIN), -EAGAIN);
    UK(m.wait_at = 9, -EBADF);
    {   /* duplicate live handle: FIFO depth 16 has earlier objects still live */
        struct mock_kernel m;
        mk_init(&m, 40 * 65536, 65536, NF_MAX_DEPTH, false);
        m.recv_at = 3; m.recv_res = 65536; m.recv_dup = true;
        T(unknown_case(&m, -EPROTO) == 0);
    }
    /* Stream control results. */
    UK((m.recv_at = 2, m.recv_res = -ECONNRESET, m.close_res = -ESTALE), -ESTALE);
    UK((m.recv_at = 2, m.recv_res = -ECONNRESET, m.close_res = 1), -EPROTO);
    {
        struct mock_kernel m;
        mk_init(&m, 2 * 65536, 65536, 1, false);
        m.discard_word = true;
        T(nwo_init(&A, 0, 2 * 65536, 65536, 1, EP, SOCK, STORE) == 0);
        T(nwo_run(&A, &mock_ops, &m) == NWO_UNDRAINED && A.ownership_unknown);
    }
    /* Ambiguous submit/wait are drain failures too. */
    {
        struct mock_kernel m;
        mk_init(&m, 40 * 65536, 65536, 16, false);
        m.submit_at = 0; m.submit_res = -EBUSY;
        T(nwo_init(&A, 0, 40 * 65536, 65536, 16, EP, SOCK, STORE) == 0);
        T(nwo_run(&A, &mock_ops, &m) == NWO_UNDRAINED && A.drain_error == -EBUSY);
    }
    return 0;
}

/* A fresh handle of the wrong shape is FREEd first, then the run ends 125. */
static int test_violations(void)
{
    const struct { int res; uint64_t w1; } cases[] = {
        { 32768, 0 }, { 1, 0 }, { 65536, 1 }, { 65536, 8 | IORING_OPAQUE_OBJECT_F_FORWARD_ONLY },
    };
    for (unsigned k = 0; k < sizeof(cases) / sizeof(cases[0]); ++k)
        for (unsigned d = 0; d < 2; ++d) {
            struct mock_kernel m;
            mk_init(&m, 40 * 65536, 65536, d ? NF_MAX_DEPTH : 1, d);
            m.recv_at = 4; m.recv_res = cases[k].res; m.recv_w1 = cases[k].w1;
            T(nwo_init(&A, 0, 40 * 65536, 65536, m.depth, EP, SOCK, STORE) == 0);
            T(nwo_run(&A, &mock_ops, &m) == NWO_UNDRAINED);
            T(!A.ownership_unknown && A.violation == -EPROTO && !nwo_drained(&A));
            T(mk_live(&m) == 0 && m.created == m.freed && A.live_handles == 0 && m.closed);
            T(m.bad == 0 && m.after_fail == 0 && m.n == 0);
        }
    return 0;
}

static int test_tags_and_init(void)
{
    struct io_uring_sqe sqe;
    T(nwo_init(&A, 0, 0, 65536, 1, EP, SOCK, STORE) == -EINVAL);
    T(nwo_init(&A, 0, 4096, 0, 1, EP, SOCK, STORE) == -EINVAL);
    T(nwo_init(&A, 0, 4096, 4096, 0, EP, SOCK, STORE) == -EINVAL);
    T(nwo_init(&A, 0, 4096, 4096, NF_MAX_DEPTH + 1, EP, SOCK, STORE) == -EINVAL);
    T(nwo_init(&A, UINT64_MAX - 10, 4096, 4096, 1, EP, SOCK, STORE) == -EINVAL);
    T(nwo_init(&A, 0, 4096, 1048577, 1, EP, SOCK, STORE) == -EINVAL);
    T(nwo_init(NULL, 0, 4096, 4096, 1, EP, SOCK, STORE) == -EINVAL);
    T(nwo_next_sqe(NULL, &sqe) == -EINVAL && nwo_on_cqe(NULL, NULL) == -EINVAL);
    T(nwo_run(&A, NULL, NULL) == -EINVAL);
    /* Slot-tag exhaustion is an ordinary -EOVERFLOW; FREEs still retire. */
    for (unsigned d = 0; d < 2; ++d) {
        struct mock_kernel m;
        mk_init(&m, 40 * 65536, 65536, d ? NF_MAX_DEPTH : 1, false);
        T(nwo_init(&A, 0, 40 * 65536, 65536, m.depth, EP, SOCK, STORE) == 0);
        A.next_tag = NWO_FREE_TAG_BASE - 1 - 3;
        T(nwo_run(&A, &mock_ops, &m) == -EOVERFLOW);
        T(nwo_drained(&A) && check_retired(&m) == 0 && A.first_error == -EOVERFLOW);
    }
    /* FREE-tag exhaustion leaves the handle's fate unknown: 125. */
    {
        struct mock_kernel m;
        mk_init(&m, 40 * 65536, 65536, 1, false);
        T(nwo_init(&A, 0, 40 * 65536, 65536, 1, EP, SOCK, STORE) == 0);
        A.next_free_tag = NWO_TAG_COLLECT - 1;
        T(nwo_run(&A, &mock_ops, &m) == NWO_UNDRAINED && A.unknown_error == -EOVERFLOW);
    }
    /* Step-by-step ownership through one object at depth 1. */
    struct nfo_cqe c;
    T(nwo_init(&A, 8192, 4096, 4096, 1, EP, SOCK, STORE) == 0);
    T(nwo_next_sqe(&A, &sqe) == 1 && sqe.opcode == IORING_OP_OPAQUE_COLLECT);
    T(nwo_next_sqe(&A, &sqe) == 0 && !nwo_idle(&A)); /* no RECV_OBJECT before the token */
    c = (struct nfo_cqe){ NWO_TAG_COLLECT, 0, IORING_CQE_F_MORE, { TOKEN, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && A.token == TOKEN);
    T(nwo_next_sqe(&A, &sqe) == 1 && sqe.ioprio == IORING_OPAQUE_RECV_OBJECT && sqe.off == 0 &&
      sqe.len == 4096 && A.slots[0].state == NWO_S_RECV);
    uint64_t rtag = sqe.user_data;
    T(nwo_next_sqe(&A, &sqe) == 1 && sqe.ioprio == IORING_OPAQUE_DISCARD && sqe.off == 4096);
    T(nwo_next_sqe(&A, &sqe) == 0);
    c = (struct nfo_cqe){ rtag, 4096, 0, { 0x42, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && A.slots[0].state == NWO_S_HELD && A.live_handles == 1);
    T(nwo_on_cqe(&A, &c) == -ESTALE && A.ownership_unknown); /* duplicate */
    T(nwo_init(&A, 8192, 4096, 4096, 1, EP, SOCK, STORE) == 0);
    T(nwo_next_sqe(&A, &sqe) == 1);
    c = (struct nfo_cqe){ NWO_TAG_COLLECT, 0, IORING_CQE_F_MORE, { TOKEN, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && nwo_next_sqe(&A, &sqe) == 1);
    c = (struct nfo_cqe){ sqe.user_data, 4096, 0, { 0x42, 0 } };
    T(nwo_next_sqe(&A, &sqe) == 1 && nwo_on_cqe(&A, &c) == 0);
    T(nwo_next_sqe(&A, &sqe) == 1 && sqe.ioprio == IORING_OPAQUE_COMPACT && sqe.addr == 0x42 &&
      A.slots[0].state == NWO_S_COMPACT);
    c = (struct nfo_cqe){ sqe.user_data, 0, 0, { 0, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && A.slots[0].state == NWO_S_READY);
    T(nwo_next_sqe(&A, &sqe) == 1 && sqe.opcode == IORING_OP_OPAQUE_BLOCK_WRITE &&
      sqe.addr == 0x42 && sqe.off == 0 && sqe.len == 4096 && A.slots[0].state == NWO_S_WRITE);
    c = (struct nfo_cqe){ sqe.user_data, 4096, 0, { 0, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && A.slots[0].state == NWO_S_DONE && A.live_handles == 1);
    T(nwo_next_sqe(&A, &sqe) == 1 && sqe.ioprio == IORING_OPAQUE_FREE && sqe.addr == 0x42 &&
      sqe.user_data > NWO_FREE_TAG_BASE && A.slots[0].state == NWO_S_FREEING);
    uint64_t ftag = sqe.user_data;
    T(nwo_next_sqe(&A, &sqe) == 0); /* CLOSE waits for FREE, EOF and the collector */
    c = (struct nfo_cqe){ ftag, 0, 0, { 0, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && A.live_handles == 0 && A.slots[0].state == NWO_S_FREE);
    c = (struct nfo_cqe){ NWO_TAG_DISCARD, -ENODATA, 0, { 0, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && A.eof_ok && nwo_next_sqe(&A, &sqe) == 0);
    c = (struct nfo_cqe){ NWO_TAG_COLLECT, 0, 0, { 0, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && !A.collect_live);
    T(nwo_next_sqe(&A, &sqe) == 1 && sqe.ioprio == IORING_OPAQUE_STREAM_CLOSE);
    T(!nwo_drained(&A));
    c = (struct nfo_cqe){ NWO_TAG_CLOSE, 0, 0, { 0, 0 } };
    T(nwo_on_cqe(&A, &c) == 0 && nwo_drained(&A) && nwo_complete(&A) && nwo_idle(&A));
    T(nwo_on_cqe(&A, &c) == -EPROTO && A.ownership_unknown); /* a second CLOSE CQE */
    return 0;
}

/* Endpoint drain: UNBIND, then QUERY polls with task work in between. */
struct mock_ctl {
    unsigned calls, task_works, not_yet;
    int unbind_res, query_res, task_res;
    bool bad_reply, never, unbind_ok;
};

static int mc_control(void *ctx, struct io_uring_opaque_block_control *ctl)
{
    struct mock_ctl *m = ctx;
    if (m->calls++ == 0) {
        m->unbind_ok = ctl->size == sizeof(*ctl) && ctl->command == IORING_OPAQUE_BLOCK_UNBIND &&
                       ctl->fd == EP && !ctl->rights && !ctl->window_start && !ctl->flags;
        return m->unbind_res;
    }
    if (ctl->command != IORING_OPAQUE_BLOCK_QUERY || ctl->fd != EP)
        return -EINVAL;
    if (m->query_res)
        return m->query_res;
    uint32_t S = IORING_OPAQUE_BLOCK_STATE_SHUTDOWN, D = IORING_OPAQUE_BLOCK_STATE_DRAINED;
    if (m->never || m->calls - 1 <= m->not_yet)
        reply(ctl, S, 1);
    else
        reply(ctl, S | D, 0);
    if (m->bad_reply)
        ctl->rights = IORING_OPAQUE_BLOCK_RIGHT_READ;
    return 0;
}

static int mc_task(void *ctx)
{
    struct mock_ctl *m = ctx;
    ++m->task_works;
    return m->task_res;
}

static int test_endpoint_drain(void)
{
    static const struct nwo_ctl_ops ops = { mc_control, mc_task };
    struct io_uring_opaque_block_control q;
    struct mock_ctl m = { .not_yet = 3 };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == 0 && m.unbind_ok && m.task_works == 3 && m.calls == 5);
    T(nwo_query_drain_state(&q, EP) == 1);
    m = (struct mock_ctl){ 0 };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == 0 && m.task_works == 0 && m.calls == 2);
    m = (struct mock_ctl){ .unbind_res = -EBADF };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == -EBADF && m.calls == 1);
    m = (struct mock_ctl){ .unbind_res = 1 };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == -EPROTO);
    m = (struct mock_ctl){ .query_res = -EIO };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == -EIO);
    m = (struct mock_ctl){ .bad_reply = true };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == -EPROTO);
    m = (struct mock_ctl){ .never = true };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == -ETIMEDOUT && m.task_works == NFO_DRAIN_POLLS);
    m = (struct mock_ctl){ .not_yet = 2, .task_res = -EINTR };
    T(nwo_endpoint_drain(&ops, &m, EP, &q) == -EINTR && m.task_works == 1);
    T(nwo_endpoint_drain(NULL, &m, EP, &q) == -EINVAL && nwo_endpoint_drain(&ops, &m, EP, NULL) == -EINVAL);
    return 0;
}

static int test_parser(void)
{
    struct nf_config c;
    char *sw[] = { "serve-write", "--backend=opaque", "--device=/dev/mock", "--listen=0.0.0.0",
        "--port=9", "--offset=0", "--length=1048576", "--chunk=65536", "--depth=16", "--seed=1" };
    T(nf_parse_args(10, sw, &c) == 0 && c.role == NF_ROLE_SERVE_WRITE &&
      c.backend == NF_BACKEND_OPAQUE && c.depth == 16 && c.accept_timeout == 30);
    char *sw_host[] = { "serve-write", "--backend", "opaque", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=1" };
    T(nf_parse_args(11, sw_host, &c) == 0 && c.backend == NF_BACKEND_OPAQUE && !strcmp(c.host, "h"));
    char *sw_bad[] = { "serve-write", "--backend=opaquex", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=1" };
    T(nf_parse_args(10, sw_bad, &c) == -EINVAL);
    char *pw[] = { "peer", "--direction=write", "--backend=opaque", "--port=9", "--offset=0",
        "--length=4096", "--chunk=4096", "--seed=1" };
    T(nf_parse_args(8, pw, &c) == -EINVAL);
    return 0;
}

int main(void)
{
    if (bb_test_guard_install(0) != 0)
        return 77;
    T(test_encoding() == 0);
    T(test_control() == 0);
    T(test_parser() == 0);
    T(test_tags_and_init() == 0);
    T(test_endpoint_drain() == 0);
    for (unsigned lifo = 0; lifo < 2; ++lifo) {
        T(test_full_run(1, lifo, 65536, UINT64_C(4) << 20, 0, 0) == 0);
        T(test_full_run(NF_MAX_DEPTH, lifo, 65536, UINT64_C(4) << 20, 0, 0) == 0);
        T(test_full_run(1, lifo, 4096, 37 * 4096 + 512, 2, 0) == 0);
        T(test_full_run(NF_MAX_DEPTH, lifo, 4096, 37 * 4096 + 512, 1, 0) == 0);
        T(test_full_run(NF_MAX_DEPTH, lifo, 1048576, UINT64_C(20) << 20, 0,
                        IORING_OPAQUE_OBJECT_F_FORWARD_ONLY) == 0);
        T(test_full_run(NF_MAX_DEPTH, lifo, 65536, 65536, 0, 0) == 0);
    }
    T(test_failures() == 0);
    T(test_unknown() == 0);
    T(test_violations() == 0);
    printf("opaque_write_test: PASS checks=%u\n", checks);
    return 0;
}
