#include "../opaque_read.h"
#include "../native_fixed.h"
#include "../bb_timing.h"
#include "test_guard.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static unsigned checks;
#define T(x) do { ++checks; if (!(x)) { fprintf(stderr,"opaque_read_test:%d\n",__LINE__); return 1; } } while (0)

#define EP 7
#define SOCK 9
#define STORE 3u

static void put16(unsigned char *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(unsigned char *p, uint64_t v) { memcpy(p, &v, 8); }

static bool zero_bytes(const void *p, size_t from, size_t to)
{
    for (size_t i = from; i < to; ++i)
        if (((const unsigned char *)p)[i])
            return false;
    return true;
}

static int test_builders(void)
{
    struct io_uring_opaque_block_control ctl, want;
    unsigned char raw[96];
    memset(&ctl, 0xa5, sizeof(ctl));
    nfo_ctl_bind(&ctl, 5, 8192, 1u << 22, 65536, 16);
    T(ctl.size == 96 && ctl.command == IORING_OPAQUE_BLOCK_BIND && ctl.fd == 5 &&
      ctl.rights == IORING_OPAQUE_BLOCK_RIGHT_READ && ctl.window_start == 8192 &&
      ctl.window_length == (1u << 22) && ctl.max_bytes == 65536 && ctl.depth == 16);
    T(!ctl.features && !ctl.capacity && !ctl.logical_block_size && !ctl.state &&
      !ctl.inflight && !ctl.flags && !ctl.__resv[0] && !ctl.__resv[1] && !ctl.__resv[2]);
    memcpy(raw, &ctl, sizeof(raw));
    T(zero_bytes(raw, 40, 96)); /* features..__resv: every output/reserved byte */
    memset(&want, 0, sizeof(want));
    want.size = 96; want.command = 1; want.fd = 11;
    memset(&ctl, 0xa5, sizeof(ctl));
    nfo_ctl_query(&ctl, 11);
    T(memcmp(&ctl, &want, sizeof(ctl)) == 0);
    want.command = 2;
    memset(&ctl, 0xa5, sizeof(ctl));
    nfo_ctl_unbind(&ctl, 11);
    T(memcmp(&ctl, &want, sizeof(ctl)) == 0);
    memcpy(raw, &ctl, sizeof(raw));
    T(zero_bytes(raw, 12, 96));

    struct io_uring_opaque_config cfg;
    struct io_uring_opaque_register reg;
    memset(&cfg, 0xa5, sizeof(cfg));
    nfo_store_cfg(&cfg, 65536);
    T(cfg.hard_limit == (UINT64_C(64) << 20) && cfg.compact_headroom == 0 &&
      cfg.max_object_size == 65536 && cfg.max_objects == 0 &&
      cfg.max_streams == 0 && cfg.max_extents == 0 && cfg.max_requests == 0);
    T(!cfg.flags && !cfg.__resv[0] && !cfg.__resv[1] &&
      !cfg.high_watermark && !cfg.low_watermark && !cfg.reply_reserve &&
      !cfg.zcrx_id && !cfg.__resv1 && !cfg.dense_order && !cfg.__resv2 &&
      !cfg.dense_bytes && !cfg.__resv3);
    memset(&reg, 0xa5, sizeof(reg));
    nfo_store_reg(&reg, &cfg);
    T(reg.size == 48 && reg.flags == 0 && reg.fd == -1 && reg.store_id == 0 &&
      reg.config == (uint64_t)(uintptr_t)&cfg && reg.config_size == 112 &&
      !reg.__resv0 && !reg.__resv[0] && !reg.__resv[1]);
    return 0;
}

static void reply(struct io_uring_opaque_block_control *c, int ep)
{
    memset(c, 0, sizeof(*c));
    c->size = 96; c->command = 1; c->fd = ep; c->rights = 1;
    c->window_start = 8192; c->window_length = 1u << 22; c->max_bytes = 65536;
    c->depth = 16; c->features = 1; c->capacity = 1ull << 30; c->logical_block_size = 512;
}

static int test_query_checks(void)
{
    struct io_uring_opaque_block_control c;
    reply(&c, EP);
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 65536, 16) == 0);
    T(nfo_query_bound_check(&c, EP + 1, 8192, 1u << 22, 1ull << 30, 512, 65536, 16) == -EPROTO);
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, (1ull << 30) - 512, 512, 65536, 16) == -EPROTO);
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 4096, 65536, 16) == -EPROTO);
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 65536, 1) == -EPROTO);
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 4096, 16) == -EPROTO);
    T(nfo_query_bound_check(&c, EP, 0, 1u << 22, 1ull << 30, 512, 65536, 16) == -EPROTO);
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 21, 1ull << 30, 512, 65536, 16) == -EPROTO);
    c.features = 0;
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 65536, 16) == -EPROTO);
    reply(&c, EP); c.state = IORING_OPAQUE_BLOCK_STATE_SHUTDOWN;
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 65536, 16) == -EPROTO);
    reply(&c, EP); c.inflight = 1;
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 65536, 16) == -EPROTO);
    reply(&c, EP); c.__resv[2] = 1;
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 65536, 16) == -EPROTO);
    reply(&c, EP); c.command = 2;
    T(nfo_query_bound_check(&c, EP, 8192, 1u << 22, 1ull << 30, 512, 65536, 16) == -EPROTO);

    /* Drain: only SHUTDOWN|DRAINED with inflight 0 is drained. */
    reply(&c, EP);
    T(nfo_query_drain_state(&c, EP) == -EPROTO); /* UNBIND must have set SHUTDOWN */
    c.state = IORING_OPAQUE_BLOCK_STATE_SHUTDOWN; c.inflight = 2;
    T(nfo_query_drain_state(&c, EP) == 0);
    c.inflight = 0;
    T(nfo_query_drain_state(&c, EP) == 0); /* claim not yet dropped */
    c.state |= IORING_OPAQUE_BLOCK_STATE_DRAINED;
    T(nfo_query_drain_state(&c, EP) == 1);
    T(nfo_query_drain_state(&c, EP + 1) == -EPROTO);
    c.inflight = 1;
    T(nfo_query_drain_state(&c, EP) == -EPROTO);
    c.inflight = 0; c.state = IORING_OPAQUE_BLOCK_STATE_DRAINED;
    T(nfo_query_drain_state(&c, EP) == -EPROTO);
    c.state = 3 | 4;
    T(nfo_query_drain_state(&c, EP) == -EPROTO);
    c.state = 3; c.features = 0;
    T(nfo_query_drain_state(&c, EP) == -EPROTO);
    c.features = 1; c.flags = 1;
    T(nfo_query_drain_state(&c, EP) == -EPROTO);
    return 0;
}

static int test_sqe_encoding(void)
{
    struct io_uring_sqe sqe;
    unsigned char raw[64], want[64];

    memset(&sqe, 0xa5, sizeof(sqe));
    nfo_sqe_read(&sqe, EP, 131072, 65536, STORE, 0x4e46000000000011ull);
    memcpy(raw, &sqe, 64);
    memset(want, 0, 64);
    want[0] = 68; put16(want + 2, 0); put32(want + 4, EP); put64(want + 8, 131072);
    put32(want + 24, 65536); put64(want + 32, 0x4e46000000000011ull); put32(want + 44, STORE);
    T(memcmp(raw, want, 64) == 0);
    T(sqe.opcode == IORING_OP_OPAQUE_BLOCK_READ && sqe.flags == 0 && sqe.ioprio == 0 &&
      sqe.fd == EP && sqe.off == 131072 && sqe.addr == 0 && sqe.len == 65536 &&
      sqe.rw_flags == 0 && sqe.buf_index == 0 && sqe.personality == 0 &&
      sqe.opaque_store_id == STORE && sqe.addr3 == 0 && sqe.__pad2[0] == 0);

    memset(&sqe, 0xa5, sizeof(sqe));
    nfo_sqe_send_last(&sqe, SOCK, 0x1234567890ull, 65536, STORE, 0x4e46000000000012ull);
    memcpy(raw, &sqe, 64);
    memset(want, 0, 64);
    want[0] = 66; put16(want + 2, 1); put32(want + 4, SOCK); put64(want + 16, 0x1234567890ull);
    put32(want + 24, 65536); put64(want + 32, 0x4e46000000000012ull); put32(want + 44, STORE);
    T(memcmp(raw, want, 64) == 0);
    T(sqe.opcode == IORING_OP_OPAQUE_OBJ_SEND && sqe.ioprio == IORING_OPAQUE_SEND_LAST &&
      sqe.off == 0 && sqe.msg_flags == 0 && sqe.addr3 == 0 && sqe.flags == 0);

    memset(&sqe, 0xa5, sizeof(sqe));
    nfo_sqe_free(&sqe, 0x1234567890ull, STORE, NFO_FREE_TAG_BASE + 5);
    memcpy(raw, &sqe, 64);
    memset(want, 0, 64);
    want[0] = 65; put16(want + 2, 4); put32(want + 4, 0xffffffffu); put64(want + 16, 0x1234567890ull);
    put64(want + 32, NFO_FREE_TAG_BASE + 5); put32(want + 44, STORE);
    T(memcmp(raw, want, 64) == 0);
    T(sqe.opcode == IORING_OP_OPAQUE_OBJ && sqe.fd == -1 && sqe.ioprio == IORING_OPAQUE_FREE &&
      sqe.len == 0 && sqe.off == 0);

    /* CQE32: extra words follow the 16-byte base at the vendored offsets. */
    uint64_t storage[4];
    struct io_uring_cqe *c = (struct io_uring_cqe *)storage;
    memset(storage, 0, sizeof(storage));
    c->user_data = 0x4e46000000000013ull; c->res = 65536;
    c->flags = IORING_CQE_F_OPAQUE_CONSUMED; c->big_cqe[0] = 0xabcdef; c->big_cqe[1] = 7;
    struct nfo_cqe out;
    nfo_cqe_from_raw(storage, &out);
    T(out.user_data == 0x4e46000000000013ull && out.res == 65536 &&
      out.flags == IORING_CQE_F_OPAQUE_CONSUMED && out.big[0] == 0xabcdef && out.big[1] == 7);
    unsigned char bytes[32];
    memcpy(bytes, storage, 32);
    uint64_t w;
    memcpy(&w, bytes + 16, 8); T(w == 0xabcdef);
    memcpy(&w, bytes + 24, 8); T(w == 7);
    return 0;
}

static struct nfo_cqe mkcqe(int32_t res, uint32_t flags, uint64_t w0, uint64_t w1)
{
    return (struct nfo_cqe){ 1, res, flags, { w0, w1 } };
}

static int test_classifiers(void)
{
    uint64_t h;
    struct nfo_cqe c = mkcqe(4096, 0, 0x99, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_OK && h == 0x99);
    c = mkcqe(-EIO, 0, 0, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_ERROR && h == 0);
    c = mkcqe(-EIO, 0, 0x99, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_UNKNOWN);
    c = mkcqe(-EIO, 0, 0, 1);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_UNKNOWN);
    c = mkcqe(2048, 0, 0x99, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_FREE_THEN_UNKNOWN && h == 0x99);
    c = mkcqe(0, 0, 0x99, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_FREE_THEN_UNKNOWN && h == 0x99);
    c = mkcqe(4096, 0, 0x99, 1);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_FREE_THEN_UNKNOWN && h == 0x99);
    c = mkcqe(4096, 0, 0, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_UNKNOWN && h == 0);
    c = mkcqe(2048, 0, 0, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_UNKNOWN);
    c = mkcqe(4096, IORING_CQE_F_MORE, 0x99, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_UNKNOWN);
    c = mkcqe(4096, IORING_CQE_F_NOTIF, 0x99, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_UNKNOWN);
    c = mkcqe(-EOVERFLOW, 0, 0, 0);
    T(nfo_read_cqe(&c, 4096, &h) == NFO_READ_ERROR);

    int mapped;
    const uint32_t C = IORING_CQE_F_OPAQUE_CONSUMED;
    c = mkcqe(4096, C, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_FULL && mapped == 4096);
    c = mkcqe(1000, C, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_CONSUMED_FAIL && mapped == -EIO);
    c = mkcqe(0, C, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_CONSUMED_FAIL && mapped == -EIO);
    c = mkcqe(-EPIPE, C, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_CONSUMED_FAIL && mapped == -EPIPE);
    c = mkcqe(-EPIPE, 0, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_LIVE_FAIL && mapped == -EPIPE);
    c = mkcqe(0, 0, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_LIVE_FAIL && mapped == -EIO);
    c = mkcqe(4096, 0, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_UNKNOWN && mapped == -EPROTO);
    c = mkcqe(4096, C | IORING_CQE_F_MORE, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_UNKNOWN);
    c = mkcqe(0, C | IORING_CQE_F_NOTIF, 0, 0);
    T(nfo_send_cqe(&c, 4096, &mapped) == NFO_SEND_UNKNOWN);
    return 0;
}

static unsigned pow2(unsigned n)
{
    unsigned v = 1;
    while (v < n)
        v <<= 1;
    return v;
}

static int test_ring(void)
{
    T(nfo_ring_required(0) == 0 && nfo_ring_entries(0) == 0);
    T(nfo_ring_required(NF_MAX_DEPTH + 1) == 0 && nfo_ring_entries(NF_MAX_DEPTH + 1) == 0);
    T(nfo_ring_required(1) == 35 && nfo_ring_entries(1) == 64);
    T(nfo_ring_required(16) == 65 && nfo_ring_entries(16) == 128);
    for (uint32_t d = 1; d <= NF_MAX_DEPTH; ++d) {
        unsigned req = d + NF_MAX_ATTEMPTS + d + 1, e = nfo_ring_entries(d);
        T(nfo_ring_required(d) == req && e == pow2(req) && e >= req && e < 2 * req);
        struct io_uring_params p;
        unsigned entries;
        memset(&p, 0xa5, sizeof(p));
        T(nfo_ring_setup_config(d, &p, &entries) == 0);
        T(entries == 2 * d && p.cq_entries == e && p.flags == NFO_RING_FLAGS && p.sq_entries == 0);
        T((p.flags & IORING_SETUP_CQE32) && (p.flags & IORING_SETUP_CQSIZE) &&
          (p.flags & IORING_SETUP_DEFER_TASKRUN) && (p.flags & IORING_SETUP_SINGLE_ISSUER));
        T(nfo_ring_capacity_valid(d, p.flags, pow2(entries), e) == 0);
        T(nfo_ring_capacity_valid(d, p.flags, pow2(entries), req - 1) == -ENOSPC);
        T(nfo_ring_capacity_valid(d, p.flags & ~IORING_SETUP_CQE32, pow2(entries), e) == -EINVAL);
        T(nfo_ring_capacity_valid(d, p.flags, d - 1, e) == -EINVAL);
    }
    struct io_uring_params p;
    unsigned entries;
    T(nfo_ring_setup_config(0, &p, &entries) == -EINVAL);
    T(nfo_ring_setup_config(NF_MAX_DEPTH + 1, &p, &entries) == -EINVAL);
    return 0;
}

static int test_parser(void)
{
    struct nf_config c;
    char *opaque[] = { "serve", "--backend=opaque", "--device=/dev/mock", "--host=h", "--port=9",
        "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0" };
    char *fixed[] = { "serve", "--backend", "fixed", "--device=/dev/mock", "--host=h", "--port=9",
        "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0" };
    char *peer[] = { "peer", "--direction=read", "--backend=opaque", "--port=9", "--offset=0",
        "--length=4", "--chunk=4", "--seed=0" };
    char *dup[] = { "serve", "--backend=opaque", "--backend=opaque", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0" };
    char *mixed[] = { "serve", "--backend=fixed", "--backend=opaque", "--device=/dev/mock", "--host=h",
        "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0" };
    char *other[] = { "serve", "--backend=opaquex", "--device=/dev/mock", "--host=h", "--port=9",
        "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0" };
    T(nf_parse_args(10, opaque, &c) == 0 && c.role == NF_ROLE_SERVE && c.backend == NF_BACKEND_OPAQUE);
    T(nf_parse_args(11, fixed, &c) == 0 && c.backend == NF_BACKEND_FIXED);
    T(nf_parse_args(8, peer, &c) < 0);
    T(nf_parse_args(11, dup, &c) == -EEXIST);
    T(nf_parse_args(11, mixed, &c) == -EEXIST);
    T(nf_parse_args(10, other, &c) == -EINVAL);
    return 0;
}

/* Fake kernel: validates every SQE against the candidate encoding, enforces
 * endpoint depth, owns the object table and completes in FIFO or LIFO order. */
enum { MK_MAX = 96 };
struct mock_kernel {
    struct io_uring_sqe q[MK_MAX];
    unsigned seq[MK_MAX], n;
    uint64_t obj_handle[MK_MAX], obj_off[MK_MAX];
    uint32_t obj_len[MK_MAX];
    bool obj_live[MK_MAX];
    unsigned objects;
    uint64_t next_handle, total, next_send_off;
    uint32_t chunk, depth;
    unsigned reads_inflight, max_reads_inflight, reads_seen, sends_seen, frees_seen;
    unsigned created, consumed, freed, reads_after_fail, bad;
    bool lifo, fail_delivered;
    int read_fail_at, read_fail_res, read_bad_at, send_bad_at, send_bad_res;
    uint32_t read_bad_flags, send_bad_flags;
    uint64_t read_bad_w0, read_bad_w1;
    int read_bad_res;
    bool read_bad_dup, free_override;
    int free_res;
    unsigned enobufs_left, enobufs_given; /* READs from enobufs_from on complete -ENOBUFS */
    int enobufs_from;
    uint64_t enobufs_word;                /* a handle word on the -ENOBUFS CQE (ownership-unknown) */
};

static void mk_init(struct mock_kernel *m, uint64_t total, uint32_t chunk, uint32_t depth, bool lifo)
{
    memset(m, 0, sizeof(*m));
    m->total = total; m->chunk = chunk; m->depth = depth; m->lifo = lifo;
    m->next_handle = 0x1000;
    m->read_fail_at = m->read_bad_at = m->send_bad_at = -1;
}

static int mk_object(struct mock_kernel *m, uint64_t handle)
{
    for (unsigned i = 0; i < m->objects; ++i)
        if (m->obj_live[i] && m->obj_handle[i] == handle)
            return (int)i;
    return -1;
}

static void mk_submit(struct mock_kernel *m, const struct io_uring_sqe *s)
{
    if (m->n == MK_MAX) { ++m->bad; return; }
    bool common = !s->flags && !s->buf_index && !s->personality && !s->addr3 &&
                  !s->__pad2[0] && s->opaque_store_id == STORE;
    if (!common)
        ++m->bad;
    if (s->opcode == IORING_OP_OPAQUE_BLOCK_READ) {
        if (s->fd != EP || s->ioprio || s->addr || s->rw_flags || !s->len ||
            s->len > m->chunk || s->off % m->chunk || s->off >= m->total)
            ++m->bad;
        if (m->reads_inflight >= m->depth)
            ++m->bad; /* the kernel would refuse it with -EAGAIN */
        if (++m->reads_inflight > m->max_reads_inflight)
            m->max_reads_inflight = m->reads_inflight;
        if (m->fail_delivered)
            ++m->reads_after_fail;
        m->seq[m->n] = m->reads_seen++;
    } else if (s->opcode == IORING_OP_OPAQUE_OBJ_SEND) {
        int o = mk_object(m, s->addr);
        if (s->fd != SOCK || s->ioprio != IORING_OPAQUE_SEND_LAST || s->off ||
            s->msg_flags || o < 0 || s->len != m->obj_len[o] ||
            m->obj_off[o] != m->next_send_off)
            ++m->bad;
        m->seq[m->n] = m->sends_seen++;
    } else if (s->opcode == IORING_OP_OPAQUE_OBJ) {
        if (s->fd != -1 || s->ioprio != IORING_OPAQUE_FREE || s->off || s->len ||
            s->rw_flags || !s->addr)
            ++m->bad;
        m->seq[m->n] = m->frees_seen++;
    } else {
        ++m->bad; /* no cancel or any other opcode is ever submitted */
    }
    m->q[m->n++] = *s;
}

static void mk_complete(struct mock_kernel *m, struct nfo_cqe *c)
{
    unsigned i = m->lifo ? m->n - 1 : 0;
    struct io_uring_sqe s = m->q[i];
    unsigned seq = m->seq[i];
    memmove(&m->q[i], &m->q[i + 1], (m->n - i - 1) * sizeof(m->q[0]));
    memmove(&m->seq[i], &m->seq[i + 1], (m->n - i - 1) * sizeof(m->seq[0]));
    --m->n;
    memset(c, 0, sizeof(*c));
    c->user_data = s.user_data;
    if (s.opcode == IORING_OP_OPAQUE_BLOCK_READ) {
        --m->reads_inflight;
        if (m->enobufs_left && (int)seq >= m->enobufs_from) {
            --m->enobufs_left; /* back-pressure: no object, no partial state */
            ++m->enobufs_given;
            c->res = -ENOBUFS;
            c->big[0] = m->enobufs_word;
            return;
        }
        if ((int)seq == m->read_fail_at) {
            c->res = m->read_fail_res;
            m->fail_delivered = true;
            return;
        }
        bool bad = (int)seq == m->read_bad_at;
        int res = bad ? m->read_bad_res : (int32_t)s.len;
        if (bad) {
            m->fail_delivered = true;
            c->flags = m->read_bad_flags;
            c->big[1] = m->read_bad_w1;
            if (m->read_bad_dup) { /* an already live handle, no new object */
                unsigned o = 0;
                while (o < m->objects && !m->obj_live[o])
                    ++o;
                if (o == m->objects)
                    ++m->bad;
                c->res = res; c->big[0] = o < m->objects ? m->obj_handle[o] : 0;
                return;
            }
            if (m->read_bad_w0 || res < 0) { /* no object: stray word or plain error */
                c->res = res;
                c->big[0] = m->read_bad_w0 == UINT64_MAX ? 0 : m->read_bad_w0;
                return;
            }
        }
        if (m->objects == MK_MAX) { ++m->bad; return; }
        uint64_t h = m->next_handle++;
        m->obj_handle[m->objects] = h; m->obj_off[m->objects] = s.off;
        m->obj_len[m->objects] = s.len; m->obj_live[m->objects++] = true;
        ++m->created;
        c->res = res; c->big[0] = h;
    } else if (s.opcode == IORING_OP_OPAQUE_OBJ_SEND) {
        int o = mk_object(m, s.addr);
        if (o < 0) { c->res = -ESTALE; return; }
        if ((int)seq == m->send_bad_at) {
            c->res = m->send_bad_res; c->flags = m->send_bad_flags;
            if (c->flags & IORING_CQE_F_OPAQUE_CONSUMED) {
                m->obj_live[o] = false; ++m->consumed;
            }
            m->fail_delivered = true;
            return;
        }
        m->obj_live[o] = false; ++m->consumed;
        m->next_send_off += s.len;
        c->res = (int32_t)s.len; c->flags = IORING_CQE_F_OPAQUE_CONSUMED;
    } else {
        int o = mk_object(m, s.addr);
        if (m->free_override) {
            c->res = m->free_res;
            return;
        }
        if (o < 0) { c->res = -ESTALE; return; }
        m->obj_live[o] = false; ++m->freed;
    }
}

static unsigned mk_live(const struct mock_kernel *m)
{
    unsigned n = 0;
    for (unsigned i = 0; i < m->objects; ++i)
        n += m->obj_live[i];
    return n;
}

/* The serve loop's shape: submit all, stop if idle, else reap one CQE. */
static int drive(struct nfo_adapter *a, struct mock_kernel *m)
{
    for (unsigned step = 0; step < 100000; ++step) {
        struct io_uring_sqe sqe;
        int r;
        while ((r = nfo_next_sqe(a, &sqe)) > 0)
            mk_submit(m, &sqe);
        if (r < 0)
            return r;
        if (a->ownership_unknown)
            return 125;
        if (nfo_idle(a))
            return nfo_drained(a) ? 0 : 125;
        if (!m->n)
            return -EDEADLK;
        struct nfo_cqe c;
        mk_complete(m, &c);
        (void)nfo_on_cqe(a, &c);
        if (a->ownership_unknown)
            return 125;
    }
    return -ETIME;
}

static struct nfo_adapter A;

static int test_full_run(uint32_t depth, bool lifo)
{
    const uint32_t chunk = 65536;
    const uint64_t total = UINT64_C(4) << 20;
    struct mock_kernel m;
    mk_init(&m, total, chunk, depth, lifo);
    T(nfo_init(&A, 8192, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(drive(&A, &m) == 0);
    T(m.bad == 0 && nfo_drained(&A) && nfo_complete(&A));
    T(m.reads_seen == 64 && m.sends_seen == 64 && m.frees_seen == 0);
    T(m.created == 64 && m.consumed == 64 && mk_live(&m) == 0 && m.next_send_off == total);
    T(m.max_reads_inflight == depth && A.engine.max_outstanding_reads == depth);
    T(A.engine.send_data_completions == 64 && A.engine.useful_bytes == total);
    T(A.live_handles == 0 && A.frees_out == 0 && A.frees_completed == 0);
    struct io_uring_opaque_block_control q;
    reply(&q, EP);
    q.state = 3;
    char line[512];
    int n = nfo_result_json(line, sizeof(line), &A, &q);
    T(n > 0 && strcmp(line, "{\"mode\":\"opaque-read-send_last\",\"status\":\"FUNCTIONAL_ONLY_VERIFIED\",\"bytes\":4194304,\"logical_chunks\":64,\"send_data_completions\":64,\"errors\":0,\"drained\":true,\"outstanding_reads\":0,\"outstanding_data\":0,\"live_handles\":0,\"outstanding_frees\":0,\"endpoint_inflight\":0,\"endpoint_state\":\"SHUTDOWN|DRAINED\",\"read_enobufs_retries\":0,\"read_enobufs_backoff_ns\":0}\n") == 0);
    T(nfo_result_json(line, 32, &A, &q) == -ENOSPC);
    q.state = 1;
    T(nfo_result_json(line, sizeof(line), &A, &q) == -EINVAL);
    q.state = 3; q.inflight = 1;
    T(nfo_result_json(line, sizeof(line), &A, &q) == -EINVAL);
    return 0;
}

/* A fatal READ error: stop, retire every in-flight READ, FREE every handle
 * that was read but not sent, and submit no READ after the failure. */
static int test_read_failure(uint32_t depth, bool lifo, unsigned at, int err)
{
    const uint32_t chunk = 4096;
    const uint64_t total = 64 * 4096;
    struct mock_kernel m;
    mk_init(&m, total, chunk, depth, lifo);
    m.read_fail_at = (int)at;
    m.read_fail_res = err;
    T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(drive(&A, &m) == 0);
    T(m.bad == 0 && nfo_drained(&A) && !nfo_complete(&A));
    T(A.engine.first_error == err && m.reads_after_fail == 0);
    T(A.live_handles == 0 && A.frees_out == 0 && mk_live(&m) == 0);
    T(A.frees_completed == m.created - m.consumed && m.freed == A.frees_completed);
    T(m.frees_seen == m.freed && m.sends_seen == m.consumed);
    T(m.max_reads_inflight <= depth);
    if (depth == NF_MAX_DEPTH && lifo)
        T(A.frees_completed == depth - 1); /* the other in-flight READs were all freed */
    struct io_uring_opaque_block_control q;
    reply(&q, EP);
    q.state = 3;
    char line[512];
    T(nfo_result_json(line, sizeof(line), &A, &q) == -EINVAL);
    return 0;
}

static int test_send_paths(void)
{
    const uint32_t chunk = 4096, depth = 16;
    const uint64_t total = 64 * 4096;
    const uint32_t C = IORING_CQE_F_OPAQUE_CONSUMED;
    struct { int res; uint32_t flags; int status, first_error; bool freed_target; } cases[] = {
        { 2048, C, 0, -EIO, false },         /* short SEND_LAST: consumed, fatal, no retry */
        { 0, C, 0, -EIO, false },
        { -EPIPE, C, 0, -EPIPE, false },     /* error + consumed: nothing to FREE */
        { -EOVERFLOW, C, 0, -EOVERFLOW, false },
        { -EPIPE, 0, 0, -EPIPE, true },      /* error, not consumed: FREE it */
        { 0, 0, 0, -EIO, true },
        { -ESTALE, 0, 0, -ESTALE, true },
        { 4096, 0, 125, 0, false },          /* positive without CONSUMED */
        { 4096, C | IORING_CQE_F_MORE, 125, 0, false },
        { 0, C | IORING_CQE_F_NOTIF, 125, 0, false },
    };
    for (unsigned k = 0; k < sizeof(cases) / sizeof(cases[0]); ++k) {
        for (unsigned lifo = 0; lifo < 2; ++lifo) {
            struct mock_kernel m;
            mk_init(&m, total, chunk, depth, lifo);
            m.send_bad_at = 2;
            m.send_bad_res = cases[k].res;
            m.send_bad_flags = cases[k].flags;
            T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
            int rc = drive(&A, &m);
            T(rc == cases[k].status && m.bad == 0);
            T(m.sends_seen == 3); /* never retried */
            if (rc == 125) {
                T(A.ownership_unknown && !nfo_drained(&A));
                continue;
            }
            T(A.engine.first_error == cases[k].first_error && nfo_drained(&A));
            T(A.live_handles == 0 && mk_live(&m) == 0 && A.frees_out == 0);
            T(m.created == m.consumed + m.freed && m.freed == A.frees_completed);
            T(m.consumed == 2u + (cases[k].freed_target ? 0u : 1u));
            T(m.reads_after_fail == 0);
        }
    }
    return 0;
}

static int test_read_violations(void)
{
    const uint32_t chunk = 4096, depth = 16;
    const uint64_t total = 64 * 4096;
    /* Handle present but res/flags wrong: FREE it, then ownership-unknown. */
    struct { int res; uint64_t w1; } free_first[] = { { 2048, 0 }, { 0, 0 }, { 4096, 1 } };
    for (unsigned k = 0; k < 3; ++k) {
        struct mock_kernel m;
        mk_init(&m, total, chunk, depth, true);
        m.read_bad_at = 5; m.read_bad_res = free_first[k].res; m.read_bad_w1 = free_first[k].w1;
        T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
        T(drive(&A, &m) == 125);
        T(!A.ownership_unknown && A.violation == -EPROTO && !nfo_drained(&A));
        T(A.live_handles == 0 && A.frees_out == 0 && mk_live(&m) == 0 && m.bad == 0);
        T(m.freed == A.frees_completed && m.freed >= 1 && m.reads_after_fail == 0);
    }
    /* Ownership cannot be determined: stop at once, retire nothing more. */
    struct { int res; uint32_t flags; uint64_t w0, w1; bool dup; } unknown_cases[] = {
        { -EIO, 0, 0x777, 0, false },             /* error with a handle word */
        { -EIO, 0, 0, 5, false },                 /* error with a flags word */
        { 4096, 0, UINT64_MAX, 0, false },        /* zero handle on success */
        { 4096, IORING_CQE_F_MORE, 0, 0, false },
        { 4096, IORING_CQE_F_NOTIF, 0, 0, false },
        { 4096, 0, 0, 0, true },                  /* duplicate live handle */
    };
    for (unsigned k = 0; k < sizeof(unknown_cases) / sizeof(unknown_cases[0]); ++k) {
        struct mock_kernel m;
        mk_init(&m, total, chunk, depth, false);
        m.read_bad_at = 5; m.read_bad_res = unknown_cases[k].res;
        m.read_bad_flags = unknown_cases[k].flags;
        m.read_bad_w0 = unknown_cases[k].w0; m.read_bad_w1 = unknown_cases[k].w1;
        m.read_bad_dup = unknown_cases[k].dup;
        T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
        T(drive(&A, &m) == 125);
        T(A.ownership_unknown && A.unknown_error == -EPROTO && !nfo_drained(&A) && m.bad == 0);
        struct io_uring_sqe sqe;
        T(nfo_next_sqe(&A, &sqe) == 0 && nfo_idle(&A));
    }
    return 0;
}

static int test_free_errors(void)
{
    const int errs[] = { -ESTALE, -EIO, -EOVERFLOW, 1 };
    for (unsigned k = 0; k < sizeof(errs) / sizeof(errs[0]); ++k) {
        struct mock_kernel m;
        mk_init(&m, 64 * 4096, 4096, 16, true);
        m.read_fail_at = 0; m.read_fail_res = -EIO;
        m.free_override = true; m.free_res = errs[k];
        T(nfo_init(&A, 0, 64 * 4096, 4096, 16, EP, SOCK, STORE) == 0);
        T(drive(&A, &m) == 125);
        T(A.ownership_unknown && !nfo_drained(&A) && A.frees_out >= 1 && m.bad == 0);
        T(A.unknown_error == (errs[k] < 0 ? errs[k] : -EPROTO));
    }
    return 0;
}

static int test_stray_cqes(void)
{
    struct mock_kernel m;
    struct io_uring_sqe sqe;
    mk_init(&m, 64 * 4096, 4096, 16, false);
    T(nfo_init(&A, 0, 64 * 4096, 4096, 16, EP, SOCK, STORE) == 0);
    while (nfo_next_sqe(&A, &sqe) > 0)
        mk_submit(&m, &sqe);
    T(m.n == 16 && A.engine.outstanding_reads == 16);
    struct nf_slot before[NF_MAX_DEPTH];
    memcpy(before, A.engine.slots, sizeof(before));
    struct nfo_cqe cancel = mkcqe(-EALREADY, 0, 0, 0);
    cancel.user_data = 0xc4c4c4c4ull;
    T(nfo_on_cqe(&A, &cancel) == -ESTALE);
    T(A.ownership_unknown && memcmp(before, A.engine.slots, sizeof(before)) == 0);
    T(A.engine.outstanding_reads == 16 && A.live_handles == 0 && !nfo_drained(&A));
    T(nfo_next_sqe(&A, &sqe) == 0);

    T(nfo_init(&A, 0, 64 * 4096, 4096, 16, EP, SOCK, STORE) == 0);
    T(nfo_next_sqe(&A, &sqe) == 1);
    struct nfo_cqe fake_free = mkcqe(0, 0, 0, 0);
    fake_free.user_data = NFO_FREE_TAG_BASE;
    T(nfo_on_cqe(&A, &fake_free) == -ESTALE && A.ownership_unknown);
    T(nfo_on_cqe(NULL, &fake_free) == -EINVAL && nfo_next_sqe(NULL, &sqe) == -EINVAL);
    return 0;
}

/* A read-ready slot whose handle state broke is never sent: ownership-unknown. */
static int test_synthetic_retire(void)
{
    for (unsigned k = 0; k < 2; ++k) {
        struct io_uring_sqe sqe;
        T(nfo_init(&A, 0, 4096, 4096, 1, EP, SOCK, STORE) == 0);
        T(nfo_next_sqe(&A, &sqe) == 1);
        struct nfo_cqe c = mkcqe(4096, 0, 0x55, 0);
        c.user_data = sqe.user_data;
        T(nfo_on_cqe(&A, &c) == 0 && A.hstate[0] == NFO_H_LIVE && A.handle[0] == 0x55);
        if (k == 0)
            A.hstate[0] = NFO_H_NONE;
        else
            A.handle[0] = 0;
        T(nfo_next_sqe(&A, &sqe) == 0);
        T(A.ownership_unknown && A.unknown_error == -EPROTO && A.engine.first_error == -EPROTO);
        T(A.sends_submitted == 0 && A.frees_out == 0 && nfo_idle(&A) && !nfo_drained(&A));
        T(nfo_next_sqe(&A, &sqe) == 0 && A.frees_out == 0);
    }
    return 0;
}

/* The serve loop's shape with -ENOBUFS handling: submit all, stop if idle,
 * tick the progress clock, back off when only retries wait, else reap one. */
struct clock { uint64_t now, step_ns; unsigned backoffs, cqes; };

static int drive2(struct nfo_adapter *a, struct mock_kernel *m, struct clock *k)
{
    for (unsigned step = 0; step < 400000; ++step) {
        struct io_uring_sqe sqe;
        int r;
        while ((r = nfo_next_sqe(a, &sqe)) > 0)
            mk_submit(m, &sqe);
        if (r < 0)
            return r;
        if (a->ownership_unknown)
            return 125;
        if (nfo_idle(a))
            return nfo_drained(a) ? 0 : 125;
        if (nfo_tick(a, k->now))
            continue;
        if (nfo_backoff_needed(a)) {
            if (m->n)
                return -EBUSY; /* the adapter must not back off with work in flight */
            k->now += a->backoff_ns;
            nfo_backoff_done(a, a->backoff_ns);
            ++k->backoffs;
            continue;
        }
        if (!m->n)
            return -EDEADLK;
        struct nfo_cqe c;
        mk_complete(m, &c);
        (void)nfo_on_cqe(a, &c);
        k->now += k->step_ns;
        ++k->cqes;
        if (a->ownership_unknown)
            return 125;
    }
    return -ETIME;
}

static int test_enobufs_retry_after_cqe(void)
{
    const uint32_t chunk = 4096, depth = NF_MAX_DEPTH;
    const uint64_t total = 64 * 4096;
    for (unsigned lifo = 0; lifo < 2; ++lifo) {
        struct mock_kernel m;
        mk_init(&m, total, chunk, depth, lifo);
        m.enobufs_left = 7;
        m.enobufs_from = 3;
        struct clock k = { 1000, 1000, 0, 0 };
        T(nfo_init(&A, 8192, total, chunk, depth, EP, SOCK, STORE) == 0);
        T(drive2(&A, &m, &k) == 0);
        T(m.bad == 0 && nfo_drained(&A) && nfo_complete(&A) && A.engine.first_error == 0);
        T(m.enobufs_given == 7 && A.read_enobufs_retries == 7 && k.backoffs == 0);
        T(A.read_enobufs_backoff_ns == 0 && A.reads_submitted == 64 && m.reads_seen == 64 + 7);
        /* Send order: the mock checks every SEND_LAST's offset in sequence. */
        T(m.sends_seen == 64 && m.consumed == 64 && m.next_send_off == total);
        T(m.created == 64 && mk_live(&m) == 0 && A.live_handles == 0);
        T(m.max_reads_inflight <= depth && !A.failure.set);
        struct io_uring_opaque_block_control q;
        reply(&q, EP);
        q.state = 3;
        char line[640];
        int n = nfo_result_json(line, sizeof(line), &A, &q);
        T(n > 0 && strstr(line, "\"endpoint_state\":\"SHUTDOWN|DRAINED\",\"read_enobufs_retries\":7,\"read_enobufs_backoff_ns\":0}\n"));
    }
    return 0;
}

static int test_enobufs_backoff_when_idle(void)
{
    const uint32_t chunk = 4096;
    const uint64_t total = 16 * 4096;
    /* Depth 1: a READ is alone in flight, so every -ENOBUFS waits on a backoff. */
    struct mock_kernel m;
    mk_init(&m, total, chunk, 1, false);
    m.enobufs_left = 10;
    m.enobufs_from = 4;
    struct clock k = { 1000, 1000, 0, 0 };
    T(nfo_init(&A, 0, total, chunk, 1, EP, SOCK, STORE) == 0);
    T(drive2(&A, &m, &k) == 0);
    T(m.bad == 0 && nfo_complete(&A) && A.read_enobufs_retries == 10 && k.backoffs == 10);
    /* 1, 2, 4, ... ms doubling to the 64 ms cap: 1+2+4+8+16+32+64+64+64+64 = 319 ms. */
    T(A.read_enobufs_backoff_ns == UINT64_C(319000000));
    T(A.backoff_ns == NFO_BACKOFF_MIN_NS); /* a successful READ resets it */
    T(m.next_send_off == total && m.sends_seen == 16);
    /* The pure backoff helpers. */
    T(nfo_init(&A, 0, total, chunk, 1, EP, SOCK, STORE) == 0);
    T(!nfo_backoff_needed(&A) && nfo_kernel_inflight(&A) == 0);
    struct io_uring_sqe sqe;
    T(nfo_next_sqe(&A, &sqe) == 1 && nfo_kernel_inflight(&A) == 1 && !nfo_backoff_needed(&A));
    struct nfo_cqe c = mkcqe(-ENOBUFS, 0, 0, 0);
    c.user_data = sqe.user_data;
    T(nfo_on_cqe(&A, &c) == 0 && A.rstate[0] == NFO_R_WAIT && nfo_kernel_inflight(&A) == 0);
    T(nfo_backoff_needed(&A) && nfo_next_sqe(&A, &sqe) == 0); /* nothing re-issued before the wait */
    nfo_backoff_done(&A, 999);
    T(A.rstate[0] == NFO_R_READY && A.read_enobufs_backoff_ns == 999 && A.backoff_ns == 2 * NFO_BACKOFF_MIN_NS);
    T(nfo_next_sqe(&A, &sqe) == 1 && sqe.opcode == IORING_OP_OPAQUE_BLOCK_READ && sqe.off == 0 &&
      sqe.len == 4096 && sqe.user_data >= NFO_RETRY_TAG_BASE && A.rstate[0] == NFO_R_INFLIGHT);
    T(nfo_kernel_inflight(&A) == 1 && !nfo_backoff_needed(&A) && A.read_enobufs_retries == 1);
    return 0;
}

static int test_enobufs_bounded(void)
{
    const uint32_t chunk = 4096;
    const uint64_t total = 64 * 4096;
    for (unsigned d = 0; d < 2; ++d) {
        uint32_t depth = d ? NF_MAX_DEPTH : 1;
        struct mock_kernel m;
        mk_init(&m, total, chunk, depth, false);
        m.enobufs_left = 1000000;
        m.enobufs_from = 20;
        struct clock k = { 1000, 1000, 0, 0 };
        T(nfo_init(&A, 8192, total, chunk, depth, EP, SOCK, STORE) == 0);
        T(drive2(&A, &m, &k) == 0); /* an ordinary drained failure, exit 1 */
        T(A.engine.first_error == -ETIMEDOUT && nfo_drained(&A) && !nfo_complete(&A) && m.bad == 0);
        T(A.live_handles == 0 && mk_live(&m) == 0 && m.freed == A.frees_completed && m.n == 0);
        T(k.backoffs > 0 && A.read_enobufs_retries > 0);
        /* Retries go at backoff pace, not completion pace: no -ENOBUFS ping-pong. */
        T(k.backoffs >= 150 && k.backoffs <= 170 && k.cqes <= 64 * (k.backoffs + 2));
        /* No READ progress for at least 10 s, and not much more (one 64 ms step). */
        T(k.now - A.last_progress_ns >= NFO_PROGRESS_LIMIT_NS &&
          k.now - A.last_progress_ns < NFO_PROGRESS_LIMIT_NS + NFO_BACKOFF_MAX_NS + 1000);
        T(A.failure.set && !strcmp(A.failure.op, "READ") && A.failure.res == -ENOBUFS && A.failure.chunk >= 20);
        T(A.failure.offset == 8192 + (uint64_t)A.failure.chunk * chunk);
        char line[256];
        T(nfo_failure_line(line, sizeof(line), &A.failure) > 0 && strstr(line, "op=READ ") && strstr(line, "res=-105 "));
    }
    /* A retry pending but recent progress: no timeout. */
    T(nfo_init(&A, 0, total, chunk, 1, EP, SOCK, STORE) == 0);
    T(nfo_tick(&A, 5) == 0 && A.last_progress_ns == 5);
    A.rstate[0] = NFO_R_WAIT;
    T(nfo_tick(&A, 5 + NFO_PROGRESS_LIMIT_NS - 1) == 0 && !A.engine.stopped);
    T(nfo_tick(&A, 5 + NFO_PROGRESS_LIMIT_NS) == 1 && A.engine.first_error == -ETIMEDOUT);
    T(nfo_init(&A, 0, total, chunk, 1, EP, SOCK, STORE) == 0);
    T(nfo_tick(&A, 5) == 0 && nfo_tick(&A, 5 + 2 * NFO_PROGRESS_LIMIT_NS) == 0); /* no retry pending */
    return 0;
}

static int test_enobufs_invariants(void)
{
    const uint32_t chunk = 4096, depth = 2;
    const uint64_t total = 4 * 4096;
    struct io_uring_sqe s1, s2, r;
    /* -ENOMEM stays fatal, never retried. */
    for (unsigned d = 0; d < 2; ++d) {
        struct mock_kernel m;
        mk_init(&m, 64 * 4096, chunk, d ? NF_MAX_DEPTH : 1, false);
        m.read_fail_at = 5;
        m.read_fail_res = -ENOMEM;
        struct clock k = { 1000, 1000, 0, 0 };
        T(nfo_init(&A, 0, 64 * 4096, chunk, m.depth, EP, SOCK, STORE) == 0);
        T(drive2(&A, &m, &k) == 0 && A.engine.first_error == -ENOMEM && A.read_enobufs_retries == 0);
        T(nfo_drained(&A) && mk_live(&m) == 0 && m.bad == 0);
        T(A.failure.set && !strcmp(A.failure.op, "READ") && A.failure.res == -ENOMEM);
    }
    /* Another -ENOBUFS does not release a waiting retry (that would spin);
     * with nothing else in flight, both wait for the backoff. */
    T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(nfo_next_sqe(&A, &s1) == 1 && nfo_next_sqe(&A, &s2) == 1);
    struct nfo_cqe c = mkcqe(-ENOBUFS, 0, 0, 0);
    c.user_data = s1.user_data;
    T(nfo_on_cqe(&A, &c) == 0 && A.rstate[0] == NFO_R_WAIT);
    c.user_data = s2.user_data;
    T(nfo_on_cqe(&A, &c) == 0 && A.rstate[0] == NFO_R_WAIT && A.rstate[1] == NFO_R_WAIT);
    T(nfo_next_sqe(&A, &r) == 0 && nfo_backoff_needed(&A));
    /* A retry keeps its sequence: the retried chunk 0 is still sent first. */
    T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(nfo_next_sqe(&A, &s1) == 1 && nfo_next_sqe(&A, &s2) == 1 && s1.off == 0 && s2.off == 4096);
    c = mkcqe(-ENOBUFS, 0, 0, 0);
    c.user_data = s1.user_data;
    T(nfo_on_cqe(&A, &c) == 0 && A.rstate[0] == NFO_R_WAIT && A.engine.outstanding_reads == 2);
    T(!nfo_backoff_needed(&A)); /* the second READ is still in flight */
    c = mkcqe(4096, 0, 0x22, 0);
    c.user_data = s2.user_data;
    T(nfo_on_cqe(&A, &c) == 0 && A.rstate[0] == NFO_R_READY);
    T(nfo_next_sqe(&A, &r) == 1 && r.off == 0 && r.len == 4096 && r.user_data == NFO_RETRY_TAG_BASE);
    T(nfo_next_sqe(&A, &s1) == 0); /* chunk 1's SEND waits for chunk 0 */
    uint64_t retry = r.user_data;
    c = mkcqe(4096, 0, 0x11, 0);
    c.user_data = retry;
    T(nfo_on_cqe(&A, &c) == 0 && A.rstate[0] == NFO_R_NONE && A.handle[0] == 0x11);
    T(nfo_next_sqe(&A, &s1) == 1 && s1.opcode == IORING_OP_OPAQUE_OBJ_SEND && s1.addr == 0x11);
    /* A duplicate of the retry CQE, or a stale CQE with the original tag: ownership-unknown. */
    c.user_data = retry;
    T(nfo_on_cqe(&A, &c) == -ESTALE && A.ownership_unknown);
    T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(nfo_next_sqe(&A, &s1) == 1 && nfo_next_sqe(&A, &s2) == 1);
    c = mkcqe(-ENOBUFS, 0, 0, 0);
    c.user_data = s1.user_data;
    T(nfo_on_cqe(&A, &c) == 0);
    c = mkcqe(4096, 0, 0x33, 0);
    c.user_data = s1.user_data; /* the original tag, after it went -ENOBUFS */
    T(nfo_on_cqe(&A, &c) == -ESTALE && A.ownership_unknown && A.failure.set && !strcmp(A.failure.op, "CQE"));
    /* -ENOBUFS with a handle word: ownership-unknown, not a retry. */
    struct mock_kernel m;
    mk_init(&m, 64 * 4096, chunk, NF_MAX_DEPTH, false);
    m.enobufs_left = 1;
    m.enobufs_from = 2;
    m.enobufs_word = 0x777;
    struct clock k = { 1000, 1000, 0, 0 };
    T(nfo_init(&A, 0, 64 * 4096, chunk, NF_MAX_DEPTH, EP, SOCK, STORE) == 0);
    T(drive2(&A, &m, &k) == 125 && A.ownership_unknown && A.read_enobufs_retries == 0);
    /* -ENOBUFS after a stop is an ordinary read failure; a waiting retry is retired at stop. */
    T(nfo_init(&A, 0, total, chunk, depth, EP, SOCK, STORE) == 0);
    T(nfo_next_sqe(&A, &s1) == 1 && nfo_next_sqe(&A, &s2) == 1);
    c = mkcqe(-ENOBUFS, 0, 0, 0);
    c.user_data = s1.user_data;
    T(nfo_on_cqe(&A, &c) == 0 && A.rstate[0] == NFO_R_WAIT);
    c = mkcqe(-EIO, 0, 0, 0);
    c.user_data = s2.user_data;
    T(nfo_on_cqe(&A, &c) == -EIO && A.engine.stopped);
    T(nfo_next_sqe(&A, &r) == 0 && A.rstate[0] == NFO_R_NONE && nfo_drained(&A) && nfo_idle(&A));
    T(A.engine.first_error == -EIO && !strcmp(A.failure.op, "READ") && A.failure.chunk == 1);
    return 0;
}

static int test_enobufs_json_and_diagnostic(void)
{
    /* The timed line keeps the two fields once (bb_timed_line adds only new keys). */
    struct mock_kernel m;
    mk_init(&m, 64 * 4096, 4096, NF_MAX_DEPTH, false);
    m.enobufs_left = 3;
    struct clock k = { 1000, 1000, 0, 0 };
    T(nfo_init(&A, 0, 64 * 4096, 4096, NF_MAX_DEPTH, EP, SOCK, STORE) == 0);
    T(drive2(&A, &m, &k) == 0 && nfo_complete(&A));
    struct io_uring_opaque_block_control q;
    reply(&q, EP);
    q.state = 3;
    static char line[65536];
    T(nfo_result_json(line, sizeof(line), &A, &q) > 0);
    static struct bb_snap s0, s1, s2;
    struct bb_timed t = { .mode_status = "TIMED_COUNT_ONLY", .backend = "opaque", .direction = "read",
        .ring = "matched", .kernel = "k", .s0 = &s0, .s1 = &s1, .s2 = &s2, .max_reads = 16,
        .max_writes = -1, .max_notifs = -1 };
    T(bb_timed_line(line, sizeof(line), "TIMED_COUNT_ONLY", &t) > 0);
    const char *r1 = strstr(line, "\"read_enobufs_retries\":3,"), *b1 = strstr(line, "\"read_enobufs_backoff_ns\":0,");
    T(r1 && b1 && !strstr(r1 + 1, "\"read_enobufs_retries\"") && !strstr(b1 + 1, "\"read_enobufs_backoff_ns\""));
    /* The diagnostic line. */
    char buf[256];
    struct nfo_failure f = { 0 };
    T(nfo_failure_line(buf, sizeof(buf), &f) > 0 &&
      !strcmp(buf, "blockbench: first failed operation: none recorded (no operation result)\n"));
    nfo_failure_note(&f, "READ", 12, 8589983744ull, -ENOMEM);
    nfo_failure_note(&f, "FREE", 3, 1, -EIO); /* only the first is kept */
    T(nfo_failure_line(buf, sizeof(buf), &f) > 0 &&
      !strcmp(buf, "blockbench: first failed operation: op=READ chunk=12 offset=8589983744 res=-12 (Cannot allocate memory)\n"));
    f = (struct nfo_failure){ 0 };
    nfo_failure_note(&f, "CQE", -1, 0, -EALREADY);
    T(nfo_failure_line(buf, sizeof(buf), &f) > 0 && strstr(buf, "op=CQE chunk=none offset=none res=-114 "));
    T(nfo_failure_line(buf, 10, &f) == -ENOSPC && nfo_failure_line(NULL, 10, &f) == -EINVAL);
    /* SEND_LAST failure is recorded with its chunk. */
    mk_init(&m, 64 * 4096, 4096, NF_MAX_DEPTH, false);
    m.send_bad_at = 3;
    m.send_bad_res = -EPIPE;
    m.send_bad_flags = IORING_CQE_F_OPAQUE_CONSUMED;
    k = (struct clock){ 1000, 1000, 0, 0 };
    T(nfo_init(&A, 0, 64 * 4096, 4096, NF_MAX_DEPTH, EP, SOCK, STORE) == 0);
    T(drive2(&A, &m, &k) == 0 && A.engine.first_error == -EPIPE);
    T(A.failure.set && !strcmp(A.failure.op, "SEND_LAST") && A.failure.chunk == 3 && A.failure.offset == 3 * 4096 &&
      A.failure.res == -EPIPE);
    return 0;
}

int main(void)
{
    if (bb_test_guard_install(0) != 0)
        return 77;
    T(test_builders() == 0);
    T(test_query_checks() == 0);
    T(test_sqe_encoding() == 0);
    T(test_classifiers() == 0);
    T(test_ring() == 0);
    T(test_parser() == 0);
    for (unsigned lifo = 0; lifo < 2; ++lifo) {
        T(test_full_run(1, lifo) == 0);
        T(test_full_run(NF_MAX_DEPTH, lifo) == 0);
    }
    const int fatal[] = { -EOVERFLOW, -ECANCELED, -EAGAIN, -ENOMEM };
    const unsigned where[] = { 0, 31, 63 };
    for (unsigned e = 0; e < 4; ++e)
        for (unsigned w = 0; w < 3; ++w)
            for (unsigned lifo = 0; lifo < 2; ++lifo) {
                T(test_read_failure(1, lifo, where[w], fatal[e]) == 0);
                T(test_read_failure(NF_MAX_DEPTH, lifo, where[w], fatal[e]) == 0);
            }
    const int refused[] = { -ESHUTDOWN, -ENODEV, -EINVAL, -ERANGE, -EMSGSIZE, -EOPNOTSUPP, -EIO };
    for (unsigned e = 0; e < sizeof(refused) / sizeof(refused[0]); ++e)
        T(test_read_failure(NF_MAX_DEPTH, true, 31, refused[e]) == 0);
    T(test_send_paths() == 0);
    T(test_read_violations() == 0);
    T(test_free_errors() == 0);
    T(test_stray_cqes() == 0);
    T(test_synthetic_retire() == 0);
    T(test_enobufs_retry_after_cqe() == 0);
    T(test_enobufs_backoff_when_idle() == 0);
    T(test_enobufs_bounded() == 0);
    T(test_enobufs_invariants() == 0);
    T(test_enobufs_json_and_diagnostic() == 0);
    printf("opaque_read_test: PASS checks=%u\n", checks);
    return 0;
}
