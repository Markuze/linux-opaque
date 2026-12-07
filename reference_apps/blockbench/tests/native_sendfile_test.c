/* Mock tests for the sendfile(2) READ baseline: injected sendfile, cachestat,
 * fadvise and sleep. No device, socket or syscall under test is real. */
#include "../native_sendfile.h"
#include "../native_fixed.h"
#include "../bb_timing.h"
#include "test_guard.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static unsigned checks;
#define T(x) do { ++checks; if (!(x)) { fprintf(stderr, "native_sendfile_test:%d\n", __LINE__); return 1; } } while (0)

#define MAX_SCRIPT 64
struct mock {
    /* sendfile: script[i] is the i-th call's return (> 0 capped at count, or -errno);
     * past the script, every call sends the full count. */
    long script[MAX_SCRIPT];
    unsigned nscript, calls, eintr;
    bool bad_offset_at_call; unsigned bad_call;   /* advance *offset wrongly on that call */
    uint64_t sent, next_off;                       /* the stream as the kernel saw it */
    bool out_of_order;
    /* cachestat: cache[i] is the i-th result (pages), stat_err at index stat_err_at. */
    uint64_t cache[16]; unsigned ncache, stats;
    int stat_err, stat_err_at;
    int drop_err; unsigned drops, sleeps, slept_ms;
    /* Every cachestat and drop range, to check that each is exactly [off, off + L). */
    uint64_t stat_off[32], stat_len[32], drop_off[32], drop_len[32];
};

static bool ranges_ok(const struct mock *m, uint64_t off, uint64_t len)
{
    if (m->stats > 32 || m->drops > 32)
        return false;
    for (unsigned i = 0; i < m->stats; ++i)
        if (m->stat_off[i] != off || m->stat_len[i] != len)
            return false;
    for (unsigned i = 0; i < m->drops; ++i)
        if (m->drop_off[i] != off || m->drop_len[i] != len)
            return false;
    return true;
}

static ssize_t m_sendfile(void *ctx, int out_fd, int in_fd, off_t *offset, size_t count)
{
    struct mock *m = ctx;
    if (out_fd != 7 || in_fd != 3)
        return -EBADF;
    unsigned i = m->calls + m->eintr;
    long r = i < m->nscript ? m->script[i] : (long)count;
    if (r == -EINTR) {
        ++m->eintr;
        return -EINTR;
    }
    ++m->calls;
    if (r < 0)
        return r;
    if ((uint64_t)*offset != m->next_off)
        m->out_of_order = true;
    if (r > 0 && (size_t)r < count)
        count = (size_t)r;
    else if (r > (long)count)
        count = (size_t)r; /* an over-count, as the kernel would never do */
    else if (r == 0)
        count = 0;
    m->sent += count;
    m->next_off += count;
    *offset += (off_t)count + (m->bad_offset_at_call && m->calls == m->bad_call ? 4096 : 0);
    return (ssize_t)count;
}

static int m_cachestat(void *ctx, int fd, uint64_t off, uint64_t len, uint64_t *pages)
{
    struct mock *m = ctx;
    if (fd != 3)
        return -EBADF;
    if (m->stats < 32) {
        m->stat_off[m->stats] = off;
        m->stat_len[m->stats] = len;
    }
    unsigned i = m->stats++;
    if (m->stat_err && (int)i == m->stat_err_at)
        return m->stat_err;
    *pages = i < m->ncache ? m->cache[i] : 0;
    return 0;
}

static int m_drop(void *ctx, int fd, uint64_t off, uint64_t len)
{
    struct mock *m = ctx;
    (void)fd;
    if (m->drops < 32) {
        m->drop_off[m->drops] = off;
        m->drop_len[m->drops] = len;
    }
    ++m->drops;
    return m->drop_err;
}

static void m_sleep(void *ctx, unsigned ms)
{
    struct mock *m = ctx;
    ++m->sleeps;
    m->slept_ms += ms;
}

static const struct nfs_ops OPS = { m_sendfile, m_cachestat, m_drop, m_sleep };

static void mk(struct mock *m, uint64_t off)
{
    memset(m, 0, sizeof(*m));
    m->next_off = off;
    m->stat_err_at = -1;
}

static int test_send(void)
{
    const uint64_t off = 8ull << 30;
    struct mock m;
    struct nfs_result r;
    struct nfs_failure f;
    /* Clean: one call per chunk, the last chunk partial. */
    mk(&m, off);
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_send_all(&OPS, &m, 7, 3, off, 10 * 4096 + 512, 4096, &r, &f) == 0);
    T(r.logical_chunks == 11 && r.sendfile_calls == 11 && r.short_sends == 0 && r.bytes == 10 * 4096 + 512);
    T(m.sent == r.bytes && !m.out_of_order && !f.set);
    /* Short returns resubmit the rest of the chunk; EINTR retries without counting. */
    mk(&m, off);
    /* chunk 0: 1000 short, EINTR, 3096; chunk 1: full; chunk 2: 4000 short, 96;
     * chunk 3: EINTR, EINTR, 1000 short, 96 short, 3000. */
    long s[] = { 1000, -EINTR, 3096, 4096, 4000, 96, -EINTR, -EINTR, 1000, 96, 3000 };
    memcpy(m.script, s, sizeof(s)); m.nscript = sizeof(s) / sizeof(s[0]);
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_send_all(&OPS, &m, 7, 3, off, 4 * 4096, 4096, &r, &f) == 0);
    T(r.logical_chunks == 4 && r.short_sends == 4 && r.sendfile_calls == 8);
    T(r.sendfile_calls == r.logical_chunks + r.short_sends);
    T(m.calls == r.sendfile_calls && m.eintr == 3 && m.sent == 4 * 4096 && !m.out_of_order && r.bytes == 4 * 4096);
    /* 0 is -EIO, at its chunk and device offset. */
    mk(&m, off);
    long z[] = { 4096, 4096, 100, 0 };
    memcpy(m.script, z, sizeof(z)); m.nscript = 4;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_send_all(&OPS, &m, 7, 3, off, 8 * 4096, 4096, &r, &f) == -EIO);
    T(f.set && !strcmp(f.op, "SENDFILE") && f.chunk == 2 && f.offset == (int64_t)(off + 2 * 4096 + 100) && f.res == -EIO);
    /* An over-count is -EIO. */
    mk(&m, off);
    long o[] = { 4096, 8192 };
    memcpy(m.script, o, sizeof(o)); m.nscript = 2;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_send_all(&OPS, &m, 7, 3, off, 8 * 4096, 4096, &r, &f) == -EIO && f.chunk == 1 && f.res == -EIO);
    /* An offset that does not advance by the return is -EIO. */
    mk(&m, off);
    m.bad_offset_at_call = true; m.bad_call = 3;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_send_all(&OPS, &m, 7, 3, off, 8 * 4096, 4096, &r, &f) == -EIO && f.chunk == 2);
    /* Any other error is returned as is. */
    mk(&m, off);
    long e[] = { 4096, -EPIPE };
    memcpy(m.script, e, sizeof(e)); m.nscript = 2;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_send_all(&OPS, &m, 7, 3, off, 8 * 4096, 4096, &r, &f) == -EPIPE && f.res == -EPIPE && f.chunk == 1);
    T(f.offset == (int64_t)(off + 4096));
    /* Arguments. */
    T(nfs_send_all(&OPS, &m, 7, 3, off, 4096, 0, &r, &f) == -EINVAL);
    T(nfs_send_all(&OPS, &m, 7, 3, UINT64_MAX - 10, 4096, 4096, &r, &f) == -EINVAL);
    return 0;
}

static int test_cold(void)
{
    const uint64_t off = 8ull << 30, len = 64 << 20;
    struct mock m;
    struct nfs_result r;
    struct nfs_failure f;
    /* Cached before, cold after the first drop. */
    mk(&m, off);
    m.cache[0] = 500; m.cache[1] = 0; m.ncache = 2;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == 0);
    T(r.cached_before_drop == 500 && r.cached_at_s0 == 0 && r.cold_retries == 0 && m.drops == 1 && m.sleeps == 0);
    T(m.stats == 2 && ranges_ok(&m, off, len));
    /* Two re-checks needed. */
    mk(&m, off);
    uint64_t c2[] = { 9, 7, 3, 0 };
    memcpy(m.cache, c2, sizeof(c2)); m.ncache = 4;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == 0);
    T(r.cold_retries == 2 && m.drops == 3 && m.sleeps == 2 && m.slept_ms == 2 * NFS_COLD_SLEEP_MS && r.cached_at_s0 == 0);
    T(m.stats == 4 && ranges_ok(&m, off, len));
    /* Still cached after every retry: fail closed. */
    mk(&m, off);
    for (unsigned i = 0; i < 16; ++i)
        m.cache[i] = 1;
    m.ncache = 16;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == -EBUSY);
    T(m.drops == 1 + NFS_COLD_RETRIES && m.sleeps == NFS_COLD_RETRIES && m.stats == 2 + NFS_COLD_RETRIES);
    T(r.cached_at_s0 == 1 && f.set && !strcmp(f.op, "COLD_CHECK") && f.res == -EBUSY && f.chunk == -1);
    T(ranges_ok(&m, off, len));
    T(nfs_result_json((char[1024]){0}, 1024, &r) == -EINVAL); /* never a success line */
    /* cachestat ENOSYS (or any error) fails closed at once: no fallback, no drop. */
    mk(&m, off);
    m.stat_err = -ENOSYS; m.stat_err_at = 0;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == -ENOSYS && m.drops == 0);
    T(f.set && !strcmp(f.op, "CACHESTAT") && f.res == -ENOSYS && f.offset == (int64_t)off);
    /* EPERM (no FMODE_WRITE, ownership/CAP_FOWNER or MAY_WRITE on the fd) fails closed the same way. */
    mk(&m, off);
    m.stat_err = -EPERM; m.stat_err_at = 0;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == -EPERM && m.drops == 0 && m.stats == 1);
    T(f.set && !strcmp(f.op, "CACHESTAT") && f.res == -EPERM && f.res == -1 && f.chunk == -1 && f.offset == (int64_t)off);
    char line[256];
    T(nfs_failure_line(line, sizeof(line), &f) > 0 &&
      !strcmp(line, "blockbench: first failed operation: op=CACHESTAT chunk=none offset=8589934592 res=-1 (Operation not permitted)\n"));
    mk(&m, off);
    m.cache[0] = 4; m.ncache = 1;
    m.stat_err = -EPERM; m.stat_err_at = 1; /* after S2: the re-check after the final drop */
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_final_drop(&OPS, &m, 3, off, len, &r, &f) == -EPERM && !strcmp(f.op, "CACHESTAT") && f.res == -1);
    T(r.cached_at_end == 4 && m.drops == 1 && ranges_ok(&m, off, len));
    mk(&m, off);
    m.stat_err = -EOPNOTSUPP; m.stat_err_at = 1;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == -EOPNOTSUPP && m.drops == 1 && !strcmp(f.op, "CACHESTAT"));
    /* A cachestat that returns a positive value is still an error. */
    mk(&m, off);
    m.stat_err = 1; m.stat_err_at = 0;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == -EIO);
    /* fadvise failure. */
    mk(&m, off);
    m.drop_err = -ESPIPE;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off, len, &r, &f) == -ESPIPE && !strcmp(f.op, "FADVISE"));
    /* Final drop: recorded, any error fails. */
    mk(&m, off);
    m.cache[0] = 300; m.cache[1] = 2; m.ncache = 2;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_final_drop(&OPS, &m, 3, off, len, &r, &f) == 0 && r.cached_at_end == 300 && r.cached_after_final_drop == 2 && m.drops == 1);
    T(m.stats == 2 && ranges_ok(&m, off, len)); /* after S2: the same [off, off + L) */
    /* A different range is a different call: the checker sees it. */
    mk(&m, off);
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_cold(&OPS, &m, 3, off + 4096, len, &r, &f) == 0 && !ranges_ok(&m, off, len) && ranges_ok(&m, off + 4096, len));
    mk(&m, off);
    m.stat_err = -ENOSYS; m.stat_err_at = 1;
    memset(&r, 0, sizeof(r)); memset(&f, 0, sizeof(f));
    T(nfs_final_drop(&OPS, &m, 3, off, len, &r, &f) == -ENOSYS);
    return 0;
}

static int test_json(void)
{
    struct nfs_result r = { .bytes = 65536, .logical_chunks = 16, .sendfile_calls = 18, .short_sends = 2,
                            .cached_before_drop = 5, .cached_at_s0 = 0, .cached_at_end = 16,
                            .cached_after_final_drop = 0, .read_ahead_kb = 128 };
    char line[1024];
    T(nfs_result_json(line, sizeof(line), &r) > 0);
    T(!strcmp(line, "{\"mode\":\"sendfile-read\",\"status\":\"FUNCTIONAL_ONLY_VERIFIED\",\"bytes\":65536,\"logical_chunks\":16,"
                    "\"sendfile_calls\":18,\"short_sends\":2,\"errors\":0,\"drained\":true,\"effective_depth\":1,"
                    "\"residency_method\":\"cachestat\",\"cached_pages_before_drop\":5,\"cached_pages_at_s0\":0,"
                    "\"cached_pages_at_end\":16,\"cached_pages_after_final_drop\":0,\"read_ahead_kb\":128}\n"));
    T(nfs_result_json(line, 40, &r) == -ENOSPC);
    r.sendfile_calls = 17; /* calls != chunks + short_sends */
    T(nfs_result_json(line, sizeof(line), &r) == -EINVAL);
    r.sendfile_calls = 18; r.cached_at_s0 = 1;
    T(nfs_result_json(line, sizeof(line), &r) == -EINVAL);
    r.cached_at_s0 = 0;
    /* The timed line: ring "none", iowq null, max_outstanding_* null; the functional keys keep their order. */
    static struct bb_snap s0, s1, s2;
    s1.ns = 10; s2.ns = 20;
    struct bb_timed t = { .mode_status = "TIMED_COUNT_ONLY", .backend = "sendfile", .direction = "read", .ring = "none",
                          .kernel = "k", .ring_flags = 0, .iowq = false, .offset = 0, .length = 65536, .chunk = 4096,
                          .depth = 16, .seed = 1, .s0 = &s0, .s1 = &s1, .s2 = &s2, .threads_at_s1 = 1,
                          .max_reads = -1, .max_writes = -1, .max_notifs = -1 };
    static char tl[65536];
    T(nfs_result_json(tl, sizeof(tl), &r) > 0);
    T(bb_timed_line(tl, sizeof(tl), "TIMED_COUNT_ONLY", &t) > 0);
    const char *head = "{\"mode\":\"sendfile-read\",\"status\":\"TIMED_COUNT_ONLY\",\"bytes\":65536,\"logical_chunks\":16,";
    T(!strncmp(tl, head, strlen(head)));
    T(strstr(tl, "\"read_ahead_kb\":128,\"timed\":true,\"mode_status\":\"TIMED_COUNT_ONLY\",\"backend\":\"sendfile\",\"direction\":\"read\",\"ring\":\"none\",\"ring_flags\":\"0x0\",\"iowq_max\":null,"));
    T(strstr(tl, "\"depth\":16,") && strstr(tl, "\"effective_depth\":1,") && strstr(tl, "\"wall_delivered_ns\":20,"));
    T(strstr(tl, "\"max_outstanding_reads\":null,\"max_outstanding_writes\":null,\"max_outstanding_notifs\":null,"));
    return 0;
}

static int test_offset_alignment(void)
{
    struct nfs_failure f = { 0 };
    T(nfs_check_offset(8ull << 30, 4096, &f) == 0 && !f.set);
    T(nfs_check_offset(0, 4096, &f) == 0 && !f.set);
    T(nfs_check_offset((8ull << 30) + 512, 4096, &f) == -EINVAL); /* sector- but not page-aligned */
    T(f.set && !strcmp(f.op, "VALIDATE") && f.chunk == -1 && f.offset == (int64_t)((8ull << 30) + 512) && f.res == -EINVAL);
    char line[256];
    T(nfs_failure_line(line, sizeof(line), &f) > 0 &&
      !strcmp(line, "blockbench: first failed operation: op=VALIDATE chunk=none offset=8589935104 res=-22 (Invalid argument)\n"));
    f = (struct nfs_failure){ 0 };
    T(nfs_check_offset(4096, 0, &f) == -EINVAL && f.set);
    f = (struct nfs_failure){ 0 };
    T(nfs_check_offset(UINT64_MAX - 4095, 4096, &f) == -EINVAL && f.offset == -1);
    return 0;
}

static int test_readahead_and_diag(void)
{
    uint64_t kb = 1;
    T(nfs_read_ahead_kb(256, &kb) == 0 && kb == 128);
    T(nfs_read_ahead_kb(0, &kb) == 0 && kb == 0);
    T(nfs_read_ahead_kb(8192, &kb) == 0 && kb == 4096);
    T(nfs_read_ahead_kb(-1, &kb) == -EINVAL && nfs_read_ahead_kb(8, NULL) == -EINVAL);
    char buf[256];
    struct nfs_failure f = { 0 };
    T(nfs_failure_line(buf, sizeof(buf), &f) > 0 && !strcmp(buf, "blockbench: first failed operation: none recorded (no operation result)\n"));
    nfs_failure_note(&f, "SENDFILE", 12, 8590032896, -EPIPE);
    nfs_failure_note(&f, "FADVISE", -1, 0, -EIO); /* only the first is kept */
    T(nfs_failure_line(buf, sizeof(buf), &f) > 0 &&
      !strcmp(buf, "blockbench: first failed operation: op=SENDFILE chunk=12 offset=8590032896 res=-32 (Broken pipe)\n"));
    f = (struct nfs_failure){ 0 };
    nfs_failure_note(&f, "CACHESTAT", -1, 8589934592, -ENOSYS);
    T(nfs_failure_line(buf, sizeof(buf), &f) > 0 &&
      !strcmp(buf, "blockbench: first failed operation: op=CACHESTAT chunk=none offset=8589934592 res=-38 (Function not implemented)\n"));
    f = (struct nfs_failure){ 0 };
    nfs_failure_note(&f, "LINK", -1, -1, -ETIMEDOUT);
    T(nfs_failure_line(buf, sizeof(buf), &f) > 0 && strstr(buf, "op=LINK chunk=none offset=none res=-110 "));
    T(nfs_failure_line(buf, 10, &f) == -ENOSPC && nfs_failure_line(NULL, 10, &f) == -EINVAL);
    return 0;
}

#define N(a) ((int)(sizeof(a) / sizeof((a)[0])))
static int test_parser(void)
{
    struct nf_config c;
    char *ok[] = { "serve", "--backend=sendfile", "--device=/dev/mock", "--host=127.0.0.1", "--port=9", "--offset=4096",
                   "--length=65536", "--chunk=4096", "--depth=16", "--seed=7", "--mode=timed" };
    T(nf_parse_args(N(ok), ok, &c) == 0 && c.backend == NF_BACKEND_SENDFILE && c.role == NF_ROLE_SERVE &&
      c.depth == 16 && c.mode == NF_MODE_TIMED && c.ring == NF_RING_NONE);
    char *ring[] = { "serve", "--backend=sendfile", "--device=/dev/mock", "--host=127.0.0.1", "--port=9", "--offset=4096",
                     "--length=65536", "--chunk=4096", "--depth=1", "--seed=7", "--ring=matched" };
    T(nf_parse_args(N(ring), ring, &c) == -EINVAL);
    ring[10] = "--ring=plain";
    T(nf_parse_args(N(ring), ring, &c) == -EINVAL);
    char *write[] = { "serve-write", "--backend=sendfile", "--device=/dev/mock", "--host=127.0.0.1", "--port=9", "--offset=4096",
                      "--length=65536", "--chunk=4096", "--depth=1", "--seed=7" };
    T(nf_parse_args(N(write), write, &c) == -EINVAL); /* no WRITE analog */
    char *peer[] = { "peer", "--direction=read", "--backend=sendfile", "--port=9", "--offset=0", "--length=4", "--chunk=4", "--seed=0" };
    T(nf_parse_args(N(peer), peer, &c) == -EINVAL);
    char *nodepth[] = { "serve", "--backend=sendfile", "--device=/dev/mock", "--host=127.0.0.1", "--port=9", "--offset=4096",
                        "--length=65536", "--chunk=4096", "--seed=7" };
    T(nf_parse_args(N(nodepth), nodepth, &c) == -EINVAL); /* depth is still required (recorded, ignored) */
    char *fixed[] = { "serve", "--backend=fixed", "--device=/dev/mock", "--host=127.0.0.1", "--port=9", "--offset=4096",
                      "--length=65536", "--chunk=4096", "--depth=1", "--seed=7", "--ring=matched" };
    T(nf_parse_args(N(fixed), fixed, &c) == 0 && c.backend == NF_BACKEND_FIXED && c.ring == NF_RING_MATCHED);
    return 0;
}

int main(void)
{
    if (bb_test_guard_install(0) != 0)
        return 77;
    T(test_send() == 0);
    T(test_cold() == 0);
    T(test_json() == 0);
    T(test_offset_alignment() == 0);
    T(test_readahead_and_diag() == 0);
    T(test_parser() == 0);
    printf("native_sendfile_test: PASS checks=%u\n", checks);
    return 0;
}
