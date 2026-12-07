#define _GNU_SOURCE
#include "opaque_write.h"
#include "opaque_wserve.h"
#include "native_fixed.h"
#include "native_write.h"
#include "bb_timing.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Verbatim copy of opaque_serve.c's CQE32 ring helpers (struct oring through
 * ring_register); the READ backend's file stays untouched. */
struct oring {
    int fd;
    struct io_uring_params params;
    void *sq, *cq;
    size_t sq_len, cq_len, sqe_len;
    struct io_uring_sqe *sqes;
    unsigned char *cqes;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_array;
    unsigned *cq_head, *cq_tail, *cq_mask;
};

static int ring_close(struct oring *r)
{
    int rc = 0;
    if (r->sqes && r->sqes != MAP_FAILED && munmap(r->sqes, r->sqe_len) < 0)
        rc = -errno;
    if (r->cq && r->cq != r->sq && r->cq != MAP_FAILED && munmap(r->cq, r->cq_len) < 0 && !rc)
        rc = -errno;
    if (r->sq && r->sq != MAP_FAILED && munmap(r->sq, r->sq_len) < 0 && !rc)
        rc = -errno;
    if (r->fd >= 0 && close(r->fd) < 0 && !rc)
        rc = -errno;
    r->fd = -1;
    return rc;
}

static int ring_open(struct oring *r, uint32_t depth)
{
    memset(r, 0, sizeof(*r));
    r->fd = -1;
    unsigned entries;
    int rc = nfo_ring_setup_config(depth, &r->params, &entries);
    if (rc)
        return rc;
    r->fd = syscall(__NR_io_uring_setup, entries, &r->params);
    if (r->fd < 0)
        return -errno;
    rc = nfo_ring_capacity_valid(depth, r->params.flags, r->params.sq_entries,
                                 r->params.cq_entries);
    if (rc)
        return rc;
    r->sq_len = r->params.sq_off.array + r->params.sq_entries * sizeof(unsigned);
    r->cq_len = r->params.cq_off.cqes + (size_t)r->params.cq_entries * NFO_CQE_SIZE;
    r->sqe_len = r->params.sq_entries * sizeof(struct io_uring_sqe);
    if (r->params.features & IORING_FEAT_SINGLE_MMAP) {
        if (r->cq_len > r->sq_len)
            r->sq_len = r->cq_len;
        r->cq_len = r->sq_len;
        r->sq = mmap(NULL, r->sq_len, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
        r->cq = r->sq;
    } else {
        r->sq = mmap(NULL, r->sq_len, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
        r->cq = mmap(NULL, r->cq_len, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_CQ_RING);
    }
    r->sqes = mmap(NULL, r->sqe_len, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQES);
    if (r->sq == MAP_FAILED || r->cq == MAP_FAILED || r->sqes == MAP_FAILED)
        return -errno;
#define SQ_PTR(field) ((unsigned *)((char *)r->sq + r->params.sq_off.field))
#define CQ_PTR(field) ((unsigned *)((char *)r->cq + r->params.cq_off.field))
    r->sq_head = SQ_PTR(head);
    r->sq_tail = SQ_PTR(tail);
    r->sq_mask = SQ_PTR(ring_mask);
    r->sq_array = SQ_PTR(array);
    r->cq_head = CQ_PTR(head);
    r->cq_tail = CQ_PTR(tail);
    r->cq_mask = CQ_PTR(ring_mask);
    r->cqes = (unsigned char *)r->cq + r->params.cq_off.cqes;
#undef SQ_PTR
#undef CQ_PTR
    return 0;
}

/* A negative return means submission is ambiguous; ownership is unknown. */
static int ring_submit_one(struct oring *r, const struct io_uring_sqe *sqe)
{
    unsigned head = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
    unsigned tail = __atomic_load_n(r->sq_tail, __ATOMIC_RELAXED);
    if (tail - head >= r->params.sq_entries)
        return -EAGAIN;
    unsigned index = tail & *r->sq_mask;
    r->sqes[index] = *sqe;
    r->sq_array[index] = index;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
    unsigned zero_progress = 0;
    for (;;) {
        int rc = syscall(__NR_io_uring_enter, r->fd, 1, 0, 0, NULL, 0);
        if (rc > 0)
            return rc == 1 ? 0 : -EPROTO;
        if (rc == 0) {
            if (++zero_progress == 8)
                return -EAGAIN;
            continue;
        }
        if (errno == EINTR) {
            unsigned now = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
            if (now != head)
                return 0;
            continue;
        }
        return -errno;
    }
}

static bool ring_pending(struct oring *r)
{
    return __atomic_load_n(r->cq_head, __ATOMIC_RELAXED) !=
           __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
}

/* GETEVENTS also runs DEFER_TASKRUN work and flushes any CQ overflow. */
static int ring_next(struct oring *r, struct nfo_cqe *out)
{
    for (;;) {
        unsigned head = __atomic_load_n(r->cq_head, __ATOMIC_RELAXED);
        unsigned tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
        if (head != tail) {
            nfo_cqe_from_raw(r->cqes + (size_t)(head & *r->cq_mask) * NFO_CQE_SIZE, out);
            __atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
            return 0;
        }
        int rc = syscall(__NR_io_uring_enter, r->fd, 0, 1,
                         IORING_ENTER_GETEVENTS, NULL, 0);
        if (rc < 0 && errno != EINTR)
            return -errno;
    }
}

static int ring_task_work(struct oring *r)
{
    int rc = syscall(__NR_io_uring_enter, r->fd, 0, 0, IORING_ENTER_GETEVENTS, NULL, 0);
    return rc < 0 && errno != EINTR ? -errno : 0;
}

static int ring_register(struct oring *r, unsigned opcode, void *arg, unsigned nr)
{
    long rc = syscall(__NR_io_uring_register, r->fd, opcode, arg, nr);
    return rc < 0 ? -errno : (int)rc;
}

static int probe_ops(struct oring *r)
{
    static const unsigned ops[] = {
        IORING_OP_OPAQUE_OBJ, IORING_OP_OPAQUE_COLLECT, IORING_OP_OPAQUE_BLOCK_WRITE,
    };
    struct io_uring_probe *p = calloc(1, sizeof(*p) + 256 * sizeof(p->ops[0]));
    if (!p)
        return -ENOMEM;
    int rc = ring_register(r, IORING_REGISTER_PROBE, p, 256);
    for (unsigned i = 0; rc >= 0 && i < sizeof(ops) / sizeof(ops[0]); ++i)
        if (ops[i] > p->last_op || ops[i] >= p->ops_len ||
            !(p->ops[ops[i]].flags & IO_URING_OP_SUPPORTED))
            rc = -EOPNOTSUPP;
    free(p);
    return rc < 0 ? rc : 0;
}

static int wring_submit(void *context, const struct io_uring_sqe *sqe)
{
    return ring_submit_one(context, sqe);
}

static int wring_wait(void *context, struct nfo_cqe *cqe)
{
    return ring_next(context, cqe);
}

static int wring_control(void *context, struct io_uring_opaque_block_control *ctl)
{
    return ring_register(context, IORING_REGISTER_OPAQUE_BLOCK, ctl, 1);
}

static int wring_task_work(void *context)
{
    return ring_task_work(context);
}

/* As in the baseline: never free, unregister or unmap a possibly live owner. */
static void print_failure(const struct nfo_failure *f)
{
    char line[256];
    int n = nfo_failure_line(line, sizeof(line), f);
    if (n > 0 && write(STDERR_FILENO, line, (size_t)n) < 0) {
        /* best effort */
    }
}

static _Noreturn void undrained_exit(const struct nwo_adapter *a, int error)
{
    print_failure(&a->failure);
    char msg[288];
    int n = snprintf(msg, sizeof(msg),
        "blockbench: undrained io_uring ownership; first_error=%d drain_error=%d unknown_error=%d violation=%d terminal_error=%d live_handles=%u in_flight=%u collect_live=%d closed=%d; no result emitted\n",
        a->first_error, a->drain_error, a->unknown_error, a->violation, error,
        a->live_handles, a->in_flight, a->collect_live ? 1 : 0, a->closed ? 1 : 0);
    if (n > 0 && write(STDERR_FILENO, msg, (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg)) < 0) {
        /* best effort; exit status 125 is authoritative */
    }
    _exit(125);
}

/* The run's adapter; file scope so every failure exit can report it. */
static struct nwo_adapter a;

static int serve_write(const char *device, const struct nf_link *link,
                       uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
                       uint64_t seed, const struct nf_opts *opts)
{
    /* Timed mode: bind before the handshake, then time S0..S1. */
    bool timed = opts && opts->mode == NF_MODE_TIMED;
    uint64_t setup_start = timed ? bb_now_ns() : 0;
    /* The RW claim needs a real nonexclusive O_RDWR authorization. */
    int auth = open(device, O_RDWR | O_CLOEXEC);
    if (auth < 0)
        return -errno;
    struct stat st;
    uint64_t capacity = 0;
    int sector = 0, rc = 0;
    if (fstat(auth, &st) < 0)
        rc = -errno;
    else if (!S_ISBLK(st.st_mode))
        rc = -EINVAL;
    else if (ioctl(auth, BLKGETSIZE64, &capacity) < 0 || ioctl(auth, BLKSSZGET, &sector) < 0)
        rc = -errno;
    if (!rc)
        rc = nw_geometry(capacity, sector, sysconf(_SC_PAGESIZE), off, len, chunk, depth);
    if (rc) {
        close(auth);
        return rc;
    }
    int sock = -1;
    if (!timed) {
        sock = nf_server_link(link);
        if (sock < 0) {
            close(auth);
            return sock;
        }
        rc = nw_client_handshake(nf_socket_reader, nf_socket_writer, &sock, off, len, seed);
        if (rc) {
            close(sock);
            close(auth);
            return rc;
        }
    }

    struct oring ring;
    int endpoint = -1;
    rc = ring_open(&ring, depth);
    if (!rc)
        rc = probe_ops(&ring);
    unsigned workers[2] = { NFO_IOWQ_BOUNDED, NFO_IOWQ_UNBOUNDED };
    if (!rc)
        rc = ring_register(&ring, IORING_REGISTER_IOWQ_MAX_WORKERS, workers, 2);
    struct io_uring_opaque_config cfg;
    struct io_uring_opaque_register reg;
    nfo_store_cfg(&cfg, chunk);
    nfo_store_reg(&reg, &cfg);
    if (!rc)
        rc = ring_register(&ring, IORING_REGISTER_OPAQUE_STORE, &reg, 1);
    struct io_uring_opaque_block_control ctl;
    if (!rc) {
        nwo_ctl_bind(&ctl, auth, off, len, chunk, depth);
        endpoint = ring_register(&ring, IORING_REGISTER_OPAQUE_BLOCK, &ctl, 1);
        if (endpoint < 0)
            rc = endpoint;
    }
    if (rc) {
        (void)ring_close(&ring);
        if (sock >= 0)
            close(sock);
        close(auth);
        return rc;
    }
    nfo_ctl_query(&ctl, endpoint);
    rc = ring_register(&ring, IORING_REGISTER_OPAQUE_BLOCK, &ctl, 1);
    if (!rc)
        rc = nwo_query_bound_check(&ctl, endpoint, off, len, capacity,
                                   (uint32_t)sector, chunk, depth);
    if (!rc && timed) {
        sock = nf_server_link(link);
        if (sock < 0)
            rc = sock;
        else
            rc = nw_client_handshake(nf_socket_reader, nf_socket_writer, &sock, off, len, seed);
    }
    if (!rc)
        rc = nwo_init(&a, off, len, chunk, depth, endpoint, sock, reg.store_id);
    static struct bb_snap s0, s1;
    long threads = -1;
    if (!rc && timed)
        rc = bb_snap_take(&s0, st.st_rdev, true);
    if (rc)
        goto bound;

    static const struct nwo_ops ops = { wring_submit, wring_wait };
    rc = nwo_run(&a, &ops, &ring);
    if (rc == NWO_UNDRAINED)
        undrained_exit(&a, a.unknown_error ? a.unknown_error : -EUCLEAN);
    if (timed) {
        int snap_rc = bb_snap_take(&s1, st.st_rdev, false);
        threads = bb_threads();
        if (!rc)
            rc = snap_rc;
    }
    /* The stream is closed: nothing may follow the extent on the socket. */
    if (!rc)
        rc = nw_expect_eof(nf_socket_reader, &sock);

bound:;
    /* Every exit after BIND proves the endpoint drained, error or not. */
    struct io_uring_opaque_block_control query;
    static const struct nwo_ctl_ops ctl_ops = { wring_control, wring_task_work };
    int drc = nwo_endpoint_drain(&ctl_ops, &ring, endpoint, &query);
    if (drc)
        undrained_exit(&a, drc);
    if (ring_pending(&ring))
        undrained_exit(&a, -EPROTO);
    int fr = nw_server_result(nf_socket_writer, &sock, rc ? 1 : 0, off, len, seed);
    if (!rc)
        rc = fr;
    int close_error = 0;
    if (close(endpoint) < 0)
        close_error = -errno;
    unsigned ring_flags = ring.params.flags;
    int ring_rc = ring_close(&ring);
    if (ring_rc && !close_error)
        close_error = ring_rc;
    if (sock >= 0 && close(sock) < 0 && !close_error)
        close_error = -errno;
    if (close(auth) < 0 && !close_error)
        close_error = -errno;
    if (rc || close_error)
        return rc ? rc : close_error;
    uint64_t teardown_end = timed ? bb_now_ns() : 0;
    static char line[65536];
    int n = nwo_result_json(line, timed ? sizeof(line) : 640, &a, &query);
    if (n < 0)
        return n;
    if (timed) {
        char kernel[128] = "";
        (void)bb_kernel(kernel, sizeof(kernel));
        struct bb_timed t = {
            .mode_status = "WRITE_COMPLETED_UNVERIFIED", .backend = "opaque", .direction = "write",
            .ring = "matched", .kernel = kernel, .ring_flags = ring_flags, .iowq = true,
            .iowq_bounded = NFO_IOWQ_BOUNDED, .iowq_unbounded = NFO_IOWQ_UNBOUNDED,
            .offset = off, .length = len, .chunk = chunk, .depth = depth, .seed = seed,
            .setup_start_ns = setup_start, .teardown_end_ns = teardown_end,
            .s0 = &s0, .s1 = &s1, .s2 = NULL, .threads_at_s1 = threads,
            .max_reads = -1, .max_writes = a.max_outstanding_writes, .max_notifs = -1,
        };
        n = bb_timed_line(line, sizeof(line), NULL, &t);
        if (n < 0)
            return n;
    }
    if (fputs(line, stdout) == EOF || fflush(stdout) == EOF)
        return -EIO;
    return 0;
}

int nwo_serve(const char *device, const struct nf_link *link,
              uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
              uint64_t seed, const struct nf_opts *opts)
{
    memset(&a, 0, sizeof(a));
    int rc = serve_write(device, link, off, len, chunk, depth, seed, opts);
    if (rc)
        print_failure(&a.failure); /* before main's "blockbench: <strerror>" line */
    return rc;
}
