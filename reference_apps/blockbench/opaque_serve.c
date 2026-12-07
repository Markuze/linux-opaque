#define _GNU_SOURCE
#include "opaque_read.h"
#include "opaque_serve.h"
#include "native_fixed.h"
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

/* CQE32 copy of the baseline ring helpers; the baseline's stay untouched. */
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

/* As ring_next, but give up after timeout_ns (GETEVENTS with a timeout, no
 * busy wait): 0 a CQE, 1 the timeout expired with no CQE, < 0 an error. */
static int ring_next_timeout(struct oring *r, struct nfo_cqe *out, uint64_t timeout_ns)
{
    uint64_t deadline = bb_now_ns() + timeout_ns;
    for (;;) {
        unsigned head = __atomic_load_n(r->cq_head, __ATOMIC_RELAXED);
        unsigned tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
        if (head != tail) {
            nfo_cqe_from_raw(r->cqes + (size_t)(head & *r->cq_mask) * NFO_CQE_SIZE, out);
            __atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
            return 0;
        }
        uint64_t now = bb_now_ns();
        if (now >= deadline)
            return 1;
        uint64_t left = deadline - now;
        struct __kernel_timespec ts = { .tv_sec = (long long)(left / 1000000000),
                                        .tv_nsec = (long long)(left % 1000000000) };
        struct io_uring_getevents_arg arg = { .sigmask = 0, .sigmask_sz = 0, /* no mask */
                                              .ts = (uint64_t)(uintptr_t)&ts };
        int rc = syscall(__NR_io_uring_enter, r->fd, 0, 1,
                         IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
        if (rc < 0 && errno != EINTR && errno != ETIME)
            return -errno;
    }
}

static void print_failure(const struct nfo_failure *f)
{
    char line[256];
    int n = nfo_failure_line(line, sizeof(line), f);
    if (n > 0 && write(STDERR_FILENO, line, (size_t)n) < 0) {
        /* best effort */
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
        IORING_OP_OPAQUE_OBJ, IORING_OP_OPAQUE_OBJ_SEND, IORING_OP_OPAQUE_BLOCK_READ,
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

/* UNBIND, then poll QUERY until SHUTDOWN|DRAINED with inflight 0. The claim
 * drops only in task-context cleanup, so run task work between polls. */
static int endpoint_drain(struct oring *r, int endpoint,
                          struct io_uring_opaque_block_control *query)
{
    struct io_uring_opaque_block_control ctl;
    nfo_ctl_unbind(&ctl, endpoint);
    int rc = ring_register(r, IORING_REGISTER_OPAQUE_BLOCK, &ctl, 1);
    if (rc)
        return rc < 0 ? rc : -EPROTO;
    for (unsigned i = 0; i < NFO_DRAIN_POLLS; ++i) {
        nfo_ctl_query(query, endpoint);
        rc = ring_register(r, IORING_REGISTER_OPAQUE_BLOCK, query, 1);
        if (rc)
            return rc < 0 ? rc : -EPROTO;
        rc = nfo_query_drain_state(query, endpoint);
        if (rc)
            return rc < 0 ? rc : 0;
        rc = ring_task_work(r);
        if (rc)
            return rc;
    }
    return -ETIMEDOUT;
}

/* As in the baseline: never free, unregister or unmap a possibly live owner. */
static _Noreturn void undrained_exit(const struct nfo_adapter *a, int error)
{
    print_failure(&a->failure);
    char msg[256];
    int n = snprintf(msg, sizeof(msg),
        "blockbench: undrained io_uring ownership; first_error=%d drain_error=%d unknown_error=%d violation=%d terminal_error=%d live_handles=%u outstanding_frees=%u; no result emitted\n",
        a->engine.first_error, a->engine.drain_error, a->unknown_error,
        a->violation, error, a->live_handles, a->frees_out);
    if (n > 0 && write(STDERR_FILENO, msg, (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg)) < 0) {
        /* best effort; exit status 125 is authoritative */
    }
    _exit(125);
}

/* The run's adapter; file scope so every failure exit can report it. */
static struct nfo_adapter a;

static int serve_read(const char *device, const struct nf_link *link,
                      uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
                      uint64_t seed, const struct nf_opts *opts)
{
    /* Timed mode: bind before the handshake, then time S0..S2. */
    bool timed = opts && opts->mode == NF_MODE_TIMED;
    uint64_t setup_start = timed ? bb_now_ns() : 0;
    int auth = open(device, O_RDONLY | O_CLOEXEC);
    if (auth < 0)
        return -errno;
    struct stat st;
    uint64_t capacity = 0;
    int sector = 0;
    if (fstat(auth, &st) < 0) {
        int rc = -errno;
        close(auth);
        return rc;
    }
    if (!S_ISBLK(st.st_mode)) {
        close(auth);
        return -EINVAL;
    }
    if (ioctl(auth, BLKGETSIZE64, &capacity) < 0 || ioctl(auth, BLKSSZGET, &sector) < 0) {
        int rc = -errno;
        close(auth);
        return rc;
    }
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || sector <= 0) {
        close(auth);
        return -EINVAL;
    }
    uint32_t align = (uint32_t)(sector > (int)sizeof(void *) ? sector : (int)sizeof(void *));
    int rc = nf_validate(off, len, capacity, align, depth, chunk);
    if (rc || chunk % (uint32_t)page) {
        close(auth);
        return rc ? rc : -EINVAL;
    }
    int sock = -1;
    if (!timed) {
        sock = nf_server_link(link);
        if (sock < 0) {
            close(auth);
            return sock;
        }
        rc = nf_client_handshake(nf_socket_reader, nf_socket_writer, &sock, off, len, seed);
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
        nfo_ctl_bind(&ctl, auth, off, len, chunk, depth);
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
        rc = nfo_query_bound_check(&ctl, endpoint, off, len, capacity,
                                   (uint32_t)sector, chunk, depth);
    if (!rc && timed) {
        sock = nf_server_link(link);
        if (sock < 0)
            rc = sock;
        else
            rc = nf_client_handshake_as(nf_socket_reader, nf_socket_writer, &sock,
                                        NF_STATUS_TIMED_REQUEST, off, len, seed);
    }
    if (!rc)
        rc = nfo_init(&a, off, len, chunk, depth, endpoint, sock, reg.store_id);
    static struct bb_snap s0, s1, s2;
    long threads = -1;
    int snap_rc = 0;
    if (!rc && timed)
        rc = bb_snap_take(&s0, st.st_rdev, true);
    if (rc)
        goto bound;

    for (;;) {
        struct io_uring_sqe sqe;
        int sr;
        while ((sr = nfo_next_sqe(&a, &sqe)) > 0) {
            sr = ring_submit_one(&ring, &sqe);
            if (sr) {
                nf_engine_drain_fail(&a.engine, sr);
                undrained_exit(&a, sr);
            }
        }
        if (sr < 0)
            nf_engine_fail(&a.engine, sr);
        if (a.ownership_unknown)
            undrained_exit(&a, a.unknown_error);
        if (nfo_idle(&a)) {
            if (timed) {
                snap_rc = bb_snap_take(&s1, st.st_rdev, false);
                threads = bb_threads();
            }
            break;
        }
        /* No READ progress for 10 s with a retry pending: ordinary failure. */
        if (nfo_tick(&a, bb_now_ns()))
            continue;
        struct nfo_cqe cqe;
        if (nfo_backoff_needed(&a)) {
            /* Only -ENOBUFS retries are waiting: back off without busy waiting. */
            uint64_t t0 = bb_now_ns();
            sr = ring_next_timeout(&ring, &cqe, a.backoff_ns);
            if (sr == 1) {
                nfo_backoff_done(&a, bb_now_ns() - t0);
                continue;
            }
        } else {
            sr = ring_next(&ring, &cqe);
        }
        if (sr) {
            nf_engine_drain_fail(&a.engine, sr);
            undrained_exit(&a, sr);
        }
        (void)nfo_on_cqe(&a, &cqe);
        if (a.ownership_unknown)
            undrained_exit(&a, a.unknown_error);
    }
    if (!nfo_drained(&a))
        undrained_exit(&a, a.violation ? a.violation : -EUCLEAN);
    rc = a.engine.first_error;
    if (!rc && !nfo_complete(&a))
        rc = -EIO;
    if (!rc && shutdown(sock, SHUT_WR) < 0)
        rc = -errno;
    if (!rc && snap_rc)
        rc = snap_rc;
    if (!rc && timed)
        rc = nf_client_result_as(nf_socket_reader, &sock, NF_STATUS_COUNT_ONLY, off, len, seed);
    else if (!rc)
        rc = nf_client_result(nf_socket_reader, &sock, off, len, seed);
    if (!rc && timed)
        rc = bb_snap_take(&s2, st.st_rdev, false);

bound:;
    /* Every exit after BIND proves the endpoint drained, error or not. */
    struct io_uring_opaque_block_control query;
    int drc = endpoint_drain(&ring, endpoint, &query);
    if (drc)
        undrained_exit(&a, drc);
    if (ring_pending(&ring))
        undrained_exit(&a, -EPROTO);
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
    int n = nfo_result_json(line, timed ? sizeof(line) : 512, &a, &query);
    if (n < 0)
        return n;
    if (timed) {
        char kernel[128] = "";
        (void)bb_kernel(kernel, sizeof(kernel));
        struct bb_timed t = {
            .mode_status = "TIMED_COUNT_ONLY", .backend = "opaque", .direction = "read",
            .ring = "matched", .kernel = kernel, .ring_flags = ring_flags, .iowq = true,
            .iowq_bounded = NFO_IOWQ_BOUNDED, .iowq_unbounded = NFO_IOWQ_UNBOUNDED,
            .offset = off, .length = len, .chunk = chunk, .depth = depth, .seed = seed,
            .setup_start_ns = setup_start, .teardown_end_ns = teardown_end,
            .s0 = &s0, .s1 = &s1, .s2 = &s2, .threads_at_s1 = threads,
            .max_reads = a.engine.max_outstanding_reads, .max_writes = -1, .max_notifs = -1,
        };
        n = bb_timed_line(line, sizeof(line), "TIMED_COUNT_ONLY", &t);
        if (n < 0)
            return n;
    }
    if (fputs(line, stdout) == EOF || fflush(stdout) == EOF)
        return -EIO;
    return 0;
}

int nfo_serve(const char *device, const struct nf_link *link,
              uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
              uint64_t seed, const struct nf_opts *opts)
{
    memset(&a, 0, sizeof(a));
    int rc = serve_read(device, link, off, len, chunk, depth, seed, opts);
    if (rc)
        print_failure(&a.failure); /* before main's "blockbench: <strerror>" line */
    return rc;
}
