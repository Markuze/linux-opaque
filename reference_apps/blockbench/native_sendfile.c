#define _GNU_SOURCE
#include "native_sendfile.h"
#include "bb_timing.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/mman.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

void nfs_failure_note(struct nfs_failure *f, const char *op, int64_t chunk, int64_t offset, int res)
{
    if (!f || f->set)
        return;
    *f = (struct nfs_failure){ op, chunk, offset, res, true };
}

int nfs_failure_line(char *buf, size_t size, const struct nfs_failure *f)
{
    if (!buf || !size || !f)
        return -EINVAL;
    int n;
    if (!f->set) {
        n = snprintf(buf, size, "blockbench: first failed operation: none recorded (no operation result)\n");
    } else {
        char chunk[24] = "none", offset[24] = "none";
        if (f->chunk >= 0)
            snprintf(chunk, sizeof(chunk), "%lld", (long long)f->chunk);
        if (f->offset >= 0)
            snprintf(offset, sizeof(offset), "%lld", (long long)f->offset);
        n = snprintf(buf, size, "blockbench: first failed operation: op=%s chunk=%s offset=%s res=%d (%s)\n",
                     f->op, chunk, offset, f->res, strerror(f->res < 0 ? -f->res : f->res));
    }
    if (n < 0 || (size_t)n >= size)
        return -ENOSPC;
    return n;
}

int nfs_check_offset(uint64_t off, long page, struct nfs_failure *f)
{
    if (page > 0 && off % (uint64_t)page == 0 && off <= (uint64_t)INT64_MAX)
        return 0;
    nfs_failure_note(f, "VALIDATE", -1, off <= (uint64_t)INT64_MAX ? (int64_t)off : -1, -EINVAL);
    return -EINVAL;
}

int nfs_read_ahead_kb(long sectors, uint64_t *kb)
{
    if (!kb || sectors < 0)
        return -EINVAL;
    *kb = (uint64_t)sectors * 512 / 1024;
    return 0;
}

static int measure(const struct nfs_ops *ops, void *ctx, int fd, uint64_t off, uint64_t len,
                   uint64_t *pages, struct nfs_failure *f)
{
    int rc = ops->cachestat(ctx, fd, off, len, pages);
    if (rc) {
        rc = rc < 0 ? rc : -EIO;
        nfs_failure_note(f, "CACHESTAT", -1, (int64_t)off, rc);
    }
    return rc;
}

static int drop(const struct nfs_ops *ops, void *ctx, int fd, uint64_t off, uint64_t len,
                struct nfs_failure *f)
{
    int rc = ops->drop(ctx, fd, off, len);
    if (rc) {
        rc = rc < 0 ? rc : -EIO;
        nfs_failure_note(f, "FADVISE", -1, (int64_t)off, rc);
    }
    return rc;
}

int nfs_cold(const struct nfs_ops *ops, void *ctx, int fd, uint64_t off, uint64_t len,
             struct nfs_result *r, struct nfs_failure *f)
{
    if (!ops || !r)
        return -EINVAL;
    uint64_t pages = 0;
    int rc = measure(ops, ctx, fd, off, len, &pages, f);
    if (rc)
        return rc;
    r->cached_before_drop = pages;
    for (unsigned attempt = 0;; ++attempt) {
        if (attempt)
            ops->sleep_ms(ctx, NFS_COLD_SLEEP_MS);
        if ((rc = drop(ops, ctx, fd, off, len, f)) || (rc = measure(ops, ctx, fd, off, len, &pages, f)))
            return rc;
        r->cached_at_s0 = pages;
        r->cold_retries = attempt;
        if (!pages)
            return 0;
        if (attempt == NFS_COLD_RETRIES) {
            nfs_failure_note(f, "COLD_CHECK", -1, (int64_t)off, -EBUSY);
            return -EBUSY;
        }
    }
}

int nfs_send_all(const struct nfs_ops *ops, void *ctx, int sock, int fd, uint64_t off, uint64_t len,
                 uint32_t chunk, struct nfs_result *r, struct nfs_failure *f)
{
    if (!ops || !r || !chunk || off > (uint64_t)INT64_MAX || len > (uint64_t)INT64_MAX - off)
        return -EINVAL;
    for (uint64_t done = 0, index = 0; done < len; ++index) {
        uint64_t rem = len - done < chunk ? len - done : chunk;
        ++r->logical_chunks;
        while (rem) {
            off_t pos = (off_t)(off + done), before = pos;
            ssize_t n = ops->sendfile(ctx, sock, fd, &pos, (size_t)rem);
            if (n == -EINTR)
                continue; /* nothing was sent; the same call again */
            if (n < 0) {
                nfs_failure_note(f, "SENDFILE", (int64_t)index, (int64_t)before, (int)n);
                return (int)n;
            }
            ++r->sendfile_calls;
            /* 0, more than asked, or an offset that did not advance by n: -EIO. */
            if (n == 0 || (uint64_t)n > rem || pos != before + (off_t)n) {
                nfs_failure_note(f, "SENDFILE", (int64_t)index, (int64_t)before, -EIO);
                return -EIO;
            }
            rem -= (uint64_t)n;
            done += (uint64_t)n;
            r->bytes += (uint64_t)n;
            if (rem)
                ++r->short_sends;
        }
    }
    return 0;
}

int nfs_final_drop(const struct nfs_ops *ops, void *ctx, int fd, uint64_t off, uint64_t len,
                   struct nfs_result *r, struct nfs_failure *f)
{
    if (!ops || !r)
        return -EINVAL;
    int rc = measure(ops, ctx, fd, off, len, &r->cached_at_end, f);
    if (!rc)
        rc = drop(ops, ctx, fd, off, len, f);
    if (!rc)
        rc = measure(ops, ctx, fd, off, len, &r->cached_after_final_drop, f);
    return rc;
}

int nfs_result_json(char *buf, size_t size, const struct nfs_result *r)
{
    if (!buf || !r || r->cached_at_s0 || r->sendfile_calls != r->logical_chunks + r->short_sends)
        return -EINVAL;
    int n = snprintf(buf, size,
        "{\"mode\":\"sendfile-read\",\"status\":\"FUNCTIONAL_ONLY_VERIFIED\",\"bytes\":%llu,\"logical_chunks\":%llu,"
        "\"sendfile_calls\":%llu,\"short_sends\":%llu,\"errors\":0,\"drained\":true,\"effective_depth\":1,"
        "\"residency_method\":\"cachestat\",\"cached_pages_before_drop\":%llu,\"cached_pages_at_s0\":0,"
        "\"cached_pages_at_end\":%llu,\"cached_pages_after_final_drop\":%llu,\"read_ahead_kb\":%llu}\n",
        (unsigned long long)r->bytes, (unsigned long long)r->logical_chunks,
        (unsigned long long)r->sendfile_calls, (unsigned long long)r->short_sends,
        (unsigned long long)r->cached_before_drop, (unsigned long long)r->cached_at_end,
        (unsigned long long)r->cached_after_final_drop, (unsigned long long)r->read_ahead_kb);
    if (n < 0 || (size_t)n >= size)
        return -ENOSPC;
    return n;
}

/* ---- native ops ---- */
static ssize_t native_sendfile(void *ctx, int out_fd, int in_fd, off_t *offset, size_t count)
{
    (void)ctx;
    ssize_t n = sendfile(out_fd, in_fd, offset, count);
    return n < 0 ? -errno : n;
}

static int native_cachestat(void *ctx, int fd, uint64_t off, uint64_t len, uint64_t *pages)
{
    (void)ctx;
    struct cachestat_range range = { off, len };
    struct cachestat cs;
    memset(&cs, 0, sizeof(cs));
    if (syscall(__NR_cachestat, fd, &range, &cs, 0) < 0)
        return -errno; /* ENOSYS included: no fallback */
    *pages = cs.nr_cache;
    return 0;
}

static int native_drop(void *ctx, int fd, uint64_t off, uint64_t len)
{
    (void)ctx;
    int rc = posix_fadvise(fd, (off_t)off, (off_t)len, POSIX_FADV_DONTNEED);
    return rc ? -rc : 0;
}

static void native_sleep_ms(void *ctx, unsigned ms)
{
    (void)ctx;
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
    }
}

const struct nfs_ops nfs_native_ops = { native_sendfile, native_cachestat, native_drop, native_sleep_ms };

/* ---- serve ---- */
static struct nfs_failure failure;

static int fail_note(const char *op, int rc)
{
    nfs_failure_note(&failure, op, -1, -1, rc);
    return rc;
}

static int serve_sendfile(const char *device, const struct nf_link *link,
                          uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
                          uint64_t seed, const struct nf_opts *opts)
{
    bool timed = opts && opts->mode == NF_MODE_TIMED;
    uint64_t setup_start = timed ? bb_now_ns() : 0;
    /* Buffered: splice reads the page cache and passes its pages by reference. */
    int fd = open(device, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail_note("OPEN", -errno);
    int rc = 0, sock = -1;
    struct stat st;
    uint64_t capacity = 0;
    int sector = 0;
    long ra_sectors = -1;
    struct nfs_result r;
    memset(&r, 0, sizeof(r));
    if (fstat(fd, &st) < 0) {
        rc = fail_note("FSTAT", -errno);
        goto out;
    }
    if (!S_ISBLK(st.st_mode)) {
        rc = fail_note("FSTAT", -EINVAL);
        goto out;
    }
    if (ioctl(fd, BLKGETSIZE64, &capacity) < 0 || ioctl(fd, BLKSSZGET, &sector) < 0 ||
        ioctl(fd, BLKRAGET, &ra_sectors) < 0) {
        rc = fail_note("IOCTL", -errno);
        goto out;
    }
    if ((rc = nfs_read_ahead_kb(ra_sectors, &r.read_ahead_kb))) {
        fail_note("IOCTL", rc);
        goto out;
    }
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || sector <= 0) {
        rc = fail_note("VALIDATE", -EINVAL);
        goto out;
    }
    uint32_t align = (uint32_t)(sector > (int)sizeof(void *) ? sector : (int)sizeof(void *));
    rc = nf_validate(off, len, capacity, align, depth, chunk);
    if (rc || chunk % (uint32_t)page) {
        rc = fail_note("VALIDATE", rc ? rc : -EINVAL);
        goto out;
    }
    if ((rc = nfs_check_offset(off, page, &failure)))
        goto out;

    sock = nf_server_link(link);
    if (sock < 0) {
        rc = fail_note("LINK", sock);
        goto out;
    }
    rc = timed ? nf_client_handshake_as(nf_socket_reader, nf_socket_writer, &sock,
                                        NF_STATUS_TIMED_REQUEST, off, len, seed)
               : nf_client_handshake(nf_socket_reader, nf_socket_writer, &sock, off, len, seed);
    if (rc) {
        fail_note("HANDSHAKE", rc);
        goto out;
    }
    /* Cold range at S0, outside the timed window. */
    if ((rc = nfs_cold(&nfs_native_ops, NULL, fd, off, len, &r, &failure)))
        goto out;

    static struct bb_snap s0, s1, s2;
    long threads = -1;
    if (timed && (rc = bb_snap_take(&s0, st.st_rdev, true))) {
        fail_note("SNAPSHOT", rc);
        goto out;
    }
    if ((rc = nfs_send_all(&nfs_native_ops, NULL, sock, fd, off, len, chunk, &r, &failure)))
        goto out;
    /* S1: every byte is queued in the socket (not released by TCP). */
    if (timed) {
        if ((rc = bb_snap_take(&s1, st.st_rdev, false))) {
            fail_note("SNAPSHOT", rc);
            goto out;
        }
        threads = bb_threads();
    }
    if (shutdown(sock, SHUT_WR) < 0) {
        rc = fail_note("SHUTDOWN", -errno);
        goto out;
    }
    rc = timed ? nf_client_result_as(nf_socket_reader, &sock, NF_STATUS_COUNT_ONLY, off, len, seed)
               : nf_client_result(nf_socket_reader, &sock, off, len, seed);
    if (rc) {
        fail_note("RESULT", rc);
        goto out;
    }
    if (timed && (rc = bb_snap_take(&s2, st.st_rdev, false))) {
        fail_note("SNAPSHOT", rc);
        goto out;
    }
    if ((rc = nfs_final_drop(&nfs_native_ops, NULL, fd, off, len, &r, &failure)))
        goto out;

    int close_error = 0;
    if (close(sock) < 0)
        close_error = -errno;
    sock = -1;
    if (close(fd) < 0 && !close_error)
        close_error = -errno;
    fd = -1;
    if (close_error)
        return fail_note("CLOSE", close_error);
    uint64_t teardown_end = timed ? bb_now_ns() : 0;
    static char line[65536];
    int n = nfs_result_json(line, sizeof(line), &r);
    if (n < 0)
        return fail_note("RESULT_JSON", n);
    if (timed) {
        char kernel[128] = "";
        (void)bb_kernel(kernel, sizeof(kernel));
        struct bb_timed t = {
            .mode_status = "TIMED_COUNT_ONLY", .backend = "sendfile", .direction = "read",
            .ring = "none", .kernel = kernel, .ring_flags = 0, .iowq = false,
            .offset = off, .length = len, .chunk = chunk, .depth = depth, .seed = seed,
            .setup_start_ns = setup_start, .teardown_end_ns = teardown_end,
            .s0 = &s0, .s1 = &s1, .s2 = &s2, .threads_at_s1 = threads,
            .max_reads = -1, .max_writes = -1, .max_notifs = -1,
        };
        n = bb_timed_line(line, sizeof(line), "TIMED_COUNT_ONLY", &t);
        if (n < 0)
            return fail_note("RESULT_JSON", n);
    }
    if (fputs(line, stdout) == EOF || fflush(stdout) == EOF)
        return fail_note("STDOUT", -EIO);
    return 0;

out:
    if (sock >= 0)
        close(sock);
    if (fd >= 0)
        close(fd);
    return rc;
}

int nfs_serve(const char *device, const struct nf_link *link,
              uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
              uint64_t seed, const struct nf_opts *opts)
{
    memset(&failure, 0, sizeof(failure));
    int rc = serve_sendfile(device, link, off, len, chunk, depth, seed, opts);
    if (rc) {
        char diag[256];
        int n = nfs_failure_line(diag, sizeof(diag), &failure);
        if (n > 0 && write(STDERR_FILENO, diag, (size_t)n) < 0) {
            /* best effort; main prints "blockbench: <strerror>" next */
        }
    }
    return rc;
}
