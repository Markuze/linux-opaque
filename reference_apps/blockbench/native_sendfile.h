#ifndef BLOCKBENCH_NATIVE_SENDFILE_H
#define BLOCKBENCH_NATIVE_SENDFILE_H
/* sendfile(2) READ baseline (backend C): a buffered device fd, one sendfile
 * per chunk, the fixed READ's handshake and result frames, no data framing.
 * The device range must be cold at S0: residency is measured with cachestat(2)
 * only (any cachestat error fails the run), the range is dropped with
 * posix_fadvise(DONTNEED) and re-checked, and the run fails closed unless
 * cachestat reports 0 cached pages. Depth is accepted and ignored (effective
 * depth 1). The pure parts take an ops table so the mocks can drive them. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "native_fixed.h"

#define NFS_COLD_RETRIES 5u   /* re-checks after the first drop */
#define NFS_COLD_SLEEP_MS 20u

struct nfs_ops {
    /* sendfile(2) from in_fd at *offset (advanced by the kernel): bytes, or -errno. */
    ssize_t (*sendfile)(void *ctx, int out_fd, int in_fd, off_t *offset, size_t count);
    /* cachestat(2) nr_cache for [off, off + len): 0 or -errno. */
    int (*cachestat)(void *ctx, int fd, uint64_t off, uint64_t len, uint64_t *pages);
    /* posix_fadvise(POSIX_FADV_DONTNEED) on [off, off + len): 0 or -errno. */
    int (*drop)(void *ctx, int fd, uint64_t off, uint64_t len);
    void (*sleep_ms)(void *ctx, unsigned ms);
};
extern const struct nfs_ops nfs_native_ops;

/* The first failed operation, printed before "blockbench: <strerror>" in the
 * opaque backends' format. chunk and offset < 0 print "none". */
struct nfs_failure { const char *op; int64_t chunk, offset; int res; bool set; };
void nfs_failure_note(struct nfs_failure *, const char *op, int64_t chunk, int64_t offset, int res);
int nfs_failure_line(char *buffer, size_t size, const struct nfs_failure *);

struct nfs_result {
    uint64_t bytes, logical_chunks, sendfile_calls, short_sends;
    uint64_t cached_before_drop, cached_at_s0, cached_at_end, cached_after_final_drop;
    uint64_t read_ahead_kb;
    unsigned cold_retries;
};

/* C's offset must be page-aligned: DONTNEED skips a partial first page while
 * cachestat counts it. -EINVAL (op VALIDATE) otherwise; checked before any cachestat. */
int nfs_check_offset(uint64_t off, long page, struct nfs_failure *);
/* BLKRAGET reports 512-byte sectors. */
int nfs_read_ahead_kb(long sectors, uint64_t *kb);
/* Before S0: measure, drop, re-check (up to NFS_COLD_RETRIES more drops, each
 * after a NFS_COLD_SLEEP_MS sleep). -EBUSY (op COLD_CHECK) if still cached. */
int nfs_cold(const struct nfs_ops *, void *, int fd, uint64_t off, uint64_t len,
             struct nfs_result *, struct nfs_failure *);
/* One sendfile per chunk; a short return resubmits the rest of that chunk
 * (short_sends), EINTR retries, 0 or an over-count is -EIO. On success
 * sendfile_calls == logical_chunks + short_sends. */
int nfs_send_all(const struct nfs_ops *, void *, int sock, int fd, uint64_t off, uint64_t len,
                 uint32_t chunk, struct nfs_result *, struct nfs_failure *);
/* After S2: measure, drop, measure again (recorded only). */
int nfs_final_drop(const struct nfs_ops *, void *, int fd, uint64_t off, uint64_t len,
                   struct nfs_result *, struct nfs_failure *);
/* The functional success line; -EINVAL unless the run's invariants hold. */
int nfs_result_json(char *buffer, size_t size, const struct nfs_result *);

int nfs_serve(const char *device, const struct nf_link *link,
              uint64_t offset, uint64_t length, uint32_t chunk,
              uint32_t depth, uint64_t seed, const struct nf_opts *opts);
#endif
