#ifndef BLOCKBENCH_OPAQUE_READ_H
#define BLOCKBENCH_OPAQUE_READ_H
/* Candidate opaque READ backend: pure request builders, completion
 * classifiers and the engine adapter. No syscalls. Compile only with
 * -Iuapi-candidate so <linux/io_uring.h> is the vendored candidate ABI. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <linux/io_uring.h>
#include <linux/io_uring/opaque.h>
#include "native_engine.h"

#define NFO_STORE_HARD_LIMIT (UINT64_C(64) << 20)
#define NFO_STORE_MAX_OBJECTS 1024u
#define NFO_STORE_MAX_STREAMS 1u
#define NFO_STORE_MAX_EXTENTS 65536u
#define NFO_IOWQ_BOUNDED 2u
#define NFO_IOWQ_UNBOUNDED 4u
#define NFO_DRAIN_POLLS 1000u
#define NFO_CQE_SIZE 32u
/* FREE tags carry the top bit; engine tags start at 0x4e46... and cannot
 * reach it within the engine's 2^40-byte / 2^20-chunk bound. */
#define NFO_FREE_TAG_BASE (UINT64_C(1) << 63)

/* Ring setup: CQE32 for READ handles, CQSIZE so the CQ is never full, and
 * SINGLE_ISSUER|DEFER_TASKRUN because opaque store registration requires it. */
#define NFO_RING_FLAGS (IORING_SETUP_CQSIZE | IORING_SETUP_CQE32 | \
                        IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)

struct nfo_cqe { uint64_t user_data; int32_t res; uint32_t flags; uint64_t big[2]; };
void nfo_cqe_from_raw(const void *raw32, struct nfo_cqe *out);

unsigned nfo_ring_required(uint32_t depth);
unsigned nfo_ring_entries(uint32_t depth);
int nfo_ring_setup_config(uint32_t depth, struct io_uring_params *params,
                          unsigned *requested_entries);
int nfo_ring_capacity_valid(uint32_t depth, unsigned returned_flags,
                            unsigned returned_sq_entries,
                            unsigned returned_cq_entries);

void nfo_store_cfg(struct io_uring_opaque_config *cfg, uint32_t chunk);
void nfo_store_reg(struct io_uring_opaque_register *reg,
                   const struct io_uring_opaque_config *cfg);
void nfo_ctl_bind(struct io_uring_opaque_block_control *ctl, int auth,
                  uint64_t offset, uint64_t length, uint32_t chunk,
                  uint32_t depth);
void nfo_ctl_query(struct io_uring_opaque_block_control *ctl, int endpoint);
void nfo_ctl_unbind(struct io_uring_opaque_block_control *ctl, int endpoint);
int nfo_query_bound_check(const struct io_uring_opaque_block_control *ctl,
                          int endpoint, uint64_t offset, uint64_t length,
                          uint64_t capacity, uint32_t lbs, uint32_t chunk,
                          uint32_t depth);
int nfo_query_drain_state(const struct io_uring_opaque_block_control *ctl,
                          int endpoint);

void nfo_sqe_read(struct io_uring_sqe *sqe, int endpoint, uint64_t offset,
                  uint32_t length, uint32_t store, uint64_t tag);
void nfo_sqe_send_last(struct io_uring_sqe *sqe, int sock, uint64_t handle,
                       uint32_t length, uint32_t store, uint64_t tag);
void nfo_sqe_free(struct io_uring_sqe *sqe, uint64_t handle, uint32_t store,
                  uint64_t tag);

enum nfo_read_class {
    NFO_READ_OK = 0,      /* res == len, handle != 0, object flags 0 */
    NFO_READ_ERROR,       /* res < 0, both words 0: ordinary failure */
    NFO_READ_FREE_THEN_UNKNOWN, /* handle present but res/flags wrong */
    NFO_READ_UNKNOWN,     /* ownership cannot be determined */
};
enum nfo_read_class nfo_read_cqe(const struct nfo_cqe *cqe, uint32_t length,
                                 uint64_t *handle);
enum nfo_send_class {
    NFO_SEND_FULL = 0,    /* consumed, res == requested */
    NFO_SEND_CONSUMED_FAIL, /* consumed, short or error: fatal, no retry */
    NFO_SEND_LIVE_FAIL,   /* not consumed, res <= 0: handle stays, FREE it */
    NFO_SEND_UNKNOWN,     /* MORE/NOTIF, or positive without CONSUMED */
};
enum nfo_send_class nfo_send_cqe(const struct nfo_cqe *cqe, uint32_t requested,
                                 int *mapped);

/* The first operation that failed, for the one-line stderr diagnostic. */
struct nfo_failure { const char *op; int64_t chunk; uint64_t offset; int res; bool set; };
void nfo_failure_note(struct nfo_failure *, const char *op, int64_t chunk, uint64_t offset, int res);
int nfo_failure_line(char *buffer, size_t size, const struct nfo_failure *);

/* A READ CQE of -ENOBUFS with no handle is store back-pressure: the slot's
 * read is re-issued, same offset and length, after the next CQE of any kind,
 * or after a timed backoff (1 ms doubling to 64 ms) when nothing else is
 * outstanding. No READ progress for 10 s while a retry is pending fails the
 * run with -ETIMEDOUT. Re-issued READs carry tags from NFO_RETRY_TAG_BASE. */
#define NFO_RETRY_TAG_BASE (UINT64_C(3) << 62)
#define NFO_BACKOFF_MIN_NS UINT64_C(1000000)
#define NFO_BACKOFF_MAX_NS UINT64_C(64000000)
#define NFO_PROGRESS_LIMIT_NS UINT64_C(10000000000)
enum nfo_rstate { NFO_R_NONE = 0, NFO_R_WAIT, NFO_R_READY, NFO_R_INFLIGHT };

enum nfo_hstate { NFO_H_NONE = 0, NFO_H_LIVE, NFO_H_SENDING, NFO_H_FREEING };
struct nfo_adapter {
    struct nf_engine engine;
    uint64_t handle[NF_MAX_DEPTH], free_tag[NF_MAX_DEPTH];
    enum nfo_hstate hstate[NF_MAX_DEPTH];
    uint64_t next_free_tag, frees_completed, sends_submitted, reads_submitted;
    unsigned live_handles, frees_out;
    int endpoint, sock, violation, unknown_error;
    uint32_t store;
    bool ownership_unknown;
    /* -ENOBUFS retry state */
    enum nfo_rstate rstate[NF_MAX_DEPTH];
    uint64_t retry_tag[NF_MAX_DEPTH], next_retry_tag;
    uint64_t read_enobufs_retries, read_enobufs_backoff_ns, backoff_ns, last_progress_ns;
    bool progress, clock_started;
    struct nfo_failure failure;
};
int nfo_init(struct nfo_adapter *a, uint64_t base, uint64_t total,
             uint32_t chunk, uint32_t depth, int endpoint, int sock,
             uint32_t store);
int nfo_next_free(struct nfo_adapter *a, struct io_uring_sqe *sqe);
int nfo_next_sqe(struct nfo_adapter *a, struct io_uring_sqe *sqe);
int nfo_on_cqe(struct nfo_adapter *a, const struct nfo_cqe *cqe);
bool nfo_idle(const struct nfo_adapter *a);
/* Operations the kernel still owes a CQE for (retry waits excluded). */
unsigned nfo_kernel_inflight(const struct nfo_adapter *a);
/* True when a retry waits and nothing else is outstanding: wait with a
 * timeout of a->backoff_ns, then call nfo_backoff_done with the time waited. */
bool nfo_backoff_needed(const struct nfo_adapter *a);
void nfo_backoff_done(struct nfo_adapter *a, uint64_t waited_ns);
/* Call once per loop turn with a monotonic clock; returns 1 when it stopped
 * the run (no READ progress for NFO_PROGRESS_LIMIT_NS with a retry pending). */
int nfo_tick(struct nfo_adapter *a, uint64_t now_ns);
bool nfo_drained(const struct nfo_adapter *a);
bool nfo_complete(const struct nfo_adapter *a);
int nfo_result_json(char *buffer, size_t size, const struct nfo_adapter *a,
                    const struct io_uring_opaque_block_control *query);
#endif
