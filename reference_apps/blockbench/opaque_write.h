#ifndef BLOCKBENCH_OPAQUE_WRITE_H
#define BLOCKBENCH_OPAQUE_WRITE_H
/* Candidate opaque WRITE backend: COLLECT -> RECV_OBJECT -> COMPACT ->
 * OPAQUE_BLOCK_WRITE -> FREE. Pure request builders, completion classifiers,
 * the ownership adapter and its loops. No syscalls. Compile only with
 * -Iuapi-candidate so <linux/io_uring.h> is the vendored candidate ABI. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <linux/io_uring.h>
#include <linux/io_uring/opaque.h>
#include "native_engine.h"
#include "opaque_read.h"

#define NWO_RIGHTS (IORING_OPAQUE_BLOCK_RIGHT_READ | IORING_OPAQUE_BLOCK_RIGHT_WRITE)
#define NWO_FEATURES (IORING_OPAQUE_BLOCK_FEAT_READ | IORING_OPAQUE_BLOCK_FEAT_WRITE)
/* Slot tags count up from NWO_TAG_BASE, FREE tags from NWO_FREE_TAG_BASE;
 * control tags carry the top bit. Neither counter can reach the next range
 * within 2^20 chunks, and each refuses to. */
#define NWO_TAG_BASE (UINT64_C(0x4e57) << 40)
#define NWO_FREE_TAG_BASE (UINT64_C(1) << 62)
#define NWO_TAG_COLLECT ((UINT64_C(1) << 63) | 1)
#define NWO_TAG_DISCARD ((UINT64_C(1) << 63) | 2)
#define NWO_TAG_CLOSE ((UINT64_C(1) << 63) | 3)

void nwo_sqe_collect(struct io_uring_sqe *, int sock, uint32_t store);
void nwo_sqe_recv_object(struct io_uring_sqe *, uint64_t token, uint64_t offset,
                         uint32_t length, uint32_t store, uint64_t tag);
void nwo_sqe_compact(struct io_uring_sqe *, uint64_t handle, uint32_t store, uint64_t tag);
void nwo_sqe_write(struct io_uring_sqe *, int endpoint, uint64_t handle,
                   uint64_t offset, uint32_t length, uint32_t store, uint64_t tag);
void nwo_sqe_discard(struct io_uring_sqe *, uint64_t token, uint64_t offset, uint32_t store);
void nwo_sqe_stream_close(struct io_uring_sqe *, uint64_t token, uint32_t store);

void nwo_ctl_bind(struct io_uring_opaque_block_control *, int auth, uint64_t offset,
                  uint64_t length, uint32_t chunk, uint32_t depth);
int nwo_query_bound_check(const struct io_uring_opaque_block_control *, int endpoint,
                          uint64_t offset, uint64_t length, uint64_t capacity,
                          uint32_t lbs, uint32_t chunk, uint32_t depth);
/* 1 drained, 0 not yet, -EPROTO for a reply no UNBINDed endpoint can give. */
int nwo_query_drain_state(const struct io_uring_opaque_block_control *, int endpoint);

enum nwo_state {
    NWO_S_FREE = 0, NWO_S_RECV, NWO_S_HELD, NWO_S_COMPACT, NWO_S_READY,
    NWO_S_WRITE, NWO_S_DONE, NWO_S_FREEING,
};
struct nwo_slot {
    enum nwo_state state;
    uint64_t sequence, handle, tag;
    uint32_t length;
    bool written;
};
struct nwo_adapter {
    struct nwo_slot slots[NF_MAX_DEPTH];
    uint32_t depth, chunk, store;
    int endpoint, sock;
    uint64_t base, total, next_fill, next_tag, next_free_tag, token;
    uint64_t received, written;
    uint64_t recv_objects, compacts, write_completions, frees, budget_stalls, forward_only;
    unsigned live_handles, in_flight, outstanding_writes, max_outstanding_writes;
    int first_error, drain_error, unknown_error, violation, collect_res;
    bool collect_submitted, collect_live, discard_submitted, discard_live, eof_ok;
    bool close_submitted, close_live, closed, stopped, ownership_unknown;
    struct nfo_failure failure; /* first failed operation, for the stderr diagnostic */
};
int nwo_init(struct nwo_adapter *, uint64_t base, uint64_t total, uint32_t chunk,
             uint32_t depth, int endpoint, int sock, uint32_t store);
int nwo_next_sqe(struct nwo_adapter *, struct io_uring_sqe *);
int nwo_on_cqe(struct nwo_adapter *, const struct nfo_cqe *);
void nwo_fail(struct nwo_adapter *, int error);
void nwo_drain_fail(struct nwo_adapter *, int error);
bool nwo_idle(const struct nwo_adapter *);
bool nwo_drained(const struct nwo_adapter *);
bool nwo_complete(const struct nwo_adapter *);

/* submit: 0, or negative when submission is ambiguous. wait: one CQE or a
 * negative error. Returns 0 complete, a negative ordinary failure with every
 * owner retired, or NWO_UNDRAINED when ownership is unknown. */
#define NWO_UNDRAINED 125
struct nwo_ops {
    int (*submit)(void *context, const struct io_uring_sqe *sqe);
    int (*wait)(void *context, struct nfo_cqe *cqe);
};
int nwo_run(struct nwo_adapter *, const struct nwo_ops *, void *context);

/* UNBIND, then QUERY until drained, running task work between polls. */
struct nwo_ctl_ops {
    int (*control)(void *context, struct io_uring_opaque_block_control *ctl);
    int (*task_work)(void *context);
};
int nwo_endpoint_drain(const struct nwo_ctl_ops *, void *context, int endpoint,
                       struct io_uring_opaque_block_control *query);
int nwo_result_json(char *buffer, size_t size, const struct nwo_adapter *,
                    const struct io_uring_opaque_block_control *query);
#endif
