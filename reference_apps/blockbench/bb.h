#ifndef BLOCKBENCH_BB_H
#define BLOCKBENCH_BB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BB_MAX_SLOTS 16u
#define BB_MAX_ATTEMPTS 128u
#define BB_MAX_CONNECTIONS 8u
#define BB_FIFO 16u

enum bb_policy { BB_COPY = 0, BB_FIXED_ZC = 1 };
enum bb_mode { BB_READ = 0, BB_WRITE, BB_SERVE, BB_INGEST };
enum bb_state { BB_FREE = 0, BB_READING, BB_SENDABLE, BB_SENDING,
                BB_RETAINED, BB_TERMINAL_FAILED };
enum bb_action { BB_ACT_NONE = 0, BB_ACT_READ, BB_ACT_SEND };

/* Public adapter contract: admission dispatches one all-or-error READ, reported
 * exactly once. Each accepted cancel request authorizes exactly one cancel
 * submission for that generation. Each send tag receives one data CQE; only
 * fixed-ZC MORE promises a later NOTIF. Logical failure never discards those
 * adapter obligations. */
/* Accounting snapshots are valid only for an initialized BB_SERVE engine that
 * has one stable owner and is not being mutated concurrently through the full
 * snapshot call. Cumulative READ bytes count valid diagnostic event results
 * (0..the admitted length, including positive short or late results), not
 * physical bytes or full-read successes; oversized positive READ results latch
 * invalid statistics while normal event/resource retirement continues. SEND
 * requested bytes recount each retry range; event stocks are live obligations,
 * distinct from logical outstanding operations. */
struct bb_attempt {
    uint64_t tag;
    uint32_t slot, generation;
    size_t requested;
    bool live, data_seen, promised;
};
struct bb_slot {
    enum bb_state state;
    uint32_t generation, connection, pending_notifs;
    uint64_t id, offset;
    size_t length, progress, send_requested;
    int cancel_result;
    bool read_inflight, cancel_requested, cancel_seen, terminal, failed;
};
struct bb_fifo { uint32_t ids[BB_FIFO], head, count; bool failed; };
struct bb_engine {
    struct bb_slot slots[BB_MAX_SLOTS];
    struct bb_attempt attempts[BB_MAX_ATTEMPTS];
    struct bb_fifo conn[BB_MAX_CONNECTIONS];
    uint32_t nslots, nconn;
    uint64_t admitted, completed, failed;
    uint64_t admitted_bytes, completed_bytes, failed_bytes;
    uint64_t read_bytes, send_requested_bytes, send_completed_bytes;
    uint64_t promised_notifs, completed_notifs;
    uint64_t outstanding_reads, outstanding_data, outstanding_cancels, outstanding_notifs;
    bool stats_invalid;
    uint32_t generation_limit;
    uint64_t tag_limit;
    enum bb_policy policy;
    enum bb_mode mode;
    bool stopping, tag_exhausted;
    uint64_t next_tag;
};

int bb_init(struct bb_engine *, enum bb_mode, enum bb_policy, uint32_t slots, uint32_t connections);
int bb_init_limits(struct bb_engine *, enum bb_mode, enum bb_policy,
                   uint32_t slots, uint32_t connections,
                   uint32_t generation_limit, uint64_t tag_limit);
int bb_admit(struct bb_engine *, uint32_t slot, uint64_t id, uint64_t offset, size_t length, uint32_t connection);
enum bb_action bb_next(const struct bb_engine *, uint32_t slot);
int bb_read_done(struct bb_engine *, uint32_t slot, uint32_t generation, int result);
int bb_send_attempt(struct bb_engine *, uint32_t slot, size_t bytes, uint64_t *tag);
int bb_send_data_cqe(struct bb_engine *, uint64_t tag, int result, bool more);
int bb_send_notif(struct bb_engine *, uint64_t tag, uint32_t generation, uint32_t usage);
int bb_cancel_request(struct bb_engine *, uint32_t slot, uint32_t generation);
int bb_cancel_cqe(struct bb_engine *, uint32_t slot, uint32_t generation, int result);
int bb_stop(struct bb_engine *);
bool bb_drained(const struct bb_engine *);
bool bb_successful(const struct bb_engine *);

void bb_pattern(uint8_t *, size_t, uint64_t, uint64_t, uint32_t, uint64_t);
int bb_pattern_check(const uint8_t *, size_t, uint64_t, uint64_t, uint32_t, uint64_t);
int bb_range(uint64_t, uint64_t, uint64_t, uint64_t *);
#endif
