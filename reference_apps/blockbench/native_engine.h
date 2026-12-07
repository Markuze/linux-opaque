#ifndef BLOCKBENCH_NATIVE_ENGINE_H
#define BLOCKBENCH_NATIVE_ENGINE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NF_MAX_DEPTH 16u
#define NF_MAX_ATTEMPTS 32u
enum nf_action_kind { NF_ACTION_NONE=0, NF_ACTION_READ, NF_ACTION_SEND };
struct nf_action { enum nf_action_kind kind; unsigned slot; uint64_t tag, offset; size_t length; };
struct nf_slot {
    uint64_t sequence, read_tag;
    uint32_t generation;
    size_t length, send_offset;
    bool used, read_pending, read_ready, send_complete;
};
struct nf_attempt_state {
    uint64_t tag;
    unsigned slot;
    uint32_t generation;
    size_t requested, start;
    bool live, data_seen, notif_due, notif_seen, data_error;
};
struct nf_engine {
    struct nf_slot slots[NF_MAX_DEPTH];
    struct nf_attempt_state attempts[NF_MAX_ATTEMPTS];
    uint32_t depth, chunk;
    uint64_t base, total, next_read, send_sequence, next_tag;
    uint64_t useful_bytes, read_completions, send_data_completions;
    unsigned outstanding_reads, outstanding_data, outstanding_notifs;
    unsigned max_outstanding_reads, max_outstanding_notifs;
    int first_error, drain_error;
    bool stopped, tag_exhausted, ownership_unknown;
};
int nf_engine_init(struct nf_engine *, uint64_t base, uint64_t total,
                   uint32_t chunk, uint32_t depth);
int nf_engine_next_read(struct nf_engine *, struct nf_action *);
int nf_engine_read_cqe(struct nf_engine *, uint64_t tag, int result);
int nf_engine_next_send(struct nf_engine *, struct nf_action *);
int nf_engine_send_cqe(struct nf_engine *, uint64_t tag, int result,
                       bool more, bool notification);
int nf_engine_cqe(struct nf_engine *, uint64_t tag, int result,
                  bool more, bool notification);
void nf_engine_fail(struct nf_engine *, int error);
void nf_engine_drain_fail(struct nf_engine *, int error);
bool nf_engine_drained(const struct nf_engine *);
bool nf_engine_complete(const struct nf_engine *);
bool nf_engine_can_release(const struct nf_engine *);
#endif
