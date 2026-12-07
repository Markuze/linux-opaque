#ifndef BLOCKBENCH_NATIVE_WRITE_H
#define BLOCKBENCH_NATIVE_WRITE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "native_engine.h"
#include "native_fixed.h"

/* Conventional baseline WRITE: one in-order RECV fills a slot completely,
 * then one full-length WRITE_FIXED writes it. Same ownership contract as the
 * READ engine: unique tags, stray tags or flags make ownership unknown, and a
 * fatal stop drains every issued operation. */
#define NW_UNDRAINED 125
enum nw_action_kind { NW_ACTION_NONE=0, NW_ACTION_RECV, NW_ACTION_WRITE };
/* RECV: offset is the byte offset inside the slot buffer.
 * WRITE: offset is the absolute device offset; the slot buffer starts at 0. */
struct nw_action { enum nw_action_kind kind; unsigned slot; uint64_t tag, offset; size_t length; };
enum nw_slot_state { NW_SLOT_FREE=0, NW_SLOT_FILLING, NW_SLOT_FULL, NW_SLOT_WRITING };
struct nw_slot {
    enum nw_slot_state state;
    uint64_t sequence, write_tag;
    uint32_t generation;
    size_t length, filled;
};
struct nw_engine {
    struct nw_slot slots[NF_MAX_DEPTH];
    uint32_t depth, chunk;
    uint64_t base, total, next_fill, received, written, next_tag;
    uint64_t recv_tag;
    size_t recv_requested;
    unsigned recv_slot, outstanding_writes, max_outstanding_writes;
    uint64_t recv_completions, short_recvs, write_completions;
    int first_error, drain_error;
    bool recv_pending, stopped, tag_exhausted, ownership_unknown;
};
int nw_engine_init(struct nw_engine *, uint64_t base, uint64_t total,
                   uint32_t chunk, uint32_t depth);
int nw_engine_next(struct nw_engine *, struct nw_action *);
int nw_engine_cqe(struct nw_engine *, uint64_t tag, int result,
                  bool more, bool notification);
void nw_engine_fail(struct nw_engine *, int error);
void nw_engine_drain_fail(struct nw_engine *, int error);
bool nw_engine_drained(const struct nw_engine *);
bool nw_engine_complete(const struct nw_engine *);

/* submit: 0, or negative when submission is ambiguous (caller keeps owners).
 * wait: one CQE, or negative when waiting failed (ownership unknown). */
struct nw_ops {
    int (*submit)(void *context, const struct nw_action *action);
    int (*wait)(void *context, uint64_t *tag, int *result, bool *more,
                bool *notification);
};
/* 0 complete; negative ordinary failure, everything drained; NW_UNDRAINED. */
int nw_run(struct nw_engine *, const struct nw_ops *, void *context);
/* Runs the engine, then (only if drained) checks EOF and sends BBWS.
 * NW_UNDRAINED writes no frame. */
int nw_session(struct nw_engine *, const struct nw_ops *, void *ops_context,
               nf_frame_reader_fn, nf_frame_writer_fn, void *sock_context,
               uint64_t offset, uint64_t length, uint64_t seed);

/* nw_session with a hook called once nw_run has drained (timed S1). */
int nw_timed_session(struct nw_engine *, const struct nw_ops *, void *ops_context,
                     nf_frame_reader_fn, nf_frame_writer_fn, void *sock_context,
                     uint64_t offset, uint64_t length, uint64_t seed,
                     void (*drained)(void *), void *mark_context);

int nw_geometry(uint64_t capacity, int sector, long page, uint64_t offset,
                uint64_t length, uint32_t chunk, uint32_t depth);
int nw_expect_eof(nf_frame_reader_fn, void *);
/* kc-block (connects): read BBPG, send BBWQ, require BBWA status 0. */
int nw_client_handshake(nf_frame_reader_fn, nf_frame_writer_fn, void *,
                        uint64_t offset, uint64_t length, uint64_t seed);
/* kc-1 peer (listens): send BBPG, read BBWQ, send BBWA 0 or 1. */
int nw_server_handshake(nf_frame_reader_fn, nf_frame_writer_fn, void *,
                        uint64_t offset, uint64_t length, uint64_t seed);
int nw_server_result(nf_frame_writer_fn, void *, uint8_t status,
                     uint64_t offset, uint64_t length, uint64_t seed);
/* Peer: require BBWS status 0, then EOF. */
int nw_client_result(nf_frame_reader_fn, void *, uint64_t offset,
                     uint64_t length, uint64_t seed);
/* Peer: send exactly length bytes nf_pattern_byte(seed, offset + i). */
int nw_peer_source(nf_frame_writer_fn, void *, uint8_t *scratch, size_t chunk,
                   uint64_t offset, uint64_t length, uint64_t seed);
/* Prefill peer: send an already generated extent in piece-sized writes. */
int nw_peer_send(nf_frame_writer_fn, void *, const uint8_t *buffer, uint64_t length,
                 size_t piece);
#define NW_PREFILL_PIECE (1u << 20)

typedef ssize_t (*nw_pread_fn)(void *context, void *buffer, size_t length,
                               uint64_t offset);
struct nw_verify_result { uint64_t bytes, mismatches, first_mismatch; };
/* 0 every byte matches; -EBADMSG mismatch (result filled); other errors. */
int nw_verify_extent(nw_pread_fn, void *, uint8_t *buffer, size_t chunk,
                     uint64_t offset, uint64_t length, uint64_t seed,
                     struct nw_verify_result *);
int nw_write_json(char *buffer, size_t size, const struct nw_engine *);
int nw_verify_json(char *buffer, size_t size, uint64_t offset, uint64_t seed,
                   const struct nw_verify_result *);

int nf_serve_write(const char *device, const struct nf_link *link,
                   uint64_t offset, uint64_t length, uint32_t chunk,
                   uint32_t depth, uint64_t seed, const struct nf_opts *opts);
int nf_peer_write(const struct nf_link *link, uint64_t offset, uint64_t length,
                  uint32_t chunk, uint64_t seed, const struct nf_opts *opts);
int nf_verify_device(const char *device, uint64_t offset, uint64_t length,
                     uint32_t chunk, uint64_t seed);
#endif
