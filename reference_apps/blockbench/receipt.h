#ifndef BLOCKBENCH_RECEIPT_H
#define BLOCKBENCH_RECEIPT_H

#include "bb.h"

#define BB_RECEIPT_MAX 2048u

struct bb_receipt_identity {
    const char *run_id;
    const char *epoch;
    const char *worker;
    const char *role;
    const char *source;
    const char *fixture;
};

/* Emit one canonical, bounded blockbench-fake-v1 terminal/progress record.
 * The caller must provide a stable initialized BB_SERVE snapshot for the whole
 * call; this API is not an atomic/concurrent snapshot. Returns required byte
 * length (excluding NUL), or a negative errno. No partial record is copied.
 * A stats_invalid engine is not a valid witness and returns -EOVERFLOW without
 * modifying caller output. The record describes fake event work only. */
int bb_receipt_emit(const struct bb_engine *, const struct bb_receipt_identity *,
                    char *buffer, size_t capacity);

#endif
