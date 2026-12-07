#include "receipt.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int identity_ok(const char *s)
{
    if (!s || !*s || strlen(s) > 96) return 0;
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

int bb_receipt_emit(const struct bb_engine *e, const struct bb_receipt_identity *id,
                    char *buffer, size_t capacity)
{
    if (!e || !id || !buffer) return -EINVAL;
    if (e->mode != BB_SERVE || (e->policy != BB_COPY && e->policy != BB_FIXED_ZC) ||
        e->nslots == 0 || e->nslots > BB_MAX_SLOTS || e->nconn == 0 ||
        e->nconn > BB_MAX_CONNECTIONS) return -EINVAL;
    if (!identity_ok(id->run_id) || !identity_ok(id->epoch) ||
        !identity_ok(id->worker) || !identity_ok(id->role) ||
        !identity_ok(id->source) || !identity_ok(id->fixture)) return -EINVAL;
    if (strcmp(id->role, "serving-worker") != 0) return -EINVAL;
    if (e->stats_invalid) return -EOVERFLOW;

    uint64_t queued = 0;
    for (uint32_t i = 0; i < e->nconn; ++i) queued += e->conn[i].count;
    if (e->completed > UINT64_MAX - e->failed) return -EOVERFLOW;
    uint64_t terminal = e->completed + e->failed;
    if (terminal > e->admitted || e->completed_bytes > e->admitted_bytes ||
        e->failed_bytes > e->admitted_bytes - e->completed_bytes ||
        e->promised_notifs < e->completed_notifs ||
        e->completed_notifs > UINT64_MAX - e->outstanding_notifs)
        return -EOVERFLOW;
    uint64_t outstanding = e->admitted - terminal;
    uint64_t outstanding_bytes = e->admitted_bytes - e->completed_bytes - e->failed_bytes;
    bool drained = bb_drained(e);
    bool success = bb_successful(e) && !e->stats_invalid;

    char record[BB_RECEIPT_MAX];
    int n = snprintf(record, sizeof(record),
        "{\"admitted\":%" PRIu64 ",\"admitted_bytes\":%" PRIu64
        ",\"completed\":%" PRIu64 ",\"completed_bytes\":%" PRIu64
        ",\"completed_notifs\":%" PRIu64 ",\"drained\":%s"
        ",\"epoch\":\"%s\",\"failed\":%" PRIu64 ",\"failed_bytes\":%" PRIu64
        ",\"fixture\":\"%s\",\"mode\":\"FAKE\",\"outstanding\":%" PRIu64
        ",\"outstanding_bytes\":%" PRIu64 ",\"outstanding_cancels\":%" PRIu64
        ",\"outstanding_data\":%" PRIu64 ",\"outstanding_notifs\":%" PRIu64
        ",\"outstanding_reads\":%" PRIu64 ",\"physical_bytes\":null"
        ",\"policy\":\"%s\",\"promised_notifs\":%" PRIu64
        ",\"queued\":%" PRIu64 ",\"read_bytes\":%" PRIu64
        ",\"role\":\"%s\",\"run_id\":\"%s\""
        ",\"schema\":\"blockbench-fake-v1\",\"send_completed_bytes\":%" PRIu64
        ",\"send_requested_bytes\":%" PRIu64 ",\"source\":\"%s"
        "\",\"status\":\"FAKE_UNQUALIFIED\",\"success\":%s,\"worker\":\"%s\"}\n",
        e->admitted, e->admitted_bytes, e->completed, e->completed_bytes,
        e->completed_notifs, drained ? "true" : "false", id->epoch,
        e->failed, e->failed_bytes, id->fixture, outstanding, outstanding_bytes,
        e->outstanding_cancels, e->outstanding_data, e->outstanding_notifs,
        e->outstanding_reads, e->policy == BB_COPY ? "COPY" : "FIXED_ZC",
        e->promised_notifs, queued, e->read_bytes, id->role, id->run_id,
        e->send_completed_bytes, e->send_requested_bytes, id->source,
        success ? "true" : "false", id->worker);
    if (n < 0 || (size_t)n >= sizeof(record) || (size_t)n > (size_t)INT32_MAX)
        return -EOVERFLOW;
    if ((size_t)n + 1 > capacity) return -ENOSPC;
    memcpy(buffer, record, (size_t)n + 1);
    return n;
}
