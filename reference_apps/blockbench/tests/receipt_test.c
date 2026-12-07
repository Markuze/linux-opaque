#define _GNU_SOURCE
#include "../receipt.h"
#include "test_guard.h"
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static void die(const char *s)
{
    ssize_t ignored = write(2, s, strlen(s));
    (void)ignored;
    _exit(1);
}
#define CHECK(x) do { if (!(x)) die("receipt C assertion failed\n"); } while (0)

static void emit_line(struct bb_engine *e, const char *worker)
{
    struct bb_receipt_identity id = {
        .run_id = "run-offline-01", .epoch = "epoch-1", .worker = worker,
        .role = "serving-worker", .source = "tree-3c9d049b",
        .fixture = "synthetic-fixture-v1"
    };
    char out[BB_RECEIPT_MAX];
    int n = bb_receipt_emit(e, &id, out, sizeof(out));
    CHECK(n > 0 && (size_t)n < sizeof(out));
    CHECK(write(1, out, (size_t)n) == n);
}

static void make_record(unsigned scenario)
{
    struct bb_engine e;
    enum bb_policy policy = scenario == 2 || scenario == 3 ? BB_FIXED_ZC : BB_COPY;
    CHECK(bb_init(&e, BB_SERVE, policy, scenario == 4 ? 2 : 1, 1) == 0);
    uint32_t g0;
    CHECK(bb_admit(&e, 0, 10 + scenario, 0, 4, 0) == 0);
    g0 = e.slots[0].generation;

    if (scenario == 1) {
        CHECK(bb_read_done(&e, 0, g0, -EIO) == -EIO);
        CHECK(e.failed == 1 && e.failed_bytes == 4 && e.read_bytes == 0);
    } else if (scenario == 3) {
        CHECK(bb_cancel_request(&e, 0, g0) == 0);
        CHECK(bb_read_done(&e, 0, g0, -ECANCELED) == -ECANCELED);
        CHECK(e.outstanding_cancels == 1 && !bb_drained(&e));
    } else if (scenario == 4) {
        uint32_t g1;
        CHECK(bb_admit(&e, 1, 20, 0, 4, 0) == 0);
        g1 = e.slots[1].generation;
        CHECK(bb_read_done(&e, 0, g0, 4) == 0);
        uint64_t tag;
        CHECK(bb_send_attempt(&e, 0, 4, &tag) == 0);
        CHECK(bb_read_done(&e, 1, g1, -EIO) == -EIO);
        CHECK(bb_send_data_cqe(&e, tag, 4, false) == 0);
        CHECK(e.completed == 0 && e.failed == 2 && bb_drained(&e));
    } else {
        CHECK(bb_read_done(&e, 0, g0, 4) == 0);
        uint64_t tag;
        CHECK(bb_send_attempt(&e, 0, 4, &tag) == 0);
        CHECK(bb_send_data_cqe(&e, tag, 4, scenario == 2) == 0);
        if (scenario == 2) {
            CHECK(e.completed == 1 && e.promised_notifs == 1 && !bb_drained(&e));
            emit_line(&e, "worker-0");
            CHECK(bb_send_notif(&e, tag, g0, 0) == 0);
            return;
        } else {
            CHECK(e.completed == 1 && e.completed_bytes == 4 && bb_successful(&e));
        }
        if (scenario == 0) CHECK(bb_successful(&e));
    }
    emit_line(&e, "worker-0");
    if (scenario == 0) {
        struct bb_receipt_identity invalid = {
            "run", "epoch", "worker", "serving-worker", "source", "bad\"fixture"
        };
        char out[BB_RECEIPT_MAX], tiny[9] = "preserve";
        CHECK(bb_receipt_emit(&e, &invalid, out, sizeof(out)) == -EINVAL);
        struct bb_receipt_identity valid = {
            "run-offline-01", "epoch-1", "worker-0", "serving-worker",
            "tree-3c9d049b", "synthetic-fixture-v1"
        };
        int needed = bb_receipt_emit(&e, &valid, out, sizeof(out));
        CHECK(needed > 0 && bb_receipt_emit(&e, &valid, tiny, sizeof(tiny)) == -ENOSPC);
        CHECK(memcmp(tiny, "preserve", sizeof(tiny)) == 0);
        CHECK(bb_receipt_emit(&e, &valid, NULL, 0) == -EINVAL);
        struct bb_engine overflow = e;
        overflow.stats_invalid = true;
        CHECK(bb_receipt_emit(&overflow, &valid, out, sizeof(out)) == -EOVERFLOW);
    }
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--force-guard-failure") == 0)
        return bb_test_guard_install(1) == 0 ? 99 : 77;
    if (bb_test_guard_install(0) != 0) return 70;
    for (unsigned i = 0; i < 5; ++i) make_record(i);
    return 0;
}
