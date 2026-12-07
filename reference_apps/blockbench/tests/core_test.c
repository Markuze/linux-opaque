#define _GNU_SOURCE
#include "../bb.h"
#include "test_guard.h"
#include <errno.h>
#include <limits.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned checks;
static void say(int fd, const char *text, size_t length)
{
    ssize_t written = write(fd, text, length);
    if (written < 0) _exit(2);
}
static void say_number(unsigned value)
{
    char digits[16]; unsigned n = 0;
    do { digits[n++] = (char)('0' + value % 10); value /= 10; } while (value && n < sizeof(digits));
    while (n) say(1, &digits[--n], 1);
}
static void failed_check(unsigned line)
{
    char digits[16]; unsigned n = 0;
    do { digits[n++] = (char)('0' + line % 10); line /= 10; } while (line && n < sizeof(digits));
    say(2, "FAIL line ", 10);
    while (n) say(2, &digits[--n], 1);
    say(2, "\n", 1);
    _exit(1);
}
#define CHECK(x) do { ++checks; if (!(x)) failed_check(__LINE__); } while (0)

static void setup(struct bb_engine *e, enum bb_policy p, unsigned slots, unsigned conns)
{
    CHECK(bb_init(e, BB_SERVE, p, slots, conns) == 0);
}
static uint32_t admit_read(struct bb_engine *e, unsigned slot, unsigned id, unsigned c, size_t n)
{
    CHECK(bb_admit(e, slot, id, (uint64_t)id * 4096, n, c) == 0);
    CHECK(bb_next(e, slot) == BB_ACT_READ);
    return e->slots[slot].generation;
}
static void complete_read(struct bb_engine *e, unsigned s, uint32_t g, size_t n)
{
    CHECK(bb_read_done(e, s, g, (int)n) == 0);
    CHECK(bb_next(e, s) == (s == e->conn[e->slots[s].connection].ids[e->conn[e->slots[s].connection].head] ? BB_ACT_SEND : BB_ACT_NONE));
}
static uint64_t start_send(struct bb_engine *e, unsigned s, size_t n)
{
    uint64_t tag = 0;
    CHECK(bb_send_attempt(e, s, n, &tag) == 0 && tag != 0);
    return tag;
}

static void test_copy_full_short_and_reuse(void)
{
    struct bb_engine e; setup(&e, BB_COPY, 2, 1);
    uint32_t g = admit_read(&e, 0, 1, 0, 10); complete_read(&e, 0, g, 10);
    uint64_t t = start_send(&e, 0, 10);
    CHECK(bb_send_data_cqe(&e, t, 10, false) == 0);
    CHECK(e.completed == 1 && e.failed == 0 && e.slots[0].state == BB_FREE);
    uint32_t old_generation = g;
    g = admit_read(&e, 0, 2, 0, 10);
    CHECK(bb_read_done(&e, 0, old_generation, 10) == -ESTALE);
    complete_read(&e, 0, g, 10);
    t = start_send(&e, 0, 10); CHECK(bb_send_data_cqe(&e, t, 4, false) == 0);
    CHECK(bb_send_data_cqe(&e, t, 1, false) == -ESTALE);
    CHECK(e.slots[0].progress == 4 && bb_next(&e, 0) == BB_ACT_SEND);
    t = start_send(&e, 0, 6); CHECK(bb_send_data_cqe(&e, t, 6, false) == 0);
    CHECK(e.completed == 2 && bb_successful(&e));
}

static void test_zc_retry_delayed_reordered_notifications(void)
{
    struct bb_engine e; setup(&e, BB_FIXED_ZC, 1, 1);
    uint32_t g = admit_read(&e, 0, 3, 0, 8); complete_read(&e, 0, g, 8);
    uint64_t a = start_send(&e, 0, 4);
    CHECK(bb_send_data_cqe(&e, a, 2, true) == 0); /* short + promised notification */
    uint64_t b = start_send(&e, 0, 6);
    CHECK(bb_send_attempt(&e, 0, 1, &a) == -EAGAIN); /* one data CQE outstanding */
    CHECK(bb_send_notif(&e, a, g, 0) == 0); /* NOTIF while retry's data CQE is pending */
    CHECK(e.slots[0].state == BB_SENDING);
    CHECK(bb_send_data_cqe(&e, b, 3, true) == 0);
    CHECK(e.slots[0].pending_notifs == 1 && e.slots[0].progress == 5);
    uint64_t c = start_send(&e, 0, 3);
    CHECK(bb_send_data_cqe(&e, c, 3, true) == 0);
    CHECK(e.completed == 1 && e.slots[0].state == BB_RETAINED);
    CHECK(bb_send_notif(&e, c, g - 1, 0) == -ESTALE);
    CHECK(bb_send_notif(&e, c, g, UINT32_C(0x80000000)) == 0); /* COPIED is usage */
    CHECK(e.slots[0].state == BB_RETAINED && e.slots[0].pending_notifs == 1);
    CHECK(bb_send_notif(&e, b, g, 0) == 0);
    CHECK(e.slots[0].state == BB_FREE && bb_successful(&e));
    CHECK(bb_send_notif(&e, c, g, 0) == -ENOENT);
    uint32_t next = admit_read(&e, 0, 31, 0, 2);
    complete_read(&e, 0, next, 2);
    uint64_t immediate = start_send(&e, 0, 2);
    CHECK(bb_send_data_cqe(&e, immediate, 2, false) == 0); /* no-MORE reuse */
    CHECK(e.slots[0].state == BB_FREE && bb_successful(&e));
}

static void test_bad_results_and_promises(void)
{
    struct bb_engine e; setup(&e, BB_FIXED_ZC, 1, 1);
    uint32_t g = admit_read(&e, 0, 4, 0, 8); complete_read(&e, 0, g, 8);
    uint64_t t = start_send(&e, 0, 4);
    CHECK(bb_send_notif(&e, t, g, 0) == -ESTALE); /* early / unpromised */
    CHECK(bb_send_data_cqe(&e, t, 5, true) == -EOVERFLOW); /* > this SQE, MORE counted */
    CHECK(e.slots[0].pending_notifs == 1 && !bb_drained(&e));
    CHECK(bb_send_notif(&e, t, g, UINT32_C(0x80000000)) == 0);
    CHECK(bb_drained(&e) && !bb_successful(&e));

    const int results[] = { 0, -EPIPE };
    for (unsigned i = 0; i < 2; ++i) {
        setup(&e, BB_FIXED_ZC, 1, 1); g = admit_read(&e, 0, 5+i, 0, 4); complete_read(&e, 0, g, 4);
        t = start_send(&e, 0, 4);
        CHECK(bb_send_data_cqe(&e, t, results[i], true) == (results[i] == 0 ? -EPIPE : results[i]));
        CHECK(e.slots[0].pending_notifs == 1 && !bb_drained(&e));
        CHECK(bb_send_notif(&e, t, g, 0) == 0);
        CHECK(bb_drained(&e) && !bb_successful(&e));
    }
    setup(&e, BB_COPY, 1, 1); g = admit_read(&e, 0, 8, 0, 4); complete_read(&e, 0, g, 4);
    t = start_send(&e, 0, 4); CHECK(bb_send_data_cqe(&e, t, -EPIPE, false) == -EPIPE);
    CHECK(bb_drained(&e) && e.failed == 1); /* no phantom notification obligation */

    setup(&e, BB_COPY, 1, 1); g = admit_read(&e, 0, 9, 0, 2); complete_read(&e, 0, g, 2);
    t = start_send(&e, 0, 2); CHECK(bb_send_data_cqe(&e, t, 2, true) == -EPROTO);
    CHECK(e.slots[0].pending_notifs == 0 && bb_drained(&e)); /* COPY has no NOTIF channel */
}

static void test_failure_preserves_issued_sends(void)
{
    const int results[] = { 8, 3, 0, -EPIPE };
    for (unsigned policy = BB_COPY; policy <= BB_FIXED_ZC; ++policy) {
        unsigned result_count = policy == BB_COPY ? 4u : 8u;
        for (unsigned i = 0; i < result_count; ++i) {
            struct bb_engine e;
            setup(&e, (enum bb_policy)policy, 3, 2);
            uint32_t g0 = admit_read(&e, 0, 40+i, 0, 8);
            uint32_t g1 = admit_read(&e, 1, 60+i, 0, 8);
            uint32_t g2 = admit_read(&e, 2, 80+i, 1, 2);
            complete_read(&e, 0, g0, 8);
            uint64_t tag = start_send(&e, 0, 8);
            int follower_result = i == 0 ? 7 : -EIO; /* include a short READ failure */
            CHECK(bb_read_done(&e, 1, g1, follower_result) == -EIO);
            CHECK(e.failed == 2 && e.completed == 0 && !bb_drained(&e));
            CHECK(bb_next(&e, 0) == BB_ACT_NONE && bb_next(&e, 2) == BB_ACT_READ);

            /* Another connection remains independent and can complete. */
            complete_read(&e, 2, g2, 2);
            uint64_t other = start_send(&e, 2, 2);
            CHECK(bb_send_data_cqe(&e, other, 2, false) == 0);
            CHECK(e.completed == 1 && e.failed == 2 && !bb_drained(&e));

            int data_result = results[i / (policy == BB_COPY ? 1u : 2u)];
            bool more = policy == BB_FIXED_ZC && (i % 2u) != 0;
            int rc = bb_send_data_cqe(&e, tag, data_result, more);
            if (data_result == 8 || data_result == 3) CHECK(rc == 0);
            else CHECK(rc == (data_result == 0 ? -EPIPE : data_result));
            CHECK(e.slots[0].progress == 0 && e.completed == 1);
            if (more) {
                CHECK(e.slots[0].pending_notifs == 1 && !bb_drained(&e));
                CHECK(bb_send_notif(&e, tag, g0, 0) == 0);
            }
            CHECK(bb_drained(&e) && e.failed == 2 && e.completed == 1);
        }
    }
    for (unsigned more = 0; more < 2; ++more) {
        struct bb_engine e; setup(&e, BB_FIXED_ZC, 2, 1);
        uint32_t g0 = admit_read(&e, 0, 90+more, 0, 8);
        uint32_t g1 = admit_read(&e, 1, 92+more, 0, 8);
        complete_read(&e, 0, g0, 8);
        uint64_t tag = start_send(&e, 0, 8);
        CHECK(bb_read_done(&e, 1, g1, -EIO) == -EIO);
        CHECK(bb_send_data_cqe(&e, tag, 8, more != 0) == 0);
        CHECK(e.failed == 2 && e.completed == 0);
        if (more) {
            CHECK(!bb_drained(&e));
            CHECK(bb_send_notif(&e, tag, g0, 0) == 0);
        }
        CHECK(bb_drained(&e) && e.failed == 2 && e.completed == 0);
    }
}

static void test_old_retry_notif_around_connection_failure(void)
{
    for (unsigned notif_before_failure = 0; notif_before_failure < 2; ++notif_before_failure) {
        struct bb_engine e; setup(&e, BB_FIXED_ZC, 2, 1);
        uint32_t g0 = admit_read(&e, 0, 100+notif_before_failure, 0, 8);
        uint32_t g1 = admit_read(&e, 1, 110+notif_before_failure, 0, 8);
        complete_read(&e, 0, g0, 8);
        uint64_t old = start_send(&e, 0, 4);
        CHECK(bb_send_data_cqe(&e, old, 2, true) == 0);
        uint64_t current = start_send(&e, 0, 6);
        if (notif_before_failure) CHECK(bb_send_notif(&e, old, g0, 0) == 0);
        CHECK(bb_read_done(&e, 1, g1, -EIO) == -EIO);
        CHECK(!bb_drained(&e) && e.failed == 2 && e.completed == 0);
        if (!notif_before_failure) CHECK(bb_send_notif(&e, old, g0, 0) == 0);
        CHECK(bb_send_data_cqe(&e, current, 3, true) == 0);
        CHECK(e.slots[0].pending_notifs == 1 && e.completed == 0 &&
              e.slots[0].progress == 2); /* late positive bytes do not resume failure */
        CHECK(!bb_drained(&e));
        CHECK(bb_send_notif(&e, current, g0, UINT32_C(0x80000000)) == 0);
        CHECK(bb_drained(&e) && e.failed == 2 && e.completed == 0);
    }
}

static void test_send_failure_then_follower_read_completion(void)
{
    for (unsigned policy = BB_COPY; policy <= BB_FIXED_ZC; ++policy) {
        struct bb_engine e; setup(&e, (enum bb_policy)policy, 2, 1);
        uint32_t g0 = admit_read(&e, 0, 115+policy, 0, 4);
        uint32_t g1 = admit_read(&e, 1, 117+policy, 0, 4);
        complete_read(&e, 0, g0, 4);
        uint64_t tag = start_send(&e, 0, 4);
        bool more = policy == BB_FIXED_ZC;
        CHECK(bb_send_data_cqe(&e, tag, -EPIPE, more) == -EPIPE);
        CHECK(e.failed == 2 && e.completed == 0 && !bb_drained(&e));
        CHECK(bb_read_done(&e, 1, g1, 4) == 0);
        CHECK(bb_next(&e, 1) == BB_ACT_NONE);
        if (more) {
            CHECK(!bb_drained(&e));
            CHECK(bb_send_notif(&e, tag, g0, 0) == 0);
        }
        CHECK(bb_drained(&e) && !bb_successful(&e) && e.completed == 0);
    }
}

static void test_fifo_out_of_order_read_and_bounded_connections(void)
{
    struct bb_engine e; setup(&e, BB_COPY, 3, 2);
    uint32_t g0 = admit_read(&e, 0, 10, 0, 2), g1 = admit_read(&e, 1, 11, 0, 2);
    uint32_t g2 = admit_read(&e, 2, 12, 1, 2);
    complete_read(&e, 1, g1, 2); CHECK(bb_next(&e, 1) == BB_ACT_NONE);
    complete_read(&e, 2, g2, 2); CHECK(bb_next(&e, 2) == BB_ACT_SEND);
    complete_read(&e, 0, g0, 2); CHECK(bb_next(&e, 0) == BB_ACT_SEND);
    uint64_t t = start_send(&e, 0, 2); CHECK(bb_send_data_cqe(&e, t, 1, false) == 0);
    CHECK(bb_next(&e, 1) == BB_ACT_NONE); /* partial head frame blocks ready follower */
    t = start_send(&e, 0, 1); CHECK(bb_send_data_cqe(&e, t, 1, false) == 0);
    CHECK(bb_next(&e, 1) == BB_ACT_SEND); t = start_send(&e, 1, 2);
    CHECK(bb_send_data_cqe(&e, t, 2, false) == 0);
    t = start_send(&e, 2, 2); CHECK(bb_send_data_cqe(&e, t, 2, false) == 0);
    CHECK(bb_successful(&e));

    setup(&e, BB_COPY, BB_MAX_SLOTS, 1);
    for (unsigned i = 0; i < BB_FIFO; ++i)
        CHECK(bb_admit(&e, i, i, 0, 1, 0) == 0);
    CHECK(e.conn[0].count == BB_FIFO);
    CHECK(bb_admit(&e, 0, 99, 0, 1, 0) == -EAGAIN);
}

static void test_read_failure_cancel_and_drain(void)
{
    struct bb_engine e; setup(&e, BB_COPY, 2, 1);
    uint32_t g = admit_read(&e, 0, 20, 0, 8);
    CHECK(bb_read_done(&e, 0, g, 7) == -EIO);
    CHECK(bb_next(&e, 0) == BB_ACT_NONE && e.completed == 0);
    CHECK(bb_drained(&e) && !bb_successful(&e));

    setup(&e, BB_COPY, 1, 1); g = admit_read(&e, 0, 21, 0, 4);
    CHECK(bb_cancel_request(&e, 0, g) == 0);
    CHECK(bb_cancel_request(&e, 0, g) == -EALREADY);
    CHECK(bb_cancel_cqe(&e, 0, g, 0) == 0);
    CHECK(bb_cancel_request(&e, 0, g) == -EALREADY);
    CHECK(!bb_drained(&e) && bb_next(&e, 0) == BB_ACT_READ); /* original is outstanding */
    CHECK(bb_read_done(&e, 0, g, -ECANCELED) == -ECANCELED);
    CHECK(bb_drained(&e));

    setup(&e, BB_COPY, 1, 1); CHECK(bb_stop(&e) == 0);
    CHECK(bb_admit(&e, 0, 22, 0, 1, 0) == -ESHUTDOWN);
    CHECK(bb_drained(&e) && bb_successful(&e));

}

static void test_cancel_keeps_generation_until_both_events(void)
{
    const int cancel_results[] = { 0, -ENOENT, -EIO };
    for (unsigned i = 0; i < 3; ++i) {
        struct bb_engine e; setup(&e, BB_COPY, 1, 1);
        uint32_t g = admit_read(&e, 0, 120+i, 0, 4);
        CHECK(bb_cancel_request(&e, 0, g) == 0);
        CHECK(bb_read_done(&e, 0, g, 4) == 0);
        uint64_t tag = start_send(&e, 0, 4);
        CHECK(bb_send_data_cqe(&e, tag, 4, false) == 0);
        CHECK(e.completed == 1 && !bb_drained(&e) && !bb_successful(&e));
        CHECK(bb_admit(&e, 0, 200+i, 0, 4, 0) == -EAGAIN);
        CHECK(bb_cancel_cqe(&e, 0, g, cancel_results[i]) == 0);
        CHECK(e.slots[0].cancel_result == cancel_results[i]);
        CHECK(bb_drained(&e) && bb_successful(&e));
        CHECK(bb_cancel_cqe(&e, 0, g, 0) == -ESTALE);
    }

    struct bb_engine e; setup(&e, BB_COPY, 1, 1);
    uint32_t g = admit_read(&e, 0, 130, 0, 4);
    CHECK(bb_cancel_request(&e, 0, g) == 0);
    CHECK(bb_cancel_cqe(&e, 0, g, -ENOENT) == 0);
    CHECK(bb_cancel_request(&e, 0, g) == -EALREADY); /* duplicate after CQE, original pending */
    CHECK(!bb_drained(&e));
    CHECK(bb_read_done(&e, 0, g, -ECANCELED) == -ECANCELED);
    CHECK(bb_drained(&e) && !bb_successful(&e));

    /* A cancellation failure does not replace a failed original completion. */
    setup(&e, BB_COPY, 1, 1); g = admit_read(&e, 0, 131, 0, 4);
    CHECK(bb_cancel_request(&e, 0, g) == 0);
    CHECK(bb_read_done(&e, 0, g, -ECANCELED) == -ECANCELED);
    CHECK(!bb_drained(&e));
    CHECK(bb_cancel_cqe(&e, 0, g, -EIO) == 0);
    CHECK(bb_drained(&e) && !bb_successful(&e));

    for (unsigned notif_first = 0; notif_first < 2; ++notif_first) {
        setup(&e, BB_FIXED_ZC, 1, 1); g = admit_read(&e, 0, 140+notif_first, 0, 2);
        CHECK(bb_cancel_request(&e, 0, g) == 0);
        CHECK(bb_stop(&e) == 0);
        CHECK(bb_admit(&e, 0, 150, 0, 2, 0) == -ESHUTDOWN);
        CHECK(bb_read_done(&e, 0, g, 2) == 0);
        uint64_t tag = start_send(&e, 0, 2);
        CHECK(bb_send_data_cqe(&e, tag, 2, true) == 0);
        if (notif_first) {
            CHECK(bb_send_notif(&e, tag, g, 0) == 0);
            CHECK(!bb_drained(&e));
            CHECK(bb_cancel_cqe(&e, 0, g, -ENOENT) == 0);
        } else {
            CHECK(bb_cancel_cqe(&e, 0, g, 0) == 0);
            CHECK(!bb_drained(&e));
            CHECK(bb_send_notif(&e, tag, g, 0) == 0);
        }
        CHECK(bb_drained(&e) && bb_successful(&e));
    }
}

static void test_cancel_completion_order_matrix(void)
{
    const int cancel_results[] = { 0, -ENOENT, -EIO };
    const int read_results[] = { 4, -ECANCELED, -EIO };
    for (unsigned cancel_first = 0; cancel_first < 2; ++cancel_first) {
        for (unsigned ci = 0; ci < 3; ++ci) {
            for (unsigned ri = 0; ri < 3; ++ri) {
                struct bb_engine e; setup(&e, BB_COPY, 1, 1);
                uint32_t g = admit_read(&e, 0, 220+ci*3+ri, 0, 4);
                CHECK(bb_cancel_request(&e, 0, g) == 0);
                if (cancel_first) {
                    CHECK(bb_cancel_cqe(&e, 0, g, cancel_results[ci]) == 0);
                    CHECK(e.slots[0].cancel_result == cancel_results[ci]);
                    CHECK(!bb_drained(&e));
                }
                int expected = read_results[ri] < 0 ? read_results[ri] : 0;
                CHECK(bb_read_done(&e, 0, g, read_results[ri]) == expected);
                if (read_results[ri] > 0) {
                    uint64_t tag = start_send(&e, 0, 4);
                    CHECK(bb_send_data_cqe(&e, tag, 4, false) == 0);
                }
                if (!cancel_first) CHECK(!bb_drained(&e));
                if (!cancel_first)
                    CHECK(bb_cancel_cqe(&e, 0, g, cancel_results[ci]) == 0);
                CHECK(e.slots[0].cancel_result == cancel_results[ci]);
                CHECK(bb_drained(&e));
                CHECK(bb_successful(&e) == (read_results[ri] > 0));
            }
        }
    }
}

static void test_configured_generation_and_tag_limits(void)
{
    struct bb_engine e;
    CHECK(bb_init(&e, (enum bb_mode)-1, BB_COPY, 1, 1) == -EINVAL);
    CHECK(bb_init(&e, BB_READ, BB_COPY, 1, 1) == -EOPNOTSUPP);
    CHECK(bb_init_limits(&e, BB_SERVE, BB_COPY, 1, 1, 2, UINT64_MAX) == 0);
    for (unsigned i = 0; i < 2; ++i) {
        uint32_t g = admit_read(&e, 0, 30+i, 0, 2); complete_read(&e, 0, g, 2);
        uint64_t tag = start_send(&e, 0, 2);
        CHECK(bb_send_data_cqe(&e, tag, 1, false) == 0);
        tag = start_send(&e, 0, 1);
        CHECK(bb_send_data_cqe(&e, tag, 1, false) == 0);
    }
    CHECK(bb_admit(&e, 0, 33, 0, 1, 0) == -EOVERFLOW); /* no generation alias */

    CHECK(bb_init_limits(&e, BB_SERVE, BB_COPY, 1, 1, 1, 2) == 0);
    uint32_t g = admit_read(&e, 0, 34, 0, 3); complete_read(&e, 0, g, 3);
    uint64_t tag = start_send(&e, 0, 1); CHECK(tag == 1);
    CHECK(bb_send_data_cqe(&e, tag, 1, false) == 0);
    tag = start_send(&e, 0, 1); CHECK(tag == 2);
    CHECK(bb_send_data_cqe(&e, tag, 1, false) == 0);
    CHECK(bb_send_attempt(&e, 0, 1, &tag) == -EOVERFLOW); /* no tag wrap/alias */
    CHECK(bb_drained(&e) && !bb_successful(&e) && e.failed == 1);
}

static void test_read_length_int_boundary_is_atomic(void)
{
    const size_t rejected[] = { 0, (size_t)INT_MAX + 1u, SIZE_MAX };
    for (unsigned i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i) {
        struct bb_engine e; setup(&e, BB_COPY, 1, 1);
        struct bb_engine before = e;
        int rc = bb_admit(&e, 0, 160+i, 0, rejected[i], 0);
        CHECK(rc == (rejected[i] == 0 ? -EINVAL : -EOVERFLOW));
        CHECK(memcmp(&e, &before, sizeof(e)) == 0);
    }

    struct bb_engine e; setup(&e, BB_COPY, 1, 1);
    uint32_t g = admit_read(&e, 0, 170, 0, (size_t)INT_MAX);
    CHECK(bb_read_done(&e, 0, g, INT_MAX) == 0);
    uint64_t tag = UINT64_C(0xdeadbeef);
    CHECK(bb_send_attempt(&e, 0, (size_t)INT_MAX + 1u, &tag) == -EOVERFLOW);
    CHECK(tag == UINT64_C(0xdeadbeef) && bb_next(&e, 0) == BB_ACT_SEND);
    tag = start_send(&e, 0, (size_t)INT_MAX);
    CHECK(bb_send_data_cqe(&e, tag, INT_MAX, false) == 0);
    CHECK(bb_successful(&e));
}

static void test_attempt_table_exhaustion_and_recovery(void)
{
    struct bb_engine e; setup(&e, BB_FIXED_ZC, 1, 1);
    uint32_t g = admit_read(&e, 0, 180, 0, BB_MAX_ATTEMPTS + 1u);
    complete_read(&e, 0, g, BB_MAX_ATTEMPTS + 1u);
    uint64_t tags[BB_MAX_ATTEMPTS];
    for (unsigned i = 0; i < BB_MAX_ATTEMPTS; ++i) {
        tags[i] = start_send(&e, 0, 1);
        CHECK(bb_send_data_cqe(&e, tags[i], 1, true) == 0);
    }
    uint64_t tag = 0;
    CHECK(bb_send_attempt(&e, 0, 1, &tag) == -ENOSPC);
    CHECK(e.slots[0].pending_notifs == BB_MAX_ATTEMPTS && !e.slots[0].terminal);
    CHECK(bb_send_notif(&e, tags[0], g, 0) == 0);
    tag = start_send(&e, 0, 1); /* reclaimed attempt ledger entry */
    CHECK(bb_send_data_cqe(&e, tag, 1, false) == 0);
    CHECK(e.completed == 1 && !bb_drained(&e));
    for (unsigned i = 1; i < BB_MAX_ATTEMPTS; ++i)
        CHECK(bb_send_notif(&e, tags[i], g, 0) == 0);
    CHECK(bb_drained(&e) && bb_successful(&e));
}

static void test_pattern_and_range_helpers(void)
{
    uint8_t bytes[64], copy[64];
    bb_pattern(bytes, sizeof(bytes), 7, 9, 3, 13);
    bb_pattern(copy, sizeof(copy), 7, 9, 3, 13);
    CHECK(memcmp(bytes, copy, sizeof(bytes)) == 0);
    CHECK(bb_pattern_check(bytes, sizeof(bytes), 7, 9, 3, 13) == 0);
    CHECK(bb_pattern_check(bytes, sizeof(bytes), 7, 9, 4, 13) == -EBADMSG);
    uint64_t end = 0;
    CHECK(bb_range(10, 20, 30, &end) == 0 && end == 30);
    CHECK(bb_range(UINT64_MAX - 1, 4, UINT64_MAX, &end) == -EINVAL);
    CHECK(bb_range(30, 1, 30, &end) == -ERANGE);
}

static int probe_denied_syscalls(void)
{
    errno = 0;
    long r = syscall(SYS_openat, -100, "/definitely-not-present/blockbench-guard", 0, 0);
    if (r != -1 || errno != EPERM) return 1;
    errno = 0; r = ioctl(-1, 0, 0);
    if (r != -1 || errno != EPERM) return 2;
    errno = 0; r = socket(AF_INET, SOCK_STREAM, 0);
    if (r != -1 || errno != EPERM) return 3;
#ifdef SYS_io_uring_setup
    errno = 0; r = syscall(SYS_io_uring_setup, 1, (void *)0);
    if (r != -1 || errno != EPERM) return 4;
#endif
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--force-guard-failure") == 0) {
        if (bb_test_guard_install(1) == 0) return 90;
        say(1, "guard forced failure; test body not entered\n", 44);
        return 77;
    }
    if (argc == 2 && strcmp(argv[1], "--probe") != 0) return 2;
    if (bb_test_guard_install(0) != 0) return 70;
    if (argc == 2) {
        int rc = probe_denied_syscalls();
        if (rc) { say(2, "guard probe failed\n", 19); return 80 + rc; }
        say(1, "guard denial probes: PASS\n", 26);
        return 0;
    }
    test_copy_full_short_and_reuse();
    test_zc_retry_delayed_reordered_notifications();
    test_bad_results_and_promises();
    test_failure_preserves_issued_sends();
    test_old_retry_notif_around_connection_failure();
    test_send_failure_then_follower_read_completion();
    test_fifo_out_of_order_read_and_bounded_connections();
    test_read_failure_cancel_and_drain();
    test_cancel_keeps_generation_until_both_events();
    test_cancel_completion_order_matrix();
    test_configured_generation_and_tag_limits();
    test_read_length_int_boundary_is_atomic();
    test_attempt_table_exhaustion_and_recovery();
    test_pattern_and_range_helpers();
    say(1, "serve lifetime fake tests: PASS assertions=", 43);
    say_number(checks);
    say(1, "\n", 1);
    return 0;
}
