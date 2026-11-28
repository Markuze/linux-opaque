// SPDX-License-Identifier: GPL-2.0
/* Included to check actual static functions without production hooks. */
#include <kunit/test.h>

static void opaque_udp_range_exclusion(struct kunit *test)
{
	struct io_opaque_data data = { .length = 17, .datagram = true };

	KUNIT_EXPECT_EQ(test, io_opaque_send_range(&data, 0, 17), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, io_opaque_send_range(&data, 0, 0), -EOPNOTSUPP);
	data.datagram = false;
	KUNIT_EXPECT_EQ(test, io_opaque_send_range(&data, 0, 17), 0);
	KUNIT_EXPECT_EQ(test, io_opaque_send_range(&data, 1, 17), -ERANGE);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_datagram), (size_t)32);
	KUNIT_EXPECT_EQ(test, IORING_OPAQUE_RECV_DATAGRAM, 14);
}

static struct kunit_case opaque_udp_cases[] = {
	KUNIT_CASE(opaque_udp_range_exclusion),
	{}
};

static struct kunit_suite opaque_udp_suite = {
	.name = "io_uring-opaque-udp-r1",
	.test_cases = opaque_udp_cases,
};

kunit_test_suite(opaque_udp_suite);
