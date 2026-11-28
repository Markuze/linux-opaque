// SPDX-License-Identifier: GPL-2.0
/* Canonical single-layout Opaque interface and preserved mapped extensions. */
#include <kunit/test.h>
#include <linux/stddef.h>
#include <uapi/linux/io_uring.h>
#include <uapi/linux/io_uring/opaque.h>
#include <uapi/linux/io_uring/zcrx.h>

static void opaque_abi_config_layout(struct kunit *test)
{
	struct io_uring_opaque_config cfg = {
		.flags = IORING_OPAQUE_CFG_MAIO,
		.zcrx_id = 0,
		.dense_order = 0,
		.dense_bytes = 0,
	};

	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_register), 48UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_config), 112UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_config, max_requests), 32UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_config, flags), 36UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_config, __resv), 40UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_config, zcrx_id), 80UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_config, dense_order), 88UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_config, dense_bytes), 96UL);
	KUNIT_EXPECT_EQ(test, cfg.flags, IORING_OPAQUE_CFG_MAIO);
	KUNIT_EXPECT_EQ(test, cfg.zcrx_id, 0U);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_stat), 88UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_stat, memory_mode), 80UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_extent), 16UL);
}

static void opaque_abi_rx_layout(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_rx_register), 128UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_rx_ring), 128UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_rx_ack), 576UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_rx_entry), 24UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_rx_record), 64UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_rx_status), 80UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_rx_stat), 448UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_rx_stat, __resv), 88UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_rx_stat, __resv_park), 368UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_rx_stat, park_flags), 372UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_rx_stat, park_reason_mask), 376UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct io_uring_opaque_rx_stat, park_count), 384UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_stream_stat), 56UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct io_uring_opaque_object_stat), 32UL);
}

static void opaque_abi_namespaces(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, IORING_REGISTER_OPAQUE_STORE, 38);
	KUNIT_EXPECT_EQ(test, IORING_REGISTER_OPAQUE_RX, 40);
	KUNIT_EXPECT_EQ(test, IORING_REGISTER_OPAQUE_BLOCK, 39);
	KUNIT_EXPECT_EQ(test, IORING_OP_OPAQUE_OBJ, 65);
	KUNIT_EXPECT_EQ(test, IORING_OP_OPAQUE_OBJ_SEND, 66);
	KUNIT_EXPECT_EQ(test, IORING_OP_OPAQUE_COLLECT, 67);
	KUNIT_EXPECT_EQ(test, IORING_OP_OPAQUE_BLOCK_READ, 68);
	KUNIT_EXPECT_EQ(test, IORING_OP_OPAQUE_BLOCK_WRITE, 69);
	KUNIT_EXPECT_EQ(test, IORING_OPAQUE_OBJECT_EXTENTS, 13);
	KUNIT_EXPECT_EQ(test, IORING_OPAQUE_RECV_DATAGRAM, 14);
	KUNIT_EXPECT_EQ(test, IORING_OPAQUE_DISCARD_MULTISHOT, 15);
	KUNIT_EXPECT_EQ(test, IORING_OPAQUE_RECV_VECTOR, 16);
	KUNIT_EXPECT_EQ(test, IORING_OPAQUE_FREE_VECTOR, 17);
}

static void opaque_abi_zcrx_prefix(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, copy_count), 0UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, copy_bytes), 8UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, limbo_enter), 16UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, limbo_leave), 24UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, fallback_pages), 32UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, exhaust_count), 40UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, dgram_ref_count), 48UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, dgram_ref_bytes), 56UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, dgram_drop_csum), 64UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, dgram_drop_unsupported), 72UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, dgram_drop_gso), 80UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, dgram_drop_ranges), 88UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_stats, dgram_rq_flush), 96UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct zcrx_stats), 104UL);
	KUNIT_EXPECT_EQ(test, sizeof(struct zcrx_event_desc), 96UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_event_desc, stats_size), 24UL);
	KUNIT_EXPECT_EQ(test, offsetof(struct zcrx_event_desc, __resv2), 32UL);
	KUNIT_EXPECT_EQ(test, IORING_ZCRX_AREA_KERNEL, 1U << 1);
	KUNIT_EXPECT_EQ(test, IORING_FEAT_REGBUF_TYPES, 1U << 18);
}

static struct kunit_case opaque_abi_cases[] = {
	KUNIT_CASE(opaque_abi_config_layout),
	KUNIT_CASE(opaque_abi_rx_layout),
	KUNIT_CASE(opaque_abi_namespaces),
	KUNIT_CASE(opaque_abi_zcrx_prefix),
	{}
};

static struct kunit_suite opaque_abi_suite = {
	.name = "io_uring-opaque-abi",
	.test_cases = opaque_abi_cases,
};
kunit_test_suite(opaque_abi_suite);

MODULE_LICENSE("GPL");
