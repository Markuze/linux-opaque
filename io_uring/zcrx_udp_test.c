// SPDX-License-Identifier: GPL-2.0
/* Standalone fixtures, included by the submitted production zcrx.c. */
#include <kunit/test.h>
#include <kunit/resource.h>
#include <linux/capability.h>
#include <linux/user_namespace.h>

static bool udp_test_prerequisites(struct kunit *test)
{
	if (!io_zcrx_kmem_supported()) {
		kunit_skip(test, "MAIO unsupported by this architecture (including SHM_COLOUR)");
		return false;
	}
	return true;
}

struct udp_test_state {
	struct io_zcrx_ifq *ifq;
	struct io_zcrx_udp udp;
	struct socket *sock;
	struct sock_rx_owner owner;
	struct page *metadata, *held;
	struct io_ring_ctx ctx;
	struct io_kiocb req;
	struct io_uring_cqe cq[8];
	struct zcrx_rq_hdr rq;
	struct io_uring_zcrx_rqe rqes[2];
	bool published;
};

static void udp_test_cleanup(void *arg)
{
	struct udp_test_state *s = arg;

	if (s->published) {
		zcrx_return_buffers(s->udp.slots, s->udp.nr);
		s->udp.nr = 0;
	} else {
		io_zcrx_udp_abort(&s->udp);
	}
	if (s->held)
		io_zcrx_maio_page_put(s->ifq, s->held);
	if (s->sock) {
		lock_sock(s->sock->sk);
		spin_lock_bh(&udp_sk(s->sock->sk)->reader_queue.lock);
		WRITE_ONCE(s->sock->sk->sk_rx_owner, NULL);
		spin_unlock_bh(&udp_sk(s->sock->sk)->reader_queue.lock);
		release_sock(s->sock->sk);
		sock_release(s->sock);
	}
	if (s->metadata)
		put_page(s->metadata);
	if (s->ifq)
		io_put_zcrx_ifq(s->ifq);
}

static struct udp_test_state *udp_test_init(struct kunit *test, unsigned int pages)
{
	struct io_uring_zcrx_area_reg area = {
		.len = (u64)pages << PAGE_SHIFT,
		.flags = IORING_ZCRX_AREA_KERNEL,
	};
	struct io_uring_zcrx_ifq_reg reg = {};
	struct udp_test_state *s = kunit_kzalloc(test, sizeof(*s), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, s); /* This allocation is already managed. */
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, udp_test_cleanup, s), 0);
	s->ifq = io_zcrx_ifq_alloc(NULL, true);
	KUNIT_ASSERT_NOT_NULL(test, s->ifq);
	/* Match real ring creation: only initial-userns privilege bypasses charge.
	 * Let real area creation account its complete metadata/per-CPU allocation
	 * and existing user charge. Ambiguous allocation errors are failures.
	 */
	if (!ns_capable_noaudit(&init_user_ns, CAP_IPC_LOCK))
		s->ifq->user = get_current_user();
	if (current->mm) {
		mmgrab(current->mm);
		s->ifq->mm_account = current->mm;
	}
	s->ifq->kern_readable = true;
	s->ifq->rq.ring = &s->rq;
	s->ifq->rq.rqes = s->rqes;
	s->ifq->rq.nr_entries = ARRAY_SIZE(s->rqes);
	KUNIT_ASSERT_EQ(test, io_zcrx_create_area(s->ifq, &area, &reg), 0);
	s->metadata = alloc_page(GFP_KERNEL | __GFP_ZERO);
	KUNIT_ASSERT_NOT_NULL(test, s->metadata);
	mutex_init(&s->ctx.uring_lock);
	s->ctx.flags = IORING_SETUP_DEFER_TASKRUN;
	s->ctx.int_flags = IO_RING_F_TASK_COMPLETE;
	s->ctx.cqe_cached = s->cq;
	s->ctx.cqe_sentinel = s->cq + ARRAY_SIZE(s->cq);
	s->req.ctx = &s->ctx;
	s->req.async_data = &s->udp;
	return s;
}

KUNIT_DEFINE_ACTION_WRAPPER(udp_test_skb_put, consume_skb, struct sk_buff *);

static struct sk_buff *udp_test_skb(struct kunit *test, unsigned int len)
{
	unsigned int headers = sizeof(struct iphdr) + sizeof(struct udphdr);
	struct sk_buff *skb;

	KUNIT_ASSERT_LE(test, len, (unsigned int)IO_ZCRX_UDP_MAX_LEN);
	skb = alloc_skb(headers + len, GFP_KERNEL);
	if (!skb) {
		KUNIT_FAIL(test, "skb allocation failed");
		return NULL;
	}
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, udp_test_skb_put, skb), 0);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, sizeof(struct iphdr));
	memset(skb_put(skb, headers), 0, headers);
	skb_pull(skb, headers);
	memset(skb_put(skb, len), 0x5a, len);
	return skb;
}

static void udp_test_boundaries(struct kunit *test)
{
	const unsigned int sizes[] = {
		0, 1, min_t(unsigned int, PAGE_SIZE - 1, IO_ZCRX_UDP_MAX_LEN),
		min_t(unsigned int, PAGE_SIZE, IO_ZCRX_UDP_MAX_LEN),
		min_t(unsigned int, PAGE_SIZE + 1, IO_ZCRX_UDP_MAX_LEN), IO_ZCRX_UDP_MAX_LEN,
	};
	struct udp_test_state *s;
	unsigned int i, j;

	if (!udp_test_prerequisites(test))
		return;
	s = udp_test_init(test, DIV_ROUND_UP(IO_ZCRX_UDP_MAX_LEN, PAGE_SIZE) + 1);
	for (i = 0; i < ARRAY_SIZE(sizes); i++) {
		struct sk_buff *skb = udp_test_skb(test, sizes[i]);

		KUNIT_ASSERT_NOT_NULL(test, skb);
		memset(&s->udp, 0, sizeof(s->udp));
		KUNIT_ASSERT_EQ(test, io_zcrx_udp_stage(s->ifq, skb, 0, &s->udp), 0);
		KUNIT_EXPECT_EQ(test, s->udp.desc.reserved0, 0U);
		KUNIT_EXPECT_EQ(test, s->udp.desc.copied_bytes, sizes[i]);
		for (j = 0; j < s->udp.nr; j++) {
			u8 *data = kmap_local_page(io_zcrx_slot_page(s->udp.slots[j]));
			unsigned int k;

			for (k = 0; k < s->udp.desc.ranges[j].len && data[k] == 0x5a; k++)
				;
			kunmap_local(data);
			KUNIT_EXPECT_EQ(test, k, s->udp.desc.ranges[j].len);
		}
		io_zcrx_udp_abort(&s->udp);
	}
}

static void udp_test_rollback(struct kunit *test)
{
	struct udp_test_state *s;
	struct sk_buff *skb;
	u64 off;

	if (!udp_test_prerequisites(test))
		return;
	s = udp_test_init(test, 1);
	skb = udp_test_skb(test, 2);
	KUNIT_ASSERT_NOT_NULL(test, skb);
	KUNIT_EXPECT_EQ(test, io_zcrx_udp_stage(s->ifq, skb, 1, &s->udp), -EMSGSIZE);
	KUNIT_EXPECT_EQ(test, s->udp.nr, 0U);
	s->held = io_zcrx_maio_copy_page(s->ifq, &off);
	KUNIT_ASSERT_NOT_NULL(test, s->held);
	KUNIT_EXPECT_EQ(test, io_zcrx_udp_stage(s->ifq, skb, 0, &s->udp), -ENOBUFS);
	KUNIT_EXPECT_EQ(test, s->udp.nr, 0U);
}

static void udp_test_owner(struct udp_test_state *s, bool owned)
{
	lock_sock(s->sock->sk);
	spin_lock_bh(&udp_sk(s->sock->sk)->reader_queue.lock);
	WRITE_ONCE(s->sock->sk->sk_rx_owner, owned ? &s->owner : NULL);
	spin_unlock_bh(&udp_sk(s->sock->sk)->reader_queue.lock);
	release_sock(s->sock->sk);
}

static int udp_test_recv(struct udp_test_state *s, unsigned int limit)
{
	int ret;

	mutex_lock(&s->ctx.uring_lock);
	ret = io_zcrx_udp_recv_pinned(&s->req, s->ifq, s->sock, s->metadata, limit);
	s->published = ret >= 0;
	mutex_unlock(&s->ctx.uring_lock);
	return ret;
}

static void udp_test_modes(struct kunit *test)
{
	struct udp_test_state *s;
	struct sockaddr_in addr = { .sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	char data[2] = { 3, 9 }, result[2] = {};
	struct kvec send = { .iov_base = data, .iov_len = sizeof(data) };
	struct kvec recv = { .iov_base = result, .iov_len = sizeof(result) };
	struct msghdr msg = {}, tx = { .msg_name = &addr, .msg_namelen = sizeof(addr) };

	if (!udp_test_prerequisites(test))
		return;
	s = udp_test_init(test, 1);
	KUNIT_ASSERT_EQ(test, sock_create_kern(&init_net, AF_INET, SOCK_DGRAM,
					    IPPROTO_UDP, &s->sock), 0);
	KUNIT_ASSERT_EQ(test, kernel_bind(s->sock, (struct sockaddr_unsized *)&addr,
					  sizeof(addr)), 0);
	KUNIT_ASSERT_EQ(test, kernel_getsockname(s->sock, (struct sockaddr *)&addr),
			(int)sizeof(addr));
	KUNIT_EXPECT_EQ(test, udp_test_recv(s, 0), -EAGAIN);
	KUNIT_EXPECT_FALSE(test, udp_test_bit(ZCRX_MAPPED, s->sock->sk));
	KUNIT_ASSERT_EQ(test, kernel_sendmsg(s->sock, &tx, &send, 1, sizeof(data)), 2);
	udp_test_owner(s, true);
	KUNIT_EXPECT_EQ(test, udp_test_recv(s, 0), -EOPNOTSUPP);
	KUNIT_EXPECT_FALSE(test, udp_test_bit(ZCRX_MAPPED, s->sock->sk));
	udp_test_owner(s, false);
	KUNIT_EXPECT_EQ(test, kernel_recvmsg(s->sock, &msg, &recv, 1, sizeof(result),
					   MSG_DONTWAIT), 2);
	KUNIT_EXPECT_MEMEQ(test, result, data, sizeof(data));
	KUNIT_ASSERT_EQ(test, kernel_sendmsg(s->sock, &tx, &send, 1, sizeof(data)), 2);
	KUNIT_EXPECT_EQ(test, udp_test_recv(s, 1), -EMSGSIZE);
	KUNIT_EXPECT_FALSE(test, udp_test_bit(ZCRX_MAPPED, s->sock->sk));
	KUNIT_EXPECT_EQ(test, udp_test_recv(s, 0), 2);
	KUNIT_EXPECT_TRUE(test, udp_test_bit(ZCRX_MAPPED, s->sock->sk));
	KUNIT_EXPECT_EQ(test, s->ctx.cached_cq_tail, 1U);
	KUNIT_EXPECT_EQ(test, s->udp.desc.len, 2U);
}

static void udp_test_stats_capacity(struct kunit *test)
{
	struct io_zcrx_ifq *ifq = kunit_kzalloc(test, sizeof(*ifq), GFP_KERNEL);
	struct io_uring_zcrx_ifq_reg reg = { .rq_entries = 1 };
	struct zcrx_event_desc desc = {};
	u8 *memory = kunit_kmalloc(test, PAGE_SIZE, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, ifq);
	KUNIT_ASSERT_NOT_NULL(test, memory);
	ifq->rq_region.ptr = memory;
	ifq->rq_region.nr_pages = 1;
	desc.stats_offset = PAGE_SIZE - 16;
	KUNIT_ASSERT_EQ(test, zcrx_validate_notif_stats(ifq, &reg, &desc), 0);
	KUNIT_EXPECT_EQ(test, ifq->notif_stats_size, (size_t)16);
	ifq->maio = true;
	desc.stats_offset = PAGE_SIZE - 48;
	KUNIT_ASSERT_EQ(test, zcrx_validate_notif_stats(ifq, &reg, &desc), 0);
	KUNIT_EXPECT_EQ(test, ifq->notif_stats_size, (size_t)48);
	desc.stats_size = 104;
	KUNIT_EXPECT_EQ(test, zcrx_validate_notif_stats(ifq, &reg, &desc), -ERANGE);
	desc.stats_offset = PAGE_SIZE - 112;
	memset(memory, 0xa5, PAGE_SIZE);
	KUNIT_ASSERT_EQ(test, zcrx_validate_notif_stats(ifq, &reg, &desc), 0);
	KUNIT_EXPECT_EQ(test, ifq->notif_stats_size, (size_t)104);
	KUNIT_EXPECT_TRUE(test, mem_is_zero(memory + desc.stats_offset, 104));
	KUNIT_EXPECT_EQ(test, memory[PAGE_SIZE - 8], (u8)0xa5);
	desc.stats_size = 47;
	KUNIT_EXPECT_EQ(test, zcrx_validate_notif_stats(ifq, &reg, &desc), -EINVAL);
	desc.stats_size = 56;
	KUNIT_ASSERT_EQ(test, zcrx_validate_notif_stats(ifq, &reg, &desc), 0);
	KUNIT_EXPECT_EQ(test, ifq->notif_stats_size, (size_t)56);
	spin_lock_init(&ifq->alloc_lock);
	io_zcrx_udp_stat_add(ifq, offsetof(struct zcrx_stats, dgram_ref_bytes), 9);
	KUNIT_EXPECT_EQ(test, memory[desc.stats_offset + 56], (u8)0);
	io_zcrx_udp_stat_add(ifq, offsetof(struct zcrx_stats, dgram_ref_count), 1);
	KUNIT_EXPECT_EQ(test, ifq->notif_stats->dgram_ref_count,
			(u64)IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG));
}

static struct kunit_case udp_test_cases[] = {
	KUNIT_CASE(udp_test_boundaries),
	KUNIT_CASE(udp_test_rollback),
	KUNIT_CASE(udp_test_modes),
	KUNIT_CASE(udp_test_stats_capacity),
	{}
};

static struct kunit_suite udp_test_suite = {
	.name = "io_uring-zcrx-udp-r1",
	.test_cases = udp_test_cases,
};

kunit_test_suite(udp_test_suite);
