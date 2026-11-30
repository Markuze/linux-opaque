// SPDX-License-Identifier: GPL-2.0
/* Included in opaque_rx.c only for KUnit: no exported seam or runtime stub. */
#include <kunit/test.h>
#include <linux/mman.h>

struct rx_d5_fixture {
	struct kunit *test;
	struct io_ring_ctx *ctx;
	struct io_opaque_store store;
	struct io_opaque_rx d;
	struct io_opaque_rx_cmd cmd;
	struct io_opaque_rx_stream stream;
	struct io_opaque_rx_object object;
	struct io_opaque_rx_root roots[3];
	struct io_opaque_rx_extent extents[4];
	struct page *copies[3];
	u32 stack[3];
	struct io_uring_opaque_rx_ack ack;
	struct io_uring_opaque_rx_status status;
};

static void rx_d5_cleanup(void *arg)
{
	struct rx_d5_fixture *f = arg;
	struct io_opaque_rx_extent *e, *next;
	u32 i;

	scoped_guard(mutex, &f->ctx->uring_lock) {
		list_for_each_entry_safe(e, next, &f->object.extents, link)
			io_opaque_rx_extent_put(&f->d, e);
		if (f->cmd.record_reserved) {
			f->cmd.record_reserved = false;
			f->d.record_reservations--;
		}
		KUNIT_EXPECT_EQ(f->test, f->d.record_reservations, 0U);
	}
	for (i = 0; i < ARRAY_SIZE(f->copies); i++)
		if (f->copies[i])
			put_page(f->copies[i]);
	mutex_destroy(&f->ctx->uring_lock);
}

static struct rx_d5_fixture *rx_d5_new(struct kunit *test, u32 size)
{
	struct rx_d5_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	f->test = test;
	f->ctx = kunit_kzalloc(test, sizeof(*f->ctx), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->ctx);
	mutex_init(&f->ctx->uring_lock);
	INIT_LIST_HEAD(&f->object.extents);
	INIT_LIST_HEAD(&f->object.link);
	INIT_LIST_HEAD(&f->d.free_roots);
	INIT_LIST_HEAD(&f->d.free_extents);
	INIT_LIST_HEAD(&f->cmd.ready);
	f->store.rx = &f->d;
	f->d.ctx = f->ctx;
	f->d.store = &f->store;
	f->d.ack = &f->ack;
	f->d.ring = (void *)&f->status;
	f->d.streams = &f->stream;
	f->d.config.max_arms = 1;
	f->d.config.ring_entries = 1;
	f->d.roots = f->roots;
	f->d.copy_pages = f->copies;
	f->d.copy_stack = f->stack;
	f->d.nr_roots = ARRAY_SIZE(f->roots);
	f->d.roots_free = f->d.nr_roots;
	f->d.nr_extents = ARRAY_SIZE(f->extents);
	f->d.extents_free = f->d.nr_extents;
	f->d.roots_reserved = DIV_ROUND_UP(size, PAGE_SIZE) + 1;
	f->cmd.roots_reserved = f->d.roots_reserved;
	f->d.extents_reserved = f->d.roots_reserved + 1;
	f->cmd.extents_reserved = f->d.extents_reserved;
	f->cmd.op.store = &f->store;
	f->cmd.op.length = size;
	f->cmd.builder = &f->object;
	f->cmd.stream = &f->stream;
	f->cmd.record_reserved = true;
	f->d.record_reservations = 1;
	f->stream.domain = &f->d;
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, rx_d5_cleanup, f), 0);
	for (i = 0; i < ARRAY_SIZE(f->roots); i++) {
		list_add_tail(&f->roots[i].free, &f->d.free_roots);
		f->copies[i] = alloc_page(GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, f->copies[i]);
		f->stack[f->d.copy_free++] = i;
	}
	for (i = 0; i < ARRAY_SIZE(f->extents); i++)
		list_add_tail(&f->extents[i].link, &f->d.free_extents);
	return f;
}

static void rx_d5_skb_put(void *arg)
{
	kfree_skb(arg);
}

static void rx_d5_head(struct kunit *test)
{
	u32 cloned;

	for (cloned = 0; cloned < 2; cloned++) {
		struct rx_d5_fixture *f = rx_d5_new(test, 512);
		struct page *page = alloc_page(GFP_KERNEL);
		struct sk_buff *skb, *clone = NULL;
		struct io_opaque_rx_extent *e;
		int ret;

		KUNIT_ASSERT_NOT_NULL(test, page);
		skb = build_skb(page_address(page), PAGE_SIZE);
		if (!skb)
			put_page(page);
		KUNIT_ASSERT_NOT_NULL(test, skb);
		KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, rx_d5_skb_put, skb), 0);
		skb_reserve(skb, 32);
		memset(skb_put(skb, 64), 0x42, 64);
		if (cloned) {
			clone = skb_clone(skb, GFP_KERNEL);
			KUNIT_ASSERT_NOT_NULL(test, clone);
			KUNIT_ASSERT_EQ(test,
					kunit_add_action_or_reset(test, rx_d5_skb_put, clone), 0);
		}
		scoped_guard(mutex, &f->ctx->uring_lock)
			ret = io_opaque_rx_capture(&f->cmd, skb, 0, 64, false);
		KUNIT_ASSERT_EQ(test, ret, 64);
		e = list_first_entry(&f->object.extents, struct io_opaque_rx_extent, link);
		KUNIT_EXPECT_EQ(test, e->root->kind,
				cloned ? IO_OPAQUE_RX_COPY : IO_OPAQUE_RX_PAGE);
		KUNIT_EXPECT_EQ(test, f->d.copied_bytes, cloned ? 64ULL : 0ULL);
		if (cloned) {
			memset(skb->data, 0x5a, 64);
			kunit_release_action(test, rx_d5_skb_put, clone);
		}
		kunit_release_action(test, rx_d5_skb_put, skb);
		/* The source skb is gone: only the retained root or independent copy lives. */
		KUNIT_EXPECT_EQ(test, *((u8 *)page_address(e->root->page) + e->offset), (u8)0x42);
		KUNIT_EXPECT_EQ(test, f->d.page_gets, cloned ? 0ULL : 1ULL);
		kunit_release_action(test, rx_d5_cleanup, f);
	}
}

static void rx_d5_page_boundary(struct kunit *test)
{
	struct rx_d5_fixture *f = rx_d5_new(test, 512);
	struct page *page = alloc_pages(GFP_KERNEL | __GFP_COMP, 1);
	struct sk_buff *skb;
	int first, second;

	KUNIT_ASSERT_NOT_NULL(test, page);
	skb = build_skb(page_address(page), 2 * PAGE_SIZE);
	if (!skb)
		put_page(page);
	KUNIT_ASSERT_NOT_NULL(test, skb);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, rx_d5_skb_put, skb), 0);
	skb_reserve(skb, PAGE_SIZE - 7);
	memset(skb_put(skb, 14), 0x42, 14);
	scoped_guard(mutex, &f->ctx->uring_lock) {
		first = io_opaque_rx_capture(&f->cmd, skb, 0, 14, false);
		second = first == 7 ? io_opaque_rx_capture(&f->cmd, skb, 7, 7, false) : -EINVAL;
	}
	KUNIT_EXPECT_EQ(test, first, 7);
	KUNIT_EXPECT_EQ(test, second, 7);
	KUNIT_EXPECT_EQ(test, f->object.length, 14U);
	KUNIT_EXPECT_EQ(test, f->d.copied_bytes, 14ULL);
}

#if IS_ENABLED(CONFIG_PAGE_POOL)
static void rx_d5_pool_destroy(void *arg)
{
	page_pool_destroy(arg);
}

static void rx_d5_pool_head(struct kunit *test)
{
	struct page_pool_params params = { .pool_size = 8, .nid = NUMA_NO_NODE };
	struct page_pool *pool = page_pool_create(&params);
	struct rx_d5_fixture *f;
	struct io_opaque_rx_extent *e;
	struct page *page;
	struct sk_buff *skb;
	int ret;

	KUNIT_ASSERT_FALSE(test, IS_ERR(pool));
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, rx_d5_pool_destroy, pool), 0);
	f = rx_d5_new(test, 512);
	page = page_pool_alloc_pages(pool, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, page);
	skb = build_skb(page_address(page), PAGE_SIZE);
	if (!skb)
		page_pool_put_full_page(pool, page, false);
	KUNIT_ASSERT_NOT_NULL(test, skb);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, rx_d5_skb_put, skb), 0);
	skb_mark_for_recycle(skb);
	skb_reserve(skb, 32);
	memset(skb_put(skb, 64), 0x42, 64);
	scoped_guard(mutex, &f->ctx->uring_lock)
		ret = io_opaque_rx_capture(&f->cmd, skb, 0, 64, false);
	KUNIT_ASSERT_EQ(test, ret, 64);
	e = list_first_entry(&f->object.extents, struct io_opaque_rx_extent, link);
	KUNIT_EXPECT_EQ(test, e->root->kind, IO_OPAQUE_RX_POOL);
	kunit_release_action(test, rx_d5_skb_put, skb);
	KUNIT_EXPECT_EQ(test, *((u8 *)page_address(e->root->page) + e->offset), (u8)0x42);
	kunit_release_action(test, rx_d5_cleanup, f);
	KUNIT_EXPECT_EQ(test, f->d.page_puts, 1ULL);
	/* Root's typed pool return precedes provider destruction. */
	kunit_release_action(test, rx_d5_pool_destroy, pool);
}
#endif

static void rx_d5_budget(struct kunit *test)
{
	struct rx_d5_fixture *f = rx_d5_new(test, 256);
	struct page *page = f->copies[0];
	u32 i;
	int ret;

	scoped_guard(mutex, &f->ctx->uring_lock) {
		for (i = 0; i < 256; i++) {
			ret = io_opaque_rx_append(&f->cmd, page, 0, 1, false, false);
			KUNIT_EXPECT_EQ(test, ret, 1);
			if (ret != 1)
				return;
		}
	}
	KUNIT_EXPECT_EQ(test, f->d.copied_bytes, 254ULL);
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	KUNIT_EXPECT_EQ(test, f->d.copy_diag.captured, 256ULL);
	KUNIT_EXPECT_EQ(test, f->d.copy_diag.cause[RX_COPY_BUDGET], 254ULL);
	KUNIT_EXPECT_EQ(test, f->d.copy_diag.extent_only, 2ULL);
	KUNIT_EXPECT_EQ(test, f->d.copy_diag.both, 252ULL);
	KUNIT_EXPECT_EQ(test, f->d.copy_diag.root_only, 0ULL);
#endif
}

static void rx_d5_selective_tail(struct kunit *test)
{
	u32 small;

	if (2 * PAGE_SIZE > SZ_64K) {
		kunit_skip(test, "two-page object exceeds registration maximum");
		return;
	}
	for (small = 0; small < 2; small++) {
		struct rx_d5_fixture *f = rx_d5_new(test, 2 * PAGE_SIZE);
		struct io_opaque_rx_extent *last;
		u32 bytes = small ? 64 : PAGE_SIZE;
		int ret;

		scoped_guard(mutex, &f->ctx->uring_lock) {
			ret = io_opaque_rx_append(&f->cmd, f->copies[0], 0, 13, false, true);
			KUNIT_EXPECT_EQ(test, ret, 13);
			if (ret != 13)
				return;
			ret = io_opaque_rx_append(&f->cmd, f->copies[0], 0, bytes, false, false);
		}
		KUNIT_ASSERT_EQ(test, ret, (int)bytes);
		last = list_last_entry(&f->object.extents, struct io_opaque_rx_extent, link);
		KUNIT_EXPECT_EQ(test, last->root->kind,
				small ? IO_OPAQUE_RX_COPY : IO_OPAQUE_RX_PAGE);
		KUNIT_EXPECT_EQ(test, f->d.copied_bytes, small ? 77ULL : 13ULL);
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
		KUNIT_EXPECT_EQ(test, f->d.copy_diag.cause[RX_COPY_BUDGET],
				small ? 64ULL : 0ULL);
		KUNIT_EXPECT_EQ(test, f->d.copy_diag.root_only, small ? 64ULL : 0ULL);
		KUNIT_EXPECT_EQ(test, f->d.copy_diag.extent_only, 0ULL);
		KUNIT_EXPECT_EQ(test, f->d.copy_diag.both, 0ULL);
#endif
		kunit_release_action(test, rx_d5_cleanup, f);
	}
}

static void rx_d5_stat_park(struct kunit *test)
{
	struct rx_d5_fixture *f = rx_d5_new(test, 512);
	struct io_kiocb *req = kunit_kzalloc(test, sizeof(*req), GFP_KERNEL);
	struct io_uring_opaque_rx_stat stat;
	unsigned long addr = kunit_vm_mmap(test, NULL, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
					 MAP_PRIVATE | MAP_ANONYMOUS, 0);
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, req);
	KUNIT_ASSERT_FALSE(test, IS_ERR_VALUE(addr));
	f->d.parks = U64_MAX - 1;
	f->d.park_count[IORING_OPAQUE_RX_RESULT_RING] = U64_MAX - 1;
	scoped_guard(mutex, &f->ctx->uring_lock) {
		/* Simulated metadata publication must debit BOTH reservation owners. */
		KUNIT_EXPECT_TRUE(test, f->cmd.record_reserved);
		KUNIT_EXPECT_EQ(test, f->d.record_reservations, 1U);
		f->cmd.record_reserved = false;
		f->d.record_reservations--;
		f->d.tail++;
		KUNIT_EXPECT_EQ(test, io_opaque_rx_begin(&f->cmd), -EAGAIN);
		KUNIT_EXPECT_EQ(test, io_opaque_rx_begin(&f->cmd), -EAGAIN);
		KUNIT_EXPECT_EQ(test, f->cmd.episode, 1ULL);
		KUNIT_EXPECT_EQ(test, f->d.record_reservations, 0U);
		KUNIT_EXPECT_FALSE(test, f->d.park_count_overflow);
		f->ack.head = 1;
		ret = io_opaque_rx_begin(&f->cmd);
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (ret)
			return;
		KUNIT_EXPECT_EQ(test, f->cmd.park, (u32)IORING_OPAQUE_RX_NOT_PARKED);
		KUNIT_EXPECT_TRUE(test, f->cmd.record_reserved);
		KUNIT_EXPECT_EQ(test, f->d.record_reservations, 1U);
		f->cmd.record_reserved = false;
		f->d.record_reservations--;
		f->d.tail++;
		KUNIT_EXPECT_EQ(test, io_opaque_rx_begin(&f->cmd), -EAGAIN);
		KUNIT_EXPECT_EQ(test, f->cmd.park, (u32)IORING_OPAQUE_RX_RESULT_RING);
		KUNIT_EXPECT_EQ(test, f->cmd.episode, 2ULL);
		KUNIT_EXPECT_FALSE(test, f->cmd.record_reserved);
		KUNIT_EXPECT_EQ(test, f->d.record_reservations, 0U);
		KUNIT_EXPECT_TRUE(test, f->d.park_count_overflow);
		f->cmd.op.op = IORING_OPAQUE_STAT;
		f->cmd.op.addr = (void __user *)addr;
		f->cmd.op.length = sizeof(stat);
		req->ctx = f->ctx;
		req->async_data = &f->cmd;
		ret = io_opaque_rx_issue(req, 0);
	}
	KUNIT_ASSERT_EQ(test, ret, IOU_COMPLETE);
	KUNIT_ASSERT_EQ(test, req->cqe.res, 0);
	KUNIT_ASSERT_EQ(test, copy_from_user(&stat, (void __user *)addr, sizeof(stat)), 0UL);
	KUNIT_EXPECT_EQ(test, stat.base.size, 448U);
	KUNIT_EXPECT_EQ(test, stat.__resv, 0U);
	KUNIT_EXPECT_EQ(test, stat.__resv_park, 0U);
	KUNIT_EXPECT_EQ(test, stat.park_count[IORING_OPAQUE_RX_RESULT_RING], U64_MAX);
	KUNIT_EXPECT_EQ(test, stat.park_count[0], 0ULL);
	KUNIT_EXPECT_EQ(test, stat.park_reason_mask, BIT_ULL(IORING_OPAQUE_RX_RESULT_RING));
	KUNIT_EXPECT_EQ(test, stat.park_flags, (u32)IORING_OPAQUE_RX_PARK_OVERFLOW);
}

#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
static void rx_d5_diag_invalid(struct kunit *test)
{
	struct rx_d5_fixture *f = rx_d5_new(test, 512);

	KUNIT_EXPECT_TRUE(test, io_opaque_rx_copy_diag_valid(&f->d));
	f->d.copy_diag.captured = 1;
	f->d.copied_bytes = 1;
	f->d.copy_diag.cause[RX_COPY_UNKNOWN] = 1;
	KUNIT_EXPECT_FALSE(test, io_opaque_rx_copy_diag_valid(&f->d));
	f->d.copy_diag.cause[RX_COPY_UNKNOWN] = 0;
	f->d.copied_bytes = 0;
	f->d.copy_diag.captured = 0;
	f->d.copy_diag.overflow = true;
	KUNIT_EXPECT_FALSE(test, io_opaque_rx_copy_diag_valid(&f->d));
	f->d.copy_diag.overflow = false;
	f->d.close_discarded = 1;
	/* Accounting validity says nothing about loss-free close/discard. */
	KUNIT_EXPECT_TRUE(test, io_opaque_rx_copy_diag_valid(&f->d));
}
#endif

static void rx_d5_jumbo_budget(struct kunit *test)
{
	/* 834B tail + 7 * (4018 + 4096 + 834) + 2066B = 65536B across 23 distinct pages. */
	static const u32 segs[23] = {
		834,
		4018, 4096, 834,
		4018, 4096, 834,
		4018, 4096, 834,
		4018, 4096, 834,
		4018, 4096, 834,
		4018, 4096, 834,
		4018, 4096, 834,
		2066,
	};
	u32 budget = io_opaque_rx_root_budget(SZ_64K);
	struct io_ring_ctx *ctx;
	struct io_opaque_store *store;
	struct io_opaque_rx *d;
	struct io_opaque_rx_cmd *cmd;
	struct io_opaque_rx_stream *stream;
	struct io_opaque_rx_object *object;
	struct io_opaque_rx_root *roots;
	struct io_opaque_rx_extent *extents, *e, *next;
	struct page **src_pages;
	struct io_uring_opaque_rx_ack *ack;
	struct io_uring_opaque_rx_status *status;
	u32 i;
	int ret;

	KUNIT_ASSERT_GE(test, budget, 23U);
	ctx = kunit_kzalloc(test, sizeof(*ctx), GFP_KERNEL);
	store = kunit_kzalloc(test, sizeof(*store), GFP_KERNEL);
	d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	stream = kunit_kzalloc(test, sizeof(*stream), GFP_KERNEL);
	object = kunit_kzalloc(test, sizeof(*object), GFP_KERNEL);
	roots = kunit_kcalloc(test, budget, sizeof(*roots), GFP_KERNEL);
	extents = kunit_kcalloc(test, budget + 1, sizeof(*extents), GFP_KERNEL);
	src_pages = kunit_kcalloc(test, ARRAY_SIZE(segs), sizeof(*src_pages), GFP_KERNEL);
	ack = kunit_kzalloc(test, sizeof(*ack), GFP_KERNEL);
	status = kunit_kzalloc(test, sizeof(*status), GFP_KERNEL);
	KUNIT_ASSERT_TRUE(test, ctx && store && d && cmd && stream && object &&
			  roots && extents && src_pages && ack && status);

	mutex_init(&ctx->uring_lock);
	INIT_LIST_HEAD(&object->extents);
	INIT_LIST_HEAD(&object->link);
	INIT_LIST_HEAD(&d->free_roots);
	INIT_LIST_HEAD(&d->free_extents);
	INIT_LIST_HEAD(&cmd->ready);
	store->rx = d;
	d->ctx = ctx;
	d->store = store;
	d->ack = ack;
	d->ring = (void *)status;
	d->streams = stream;
	d->config.max_arms = 1;
	d->config.ring_entries = 1;
	d->roots = roots;
	d->nr_roots = budget;
	d->roots_free = budget;
	d->nr_extents = budget + 1;
	d->extents_free = budget + 1;
	d->roots_reserved = budget;
	cmd->roots_reserved = budget;
	d->extents_reserved = budget + 1;
	cmd->extents_reserved = budget + 1;
	cmd->op.store = store;
	cmd->op.length = SZ_64K;
	cmd->builder = object;
	cmd->stream = stream;
	cmd->record_reserved = true;
	d->record_reservations = 1;
	stream->domain = d;

	for (i = 0; i < budget; i++)
		list_add_tail(&roots[i].free, &d->free_roots);
	for (i = 0; i < budget + 1; i++)
		list_add_tail(&extents[i].link, &d->free_extents);
	for (i = 0; i < ARRAY_SIZE(segs); i++) {
		src_pages[i] = alloc_page(GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, src_pages[i]);
	}

	scoped_guard(mutex, &ctx->uring_lock) {
		for (i = 0; i < ARRAY_SIZE(segs); i++) {
			ret = io_opaque_rx_append(cmd, src_pages[i], 0, segs[i], false, false);
			KUNIT_EXPECT_EQ(test, ret, (int)segs[i]);
			if (ret != (int)segs[i])
				break;
		}
		KUNIT_EXPECT_EQ(test, d->copied_bytes, 0ULL);
		KUNIT_EXPECT_EQ(test, cmd->nr_ready, 1U);
		KUNIT_EXPECT_EQ(test, object->length, (u32)SZ_64K);
		KUNIT_EXPECT_EQ(test, object->nr, (u32)ARRAY_SIZE(segs));
		list_for_each_entry_safe(e, next, &object->extents, link)
			io_opaque_rx_extent_put(d, e);
		list_del_init(&object->link);
		if (cmd->record_reserved) {
			cmd->record_reserved = false;
			d->record_reservations--;
		}
	}

	for (i = 0; i < ARRAY_SIZE(segs); i++)
		put_page(src_pages[i]);
	mutex_destroy(&ctx->uring_lock);
}

static struct kunit_case rx_d5_cases[] = {
	KUNIT_CASE(rx_d5_head),
	KUNIT_CASE(rx_d5_page_boundary),
#if IS_ENABLED(CONFIG_PAGE_POOL)
	KUNIT_CASE(rx_d5_pool_head),
#endif
	KUNIT_CASE(rx_d5_budget),
	KUNIT_CASE(rx_d5_selective_tail),
	KUNIT_CASE(rx_d5_stat_park),
#if IS_ENABLED(CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG)
	KUNIT_CASE(rx_d5_diag_invalid),
#endif
	KUNIT_CASE(rx_d5_jumbo_budget),
	{}
};

static struct kunit_suite rx_d5_suite = {
	.name = "io_uring-opaque-rx-d5",
	.test_cases = rx_d5_cases,
};

kunit_test_suite(rx_d5_suite);
