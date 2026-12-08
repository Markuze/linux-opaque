// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/dma-map-ops.h>
#include <linux/mm.h>
#include <linux/nospec.h>
#include <linux/io_uring.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/skbuff_ref.h>
#include <linux/anon_inodes.h>
#include <linux/security.h>

#include <net/page_pool/helpers.h>
#include <net/page_pool/memory_provider.h>
#include <net/netlink.h>
#include <net/netdev_queues.h>
#include <net/netdev_rx_queue.h>
#include <net/tcp.h>
#include <net/rps.h>
#include <net/udp.h>

#include <trace/events/page_pool.h>

#include <uapi/linux/io_uring.h>

#include "io_uring.h"
#include "kbuf.h"
#include "memmap.h"
#include "zcrx.h"
#include "rsrc.h"

#define ZCRX_MAX_FRAGS_PER_PAGE MAX(PAGE_SIZE / 1024, 1)
/*
 * We need a reasonable limit to be able to fill in 64 entries on average
 * for 1500 byte MTU. Over-estimate it to keep it pow2.
 */
#define ZCRX_REFILL_CAP MIN(64 * ZCRX_MAX_FRAGS_PER_PAGE, 1024)

#define IO_ZCRX_AREA_SUPPORTED_FLAGS	(IORING_ZCRX_AREA_DMABUF |\
					 IORING_ZCRX_AREA_KERNEL)
#define ZCRX_MAX_AREAS			1024

static inline u32 zcrx_next_area_id(struct io_zcrx_ifq *zcrx)
{
	return zcrx->nr_areas;
}

/* The offset that maps the area of a MAIO instance, for this ring's zcrx id. */
static inline u64 zcrx_area_mmap_offset(u32 zcrx_id)
{
	return IORING_MAP_OFF_ZCRX_AREA + ((u64)zcrx_id << IORING_OFF_ZCRX_SHIFT);
}

static inline struct io_zcrx_area *io_zcrx_iov_to_area(const struct net_iov *niov)
{
	struct net_iov_area *owner = net_iov_owner(niov);

	return container_of(owner, struct io_zcrx_area, nia);
}

static bool zcrx_set_ring_ctx(struct io_zcrx_ifq *zcrx,
			      struct io_ring_ctx *ctx)
{
	guard(spinlock_bh)(&zcrx->ctx_lock);
	zcrx_diag(zcrx_diag_ptr(zcrx), CTX_SET_LOCK, 0);
	if (zcrx->master_ctx)
		return false;
	zcrx_diag_do(zcrx_diag_ptr(zcrx), CTX_REF_GET, percpu_ref_get(&ctx->refs));
	zcrx->master_ctx = ctx;
	return true;
}

static inline struct io_zcrx_slot io_zcrx_niov_slot(const struct net_iov *niov)
{
	return (struct io_zcrx_slot){
		.area	= io_zcrx_iov_to_area(niov),
		.idx	= net_iov_idx(niov),
	};
}

/* The first page of a slot. A slot of a kernel area is one page. */
static inline struct page *io_zcrx_slot_page(struct io_zcrx_slot slot)
{
	struct io_zcrx_area *area = slot.area;
	unsigned int slot_pages_shift;

	lockdep_assert(!area->mem.is_dmabuf);

	slot_pages_shift = area->ifq->niov_shift - PAGE_SHIFT;
	return area->mem.pages[slot.idx << slot_pages_shift];
}

static inline netmem_ref io_zcrx_slot_netmem(struct io_zcrx_slot slot)
{
	if (slot.area->mem.is_kernel)
		return page_to_netmem(slot.area->mem.pages[slot.idx]);
	return net_iov_to_netmem(&slot.area->nia.niovs[slot.idx]);
}

static inline atomic_t *io_zcrx_slot_uref(struct io_zcrx_slot slot)
{
	return &slot.area->user_refs[slot.idx];
}

/*
 * The zcrx offset of byte @off of a slot: the area token in the top bits and
 * the byte offset in the area below it. The slot index shifts in 64 bits,
 * because an area can hold more than 4 GiB.
 */
static inline u64 io_zcrx_slot_off(const struct io_zcrx_ifq *ifq,
				   struct io_zcrx_slot slot, u32 off)
{
	return zcrx_area_id_to_token(slot.area->area_id) +
	       ((u64)slot.idx << ifq->niov_shift) + off;
}

static int io_area_max_shift(struct io_zcrx_mem *mem)
{
	struct sg_table *sgt = mem->sgt;
	struct scatterlist *sg;
	unsigned shift = -1U;
	unsigned i;

	for_each_sgtable_dma_sg(sgt, sg, i)
		shift = min(shift, __ffs(sg_dma_len(sg)));
	return shift;
}

static int io_populate_area_dma(struct io_zcrx_ifq *ifq,
				struct io_zcrx_area *area)
{
	unsigned niov_size = 1U << ifq->niov_shift;
	struct sg_table *sgt = area->mem.sgt;
	struct scatterlist *sg;
	unsigned i, niov_idx = 0;

	for_each_sgtable_dma_sg(sgt, sg, i) {
		dma_addr_t dma = sg_dma_address(sg);
		unsigned long sg_len = sg_dma_len(sg);

		if (WARN_ON_ONCE(sg_len % niov_size))
			return -EINVAL;

		while (sg_len && niov_idx < area->nia.num_niovs) {
			struct net_iov *niov = &area->nia.niovs[niov_idx];

			if (net_mp_niov_set_dma_addr(niov, dma))
				return -EFAULT;
			sg_len -= niov_size;
			dma += niov_size;
			niov_idx++;
		}
	}

	if (WARN_ON_ONCE(niov_idx != area->nia.num_niovs))
		return -EFAULT;
	return 0;
}

static void io_unmap_dmabuf(struct io_zcrx_mem *mem)
{
	if (!IS_ENABLED(CONFIG_DMA_SHARED_BUFFER))
		return;
	if (mem->sgt)
		dma_buf_unmap_attachment_unlocked(mem->attach, mem->sgt,
						  DMA_FROM_DEVICE);
	if (mem->attach)
		dma_buf_detach(mem->dmabuf, mem->attach);
	mem->sgt = NULL;
	mem->attach = NULL;
}

static void io_release_dmabuf(struct io_zcrx_mem *mem)
{
	if (!IS_ENABLED(CONFIG_DMA_SHARED_BUFFER))
		return;
	if (mem->dmabuf)
		dma_buf_put(mem->dmabuf);
	mem->dmabuf = NULL;
}

static int io_import_dmabuf(struct io_zcrx_ifq *ifq,
			    struct io_zcrx_mem *mem,
			    const struct io_uring_zcrx_area_reg *area_reg)
{
	unsigned long off = (unsigned long)area_reg->addr;
	unsigned long len = (unsigned long)area_reg->len;
	unsigned long total_size = 0;
	struct scatterlist *sg;
	int dmabuf_fd = area_reg->dmabuf_fd;
	int i, ret;

	if (!ifq->dev)
		return -EINVAL;
	if (off)
		return -EINVAL;
	if (!IS_ENABLED(CONFIG_DMA_SHARED_BUFFER))
		return -EINVAL;

	mem->is_dmabuf = true;
	mem->dmabuf = dma_buf_get(dmabuf_fd);
	if (IS_ERR(mem->dmabuf)) {
		ret = PTR_ERR(mem->dmabuf);
		mem->dmabuf = NULL;
		goto err;
	}

	mem->attach = dma_buf_attach(mem->dmabuf, ifq->dev);
	if (IS_ERR(mem->attach)) {
		ret = PTR_ERR(mem->attach);
		mem->attach = NULL;
		goto err;
	}

	mem->sgt = dma_buf_map_attachment_unlocked(mem->attach, DMA_FROM_DEVICE);
	if (IS_ERR(mem->sgt)) {
		ret = PTR_ERR(mem->sgt);
		mem->sgt = NULL;
		goto err;
	}

	for_each_sgtable_dma_sg(mem->sgt, sg, i)
		total_size += sg_dma_len(sg);

	if (total_size != len) {
		ret = -EINVAL;
		goto err;
	}

	mem->size = len;
	return 0;
err:
	io_unmap_dmabuf(mem);
	io_release_dmabuf(mem);
	return ret;
}

static unsigned long io_count_account_pages(struct page **pages, unsigned nr_pages)
{
	struct folio *last_folio = NULL;
	unsigned long res = 0;
	int i;

	for (i = 0; i < nr_pages; i++) {
		struct folio *folio = page_folio(pages[i]);

		if (folio == last_folio)
			continue;
		last_folio = folio;
		res += folio_nr_pages(folio);
	}
	return res;
}

static int io_import_umem(struct io_zcrx_ifq *ifq,
			  struct io_zcrx_mem *mem,
			  const struct io_uring_zcrx_area_reg *area_reg)
{
	struct page **pages;
	int nr_pages, ret;
	bool mapped = false;

	if (area_reg->dmabuf_fd)
		return -EINVAL;
	if (!area_reg->addr)
		return -EFAULT;
	pages = io_pin_pages((unsigned long)area_reg->addr, area_reg->len,
				   &nr_pages);
	if (IS_ERR(pages))
		return PTR_ERR(pages);

	ret = sg_alloc_table_from_pages(&mem->page_sg_table, pages, nr_pages,
					0, (unsigned long)nr_pages << PAGE_SHIFT,
					GFP_KERNEL_ACCOUNT);
	if (ret)
		goto out_err;

	if (ifq->dev) {
		ret = dma_map_sgtable(ifq->dev, &mem->page_sg_table,
				      DMA_FROM_DEVICE, IO_DMA_ATTR);
		if (ret < 0)
			goto out_err;
		mapped = true;
	}

	mem->account_pages = io_count_account_pages(pages, nr_pages);
	ret = io_account_mem(ifq->user, ifq->mm_account, mem->account_pages);
	if (ret < 0) {
		mem->account_pages = 0;
		goto out_err;
	}

	mem->sgt = &mem->page_sg_table;
	mem->pages = pages;
	mem->nr_folios = nr_pages;
	mem->size = area_reg->len;
	return ret;
out_err:
	if (mapped)
		dma_unmap_sgtable(ifq->dev, &mem->page_sg_table,
				  DMA_FROM_DEVICE, IO_DMA_ATTR);
	sg_free_table(&mem->page_sg_table);
	unpin_user_pages(pages, nr_pages);
	kvfree(pages);
	return ret;
}

static void io_release_area_mem(struct io_zcrx_area *area)
{
	struct io_zcrx_mem *mem = &area->mem;

	if (mem->is_dmabuf) {
		io_release_dmabuf(mem);
	} else if (mem->is_kernel) {
		io_zcrx_kmem_release(area);
	} else if (mem->pages) {
		unpin_user_pages(mem->pages, mem->nr_folios);
		sg_free_table(mem->sgt);
		kvfree(mem->pages);
	}
	mem->pages = IO_URING_PTR_POISON;
	mem->sgt = IO_URING_PTR_POISON;
}

static int io_import_area(struct io_zcrx_ifq *ifq,
			  struct io_zcrx_mem *mem,
			  const struct io_uring_zcrx_area_reg *area_reg)
{
	int ret;

	if (area_reg->flags & ~IO_ZCRX_AREA_SUPPORTED_FLAGS)
		return -EINVAL;
	if (area_reg->rq_area_token)
		return -EINVAL;
	if (area_reg->mmap_offset || area_reg->__resv2)
		return -EINVAL;

	/* A MAIO instance has a kernel area, and only a MAIO instance has one. */
	if (!!(area_reg->flags & IORING_ZCRX_AREA_KERNEL) != ifq->maio)
		return -EINVAL;
	if (ifq->maio) {
		if ((area_reg->flags & IORING_ZCRX_AREA_DMABUF) ||
		    area_reg->addr || area_reg->dmabuf_fd)
			return -EINVAL;
		ret = io_validate_user_buf_range(0, area_reg->len);
		if (ret)
			return ret;
		if (area_reg->len & ~PAGE_MASK)
			return -EINVAL;
		return io_zcrx_kmem_import(ifq, mem, area_reg);
	}

	ret = io_validate_user_buf_range(area_reg->addr, area_reg->len);
	if (ret)
		return ret;
	if (area_reg->addr & ~PAGE_MASK || area_reg->len & ~PAGE_MASK)
		return -EINVAL;

	if (area_reg->flags & IORING_ZCRX_AREA_DMABUF)
		return io_import_dmabuf(ifq, mem, area_reg);
	return io_import_umem(ifq, mem, area_reg);
}

static void __io_zcrx_unmap_area(struct io_zcrx_ifq *ifq,
				struct io_zcrx_area *area)
{
	int i;

	lockdep_assert_held(&ifq->pp_lock);

	if (!area || !area->is_mapped)
		return;
	if (area->mem.is_kernel) {
		io_zcrx_kmem_unmap(ifq, area);
		return;
	}
	area->is_mapped = false;

	if (area->nia.niovs) {
		for (i = 0; i < area->nia.num_niovs; i++)
			net_mp_niov_set_dma_addr(&area->nia.niovs[i], 0);
	}

	if (area->mem.is_dmabuf) {
		io_unmap_dmabuf(&area->mem);
	} else {
		dma_unmap_sgtable(ifq->dev, &area->mem.page_sg_table,
				  DMA_FROM_DEVICE, IO_DMA_ATTR);
	}
}

static void io_zcrx_unmap_areas(struct io_zcrx_ifq *ifq)
{
	unsigned area_idx;

	lockdep_assert_held(&ifq->pp_lock);

	for (area_idx = 0; area_idx < ifq->nr_areas; area_idx++)
		__io_zcrx_unmap_area(ifq, ifq->areas[area_idx]);
}

static void zcrx_sync_for_device(struct page_pool *pp, struct io_zcrx_ifq *zcrx,
				 netmem_ref *netmems, unsigned nr)
{
#if defined(CONFIG_HAS_DMA) && defined(CONFIG_DMA_NEED_SYNC)
	struct device *dev = pp->p.dev;
	unsigned i, niov_size;
	dma_addr_t dma_addr;

	if (!dma_dev_need_sync(dev))
		return;
	niov_size = 1U << zcrx->niov_shift;

	for (i = 0; i < nr; i++) {
		dma_addr = page_pool_get_dma_addr_netmem(netmems[i]);
		__dma_sync_single_for_device(dev, dma_addr + pp->p.offset,
					     niov_size, pp->p.dma_dir);
	}
#endif
}

#define IO_RQ_MAX_ENTRIES		32768

#define IO_SKBS_PER_CALL_LIMIT	20

struct io_zcrx_args {
	struct io_kiocb		*req;
	struct io_zcrx_ifq	*ifq;
	unsigned		nr_skbs;
	bool			stopped_early;
};

static const struct memory_provider_ops io_uring_pp_zc_ops;

static bool io_zcrx_put_uref(struct io_zcrx_slot slot, unsigned int refs)
{
	atomic_t *uref = io_zcrx_slot_uref(slot);
	int old;

	old = zcrx_diag_read(zcrx_diag_ptr(slot.area->ifq), UREF_READ, atomic_read(uref));
	do {
		if (unlikely(old < refs))
			return false;
	} while (!zcrx_diag_result(zcrx_diag_ptr(slot.area->ifq), UREF_CAS,
				    atomic_try_cmpxchg(uref, &old, old - refs)));

	return true;
}

static void io_zcrx_get_uref(struct io_zcrx_slot slot)
{
	zcrx_diag_do(zcrx_diag_ptr(slot.area->ifq), UREF_GET,
		     atomic_inc(io_zcrx_slot_uref(slot)));
}

static void io_fill_zcrx_offsets(struct io_uring_zcrx_offsets *offsets)
{
	offsets->head = offsetof(struct zcrx_rq_hdr, head);
	offsets->tail = offsetof(struct zcrx_rq_hdr, tail);
	offsets->rqes = ALIGN(sizeof(struct zcrx_rq_hdr), L1_CACHE_BYTES);
}

struct io_zcrx_import_rq {
	struct io_mapped_region		rq_region;
	struct user_struct		*user;
	struct zcrx_rq			rq;
};

static int io_allocate_rbuf_ring_to(struct io_ring_ctx *ctx,
				    struct io_mapped_region *rq_region,
				    struct zcrx_rq *rq,
				    struct io_uring_zcrx_ifq_reg *reg,
				    struct io_uring_region_desc *rd,
				    u32 id)
{
	u64 mmap_offset;
	size_t off, size;
	void *ptr;
	int ret;

	io_fill_zcrx_offsets(&reg->offsets);
	off = reg->offsets.rqes;
	size = off + sizeof(struct io_uring_zcrx_rqe) * reg->rq_entries;
	if (size > rd->size)
		return -EINVAL;

	mmap_offset = IORING_MAP_OFF_ZCRX_REGION;
	mmap_offset += (u64)id << IORING_OFF_ZCRX_SHIFT;

	ret = io_create_region(ctx->user, rq_region, rd, mmap_offset);
	if (ret < 0)
		return ret;

	ptr = io_region_get_ptr(rq_region);
	rq->ring = (struct zcrx_rq_hdr *)ptr;
	rq->rqes = (struct io_uring_zcrx_rqe *)(ptr + off);

	memset(rq->ring, 0, sizeof(*rq->ring));
	return 0;
}

static int io_allocate_rbuf_ring(struct io_ring_ctx *ctx,
				 struct io_zcrx_ifq *ifq,
				 struct io_uring_zcrx_ifq_reg *reg,
				 struct io_uring_region_desc *rd,
				 u32 id)
{
	return io_allocate_rbuf_ring_to(ctx, &ifq->rq_region, &ifq->rq,
					reg, rd, id);
}

static void zcrx_free_import_rq(struct io_zcrx_import_rq *irq)
{
	if (!irq)
		return;
	io_free_region(irq->user, &irq->rq_region);
	free_uid(irq->user);
	irq->rq.ring = IO_URING_PTR_POISON;
	irq->rq.rqes = IO_URING_PTR_POISON;
	kfree(irq);
}

static void io_free_rbuf_ring(struct io_zcrx_ifq *ifq)
{
	io_free_region(ifq->user, &ifq->rq_region);
	ifq->rq.ring = IO_URING_PTR_POISON;
	ifq->rq.rqes = IO_URING_PTR_POISON;
	ifq->notif_stats = IO_URING_PTR_POISON;
}

static void io_zcrx_free_area(struct io_zcrx_ifq *ifq,
			      struct io_zcrx_area *area)
{
	if (WARN_ON_ONCE(area->is_mapped))
		return;
	io_zcrx_diag_area(ifq, NULL);
	zcrx_diag(zcrx_diag_ptr(ifq), AREA_FREE, 0);
	io_release_area_mem(area);

	if (area->mem.account_pages)
		io_unaccount_mem(ifq->user, ifq->mm_account,
				 area->mem.account_pages);

	if (area->kmem)
		io_zcrx_kmem_free_area(area);
	kvfree(area->freelist);
	kvfree(area->nia.niovs);
	kvfree(area->user_refs);
	kfree(area);
}

static struct io_zcrx_area **io_zcrx_area_array_alloc(struct io_zcrx_area *area,
						     unsigned int nr)
{
	return kmalloc_objs(struct io_zcrx_area *, nr, GFP_KERNEL_ACCOUNT | __GFP_ZERO);
}

static int io_zcrx_append_area(struct io_zcrx_ifq *ifq,
				struct io_zcrx_area *area)
{
	bool kern_readable = !area->mem.is_dmabuf;
	struct io_zcrx_area **areas, **old_areas;
	unsigned old_nr;

	if (ifq->kern_readable != kern_readable)
		return -EINVAL;
	if (ifq->nr_areas + 1 > ZCRX_MAX_AREAS)
		return -EINVAL;

	old_areas = ifq->areas;
	old_nr = ifq->nr_areas;

	areas = io_zcrx_area_array_alloc(area, old_nr + 1);
	if (!areas)
		return -ENOMEM;
	if (old_areas)
		memcpy(areas, old_areas, old_nr * sizeof(areas[0]));
	areas[old_nr] = area;

	scoped_guard(spinlock_bh, &ifq->rq.lock) {
		zcrx_diag(zcrx_diag_ptr(ifq), AREA_APPEND_RQ_LOCK, 0);
		guard(spinlock_bh)(&ifq->alloc_lock);
		zcrx_diag(zcrx_diag_ptr(ifq), AREA_APPEND_ALLOC_LOCK, 0);
		ifq->areas = areas;
		ifq->nr_areas = old_nr + 1;
	}
	kfree(old_areas);
	return 0;
}

static int __zcrx_create_area(struct io_zcrx_ifq *ifq,
			       struct io_uring_zcrx_area_reg *area_reg,
			       u32 rx_buf_len)
{
	int buf_size_shift = PAGE_SHIFT;
	struct io_zcrx_area *area;
	unsigned nr_iovs;
	int i, ret;

	lockdep_assert_held(&ifq->pp_lock);

	if (rx_buf_len) {
		if (!is_power_of_2(rx_buf_len) || rx_buf_len < PAGE_SIZE)
			return -EINVAL;
		buf_size_shift = ilog2(rx_buf_len);
	}
	if (ifq->niov_shift && ifq->niov_shift != buf_size_shift)
		return -EINVAL;
	/* A slot of a kernel area is one page. */
	if (ifq->maio && buf_size_shift != PAGE_SHIFT)
		return -EINVAL;
	if (!ifq->dev && buf_size_shift != PAGE_SHIFT)
		return -EOPNOTSUPP;

	ret = -ENOMEM;
	area = kzalloc_obj(*area);
	if (!area)
		goto err;
	area->ifq = ifq;

	ret = io_import_area(ifq, &area->mem, area_reg);
	if (ret)
		goto err;
	if (ifq->dev)
		area->is_mapped = true;

	if (ifq->dev && buf_size_shift > io_area_max_shift(&area->mem)) {
		ret = -ERANGE;
		goto err;
	}

	ifq->niov_shift = buf_size_shift;
	nr_iovs = area->mem.size >> ifq->niov_shift;
	area->nia.num_niovs = nr_iovs;

	ret = -ENOMEM;
	/* The slots of a kernel area are the pages of the area. */
	if (!area->mem.is_kernel) {
		area->nia.niovs = kvmalloc_objs(area->nia.niovs[0], nr_iovs,
						GFP_KERNEL_ACCOUNT | __GFP_ZERO);
		if (!area->nia.niovs)
			goto err;
	}

	area->freelist = kvmalloc_objs(area->freelist[0], nr_iovs,
				       GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	if (!area->freelist)
		goto err;

	area->user_refs = kvmalloc_objs(area->user_refs[0], nr_iovs,
					GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	if (!area->user_refs)
		goto err;

	for (i = 0; i < nr_iovs; i++) {
		if (!area->mem.is_kernel)
			net_iov_init(&area->nia.niovs[i], &area->nia,
				     NET_IOV_IOURING);
		area->freelist[i] = i;
		zcrx_diag_do(zcrx_diag_ptr(ifq), UREF_INIT, atomic_set(&area->user_refs[i], 0));
	}

	if (area->mem.is_kernel) {
		ret = io_zcrx_kmem_init_area(area);
		if (ret)
			goto err;
	}

	if (ifq->dev) {
		ret = io_populate_area_dma(ifq, area);
		if (ret)
			goto err;
	}

	if (!area->mem.is_kernel)
		area->free_count = nr_iovs;
	/* we're only supporting one area per ifq for now */
	area->area_id = zcrx_next_area_id(ifq);
	area_reg->rq_area_token = zcrx_area_id_to_token(area->area_id);

	ret = io_zcrx_append_area(ifq, area);
	if (!ret) {
		io_zcrx_diag_area(ifq, area->kmem ? area : NULL);
		return 0;
	}
err:
	zcrx_diag(zcrx_diag_ptr(ifq), AREA_ERROR, 0);
	if (area) {
		__io_zcrx_unmap_area(ifq, area);
		io_zcrx_free_area(ifq, area);
	}
	return ret;
}

static int io_zcrx_create_area(struct io_zcrx_ifq *ifq,
			       struct io_uring_zcrx_area_reg *area_reg,
			       struct io_uring_zcrx_ifq_reg *reg)
{
	zcrx_diag_migrate_begin(zcrx_diag_ptr(ifq));
	guard(mutex)(&ifq->pp_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), AREA_CREATE_LOCK, 0);
	zcrx_diag_migrate_end(zcrx_diag_ptr(ifq));
	return __zcrx_create_area(ifq, area_reg, reg->rx_buf_len);
}

static struct io_zcrx_ifq *io_zcrx_ifq_alloc(struct io_ring_ctx *ctx, bool maio)
{
	struct io_zcrx_ifq *ifq;

	ifq = kzalloc_obj(*ifq);
	if (!ifq)
		return NULL;
	ifq->maio = maio;
	if (io_zcrx_diag_alloc(ifq)) {
		kfree(ifq);
		return NULL;
	}
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	ifq->rq.diag = ifq->diag;
#endif

	ifq->if_rxq = -1;
	zcrx_diag_do(zcrx_diag_ptr(ifq), CTX_LOCK_INIT, spin_lock_init(&ifq->ctx_lock));
	zcrx_diag_do(zcrx_diag_ptr(ifq), RQ_LOCK_INIT, spin_lock_init(&ifq->rq.lock));
	zcrx_diag_do(zcrx_diag_ptr(ifq), ALLOC_LOCK_INIT, spin_lock_init(&ifq->alloc_lock));
	zcrx_diag_do(zcrx_diag_ptr(ifq), PP_LOCK_INIT, mutex_init(&ifq->pp_lock));
	zcrx_diag_do(zcrx_diag_ptr(ifq), IFQ_REFS_INIT, refcount_set(&ifq->refs, 1));
	zcrx_diag_do(zcrx_diag_ptr(ifq), IFQ_USERS_INIT, refcount_set(&ifq->user_refs, 1));
	zcrx_diag_do(zcrx_diag_ptr(ifq), MAIO_USERS_INIT, refcount_set(&ifq->maio_users, 1));
	return ifq;
}

static void io_zcrx_drop_netdev(struct io_zcrx_ifq *ifq)
{
	lockdep_assert_held(&ifq->pp_lock);

	if (!ifq->netdev)
		return;
	netdev_put(ifq->netdev, &ifq->netdev_tracker);
	ifq->netdev = NULL;
}

/*
 * Remove the provider of a MAIO instance from the receive queues that have
 * it. Each queue stops, drops its pool of area pages and starts again with
 * an ordinary pool. The caller holds the netdev lock.
 */
static void zcrx_close_maio_queues(struct net_device *netdev,
				   struct io_zcrx_ifq *ifq,
				   const struct pp_memory_provider_params *p)
{
	unsigned int i;

	for (i = 0; i < ifq->nr_rxq; i++) {
		/* The core refuses to remove a queue that has a provider. */
		if (WARN_ON_ONCE(i >= netdev->real_num_rx_queues))
			break;
		netif_mp_close_rxq(netdev, i, p);
	}
	ifq->nr_rxq = 0;
}

static void io_close_queue(struct io_zcrx_ifq *ifq)
{
	struct net_device *netdev;
	netdevice_tracker netdev_tracker;
	struct pp_memory_provider_params p = {
		.mp_ops = ifq->maio ? &io_uring_pp_maio_ops : &io_uring_pp_zc_ops,
		.mp_priv = ifq,
		.flags = ifq->maio ? PP_MP_F_READABLE : 0,
	};

	zcrx_diag_migrate_begin(zcrx_diag_ptr(ifq));
	scoped_guard(mutex, &ifq->pp_lock) {
		zcrx_diag(zcrx_diag_ptr(ifq), QUEUE_CLOSE_LOCK, 0);
		zcrx_diag_migrate_end(zcrx_diag_ptr(ifq));
		netdev = ifq->netdev;
		netdev_tracker = ifq->netdev_tracker;
		ifq->netdev = NULL;
	}

	if (netdev) {
		netdev_lock(netdev);
		if (ifq->maio)
			zcrx_close_maio_queues(netdev, ifq, &p);
		else if (ifq->if_rxq != -1)
			netif_mp_close_rxq(netdev, ifq->if_rxq, &p);

		/*
		 * A driver can take a provider off a queue and leave the
		 * buffers that its pool posted in the ring, and virtio_net
		 * does. A MAIO area stays mapped until the last pool is gone,
		 * see io_zcrx_ifq_free().
		 */
		if (!ifq->maio) {
			guard(mutex)(&ifq->pp_lock);
			io_zcrx_unmap_areas(ifq);
		}
		netdev_unlock(netdev);
		netdev_put(netdev, &netdev_tracker);
	}
	ifq->if_rxq = -1;
	/* The device may have dropped the provider itself, see io_pp_uninstall(). */
	ifq->nr_rxq = 0;
}

static void io_zcrx_ifq_free(struct io_zcrx_ifq *ifq)
{
	int i;

	if (WARN_ON_ONCE(ifq->if_rxq != -1 || ifq->nr_rxq))
		return;
	if (WARN_ON_ONCE(ifq->netdev != NULL))
		return;
	if (WARN_ON_ONCE(ifq->master_ctx))
		return;

	/*
	 * Every page pool of the instance is gone: each held a reference. No
	 * ring of a device holds a page of a MAIO area any more, so its DMA
	 * mapping can go now.
	 */
	if (ifq->maio) {
		zcrx_diag_migrate_begin(zcrx_diag_ptr(ifq));
		guard(mutex)(&ifq->pp_lock);
		zcrx_diag(zcrx_diag_ptr(ifq), FINAL_UNMAP_LOCK, 0);
		zcrx_diag_migrate_end(zcrx_diag_ptr(ifq));
		io_zcrx_unmap_areas(ifq);
	}
	for (i = 0; i < ifq->nr_areas; i++)
		io_zcrx_free_area(ifq, ifq->areas[i]);
	if (ifq->mm_account)
		mmdrop(ifq->mm_account);
	if (ifq->dev)
		put_device(ifq->dev);

	io_free_rbuf_ring(ifq);
	free_uid(ifq->user);
	mutex_destroy(&ifq->pp_lock);
	kfree(ifq->areas);
	io_zcrx_diag_free(ifq);
	kfree(ifq);
}

void io_put_zcrx_ifq(struct io_zcrx_ifq *ifq)
{
	/* Count before the put: a non-last put may race final destruction. */
	zcrx_diag(zcrx_diag_ptr(ifq), IFQ_PUT, 0);
	if (refcount_dec_and_test(&ifq->refs))
		io_zcrx_ifq_free(ifq);
}

static void io_zcrx_return_slot_freelist(struct io_zcrx_slot slot)
{
	struct io_zcrx_area *area = slot.area;
	struct io_zcrx_ifq *ifq = area->ifq;

	if (area->mem.is_kernel) {
		io_zcrx_kmem_return_slot(area, slot.idx);
		return;
	}

	guard(spinlock_bh)(&ifq->alloc_lock);
	if (WARN_ON_ONCE(area->free_count >= area->nia.num_niovs))
		return;
	area->freelist[area->free_count++] = slot.idx;
}

static struct net_iov *zcrx_get_free_niov(struct io_zcrx_area *area)
{
	unsigned niov_idx;

	lockdep_assert_held(&area->ifq->alloc_lock);

	if (unlikely(!area->free_count))
		return NULL;

	niov_idx = area->freelist[--area->free_count];
	return &area->nia.niovs[niov_idx];
}

static void io_zcrx_return_slot(struct io_zcrx_slot slot)
{
	netmem_ref netmem = io_zcrx_slot_netmem(slot);
	struct page_pool *pp = netmem_get_pp(netmem);

	zcrx_diag(zcrx_diag_ptr(slot.area->ifq), RAW_RETURN, 1);

	if (!pp) {
		/* copy fallback allocated slots */
		io_zcrx_return_slot_freelist(slot);
		return;
	}
	page_pool_put_unrefed_netmem(pp, netmem, -1, false);
}

static void io_zcrx_scrub_area(struct io_zcrx_ifq *ifq, struct io_zcrx_area *area)
{
	int i;

	/* Reclaim back all buffers given to the user space. */
	for (i = 0; i < area->nia.num_niovs; i++) {
		struct io_zcrx_slot slot = { .area = area, .idx = i };
		int nr;

		if (!zcrx_diag_read(zcrx_diag_ptr(ifq), SCRUB_UREF_READ,
				    atomic_read(io_zcrx_slot_uref(slot))))
			continue;
		nr = zcrx_diag_read(zcrx_diag_ptr(ifq), SCRUB_UREF_XCHG,
				    atomic_xchg(io_zcrx_slot_uref(slot), 0));
		if (nr && !page_pool_unref_netmem(io_zcrx_slot_netmem(slot), nr))
			io_zcrx_return_slot(slot);
	}
}

static void io_zcrx_scrub(struct io_zcrx_ifq *ifq)
{
	int i;

	zcrx_diag_migrate_begin(zcrx_diag_ptr(ifq));
	guard(mutex)(&ifq->pp_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), SCRUB_LOCK, 0);
	zcrx_diag_migrate_end(zcrx_diag_ptr(ifq));
	for (i = 0; i < ifq->nr_areas; i++)
		io_zcrx_scrub_area(ifq, ifq->areas[i]);
}

/*
 * The area of a MAIO instance has no user left: no ring or file holds the
 * instance, and no store binds it. Its page pools can keep the instance for
 * long, see io_zcrx_kmem_close(), and it keeps only the pages that are still
 * out. The locked memory charge of the area and of the refill region belongs
 * to the users, so it goes back now and not when the last pool is gone. The
 * refill region itself stays until then.
 */
static void zcrx_maio_close(struct io_zcrx_ifq *ifq)
{
	if (ifq->nr_areas) {
		struct io_zcrx_area *area = ifq->areas[0];

		zcrx_diag_migrate_begin(zcrx_diag_ptr(ifq));
		scoped_guard(mutex, &ifq->pp_lock) {
			zcrx_diag(zcrx_diag_ptr(ifq), USER_CLOSE_LOCK, 0);
			zcrx_diag_migrate_end(zcrx_diag_ptr(ifq));
			io_zcrx_kmem_close(area);
		}
		io_unaccount_mem(ifq->user, ifq->mm_account,
				 area->mem.account_pages);
		area->mem.account_pages = 0;
	}
	if (ifq->user)
		__io_unaccount_mem(ifq->user,
				   io_region_nr_accounted(&ifq->rq_region));
	/* io_zcrx_ifq_free() then gives nothing back again. */
	free_uid(ifq->user);
	ifq->user = NULL;
	if (ifq->mm_account) {
		mmdrop(ifq->mm_account);
		ifq->mm_account = NULL;
	}
}

/* Drop a user of the area of a MAIO instance, see ->maio_users. */
void io_zcrx_maio_drop_user(struct io_zcrx_ifq *ifq)
{
	if (zcrx_diag_result(zcrx_diag_ptr(ifq), MAIO_USER_PUT,
			     refcount_dec_and_test(&ifq->maio_users)))
		zcrx_maio_close(ifq);
}

static void zcrx_unregister_user(struct io_zcrx_ifq *ifq, struct io_ring_ctx *ctx)
{
	scoped_guard(spinlock_bh, &ifq->ctx_lock) {
		zcrx_diag(zcrx_diag_ptr(ifq), CTX_CLEAR_LOCK, 0);
		if (ctx && ifq->master_ctx == ctx) {
			ifq->master_ctx = NULL;
			zcrx_diag_do(zcrx_diag_ptr(ifq), CTX_REF_PUT, percpu_ref_put(&ctx->refs));
		}
	}

	if (zcrx_diag_result(zcrx_diag_ptr(ifq), USER_PUT,
			     refcount_dec_and_test(&ifq->user_refs))) {
		io_close_queue(ifq);
		io_zcrx_scrub(ifq);
		/* The rings and files were one user of the area. */
		if (ifq->maio)
			io_zcrx_maio_drop_user(ifq);
	}
}

static void zcrx_unregister(struct io_zcrx_ifq *ifq, struct io_ring_ctx *ctx)
{
	zcrx_unregister_user(ifq, ctx);
	io_put_zcrx_ifq(ifq);
}

struct io_mapped_region *io_zcrx_get_region(struct io_ring_ctx *ctx,
					    unsigned int id)
{
	struct io_zcrx_import_rq *irq;
	struct io_zcrx_ifq *ifq;

	lockdep_assert_held(&ctx->mmap_lock);

	irq = xa_load(&ctx->zcrx_rqs, id);
	if (irq)
		return &irq->rq_region;
	ifq = xa_load(&ctx->zcrx_ctxs, id);
	return ifq ? &ifq->rq_region : NULL;
}

struct io_mapped_region *io_zcrx_get_area_region(struct io_ring_ctx *ctx,
						 unsigned int id)
{
	struct io_zcrx_ifq *ifq = xa_load(&ctx->zcrx_ctxs, id);

	lockdep_assert_held(&ctx->mmap_lock);

	return ifq && ifq->maio ? &ifq->area_region : NULL;
}

static int zcrx_box_release(struct inode *inode, struct file *file)
{
	struct io_zcrx_ifq *ifq = file->private_data;

	if (WARN_ON_ONCE(!ifq))
		return -EFAULT;
	zcrx_unregister(ifq, NULL);
	return 0;
}

static const struct file_operations zcrx_box_fops = {
	.owner		= THIS_MODULE,
	.release	= zcrx_box_release,
};

static int zcrx_export(struct io_ring_ctx *ctx, struct io_zcrx_ifq *ifq,
		       struct zcrx_ctrl *ctrl, void __user *arg)
{
	struct zcrx_ctrl_export *ce = &ctrl->zc_export;
	struct file *file;
	int fd;

	if (!mem_is_zero(ce, sizeof(*ce)))
		return -EINVAL;

	zcrx_diag_do(zcrx_diag_ptr(ifq), EXPORT_GET, refcount_inc(&ifq->refs));
	zcrx_diag_do(zcrx_diag_ptr(ifq), EXPORT_USER_GET, refcount_inc(&ifq->user_refs));

	file = anon_inode_create_getfile("[zcrx]", &zcrx_box_fops,
					 ifq, O_CLOEXEC, NULL);
	if (IS_ERR(file)) {
		zcrx_unregister(ifq, NULL);
		return PTR_ERR(file);
	}

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		fput(file);
		return fd;
	}

	ce->zcrx_fd = fd;
	if (copy_to_user(arg, ctrl, sizeof(*ctrl))) {
		fput(file);
		put_unused_fd(fd);
		return -EFAULT;
	}

	fd_install(fd, file);
	return 0;
}

static struct io_zcrx_import_rq *
zcrx_import_alloc_rq(struct io_ring_ctx *ctx, struct io_zcrx_ifq *ifq,
		     struct io_uring_zcrx_ifq_reg *reg,
		     struct io_uring_region_desc *rd, u32 id)
{
	struct io_zcrx_import_rq *irq;
	int ret;

	if (reg->rq_entries > IO_RQ_MAX_ENTRIES) {
		if (!(ctx->flags & IORING_SETUP_CLAMP))
			return ERR_PTR(-EINVAL);
		reg->rq_entries = IO_RQ_MAX_ENTRIES;
	}
	reg->rq_entries = roundup_pow_of_two(reg->rq_entries);

	if (copy_from_user(rd, u64_to_user_ptr(reg->region_ptr), sizeof(*rd)))
		return ERR_PTR(-EFAULT);

	irq = kzalloc_obj(*irq);
	if (!irq)
		return ERR_PTR(-ENOMEM);
#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
	irq->rq.diag = ifq->diag;
#endif
	spin_lock_init(&irq->rq.lock);
	irq->rq.nr_entries = reg->rq_entries;
	if (ctx->user) {
		get_uid(ctx->user);
		irq->user = ctx->user;
	}

	ret = io_allocate_rbuf_ring_to(ctx, &irq->rq_region, &irq->rq,
				       reg, rd, id);
	if (ret) {
		zcrx_free_import_rq(irq);
		return ERR_PTR(ret);
	}
	return irq;
}

static int import_zcrx(struct io_ring_ctx *ctx,
		       struct io_uring_zcrx_ifq_reg __user *arg,
		       struct io_uring_zcrx_ifq_reg *reg)
{
	struct io_zcrx_import_rq *irq = NULL;
	struct io_uring_region_desc rd;
	struct io_zcrx_ifq *ifq;
	struct file *file;
	int fd, ret;
	u32 id;

	if (!(ctx->flags & IORING_SETUP_DEFER_TASKRUN))
		return -EINVAL;
	if (!(ctx->flags & (IORING_SETUP_CQE32|IORING_SETUP_CQE_MIXED)))
		return -EINVAL;
	if (reg->if_rxq || (!!reg->rq_entries != !!reg->region_ptr))
		return -EINVAL;
	if (reg->event_desc)
		return -EINVAL;
	if (reg->flags & ~ZCRX_REG_IMPORT)
		return -EINVAL;

	fd = reg->if_idx;
	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;

	file = fd_file(f);
	if (file->f_op != &zcrx_box_fops || !file->private_data)
		return -EBADF;

	ifq = file->private_data;
	/* For a MAIO instance, the area pointer is an output buffer. */
	if (reg->area_ptr && !ifq->maio)
		return -EINVAL;
	/* Only MAIO instances support per-importer private refill rings. */
	if (reg->rq_entries && !ifq->maio)
		return -EINVAL;
	zcrx_diag_do(zcrx_diag_ptr(ifq), IMPORT_GET, refcount_inc(&ifq->refs));
	zcrx_diag_do(zcrx_diag_ptr(ifq), IMPORT_USER_GET, refcount_inc(&ifq->user_refs));

	scoped_guard(mutex, &ctx->mmap_lock) {
		ret = xa_alloc(&ctx->zcrx_ctxs, &id, NULL,
			       XA_LIMIT(0, IORING_ZCRX_ID_MAX), GFP_KERNEL);
		if (ret)
			goto err;
	}

	if (reg->rq_entries) {
		irq = zcrx_import_alloc_rq(ctx, ifq, reg, &rd, id);
		if (IS_ERR(irq)) {
			ret = PTR_ERR(irq);
			irq = NULL;
			goto err_xa_erase;
		}
	} else {
		io_fill_zcrx_offsets(&reg->offsets);
	}

	reg->zcrx_id = id;
	if (copy_to_user(arg, reg, sizeof(*reg))) {
		ret = -EFAULT;
		goto err_xa_erase;
	}
	if (irq && copy_to_user(u64_to_user_ptr(reg->region_ptr), &rd, sizeof(rd))) {
		ret = -EFAULT;
		goto err_xa_erase;
	}
	if (reg->area_ptr) {
		/*
		 * Tell the importer what to map. The mmap offset depends on
		 * the zcrx id of this ring.
		 */
		struct io_uring_zcrx_area_reg area = {
			.len		= ifq->areas[0]->mem.size,
			.flags		= IORING_ZCRX_AREA_KERNEL,
			.mmap_offset	= zcrx_area_mmap_offset(id),
		};

		if (copy_to_user(u64_to_user_ptr(reg->area_ptr), &area,
				 sizeof(area))) {
			ret = -EFAULT;
			goto err_xa_erase;
		}
	}

	scoped_guard(mutex, &ctx->mmap_lock) {
		if (irq) {
			ret = xa_err(xa_store(&ctx->zcrx_rqs, id, irq, GFP_KERNEL));
			if (ret)
				goto err_xa_erase;
		}
		ret = xa_err(xa_store(&ctx->zcrx_ctxs, id, ifq, GFP_KERNEL));
		if (ret) {
			if (irq)
				xa_erase(&ctx->zcrx_rqs, id);
			goto err_xa_erase;
		}
	}

	return 0;
err_xa_erase:
	scoped_guard(mutex, &ctx->mmap_lock)
		xa_erase(&ctx->zcrx_ctxs, id);
	zcrx_free_import_rq(irq);
err:
	/* the import path never set the ->master_ctx ref, don't drop it */
	zcrx_unregister(ifq, NULL);
	return ret;
}

static int zcrx_register_netdev(struct io_zcrx_ifq *ifq,
				struct io_uring_zcrx_ifq_reg *reg,
				struct io_uring_zcrx_area_reg *area)
{
	struct pp_memory_provider_params mp_param = {};
	unsigned if_rxq = reg->if_rxq;
	int ret;

	ifq->netdev = netdev_get_by_index_lock(current->nsproxy->net_ns,
						reg->if_idx);
	if (!ifq->netdev)
		return -ENODEV;

	netdev_hold(ifq->netdev, &ifq->netdev_tracker, GFP_KERNEL);

	ifq->dev = netdev_queue_get_dma_dev(ifq->netdev, if_rxq, NETDEV_QUEUE_TYPE_RX);
	if (!ifq->dev) {
		ret = -EOPNOTSUPP;
		goto netdev_put_unlock;
	}
	get_device(ifq->dev);

	ret = io_zcrx_create_area(ifq, area, reg);
	if (ret)
		goto netdev_put_unlock;

	if (reg->rx_buf_len)
		mp_param.rx_page_size = 1U << ifq->niov_shift;
	mp_param.mp_ops = &io_uring_pp_zc_ops;
	mp_param.mp_priv = ifq;
	ret = netif_mp_open_rxq(ifq->netdev, if_rxq, &mp_param, NULL);
	if (ret)
		goto netdev_put_unlock;

	ifq->if_rxq = if_rxq;
	ret = 0;
netdev_put_unlock:
	netdev_unlock(ifq->netdev);
	return ret;
}

/*
 * Install the provider on every receive queue of the device, in index order.
 * The core restarts one queue at a time: it allocates new queue memory with
 * a pool that binds the provider, stops the queue and returns the posted
 * buffers to the old pool, and starts the queue from the area. If a queue
 * fails, the core restores that queue, and this function removes the
 * provider from the queues done before, in reverse order. The device is then
 * as it was. The caller holds the netdev lock.
 */
static int zcrx_open_maio_queues(struct net_device *netdev,
				 struct io_zcrx_ifq *ifq)
{
	struct pp_memory_provider_params mp_param = {
		.mp_ops = &io_uring_pp_maio_ops,
		.mp_priv = ifq,
		.flags = PP_MP_F_READABLE,
	};
	unsigned int i;
	int ret;

	for (i = 0; i < netdev->real_num_rx_queues; i++) {
		ret = netif_mp_open_rxq(netdev, i, &mp_param, NULL);
		if (ret)
			goto err_undo;
		ifq->nr_rxq = i + 1;
	}
	return 0;

err_undo:
	while (i--)
		netif_mp_close_rxq(netdev, i, &mp_param);
	ifq->nr_rxq = 0;
	return ret;
}

static int zcrx_register_maio_netdev(struct io_zcrx_ifq *ifq,
				     struct io_uring_zcrx_ifq_reg *reg)
{
	int ret;

	ifq->netdev = netdev_get_by_index_lock(current->nsproxy->net_ns,
					       reg->if_idx);
	if (!ifq->netdev)
		return -ENODEV;

	netdev_hold(ifq->netdev, &ifq->netdev_tracker, GFP_KERNEL);
	ret = zcrx_open_maio_queues(ifq->netdev, ifq);
	netdev_unlock(ifq->netdev);
	return ret;
}

static int zcrx_register_maio(struct io_zcrx_ifq *ifq,
			      struct io_uring_zcrx_ifq_reg *reg,
			      struct io_uring_zcrx_area_reg *area)
{
	int ret;

	/*
	 * Allocate the area before the netdev lock is taken. The allocation
	 * can take long for a large area. The area needs no device, because
	 * the first page pool that maps DMA maps the area.
	 */
	ret = io_zcrx_create_area(ifq, area, reg);
	if (ret)
		return ret;
	return zcrx_register_maio_netdev(ifq, reg);
}

static int zcrx_validate_notif_stats(struct io_zcrx_ifq *ifq,
				     const struct io_uring_zcrx_ifq_reg *reg,
				     const struct zcrx_event_desc *notif)
{
	size_t stats_off = notif->stats_offset;
	size_t used, end;
	size_t stats_size = ifq->maio ? offsetof(struct zcrx_stats, dgram_ref_count) :
			    offsetof(struct zcrx_stats, limbo_enter);

	if (notif->stats_size) {
		if (notif->stats_size < stats_size || !IS_ALIGNED(notif->stats_size, 8))
			return -EINVAL;
		stats_size = min_t(u64, notif->stats_size, sizeof(struct zcrx_stats));
	}

	used = reg->offsets.rqes +
	       sizeof(struct io_uring_zcrx_rqe) * reg->rq_entries;

	if (!IS_ALIGNED(stats_off, __alignof__(struct zcrx_stats)))
		return -EINVAL;
	if (stats_off < used)
		return -ERANGE;
	if (check_add_overflow(stats_off, stats_size, &end))
		return -ERANGE;
	if (end > io_region_size(&ifq->rq_region))
		return -ERANGE;

	ifq->notif_stats = io_region_get_ptr(&ifq->rq_region) + stats_off;
	ifq->notif_stats_size = stats_size;
	memset(ifq->notif_stats, 0, stats_size);

	return 0;
}

int io_register_zcrx(struct io_ring_ctx *ctx,
		     struct io_uring_zcrx_ifq_reg __user *arg)
{
	struct zcrx_event_desc notif;
	struct io_uring_zcrx_area_reg area;
	struct io_uring_zcrx_ifq_reg reg;
	struct io_uring_region_desc rd;
	struct io_zcrx_ifq *ifq;
	int ret;
	u32 id;

	/*
	 * 1. Interface queue allocation.
	 * 2. It can observe data destined for sockets of other tasks.
	 */
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	/* mandatory io_uring features for zc rx */
	if (!(ctx->flags & IORING_SETUP_DEFER_TASKRUN))
		return -EINVAL;
	if (!(ctx->flags & (IORING_SETUP_CQE32|IORING_SETUP_CQE_MIXED)))
		return -EINVAL;
	if (copy_from_user(&reg, arg, sizeof(reg)))
		return -EFAULT;
	if (!mem_is_zero(&reg.__resv, sizeof(reg.__resv)) || reg.zcrx_id)
		return -EINVAL;
	if (reg.flags & ~ZCRX_SUPPORTED_REG_FLAGS)
		return -EINVAL;
	if (reg.flags & ZCRX_REG_IMPORT)
		return import_zcrx(ctx, arg, &reg);
	if (copy_from_user(&rd, u64_to_user_ptr(reg.region_ptr), sizeof(rd)))
		return -EFAULT;
	if (reg.if_rxq == -1 || !reg.rq_entries)
		return -EINVAL;
	if ((reg.if_rxq || reg.if_idx) && (reg.flags & ZCRX_REG_NODEV))
		return -EINVAL;
	/* A MAIO instance covers every receive queue, so no queue is named. */
	if ((reg.flags & ZCRX_REG_MAIO) && reg.if_rxq)
		return -EINVAL;
	if (reg.rq_entries > IO_RQ_MAX_ENTRIES) {
		if (!(ctx->flags & IORING_SETUP_CLAMP))
			return -EINVAL;
		reg.rq_entries = IO_RQ_MAX_ENTRIES;
	}
	reg.rq_entries = roundup_pow_of_two(reg.rq_entries);

	if (copy_from_user(&area, u64_to_user_ptr(reg.area_ptr), sizeof(area)))
		return -EFAULT;
	if (area.rq_area_token)
		return -EINVAL;

	memset(&notif, 0, sizeof(notif));
	if (reg.event_desc && copy_from_user(&notif, u64_to_user_ptr(reg.event_desc),
					     sizeof(notif)))
		return -EFAULT;
	if (notif.type_mask & ~ZCRX_EVENT_TYPE_MASK)
		return -EINVAL;
	if (notif.flags & ~ZCRX_EVENT_DESC_FLAG_STATS)
		return -EINVAL;
	if (!(notif.flags & ZCRX_EVENT_DESC_FLAG_STATS)) {
		if (notif.stats_offset || notif.stats_size)
			return -EINVAL;
	}
	if (!mem_is_zero(&notif.__resv2, sizeof(notif.__resv2)))
		return -EINVAL;

	ifq = io_zcrx_ifq_alloc(ctx, !!(reg.flags & ZCRX_REG_MAIO));
	if (!ifq)
		return -ENOMEM;

	ifq->maio = !!(reg.flags & ZCRX_REG_MAIO);
	ifq->notif_data = notif.user_data;
	ifq->allowed_notif_mask = notif.type_mask;

	if (ctx->user) {
		get_uid(ctx->user);
		ifq->user = ctx->user;
	}
	if (ctx->mm_account) {
		mmgrab(ctx->mm_account);
		ifq->mm_account = ctx->mm_account;
	}
	ifq->rq.nr_entries = reg.rq_entries;

	scoped_guard(mutex, &ctx->mmap_lock) {
		/* preallocate id */
		ret = xa_alloc(&ctx->zcrx_ctxs, &id, NULL,
			       XA_LIMIT(0, IORING_ZCRX_ID_MAX), GFP_KERNEL);
		if (ret)
			goto ifq_free;
	}

	ret = io_allocate_rbuf_ring(ctx, ifq, &reg, &rd, id);
	if (ret)
		goto err;

	if (notif.flags & ZCRX_EVENT_DESC_FLAG_STATS) {
		ret = zcrx_validate_notif_stats(ifq, &reg, &notif);
		if (ret)
			goto err;
	}

	ifq->kern_readable = !(area.flags & IORING_ZCRX_AREA_DMABUF);

	if (!(reg.flags & ZCRX_REG_NODEV)) {
		if (ifq->maio)
			ret = zcrx_register_maio(ifq, &reg, &area);
		else
			ret = zcrx_register_netdev(ifq, &reg, &area);
		if (ret)
			goto err;
	} else {
		ret = io_zcrx_create_area(ifq, &area, &reg);
		if (ret)
			goto err;
	}

	WARN_ON_ONCE(!ifq->niov_shift);

	reg.zcrx_id = id;

	if (ifq->maio) {
		struct io_zcrx_area *kern_area = ifq->areas[0];

		/* Filled before the ifq is published, so mmap sees it whole. */
		ifq->area_region.pages = kern_area->mem.pages;
		ifq->area_region.nr_pages = kern_area->nia.num_niovs;
		area.mmap_offset = zcrx_area_mmap_offset(id);
	}

	scoped_guard(mutex, &ctx->mmap_lock) {
		/* publish ifq */
		ret = -ENOMEM;
		if (xa_store(&ctx->zcrx_ctxs, id, ifq, GFP_KERNEL))
			goto err;
	}

	reg.rx_buf_len = 1U << ifq->niov_shift;

	if (copy_to_user(arg, &reg, sizeof(reg)) ||
	    copy_to_user(u64_to_user_ptr(reg.region_ptr), &rd, sizeof(rd)) ||
	    copy_to_user(u64_to_user_ptr(reg.area_ptr), &area, sizeof(area))) {
		ret = -EFAULT;
		goto err;
	}

	if (notif.type_mask)
		zcrx_set_ring_ctx(ifq, ctx);
	return 0;
err:
	scoped_guard(mutex, &ctx->mmap_lock)
		xa_erase(&ctx->zcrx_ctxs, id);
ifq_free:
	zcrx_unregister(ifq, ctx);
	return ret;
}

static inline bool is_zcrx_entry_marked(struct io_ring_ctx *ctx, unsigned long id)
{
	return xa_get_mark(&ctx->zcrx_ctxs, id, XA_MARK_1);
}

static inline void set_zcrx_entry_mark(struct io_ring_ctx *ctx, unsigned long id)
{
	xa_set_mark(&ctx->zcrx_ctxs, id, XA_MARK_1);
}

static void zcrx_flush_rq_private(struct io_ring_ctx *ctx,
				  struct io_zcrx_ifq *zcrx,
				  struct zcrx_rq *rq,
				  bool interruptible);

void io_terminate_zcrx(struct io_ring_ctx *ctx)
{
	struct io_zcrx_ifq *ifq;
	unsigned long id = 0;

	lockdep_assert_held(&ctx->uring_lock);

	while (1) {
		struct io_zcrx_import_rq *irq = NULL;

		scoped_guard(mutex, &ctx->mmap_lock) {
			ifq = xa_find(&ctx->zcrx_ctxs, &id, ULONG_MAX, XA_PRESENT);
			if (ifq)
				irq = xa_load(&ctx->zcrx_rqs, id);
		}
		if (!ifq)
			break;
		if (WARN_ON_ONCE(is_zcrx_entry_marked(ctx, id)))
			break;
		set_zcrx_entry_mark(ctx, id);
		id++;
		if (irq)
			zcrx_flush_rq_private(ctx, ifq, &irq->rq, false);
		zcrx_unregister_user(ifq, ctx);
	}
}

void io_unregister_zcrx(struct io_ring_ctx *ctx)
{
	struct io_zcrx_ifq *ifq;

	lockdep_assert_held(&ctx->uring_lock);

	while (1) {
		struct io_zcrx_import_rq *irq = NULL;

		scoped_guard(mutex, &ctx->mmap_lock) {
			unsigned long id = 0;

			ifq = xa_find(&ctx->zcrx_ctxs, &id, ULONG_MAX, XA_PRESENT);
			if (ifq) {
				if (WARN_ON_ONCE(!is_zcrx_entry_marked(ctx, id))) {
					ifq = NULL;
					break;
				}
				xa_erase(&ctx->zcrx_ctxs, id);
				irq = xa_erase(&ctx->zcrx_rqs, id);
			}
		}
		if (!ifq)
			break;
		if (irq) {
			zcrx_flush_rq_private(ctx, ifq, &irq->rq, false);
			zcrx_free_import_rq(irq);
		}
		/*
		 * io_uring can run requests and return buffers to the user
		 * after termination, scrub it again.
		 */
		if (zcrx_diag_read(zcrx_diag_ptr(ifq), TERMINATE_USER_READ,
				   refcount_read(&ifq->user_refs)) == 0)
			io_zcrx_scrub(ifq);
		io_put_zcrx_ifq(ifq);
	}

	xa_destroy(&ctx->zcrx_ctxs);
	xa_destroy(&ctx->zcrx_rqs);
	kfree(ctx->zcrx_udp_scratch);
	ctx->zcrx_udp_scratch = NULL;
}

struct zcrx_rq_iter {
	int rqes_left;
	bool flushed;
};

static inline u32 __zcrx_rq_entries(struct zcrx_rq *rq)
{
	u32 entries = rq->cached_tail - rq->cached_head;

	return min(entries, rq->nr_entries);
}

static inline u32 zcrx_rq_entries(struct zcrx_rq *rq)
{
	rq->cached_tail = zcrx_diag_read(zcrx_diag_rq(rq), RQ_ENTRIES_TAIL,
					 /* Acquire the producer's RQEs before consuming them. */
					 smp_load_acquire(&rq->ring->tail));
	return __zcrx_rq_entries(rq);
}

static struct io_uring_zcrx_rqe *zcrx_next_rqe(struct zcrx_rq *rq, unsigned mask)
{
	u32 head = rq->cached_head;
	unsigned int idx = head & mask;

	zcrx_diag_do(zcrx_diag_rq(rq), RQ_HEAD_WRITE, WRITE_ONCE(rq->cached_head, head + 1));
	return &rq->rqes[idx];
}

static inline void zcrx_rq_iter_init(struct zcrx_rq_iter *it,
				     struct zcrx_rq *rq)
{
	it->rqes_left = min_t(unsigned, __zcrx_rq_entries(rq), ZCRX_REFILL_CAP);
	it->flushed = false;
}

static inline bool zcrx_rq_iter_next(struct zcrx_rq_iter *it,
				     struct zcrx_rq *rq,
				     struct io_uring_zcrx_rqe **rqe)
{
	it->rqes_left--;
	if (unlikely(it->rqes_left < 0)) {
		if (it->flushed)
			return false;
		rq->cached_tail = zcrx_diag_read(zcrx_diag_rq(rq), RQ_ITER_TAIL,
						 /* Recheck producer publication after a flush. */
						 smp_load_acquire(&rq->ring->tail));
		it->rqes_left = min_t(unsigned, __zcrx_rq_entries(rq),
				      ZCRX_REFILL_CAP);
		it->flushed = true;
		if (--it->rqes_left < 0)
			return false;
	}

	*rqe = zcrx_next_rqe(rq, rq->nr_entries - 1);
	return true;
}

static inline bool io_parse_rqe(struct io_uring_zcrx_rqe *rqe,
				struct io_zcrx_ifq *ifq,
				struct io_zcrx_slot *ret_slot)
{
	__u64 off = zcrx_diag_read(zcrx_diag_ptr(ifq), RAW_RQE_READ, READ_ONCE(rqe->off));
	unsigned niov_idx, area_idx;
	struct io_zcrx_area *area;

	/* MAIO has a single immutable area; non-MAIO protects areas with rq.lock. */
	lockdep_assert(ifq->maio || lockdep_is_held(&ifq->rq.lock));

	area_idx = off >> IORING_ZCRX_AREA_SHIFT;
	niov_idx = (off & ~IORING_ZCRX_AREA_MASK) >> ifq->niov_shift;

	if (unlikely(rqe->__pad || area_idx >= ifq->nr_areas))
		return false;
	area_idx = array_index_nospec(area_idx, ifq->nr_areas);
	area = ifq->areas[area_idx];

	if (unlikely(niov_idx >= area->nia.num_niovs))
		return false;
	niov_idx = array_index_nospec(niov_idx, area->nia.num_niovs);

	ret_slot->area = area;
	ret_slot->idx = niov_idx;
	return true;
}

#define ZCRX_FLUSH_BATCH 32

struct io_zcrx_refill_item {
	struct io_zcrx_area *area;
	u32 idx;
	u32 refs;
};

static void zcrx_put_pp_batch(netmem_ref *pp_batch, unsigned int nr_pp)
{
	unsigned int i;

	while (nr_pp) {
		struct page_pool *pp = netmem_get_pp(pp_batch[0]);
		unsigned int same = 1;

		for (i = 1; i < nr_pp; i++) {
			if (netmem_get_pp(pp_batch[i]) == pp) {
				swap(pp_batch[same], pp_batch[i]);
				same++;
			}
		}
		page_pool_put_unrefed_netmems(pp, pp_batch, same);
		nr_pp -= same;
		if (!nr_pp)
			break;
		memmove(pp_batch, &pp_batch[same], nr_pp * sizeof(*pp_batch));
	}
}

static unsigned int zcrx_pop_refill_batch(struct io_zcrx_refill_item *items,
					  unsigned int max_items,
					  struct io_zcrx_ifq *ifq,
					  struct zcrx_rq *rq)
{
	struct io_uring_zcrx_rqe *rqe;
	struct zcrx_rq_iter it;
	unsigned int nr = 0;

	lockdep_assert_held(&rq->lock);
	zcrx_rq_iter_init(&it, rq);

	while (zcrx_rq_iter_next(&it, rq, &rqe)) {
		struct io_zcrx_slot slot;

		if (!io_parse_rqe(rqe, ifq, &slot))
			continue;
		if (nr && items[nr - 1].area == slot.area &&
		    items[nr - 1].idx == slot.idx) {
			items[nr - 1].refs++;
			continue;
		}
		items[nr].area = slot.area;
		items[nr].idx = slot.idx;
		items[nr].refs = 1;
		nr++;
		if (nr == max_items)
			break;
	}

	zcrx_diag_do(zcrx_diag_ptr(ifq), RAW_HEAD_PUBLISH,
		     /* Consumed RQEs precede publication of the new head. */
		     smp_store_release(&rq->ring->head, rq->cached_head));
	return nr;
}

static noinline_for_stack unsigned int
zcrx_process_refill_batch(struct page_pool *pp,
			  const struct io_zcrx_refill_item *items,
			  unsigned int nr, netmem_ref *netmems,
			  unsigned int max_alloc)
{
	netmem_ref foreign_pp[ZCRX_FLUSH_BATCH];
	u32 copy_idxs[ZCRX_FLUSH_BATCH];
	struct io_zcrx_area *copy_area = NULL;
	unsigned int i, allocated = 0, nr_foreign = 0, nr_copy = 0;

	for (i = 0; i < nr; i++) {
		struct io_zcrx_slot slot = {
			.area = items[i].area,
			.idx = items[i].idx,
		};
		netmem_ref netmem = io_zcrx_slot_netmem(slot);
		struct page_pool *owner_pp;

		if (!io_zcrx_put_uref(slot, items[i].refs))
			continue;
		if (zcrx_diag_read(zcrx_diag_ptr(slot.area->ifq), RAW_GROUP_UNREF,
				   page_pool_unref_netmem(netmem, items[i].refs)) != 0)
			continue;
		owner_pp = netmem_get_pp(netmem);
		if (unlikely(owner_pp != pp)) {
			zcrx_diag(zcrx_diag_ptr(slot.area->ifq), RAW_RETURN, 1);
			if (owner_pp) {
				foreign_pp[nr_foreign++] = netmem;
				continue;
			}
			if (slot.area->mem.is_kernel) {
				if (copy_area && copy_area != slot.area) {
					io_zcrx_kmem_return_slots(copy_area,
								  copy_idxs,
								  nr_copy);
					nr_copy = 0;
				}
				copy_area = slot.area;
				copy_idxs[nr_copy++] = slot.idx;
				continue;
			}
			io_zcrx_return_slot_freelist(slot);
			continue;
		}
		/* The page of a kernel area must not reach the device under an outsider. */
		if (slot.area->mem.is_kernel) {
			io_zcrx_kmem_mark_rx(slot.area->kmem);
			if (unlikely(!io_zcrx_kmem_page_is_quiet(slot.area->kmem,
								 netmem_to_page(netmem)))) {
				io_zcrx_kmem_park_slot(pp, slot.area, slot.idx);
				continue;
			}
		}
		if (likely(allocated < max_alloc))
			netmems[allocated++] = netmem;
		else
			foreign_pp[nr_foreign++] = netmem;
	}
	if (nr_copy)
		io_zcrx_kmem_return_slots(copy_area, copy_idxs, nr_copy);
	if (nr_foreign)
		zcrx_put_pp_batch(foreign_pp, nr_foreign);
	return allocated;
}

unsigned int io_zcrx_ring_refill(struct page_pool *pp, struct io_zcrx_ifq *ifq,
				 netmem_ref *netmems, unsigned int to_alloc)
{
	struct io_zcrx_refill_item items[ZCRX_FLUSH_BATCH];
	struct zcrx_rq *rq = &ifq->rq;
	unsigned int allocated = 0, scanned = 0;
	unsigned int max_scan = (ifq->nr_areas && ifq->areas[0]->mem.is_kernel) ?
				to_alloc : rq->nr_entries;

	while (allocated < to_alloc && scanned < max_scan) {
		unsigned int batch_cap, nr;

		/* Empty observations reserve nothing. Compare the kernel's head, not
		 * the writable user head. A producer release-publishes RQEs with tail;
		 * an entry published after this acquire can wait for the next poll.
		 * Nonempty observations must recheck under the consumer lock below.
		 */
		if (zcrx_diag_read(zcrx_diag_ptr(ifq), RAW_HEAD_READ,
				   READ_ONCE(rq->cached_head)) ==
		    zcrx_diag_read(zcrx_diag_ptr(ifq), RAW_EMPTY_READ,
				   /* Paired with userspace's release-published RQEs. */
				   smp_load_acquire(&rq->ring->tail)))
			break;

		batch_cap = min_t(unsigned int, ZCRX_FLUSH_BATCH,
				  min(to_alloc - allocated, max_scan - scanned));
		scoped_guard(spinlock_bh, &rq->lock) {
			zcrx_diag(zcrx_diag_ptr(ifq), RAW_RQ_LOCK, 0);
			nr = zcrx_pop_refill_batch(items, batch_cap, ifq, rq);
		}
		if (!nr)
			break;
		scanned += nr;
		allocated += zcrx_process_refill_batch(pp, items, nr,
						       netmems + allocated,
						       to_alloc - allocated);
		if (nr < batch_cap)
			break;
	}
	return allocated;
}

static unsigned io_zcrx_refill_slow(struct page_pool *pp, struct io_zcrx_ifq *ifq,
				    netmem_ref *netmems, unsigned to_alloc)
{
	unsigned area_idx = 0;
	unsigned allocated = 0;

	guard(spinlock_bh)(&ifq->alloc_lock);

	while (allocated < to_alloc) {
		struct net_iov *niov = zcrx_get_free_niov(ifq->areas[area_idx]);

		if (!niov) {
			area_idx++;
			if (area_idx >= ifq->nr_areas)
				break;
			continue;
		}

		net_mp_niov_set_page_pool(pp, niov);
		netmems[allocated] = net_iov_to_netmem(niov);
		allocated++;
	}
	return allocated;
}

static void zcrx_notif_tw(struct io_tw_req tw_req, io_tw_token_t tw)
{
	struct io_kiocb *req = tw_req.req;
	struct io_ring_ctx *ctx = req->ctx;

	io_post_aux_cqe(ctx, req->cqe.user_data, req->cqe.res, 0);
	percpu_ref_put(&ctx->refs);
	io_poison_req(req);
	kmem_cache_free(req_cachep, req);
}

void zcrx_send_notif(struct io_zcrx_ifq *ifq, unsigned int type)
{
	gfp_t gfp = GFP_ATOMIC | __GFP_NOWARN | __GFP_ZERO;
	u32 type_mask = 1 << type;
	struct io_kiocb *req;

	if (!(type_mask & ifq->allowed_notif_mask))
		return;

	guard(spinlock_bh)(&ifq->ctx_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), NOTIF_LOCK, 0);
	if (!ifq->master_ctx)
		return;
	if (type_mask & ifq->fired_notifs)
		return;

	req = kmem_cache_alloc(req_cachep, gfp);
	if (unlikely(!req))
		return;

	ifq->fired_notifs |= type_mask;
	zcrx_diag(zcrx_diag_ptr(ifq), NOTIF_WRITE, 0);

	req->opcode = IORING_OP_NOP;
	req->cqe.user_data = ifq->notif_data;
	req->cqe.res = type;
	req->ctx = ifq->master_ctx;
	zcrx_diag_do(zcrx_diag_ptr(ifq), NOTIF_GET, percpu_ref_get(&req->ctx->refs));
	req->tctx = NULL;
	req->io_task_work.func = zcrx_notif_tw;
	io_req_task_work_add(req);
}

static netmem_ref io_pp_zc_alloc_netmems(struct page_pool *pp, gfp_t gfp)
{
	struct io_zcrx_ifq *ifq = io_pp_to_ifq(pp);
	netmem_ref *netmems = pp->alloc.cache;
	unsigned to_alloc = PP_ALLOC_CACHE_REFILL;
	unsigned allocated;

	/* pp should already be ensuring that */
	if (WARN_ON_ONCE(pp->alloc.count))
		return 0;

	allocated = io_zcrx_ring_refill(pp, ifq, netmems, to_alloc);
	if (likely(allocated))
		goto out_return;

	allocated = io_zcrx_refill_slow(pp, ifq, netmems, to_alloc);
	if (!allocated) {
		zcrx_send_notif(ifq, ZCRX_EVENT_ALLOC_FAIL);
		return 0;
	}
out_return:
	zcrx_sync_for_device(pp, ifq, netmems, allocated);
	allocated--;
	pp->alloc.count += allocated;
	return netmems[allocated];
}

static bool io_pp_zc_release_netmem(struct page_pool *pp, netmem_ref netmem)
{
	struct net_iov *niov;

	if (WARN_ON_ONCE(!netmem_is_net_iov(netmem)))
		return false;

	niov = netmem_to_net_iov(netmem);
	net_mp_niov_clear_page_pool(niov);
	io_zcrx_return_slot_freelist(io_zcrx_niov_slot(niov));
	return false;
}

static int io_pp_zc_init(struct page_pool *pp)
{
	struct io_zcrx_ifq *ifq = io_pp_to_ifq(pp);

	if (WARN_ON_ONCE(!ifq))
		return -EINVAL;
	if (WARN_ON_ONCE(ifq->dev != pp->p.dev))
		return -EINVAL;
	if (WARN_ON_ONCE(!pp->dma_map))
		return -EOPNOTSUPP;
	if (pp->p.order + PAGE_SHIFT != ifq->niov_shift)
		return -EINVAL;
	if (pp->p.dma_dir != DMA_FROM_DEVICE)
		return -EOPNOTSUPP;

	refcount_inc(&ifq->refs);
	return 0;
}

static void io_pp_zc_destroy(struct page_pool *pp)
{
	if (io_pp_to_ifq(pp)->maio)
		io_zcrx_diag_pool(pp, io_pp_to_ifq(pp), ZD_POOL_DESTROY, ZD_EVENT, 0);
	io_put_zcrx_ifq(io_pp_to_ifq(pp));
}

static int io_pp_nl_fill(void *mp_priv, struct sk_buff *rsp,
			 struct netdev_rx_queue *rxq)
{
	struct io_zcrx_ifq *ifq = mp_priv;
	struct nlattr *nest;
	int type;

	type = rxq ? NETDEV_A_QUEUE_IO_URING : NETDEV_A_PAGE_POOL_IO_URING;
	nest = nla_nest_start(rsp, type);
	if (!nest)
		return -EMSGSIZE;

	if (nla_put_uint(rsp, NETDEV_A_IO_URING_PROVIDER_INFO_RX_BUF_LEN,
			 1ULL << ifq->niov_shift)) {
		nla_nest_cancel(rsp, nest);
		return -EMSGSIZE;
	}

	nla_nest_end(rsp, nest);

	return 0;
}

static void io_pp_uninstall(void *mp_priv, struct netdev_rx_queue *rxq)
{
	struct pp_memory_provider_params *p = &rxq->mp_params;
	struct io_zcrx_ifq *ifq = mp_priv;

	zcrx_diag_migrate_begin(zcrx_diag_ptr(ifq));
	guard(mutex)(&ifq->pp_lock);
	zcrx_diag(zcrx_diag_ptr(ifq), POOL_UNINSTALL_LOCK, 0);
	zcrx_diag_migrate_end(zcrx_diag_ptr(ifq));
	/* The pools of a MAIO instance can still have pages in the rings. */
	if (!ifq->maio)
		io_zcrx_unmap_areas(ifq);
	io_zcrx_drop_netdev(ifq);

	p->mp_ops = NULL;
	p->mp_priv = NULL;
	p->flags = 0;
}

static const struct memory_provider_ops io_uring_pp_zc_ops = {
	.alloc_netmems		= io_pp_zc_alloc_netmems,
	.release_netmem		= io_pp_zc_release_netmem,
	.init			= io_pp_zc_init,
	.destroy		= io_pp_zc_destroy,
	.nl_fill		= io_pp_nl_fill,
	.uninstall		= io_pp_uninstall,
};

/*
 * The provider of a MAIO instance. It hands out the pages of the kernel
 * area, and ordinary pages when the area has no free page. The pages are
 * readable, so the page pools of the device need no header split.
 */
const struct memory_provider_ops io_uring_pp_maio_ops = {
	.alloc_netmems		= io_pp_maio_alloc_netmems,
	.release_netmem		= io_pp_maio_release_netmem,
	.release_netmems	= io_pp_maio_release_netmems,
	.init			= io_pp_maio_init,
	.destroy		= io_pp_zc_destroy,
	.nl_fill		= io_pp_nl_fill,
	.uninstall		= io_pp_uninstall,
};

static unsigned int zcrx_parse_rq(struct io_zcrx_slot *slots, unsigned int nr,
				  struct io_zcrx_ifq *zcrx, struct zcrx_rq *rq)
{
	unsigned int mask = rq->nr_entries - 1;
	unsigned int i;

	nr = min(nr, zcrx_rq_entries(rq));
	for (i = 0; i < nr; i++) {
		struct io_uring_zcrx_rqe *rqe = zcrx_next_rqe(rq, mask);

		if (!io_parse_rqe(rqe, zcrx, &slots[i]))
			break;
	}

	zcrx_diag_do(zcrx_diag_ptr(zcrx), RAW_FLUSH_PUBLISH,
		     /* Return ownership before allowing RQE reuse. */
		     smp_store_release(&rq->ring->head, rq->cached_head));
	return i;
}

static void zcrx_return_buffers(struct io_zcrx_slot *slots, unsigned int nr)
{
	netmem_ref pp_batch[ZCRX_FLUSH_BATCH];
	u32 copy_idxs[ZCRX_FLUSH_BATCH];
	struct io_zcrx_area *copy_area = NULL;
	unsigned int i, nr_pp = 0, nr_copy = 0;

	for (i = 0; i < nr; i++) {
		struct io_zcrx_slot slot = slots[i];
		netmem_ref netmem = io_zcrx_slot_netmem(slot);
		struct page_pool *pp;

		if (!io_zcrx_put_uref(slot, 1))
			continue;
		if (!page_pool_unref_and_test(netmem))
			continue;
		zcrx_diag(zcrx_diag_ptr(slot.area->ifq), RAW_RETURN, 1);
		pp = netmem_get_pp(netmem);
		if (pp) {
			if (slot.area->mem.is_kernel) {
				io_zcrx_kmem_mark_rx(slot.area->kmem);
				if (unlikely(io_zcrx_kmem_has_managed_tx(slot.area->kmem))) {
					io_zcrx_kmem_park_slot(pp, slot.area, slot.idx);
					continue;
				}
			}
			pp_batch[nr_pp++] = netmem;
			continue;
		}
		if (slot.area->mem.is_kernel) {
			if (copy_area && copy_area != slot.area) {
				io_zcrx_kmem_return_slots(copy_area, copy_idxs,
							  nr_copy);
				nr_copy = 0;
			}
			copy_area = slot.area;
			copy_idxs[nr_copy++] = slot.idx;
			continue;
		}
		io_zcrx_return_slot_freelist(slot);
	}
	if (nr_copy)
		io_zcrx_kmem_return_slots(copy_area, copy_idxs, nr_copy);
	if (nr_pp)
		zcrx_put_pp_batch(pp_batch, nr_pp);
}

static void zcrx_flush_rq_private(struct io_ring_ctx *ctx,
				  struct io_zcrx_ifq *zcrx,
				  struct zcrx_rq *rq,
				  bool interruptible)
{
	struct io_zcrx_slot slots[ZCRX_FLUSH_BATCH];
	unsigned int total = 0;
	unsigned int nr;

	lockdep_assert_held(&ctx->uring_lock);

	do {
		if (zcrx_diag_read(zcrx_diag_ptr(zcrx), RAW_HEAD_READ,
				   READ_ONCE(rq->cached_head)) ==
		    zcrx_diag_read(zcrx_diag_ptr(zcrx), RAW_EMPTY_READ,
				   /* Paired with userspace's release-published RQEs. */
				   smp_load_acquire(&rq->ring->tail)))
			break;

		nr = zcrx_parse_rq(slots, ZCRX_FLUSH_BATCH, zcrx, rq);
		if (nr)
			zcrx_return_buffers(slots, nr);

		total += nr;

		if (interruptible && fatal_signal_pending(current))
			break;
		cond_resched();
	} while (nr == ZCRX_FLUSH_BATCH && total < rq->nr_entries);
}

static int zcrx_flush_rq(struct io_ring_ctx *ctx, struct io_zcrx_ifq *zcrx,
			 struct zcrx_ctrl *ctrl)
{
	struct zcrx_ctrl_flush_rq *frq = &ctrl->zc_flush;
	struct io_zcrx_slot slots[ZCRX_FLUSH_BATCH];
	struct io_zcrx_import_rq *irq;
	unsigned total = 0;
	unsigned nr;

	if (!mem_is_zero(&frq->__resv, sizeof(frq->__resv)))
		return -EINVAL;

	irq = ctx ? xa_load(&ctx->zcrx_rqs, ctrl->zcrx_id) : NULL;
	if (irq) {
		zcrx_flush_rq_private(ctx, zcrx, &irq->rq, true);
		return 0;
	}

	do {
		struct zcrx_rq *rq = &zcrx->rq;

		if (zcrx_diag_read(zcrx_diag_ptr(zcrx), RAW_HEAD_READ,
				   READ_ONCE(rq->cached_head)) ==
		    zcrx_diag_read(zcrx_diag_ptr(zcrx), RAW_EMPTY_READ,
				   /* Paired with userspace's release-published RQEs. */
				   smp_load_acquire(&rq->ring->tail)))
			break;

		scoped_guard(spinlock_bh, &rq->lock) {
			zcrx_diag(zcrx_diag_ptr(zcrx), RAW_FLUSH_LOCK, 0);
			nr = zcrx_parse_rq(slots, ZCRX_FLUSH_BATCH, zcrx, rq);
		}
		if (nr)
			zcrx_return_buffers(slots, nr);

		total += nr;

		if (fatal_signal_pending(current))
			break;
		cond_resched();
	} while (nr == ZCRX_FLUSH_BATCH && total < zcrx->rq.nr_entries);

	return 0;
}

static int zcrx_arm_notif(struct io_ring_ctx *ctx, struct io_zcrx_ifq *zcrx,
			  struct zcrx_ctrl *ctrl)
{
	const struct zcrx_ctrl_arm_event *an = &ctrl->zc_arm_event;
	unsigned type_mask;

	if (an->event_type >= __ZCRX_EVENT_TYPE_LAST)
		return -EINVAL;
	if (!mem_is_zero(&an->__resv, sizeof(an->__resv)))
		return -EINVAL;

	guard(spinlock_bh)(&zcrx->ctx_lock);
	zcrx_diag(zcrx_diag_ptr(zcrx), NOTIF_ARM_LOCK, 0);
	type_mask = 1U << an->event_type;
	if (type_mask & ~zcrx->fired_notifs)
		return -EINVAL;
	zcrx->fired_notifs &= ~type_mask;
	zcrx_diag(zcrx_diag_ptr(zcrx), NOTIF_ARM_WRITE, 0);
	return 0;
}

static int zcrx_ctrl_add_area(struct io_ring_ctx *ctx, struct io_zcrx_ifq *ifq,
			      struct zcrx_ctrl *ctrl)
{
	struct zcrx_ctrl_add_area *ctrl_add = &ctrl->zc_area;
	struct io_uring_zcrx_area_reg __user *area_uptr;
	struct io_uring_zcrx_area_reg area_reg;

	/* A MAIO instance has exactly one area. */
	if (ifq->maio)
		return -EOPNOTSUPP;

	area_uptr = u64_to_user_ptr(ctrl_add->area_ptr);
	if (copy_from_user(&area_reg, area_uptr, sizeof(area_reg)))
		return -EFAULT;
	if (!mem_is_zero(&ctrl_add->__resv, sizeof(ctrl_add->__resv)))
		return -EINVAL;
	if (area_reg.rq_area_token)
		return -EINVAL;

	guard(mutex)(&ifq->pp_lock);
	if (ifq->dev && !ifq->netdev)
		return -EFAULT;

	/* we can't safely roll back area append, copy it out first */
	area_reg.rq_area_token = zcrx_area_id_to_token(zcrx_next_area_id(ifq));
	if (copy_to_user(area_uptr, &area_reg, sizeof(area_reg)))
		return -EFAULT;
	area_reg.rq_area_token = 0;

	return __zcrx_create_area(ifq, &area_reg, 1U << ifq->niov_shift);
}

int io_zcrx_ctrl(struct io_ring_ctx *ctx, void __user *arg, unsigned nr_args)
{
	struct zcrx_ctrl ctrl;
	struct io_zcrx_ifq *zcrx;

	BUILD_BUG_ON(sizeof(ctrl.zc_export) != sizeof(ctrl.zc_flush));
	BUILD_BUG_ON(sizeof(ctrl.zc_export) != sizeof(ctrl.zc_arm_event));

	if (nr_args)
		return -EINVAL;
	if (copy_from_user(&ctrl, arg, sizeof(ctrl)))
		return -EFAULT;
	if (!mem_is_zero(&ctrl.__resv, sizeof(ctrl.__resv)))
		return -EFAULT;

	zcrx = xa_load(&ctx->zcrx_ctxs, ctrl.zcrx_id);
	if (!zcrx)
		return -ENXIO;

	switch (ctrl.op) {
	case ZCRX_CTRL_FLUSH_RQ:
		return zcrx_flush_rq(ctx, zcrx, &ctrl);
	case ZCRX_CTRL_EXPORT:
		return zcrx_export(ctx, zcrx, &ctrl, arg);
	case ZCRX_CTRL_ARM_EVENT:
		return zcrx_arm_notif(ctx, zcrx, &ctrl);
	case ZCRX_CTRL_ADD_AREA:
		return zcrx_ctrl_add_area(ctx, zcrx, &ctrl);
	}

	return -EOPNOTSUPP;
}

static bool io_zcrx_queue_cqe(struct io_kiocb *req, struct io_zcrx_slot slot,
			      struct io_zcrx_ifq *ifq, int off, int len)
{
	struct io_ring_ctx *ctx = req->ctx;
	struct io_uring_zcrx_cqe *rcqe;
	struct io_uring_cqe *cqe;

	if (!io_defer_get_uncommited_cqe(ctx, &cqe))
		return false;

	cqe->user_data = req->cqe.user_data;
	cqe->res = len;
	cqe->flags = IORING_CQE_F_MORE;
	if (ctx->flags & IORING_SETUP_CQE_MIXED)
		cqe->flags |= IORING_CQE_F_32;

	rcqe = (struct io_uring_zcrx_cqe *)(cqe + 1);
	rcqe->off = io_zcrx_slot_off(ifq, slot, off);
	rcqe->__pad = 0;
	return true;
}

static struct net_iov *io_alloc_fallback_niov(struct io_zcrx_ifq *ifq)
{
	struct net_iov *niov = NULL;
	unsigned area_idx;

	if (!ifq->kern_readable)
		return NULL;

	guard(spinlock_bh)(&ifq->alloc_lock);

	for (area_idx = 0; area_idx < ifq->nr_areas; area_idx++) {
		niov = zcrx_get_free_niov(ifq->areas[area_idx]);
		if (niov) {
			page_pool_fragment_netmem(net_iov_to_netmem(niov), 1);
			return niov;
		}
	}

	return NULL;
}

struct io_copy_cache {
	struct page		*page;
	unsigned long		offset;
	size_t			size;
};

static ssize_t io_copy_page(struct io_copy_cache *cc, struct page *src_page,
			    unsigned int src_offset, size_t len)
{
	size_t copied = 0;

	len = min(len, cc->size);

	while (len) {
		void *src_addr, *dst_addr;
		struct page *dst_page = cc->page;
		unsigned dst_offset = cc->offset;
		size_t n = len;

		if (folio_test_partial_kmap(page_folio(dst_page)) ||
		    folio_test_partial_kmap(page_folio(src_page))) {
			dst_page += dst_offset / PAGE_SIZE;
			dst_offset = offset_in_page(dst_offset);
			src_page += src_offset / PAGE_SIZE;
			src_offset = offset_in_page(src_offset);
			n = min(PAGE_SIZE - src_offset, PAGE_SIZE - dst_offset);
			n = min(n, len);
		}

		dst_addr = kmap_local_page(dst_page) + dst_offset;
		src_addr = kmap_local_page(src_page) + src_offset;

		memcpy(dst_addr, src_addr, n);

		kunmap_local(src_addr);
		kunmap_local(dst_addr);

		cc->size -= n;
		cc->offset += n;
		src_offset += n;
		len -= n;
		copied += n;
	}
	return copied;
}

/*
 * Take a free slot of the area for a copy. The slot belongs to no page pool,
 * and it holds one pool reference. The caller fills the page of the slot,
 * posts the CQE and takes the user reference. If the caller cannot post the
 * CQE, it gives the slot back with io_zcrx_return_slot().
 */
static bool io_zcrx_alloc_copy_slot(struct io_zcrx_ifq *ifq,
				    struct io_zcrx_slot *slot)
{
	struct net_iov *niov;
	struct page *page;
	u64 area_off;

	if (!ifq->maio) {
		niov = io_alloc_fallback_niov(ifq);
		if (!niov)
			return false;
		*slot = io_zcrx_niov_slot(niov);
		return true;
	}

	page = io_zcrx_maio_copy_page(ifq, &area_off);
	if (!page)
		return false;
	/* A MAIO instance has one area, and a slot of it is one page. */
	slot->area = ifq->areas[0];
	slot->idx = (area_off & ~IORING_ZCRX_AREA_MASK) >> PAGE_SHIFT;
	return true;
}

static ssize_t io_zcrx_copy_chunk(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
				  struct page *src_page, unsigned int src_offset,
				  size_t len)
{
	size_t copied = 0;
	int ret = 0;

	while (len) {
		struct io_copy_cache cc;
		struct io_zcrx_slot slot;
		size_t n;

		if (!io_zcrx_alloc_copy_slot(ifq, &slot)) {
			ret = -ENOMEM;
			break;
		}

		cc.page = io_zcrx_slot_page(slot);
		cc.offset = 0;
		cc.size = PAGE_SIZE;

		n = io_copy_page(&cc, src_page, src_offset, len);

		if (!io_zcrx_queue_cqe(req, slot, ifq, 0, n)) {
			io_zcrx_return_slot(slot);
			ret = -ENOSPC;
			break;
		}

		io_zcrx_get_uref(slot);
		/* Preserve the existing ABI: count successfully queued fallback CQEs. */
		if (ifq->notif_stats) {
			zcrx_stat_add(&ifq->notif_stats->copy_count, 1);
			zcrx_stat_add(&ifq->notif_stats->copy_bytes, n);
		}
		src_offset += n;
		len -= n;
		copied += n;
	}

	if (copied)
		zcrx_send_notif(ifq, ZCRX_EVENT_COPY);

	return copied ? copied : ret;
}

static void io_zcrx_account_copy(struct io_zcrx_ifq *ifq, ssize_t copied)
{
	if (copied <= 0)
		return;
	if (ifq->maio)
		spin_lock_bh(&ifq->alloc_lock);
	if (ifq->notif_stats) {
		zcrx_stat_add(&ifq->notif_stats->copy_count, 1);
		zcrx_stat_add(&ifq->notif_stats->copy_bytes, copied);
	}
	if (ifq->maio)
		spin_unlock_bh(&ifq->alloc_lock);
	zcrx_send_notif(ifq, ZCRX_EVENT_COPY);
}

static int io_zcrx_copy_frag(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
			     const skb_frag_t *frag, int off, int len)
{
	struct page *page = skb_frag_page(frag);

	return io_zcrx_copy_chunk(req, ifq, page, off + skb_frag_off(frag), len);
}

/**
 * io_zcrx_maio_page_slot() - find the slot of bytes that can pass by reference
 * @ifq:	a MAIO instance
 * @page:	the page that holds the bytes
 * @page_off:	the offset of the first byte in @page
 * @len:	the number of bytes
 * @recycle:	the skb that carries @page is marked for page pool recycling
 * @slot:	the slot of @page, set if the function returns true
 *
 * Tell whether the bytes [@page_off, @page_off + @len) of @page can pass by
 * reference. They can if a page pool of @ifq owns @page as a slot of the area
 * and the bytes lie in this one page. A fallback page of such a pool is an
 * ordinary page and no slot. A page that no pool owns, for example a page of
 * the area that the process sent with SEND_ZC, is no slot either.
 *
 * Only an skb marked for recycling (skb->pp_recycle) holds one pool reference
 * to each pool page that it carries. The reference pins the pool fields of
 * the page, so io_zcrx_maio_page_owned() reads them safely, and the pool does
 * not go away. An skb without the mark holds a pool page by a plain reference
 * at most, for example after a splice. The pool may release such a page at any
 * time, so the function does not trust it.
 *
 * Return: true if the bytes can pass by reference. Then @slot names the slot.
 * False if the caller must copy the bytes.
 */
static bool io_zcrx_maio_page_slot(struct io_zcrx_ifq *ifq, struct page *page,
				   unsigned int page_off, size_t len,
				   bool recycle, struct io_zcrx_slot *slot)
{
	struct io_zcrx_area *area = ifq->areas[0];

	if (page_off + len > PAGE_SIZE)
		return false;
	if (!recycle || !io_zcrx_maio_page_owned(ifq, page))
		return false;
	if (!io_zcrx_kmem_lookup(area, page, &slot->idx))
		return false;
	slot->area = area;
	return true;
}

/*
 * Pass a reference to @len bytes at @off in the buffer of a slot. The bytes
 * stay in the buffer. The process reads them there, and it returns the slot
 * through the refill ring.
 */
static int io_zcrx_ref_slot(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
			    struct io_zcrx_slot slot, int off, int len)
{
	if (!io_zcrx_queue_cqe(req, slot, ifq, off, len))
		return -ENOSPC;

	/*
	 * Prevent it from being recycled while user is accessing it.
	 * It has to be done before grabbing a user reference.
	 */
	page_pool_ref_netmem(io_zcrx_slot_netmem(slot));
	io_zcrx_get_uref(slot);
	return len;
}

static int io_zcrx_recv_frag(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
			     const skb_frag_t *frag, int off, int len,
			     bool recycle)
{
	struct io_zcrx_slot slot;
	struct net_iov *niov;
	struct page_pool *pp;

	if (unlikely(!skb_frag_is_net_iov(frag))) {
		/*
		 * A readable page. A MAIO instance passes a reference to a
		 * page of its own pools. It copies every other page.
		 */
		if (ifq->maio &&
		    io_zcrx_maio_page_slot(ifq, skb_frag_page(frag),
					   off + skb_frag_off(frag), len,
					   recycle, &slot))
			return io_zcrx_ref_slot(req, ifq, slot,
						off + skb_frag_off(frag), len);
		return io_zcrx_copy_frag(req, ifq, frag, off, len);
	}

	/*
	 * A net_iov belongs to a provider. It is memory that the CPU may not
	 * read, so no instance can copy it. An instance accepts the net_iov of
	 * its own pools only, and a MAIO instance has none.
	 */
	niov = netmem_to_net_iov(frag->netmem);
	pp = niov->desc.pp;

	if (!pp || pp->mp_ops != &io_uring_pp_zc_ops || io_pp_to_ifq(pp) != ifq)
		return -EFAULT;

	return io_zcrx_ref_slot(req, ifq, io_zcrx_niov_slot(niov),
				off + skb_frag_off(frag), len);
}

/*
 * Receive the bytes of the linear part of an skb. A MAIO instance passes a
 * reference when the bytes lie in one page that one of its pools owns. A
 * driver that keeps the headers in a private head puts no payload there, so
 * this case is rare. The instance copies in every other case, also when the
 * bytes span two pages.
 */
static ssize_t io_zcrx_recv_head(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
				 struct sk_buff *skb, unsigned int offset,
				 size_t len)
{
	struct page *page = virt_to_page(skb->data);
	unsigned int page_off = offset_in_page(skb->data) + offset;
	struct io_zcrx_slot slot;

	if (ifq->maio &&
	    io_zcrx_maio_page_slot(ifq, page, page_off, len, skb->pp_recycle,
				   &slot))
		return io_zcrx_ref_slot(req, ifq, slot, page_off, len);
	return io_zcrx_copy_chunk(req, ifq, page, page_off, len);
}

static int
io_zcrx_recv_skb(read_descriptor_t *desc, struct sk_buff *skb,
		 unsigned int offset, size_t len)
{
	struct io_zcrx_args *args = desc->arg.data;
	struct io_zcrx_ifq *ifq = args->ifq;
	struct io_kiocb *req = args->req;
	struct sk_buff *frag_iter;
	unsigned start, start_off = offset;
	struct skb_shared_info *shi;
	int i, ret = 0;

	len = min_t(size_t, len, desc->count);
	/*
	 * __tcp_read_sock() always calls io_zcrx_recv_skb one last time, even
	 * if desc->count is already 0. This is caused by the if (offset + 1 !=
	 * skb->len) check. Return early in this case to break out of
	 * __tcp_read_sock().
	 */
	if (!len)
		return 0;
	if (unlikely(args->nr_skbs++ > IO_SKBS_PER_CALL_LIMIT))
		return -EAGAIN;

	if (unlikely(offset < skb_headlen(skb))) {
		ssize_t copied;
		size_t to_copy;

		to_copy = min_t(size_t, skb_headlen(skb) - offset, len);
		copied = io_zcrx_recv_head(req, ifq, skb, offset, to_copy);
		if (copied < 0) {
			ret = copied;
			goto out;
		}
		offset += copied;
		len -= copied;
		if (!len)
			goto out;
		if (offset != skb_headlen(skb))
			goto out;
	}

	start = skb_headlen(skb);
	shi = skb_shinfo(skb);

	for (i = 0; i < shi->nr_frags; i++) {
		const skb_frag_t *frag = &shi->frags[i];
		unsigned frag_end = start + skb_frag_size(frag);

		if (WARN_ON(start > offset + len))
			return -EFAULT;

		if (offset < frag_end) {
			unsigned copy = min(frag_end - offset, len);
			unsigned frag_off = offset - start;

			ret = io_zcrx_recv_frag(req, ifq, frag, frag_off, copy,
						skb->pp_recycle);
			if (ret < 0)
				goto out;

			offset += ret;
			len -= ret;
			if (len == 0 || ret != copy)
				goto out;
		}
		start = frag_end;
	}

	skb_walk_frags(skb, frag_iter) {
		unsigned frag_end;

		if (WARN_ON(start > offset + len))
			return -EFAULT;

		frag_end = start + frag_iter->len;
		if (offset < frag_end) {
			unsigned copy = min(frag_end - offset, len);
			unsigned frag_off = offset - start;
			size_t count;

			count = desc->count;
			ret = io_zcrx_recv_skb(desc, frag_iter, frag_off, copy);
			desc->count = count;
			if (ret < 0)
				goto out;

			offset += ret;
			len -= ret;
			if (len == 0 || ret != copy)
				goto out;
		}
		start = frag_end;
	}

out:
	/* Bytes left in len mean an error stopped the walk early. */
	if (len)
		args->stopped_early = true;
	if (offset == start_off)
		return ret;
	desc->count -= (offset - start_off);
	return offset - start_off;
}

static int io_zcrx_tcp_recvmsg(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
				struct sock *sk, int flags,
				unsigned issue_flags, unsigned int *outlen)
{
	unsigned int len = *outlen;
	struct io_zcrx_args args = {
		.req = req,
		.ifq = ifq,
	};
	read_descriptor_t rd_desc = {
		.count = len ? len : UINT_MAX,
		.arg.data = &args,
	};
	int ret;

	lock_sock(sk);
	ret = tcp_read_sock(sk, &rd_desc, io_zcrx_recv_skb);
	if (len && ret > 0)
		*outlen = len - ret;
	if (ret <= 0) {
		if (ret < 0 || sock_flag(sk, SOCK_DONE))
			goto out;
		if (sk->sk_err)
			ret = sock_error(sk);
		else if (sk->sk_shutdown & RCV_SHUTDOWN)
			goto out;
		else if (sk->sk_state == TCP_CLOSE)
			ret = -ENOTCONN;
		else
			ret = -EAGAIN;
	} else if ((issue_flags & IO_URING_F_MULTISHOT) &&
		   (unlikely(args.nr_skbs > IO_SKBS_PER_CALL_LIMIT) ||
		    args.stopped_early)) {
		ret = IOU_REQUEUE;
	} else if (sock_flag(sk, SOCK_DONE)) {
		/* Make it to retry until it finally gets 0. */
		if (issue_flags & IO_URING_F_MULTISHOT)
			ret = IOU_REQUEUE;
		else
			ret = -EAGAIN;
	}
out:
	release_sock(sk);
	return ret;
}

/* All allocations and copies precede the exact-head claim. */
#define IO_ZCRX_UDP_MAX_LEN 65507
#define IO_ZCRX_UDP_DROP_BATCH 32

struct io_zcrx_udp_steal {
	struct sk_buff *skb;
	u16 frag;
	u16 slot_idx;
};

struct io_zcrx_udp {
	struct io_uring_zcrx_dgram desc;
	struct io_zcrx_slot slots[IORING_ZCRX_DGRAM_MAX_RANGES];
	struct io_zcrx_udp_steal steals[IORING_ZCRX_DGRAM_MAX_RANGES];
	u64 steal_mask;
	unsigned int nr;
	u16 nr_steals;
};

int io_zcrx_dgram_prep(struct io_kiocb *req)
{
	BUILD_BUG_ON(IORING_ZCRX_DGRAM_MAX_RANGES > 64);
	return 0;
}

static void io_zcrx_udp_abort(struct io_zcrx_udp *udp)
{
	while (udp->nr) {
		unsigned int idx = --udp->nr;
		struct io_zcrx_slot slot = udp->slots[idx];

		if (udp->steal_mask & BIT_ULL(idx))
			continue;
		io_zcrx_maio_page_put(slot.area->ifq, io_zcrx_slot_page(slot));
	}
	udp->nr_steals = 0;
	udp->steal_mask = 0;
}

static bool io_zcrx_udp_readable(const struct sk_buff *skb)
{
	struct sk_buff *child;

	if (!skb_frags_readable(skb))
		return false;
	skb_walk_frags(skb, child)
		if (!io_zcrx_udp_readable(child))
			return false;
	return true;
}

static bool io_zcrx_maio_page_slot_cached(struct io_zcrx_ifq *ifq,
					  struct page *page,
					  unsigned int page_off, size_t len,
					  bool recycle,
					  struct io_zcrx_slot *slot,
					  struct page_pool **last_pp)
{
	struct io_zcrx_area *area = ifq->areas[0];
	struct page_pool *pp;

	if (page_off + len > PAGE_SIZE || !recycle || !page_pool_page_is_pp(page))
		return false;
	pp = netmem_get_pp(page_to_netmem(page));
	if (pp != *last_pp) {
		if (pp->mp_ops != &io_uring_pp_maio_ops || io_pp_to_ifq(pp) != ifq)
			return false;
		*last_pp = pp;
	}
	if (!io_zcrx_kmem_lookup(area, page, &slot->idx))
		return false;
	slot->area = area;
	return true;
}

static int io_zcrx_udp_piece(struct io_zcrx_ifq *ifq, struct page *page,
			     unsigned int off, unsigned int len, bool recycle,
			     struct sk_buff *steal_skb, u16 frag_idx,
			     struct io_zcrx_udp *udp,
			     struct page_pool **last_pp)
{
	while (len) {
		struct io_uring_zcrx_dgram_range *range;
		struct io_zcrx_slot slot;
		unsigned int n, page_off = offset_in_page(off);
		struct page *src = page + (off >> PAGE_SHIFT);
		bool in_place;

		if (udp->nr == IORING_ZCRX_DGRAM_MAX_RANGES)
			return -EMSGSIZE;
		n = min_t(unsigned int, len, PAGE_SIZE - page_off);
		in_place = io_zcrx_maio_page_slot_cached(ifq, src, page_off, n,
							 recycle, &slot, last_pp);
		if (in_place) {
			if (steal_skb) {
				udp->steals[udp->nr_steals++] = (struct io_zcrx_udp_steal) {
					.skb = steal_skb,
					.frag = frag_idx,
					.slot_idx = udp->nr,
				};
				udp->steal_mask |= BIT_ULL(udp->nr);
			} else {
				io_zcrx_maio_page_get(ifq, src);
			}
			udp->desc.in_place_bytes += n;
			udp->desc.flags |= IORING_ZCRX_DGRAM_IN_PLACE;
		} else {
			struct io_copy_cache cc;

			if (!io_zcrx_alloc_copy_slot(ifq, &slot))
				return -ENOBUFS;
			cc = (struct io_copy_cache) {
				.page = io_zcrx_slot_page(slot), .size = PAGE_SIZE,
			};
			io_copy_page(&cc, src, page_off, n);
			udp->desc.copied_bytes += n;
			udp->desc.flags |= IORING_ZCRX_DGRAM_COPIED;
			io_zcrx_account_copy(ifq, n);
		}
		range = &udp->desc.ranges[udp->nr];
		range->off = io_zcrx_slot_off(ifq, slot, in_place ? page_off : 0);
		range->len = n;
		range->flags = in_place ? 0 : IORING_ZCRX_RANGE_COPIED;
		udp->slots[udp->nr++] = slot;
		off += n;
		len -= n;
	}
	return 0;
}

static int io_zcrx_udp_walk(struct io_zcrx_ifq *ifq, struct sk_buff *skb,
			    struct io_zcrx_udp *udp, struct page_pool **last_pp,
			    bool is_child)
{
	struct sk_buff *child;
	unsigned int i, len = skb_headlen(skb);
	bool stealable = skb->pp_recycle && !skb_cloned(skb) &&
			 !skb_has_shared_frag(skb) && !skb_zcopy(skb) &&
			 (!is_child || !skb_shared(skb));
	int ret;

	if (len) {
		ret = io_zcrx_udp_piece(ifq, virt_to_page(skb->data),
					offset_in_page(skb->data), len,
					skb->pp_recycle, NULL, 0, udp, last_pp);
		if (ret)
			return ret;
	}
	for (i = 0; i < skb_shinfo(skb)->nr_frags; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
		unsigned int foff = skb_frag_off(frag);
		unsigned int flen = skb_frag_size(frag);
		struct sk_buff *steal_skb = NULL;

		if (skb_frag_is_net_iov(frag))
			return -EOPNOTSUPP;
		if (stealable && offset_in_page(foff) + flen <= PAGE_SIZE)
			steal_skb = skb;
		ret = io_zcrx_udp_piece(ifq, skb_frag_page(frag), foff, flen,
					skb->pp_recycle, steal_skb, i, udp,
					last_pp);
		if (ret)
			return ret;
	}
	skb_walk_frags(skb, child) {
		ret = io_zcrx_udp_walk(ifq, child, udp, last_pp, true);
		if (ret)
			return ret;
	}
	return 0;
}

static int io_zcrx_udp_stage(struct io_zcrx_ifq *ifq, struct sk_buff *skb,
			     unsigned int limit, struct io_zcrx_udp *udp)
{
	struct sockaddr_in *peer = (struct sockaddr_in *)&udp->desc.peer;
	struct sockaddr_in *local = (struct sockaddr_in *)&udp->desc.local;
	struct page_pool *last_pp = NULL;
	int ret;

	if ((skb_is_gso(skb) && !(skb_shinfo(skb)->gso_type & SKB_GSO_UDP_L4)) ||
	    skb->len > IO_ZCRX_UDP_MAX_LEN)
		return -EOPNOTSUPP;
	if (skb->len > (limit ? limit : IO_ZCRX_UDP_MAX_LEN))
		return -EMSGSIZE;
	udp->desc.size = sizeof(udp->desc);
	udp->desc.reserved0 = 0;
	udp->desc.flags = IORING_ZCRX_DGRAM_END;
	if (skb_is_gso(skb)) {
		udp->desc.gso_size = skb_shinfo(skb)->gso_size;
		udp->desc.flags |= IORING_ZCRX_DGRAM_GSO;
	}
	udp->desc.len = skb->len;
	udp->desc.peer_len = sizeof(*peer);
	peer->sin_family = AF_INET;
	peer->sin_port = udp_hdr(skb)->source;
	peer->sin_addr.s_addr = ip_hdr(skb)->saddr;
	udp->desc.local_len = sizeof(*local);
	local->sin_family = AF_INET;
	local->sin_port = udp_hdr(skb)->dest;
	local->sin_addr.s_addr = ip_hdr(skb)->daddr;
	udp->desc.ifindex = inet_iif(skb);
	ret = io_zcrx_udp_walk(ifq, skb, udp, &last_pp, false);
	udp->desc.nr_ranges = udp->nr;
	if (!ret && udp->desc.copied_bytes + udp->desc.in_place_bytes != skb->len)
		ret = -EFAULT;
	return ret;
}

static void io_zcrx_udp_settle_steals(struct sk_buff *top,
				      struct io_zcrx_udp *udp)
{
	bool top_exclusive = refcount_read(&top->users) == 1 &&
			     !skb_cloned(top) && !skb_has_shared_frag(top) &&
			     !skb_zcopy(top);
	unsigned int i = 0;

	if (!udp->nr_steals)
		return;
	while (i < udp->nr_steals) {
		struct sk_buff *part = udp->steals[i].skb;
		struct skb_shared_info *shinfo;
		unsigned int j = i, f, k;
		bool take;
		u16 cut;

		while (j < udp->nr_steals && udp->steals[j].skb == part)
			j++;
		take = top_exclusive &&
		       (part == top ||
			(!skb_shared(part) && !skb_cloned(part) &&
			 !skb_has_shared_frag(part) && !skb_zcopy(part)));
		if (!take) {
			for (k = i; k < j; k++) {
				struct io_zcrx_slot slot = udp->slots[udp->steals[k].slot_idx];

				io_zcrx_maio_page_get(slot.area->ifq,
						      io_zcrx_slot_page(slot));
			}
			i = j;
			continue;
		}
		shinfo = skb_shinfo(part);
		cut = udp->steals[i].frag;
		k = i;
		for (f = cut; f < shinfo->nr_frags; f++) {
			if (k < j && udp->steals[k].frag == f) {
				k++;
				continue;
			}
			skb_netmem_unref(skb_frag_netmem(&shinfo->frags[f]),
					 part->pp_recycle);
		}
		shinfo->nr_frags = cut;
		i = j;
	}
	udp->nr_steals = 0;
	udp->steal_mask = 0;
}

/* UDP diagnostic writers share the MAIO provider's statistics lock. */
static void io_zcrx_udp_stat_add(struct io_zcrx_ifq *ifq, size_t offset, u64 n)
{
	if (!IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) || !ifq->notif_stats ||
	    offset + sizeof(n) > ifq->notif_stats_size)
		return;
	spin_lock_bh(&ifq->alloc_lock);
	zcrx_stat_add((u64 *)((char *)ifq->notif_stats + offset), n);
	spin_unlock_bh(&ifq->alloc_lock);
}

static void io_zcrx_udp_publish_urefs(struct io_zcrx_udp *udp)
{
	unsigned int idx;

	for (idx = 0; idx < udp->nr; idx++)
		io_zcrx_get_uref(udp->slots[idx]);
	if (IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG) &&
	    udp->desc.in_place_bytes) {
		struct io_zcrx_ifq *ifq = udp->slots[0].area->ifq;
		u32 refs = 0;

		for (idx = 0; idx < udp->nr; idx++)
			refs += !(udp->desc.ranges[idx].flags &
				  IORING_ZCRX_RANGE_COPIED);
		io_zcrx_udp_stat_add(ifq,
				     offsetof(struct zcrx_stats,
					      dgram_ref_count),
				     refs);
		io_zcrx_udp_stat_add(ifq,
				     offsetof(struct zcrx_stats,
					      dgram_ref_bytes),
				     udp->desc.in_place_bytes);
	}
}

static void io_zcrx_udp_fill_cqe(struct io_kiocb *req,
				 struct io_uring_cqe *cqe, int ret)
{
	cqe->user_data = req->cqe.user_data;
	cqe->res = ret;
	cqe->flags = 0;
	if (req->ctx->flags & IORING_SETUP_CQE_MIXED)
		cqe->flags = IORING_CQE_F_32;
	if (req->ctx->flags & (IORING_SETUP_CQE_MIXED | IORING_SETUP_CQE32))
		memset(cqe->big_cqe, 0, sizeof(req->big_cqe));
	req->flags |= REQ_F_CQE_SKIP;
}

enum io_zcrx_udp_drop {
	IO_ZCRX_UDP_CSUM,
	IO_ZCRX_UDP_UNSUPPORTED,
	IO_ZCRX_UDP_GSO,
	IO_ZCRX_UDP_RANGES,
};

static void io_zcrx_udp_drop(struct io_zcrx_ifq *ifq, struct sock *sk,
			     struct sk_buff *skb, enum io_zcrx_udp_drop reason)
{
	static const unsigned int offsets[] = {
		offsetof(struct zcrx_stats, dgram_drop_csum),
		offsetof(struct zcrx_stats, dgram_drop_unsupported),
		offsetof(struct zcrx_stats, dgram_drop_gso),
		offsetof(struct zcrx_stats, dgram_drop_ranges),
	};

	if (udp_zcrx_commit_skb(sk, skb)) {
		io_zcrx_udp_stat_add(ifq, offsets[reason], 1);
		if (reason == IO_ZCRX_UDP_CSUM)
			UDP_INC_STATS(sock_net(sk), UDP_MIB_CSUMERRORS);
		UDP_INC_STATS(sock_net(sk), UDP_MIB_INERRORS);
		udp_drops_inc(sk);
		kfree_skb_reason(skb, reason == IO_ZCRX_UDP_CSUM ?
			SKB_DROP_REASON_UDP_CSUM : SKB_DROP_REASON_NOT_SPECIFIED);
		return;
	}
	consume_skb(skb);
}

static void io_zcrx_udp_flush(struct io_zcrx_ifq *ifq)
{
	struct zcrx_ctrl flush = {};

	zcrx_flush_rq(NULL, ifq, &flush);
	io_zcrx_udp_stat_add(ifq, offsetof(struct zcrx_stats, dgram_rq_flush), 1);
}

static int io_zcrx_udp_recv_common(struct io_kiocb *req,
				   struct io_zcrx_ifq *ifq,
				   struct socket *sock,
				   struct page *page,
				   void __user *umeta,
				   unsigned int limit,
				   struct io_zcrx_udp *udp)
{
	struct sock *sk = sock->sk;
	struct sk_buff *skb;
	struct io_uring_cqe *cqe;
	unsigned int drops = 0;
	bool flushed = false, locked = false;
	size_t copy_len;
	int ret, off;

	if (unlikely(page)) {
		unsigned int idx;

		if (io_zcrx_kmem_lookup(ifq->areas[0], page, &idx))
			return -EINVAL;
	}
	/*
	 * Take lock_sock only until ZCRX_MAPPED is published, which permanently
	 * excludes named attachment. Steady-state UDP receives dequeue locklessly
	 * via __skb_recv_udp()/udp_zcrx_commit_skb(), matching stock udp_recvmsg().
	 */
	if (unlikely(!udp_test_bit(ZCRX_MAPPED, sk))) {
		lock_sock(sk);
		locked = true;
	}
	if (unlikely(READ_ONCE(sk->sk_prot) != &udp_prot || sock_rx_owned(sk) ||
		     READ_ONCE(sk->sk_user_data) ||
		     READ_ONCE(udp_sk(sk)->encap_type))) {
		ret = -EOPNOTSUPP;
		goto unlock;
	}
	sock_rps_record_flow(sk);
	if (unlikely(!READ_ONCE(ifq->netdev))) {
		io_zcrx_udp_flush(ifq);
		flushed = true;
	}
retry:
	if (fatal_signal_pending(current)) {
		ret = -EINTR;
		goto unlock;
	}
	off = -1;
	skb = __skb_recv_udp(sk, MSG_PEEK | MSG_DONTWAIT, &off, &ret);
	if (!skb)
		goto unlock;
	memset(&udp->desc, 0, offsetof(struct io_uring_zcrx_dgram, ranges));
	udp->nr = 0;
	udp->nr_steals = 0;
	udp->steal_mask = 0;
	if (!io_zcrx_udp_readable(skb)) {
		io_zcrx_udp_drop(ifq, sk, skb, IO_ZCRX_UDP_UNSUPPORTED);
		goto next;
	}
	if (skb_is_gso(skb) && !(skb_shinfo(skb)->gso_type & SKB_GSO_UDP_L4)) {
		io_zcrx_udp_drop(ifq, sk, skb, IO_ZCRX_UDP_GSO);
		goto next;
	}
	if (udp_lib_checksum_complete(skb)) {
		io_zcrx_udp_drop(ifq, sk, skb, IO_ZCRX_UDP_CSUM);
		goto next;
	}
	ret = io_zcrx_udp_stage(ifq, skb, limit, udp);
	if (ret) {
		io_zcrx_udp_abort(udp);
		if (ret == -ENOBUFS) {
			if (!flushed) {
				io_zcrx_udp_flush(ifq);
				flushed = true;
				consume_skb(skb);
				goto retry;
			}
			goto free_skb;
		}
		if (ret == -EMSGSIZE &&
		    skb->len > (limit ? limit : IO_ZCRX_UDP_MAX_LEN))
			goto free_skb;
		io_zcrx_udp_drop(ifq, sk, skb, ret == -EMSGSIZE ?
				 IO_ZCRX_UDP_RANGES : IO_ZCRX_UDP_UNSUPPORTED);
		goto next;
	}
	if (!io_defer_get_uncommited_cqe(req->ctx, &cqe)) {
		ret = -ENOSPC;
		goto abort;
	}
	if (!udp_zcrx_commit_skb(sk, skb)) {
		req_set_fail(req);
		io_zcrx_udp_fill_cqe(req, cqe, -EAGAIN);
		ret = -EAGAIN;
		goto abort;
	}
	io_zcrx_udp_settle_steals(skb, udp);
	if (unlikely(locked)) {
		BPF_CGROUP_RUN_SA_PROG(sk, (struct sockaddr *)&udp->desc.peer,
				       &udp->desc.peer_len,
				       CGROUP_UDP4_RECVMSG);
		udp_set_bit(ZCRX_MAPPED, sk);
		skb_consume_udp(sk, skb, udp->desc.len);
		release_sock(sk);
		locked = false;
	} else {
		BPF_CGROUP_RUN_PROG_UDP4_RECVMSG_LOCK(sk,
						      (struct sockaddr *)&udp->desc.peer,
						      &udp->desc.peer_len);
		skb_consume_udp(sk, skb, udp->desc.len);
	}
	copy_len = offsetof(struct io_uring_zcrx_dgram, ranges) +
		   udp->nr * sizeof(udp->desc.ranges[0]);
	if (likely(umeta)) {
		if (unlikely(copy_to_user(umeta, &udp->desc, copy_len))) {
			io_zcrx_udp_abort(udp);
			UDP_INC_STATS(sock_net(sk), UDP_MIB_INERRORS);
			req_set_fail(req);
			ret = -EFAULT;
		} else {
			io_zcrx_udp_publish_urefs(udp);
			UDP_INC_STATS(sock_net(sk), UDP_MIB_INDATAGRAMS);
			ret = udp->desc.len;
		}
	} else {
		void *dst = kmap_local_page(page);

		memcpy(dst, &udp->desc, copy_len);
		kunmap_local(dst);
		set_page_dirty_lock(page);
		io_zcrx_udp_publish_urefs(udp);
		UDP_INC_STATS(sock_net(sk), UDP_MIB_INDATAGRAMS);
		ret = udp->desc.len;
	}
	io_zcrx_udp_fill_cqe(req, cqe, ret);
	return ret;
next:
	if (++drops == IO_ZCRX_UDP_DROP_BATCH) {
		ret = -EAGAIN;
		goto unlock;
	}
	cond_resched();
	goto retry;
abort:
	io_zcrx_udp_abort(udp);
free_skb:
	consume_skb(skb);
unlock:
	if (unlikely(locked))
		release_sock(sk);
	return ret;
}

static int __maybe_unused io_zcrx_udp_recv_pinned(struct io_kiocb *req,
						  struct io_zcrx_ifq *ifq,
						  struct socket *sock,
						  struct page *page,
						  unsigned int limit)
{
	return io_zcrx_udp_recv_common(req, ifq, sock, page, NULL, limit,
				       req->async_data);
}

int io_zcrx_recv_dgram(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
		       struct socket *sock, unsigned long metadata,
		       unsigned int limit, unsigned int issue_flags)
{
	struct sock *sk = sock->sk;
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
	struct io_zcrx_udp *udp, *udp_alloc = NULL;
	int ret;

	BUILD_BUG_ON(sizeof(struct io_uring_zcrx_dgram) > PAGE_SIZE);
	if (!ifq->maio || sk->sk_family != AF_INET || sock->type != SOCK_DGRAM ||
	    sk->sk_protocol != IPPROTO_UDP || READ_ONCE(sk->sk_prot) != &udp_prot)
		return -EOPNOTSUPP;
	io_zcrx_kmem_mark_rx(ifq->areas[0]->kmem);
	ret = security_socket_recvmsg(sock, &msg, limit ?: IO_ZCRX_UDP_MAX_LEN,
				      MSG_DONTWAIT);
	if (ret)
		return ret;
	if (!access_ok((void __user *)metadata, sizeof(struct io_uring_zcrx_dgram)))
		return -EFAULT;
	ret = io_zcrx_maio_check_user_range(ifq, metadata, PAGE_SIZE);
	if (unlikely(ret))
		return ret;
	if (skb_queue_empty_lockless(&sk->sk_receive_queue) &&
	    skb_queue_empty_lockless(&udp_sk(sk)->reader_queue) &&
	    !READ_ONCE(sk->sk_err) && !sock_rx_owned(sk) &&
	    !READ_ONCE(sk->sk_user_data) && !READ_ONCE(udp_sk(sk)->encap_type) &&
	    READ_ONCE(ifq->netdev))
		return -EAGAIN;
	if (likely(!(issue_flags & IO_URING_F_UNLOCKED))) {
		struct io_ring_ctx *ctx = req->ctx;

		lockdep_assert_held(&ctx->uring_lock);
		udp = ctx->zcrx_udp_scratch;
		if (unlikely(!udp)) {
			udp = kzalloc_obj(*udp, GFP_KERNEL_ACCOUNT);
			if (!udp)
				return -ENOMEM;
			ctx->zcrx_udp_scratch = udp;
		}
	} else {
		udp_alloc = kzalloc_obj(*udp_alloc, GFP_KERNEL_ACCOUNT);
		if (!udp_alloc)
			return -ENOMEM;
		udp = udp_alloc;
	}
	ret = io_zcrx_udp_recv_common(req, ifq, sock, NULL,
				      (void __user *)metadata, limit, udp);
	kfree(udp_alloc);
	return ret;
}

int io_zcrx_recv(struct io_kiocb *req, struct io_zcrx_ifq *ifq,
		 struct socket *sock, unsigned int flags,
		 unsigned issue_flags, unsigned int *len)
{
	struct sock *sk = sock->sk;
	const struct proto *prot = READ_ONCE(sk->sk_prot);

	if (prot->recvmsg != tcp_recvmsg)
		return -EPROTONOSUPPORT;

	if (ifq->maio && ifq->nr_areas)
		io_zcrx_kmem_mark_rx(ifq->areas[0]->kmem);
	sock_rps_record_flow(sk);
	return io_zcrx_tcp_recvmsg(req, ifq, sk, flags, issue_flags, len);
}

#ifdef CONFIG_IO_URING_OPAQUE_UDP_KUNIT_TEST
#include "zcrx_udp_test.c"
#endif
