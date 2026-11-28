/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_MEMMAP_H
#define IO_URING_MEMMAP_H

#include <linux/types.h>
#include <uapi/linux/io_uring.h>

#define IORING_MAP_OFF_PARAM_REGION		0x20000000ULL
#define IORING_MAP_OFF_ZCRX_REGION		0x30000000ULL
#define IORING_MAP_OFF_ZCRX_AREA		0x38000000ULL
#define IORING_MAP_OFF_OPAQUE_RX		0x40000000ULL
#define IORING_MAP_OFF_OPAQUE_RX_ACK	0x48000000ULL
#define IORING_OFF_OPAQUE_RX_SHIFT	16

#define IORING_OFF_ZCRX_SHIFT		16
#define IORING_ZCRX_ID_MAX		((0xffffffffULL & ~IORING_OFF_MMAP_MASK) >> \
					 IORING_OFF_ZCRX_SHIFT)

/* Reject high bits and sub-ID offsets instead of truncating them into an ID. */
static inline bool io_zcrx_mmap_id(u64 offset, unsigned int *id)
{
	u64 valid = IORING_OFF_MMAP_MASK |
		    (IORING_ZCRX_ID_MAX << IORING_OFF_ZCRX_SHIFT);
	u64 selector = offset & IORING_OFF_MMAP_MASK;

	if ((selector != IORING_MAP_OFF_ZCRX_REGION &&
	     selector != IORING_MAP_OFF_ZCRX_AREA) || offset & ~valid)
		return false;
	*id = (offset >> IORING_OFF_ZCRX_SHIFT) & IORING_ZCRX_ID_MAX;
	return true;
}

struct page **io_pin_pages(unsigned long uaddr, unsigned long len, int *npages);

#ifndef CONFIG_MMU
unsigned int io_uring_nommu_mmap_capabilities(struct file *file);
#endif
unsigned long io_uring_get_unmapped_area(struct file *file, unsigned long addr,
					 unsigned long len, unsigned long pgoff,
					 unsigned long flags);
int io_uring_mmap(struct file *file, struct vm_area_struct *vma);
int io_opaque_rx_mmap_prepare(struct vm_area_struct *vma,
			      struct io_mapped_region *region, bool ack);

void io_free_region(struct user_struct *user, struct io_mapped_region *mr);
unsigned long io_region_nr_accounted(struct io_mapped_region *mr);
int io_create_region(struct user_struct *user, struct io_mapped_region *mr,
		     struct io_uring_region_desc *reg,
		     unsigned long mmap_offset);

static inline void *io_region_get_ptr(struct io_mapped_region *mr)
{
	return mr->ptr;
}

static inline bool io_region_is_set(struct io_mapped_region *mr)
{
	return !!mr->nr_pages;
}

static inline void io_region_publish(struct io_ring_ctx *ctx,
				     struct io_mapped_region *src_region,
				     struct io_mapped_region *dst_region)
{
	/*
	 * Once published mmap can find it without holding only the ->mmap_lock
	 * and not ->uring_lock.
	 */
	guard(mutex)(&ctx->mmap_lock);
	*dst_region = *src_region;
}

static inline size_t io_region_size(struct io_mapped_region *mr)
{
	return (size_t) mr->nr_pages << PAGE_SHIFT;
}

#endif
