/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_OPAQUE_MAG_H
#define IO_URING_OPAQUE_MAG_H

#include <linux/local_lock.h>
#include <linux/interrupt.h>
#include <linux/irq_work.h>
#include <linux/magazine.h>
#include <linux/percpu.h>

/* Task and softirq never mutate the same pair, including on the same CPU. */
struct io_opaque_mag_cpu {
	local_lock_t task_lock;
	struct magazine_user task;
	struct magazine_user irq;
};

struct io_opaque_mag {
	struct magazine_depot *depot;
	struct io_opaque_mag_cpu __percpu *cpu;
	/* Emergency returns only: production entries are indices < capacity.
	 * Preallocated bits keep unexpected hardirq/NMI frees allocation-free.
	 */
	unsigned long *deferred;
	struct irq_work defer_work;
	struct tasklet_struct defer_tasklet;
};

/* Shallowest measured depth below 100 exchanges/1000 pairs at burst 64. */
#define IO_OPAQUE_MAG_DEPTH 16
/* Bound extra resident inventory to 8 MiB at 128 CPUs on 4 KiB pages. */
#define IO_OPAQUE_PAGE_MAG_DEPTH 4

/* Provision C + S entries for configured capacity C. Every possible CPU can
 * strand two full magazines in each of two contexts: S = CPUs * 4 * depth.
 * Cache stock must not consume the configured live-capacity guarantee.
 */
u64 io_opaque_mag_stock(void);
int io_opaque_mag_capacity(u64 configured, u32 *physical);
u64 io_opaque_page_mag_stock(void);
int io_opaque_page_mag_capacity(u64 configured, u32 *physical);

int io_opaque_mag_init(struct io_opaque_mag *mag, struct magazine_depot *depot);
void io_opaque_mag_destroy(struct io_opaque_mag *mag);
bool io_opaque_mag_take(struct io_opaque_mag *mag, unsigned long *entry);
bool io_opaque_mag_give(struct io_opaque_mag *mag, unsigned long entry);

#endif
