// SPDX-License-Identifier: GPL-2.0
/* Context-local magazines. Neither task nor softirq hits mask interrupts. */
#include <linux/interrupt.h>
#include <linux/slab.h>
#include "opaque_internal.h"

u64 io_opaque_mag_stock(void)
{
	return (u64)num_possible_cpus() * 2 * 2 * IO_OPAQUE_MAG_DEPTH;
}

u64 io_opaque_page_mag_stock(void)
{
	return (u64)num_possible_cpus() * 2 * 2 * IO_OPAQUE_PAGE_MAG_DEPTH;
}

static int io_opaque_mag_capacity_stock(u64 configured, u64 stock, u32 *physical)
{
	u64 total;

	if (check_add_overflow(configured, stock, &total) || total > U32_MAX)
		return -ENOMEM;
	*physical = total;
	return 0;
}

int io_opaque_mag_capacity(u64 configured, u32 *physical)
{
	return io_opaque_mag_capacity_stock(configured, io_opaque_mag_stock(), physical);
}

int io_opaque_page_mag_capacity(u64 configured, u32 *physical)
{
	return io_opaque_mag_capacity_stock(configured, io_opaque_page_mag_stock(), physical);
}

static void io_opaque_mag_drain(struct io_opaque_mag *mag)
{
	unsigned long entry;

	for_each_set_bit(entry, mag->deferred, mag->depot->capacity) {
		if (!test_and_clear_bit(entry, mag->deferred))
			continue;
		/* Give cannot fail for a conserved fixed-pool entry. Retain the bit
		 * on an invariant failure rather than silently dropping capacity.
		 */
		if (WARN_ON_ONCE(!io_opaque_mag_give(mag, entry)))
			set_bit(entry, mag->deferred);
	}
}

static void io_opaque_mag_defer_tasklet(struct tasklet_struct *tasklet)
{
	struct io_opaque_mag *mag = from_tasklet(mag, tasklet, defer_tasklet);

	io_opaque_mag_drain(mag);
}

static void io_opaque_mag_defer_work(struct irq_work *work)
{
	struct io_opaque_mag *mag = container_of(work, struct io_opaque_mag, defer_work);

	/* irq_work itself may run in hardirq. Only the tasklet touches a pair. */
	tasklet_schedule(&mag->defer_tasklet);
}

int io_opaque_mag_init(struct io_opaque_mag *mag, struct magazine_depot *depot)
{
	unsigned int cpu;
	gfp_t gfp;
	int ret;

	gfp = IO_OPAQUE_SETUP_GFP_AT(IO_OPAQUE_SETUP_PERCPU, IO_OPAQUE_SETUP_GFP);
	mag->cpu = alloc_percpu_gfp(struct io_opaque_mag_cpu, gfp);
	if (!mag->cpu)
		return -ENOMEM;
	/* The observer records identity only; never dereference a percpu address. */
	mag->depot = depot;
	init_irq_work(&mag->defer_work, io_opaque_mag_defer_work);
	tasklet_setup(&mag->defer_tasklet, io_opaque_mag_defer_tasklet);
	mag->deferred = io_opaque_setup_calloc(IO_OPAQUE_SETUP_MAG_DEFERRED,
					       BITS_TO_LONGS(depot->capacity),
					       sizeof(*mag->deferred));
	if (!mag->deferred) {
		ret = -ENOMEM;
		goto fail;
	}
	for_each_possible_cpu(cpu) {
		struct io_opaque_mag_cpu *local = per_cpu_ptr(mag->cpu, cpu);

		local_lock_init(&local->task_lock);
		ret = io_opaque_setup_attach(IO_OPAQUE_SETUP_REG_USER, depot, &local->task);
		if (ret)
			goto fail;
		ret = io_opaque_setup_attach(IO_OPAQUE_SETUP_REG_USER, depot, &local->irq);
		if (ret)
			goto fail;
	}
	return 0;
fail:
	io_opaque_mag_destroy(mag);
	return ret;
}

/* Last pool reference owns every pair: no hotplug callback or remote access. */
void io_opaque_mag_destroy(struct io_opaque_mag *mag)
{
	unsigned int cpu;

	if (!mag->cpu)
		return;
	/* The last pool holder excludes new producers. A hardirq return accepted
	 * before that holder was dropped must finish before any pair is detached.
	 */
	irq_work_sync(&mag->defer_work);
	tasklet_kill(&mag->defer_tasklet);
	if (mag->deferred) {
		io_opaque_mag_drain(mag);
		WARN_ON_ONCE(!bitmap_empty(mag->deferred, mag->depot->capacity));
		io_opaque_setup_free(mag->deferred);
		mag->deferred = NULL;
	}
	for_each_possible_cpu(cpu) {
		struct io_opaque_mag_cpu *local = per_cpu_ptr(mag->cpu, cpu);

		magazine_user_detach(&local->task);
		magazine_user_detach(&local->irq);
	}
	free_percpu(mag->cpu);
	mag->cpu = NULL;
}

static bool io_opaque_mag_op(struct io_opaque_mag *mag, unsigned long *entry, bool give)
{
	struct io_opaque_mag_cpu *local;
	bool ret;

	/* Hard IRQ must not interrupt a softirq pair operation. Never touch it. */
	if (WARN_ON_ONCE(in_hardirq() || in_nmi()))
		return false;
	if (in_serving_softirq()) {
		local = this_cpu_ptr(mag->cpu);
		return give ? magazine_give(&local->irq, *entry) :
			magazine_take(&local->irq, entry);
	}
	/* !RT: preemption only; softirqs can use their separate pair meanwhile.
	 * RT: local_lock supplies the per-CPU task serialization as well.
	 */
	local_lock(&mag->cpu->task_lock);
	local = this_cpu_ptr(mag->cpu);
	ret = give ? magazine_give(&local->task, *entry) : magazine_take(&local->task, entry);
	local_unlock(&mag->cpu->task_lock);
	return ret;
}

bool io_opaque_mag_take(struct io_opaque_mag *mag, unsigned long *entry)
{
	return io_opaque_mag_op(mag, entry, false);
}

bool io_opaque_mag_give(struct io_opaque_mag *mag, unsigned long entry)
{
	if (in_hardirq() || in_nmi()) {
		WARN_ON_ONCE(1);
		/* Fixed pools use dense indices. The caller still owns its lifetime
		 * pin until this bit and the irq_work notification are published.
		 */
		if (WARN_ON_ONCE(entry >= mag->depot->capacity))
			return false;
		set_bit(entry, mag->deferred);
		irq_work_queue(&mag->defer_work);
		return true;
	}
	return io_opaque_mag_op(mag, &entry, true);
}
