// SPDX-License-Identifier: GPL-2.0
/* Diagnostic observers only: no provider decision consumes these values. */
#include <linux/debugfs.h>
#include <linux/interrupt.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/percpu.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include "zcrx.h"

#define ZCRX_DIAG_VERSION 1

static const struct {
	const char *name, *kind;
} diag_sites[] = {
#define ZCRX_DIAG_SITE(name, kind) { #name, kind },
#include "zcrx_diag_sites.h"
#undef ZCRX_DIAG_SITE
};

/* Pool records are immutable after release-publication, never removed early.
 * A reused pool address finds the newest generation. The ifq outlives all its
 * pools, including delayed release callbacks; the observer never pins a pool.
 */
static const enum io_zcrx_diag_site pool_sites[] = {
	ZD_POOL_INIT, ZD_POOL_DESTROY, ZD_ALLOC_CALLBACK, ZD_ALLOC_RAW,
	ZD_ALLOC_KMEM, ZD_ALLOC_FALLBACK, ZD_RELEASE_CALLBACK,
	ZD_RELEASE_AREA, ZD_RELEASE_FALLBACK,
	ZD_ALLOC_RESULT, ZD_ALLOC_RAW_PARTIAL, ZD_ALLOC_KMEM_PARTIAL, ZD_POOL_INIT_RESULT,
};

struct diag_pool_cpu {
	struct io_zcrx_diag_count context[3][ARRAY_SIZE(pool_sites)];
};

struct diag_pool {
	struct diag_pool *next;
	const struct page_pool *key;
	u64 generation;
	u32 ifindex, queue;
	struct diag_pool_cpu __percpu *cpu;
};

struct io_zcrx_diag {
	struct io_zcrx_diag_cpu __percpu *cpu;
	u64 generation, next_pool;
	/* Only setup, detached snapshots and destruction take this mutex. */
	struct mutex lock;
	struct io_zcrx_area *area;
	struct diag_pool *pools;
	struct dentry *file;
	/* diag_setup_lock owns observer-only references, never provider refs. */
	u32 users;
	/* lock owns finality, area pointer, and the last pre-destruction census. */
	bool dead, has_census;
	u32 last_area, last_slots, last_states[5];
};

struct diag_row {
	u64 pool;
	u32 cpu, context, site, ifindex, queue;
	struct io_zcrx_diag_count count;
};

struct diag_snapshot {
	u64 generation;
	u32 area_id, slots, states[5];
	bool final, cached;
	size_t nr_rows;
	struct diag_row rows[];
};

struct diag_reader {
	struct io_zcrx_diag *diag;
	struct diag_snapshot *snapshot;
};

static DEFINE_MUTEX(diag_setup_lock);
static u64 diag_generation;
static struct dentry *diag_root;

static_assert(sizeof(struct io_zcrx_diag_cpu) <= PCPU_MIN_UNIT_SIZE);

static bool diag_accumulate(u64 *p, u64 n)
{
	u64 sum;
	bool overflow = check_add_overflow(*p, n, &sum);

	WRITE_ONCE(*p, overflow ? U64_MAX : sum);
	return overflow;
}

static bool diag_add(struct io_zcrx_diag_count *c, enum io_zcrx_diag_result result, u64 n,
		     bool peak)
{
	bool overflow = diag_accumulate(&c->hits, 1);

	if (result == ZD_OK)
		overflow |= diag_accumulate(&c->ok, 1);
	else if (result == ZD_FAIL)
		overflow |= diag_accumulate(&c->fail, 1);
	if (peak)
		WRITE_ONCE(c->value, max(c->value, n));
	else
		overflow |= diag_accumulate(&c->value, n);
	return overflow;
}

void io_zcrx_diag_record(struct io_zcrx_diag *d, enum io_zcrx_diag_site site,
			 enum io_zcrx_diag_result result, u64 value)
{
	unsigned long flags;
	unsigned int context;

	/* No instrumented provider entry is NMI-safe. NMI is not a fourth bucket. */
	if (!d || in_nmi())
		return;
	preempt_disable();
	local_irq_save(flags);
	context = in_hardirq() ? 2 : !!in_serving_softirq();
	if (diag_add(&this_cpu_ptr(d->cpu)->context[context][site], result, value,
		     site == ZD_ROOT_PEAK))
		WRITE_ONCE(this_cpu_ptr(d->cpu)->context[context][ZD_DIAG_OVERFLOW].value, 1);
	local_irq_restore(flags);
	preempt_enable();
}

void io_zcrx_diag_pool(struct page_pool *pp, struct io_zcrx_ifq *ifq,
		       enum io_zcrx_diag_site site, enum io_zcrx_diag_result result, u64 n)
{
	struct io_zcrx_diag *d = ifq->diag;
	struct diag_pool *p;
	unsigned long flags;
	unsigned int i, context;

	if (!d || in_nmi())
		return;
	/* Acquire the setup-published immutable pool record, paired below. */
	for (p = smp_load_acquire(&d->pools); p; p = p->next)
		if (p->key == pp)
			break;
	/* Registration must precede the first callback, even on setup failure. */
	if (WARN_ON_ONCE(!p))
		return;
	for (i = 0; i < ARRAY_SIZE(pool_sites); i++)
		if (pool_sites[i] == site)
			break;
	if (WARN_ON_ONCE(i == ARRAY_SIZE(pool_sites)))
		return;
	preempt_disable();
	local_irq_save(flags);
	context = in_hardirq() ? 2 : !!in_serving_softirq();
	if (diag_add(&this_cpu_ptr(d->cpu)->context[context][site], result, n, false) |
	    diag_add(&this_cpu_ptr(p->cpu)->context[context][i], result, n, false))
		WRITE_ONCE(this_cpu_ptr(d->cpu)->context[context][ZD_DIAG_OVERFLOW].value, 1);
	local_irq_restore(flags);
	preempt_enable();
}

int io_zcrx_diag_pool_init(struct page_pool *pp, struct io_zcrx_ifq *ifq)
{
	struct io_zcrx_diag *d = ifq->diag;
	struct diag_pool *p;

	if (!d)
		return 0;
	p = kzalloc_obj(*p, GFP_KERNEL_ACCOUNT);
	if (!p) {
		zcrx_diag_outcome(d, POOL_DIAG_ERROR, false, 0);
		return -ENOMEM;
	}
	p->cpu = alloc_percpu_gfp(struct diag_pool_cpu, GFP_KERNEL_ACCOUNT);
	if (!p->cpu) {
		zcrx_diag_outcome(d, POOL_DIAG_ERROR, false, 0);
		kfree(p);
		return -ENOMEM;
	}
	p->key = pp;
	p->queue = pp->slow.queue_idx;
	p->ifindex = pp->slow.netdev ? pp->slow.netdev->ifindex : 0;
	scoped_guard(mutex, &d->lock) {
		if (d->next_pool == U64_MAX) {
			zcrx_diag_outcome(d, POOL_DIAG_ERROR, false, 0);
			free_percpu(p->cpu);
			kfree(p);
			return -EOVERFLOW;
		}
		p->generation = ++d->next_pool;
		p->next = d->pools;
		/* Publish initialized records to callback readers, paired above. */
		smp_store_release(&d->pools, p);
	}
	io_zcrx_diag_pool(pp, ifq, ZD_POOL_INIT, ZD_EVENT, 0);
	return 0;
}

/* The live read is deliberately non-transactional. At quiescence no writer
 * exists, including on 32-bit. While active, fields can tear/skew: READ_ONCE
 * and data_race document that these samples never authorize provider work.
 */
static struct io_zcrx_diag_count diag_read(const struct io_zcrx_diag_count *c)
{
	/* Active samples may skew/tear; only externally quiesced reads are exact. */
	return data_race(((struct io_zcrx_diag_count) {
		.hits = READ_ONCE(c->hits),
		.ok = READ_ONCE(c->ok),
		.fail = READ_ONCE(c->fail),
		.value = READ_ONCE(c->value),
	}));
}

/* Caller protects area lifetime with d->lock. The allocation lock also keeps
 * the KUnit-only temporary state[] replacement stable. Fast transitions can
 * still race a live census, so exactness requires external quiescence.
 */
static void diag_census(struct io_zcrx_diag *d, struct io_zcrx_area *area,
			u32 *id, u32 *slots, u32 states[5])
{
	u32 i;

	guard(spinlock_bh)(&area->ifq->alloc_lock);
	zcrx_diag(d, DIAG_CENSUS_LOCK, 0);
	*id = area->area_id;
	*slots = area->nia.num_niovs;
	memset(states, 0, 5 * sizeof(*states));
	for (i = 0; i < *slots; i++) {
		/* This diagnostic read never authorizes provider work. */
		u32 state = data_race(READ_ONCE(area->kmem->state[i]));

		if (state < 5)
			states[state]++;
	}
}

static struct diag_snapshot *diag_snapshot(struct io_zcrx_diag *d)
{
	struct diag_snapshot *s;
	struct diag_pool *p;
	struct io_zcrx_area *area;
	size_t rows = ZD_NR, next = 0;
	unsigned int cpu, ctx, site;

	guard(mutex)(&d->lock);
	for (p = d->pools; p; p = p->next)
		if (check_add_overflow(rows, ARRAY_SIZE(pool_sites), &rows))
			return ERR_PTR(-EOVERFLOW);
	if (check_mul_overflow(rows, (size_t)3 * num_possible_cpus(), &rows))
		return ERR_PTR(-EOVERFLOW);
	s = kvzalloc(struct_size(s, rows, rows), GFP_KERNEL_ACCOUNT);
	if (!s)
		return ERR_PTR(-ENOMEM);
	s->generation = d->generation;
	s->final = d->dead;
	s->nr_rows = rows;
	area = d->area;
	if (area) {
		diag_census(d, area, &s->area_id, &s->slots, s->states);
	} else if (d->has_census) {
		s->cached = true;
		s->area_id = d->last_area;
		s->slots = d->last_slots;
		memcpy(s->states, d->last_states, sizeof(s->states));
	}
	for_each_possible_cpu(cpu) {
		for (ctx = 0; ctx < 3; ctx++) {
			for (site = 0; site < ZD_NR; site++) {
				struct diag_row *r = &s->rows[next++];

				r->cpu = cpu;
				r->context = ctx;
				r->site = site;
				r->count = diag_read(&per_cpu_ptr(d->cpu, cpu)->context[ctx][site]);
			}
			for (p = d->pools; p; p = p->next) {
				for (site = 0; site < ARRAY_SIZE(pool_sites); site++) {
					struct diag_row *r = &s->rows[next++];
					struct diag_pool_cpu *local = per_cpu_ptr(p->cpu, cpu);

					r->cpu = cpu;
					r->context = ctx;
					r->site = pool_sites[site];
					r->pool = p->generation;
					r->ifindex = p->ifindex;
					r->queue = p->queue;
					r->count = diag_read(&local->context[ctx][site]);
				}
			}
		}
	}
	return s;
}

static int diag_show(struct seq_file *m, void *v)
{
	struct diag_reader *reader = m->private;
	struct diag_snapshot *s = reader->snapshot;
	size_t row = *(loff_t *)v;
	struct diag_row *r;

	if (row > s->nr_rows + 1)
		return -EINVAL;
	if (!row) {
		seq_printf(m, "schema %u generation %llu sites %u rows %zu quiescence external nmi unsupported lifetime %s census %s\n",
			   ZCRX_DIAG_VERSION, s->generation, ZD_NR, s->nr_rows,
			   s->final ? "final" : "active",
			   s->cached ? "cached" : s->slots ? "live" : "none");
		seq_printf(m, "area %u slots %u free %u owned %u limbo %u gone %u returning %u\n",
			   s->area_id, s->slots, s->states[IO_ZCRX_KSLOT_FREE],
			   s->states[IO_ZCRX_KSLOT_OWNED], s->states[IO_ZCRX_KSLOT_LIMBO],
			   s->states[IO_ZCRX_KSLOT_GONE], s->states[IO_ZCRX_KSLOT_RETURNING]);
		seq_puts(m, "columns pool cpu context ifindex queue site kind hits ok fail value\n");
		return 0;
	}
	if (row == s->nr_rows + 1) {
		seq_printf(m, "end generation %llu rows %zu\n", s->generation, s->nr_rows);
		return 0;
	}
	r = &s->rows[row - 1];
	if (r->site >= ZD_NR || !diag_sites[r->site].name || !diag_sites[r->site].kind)
		return -EINVAL;
	seq_printf(m, "%llu %u %u %u %u %s %s %llu %llu %llu %llu\n",
		   r->pool, r->cpu, r->context, r->ifindex, r->queue,
		   diag_sites[r->site].name, diag_sites[r->site].kind,
		   r->count.hits, r->count.ok, r->count.fail, r->count.value);
	return 0;
}

/* The seq_file mutex serializes first access, including zero-offset seeks. */
static int diag_freeze(struct diag_reader *reader)
{
	struct diag_snapshot *s;

	if (!reader->snapshot) {
		s = diag_snapshot(reader->diag);
		if (IS_ERR(s))
			return PTR_ERR(s);
		reader->snapshot = s;
	}
	return 0;
}

static void *diag_start(struct seq_file *m, loff_t *pos)
{
	struct diag_reader *reader = m->private;
	int ret = diag_freeze(reader);

	if (ret)
		return ERR_PTR(ret);
	return *pos >= 0 && *pos <= reader->snapshot->nr_rows + 1 ? pos : NULL;
}

static void *diag_next(struct seq_file *m, void *v, loff_t *pos)
{
	++*pos;
	return diag_start(m, pos);
}

static void diag_stop(struct seq_file *m, void *v) { }

static const struct seq_operations diag_seq_ops = {
	.start = diag_start, .next = diag_next, .stop = diag_stop, .show = diag_show,
};

/* Slow observer lifetime only. No shared atomic is added to diagnostic
 * counters or to callbacks; a file reference retains no ifq, pool or page.
 */
static int diag_get(struct io_zcrx_diag *d)
{
	guard(mutex)(&diag_setup_lock);
	if (d->users == U32_MAX)
		return -EOVERFLOW;
	d->users++;
	return 0;
}

static void diag_put(struct io_zcrx_diag *d)
{
	struct diag_pool *p, *next;
	bool last;

	scoped_guard(mutex, &diag_setup_lock)
		last = !--d->users;
	if (!last)
		return;
	for (p = d->pools; p; p = next) {
		next = p->next;
		free_percpu(p->cpu);
		kfree(p);
	}
	mutex_destroy(&d->lock);
	free_percpu(d->cpu);
	kfree(d);
}

static int diag_open(struct inode *inode, struct file *file)
{
	struct io_zcrx_diag *d = inode->i_private;
	struct diag_reader *reader;
	int ret;

	/* The open proxy protects this diagnostic-only get against removal.
	 * First read/seek freezes the snapshot, so an FD opened before teardown
	 * can observe final unmap after the instance file has disappeared.
	 */
	reader = kzalloc_obj(*reader, GFP_KERNEL_ACCOUNT);
	if (!reader)
		return -ENOMEM;
	ret = diag_get(d);
	if (ret) {
		kfree(reader);
		return ret;
	}
	reader->diag = d;
	ret = seq_open(file, &diag_seq_ops);
	if (ret) {
		diag_put(d);
		kfree(reader);
		return ret;
	}
	((struct seq_file *)file->private_data)->private = reader;
	return 0;
}

static int diag_release(struct inode *inode, struct file *file)
{
	struct seq_file *m = file->private_data;
	struct diag_reader *reader = m->private;

	kvfree(reader->snapshot);
	diag_put(reader->diag);
	kfree(reader);
	return seq_release(inode, file);
}

static ssize_t diag_file_read(struct file *file, char __user *buf, size_t size, loff_t *pos)
{
	struct seq_file *m = file->private_data;
	int ret;

	scoped_guard(mutex, &m->lock)
		ret = diag_freeze(m->private);
	return ret ? ret : seq_read(file, buf, size, pos);
}

static loff_t diag_file_lseek(struct file *file, loff_t offset, int whence)
{
	struct seq_file *m = file->private_data;
	int ret;

	scoped_guard(mutex, &m->lock)
		ret = diag_freeze(m->private);
	return ret ? ret : seq_lseek(file, offset, whence);
}

static const struct file_operations diag_fops = {
	.owner = THIS_MODULE, .open = diag_open, .read = diag_file_read,
	.llseek = diag_file_lseek, .release = diag_release,
};

int io_zcrx_diag_alloc(struct io_zcrx_ifq *ifq)
{
	struct io_zcrx_diag *d;
	char name[32];
	int ret;

	if (!ifq->maio)
		return 0;
	d = kzalloc_obj(*d, GFP_KERNEL_ACCOUNT);
	if (!d)
		return -ENOMEM;
	d->cpu = alloc_percpu_gfp(struct io_zcrx_diag_cpu, GFP_KERNEL_ACCOUNT);
	if (!d->cpu) {
		kfree(d);
		return -ENOMEM;
	}
	mutex_init(&d->lock);
	d->users = 1;
	scoped_guard(mutex, &diag_setup_lock) {
		if (diag_generation == U64_MAX) {
			ret = -EOVERFLOW;
			goto fail;
		}
		d->generation = ++diag_generation;
		if (!diag_root)
			diag_root = debugfs_create_dir("io_uring_maio", NULL);
		if (IS_ERR(diag_root)) {
			ret = PTR_ERR(diag_root);
			diag_root = NULL;
			goto fail;
		}
		snprintf(name, sizeof(name), "instance-%llu", d->generation);
		/* The open proxy protects diagnostic gets. Later methods retain only
		 * d, then their detached snapshot: never an ifq, pool or area user.
		 */
		d->file = debugfs_create_file_unsafe(name, 0400, diag_root, d, &diag_fops);
		if (IS_ERR(d->file)) {
			ret = PTR_ERR(d->file);
			goto fail;
		}
	}
	ifq->diag = d;
	zcrx_diag(d, INSTANCE_INIT, 0);
	return 0;
fail:
	mutex_destroy(&d->lock);
	free_percpu(d->cpu);
	kfree(d);
	return ret;
}

void io_zcrx_diag_area(struct io_zcrx_ifq *ifq, struct io_zcrx_area *area)
{
	struct io_zcrx_diag *d = ifq->diag;

	if (d) {
		guard(mutex)(&d->lock);

		if (!area && d->area) {
			diag_census(d, d->area, &d->last_area, &d->last_slots, d->last_states);
			d->has_census = true;
		}
		d->area = area;
	}
}

u64 io_zcrx_diag_generation(struct io_zcrx_ifq *ifq)
{
	return ifq && ifq->diag ? ifq->diag->generation : 0;
}

void io_zcrx_diag_free(struct io_zcrx_ifq *ifq)
{
	struct io_zcrx_diag *d = ifq->diag;

	if (!d)
		return;
	zcrx_diag(d, INSTANCE_FREE, 0);
	scoped_guard(mutex, &d->lock) {
		/* A failed area teardown may have skipped its normal detach. */
		if (d->area) {
			diag_census(d, d->area, &d->last_area, &d->last_slots, d->last_states);
			d->has_census = true;
			d->area = NULL;
		}
		d->dead = true;
	}
	debugfs_remove(d->file);
	diag_put(d);
	ifq->diag = NULL;
}
