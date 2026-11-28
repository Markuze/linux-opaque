// SPDX-License-Identifier: GPL-2.0
/* Fixed-size word magazines. Value lifetime and conservation belong to users. */
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/magazine.h>
#include <linux/overflow.h>
#include <linux/slab.h>

struct magazine {
	struct list_head link, all_link;
	unsigned int count;
	unsigned long entries[];
};

static struct magazine *mag_alloc(unsigned int size, gfp_t gfp)
{
	struct magazine *m;

	m = kzalloc(struct_size(m, entries, size), gfp);
	if (m) {
		INIT_LIST_HEAD(&m->link);
		INIT_LIST_HEAD(&m->all_link);
	}
	return m;
}

static void mag_free(struct magazine *m)
{
	kfree(m);
}

static void mag_free_all(struct magazine_depot *d)
{
	struct magazine *m, *next;

	list_for_each_entry_safe(m, next, &d->all, all_link) {
		list_del(&m->all_link);
		mag_free(m);
	}
}

static int magazine_depot_init_count(struct magazine_depot *d,
				     const unsigned long *seed,
				     unsigned int capacity,
				     unsigned int seed_count,
				     unsigned int size, gfp_t gfp)
{
	unsigned int nr, i, pos = 0;

	if (!d || !size || seed_count > capacity || (seed_count && !seed))
		return -EINVAL;
	/* One spare empty container, without overflowing DIV_ROUND_UP. */
	nr = capacity / size + !!(capacity % size);
	if (check_add_overflow(nr, 1U, &nr))
		return -EOVERFLOW;
	spin_lock_init(&d->lock);
	INIT_LIST_HEAD(&d->all);
	INIT_LIST_HEAD(&d->full);
	INIT_LIST_HEAD(&d->empty);
	d->partial = NULL;
	d->size = size;
	d->capacity = capacity;
	d->users = 0;
	for (i = 0; i < nr; i++) {
		struct magazine *m = mag_alloc(size, gfp);

		if (!m) {
			mag_free_all(d);
			return -ENOMEM;
		}
		list_add_tail(&m->all_link, &d->all);
		while (m->count < size && pos < seed_count)
			m->entries[m->count++] = seed[pos++];
		if (m->count == size)
			list_add_tail(&m->link, &d->full);
		else if (m->count)
			d->partial = m;
		else
			list_add_tail(&m->link, &d->empty);
	}
	return 0;
}

int magazine_depot_init(struct magazine_depot *d, const unsigned long *seed,
			unsigned int capacity, unsigned int size, gfp_t gfp)
{
	return magazine_depot_init_count(d, seed, capacity, capacity, size, gfp);
}
EXPORT_SYMBOL_GPL(magazine_depot_init);

int magazine_depot_init_empty(struct magazine_depot *d, unsigned int capacity,
			      unsigned int size, gfp_t gfp)
{
	return magazine_depot_init_count(d, NULL, capacity, 0, size, gfp);
}
EXPORT_SYMBOL_GPL(magazine_depot_init_empty);

int magazine_depot_destroy(struct magazine_depot *d)
{
	if (d->users)
		return -EBUSY;
	mag_free_all(d);
	return 0;
}
EXPORT_SYMBOL_GPL(magazine_depot_destroy);

int magazine_user_attach(struct magazine_depot *d, struct magazine_user *u,
			 gfp_t gfp)
{
	struct magazine *a, *b;
	unsigned long flags;

	if (!d || !u || u->depot)
		return -EINVAL;
	a = mag_alloc(d->size, gfp);
	b = mag_alloc(d->size, gfp);
	if (!a || !b) {
		mag_free(a);
		mag_free(b);
		return -ENOMEM;
	}
	spin_lock_irqsave(&d->lock, flags);
	list_add_tail(&a->all_link, &d->all);
	list_add_tail(&b->all_link, &d->all);
	d->users++;
	spin_unlock_irqrestore(&d->lock, flags);
	u->depot = d;
	u->loaded = a;
	u->previous = b;
	return 0;
}
EXPORT_SYMBOL_GPL(magazine_user_attach);

static void mag_swap(struct magazine_user *u)
{
	struct magazine *m = u->loaded;

	u->loaded = u->previous;
	u->previous = m;
}

bool magazine_take_local(struct magazine_user *u, unsigned long *entry)
{
	if (!u || !u->depot || !entry)
		return false;
	if (!u->loaded->count && u->previous->count)
		mag_swap(u);
	if (!u->loaded->count)
		return false;
	*entry = u->loaded->entries[--u->loaded->count];
	return true;
}
EXPORT_SYMBOL_GPL(magazine_take_local);

bool magazine_take_depot(struct magazine_depot *d, unsigned long *entry)
{
	struct magazine *m;
	unsigned long flags;

	if (!d || !entry)
		return false;
	spin_lock_irqsave(&d->lock, flags);
	m = d->partial;
	if (!m && !list_empty(&d->full)) {
		m = list_first_entry(&d->full, struct magazine, link);
		list_del_init(&m->link);
		d->partial = m;
	}
	if (m) {
		*entry = m->entries[--m->count];
		if (!m->count) {
			d->partial = NULL;
			list_add_tail(&m->link, &d->empty);
		}
	}
	spin_unlock_irqrestore(&d->lock, flags);
	return !!m;
}
EXPORT_SYMBOL_GPL(magazine_take_depot);

bool magazine_take(struct magazine_user *u, unsigned long *entry)
{
	struct magazine_depot *d;
	struct magazine *m;
	unsigned long flags;

	if (!u || !u->depot || !entry)
		return false;
	d = u->depot;
	if (!u->loaded->count) {
		if (u->previous->count) {
			mag_swap(u);
		} else {
			spin_lock_irqsave(&d->lock, flags);
			if (!list_empty(&d->full)) {
				m = list_first_entry(&d->full, struct magazine, link);
				list_del_init(&m->link);
			} else {
				/* Base access, not a partial-magazine exchange. */
				m = d->partial;
				if (m) {
					*entry = m->entries[--m->count];
					if (!m->count) {
						d->partial = NULL;
						list_add_tail(&m->link, &d->empty);
					}
					spin_unlock_irqrestore(&d->lock, flags);
					return true;
				}
			}
			if (m) {
				list_add_tail(&u->loaded->link, &d->empty);
				u->loaded = m;
			}
			spin_unlock_irqrestore(&d->lock, flags);
			if (!m)
				return false;
		}
	}
	*entry = u->loaded->entries[--u->loaded->count];
	return true;
}
EXPORT_SYMBOL_GPL(magazine_take);

bool magazine_give(struct magazine_user *u, unsigned long entry)
{
	struct magazine_depot *d;
	struct magazine *m;
	unsigned long flags;

	if (!u || !u->depot)
		return false;
	d = u->depot;
	if (u->loaded->count == d->size) {
		if (!u->previous->count) {
			mag_swap(u);
		} else {
			spin_lock_irqsave(&d->lock, flags);
			if (list_empty(&d->empty)) {
				spin_unlock_irqrestore(&d->lock, flags);
				return false;
			}
			m = list_first_entry(&d->empty, struct magazine, link);
			list_del_init(&m->link);
			list_add_tail(&u->loaded->link, &d->full);
			u->loaded = m;
			spin_unlock_irqrestore(&d->lock, flags);
		}
	}
	u->loaded->entries[u->loaded->count++] = entry;
	return true;
}
EXPORT_SYMBOL_GPL(magazine_give);

/* Consume a private container into the one canonical global partial. */
static void mag_pack(struct magazine_depot *d, struct magazine *m)
{
	while (m->count) {
		struct magazine *p = d->partial;

		if (!p) {
			/* Move the entire private container into the depot. */
			if (m->count == d->size)
				list_add_tail(&m->link, &d->full);
			else
				d->partial = m;
			return;
		}
		while (m->count && p->count < d->size)
			p->entries[p->count++] = m->entries[--m->count];
		if (p->count == d->size) {
			d->partial = NULL;
			list_add_tail(&p->link, &d->full);
		}
	}
	list_add_tail(&m->link, &d->empty);
}

void magazine_user_detach(struct magazine_user *u)
{
	struct magazine_depot *d;
	struct magazine *a = NULL, *b = NULL;
	unsigned long flags;

	if (!u || !u->depot)
		return;
	d = u->depot;
	spin_lock_irqsave(&d->lock, flags);
	mag_pack(d, u->loaded);
	mag_pack(d, u->previous);
	/* Conservation and the spare container guarantee two depot empties.
	 * On a contract violation retain excess containers for destroy instead
	 * of dereferencing the empty list head as a magazine.
	 */
	if (!list_empty(&d->empty)) {
		a = list_first_entry(&d->empty, struct magazine, link);
		list_del(&a->link);
		list_del(&a->all_link);
	}
	if (!list_empty(&d->empty)) {
		b = list_first_entry(&d->empty, struct magazine, link);
		list_del(&b->link);
		list_del(&b->all_link);
	}
	d->users--;
	u->depot = NULL;
	u->loaded = u->previous = NULL;
	spin_unlock_irqrestore(&d->lock, flags);
	mag_free(a);
	mag_free(b);
}
EXPORT_SYMBOL_GPL(magazine_user_detach);

unsigned int magazine_local_available(const struct magazine_user *u)
{
	return u && u->depot ? u->loaded->count + u->previous->count : 0;
}
EXPORT_SYMBOL_GPL(magazine_local_available);

unsigned int magazine_depot_available(struct magazine_depot *d)
{
	struct magazine *m;
	unsigned int count = 0;
	unsigned long flags;

	spin_lock_irqsave(&d->lock, flags);
	list_for_each_entry(m, &d->full, link)
		count += d->size;
	if (d->partial)
		count += d->partial->count;
	spin_unlock_irqrestore(&d->lock, flags);
	return count;
}
EXPORT_SYMBOL_GPL(magazine_depot_available);
