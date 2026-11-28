/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_MAGAZINE_H
#define _LINUX_MAGAZINE_H

#include <linux/gfp_types.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/types.h>

struct magazine;
/* Fixed number of caller-owned words, including zero and pointer values. */
struct magazine_depot {
	spinlock_t lock;
	struct list_head all, full, empty;
	struct magazine *partial;
	unsigned int size, capacity, users;
};

/* Serialize all operations on each pair, including attach/detach and counts. */
struct magazine_user {
	struct magazine_depot *depot;
	struct magazine *loaded, *previous;
};

/*
 * Seed all capacity words at setup; no values or storage are created later.
 * A user must be zero-initialized before its first attach. Depot init/destroy
 * must be serialized against every operation on that depot and its users.
 */
int magazine_depot_init(struct magazine_depot *depot, const unsigned long *seed,
			unsigned int capacity, unsigned int size, gfp_t gfp);
/* Empty cache: capacity provisions depot containers, not an exact value limit.
 * With P attached users, at most (DIV_ROUND_UP(capacity, size) + 1 + 2*P)
 * containers of size words exist. A failed give leaves the value with caller.
 */
int magazine_depot_init_empty(struct magazine_depot *depot,
			      unsigned int capacity, unsigned int size, gfp_t gfp);
/* Requires no attached users; does not release caller-owned values. */
int magazine_depot_destroy(struct magazine_depot *depot);
/* Attach/detach are setup/teardown operations and may allocate/free storage. */
int magazine_user_attach(struct magazine_depot *depot,
			 struct magazine_user *user, gfp_t gfp);
void magazine_user_detach(struct magazine_user *user);
/*
 * The caller must conserve entries: never give more than the original capacity.
 * False leaves both the caller's value and all magazine ownership unchanged.
 */
bool magazine_take(struct magazine_user *user, unsigned long *entry);
bool magazine_give(struct magazine_user *user, unsigned long entry);
/* Drain only this serialized pair, or only the depot, without allocation.
 * Caller releases the returned value after this call, outside the depot lock.
 */
bool magazine_take_local(struct magazine_user *user, unsigned long *entry);
bool magazine_take_depot(struct magazine_depot *depot, unsigned long *entry);
/*
 * Local count requires pair serialization; depot count is a locked snapshot of
 * the depot alone, excludes all user pairs and is not a global free count.
 */
unsigned int magazine_local_available(const struct magazine_user *user);
unsigned int magazine_depot_available(struct magazine_depot *depot);

#endif
