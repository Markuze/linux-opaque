// SPDX-License-Identifier: GPL-2.0
/* Ring-local registration IDs for shared kernel-resident object stores. */
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <uapi/linux/io_uring/opaque.h>

#include "io_uring.h"
#include "opaque_internal.h"

/* Only issuer or worker can drop the final reference, never a remote return. */
static void io_opaque_registration_lifetime_put(struct io_opaque_registration *r)
{
	struct io_opaque_store *store;

	if (!refcount_dec_and_test(&r->lifetime))
		return;
	store = r->store;
	magazine_user_detach(&r->chunks);
	magazine_user_detach(&r->heads);
	io_opaque_setup_free(r);
	io_opaque_put(store);
}

/* Called with return_lock held. The work reference precedes publication. */
static void io_opaque_return_schedule(struct io_opaque_registration *r)
{
	if (!r->issuer_gone || r->work_scheduled)
		return;
	r->work_scheduled = true;
	refcount_inc(&r->lifetime);
	WARN_ON_ONCE(!queue_work(system_dfl_wq, &r->return_work));
}

void io_opaque_return_init(struct io_opaque_registration *r,
			   struct io_opaque_return *entry, unsigned long index, bool chunk)
{
	refcount_inc(&r->lifetime);
	INIT_LIST_HEAD(&entry->link);
	entry->owner = r;
	entry->index = index;
	entry->chunk = chunk;
}

/* The entry reference is transferred to the return queue. */
void io_opaque_return_remote(struct io_opaque_return *entry)
{
	struct io_opaque_registration *r = entry->owner;
	unsigned long flags;

	spin_lock_irqsave(&r->return_lock, flags);
	list_add_tail(&entry->link, entry->chunk ? &r->returned_chunks : &r->returned_heads);
	atomic_inc_return_release(&r->return_pending);
	io_opaque_return_schedule(r);
	spin_unlock_irqrestore(&r->return_lock, flags);
}

/* Called only while the issuer owns the pair, or by the post-issuer worker. */
static void io_opaque_return_give(struct io_opaque_return *entry)
{
	struct io_opaque_registration *r = entry->owner;
	struct magazine_user *user = entry->chunk ? &r->chunks : &r->heads;
	unsigned long index = entry->index;

	entry->owner = NULL;
	WARN_ON_ONCE(!magazine_give(user, index));
	io_opaque_registration_lifetime_put(r);
}

void io_opaque_return_local(struct io_opaque_return *entry)
{
	io_opaque_return_give(entry);
}

static struct io_opaque_return *io_opaque_return_pop(struct io_opaque_registration *r)
{
	struct io_opaque_return *entry = NULL;
	struct list_head *head;

	head = list_empty(&r->returned_heads) ? &r->returned_chunks : &r->returned_heads;
	if (!list_empty(head)) {
		entry = list_first_entry(head, struct io_opaque_return, link);
		list_del_init(&entry->link);
		atomic_dec(&r->return_pending);
	}
	return entry;
}

/* The caller holds its ring's uring_lock and an issuer reference. */
void io_opaque_return_drain(struct io_opaque_registration *r)
{
	struct io_opaque_return *entry;
	unsigned long flags;

	/* A producer racing this observation can be drained on the next take. */
	if (!atomic_read_acquire(&r->return_pending))
		return;
	for (;;) {
		spin_lock_irqsave(&r->return_lock, flags);
		entry = io_opaque_return_pop(r);
		spin_unlock_irqrestore(&r->return_lock, flags);
		if (!entry)
			break;
		io_opaque_return_give(entry);
	}
}

static void io_opaque_return_worker(struct work_struct *work)
{
	struct io_opaque_registration *r = container_of(work, struct io_opaque_registration,
							return_work);
	struct io_opaque_return *entry;
	unsigned long flags;

	for (;;) {
		spin_lock_irqsave(&r->return_lock, flags);
		entry = io_opaque_return_pop(r);
		if (!entry)
			r->work_scheduled = false;
		spin_unlock_irqrestore(&r->return_lock, flags);
		if (!entry) {
			break;
		}
		io_opaque_return_give(entry);
	}
	io_opaque_registration_lifetime_put(r);
}

static struct io_opaque_registration *io_opaque_registration_alloc(struct io_opaque_store *store)
{
	struct io_opaque_registration *registration;

	registration = io_opaque_setup_alloc(IO_OPAQUE_SETUP_REG_HEADER,
					     sizeof(*registration), IO_OPAQUE_SETUP_KMZERO);
	if (!registration)
		return ERR_PTR(-ENOMEM);
	refcount_inc(&store->refs);
	registration->store = store;
	refcount_set(&registration->refs, 1);
	refcount_set(&registration->lifetime, 1); /* issuer anchor */
	spin_lock_init(&registration->return_lock);
	atomic_set(&registration->return_pending, 0);
	INIT_LIST_HEAD(&registration->returned_heads);
	INIT_LIST_HEAD(&registration->returned_chunks);
	INIT_WORK(&registration->return_work, io_opaque_return_worker);
	return registration;
}

struct io_opaque_registration *io_opaque_registration_get(struct io_ring_ctx *ctx, u32 id)
{
	struct io_opaque_registration *registration;
	lockdep_assert_held(&ctx->uring_lock);
	registration = xa_load(&ctx->opaque_registrations, id);
	if (!registration || registration->closing)
		return NULL;
	refcount_inc(&registration->refs);
	return registration;
}

void io_opaque_registration_put(struct io_opaque_registration *registration)
{
	unsigned long flags;
	if (!registration || !refcount_dec_and_test(&registration->refs))
		return;
	spin_lock_irqsave(&registration->return_lock, flags);
	registration->issuer_gone = true;
	/* No entry can appear after the final issuer drops its anchor. */
	if (refcount_read(&registration->lifetime) != 1)
		io_opaque_return_schedule(registration);
	spin_unlock_irqrestore(&registration->return_lock, flags);
	io_opaque_registration_lifetime_put(registration);
}

/* On success the maps own the caller's store user/reference. On failure the
 * caller still owns it. Both maps become visible together under uring_lock. */
static int io_opaque_register_store(struct io_ring_ctx *ctx,
					    struct io_opaque_store *store, u32 *id)
{
	struct io_opaque_registration *registration;
	int ret;

	lockdep_assert_held(&ctx->uring_lock);
	if (ctx->opaque_stores_dying)
		return -ESHUTDOWN;
	ret = io_opaque_req_pool_init(ctx);
	if (ret)
		return ret;
	/* A completed request pool stays even if a later setup step fails. */
	registration = io_opaque_registration_alloc(store);
	if (IS_ERR(registration))
		return PTR_ERR(registration);
	ret = xa_alloc(&ctx->opaque_stores, id, store, xa_limit_31b,
			 IO_OPAQUE_SETUP_GFP_AT(IO_OPAQUE_SETUP_STORE_MAP,
						IO_OPAQUE_SETUP_GFP));
	if (ret)
		goto put_registration;
	ret = xa_err(xa_store(&ctx->opaque_registrations, *id, registration,
				IO_OPAQUE_SETUP_GFP_AT(IO_OPAQUE_SETUP_REG_MAP,
						       IO_OPAQUE_SETUP_GFP)));
	if (!ret)
		return 0;
	xa_erase(&ctx->opaque_stores, *id);
put_registration:
	io_opaque_registration_put(registration);
	return ret;
}

static void io_opaque_unregister_user(struct io_opaque_store *store)
{
	io_opaque_user_put(store);
	io_opaque_put(store);
}

static int io_opaque_box_release(struct inode *inode, struct file *file)
{
	io_opaque_unregister_user(file->private_data);
	return 0;
}

static const struct file_operations io_opaque_box_fops = {
	.owner = THIS_MODULE,
	.release = io_opaque_box_release,
};

static int io_opaque_export(struct io_ring_ctx *ctx, void __user *arg,
			    struct io_uring_opaque_register *reg, u32 size)
{
	struct io_opaque_store *store = xa_load(&ctx->opaque_stores, reg->store_id);
	struct file *file;
	int fd, ret;

	if (!store)
		return -ENXIO;
	if (store->rx)
		return -EOPNOTSUPP;
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;
	io_opaque_get(store);
	file = anon_inode_create_getfile("[io_uring-opaque]", &io_opaque_box_fops,
					 store, O_CLOEXEC, NULL);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		io_opaque_unregister_user(store);
		goto put_fd;
	}
	reg->fd = fd;
	ret = copy_struct_to_user(arg, size, reg, sizeof(*reg), NULL);
	if (ret) {
		fput(file);
		goto put_fd;
	}
	fd_install(fd, file);
	return 0;
put_fd:
	put_unused_fd(fd);
	return ret;
}

/* Validate the complete wire shape before allocation or operation lookup. */
static int io_opaque_register_check(const struct io_uring_opaque_register *reg, u32 size)
{
	if (size < sizeof(*reg) || size > PAGE_SIZE || reg->size != size ||
	    reg->__resv0 || !mem_is_zero(reg->__resv, sizeof(reg->__resv)))
		return -EINVAL;
	if (reg->flags == IORING_OPAQUE_REG_EXPORT)
		return reg->fd != -1 || reg->config || reg->config_size ? -EINVAL : 0;
	if (reg->store_id)
		return -EINVAL;
	if (reg->flags == IORING_OPAQUE_REG_IMPORT)
		return reg->config || reg->config_size ? -EINVAL : 0;
	if (reg->flags || reg->fd != -1 || !reg->config ||
	    reg->config_size < sizeof(struct io_uring_opaque_config) ||
	    reg->config_size > PAGE_SIZE)
		return -EINVAL;
	return 0;
}

static int io_opaque_config_check(const struct io_uring_opaque_config *config, u32 size)
{
	if (size < sizeof(*config) || size > PAGE_SIZE ||
	    config->max_objects || config->max_streams || config->max_extents ||
	    config->max_requests || (config->flags & ~IORING_OPAQUE_CFG_MAIO) ||
	    (config->zcrx_id && !(config->flags & IORING_OPAQUE_CFG_MAIO)) ||
	    config->__resv1 || config->__resv2 || config->__resv3 ||
	    !mem_is_zero(config->__resv, sizeof(config->__resv)))
		return -EINVAL;
	if (!!config->dense_order != !!config->dense_bytes)
		return -EINVAL;
	return 0;
}

int io_register_opaque(struct io_ring_ctx *ctx, void __user *arg)
{
	struct io_uring_opaque_register reg;
	struct io_uring_opaque_config config;
	struct io_opaque_store *store;
	u32 size, id;
	int ret;

	lockdep_assert_held(&ctx->uring_lock);
	if (!(ctx->flags & IORING_SETUP_DEFER_TASKRUN) ||
	    !(ctx->flags & (IORING_SETUP_CQE32 | IORING_SETUP_CQE_MIXED)))
		return -EINVAL;
	if (get_user(size, &((struct io_uring_opaque_register __user *)arg)->size))
		return -EFAULT;
	if (size < sizeof(reg) || size > PAGE_SIZE)
		return -EINVAL;
	ret = copy_struct_from_user(&reg, sizeof(reg), arg, size);
	if (ret)
		return ret;
	ret = io_opaque_register_check(&reg, size);
	if (ret)
		return ret;
	reg.size = sizeof(reg);
	if (reg.flags == IORING_OPAQUE_REG_EXPORT) {
		if (reg.fd != -1 || reg.config || reg.config_size)
			return -EINVAL;
		return io_opaque_export(ctx, arg, &reg, size);
	}
	if (reg.store_id)
		return -EINVAL;
	if (reg.flags == IORING_OPAQUE_REG_IMPORT) {
		CLASS(fd, f)(reg.fd);

		if (reg.config || reg.config_size)
			return -EINVAL;
		if (fd_empty(f) || fd_file(f)->f_op != &io_opaque_box_fops)
			return -EBADF;
		store = fd_file(f)->private_data;
		io_opaque_get(store);
	} else if (!reg.flags) {
		if (reg.fd != -1 || !reg.config ||
		    reg.config_size < sizeof(config) ||
		    reg.config_size > PAGE_SIZE)
			return -EINVAL;
		ret = copy_struct_from_user(&config, sizeof(config),
					    u64_to_user_ptr(reg.config), reg.config_size);
		if (ret)
			return ret;
		ret = io_opaque_config_check(&config, reg.config_size);
		if (ret)
			return ret;
		store = io_opaque_alloc(ctx, &config);
		if (IS_ERR(store))
			return PTR_ERR(store);
	} else {
		return -EINVAL;
	}
	ret = io_opaque_register_store(ctx, store, &id);
	if (ret)
		goto put_store;
	reg.store_id = id;
	ret = copy_struct_to_user(arg, size, &reg, sizeof(reg), NULL);
	if (!ret)
		return 0;
	xa_erase(&ctx->opaque_stores, id);
	io_opaque_req_pool_drop_cache(ctx);
	io_opaque_registration_put(xa_erase(&ctx->opaque_registrations, id));
put_store:
	io_opaque_unregister_user(store);
	return ret;
}

void io_terminate_opaque(struct io_ring_ctx *ctx)
{
	struct io_opaque_store *store;
	struct io_opaque_registration *registration;
	unsigned long index;

	lockdep_assert_held(&ctx->uring_lock);
	if (ctx->opaque_stores_dying)
		return;
	ctx->opaque_stores_dying = true;
	io_opaque_req_pool_drop_cache(ctx);
	xa_for_each(&ctx->opaque_registrations, index, registration)
		registration->closing = true;
	xa_for_each(&ctx->opaque_stores, index, store)
		io_opaque_user_put(store);
}

void io_unregister_opaque(struct io_ring_ctx *ctx)
{
	struct io_opaque_store *store;
	struct io_opaque_registration *registration;
	unsigned long index;

	lockdep_assert_held(&ctx->uring_lock);
	io_terminate_opaque(ctx);
	xa_for_each(&ctx->opaque_registrations, index, registration)
		io_opaque_registration_put(registration);
	xa_destroy(&ctx->opaque_registrations);
	xa_for_each(&ctx->opaque_stores, index, store)
		io_opaque_put(store);
	xa_destroy(&ctx->opaque_stores);
}
