/* SPDX-License-Identifier: GPL-2.0 */
#ifndef IO_URING_ZCRX_DIAG_H
#define IO_URING_ZCRX_DIAG_H

#include <linux/types.h>
#include <linux/preempt.h>

struct io_zcrx_ifq;
struct io_zcrx_area;
struct io_zcrx_diag;
struct page_pool;

enum io_zcrx_diag_site {
#define ZCRX_DIAG_SITE(name, ...) ZD_##name,
#include "zcrx_diag_sites.h"
#undef ZCRX_DIAG_SITE

	ZD_NR,
};

enum io_zcrx_diag_result { ZD_EVENT, ZD_OK, ZD_FAIL };

#if IS_ENABLED(CONFIG_IO_URING_ZCRX_MAIO_DIAG)
struct io_zcrx_diag_count {
	u64 hits, ok, fail, value;
};

struct io_zcrx_diag_cpu {
	struct io_zcrx_diag_count context[3][ZD_NR];
};

int io_zcrx_diag_alloc(struct io_zcrx_ifq *ifq);
void io_zcrx_diag_free(struct io_zcrx_ifq *ifq);
void io_zcrx_diag_area(struct io_zcrx_ifq *ifq, struct io_zcrx_area *area);
void io_zcrx_diag_record(struct io_zcrx_diag *d, enum io_zcrx_diag_site site,
			 enum io_zcrx_diag_result result, u64 value);
int io_zcrx_diag_pool_init(struct page_pool *pp, struct io_zcrx_ifq *ifq);
void io_zcrx_diag_pool(struct page_pool *pp, struct io_zcrx_ifq *ifq,
		       enum io_zcrx_diag_site site, enum io_zcrx_diag_result result, u64 n);
u64 io_zcrx_diag_generation(struct io_zcrx_ifq *ifq);

#define zcrx_diag_ptr(ifq) \
	({ struct io_zcrx_ifq *__zd_ifq = (ifq); __zd_ifq ? __zd_ifq->diag : NULL; })
#define zcrx_diag_kmem(kmem) ((kmem)->diag)
#define zcrx_diag_rq(rq) ((rq)->diag)
#define zcrx_diag(d, site, n) io_zcrx_diag_record(d, ZD_##site, ZD_EVENT, n)
#define zcrx_diag_outcome(d, site, ok, n) \
	io_zcrx_diag_record(d, ZD_##site, (ok) ? ZD_OK : ZD_FAIL, n)
#define zcrx_diag_read(d, site, expr) \
	({ typeof(expr) __zd_value; \
	   preempt_disable(); __zd_value = (expr); \
	   zcrx_diag(d, site, 0); preempt_enable(); __zd_value; })
#define zcrx_diag_do(d, site, expr) \
	do { preempt_disable(); expr; zcrx_diag(d, site, 0); preempt_enable(); } while (0)
#define zcrx_diag_migrate_begin(d) do { if (d) migrate_disable(); } while (0)
#define zcrx_diag_migrate_end(d) do { if (d) migrate_enable(); } while (0)
#define zcrx_diag_result(d, site, expr) \
	({ bool __zd_ok; \
	   preempt_disable(); __zd_ok = (expr); \
	   zcrx_diag_outcome(d, site, __zd_ok, 0); preempt_enable(); __zd_ok; })
#define zcrx_diag_cas(d, site, fn, ptr, old, new) \
	({ __auto_type __zd_ptr = (ptr); __auto_type __zd_old = (old); \
	   typeof(fn(__zd_ptr, __zd_old, 0)) __zd_seen; \
	   preempt_disable(); __zd_seen = fn(__zd_ptr, __zd_old, new); \
	   zcrx_diag_outcome(d, site, __zd_seen == __zd_old, 0); \
	   preempt_enable(); __zd_seen; })
#else
static inline int io_zcrx_diag_alloc(struct io_zcrx_ifq *ifq) { return 0; }
static inline void io_zcrx_diag_free(struct io_zcrx_ifq *ifq) { }
static inline void io_zcrx_diag_area(struct io_zcrx_ifq *ifq, struct io_zcrx_area *area) { }
static inline int io_zcrx_diag_pool_init(struct page_pool *pp, struct io_zcrx_ifq *ifq)
{
	return 0;
}

static inline u64 io_zcrx_diag_generation(struct io_zcrx_ifq *ifq) { return 0; }
#define io_zcrx_diag_pool(...) do { } while (0)
#define zcrx_diag_ptr(ifq) ((void)sizeof(ifq), NULL)
#define zcrx_diag_kmem(kmem) ((void)sizeof(kmem), NULL)
#define zcrx_diag_rq(rq) ((void)sizeof(rq), NULL)
#define zcrx_diag(...) do { } while (0)
#define zcrx_diag_outcome(...) do { } while (0)
#define zcrx_diag_migrate_begin(...) do { } while (0)
#define zcrx_diag_migrate_end(...) do { } while (0)
#define zcrx_diag_read(d, site, expr) ((void)sizeof(#d), (void)sizeof(#site), (expr))
#define zcrx_diag_do(d, site, expr) \
	do { (void)sizeof(#d); (void)sizeof(#site); expr; } while (0)
#define zcrx_diag_result(d, site, expr) ((void)sizeof(#d), (void)sizeof(#site), (expr))
#define zcrx_diag_cas(d, site, fn, ptr, old, new) \
	((void)sizeof(#d), (void)sizeof(#site), fn(ptr, old, new))
#endif

#endif
