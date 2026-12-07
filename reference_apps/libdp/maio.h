/* SPDX-License-Identifier: MIT */
/*
 * maio: a MAIO zcrx instance on a ring. Header-only, so that the libdp objects (dp_opaque.c) and the tools that
 * post RECV_ZC themselves (fwdbase: fb_uring zcsink and zcrelay, whose io_uring is their own) register an
 * instance by the same code, and so that the explicit source lists of the tests need no new file.
 *
 * MAIO mode (Documentation/networking/iou-zcrx.rst, "MAIO mode") lets a process with CAP_NET_ADMIN use zero-copy
 * receive on a NIC with no header/data split and no flow steering, here virtio-net. The kernel allocates the
 * receive area, the process maps it read-write, and the instance puts a provider of readable pages on every
 * receive queue of the device. maio_open() does what the documentation prescribes, in this order:
 *   1. IORING_REGISTER_ZCRX_IFQ with ZCRX_REG_MAIO, if_rxq 0, an area of IORING_ZCRX_AREA_KERNEL, and a refill
 *      ring region with ZCRX_EVENT_DESC_FLAG_STATS: behind the header and the entries of the ring there is room
 *      for struct zcrx_stats, the kernel's counters of the instance;
 *   2. mmap of the area (MAP_SHARED, read-write, at the offset the kernel returned) and of the region.
 * The registration restarts every receive queue of the device, so it belongs before a listener. A registered
 * instance has no unregistration: the exit of the ring removes the provider, and maio_close() only unmaps.
 * The ring must have been set up as ring_init() does (SINGLE_ISSUER, DEFER_TASKRUN, CQE32), which is all zcrx
 * requires of it.
 */
#ifndef LIBDP_MAIO_H
#define LIBDP_MAIO_H

#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <linux/io_uring.h>

#include "dp.h"
#include "ring.h"

/*
 * The calls maio_open() and maio_close() make into the system, as names a test can bind to fakes before it
 * includes this header (libdp/tests/opaque_send_list.c stands in for the kernel that way).
 */
#ifndef MAIO_REGISTER
#define MAIO_REGISTER	ring_register
#define MAIO_MMAP	mmap
#define MAIO_MUNMAP	munmap
#define MAIO_IFINDEX	if_nametoindex
#define MAIO_USLEEP	usleep
#endif

enum {
	MAIO_AREA_DEFAULT = 64 << 20,	/* bytes of the area when the configuration says 0 */
	MAIO_RQ_DEFAULT = 4096,		/* refill ring entries when the configuration says 0 */
	MAIO_RQ_MAX = 32768,		/* most refill ring entries the kernel takes (IO_RQ_MAX_ENTRIES in io_uring/zcrx.c) */
	MAIO_STATS_ROOM = 256,		/* bytes at the end of the region for struct zcrx_stats, which only grows at the end */
	MAIO_EEXIST_TRIES = 30,		/* registration tries 100 ms apart while an earlier instance of the device goes away */
};

/* The offset of a zcrx CQE or extent below the area id (IORING_ZCRX_AREA_SHIFT): the byte in the area. */
#define MAIO_OFF_MASK	(((uint64_t)1 << IORING_ZCRX_AREA_SHIFT) - 1)

struct maio {
	uint32_t id;			/* zcrx_id of the instance in the ring */
	bool imported;			/* the area only: no refill ring region, no counters */
	unsigned char *area;		/* the receive area, mapped read-write; NULL: no instance */
	size_t area_len, slot;		/* its bytes, and the bytes of one slot (the page size) */
	uint64_t rq_area_token;		/* ORed into the offset of a refill entry */
	void *region;			/* the refill ring region: header, entries, then the counters */
	size_t region_len;
	unsigned int *rq_head, *rq_tail;	/* the kernel moves head, the application moves tail */
	struct io_uring_zcrx_rqe *rqes;
	unsigned int rq_entries;	/* after the kernel's rounding to a power of two */
	struct zcrx_stats *stats;	/* the kernel's counters of the instance, in the region */
};

/*
 * Register the instance c describes on ring r and map it into m. 0, or -errno: the kernel's, from the
 * registration (see maio_report()), or -ENODEV (no such interface), -EINVAL (c is not valid: a missing
 * device, a nodev with a device, an area that is not a page multiple, more refill ring entries than the
 * kernel takes), -EPROTO (the kernel reported a slot or an area that does not fit), or mmap's. On a failure
 * after the registration the instance stays in the ring until the ring exits, so the caller gives the ring up.
 * area_bytes 0 is MAIO_AREA_DEFAULT, rq_entries 0 MAIO_RQ_DEFAULT (rounded up to a power of two). With
 * c->import_fd > 0 the instance is imported, not registered: only the area is mapped.
 */
static inline int maio_open(struct ring *r, const struct dp_maio_cfg *c, struct maio *m)
{
	const size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	struct io_uring_zcrx_ifq_reg reg;
	struct io_uring_zcrx_area_reg area;
	struct io_uring_region_desc rd;
	struct zcrx_event_desc ev;
	uint64_t len = c->area_bytes ? c->area_bytes : MAIO_AREA_DEFAULT;
	unsigned int rq = c->rq_entries ? c->rq_entries : MAIO_RQ_DEFAULT, ifindex = 0;
	size_t stats_off = 0;
	int rc, tries;

	memset(m, 0, sizeof(*m));
	memset(&reg, 0, sizeof(reg));
	memset(&area, 0, sizeof(area));
	memset(&rd, 0, sizeof(rd));
	memset(&ev, 0, sizeof(ev));
	if (c->import_fd > 0) {
		/* The exporter's instance: the kernel writes the area's size and the offset to map into area. */
		if (c->dev || c->nodev)
			return -EINVAL;
		reg.if_idx = (uint32_t)c->import_fd;
		reg.flags = ZCRX_REG_IMPORT;
		reg.area_ptr = (uintptr_t)&area;
		rc = MAIO_REGISTER(r, IORING_REGISTER_ZCRX_IFQ, &reg, 1);
		if (rc < 0)
			return rc;
		m->imported = true;
		m->slot = ps;
	} else {
		if (!len || len % ps || rq > MAIO_RQ_MAX || (c->nodev ? c->dev != NULL : c->dev == NULL))
			return -EINVAL;
		if (!c->nodev) {
			ifindex = MAIO_IFINDEX(c->dev);
			if (!ifindex)
				return -ENODEV;
		}
		while (rq & (rq - 1))			/* the kernel rounds up: the layout depends on it */
			rq += rq & -rq;
		/*
		 * The region is kernel memory with, behind the header and the entries, room for struct zcrx_stats. The
		 * header is a page at most (128 bytes with 64-byte cache lines; the kernel names the offsets), so the
		 * counters go a page plus the entries into the region, 8-byte aligned as the kernel demands, with
		 * MAIO_STATS_ROOM bytes for a counter set that grew.
		 */
		stats_off = ps + (size_t)rq * sizeof(struct io_uring_zcrx_rqe);
		rd.size = (stats_off + MAIO_STATS_ROOM + ps - 1) & ~(ps - 1);
		area.len = len;
		area.flags = IORING_ZCRX_AREA_KERNEL;
		ev.flags = ZCRX_EVENT_DESC_FLAG_STATS;
		ev.stats_offset = stats_off;
		reg.if_idx = ifindex;
		reg.rq_entries = rq;
		reg.flags = ZCRX_REG_MAIO | (c->nodev ? ZCRX_REG_NODEV : 0);
		reg.area_ptr = (uintptr_t)&area;
		reg.region_ptr = (uintptr_t)&rd;
		reg.event_desc = (uintptr_t)&ev;
		for (tries = 0;; tries++) {
			rc = MAIO_REGISTER(r, IORING_REGISTER_ZCRX_IFQ, &reg, 1);
			if (rc != -EEXIST || c->nodev || tries >= MAIO_EEXIST_TRIES)
				break;
			MAIO_USLEEP(100000);
		}
		if (rc < 0)
			return rc;
		m->slot = reg.rx_buf_len;
	}
	m->id = reg.zcrx_id;
	m->area_len = (size_t)area.len;
	m->rq_area_token = area.rq_area_token;
	if (!m->slot || (m->slot & (m->slot - 1)) || !m->area_len || m->area_len % m->slot) {
		memset(m, 0, sizeof(*m));
		return -EPROTO;
	}
	m->area = MAIO_MMAP(NULL, m->area_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, (off_t)area.mmap_offset);
	if (m->area == MAP_FAILED) {
		rc = -errno;
		memset(m, 0, sizeof(*m));
		return rc;
	}
	if (!m->imported) {
		m->region_len = (size_t)rd.size;
		m->region = MAIO_MMAP(NULL, m->region_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
				      (off_t)rd.mmap_offset);
		if (m->region == MAP_FAILED) {
			rc = -errno;
			m->region = NULL;
			MAIO_MUNMAP(m->area, m->area_len);
			memset(m, 0, sizeof(*m));
			return rc;
		}
		m->rq_entries = reg.rq_entries;
		m->rq_head = (unsigned int *)((char *)m->region + reg.offsets.head);
		m->rq_tail = (unsigned int *)((char *)m->region + reg.offsets.tail);
		m->rqes = (struct io_uring_zcrx_rqe *)((char *)m->region + reg.offsets.rqes);
		m->stats = (struct zcrx_stats *)((char *)m->region + stats_off);
	}
	return 0;
}

/* Unmap the area and the region. The instance goes with the ring. */
static inline int maio_close_checked(struct maio *m)
{
	int error = 0;

	if (m->region)
		if (MAIO_MUNMAP(m->region, m->region_len) && !error) error = -errno;
	if (m->area)
		if (MAIO_MUNMAP(m->area, m->area_len) && !error) error = -errno;
	memset(m, 0, sizeof(*m));
	return error;
}

static inline void maio_close(struct maio *m)
{
	(void)maio_close_checked(m);
}

/* One counter of the kernel's struct zcrx_stats: it moves under the reader, so one relaxed load. */
static inline uint64_t maio_counter(const __u64 *counter)
{
	return __atomic_load_n(counter, __ATOMIC_RELAXED);
}

/* The counters of the instance (all 0 for an imported one, which has none). */
static inline void maio_snapshot(const struct maio *m, struct dp_maio_stat *out)
{
	memset(out, 0, sizeof(*out));
	out->zcrx_id = m->id;
	out->rq_entries = m->rq_entries;
	out->area_len = m->area_len;
	if (!m->stats)
		return;
	out->copy_count = maio_counter(&m->stats->copy_count);
	out->copy_bytes = maio_counter(&m->stats->copy_bytes);
	out->limbo_enter = maio_counter(&m->stats->limbo_enter);
	out->limbo_leave = maio_counter(&m->stats->limbo_leave);
	out->fallback_pages = maio_counter(&m->stats->fallback_pages);
	out->exhaust_count = maio_counter(&m->stats->exhaust_count);
}

/*
 * Say on stderr why a registration failed (maio_open() returned -err) and, where there is one, what it means for
 * a MAIO instance: who prefixes the lines, dev is the interface (NULL: none). Not for EINVAL alone: the kernel
 * says EINVAL to the unknown ZCRX_REG_MAIO and IORING_ZCRX_AREA_KERNEL of a stock kernel, and maio_open() checks
 * every argument before the call, so that is what it means here.
 */
static inline void maio_report(const char *who, const char *dev, int err)
{
	static const struct {
		int err;
		const char *name, *meaning;
	} errs[] = {
		{ EINVAL, "EINVAL", NULL },	/* the kernel without MAIO mode: explained below */
		{ EPERM, "EPERM", "registration needs CAP_NET_ADMIN: run with it (run.sh: systemd-run -p AmbientCapabilities=CAP_NET_ADMIN)" },
		{ ENOMEM, "ENOMEM", "out of memory, or the area and the refill ring are over the locked-memory limit: "
				    "raise it (prlimit --memlock, run.sh's LimitMEMLOCK) or take a smaller area" },
		{ ENODEV, "ENODEV", "the interface does not exist in this network namespace" },
		{ EOPNOTSUPP, "EOPNOTSUPP", "the driver of the interface has no queue API (virtio_net has it with the MAIO series), "
					    "or virtio_net uses the DMA API and the device has no VIRTIO_F_RING_RESET, "
					    "or this kernel has no zero-copy receive" },
		{ EEXIST, "EEXIST", "a receive queue of the interface has a memory provider (devmem, or a zcrx instance of an earlier "
				    "run that is not gone yet: tried for 3 s) or an XDP program is attached" },
		{ EBUSY, "EBUSY", "AF_XDP uses a receive queue of the interface" },
		{ ENETDOWN, "ENETDOWN", "the interface is down, and virtio_net cannot allocate queue memory for a down interface: "
					"bring it up" },
		{ ERANGE, "ERANGE", "the counters do not fit in the refill ring region: a bug of the tool" },
		{ EFAULT, "EFAULT", "a pointer of the registration is invalid: a bug of the tool" },
		{ EBADF, "EBADF", "the descriptor to import is not an exported zcrx instance" },
		{ EPROTO, "EPROTO", "the kernel reported a slot or an area that does not fit: a bug of the kernel or of the tool" },
	};
	const char *name = "?", *meaning = NULL;
	struct utsname u;

	for (size_t i = 0; i < sizeof(errs) / sizeof(errs[0]); i++) {
		if (errs[i].err == err) {
			name = errs[i].name;
			meaning = errs[i].meaning;
		}
	}
	fprintf(stderr, "%s: registering a MAIO instance%s%s failed: %s (%s, %d)\n", who, dev ? " on " : "",
		dev ? dev : "", strerror(err), name, err);
	if (err == EINVAL) {
		if (uname(&u))
			snprintf(u.release, sizeof(u.release), "unknown release");
		fprintf(stderr, "%s: this kernel (%s) has no MAIO mode: it does not know the registration flag "
			"ZCRX_REG_MAIO or the area flag IORING_ZCRX_AREA_KERNEL, and a stock kernel answers EINVAL to both; "
			"MAIO mode needs the kernel of the MAIO series (work/maio-mode-series-20261031) or the evaluation "
			"kernel that merges it (eval/opaque-maio-merge-20261031)\n", who, u.release);
	} else if (meaning) {
		fprintf(stderr, "%s: %s\n", who, meaning);
	}
}

#endif /* LIBDP_MAIO_H */
