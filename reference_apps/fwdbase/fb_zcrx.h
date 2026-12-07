/* SPDX-License-Identifier: MIT */
/*
 * The "zcrx" line of the programs that use a MAIO instance or a store bound to one (fb_uring zcsink, motake,
 * zcrelay; fb_opaque --maio), and of the OPAQUE receiver without one (fb_uring otake): one line of counters
 * before the done line, so a run's log says how the bytes came and what the kernel did with its pages
 * (eval/2026-11-01-pinned/maio/MAIO-INTEGRATION-DESIGN.md, Appendix B):
 *
 *   zcrx prog=<program> key=value ...
 *
 * Every key is a number but dev. A program prints the keys that apply to it, in this order of groups (the keys
 * of a group in the order given), and the analyzers read whatever is there (analyze.py: zcrx_* columns for the
 * sink, mid_zcrx_* for the middle; a line without prog= is the first format, zcsink's, and gives the columns it
 * always gave):
 *   instance   dev area slots rq_entries              where the MAIO instance is
 *   program    cqes bytes ref_bytes                   RECV_ZC CQEs (zcsink, zcrelay only), bytes received or
 *                                                     taken, and the bytes of them that went by reference
 *   kernel     copy_bytes copy_count fallback_pages exhaust_count limbo_enter limbo_leave
 *                                                     struct zcrx_stats, cumulative since the registration
 *   loop       rearms flushes                         RECV_ZC requests posted again, refill ring flushes
 *                                                     (zcsink, zcrelay)
 *   sends      sends notifs zc_copied                 SEND_ZC (zcrelay): sends, their notifications, and the
 *                                                     notifications that reported a copy
 *   store      store_copied store_backing store_objects values mapped
 *                                                     STAT of the OPAQUE store (copied_bytes, backing_bytes,
 *                                                     objects: the last two are the live values at the end),
 *                                                     the values taken and those with DP_EV_MAPPED
 *   verify     verify_bad verify_first                only in a verified run
 * The counters that count copies and exhaustion (copy_bytes, fallback_pages, exhaust_count, store_copied, and
 * for zcrelay zc_copied) are 0 in a run that is on par with the reference: that is the gate of the design.
 */
#ifndef FB_ZCRX_H
#define FB_ZCRX_H

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "dp.h"

static char fb_zl_buf[1536];
static size_t fb_zl_len;

static inline void fb_zl_begin(const char *prog)
{
	int n = snprintf(fb_zl_buf, sizeof(fb_zl_buf), "zcrx prog=%s", prog);

	fb_zl_len = n < 0 ? 0 : (size_t)n;
}

static inline void fb_zl_s(const char *key, const char *val)
{
	int n;

	if (fb_zl_len >= sizeof(fb_zl_buf))
		return;
	n = snprintf(fb_zl_buf + fb_zl_len, sizeof(fb_zl_buf) - fb_zl_len, " %s=%s", key, val);
	fb_zl_len += n < 0 ? 0 : (size_t)n;
}

static inline void fb_zl_u(const char *key, uint64_t val)
{
	int n;

	if (fb_zl_len >= sizeof(fb_zl_buf))
		return;
	n = snprintf(fb_zl_buf + fb_zl_len, sizeof(fb_zl_buf) - fb_zl_len, " %s=%llu", key, (unsigned long long)val);
	fb_zl_len += n < 0 ? 0 : (size_t)n;
}

/* a signed level: verify_first is -1 until a byte differs */
static inline void fb_zl_i(const char *key, int64_t val)
{
	int n;

	if (fb_zl_len >= sizeof(fb_zl_buf))
		return;
	n = snprintf(fb_zl_buf + fb_zl_len, sizeof(fb_zl_buf) - fb_zl_len, " %s=%lld", key, (long long)val);
	fb_zl_len += n < 0 ? 0 : (size_t)n;
}

static inline void fb_zl_end(void)
{
	printf("%s\n", fb_zl_buf);
	fflush(stdout);
}

/* instance: where the MAIO instance is (dev NULL: registered without a device) */
static inline void fb_zl_instance(const char *dev, const struct dp_maio_stat *ms)
{
	fb_zl_s("dev", dev ? dev : "none");
	fb_zl_u("area", ms->area_len);
	fb_zl_u("slots", ms->area_len / (uint64_t)sysconf(_SC_PAGESIZE));
	fb_zl_u("rq_entries", ms->rq_entries);
}

/* kernel: what the kernel counted for the instance */
static inline void fb_zl_kernel(const struct dp_maio_stat *ms)
{
	fb_zl_u("copy_bytes", ms->copy_bytes);
	fb_zl_u("copy_count", ms->copy_count);
	fb_zl_u("fallback_pages", ms->fallback_pages);
	fb_zl_u("exhaust_count", ms->exhaust_count);
	fb_zl_u("limbo_enter", ms->limbo_enter);
	fb_zl_u("limbo_leave", ms->limbo_leave);
}

/* Record the actual registration baseline, not an assumed zero. The end
 * counters remain above; consumers subtract these four independently and
 * reject a reset or a different instance. */
static inline void fb_zl_window(const struct dp_maio_stat *before, const struct dp_maio_stat *after, int valid)
{
	if (!valid || before->zcrx_id != after->zcrx_id || before->area_len != after->area_len ||
	    before->rq_entries != after->rq_entries || before->copy_bytes > after->copy_bytes ||
	    before->copy_count > after->copy_count || before->fallback_pages > after->fallback_pages ||
	    before->exhaust_count > after->exhaust_count) {
		fb_zl_s("window_status", "unavailable");
		return;
	}
	fb_zl_s("window_status", "ok");
	fb_zl_u("window_base_copy_bytes", before->copy_bytes);
	fb_zl_u("window_base_copy_count", before->copy_count);
	fb_zl_u("window_base_fallback_pages", before->fallback_pages);
	fb_zl_u("window_base_exhaust_count", before->exhaust_count);
}

/* store: STAT of the OPAQUE store, and the values this program took and found mapped */
static inline void fb_zl_store(const struct dp_stat *st, uint64_t values, uint64_t mapped)
{
	fb_zl_u("store_copied", st->copied_bytes);
	fb_zl_u("store_backing", st->backing_bytes);
	fb_zl_u("store_objects", st->objects);
	fb_zl_u("values", values);
	fb_zl_u("mapped", mapped);
}

#endif
