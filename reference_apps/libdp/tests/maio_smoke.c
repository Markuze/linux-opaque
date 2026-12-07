/* SPDX-License-Identifier: MIT */
/*
 * Loopback smoke test of a store bound to a MAIO instance, on a kernel that has MAIO mode and the OPAQUE
 * evaluation series merged (eval/opaque-maio-merge-20261031). It needs CAP_NET_ADMIN and memlock for the area, so
 * it runs under systemd-run (maio_smoke.sh), as root, or in the QEMU VM:
 *
 *   systemd-run --wait --pipe --uid=$USER -p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN \
 *       -p LimitMEMLOCK=1073741824:1073741824 libdp/tests/maio_smoke [DEVICE]
 *
 * With no DEVICE the instance is registered without a device (ZCRX_REG_MAIO | ZCRX_REG_NODEV): every byte of the
 * loopback stream is copied into the area, the test buffer of MAIO mode. With a DEVICE it is registered on it, the
 * loopback traffic is not on that device, and the store copies the bytes the same way. The checks, in order:
 *   - dp_open() with the binding; the area is mapped and has the size asked for;
 *   - TAKE of a stream of three pages and a bit: the take event and the value say DP_EV_MAPPED;
 *   - dp_value_extents(): the extents lie in the area, none crosses a page, their lengths add up to the value's,
 *     and the bytes at their ptr are the bytes the peer sent; dp_read() returns the same; the first byte written
 *     through the mapping is what dp_read() reads next (the mapping is the kernel's page);
 *   - a too-small buffer answers -EOVERFLOW with the number needed; the size query (cap 0) the same number;
 *   - dp_create() in the bound store: not MAPPED, every extent is outside the area (ptr NULL), dp_read() works;
 *   - dp_stat(): copied_bytes covers the stream; dp_maio_stat(): the instance has its id, the area's size, no
 *     exhaustion episode and no copy of RECV_ZC (this dp posts none);
 *   - FREE of both values leaves no object, then dp_close(): the store ends first and the instance second.
 * Exit status 0: all pass. 77: the kernel or the privilege cannot do it (the reason is on stderr), nothing was
 * tested. 1: a check failed.
 */
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "dp.h"

#define SKIP 77

#define PHASES(X) \
	X(start) X(plain_open) X(plain_close) X(maio_open) X(area_and_counters) \
	X(loopback_setup) X(loopback_send) X(conn_open) X(conn_ready) X(take) \
	X(extents) X(read_initial) X(read_modified) X(extents_short) \
	X(extents_query) X(create) X(create_extents) X(create_read) \
	X(stat_and_maio_stat) X(value_free) X(free_drain) X(conn_close) \
	X(conn_terminal) X(conn_free) X(maio_close) X(done)
#define PHASE_ENUM(name) P_##name,
enum phase_id { PHASES(PHASE_ENUM) P_COUNT };
#undef PHASE_ENUM
#define PHASE_NAME(name) [P_##name] = #name,
static const char *const phase_names[P_COUNT] = { PHASES(PHASE_NAME) };
#undef PHASE_NAME
#define PHASE_MESSAGE(name) [P_##name] = "maio_smoke: TIMEOUT phase=" #name "\n",
static const char *const timeout_messages[P_COUNT] = { PHASES(PHASE_MESSAGE) };
#undef PHASE_MESSAGE
#define PHASE_LENGTH(name) [P_##name] = sizeof("maio_smoke: TIMEOUT phase=" #name "\n") - 1,
static const size_t timeout_lengths[P_COUNT] = { PHASES(PHASE_LENGTH) };
#undef PHASE_LENGTH
static volatile sig_atomic_t active_phase = P_start;

static void alarm_handler(int sig)
{
	int phase = active_phase;

	(void)sig;
	if (phase < 0 || phase >= P_COUNT)
		phase = P_start;
	if (write(STDERR_FILENO, timeout_messages[phase], timeout_lengths[phase]) < 0) {
		/* best effort in signal handler */
	}
	_exit(1);
}

static void phase_begin(enum phase_id phase)
{
	active_phase = phase;
	fprintf(stderr, "maio_smoke: phase=%s begin\n", phase_names[phase]);
	fflush(stderr);
}

static int observed_reap(struct dp *dp, struct dp_event *ev, int max, bool wait)
{
	int n;

	fprintf(stderr, "maio_smoke: reap phase=%s wait=%d max=%d\n", phase_names[active_phase], wait, max);
	n = dp_reap(dp, ev, max, wait);
	fprintf(stderr, "maio_smoke: reap phase=%s result=%d\n", phase_names[active_phase], n);
	for (int i = 0; i < n; i++)
		fprintf(stderr, "maio_smoke: event tag=%llu res=%d flags=0x%x extra0=%llu extra1=%llu\n",
			(unsigned long long)ev[i].tag, ev[i].res, ev[i].flags,
			(unsigned long long)ev[i].extra[0], (unsigned long long)ev[i].extra[1]);
	fflush(stderr);
	return n;
}

static int fail(const char *what, long rc)
{
	fprintf(stderr, "maio_smoke: FAIL %s: %ld\n", what, rc);
	return 1;
}

enum { SMOKE_STASH_CAP = 256, SMOKE_REAP_BATCH = 8 };
struct smoke_stash {
	struct dp_event events[SMOKE_STASH_CAP];
	unsigned int count;
};
static struct smoke_stash stash;

/* Preserve the complete reap batch before returning any one event. */
static int stash_reap(struct dp *dp, bool wait)
{
	struct dp_event ev[SMOKE_REAP_BATCH];
	int n = observed_reap(dp, ev, SMOKE_REAP_BATCH, wait);

	if (n < 0)
		return n;
	if ((unsigned int)n > SMOKE_STASH_CAP - stash.count) {
		fprintf(stderr, "maio_smoke: event stash overflow count=%u batch=%d\n", stash.count, n);
		return -ENOSPC;
	}
	memcpy(&stash.events[stash.count], ev, (size_t)n * sizeof(ev[0]));
	stash.count += (unsigned int)n;
	return n;
}

/* FIFO for each tag; unmatched events retain their relative order. */
static bool stash_take(uint64_t tag, struct dp_event *out)
{
	for (unsigned int i = 0; i < stash.count; i++) {
		if (stash.events[i].tag != tag)
			continue;
		*out = stash.events[i];
		memmove(&stash.events[i], &stash.events[i + 1],
			(stash.count - i - 1) * sizeof(stash.events[0]));
		stash.count--;
		return true;
	}
	return false;
}

static int wait_tag(struct dp *dp, uint64_t tag, struct dp_event *out)
{
	int rc;

	for (;;) {
		if (stash_take(tag, out)) {
			fprintf(stderr, "maio_smoke: matched cached tag=%llu res=%d flags=0x%x\n",
				(unsigned long long)tag, out->res, out->flags);
			return 0;
		}
		fprintf(stderr, "maio_smoke: waiting tag=%llu phase=%s\n",
			(unsigned long long)tag, phase_names[active_phase]);
		rc = stash_reap(dp, true);
		if (rc < 0)
			return rc;
	}
}

static int wait_ready(struct dp *dp)
{
	struct dp_event ev;
	int rc = wait_tag(dp, 11, &ev);

	if (rc)
		return rc;
	if (ev.res < 0)
		return ev.res;
	if (ev.res || !(ev.flags & DP_EV_MORE) || (ev.flags & (DP_EV_EOF | DP_EV_PRESSURE)))
		return -EPROTO;
	return 0;
}

static int wait_terminal(struct dp *dp)
{
	struct dp_event ev;
	int rc;

	for (;;) {
		rc = wait_tag(dp, 11, &ev);
		if (rc)
			return rc;
		if (!(ev.flags & DP_EV_MORE))
			return ev.res ? (ev.res < 0 ? ev.res : -EPROTO) : 0;
		/* Cancellation of the collector is expected during close. */
		if (ev.res && ev.res != -ECANCELED)
			return ev.res < 0 ? ev.res : -EPROTO;
	}
}

static unsigned char pattern(uint64_t k)
{
	return (unsigned char)(k * 131 + (k >> 8) * 7 + 1);
}

int main(int argc, char **argv)
{
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	const size_t len = 3 * page + 123, area_len = 64 * page;
	struct dp_cfg cfg = {
		.backend = DP_BACKEND_OPAQUE, .mem = 64u << 20, .max_object_size = 1u << 20,
		.sq_entries = 64, .cq_entries = 256,
		.maio = { .dev = argc > 1 ? argv[1] : NULL, .nodev = argc < 2, .area_bytes = area_len, .rq_entries = 64 },
	};
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct dp_extent ext[64], one[1];
	struct dp_maio_stat ms;
	struct dp_value *v, *made;
	struct dp_event ev;
	struct dp_stat st;
	unsigned char *src, *got;
	size_t alen = 0, sum = 0, n;
	const unsigned char *area;
	int lfd, peer, fd, rc;
	struct dp_conn *c;
	struct dp *dp;
	socklen_t sl = sizeof(sa);
	struct sigaction sa_alarm = { .sa_handler = alarm_handler };

	setvbuf(stderr, NULL, _IONBF, 0);
	sigemptyset(&sa_alarm.sa_mask);
	if (sigaction(SIGALRM, &sa_alarm, NULL))
		return fail("sigaction", -errno);
	alarm(30);
	phase_begin(P_start);

	/* First without the binding: a kernel without OPAQUE, or memlock too low for the store, is not this test's finding */
	{
		struct dp_cfg plain = cfg;
		struct dp *probe;

		plain.maio = (struct dp_maio_cfg){ 0 };
		phase_begin(P_plain_open);
		rc = dp_open(&plain, &probe);
		fprintf(stderr, "maio_smoke: plain_open result=%d\n", rc);
		if (rc) {
			fprintf(stderr, "maio_smoke: SKIP: a plain OPAQUE store does not open here: %d (no OPAQUE_OBJ kernel, or memlock)\n", rc);
			return SKIP;
		}
		phase_begin(P_plain_close);
		dp_close(probe);
	}
	phase_begin(P_maio_open);
	rc = dp_open(&cfg, &dp);
	fprintf(stderr, "maio_smoke: maio_open result=%d\n", rc);
	if (rc == -EINVAL || rc == -EPERM || rc == -EOPNOTSUPP || rc == -ENODEV || rc == -ENOMEM || rc == -ENETDOWN) {
		fprintf(stderr, "maio_smoke: SKIP dp_open with the binding: %d (see above: no MAIO mode, no CAP_NET_ADMIN, "
			"memlock, or the interface)\n", rc);
		return SKIP;
	}
	if (rc)
		return fail("dp_open", rc);
	phase_begin(P_area_and_counters);
	area = dp_maio_area(dp, &alen);
	if (!area || alen != area_len || dp_maio_fd(dp) != dp_fd(dp))
		return fail("area", (long)alen);
	if (dp_maio_stat(dp, &ms) || ms.area_len != area_len || ms.exhaust_count || ms.copy_bytes || ms.copy_count)
		return fail("fresh counters", 0);
	puts("maio_smoke: instance registered, store bound");

	src = malloc(len);
	got = malloc(len);
	if (!src || !got)
		return fail("buffers", -ENOMEM);
	for (size_t i = 0; i < len; i++)
		src[i] = pattern(i);
	phase_begin(P_loopback_setup);
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	peer = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0 || peer < 0 || bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) || listen(lfd, 1) ||
	    getsockname(lfd, (struct sockaddr *)&sa, &sl) || connect(peer, (struct sockaddr *)&sa, sizeof(sa)))
		return fail("loopback pair", -errno);
	fd = accept(lfd, NULL, NULL);
	if (fd < 0)
		return fail("accept", -errno);
	close(lfd);
	phase_begin(P_loopback_send);
	if (send(peer, src, len, MSG_WAITALL) != (ssize_t)len)
		return fail("send", -errno);
	phase_begin(P_conn_open);
	if (dp_conn_open(dp, fd, 11, &c))
		return fail("dp_conn_open", -1);
	phase_begin(P_conn_ready);
	rc = wait_ready(dp);
	if (rc)
		return fail("ready", rc);

	/* TAKE: every byte of the value is in the area */
	phase_begin(P_take);
	if (dp_take(c, 0, (uint32_t)len, 12) || wait_tag(dp, 12, &ev) || ev.res != (int)len)
		return fail("take", ev.res);
	v = (struct dp_value *)(uintptr_t)ev.extra[0];
	if (!(ev.flags & DP_EV_MAPPED) || !(dp_value_flags(v) & DP_EV_MAPPED))
		return fail("take is DP_EV_MAPPED", ev.flags);

	/* EXTENTS: where the bytes are, and that they are the bytes sent */
	phase_begin(P_extents);
	if (dp_value_extents(v, ext, 64, 13) || wait_tag(dp, 13, &ev) || ev.res < 1)
		return fail("extents", ev.res);
	n = (size_t)ev.res;
	for (size_t i = 0; i < n; i++) {
		if (!ext[i].ptr || ext[i].area_off == UINT64_MAX || !ext[i].len ||
		    (size_t)((const unsigned char *)ext[i].ptr - area) + ext[i].len > area_len ||
		    ((size_t)((const unsigned char *)ext[i].ptr - area) % page) + ext[i].len > page)
			return fail("extent in the area, inside a page", (long)i);
		if (memcmp(ext[i].ptr, src + sum, ext[i].len))
			return fail("the bytes at ptr are the bytes sent", (long)i);
		sum += ext[i].len;
	}
	if (sum != len)
		return fail("extents add up to the value", (long)sum);
	printf("maio_smoke: take mapped, %zu extents, %zu bytes equal the stream\n", n, sum);
	phase_begin(P_read_initial);
	if (dp_read(v, 0, got, 4096 < len ? 4096 : (uint32_t)len, 14) || wait_tag(dp, 14, &ev) || ev.res <= 0 ||
	    memcmp(got, src, (size_t)ev.res))
		return fail("dp_read equals the stream", ev.res);
	/* a write through the mapping is what the kernel's page holds */
	((unsigned char *)ext[0].ptr)[0] ^= 0xff;
	phase_begin(P_read_modified);
	if (dp_read(v, 0, got, 1, 15) || wait_tag(dp, 15, &ev) || ev.res != 1 || got[0] != (unsigned char)(src[0] ^ 0xff))
		return fail("a write in the mapping shows in dp_read", ev.res);
	((unsigned char *)ext[0].ptr)[0] ^= 0xff;

	/* a buffer too small learns how many; the size query says the same */
	one[0].len = 0xdead;
	if (n < 2)
		return fail("a value of three pages has several extents", (long)n);
	phase_begin(P_extents_short);
	if (dp_value_extents(v, one, 1, 16) || wait_tag(dp, 16, &ev) || ev.res != -EOVERFLOW || ev.extra[0] != n ||
	    one[0].len != 0xdead)
		return fail("-EOVERFLOW names the number needed", ev.res);
	phase_begin(P_extents_query);
	if (dp_value_extents(v, NULL, 0, 17) || wait_tag(dp, 17, &ev) || ev.res != -EOVERFLOW || ev.extra[0] != n)
		return fail("the size query", ev.res);

	/* CREATE in a bound store: ordinary pages outside the area, not MAPPED */
	phase_begin(P_create);
	if (dp_create(dp, src, (uint32_t)len, 18) || wait_tag(dp, 18, &ev) || ev.res != (int)len)
		return fail("create", ev.res);
	made = (struct dp_value *)(uintptr_t)ev.extra[0];
	if ((ev.flags & DP_EV_MAPPED) || (dp_value_flags(made) & DP_EV_MAPPED))
		return fail("a created value is not mapped", ev.flags);
	phase_begin(P_create_extents);
	if (dp_value_extents(made, ext, 64, 19) || wait_tag(dp, 19, &ev) || ev.res < 1)
		return fail("extents of a created value", ev.res);
	sum = 0;
	for (int i = 0; i < ev.res; i++) {
		if (ext[i].ptr || ext[i].area_off != UINT64_MAX || !ext[i].len)
			return fail("a created value's extent is outside the area", i);
		sum += ext[i].len;
	}
	phase_begin(P_create_read);
	if (sum != len || dp_read(made, 0, got, 64, 20) || wait_tag(dp, 20, &ev) || ev.res != 64 ||
	    memcmp(got, src, 64))
		return fail("a created value reads back", (long)sum);

	/* the books: the stream's bytes were copied into the area, nothing ran dry, this dp posted no RECV_ZC */
	phase_begin(P_stat_and_maio_stat);
	if (dp_stat(dp, &st) || st.copied_bytes < len || st.objects != 2)
		return fail("dp_stat: copied_bytes covers the stream, two objects", (long)st.copied_bytes);
	if (dp_maio_stat(dp, &ms) || ms.exhaust_count || ms.copy_count || ms.copy_bytes || ms.area_len != area_len)
		return fail("dp_maio_stat", 0);
	printf("maio_smoke: copied_bytes=%llu objects=%u zcrx_id=%u fallback_pages=%llu limbo=%llu/%llu\n",
	       (unsigned long long)st.copied_bytes, st.objects, ms.zcrx_id, (unsigned long long)ms.fallback_pages,
	       (unsigned long long)ms.limbo_enter, (unsigned long long)ms.limbo_leave);

	phase_begin(P_value_free);
	dp_value_put(v);
	dp_value_put(made);
	phase_begin(P_free_drain);
	for (int i = 0; i < 100; i++) {		/* the FREEs complete inside the reap */
		if (dp_stat(dp, &st))
			return fail("stat after FREE", -1);
		if (!st.objects)
			break;
		if (stash_reap(dp, false) < 0)
			return fail("reap after FREE", -1);
		usleep(1000);
	}
	if (st.objects)
		return fail("FREE leaves no object", st.objects);
	shutdown(peer, SHUT_WR);
	phase_begin(P_conn_close);
	if (dp_conn_close(c))
		return fail("close", -1);
	phase_begin(P_conn_terminal);
	rc = wait_terminal(dp);
	if (rc)
		return fail("terminal", rc);
	phase_begin(P_conn_free);
	dp_conn_free(c);
	close(peer);
	free(src);
	free(got);
	phase_begin(P_maio_close);
	dp_close(dp);
	phase_begin(P_done);
	alarm(0);
	puts("maio_smoke: PASS");
	return 0;
}
