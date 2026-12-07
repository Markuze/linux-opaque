/* SPDX-License-Identifier: MIT */
/* Minimal loopback smoke test for the public opaque libdp API. */
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "dp.h"

static int fail(const char *what, int rc)
{
	fprintf(stderr, "opaque_smoke: %s: %d\n", what, rc);
	return 1;
}

/* Reap until the event with this tag; events of other tags in the batch are not needed here. */
static int wait_tag(struct dp *dp, uint64_t tag, struct dp_event *out)
{
	struct dp_event ev[8];
	int rc, i;

	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return rc;
		for (i = 0; i < rc; i++)
			if (ev[i].tag == tag) { *out = ev[i]; return 0; }
	}
}

int main(void)
{
	struct dp_cfg cfg = {
		.backend = DP_BACKEND_OPAQUE, .mem = 8u << 20,
		.compact_headroom = 512u << 10, .reply_reserve = 512u << 10,
		.high_watermark = 6u << 20, .low_watermark = 5u << 20,
		.max_object_size = 16u << 10,
		.sq_entries = 16, .cq_entries = 64,
	};
	struct dp *dp;
	struct dp_conn *c;
	struct dp_event ev[8];
	struct sockaddr_in sa = { .sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int lfd = -1, peer = -1, accepted = -1, rc, i;
	uint64_t off;
	char hdr[4], body[] = "payload", got[sizeof(body) - 1];
	char wire[sizeof(body) + 1];
	char exclusive_wire[6], user_wire[5], empty_wire[2];
	struct dp_value *v, *user_v, *empty_v, *boundary_v;
	struct dp_frame frame = { .prefix = "R", .prefix_len = 1,
		.value = NULL, .suffix = "!", .suffix_len = 1 };

	puts("opaque_smoke: start"); fflush(stdout);
	rc = dp_open(&cfg, &dp);
	if (rc) return fail("dp_open", rc);
	puts("opaque_smoke: dp_open"); fflush(stdout);
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0) return fail("listen socket", -errno);
	if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) || listen(lfd, 1))
		return fail("bind/listen", -errno);
	{
		socklen_t sl = sizeof(sa);
		if (getsockname(lfd, (struct sockaddr *)&sa, &sl))
			return fail("getsockname", -errno);
	}
	peer = socket(AF_INET, SOCK_STREAM, 0);
	if (peer < 0 || connect(peer, (struct sockaddr *)&sa, sizeof(sa)))
		return fail("connect", -errno);
	accepted = accept(lfd, NULL, NULL);
	if (accepted < 0) return fail("accept", -errno);
	close(lfd); lfd = -1;
	if (send(peer, "HEADpayload", 11, 0) != 11) return fail("send input", -errno);
	if (dp_conn_open(dp, accepted, 11, &c)) return fail("dp_conn_open", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("ready wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 11 && (ev[i].flags & DP_EV_MORE))
			goto ready;
	}
ready:
	puts("opaque_smoke: ready"); fflush(stdout);
	if (dp_inspect(c, 0, hdr, sizeof(hdr), 12)) return fail("inspect stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("inspect wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 12) goto inspected;
	}
inspected:
	puts("opaque_smoke: inspected"); fflush(stdout);
	if (ev[i].res != 4 || memcmp(hdr, "HEAD", 4)) return fail("inspect result", ev[i].res);
	off = 4;
	if (dp_take(c, off, sizeof(body) - 1, 13)) return fail("take stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("take wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 13) goto taken;
	}
taken:
	puts("opaque_smoke: taken"); fflush(stdout);
	if (ev[i].res != (int)sizeof(body) - 1) return fail("take result", ev[i].res);
	v = (struct dp_value *)(uintptr_t)ev[i].extra[0];
	if (dp_read(v, 0, got, sizeof(got), 14)) return fail("read stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("read wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 14) goto read_done;
	}
read_done:
	puts("opaque_smoke: read complete"); fflush(stdout);
	if (ev[i].res != sizeof(got) || memcmp(got, body, sizeof(got)))
		return fail("read result", ev[i].res);
	if (dp_compact(v, 16)) return fail("compact stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("compact wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 16) goto compacted;
	}
compacted:
	if (ev[i].res) return fail("compact result", ev[i].res);
	puts("opaque_smoke: compact complete"); fflush(stdout);
	/* Force shared-last fallback: this ref stays caller-owned. */
	dp_value_get(v);
	frame.value = v; frame.len = sizeof(got); frame.last = true;
	if (dp_send(c, &frame, 15)) return fail("send stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("send wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 15) goto sent;
	}
sent:
	puts("opaque_smoke: send complete"); fflush(stdout);
	if (ev[i].res != (int)sizeof(wire) ||
	    recv(peer, wire, sizeof(wire), MSG_WAITALL) != sizeof(wire) ||
	    memcmp(wire, "Rpayload!", sizeof(wire)))
		return fail("framed send", ev[i].res);
	if (ev[i].flags & DP_EV_CONSUMED) return fail("shared last consumed", ev[i].flags);
	dp_value_put(v); /* Release the explicitly shared reference. */

	if (send(peer, "EXCL", 4, 0) != 4) return fail("send exclusive input", -errno);
	if (dp_take(c, 11, 4, 18)) return fail("exclusive take stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("exclusive take wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 18) goto exclusive_taken;
	}
exclusive_taken:
	if (ev[i].res != 4) return fail("exclusive take result", ev[i].res);
	v = (struct dp_value *)(uintptr_t)ev[i].extra[0];
	frame.prefix = "X"; frame.prefix_len = 1;
	frame.value = v; frame.off = 0; frame.len = 4;
	frame.suffix = "Y"; frame.suffix_len = 1; frame.last = true;
	if (dp_send(c, &frame, 19)) return fail("exclusive send stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("exclusive send wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 19) goto exclusive_sent;
	}
exclusive_sent:
	if (ev[i].res != sizeof(exclusive_wire) ||
	    !(ev[i].flags & DP_EV_CONSUMED) ||
	    recv(peer, exclusive_wire, sizeof(exclusive_wire), MSG_WAITALL) != sizeof(exclusive_wire) ||
	    memcmp(exclusive_wire, "XEXCLY", sizeof(exclusive_wire)))
		return fail("exclusive SEND_LAST", ev[i].res);

	user_v = dp_value_from_buf(dp, malloc(6), 6);
	if (!user_v) return fail("user value allocation", -ENOMEM);
	memcpy(dp_value_buf(user_v), "012345", 6);
	frame.prefix = "A"; frame.prefix_len = 1; frame.value = user_v;
	frame.off = 1; frame.len = 3; frame.suffix = "Z"; frame.suffix_len = 1;
	frame.last = true;
	if (dp_send(c, &frame, 20)) return fail("user subrange stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("user subrange wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 20) goto user_sent;
	}
user_sent:
	if (ev[i].res != sizeof(user_wire) || (ev[i].flags & DP_EV_CONSUMED) ||
	    recv(peer, user_wire, sizeof(user_wire), MSG_WAITALL) != sizeof(user_wire) ||
	    memcmp(user_wire, "A123Z", sizeof(user_wire)))
		return fail("user subrange framing", ev[i].res);

	empty_v = dp_value_from_buf(dp, malloc(1), 0);
	if (!empty_v) return fail("empty value allocation", -ENOMEM);
	frame.prefix = "P"; frame.prefix_len = 1; frame.value = empty_v;
	frame.off = 0; frame.len = 0; frame.suffix = "S"; frame.suffix_len = 1;
	if (dp_send(c, &frame, 21)) return fail("empty generated stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("empty generated wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 21) goto empty_sent;
	}
empty_sent:
	if (ev[i].res != sizeof(empty_wire) || (ev[i].flags & DP_EV_CONSUMED) ||
	    recv(peer, empty_wire, sizeof(empty_wire), MSG_WAITALL) != sizeof(empty_wire) ||
	    memcmp(empty_wire, "PS", sizeof(empty_wire)))
		return fail("empty generated framing", ev[i].res);
	{
		unsigned char *expected = malloc(DP_FRAME_MAX);
		unsigned char *received = malloc(DP_FRAME_MAX);
		if (!expected || !received) return fail("boundary buffers", -ENOMEM);
		memset(expected, 'q', DP_FRAME_MAX);
		boundary_v = dp_value_from_buf(dp, expected, DP_FRAME_MAX);
		if (!boundary_v) return fail("boundary value", -ENOMEM);
		frame.prefix = NULL; frame.prefix_len = 0; frame.value = boundary_v;
		frame.off = 0; frame.len = DP_FRAME_MAX;
		frame.suffix = NULL; frame.suffix_len = 0;
		if (dp_send(c, &frame, 24)) return fail("max frame stage", -1);
		for (;;) {
			rc = dp_reap(dp, ev, 8, true);
			if (rc < 0) return fail("max frame wait", rc);
			for (i = 0; i < rc; i++) if (ev[i].tag == 24) goto boundary_sent;
		}
boundary_sent:
		if (ev[i].res != DP_FRAME_MAX || (ev[i].flags & DP_EV_CONSUMED) ||
		    recv(peer, received, DP_FRAME_MAX, MSG_WAITALL) != DP_FRAME_MAX)
			return fail("max frame bytes", ev[i].res);
		for (size_t j = 0; j < DP_FRAME_MAX; j++)
			if (received[j] != 'q') return fail("max frame payload", j);
		free(received);
	}

	user_v = dp_value_from_buf(dp, malloc(DP_FRAME_MAX), DP_FRAME_MAX);
	if (!user_v) return fail("oversize value allocation", -ENOMEM);
	frame.prefix = "!"; frame.prefix_len = 1; frame.value = user_v;
	frame.off = 0; frame.len = DP_FRAME_MAX; frame.suffix = NULL;
	frame.suffix_len = 0;
	if (dp_send(c, &frame, 22) != -EMSGSIZE)
		return fail("oversize generated frame accepted", 0);
	if (dp_value_len(user_v) != DP_FRAME_MAX)
		return fail("failed stage consumed value", 0);
	rc = dp_reap(dp, ev, 8, false);
	if (rc < 0) return fail("rejected-stage reap", rc);
	for (i = 0; i < rc; i++)
		if (ev[i].tag == 22) return fail("rejected stage produced CQE", 0);
	dp_value_put(user_v); /* A rejected stage does not transfer ownership. */

	if (send(peer, "FREE", 4, 0) != 4) return fail("send deferred-free input", -errno);
	if (dp_take(c, 15, 4, 23)) return fail("deferred-free take stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("deferred-free take wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 23) goto free_value_ready;
	}
free_value_ready:
	if (ev[i].res != 4) return fail("deferred-free take result", ev[i].res);
	v = (struct dp_value *)(uintptr_t)ev[i].extra[0];
	for (i = 0; i < 16; i++)
		if (dp_skip(c, 19 + i, 1, 100 + i))
			return fail("fill SQ with skips", i);
	dp_value_put(v); /* SQ full: FREE must wait on the backend's reserved list. */
	if (dp_submit(dp) < 0 || dp_submit(dp) < 0)
		return fail("submit deferred FREE", -1);
	if (send(peer, "abcdefghijklmnop", 16, 0) != 16)
		return fail("send discard bytes", -errno);
	{
		bool done[16] = { false };
		unsigned int n_done = 0;
		while (n_done != 16) {
			rc = dp_reap(dp, ev, 8, true);
			if (rc < 0) return fail("drain deferred FREE/skips", rc);
			for (i = 0; i < rc; i++)
				if (ev[i].tag >= 100 && ev[i].tag < 116 &&
				    !done[ev[i].tag - 100]) {
					done[ev[i].tag - 100] = true;
					n_done++;
					if (ev[i].res != 1) return fail("skip result", ev[i].res);
				}
		}
	}
	{
		struct dp_stat st;
		if (dp_stat(dp, &st)) return fail("post-FREE STAT", -1);
		if (st.objects) return fail("deferred FREE still live", st.objects);
	}
	/*
	 * dp_sendv: two kept values and a prefix and a suffix around three ranges (A
	 * twice) leave as one send; the peer reads the concatenation. Once reusable,
	 * then last: A's two references and B's one go with the vector and the kernel
	 * consumes both objects (needs the IORING_OPAQUE_SEND_VECTOR kernel). The
	 * stream so far is 35 bytes: the two takes read the next eight.
	 */
	{
		struct dp_event vev;
		struct dp_value *va, *vb;
		struct dp_range vr[3];
		struct dp_vframe vf = { .prefix = "<", .prefix_len = 1, .ranges = vr, .n = 3,
			.suffix = ">", .suffix_len = 1 };
		char vwire[10];
		struct dp_stat st;

		if (send(peer, "VECAVECB", 8, 0) != 8) return fail("send vector input", -errno);
		if (dp_take(c, 35, 4, 40)) return fail("vector take A stage", -1);
		rc = wait_tag(dp, 40, &vev);
		if (rc || vev.res != 4) return fail("vector take A", rc ? rc : vev.res);
		va = (struct dp_value *)(uintptr_t)vev.extra[0];
		if (dp_take(c, 39, 4, 41)) return fail("vector take B stage", -1);
		rc = wait_tag(dp, 41, &vev);
		if (rc || vev.res != 4) return fail("vector take B", rc ? rc : vev.res);
		vb = (struct dp_value *)(uintptr_t)vev.extra[0];
		vr[0] = (struct dp_range){ va, 0, 4 };
		vr[1] = (struct dp_range){ vb, 1, 2 };
		vr[2] = (struct dp_range){ va, 2, 2 };
		if (dp_sendv(c, &vf, 42)) return fail("vector stage", -1);
		rc = wait_tag(dp, 42, &vev);
		if (rc || vev.res != (int)sizeof(vwire) || (vev.flags & DP_EV_CONSUMED) ||
		    recv(peer, vwire, sizeof(vwire), MSG_WAITALL) != sizeof(vwire) ||
		    memcmp(vwire, "<VECAECCA>", sizeof(vwire)))
			return fail("vector send", rc ? rc : vev.res);
		dp_value_get(va);		/* A is in two ranges: two references travel */
		vf.last = true;
		if (dp_sendv(c, &vf, 43)) return fail("last vector stage", -1);
		rc = wait_tag(dp, 43, &vev);
		if (rc || vev.res != (int)sizeof(vwire) || !(vev.flags & DP_EV_CONSUMED) ||
		    recv(peer, vwire, sizeof(vwire), MSG_WAITALL) != sizeof(vwire) ||
		    memcmp(vwire, "<VECAECCA>", sizeof(vwire)))
			return fail("last vector send", rc ? rc : vev.res);
		if (dp_stat(dp, &st)) return fail("post-vector STAT", -1);
		if (st.objects) return fail("last vector left objects live", st.objects);
		puts("opaque_smoke: vector send complete"); fflush(stdout);
	}
	shutdown(peer, SHUT_WR);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("EOF wait", rc);
		for (i = 0; i < rc; i++)
			if (ev[i].tag == 11 && (ev[i].flags & DP_EV_EOF)) goto eof;
	}
eof:
	puts("opaque_smoke: EOF observed"); fflush(stdout);
	if (dp_conn_close(c)) return fail("close", -1);
	puts("opaque_smoke: close staged"); fflush(stdout);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("terminal wait", rc);
		for (i = 0; i < rc; i++) if (ev[i].tag == 11 && !(ev[i].flags & DP_EV_MORE))
			goto terminal;
	}
terminal:
	dp_conn_free(c);
	close(peer);
	{
		struct sockaddr_in idle_sa = { .sin_family = AF_INET,
			.sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
		struct dp_conn *idle;
	int idle_lfd = socket(AF_INET, SOCK_STREAM, 0);
	int idle_peer, idle_fd;
	socklen_t sl = sizeof(idle_sa);
	if (idle_lfd < 0 || bind(idle_lfd, (struct sockaddr *)&idle_sa,
				 sizeof(idle_sa)) || listen(idle_lfd, 1) ||
	    getsockname(idle_lfd, (struct sockaddr *)&idle_sa, &sl))
		return fail("idle listener", -errno);
	idle_peer = socket(AF_INET, SOCK_STREAM, 0);
	if (idle_peer < 0 || connect(idle_peer, (struct sockaddr *)&idle_sa,
				     sizeof(idle_sa)))
		return fail("idle connect", -errno);
	idle_fd = accept(idle_lfd, NULL, NULL);
	if (idle_fd < 0) return fail("idle accept", -errno);
	if (dp_conn_open(dp, idle_fd, 31, &idle)) return fail("idle attach", -1);
	if (dp_conn_close(idle)) return fail("idle close stage", -1);
	for (;;) {
		rc = dp_reap(dp, ev, 8, true);
		if (rc < 0) return fail("idle close wait", rc);
		for (i = 0; i < rc; i++)
			if (ev[i].tag == 31 && !(ev[i].flags & DP_EV_MORE))
				goto idle_terminal;
	}
idle_terminal:
	if (ev[i].res) return fail("idle terminal result", ev[i].res);
	dp_conn_free(idle);
	close(idle_peer);
	close(idle_lfd);
	}
	{
		struct dp_stat st;
		if (dp_stat(dp, &st)) return fail("stat", -1);
		printf("opaque_smoke: bytes_held=%llu backing_bytes=%llu copied_bytes=%llu\n",
		       (unsigned long long)st.bytes_held,
		       (unsigned long long)st.backing_bytes,
		       (unsigned long long)st.copied_bytes);
	}
	dp_close(dp);
	return 0;
}
