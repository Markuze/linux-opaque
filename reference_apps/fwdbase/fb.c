/* SPDX-License-Identifier: MIT */
/*
 * fb: plain-socket endpoints and userspace forwarders for the forwarding
 * baseline (README.md). Every wait is a blocking socket call, so a thread
 * sleeps in the kernel until the socket wakes it; nothing busy-polls or spins.
 *
 *   fb sink      --listen IP:PORT [--dev IF] [--buf N] [--object-size N] [--rate B/s] [--verify]
 *   fb source    --connect IP:PORT [--bind IP] [--dev IF] [--buf N] [--object-size N] --secs S [--rate B/s] [--connect-once]
 *   fb zsource   (as source)
 *   fb fsource   (as source)
 *   fb vsource   (as source)
 *   fb relay     --listen IP:PORT [--dev IF] --connect IP:PORT [--bind IP] [--bind-dev IF] [--buf N] [--object-size N]
 *   fb splice    (as relay) [--pipe N]
 *   fb rr-server --listen IP:PORT [--dev IF] [--req N] [--resp N] [--verify]
 *   fb rr-client --connect IP:PORT [--bind IP] [--dev IF] [--req N] [--resp N] --secs S [--warmup S] [--verify]
 *
 * zsource, fsource and vsource are source's send-side competitors: the same
 * buffer, options, pacing and reports, sent without send()'s copy by other
 * kernel interfaces. zsource: send(MSG_ZEROCOPY), which pins the buffer, with
 * the completions read from the error queue and counted (notifs, zc_copied).
 * fsource: sendfile() of a memfd that holds the buffer, written once.
 * vsource: vmsplice() of the buffer into a pipe, splice() on to the socket.
 *
 * Servers send one READY byte after accept and clients read it before
 * sending. Forwarders consume their server's READY byte, start forwarding,
 * then send their own, so no client byte can arrive before forwarding is set
 * up. A reporter thread prints one "tick" line at every whole wall-clock
 * second; the analysis aligns ticks from all hosts by that timestamp.
 *
 * --rate means pacing at the source (SO_MAX_PACING_RATE) and a slow consumer
 * at the sink: it caps the sink's read rate with a token bucket and sleeps
 * between recv() calls, so a forwarder in front of it meets TCP backpressure.
 *
 * --verify on sink checks every received byte against its stream offset,
 * for a stream of any source and through any forwarder: see "Sink verification".
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/errqueue.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "fb_common.h"
#include "rrhist.h"

static struct opts {
	const char *mode, *listen, *connect, *bind, *dev, *bind_dev;
	size_t buf, pipe, obj, tail_bytes;
	double secs, warmup;
	uint64_t rate, objects;
	uint32_t req, resp;
	bool verify, connect_once, objects_given, tail_given;
	bool object_size_given, object_policy_given;
	unsigned int compare_ms;
} o = { .buf = 65536, .pipe = 65536, .warmup = 2, .req = 64, .resp = 64 };
enum { FB_FRAME_BYTES = 65536 };

/* Per direction: bytes and operations (recv, splice or transaction). */
static struct fb_counters ct;

static void usage(void)
{
	fprintf(stderr, "usage: fb sink|recv-frame|recv-own|source|zsource|fsource|vsource|relay|splice|rr-server|rr-client [options]; see fb.c\n");
	fprintf(stderr, "  receiver objects: --object-size N [--object-policy receiver]; --obj is a deprecated size alias\n");
	fprintf(stderr, "  source comparison: --compare-ms 30000 --connect-once --buf N --secs 30, unpaced, requires FB_RUN_NONCE; see RECEIVE-COMPARE.md\n");
	exit(2);
}

static void parse(int argc, char **argv)
{
	if (argc < 2)
		usage();
	o.mode = argv[1];
	for (int i = 2; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		bool inline_value = false;

		if (!strncmp(a, "--object-size=", 14)) { v = a + 14; a = "--object-size"; inline_value = true; }
		else if (!strncmp(a, "--obj=", 6)) { v = a + 6; a = "--obj"; inline_value = true; }
		else if (!strncmp(a, "--object-policy=", 16)) { v = a + 16; a = "--object-policy"; inline_value = true; }

		if (!strcmp(a, "--verify")) {	/* the one option without a value */
			o.verify = true;
			continue;
		}
		if (!strcmp(a, "--connect-once")) {
			o.connect_once = true;
			continue;
		}
		if (!v)
			usage();
		if (!inline_value) i++;
		if (!strcmp(a, "--listen")) o.listen = v;
		else if (!strcmp(a, "--connect")) o.connect = v;
		else if (!strcmp(a, "--bind")) o.bind = v;
		else if (!strcmp(a, "--dev")) o.dev = v;
		else if (!strcmp(a, "--bind-dev")) o.bind_dev = v;
		else if (!strcmp(a, "--buf")) o.buf = strtoull(v, NULL, 0);
		else if (!strcmp(a, "--object-size") || !strcmp(a, "--obj")) {
			char *end;
			unsigned long long n;

			/* Bound the buffer and do not accept zero, signs or trailing junk. */
			if (o.object_size_given || !*v || strspn(v, "0123456789") != strlen(v))
				usage();
			errno = 0;
			n = strtoull(v, &end, 10);
			if (errno || *end || !n || n > (64u << 20))
				usage();
			o.obj = (size_t)n;
			o.object_size_given = true;
		}
		else if (!strcmp(a, "--object-policy")) {
			if (o.object_policy_given || strcmp(v, "receiver")) usage();
			o.object_policy_given = true;
		}
		else if (!strcmp(a, "--objects") || !strcmp(a, "--tail-bytes")) {
			char *end;
			unsigned long long n;

			if (!*v || strspn(v, "0123456789") != strlen(v)) usage();
			errno = 0;
			n = strtoull(v, &end, 10);
			if (errno || *end) usage();
			if (!strcmp(a, "--objects")) {
				if (o.objects_given) usage();
				o.objects = n; o.objects_given = true;
			} else {
				if (o.tail_given || n > SIZE_MAX) usage();
				o.tail_bytes = (size_t)n; o.tail_given = true;
			}
		}
		else if (!strcmp(a, "--pipe")) o.pipe = strtoull(v, NULL, 0);
		else if (!strcmp(a, "--secs")) o.secs = atof(v);
		else if (!strcmp(a, "--compare-ms")) {
			char *end; errno = 0;
			unsigned long n = strtoul(v, &end, 10);
			if (o.compare_ms || errno || end == v || *end || *v == '-' || !n || n > 30000) usage();
			o.compare_ms = (unsigned int)n;
		}
		else if (!strcmp(a, "--warmup")) o.warmup = atof(v);
		else if (!strcmp(a, "--rate")) o.rate = strtoull(v, NULL, 0);
		else if (!strcmp(a, "--req")) o.req = (uint32_t)strtoul(v, NULL, 0);
		else if (!strcmp(a, "--resp")) o.resp = (uint32_t)strtoul(v, NULL, 0);
		else usage();
	}
	if (!o.buf || !o.pipe || !o.req || !o.resp)
		usage();
	if (o.object_policy_given && !o.obj)
		usage();
	if (o.obj && strcmp(o.mode, "sink") && strcmp(o.mode, "recv-frame") && strcmp(o.mode, "recv-own") &&
	    strcmp(o.mode, "source") && strcmp(o.mode, "relay"))
		usage();
	if ((!strcmp(o.mode, "recv-frame") || !strcmp(o.mode, "recv-own")) && (!o.obj || o.obj > FB_FRAME_BYTES))
		usage();
	if ((o.objects_given || o.tail_given) &&
	    (strcmp(o.mode, "source") || !o.obj || !o.objects_given || o.secs > 0 ||
	     o.tail_bytes >= o.obj || o.objects > (UINT64_MAX - o.tail_bytes) / o.obj))
		usage();
}

/* ---- sink and source ---- */

/*
 * Sink pacing: a token bucket kept as a point in time. `due` is when the
 * bytes read so far are paid for at o.rate; a recv() that leaves it ahead of
 * the clock sleeps until then on the absolute monotonic clock, so a late
 * wakeup does not slow the average. The bucket holds 1/PACE_HZ s of credit
 * (refilled while the sink is idle or late, so it catches up after delays),
 * and one recv() takes at most that much.
 */
#define PACE_HZ		100
#define PACE_NS		(1000000000ull / PACE_HZ)

static void sink_pace(uint64_t *due, size_t n)
{
	uint64_t now = fb_mono_ns();
	struct timespec ts;

	if (*due + PACE_NS < now)
		*due = now - PACE_NS;
	*due += n * 1000000000ull / o.rate;
	if (*due <= now)
		return;
	ts.tv_sec = (time_t)(*due / 1000000000ull);
	ts.tv_nsec = (long)(*due % 1000000000ull);
	while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR)
		;
}

/*
 * Sink verification (--verify). Every source fills its buffer with b[i] =
 * (char)i. Other source modes use buffer sizes that are multiples of 256;
 * the fixed-object fb source also preserves the pattern for other BUF sizes.
 * Thus byte k of a valid stream is (uint8_t)k, whatever
 * forwards it. vtab[j] is (uint8_t)j, so the bytes expected at stream offset
 * off are vtab + (off & 255): the table rotated by the offset, at no cost. A
 * received chunk is compared with it by memcmp() in segments of up to VSEG
 * bytes (libc compares in 32 or 64-byte vectors, equal is the common case);
 * only a segment that differs is looked at byte by byte. verify_bad counts
 * the mismatching bytes. verify_first, a level, is the stream offset of the
 * first one, -1 until there is one.
 */
#define VSEG	4096

enum { X_VBAD, X_VFIRST, X_RECV0, X_RECV1, X_TAIL0, X_TAIL1, X_SEND0, X_SEND1, X_OBJECT_SIZE, X_TAILERR0, X_TAILERR1 };
enum { X_SOURCE_SHORT = 11 };

static unsigned char vtab[VSEG + 256] __attribute__((aligned(64)));

static void verify_init(void)
{
	for (size_t j = 0; j < sizeof(vtab); j++)
		vtab[j] = (unsigned char)j;
	fb_xnames[X_VBAD] = "verify_bad";
	fb_xnames[X_VFIRST] = "verify_first";
	fb_xlevel |= 1u << X_VFIRST;
	fb_set(&ct.x[X_VFIRST], (uint64_t)-1);
}

/* Check the n bytes of buf that begin at stream offset off. */
static void verify(const char *buf, size_t n, uint64_t off)
{
	const unsigned char *p = (const unsigned char *)buf;

	while (n) {
		size_t seg = n < VSEG ? n : VSEG, j;
		const unsigned char *want = vtab + (off & 255);

		if (memcmp(p, want, seg)) {
			uint64_t bad = 0;

			if (fb_get(&ct.x[X_VFIRST]) == (uint64_t)-1) {
				for (j = 0; p[j] == want[j]; j++)
					;
				fb_set(&ct.x[X_VFIRST], off + j);
				fprintf(stderr, "fb: verify: byte %llu is 0x%02x, expected 0x%02x\n",
					(unsigned long long)(off + j), (unsigned)p[j], (unsigned)want[j]);
			}
			for (j = 0; j < seg; j++)
				bad += p[j] != want[j];
			fb_add(&ct.x[X_VBAD], bad);
		}
		p += seg;
		off += seg;
		n -= seg;
	}
}

/* Fixed-object mode is opt-in. Each full object is held until all its bytes
 * have arrived; an EOF tail is delivered/verified but never becomes an object.
 * The byte cap is per recv, independent of the object's logical size. */
static int recv_object(int fd, char *buf, size_t cap, int dir, bool sink,
		       uint64_t *off, uint64_t *due, size_t *received)
{
	size_t used = 0;

	while (used < o.obj) {
		size_t len = o.obj - used;
		ssize_t n;

		if (len > cap)
			len = cap;
		fb_add(&ct.x[X_RECV0 + dir], 1);
		n = recv(fd, buf + used, len, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (!n) {
			*received = used;
			return 0;
		}
		if (sink) {
			if (o.verify)
				verify(buf + used, (size_t)n, *off);
			*off += (uint64_t)n;
			fb_add(&ct.bytes[0], (uint64_t)n);
			if (o.rate)
				sink_pace(due, (size_t)n);
		}
		used += (size_t)n;
	}
	*received = used;
	return 1;
}

static void object_counters(bool relay)
{
	fb_xnames[X_RECV0] = "recv_calls0";
	fb_xnames[X_TAIL0] = "tail_bytes0";
	fb_xnames[X_TAILERR0] = "tail_errors0";
	if (relay) {
		fb_xnames[X_RECV1] = "recv_calls1";
		fb_xnames[X_TAIL1] = "tail_bytes1";
		fb_xnames[X_TAILERR1] = "tail_errors1";
		fb_xnames[X_SEND0] = "send_calls0";
		fb_xnames[X_SEND1] = "send_calls1";
	}
	fb_xnames[X_OBJECT_SIZE] = "object_bytes";
	fb_xlevel |= 1u << X_OBJECT_SIZE;
	fb_set(&ct.x[X_OBJECT_SIZE], o.obj);
}

static void object_tail(int dir, size_t bytes)
{
	if (bytes) {
		fb_add(&ct.x[X_TAIL0 + dir], bytes);
		fb_add(&ct.x[X_TAILERR0 + dir], 1);
	}
}

/* Send the entire object or EOF tail, including under short sends. */
static int send_object(int fd, const char *buf, size_t len, int dir)
{
	while (len) {
		ssize_t n;

		fb_add(&ct.x[X_SEND0 + dir], 1);
		n = send(fd, buf, len, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			if (!n) errno = EPIPE;
			return -1;
		}
		buf += n;
		len -= (size_t)n;
	}
	return 0;
}

static size_t sink_recv_cap(void)
{
	size_t len = o.obj ? o.obj : o.buf;

	if (o.rate && o.rate / PACE_HZ < len)
		len = o.rate / PACE_HZ ? o.rate / PACE_HZ : 1;
	return len;
}

static int run_sink(void)
{
	int fd = fb_accept_one(o.listen, o.dev);
	int status = 0;
	struct fb_snap done_snap;
	char *buf = malloc(o.obj ? o.obj : o.buf);
	size_t len = sink_recv_cap();
	uint64_t due = 0, off = 0;
	char extra[160] = "";

	if (o.verify)
		verify_init();
	if (fd < 0 || !buf || fb_write_full(fd, "R", 1)) {
		if (fd >= 0) close(fd);
		free(buf);
		return 1;
	}
	if (o.obj) fb_object_contract("sink", "sink", o.obj, 1, "single-object", "unknown");
	printf("endpoint_effective version=1 mode=sink api=recv buffer_bytes=%zu request_cap=%zu verify=%d",
	       o.obj ? o.obj : o.buf, len, o.verify);
	if (o.obj)
		printf(" object_policy=exact object_bytes=%zu depth=1 retention=object-complete", o.obj);
	putchar('\n');
	fflush(stdout);
	if (getenv("FB_RUN_NONCE")) fb_identity("sink", "start");
	if (o.obj)
		object_counters(false);
	fb_reporter_start("sink", &ct);
	for (;;) {
		if (o.obj) {
			size_t n;
			int rc = recv_object(fd, buf, len, 0, true, &off, &due, &n);

			if (rc < 0) {
				perror("fb: sink recv");
				fb_reporter_stop();
				close(fd);
				free(buf);
				return 1;
			}
			if (!rc) {
				object_tail(0, n);
				status = n ? 1 : 0;
				break;
			}
			fb_add(&ct.ops[0], 1);
			continue;
		}
		ssize_t n = recv(fd, buf, len, 0);

		if (n > 0) {
			if (o.verify) {
				verify(buf, (size_t)n, off);
				off += (uint64_t)n;
			}
			fb_add(&ct.bytes[0], (uint64_t)n);
			fb_add(&ct.ops[0], 1);
			if (o.rate)
				sink_pace(&due, (size_t)n);
		} else if (!n) {
			break;
		} else if (errno != EINTR) {
			perror("fb: sink recv");
			fb_reporter_stop();
			close(fd);
			free(buf);
			return 1;
		}
	}
	fb_reporter_stop();
	if (o.obj)
		snprintf(extra, sizeof(extra), " object_policy=exact depth=1 rx_cap=%zu tail_status=%s", len, status ? "error" : "none");
	done_snap = fb_snap_now(&ct);
	if (close(fd)) {
		int err = errno;
		fprintf(stderr, "fb: sink checked close failed: %s\n", strerror(err));
		if (o.obj) printf("object_failure mode=sink close_checked_rc=%d failure_reason=close\n", -err);
		free(buf);
		return 1;
	}
	free(buf);
	if (getenv("FB_RUN_NONCE")) fb_identity("sink", "end");
	fb_done_snapshot("sink", &done_snap, extra);
	return status;
}

/* Buffered controls frame complete objects as views in one 64 KiB receive
 * buffer. An incomplete suffix is moved down before the next recv. The owned
 * control copies each full view into a single preallocated pool slot. */
struct frame_sink {
	char *buf, *owned;
	size_t used;
};

static void frame_complete(struct frame_sink *f)
{
	size_t consumed = 0;

	while (f->used - consumed >= o.obj) {
		const char *view = f->buf + consumed;

		if (f->owned) {
			memcpy(f->owned, view, o.obj);
			view = f->owned;
		}
		/* The view/owned slot is the consumer's materialized object. Prevent
		 * the compiler from deleting the owned copy in verify-off runs. */
		__asm__ __volatile__("" : : "r"(view) : "memory");
		fb_add(&ct.ops[0], 1);
		consumed += o.obj;
	}
	f->used -= consumed;
	if (consumed && f->used)
		memmove(f->buf, f->buf + consumed, f->used);
}

static int run_framed_sink(bool owned)
{
	struct frame_sink f = { .buf = malloc(FB_FRAME_BYTES) };
	struct fb_snap done_snap;
	uint64_t off = 0, due = 0;
	int fd, status = 0;

	if (owned) f.owned = malloc(o.obj);
	if (!f.buf || (owned && !f.owned)) {
		fprintf(stderr, "fb: buffered receiver allocation failed\n");
		free(f.owned); free(f.buf);
		return 1;
	}
	fd = fb_accept_one(o.listen, o.dev);
	if (fd < 0 || fb_write_full(fd, "R", 1)) {
		if (fd >= 0) close(fd);
		free(f.owned); free(f.buf);
		return 1;
	}
	if (o.verify) verify_init();
	object_counters(false);
	fb_object_contract("sink", o.mode, o.obj, 1, owned ? "frame-owned" : "frame-view", "unknown");
	printf("endpoint_effective version=1 mode=%s api=recv buffer_bytes=%u request_cap=%u"
	       " object_policy=framed object_bytes=%zu depth=1 ownership=%s pool_slots=%d verify=%d\n",
	       o.mode, FB_FRAME_BYTES, FB_FRAME_BYTES, o.obj, owned ? "copy" : "view", owned ? 1 : 0, o.verify);
	fflush(stdout);
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "start");
	fb_reporter_start(o.mode, &ct);
	for (;;) {
		size_t len = FB_FRAME_BYTES - f.used;
		ssize_t n;

		if (o.rate && o.rate / PACE_HZ < len)
			len = o.rate / PACE_HZ ? o.rate / PACE_HZ : 1;
		fb_add(&ct.x[X_RECV0], 1);
		n = recv(fd, f.buf + f.used, len, 0);
		if (n < 0) {
			if (errno == EINTR) continue;
			perror("fb: buffered receiver recv");
			fb_reporter_stop();
			close(fd);
			free(f.owned); free(f.buf);
			return 1;
		}
		if (!n) {
			object_tail(0, f.used);
			status = f.used ? 1 : 0;
			break;
		}
		if (o.verify) verify(f.buf + f.used, (size_t)n, off);
		off += (uint64_t)n;
		fb_add(&ct.bytes[0], (uint64_t)n);
		f.used += (size_t)n;
		frame_complete(&f);
		if (o.rate) sink_pace(&due, (size_t)n);
	}
	fb_reporter_stop();
	done_snap = fb_snap_now(&ct);
	if (close(fd)) {
		int err = errno;
		fprintf(stderr, "fb: %s checked close failed: %s\n", o.mode, strerror(err));
		printf("object_failure mode=%s close_checked_rc=%d failure_reason=close\n", o.mode, -err);
		free(f.owned); free(f.buf);
		return 1;
	}
	free(f.owned); free(f.buf);
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "end");
	fb_done_snapshot(o.mode, &done_snap, status ? " object_policy=framed depth=1 rx_cap=65536 tail_status=error" :
		" object_policy=framed depth=1 rx_cap=65536 tail_status=none");
	return status;
}

/* Unpaced comparison source; accepted bytes include every positive short send.
 * No rounding to buffers, no post-cutoff send admission, no forced-kill success.
 * Its stdout total is paired exactly with the receiver EOF total offline. */
static int run_source_compare(void)
{
	int fd = fb_connect_attempts(o.connect, o.bind, o.dev, 1), error = 0;
	char *buf = malloc(o.buf), token;
	uint64_t start = 0, cutoff = 0, observed = 0, end = 0, accepted = 0, calls = 0;
	size_t off = 0;
	bool eof = false, fin = false;
	if (fd < 0 || !buf) { error = -EIO; goto done; }
	struct timeval timeout = { .tv_sec = 5 };
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) { error = -errno; goto done; }
	for (size_t i = 0; i < o.buf; i++) buf[i] = (char)i;
	if (fb_read_full(fd, &token, 1) || token != 'R' ||
	    fb_read_full(fd, &token, 1) || token != 'G') { error = -EPROTO; goto done; }
	start = fb_mono_ns(); cutoff = start + (uint64_t)o.compare_ms * 1000000;
	while (fb_mono_ns() < cutoff) {
		ssize_t n = send(fd, buf + off, o.buf - off, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n > 0) {
			if ((size_t)n > o.buf - off || accepted > UINT64_MAX - (uint64_t)n) { error = -EOVERFLOW; break; }
			accepted += (uint64_t)n; calls++; off += (size_t)n;
			if (off == o.buf) off = 0;
		} else if (n < 0 && errno == EINTR) continue;
		else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			int rc = fb_rx_poll(fd, POLLOUT, cutoff);
			if (rc && rc != -ETIMEDOUT) { error = rc; break; }
		} else { error = n < 0 ? -errno : -EPIPE; break; }
	}
	observed = fb_mono_ns();
	if (shutdown(fd, SHUT_WR)) { if (!error) error = -errno; }
	else fin = true;
	uint64_t until = observed + 5000000000ULL;
	while (!error) {
		ssize_t n = recv(fd, buf, o.buf, MSG_DONTWAIT);
		if (!n) { eof = true; break; }
		if (n > 0) { error = -EPROTO; break; }
		if (errno == EINTR) continue;
		if (errno != EAGAIN && errno != EWOULDBLOCK) { error = -errno; break; }
		error = fb_rx_poll(fd, POLLIN, until);
	}
done:
	end = fb_mono_ns();
	if (fd >= 0 && close(fd) && !error) error = -errno;
	if (!error && (!start || observed < cutoff || !fin || !eof)) error = -ENODATA;
	printf("source_result id=%s valid=%u error=%d window_ms=%u unit_bytes=%zu start_ns=%llu cutoff_ns=%llu cutoff_observed_ns=%llu end_ns=%llu "
	       "accepted_bytes=%llu send_calls=%llu partial_offset=%zu fin=%u eof=%u paced=0 source_limited=unknown\n",
	       fb_rx_id(), !error, error, o.compare_ms, o.buf, (unsigned long long)start, (unsigned long long)cutoff,
	       (unsigned long long)observed, (unsigned long long)end, (unsigned long long)accepted,
	       (unsigned long long)calls, off, fin, eof);
	free(buf);
	return error ? 1 : 0;
}

static int run_source(void)
{
	if (o.compare_ms) return run_source_compare();
	int fd = fb_connect_attempts(o.connect, o.bind, o.dev, o.connect_once ? 1 : 100);
	int error = 0, close_rc;
	struct fb_snap done_snap;
	size_t pattern_extra = o.obj && (o.buf & 255) ? 255 : 0;
	char *buf, r;
	uint64_t end;
	uint64_t remaining = o.objects_given ? o.objects * o.obj + o.tail_bytes : 0;
	size_t off = 0, object_off = 0, pattern_phase = 0;
	char extra[160] = "";

	if (o.buf > SIZE_MAX - pattern_extra) {
		if (fd >= 0) close(fd);
		return 1;
	}
	buf = calloc(1, o.buf + pattern_extra);
	if (fd < 0 || !buf) {
		if (fd >= 0) close(fd);
		free(buf);
		return 1;
	}
	if (fb_read_full(fd, &r, 1)) {
		fprintf(stderr, "fb: source: no READY byte\n");
		close(fd);
		free(buf);
		return 1;
	}
	if (o.rate) {
		unsigned int rate = o.rate > 0xffffffffu ? 0xffffffffu : (unsigned int)o.rate;

		if (setsockopt(fd, SOL_SOCKET, SO_MAX_PACING_RATE, &rate, sizeof(rate)))
			perror("fb: SO_MAX_PACING_RATE");
	}
	for (size_t i = 0; i < o.buf + pattern_extra; i++)
		buf[i] = (char)i;
	if (o.obj) fb_object_contract("source", "source", o.obj, 1, "inflight-sends",
				      o.objects_given ? "finite-objects-tail" : "finish-current-object");
	printf("endpoint_effective version=1 mode=source api=send buffer_bytes=%zu request_cap=%zu unit_policy=stream-resume",
	       o.buf, o.buf);
	if (o.obj)
		printf(" finish_object_bytes=%zu", o.obj);
	if (o.objects_given)
		printf(" source_policy=finite target_bytes=%llu", (unsigned long long)remaining);
	putchar('\n');
	fflush(stdout);
	fb_xnames[X_SOURCE_SHORT] = "short_sends";
	fb_identity("source", "start");
	fb_reporter_start("source", &ct);
	end = fb_mono_ns() + (uint64_t)(o.secs * 1e9);
	for (;;) {
		bool expired = fb_mono_ns() >= end;
		size_t len = o.buf - off;
		ssize_t n;

		if (o.objects_given) {
			if (!remaining) break;
			if (len > remaining) len = (size_t)remaining;
		} else if (expired && (!o.obj || !object_off)) break;
		/* Once time expires, finish only the current receiver object.
		 * Before then BUF remains the independently selected write size. */
		if (!o.objects_given && expired && len > o.obj - object_off)
			len = o.obj - object_off;
		n = send(fd, buf + pattern_phase + off, len, MSG_NOSIGNAL);

		if (n > 0) {
			/* A short send did not consume the rest of this pattern. */
			if ((size_t)n < len)
				fb_add(&ct.x[X_SOURCE_SHORT], 1);
			off += (size_t)n;
			if (off == o.buf) {
				off = 0;
				/* A shifted view of the prefilled pattern keeps the next
				 * buffer contiguous without copying it per send. */
				if (pattern_extra)
					pattern_phase = (pattern_phase + (o.buf & 255)) & 255;
			}
			if (o.obj)
				object_off = (object_off + (size_t)n) % o.obj;
			if (o.objects_given)
				remaining -= (size_t)n;
			fb_add(&ct.bytes[0], (uint64_t)n);
			fb_add(&ct.ops[0], 1);
		} else if ((!n && o.obj) || (n < 0 && errno != EINTR)) {
			if (!n) errno = EPIPE;
			perror("fb: source send");
			fb_reporter_stop();
			close(fd);
			free(buf);
			return 1;
		}
	}
	/* Everything sent is delivered once the far end closes after our FIN. */
	if (shutdown(fd, SHUT_WR)) error = -errno;
	while (!error) {
		ssize_t n = recv(fd, buf, o.buf, 0);
		if (!n) break;
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) { error = -errno; break; }
	}
	fb_reporter_stop();
	if (o.objects_given)
		snprintf(extra, sizeof(extra), " source_policy=finite object_bytes=%zu objects_requested=%llu finite_tail_bytes=%zu",
			 o.obj, (unsigned long long)o.objects, o.tail_bytes);
	done_snap = fb_snap_now(&ct);
	close_rc = close(fd) ? -errno : 0;
	free(buf);
	if (error || close_rc) {
		fprintf(stderr, "fb: source close/EOF failed (%d); refusing the run\n", error ? error : close_rc);
		if (o.obj)
			printf("object_failure mode=source close_checked_rc=%d failure_reason=%s\n",
			       close_rc, close_rc ? "close" : "shutdown_or_eof");
		return 1;
	}
	fb_identity("source", "end");
	fb_done_snapshot("source", &done_snap, extra);
	return 0;
}

/* ---- competitor sources: the same buffer, sent without send()'s copy ---- */

/* Connect, wait for READY, apply pacing: the start of run_source. */
static int source_open(const char *mode)
{
	int fd = fb_connect(o.connect, o.bind, o.dev);
	char r;

	if (fd < 0)
		return -1;
	if (fb_read_full(fd, &r, 1)) {
		fprintf(stderr, "fb: %s: no READY byte\n", mode);
		return -1;
	}
	if (o.rate) {
		unsigned int rate = o.rate > 0xffffffffu ? 0xffffffffu : (unsigned int)o.rate;

		if (setsockopt(fd, SOL_SOCKET, SO_MAX_PACING_RATE, &rate, sizeof(rate)))
			perror("fb: SO_MAX_PACING_RATE");
	}
	return fd;
}

/* The end of run_source: everything sent is delivered once the far end closes after our FIN. */
static void source_close(int fd, const char *mode)
{
	char b[4096];

	shutdown(fd, SHUT_WR);
	while (recv(fd, b, sizeof(b), 0) > 0)
		;
	fb_reporter_stop();
	fb_done(mode, &ct, "");
}

static size_t page_up(size_t n)
{
	size_t pg = (size_t)sysconf(_SC_PAGESIZE);

	return (n + pg - 1) / pg * pg;
}

/* The pattern run_source sends, in a page-aligned buffer: the fewest pages to pin. */
static char *pattern_buf(size_t len)
{
	char *b = aligned_alloc((size_t)sysconf(_SC_PAGESIZE), page_up(len));

	for (size_t i = 0; b && i < len; i++)
		b[i] = (char)i;
	return b;
}

/*
 * zsource: send(MSG_ZEROCOPY) pins the buffer's pages instead of copying them,
 * and every send call that took data gets the next id of the socket. The
 * kernel reports finished calls on the error queue as ranges of ids, ee_info
 * to ee_data inclusive (u32, wrapping), and sets SO_EE_CODE_ZEROCOPY_COPIED in
 * ee_code if it copied the data after all (always on loopback, and when a
 * packet tap sees the packet). It merges consecutive reports into one range
 * that keeps the code of the first. notifs counts the calls reported, zc_copied
 * those reported as copied; the pages are free once every call is reported.
 * The buffer is sent again without waiting for that: its data never changes.
 *
 * Reports are read without blocking after every ZC_REAP_EVERY sends (32, the
 * default of the kernel's msg_zerocopy selftest). send() fails with ENOBUFS
 * when the reports not yet read use up optmem_max, or the pages pinned for
 * unfinished sends use up RLIMIT_MEMLOCK; the source then sleeps until a
 * report is queued and tries again. If that goes on for ZC_WAIT_NS without a
 * send getting through, or the run ends that way with nothing sent, it fails:
 * no report is coming, a limit is too small for --buf. ZC_WAIT_NS is also how
 * long the wait for the last reports lasts at the end.
 */
#define ZC_REAP_EVERY	32
#define ZC_WAIT_NS	(5ull * 1000000000ull)

enum { X_NOTIFS, X_COPIED };

/* Read every notification now queued, without blocking; -1 on an error or a message that is no send report. */
static int zc_reap(int fd)
{
	for (;;) {
		_Alignas(struct cmsghdr) char ctl[128];
		struct msghdr msg = { .msg_control = ctl, .msg_controllen = sizeof(ctl) };
		struct sock_extended_err *e;
		struct cmsghdr *cm;
		uint32_t n;

		if (recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN)
				return 0;
			perror("fb: zsource recvmsg");
			return -1;
		}
		cm = CMSG_FIRSTHDR(&msg);
		e = cm ? (struct sock_extended_err *)CMSG_DATA(cm) : NULL;
		if (!e || (msg.msg_flags & MSG_CTRUNC) ||
		    !((cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_RECVERR) ||
		      (cm->cmsg_level == SOL_IPV6 && cm->cmsg_type == IPV6_RECVERR)) ||
		    e->ee_origin != SO_EE_ORIGIN_ZEROCOPY || e->ee_errno) {
			fprintf(stderr, "fb: zsource: unexpected message on the error queue\n");
			return -1;
		}
		n = e->ee_data - e->ee_info + 1;
		fb_add(&ct.x[X_NOTIFS], n);
		if (e->ee_code & SO_EE_CODE_ZEROCOPY_COPIED)
			fb_add(&ct.x[X_COPIED], n);
	}
}

/* Sleep until a notification is queued (poll() reports POLLERR unasked) or ms pass. */
static void zc_wait(int fd, int ms)
{
	struct pollfd p = { .fd = fd };

	if (poll(&p, 1, ms) < 0 && errno != EINTR)
		perror("fb: zsource poll");
}

static int run_zsource(void)
{
	int fd = source_open("zsource"), one = 1;
	char *buf = pattern_buf(o.buf);
	uint64_t end, stall = 0;
	unsigned int sends = 0;

	if (fd < 0 || !buf)
		return 1;
	if (setsockopt(fd, SOL_SOCKET, SO_ZEROCOPY, &one, sizeof(one))) {
		perror("fb: SO_ZEROCOPY");
		return 1;
	}
	fb_xnames[X_NOTIFS] = "notifs";
	fb_xnames[X_COPIED] = "zc_copied";
	printf("endpoint_effective version=1 mode=zsource api=send-zerocopy buffer_bytes=%zu request_cap=%zu unit_policy=short-send\n",
	       o.buf, o.buf);
	fflush(stdout);
	fb_identity("zsource", "start");
	fb_reporter_start("zsource", &ct);
	end = fb_mono_ns() + (uint64_t)(o.secs * 1e9);
	while (fb_mono_ns() < end) {
		ssize_t n = send(fd, buf, o.buf, MSG_NOSIGNAL | MSG_ZEROCOPY);

		if (n > 0) {
			fb_add(&ct.bytes[0], (uint64_t)n);
			fb_add(&ct.ops[0], 1);
			stall = 0;
			if (++sends >= ZC_REAP_EVERY) {
				sends = 0;
				if (zc_reap(fd))
					return 1;
			}
		} else if (n < 0 && errno == ENOBUFS) {
			/* Unread reports or unfinished sends hold it all: wait for a report. */
			if (!stall)
				stall = fb_mono_ns();
			if (fb_mono_ns() - stall > ZC_WAIT_NS)
				break;
			zc_wait(fd, 1000);
			sends = 0;
			if (zc_reap(fd))
				return 1;
		} else if (n < 0 && errno != EINTR) {
			perror("fb: zsource send");
			return 1;
		}
	}
	fb_identity("zsource", "end");
	if (stall && (!fb_get(&ct.ops[0]) || fb_mono_ns() - stall > ZC_WAIT_NS)) {
		fprintf(stderr, "fb: zsource send: ENOBUFS, %llu of %llu sends unreported "
			"(net.core.optmem_max or RLIMIT_MEMLOCK too small for --buf?)\n",
			(unsigned long long)(fb_get(&ct.ops[0]) - fb_get(&ct.x[X_NOTIFS])),
			(unsigned long long)fb_get(&ct.ops[0]));
		return 1;
	}
	/* The pages are free once every send is reported: wait for the last reports. */
	end = fb_mono_ns() + ZC_WAIT_NS;
	for (;;) {
		uint64_t now = fb_mono_ns();

		if (zc_reap(fd))
			return 1;
		if (fb_get(&ct.x[X_NOTIFS]) >= fb_get(&ct.ops[0]) || now >= end)
			break;
		zc_wait(fd, (int)((end - now) / 1000000) + 1);
	}
	if (fb_get(&ct.x[X_NOTIFS]) < fb_get(&ct.ops[0]))
		fprintf(stderr, "fb: zsource: %llu sends still unreported after 5 s\n",
			(unsigned long long)(fb_get(&ct.ops[0]) - fb_get(&ct.x[X_NOTIFS])));
	source_close(fd, "zsource");
	return 0;
}

/*
 * fsource: one write() copies the pattern into the page cache (a memfd, the
 * only copy there is); every send after that is sendfile() of the same pages,
 * which go to the socket by reference. sendfile() may take less than asked,
 * so it is called again from the file offset it left until the buffer is out.
 */
static int run_fsource(void)
{
	int fd = source_open("fsource"), mfd;
	char *buf = pattern_buf(o.buf);
	uint64_t end;

	if (fd < 0 || !buf)
		return 1;
	mfd = memfd_create("fb-fsource", MFD_CLOEXEC);
	if (mfd < 0 || ftruncate(mfd, (off_t)o.buf)) {
		perror("fb: fsource memfd");
		return 1;
	}
	for (size_t at = 0; at < o.buf;) {
		ssize_t n = write(mfd, buf + at, o.buf - at);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			perror("fb: fsource write");
			return 1;
		}
		at += (size_t)n;
	}
	free(buf);
	printf("endpoint_effective version=1 mode=fsource api=sendfile buffer_bytes=%zu request_cap=%zu unit_policy=full-send\n",
	       o.buf, o.buf);
	fflush(stdout);
	fb_identity("fsource", "start");
	fb_reporter_start("fsource", &ct);
	end = fb_mono_ns() + (uint64_t)(o.secs * 1e9);
	while (fb_mono_ns() < end) {
		off_t off = 0;

		while ((size_t)off < o.buf) {
			ssize_t n = sendfile(fd, mfd, &off, o.buf - (size_t)off);

			if (n > 0) {
				fb_add(&ct.bytes[0], (uint64_t)n);
			} else if (n < 0 && errno != EINTR) {
				perror("fb: fsource sendfile");
				return 1;
			} else if (!n) {
				fprintf(stderr, "fb: fsource: sendfile found the memfd short\n");
				return 1;
			}
		}
		fb_add(&ct.ops[0], 1);
	}
	fb_identity("fsource", "end");
	source_close(fd, "fsource");
	return 0;
}

/*
 * vsource: vmsplice() puts references to the buffer's pages into a pipe and
 * splice() moves them on into the socket, so nothing is copied. The pages
 * stay in the send queue until acknowledged and nothing reports when that is,
 * so a real application cannot tell when it may write to the buffer again.
 * Here the data never changes, which is the only reason that reusing the
 * buffer at once is safe. The pipe holds the whole buffer, so each round
 * starts with it empty and ends with it empty.
 */
static int run_vsource(void)
{
	int fd = source_open("vsource"), p[2];
	char *buf = pattern_buf(o.buf);
	size_t psz = page_up(o.buf);
	uint64_t end;

	if (fd < 0 || !buf)
		return 1;
	if (pipe2(p, 0) || fcntl(p[1], F_SETPIPE_SZ, (int)psz) < 0) {
		fprintf(stderr, "fb: vsource: no pipe of %zu bytes (--buf rounded up to pages): %s "
			"(fs.pipe-max-size?)\n", psz, strerror(errno));
		return 1;
	}
	fb_reporter_start("vsource", &ct);
	end = fb_mono_ns() + (uint64_t)(o.secs * 1e9);
	while (fb_mono_ns() < end) {
		char *at = buf;
		size_t left = o.buf;

		while (left) {
			struct iovec iov = { .iov_base = at, .iov_len = left };
			ssize_t n = vmsplice(p[1], &iov, 1, 0);

			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0) {
				perror("fb: vsource vmsplice");
				return 1;
			}
			at += n;
			left -= (size_t)n;
			while (n > 0) {
				ssize_t m = splice(p[0], NULL, fd, NULL, (size_t)n, SPLICE_F_MOVE);

				if (m < 0 && errno == EINTR)
					continue;
				if (m <= 0) {
					perror("fb: vsource splice");
					return 1;
				}
				fb_add(&ct.bytes[0], (uint64_t)m);
				n -= m;
			}
		}
		fb_add(&ct.ops[0], 1);
	}
	source_close(fd, "vsource");
	return 0;
}

/* ---- userspace forwarders: one blocking thread per direction ---- */

struct half {
	int in, out, dir;
	bool tail_error;
};

static void *copy_half(void *arg)
{
	struct half *h = arg;
	char *buf = malloc(o.obj ? o.obj : o.buf);

	if (!buf)
		exit(1);
	for (;;) {
		if (o.obj) {
			uint64_t off = 0, due = 0;
			size_t n;
			int rc = recv_object(h->in, buf, o.obj, h->dir, false, &off, &due, &n);

			if (rc < 0) {
				perror("fb: relay recv");
				exit(1);
			}
			if (send_object(h->out, buf, n, h->dir)) {
				perror("fb: relay send");
				exit(1);
			}
			fb_add(&ct.bytes[h->dir], n);
			if (!rc) {
				object_tail(h->dir, n);
				h->tail_error = n != 0;
				break;
			}
			fb_add(&ct.ops[h->dir], 1);
			continue;
		}
		ssize_t n = recv(h->in, buf, o.buf, 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		if (fb_write_full(h->out, buf, (size_t)n)) {
			perror("fb: relay send");
			exit(1);
		}
		fb_add(&ct.bytes[h->dir], (uint64_t)n);
		fb_add(&ct.ops[h->dir], 1);
	}
	shutdown(h->out, SHUT_WR);
	free(buf);
	return NULL;
}

/* Socket to pipe to socket: page references move, payload is not copied. */
static void *splice_half(void *arg)
{
	struct half *h = arg;
	int p[2];

	if (pipe2(p, 0) || fcntl(p[1], F_SETPIPE_SZ, (int)o.pipe) < 0) {
		perror("fb: pipe");
		exit(1);
	}
	for (;;) {
		ssize_t n = splice(h->in, NULL, p[1], NULL, o.pipe, SPLICE_F_MOVE);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		fb_add(&ct.bytes[h->dir], (uint64_t)n);
		fb_add(&ct.ops[h->dir], 1);
		while (n > 0) {
			ssize_t m = splice(p[0], NULL, h->out, NULL, (size_t)n, SPLICE_F_MOVE);

			if (m < 0 && errno == EINTR)
				continue;
			if (m <= 0) {
				perror("fb: splice out");
				exit(1);
			}
			n -= m;
		}
	}
	shutdown(h->out, SHUT_WR);
	return NULL;
}

static int run_forwarder(bool use_splice)
{
	const char *mode = use_splice ? "splice" : "relay";
	int front = fb_accept_one(o.listen, o.dev), back, close_rc = 0;
	struct half h[2];
	struct fb_snap done_snap;
	pthread_t t[2];
	char r;
	char extra[160] = "";

	if (front < 0)
		return 1;
	back = fb_connect(o.connect, o.bind, o.bind_dev);
	if (back < 0 || fb_read_full(back, &r, 1)) {
		fprintf(stderr, "fb: %s: no READY byte from the server\n", mode);
		return 1;
	}
	h[0] = (struct half){ .in = front, .out = back, .dir = 0 };
	h[1] = (struct half){ .in = back, .out = front, .dir = 1 };
	if (o.obj) {
		object_counters(true);
		fb_object_contract("middle", mode, o.obj, 1, "single-object-per-direction", "unknown");
	}
	fb_reporter_start(mode, &ct);
	for (int i = 0; i < 2; i++)
		pthread_create(&t[i], NULL, use_splice ? splice_half : copy_half, &h[i]);
	if (fb_write_full(front, "R", 1))
		return 1;
	for (int i = 0; i < 2; i++)
		pthread_join(t[i], NULL);
	fb_reporter_stop();
	if (o.obj)
		snprintf(extra, sizeof(extra), " object_policy=exact depth=1 rx_cap=%zu tail_status=%s", o.obj,
			 h[0].tail_error || h[1].tail_error ? "error" : "none");
	done_snap = fb_snap_now(&ct);
	if (close(front)) close_rc = -errno;
	if (close(back) && !close_rc) close_rc = -errno;
	if (close_rc) {
		fprintf(stderr, "fb: %s checked close failed: %s\n", mode, strerror(-close_rc));
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=close\n", mode, close_rc);
		return 1;
	}
	fb_done_snapshot(mode, &done_snap, extra);
	return o.obj && (h[0].tail_error || h[1].tail_error) ? 1 : 0;
}

/* ---- request/response ---- */

/* Return 0 for a full message, 1 for EOF between messages, -1 otherwise. */
static int rr_read_request(int fd, void *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = recv(fd, (char *)buf + off, len - off, 0);

		if (n > 0) off += (size_t)n;
		else if (!n) return off ? -1 : 1;
		else if (errno != EINTR) return -1;
	}
	return 0;
}

static int run_rr_server(void)
{
	int fd = fb_accept_one(o.listen, o.dev);
	char *req = malloc(o.req), *resp = calloc(1, o.resp);
	int read_result;

	if (fd < 0 || !req || !resp)
		return 1;
	if (o.verify) {
		verify_init();
		for (size_t i = 0; i < o.resp; i++) resp[i] = (char)(i + 149);
	}
	if (fb_write_full(fd, "R", 1)) return 1;
	fb_reporter_start("rr-server", &ct);
	while (!(read_result = rr_read_request(fd, req, o.req))) {
		if (o.verify) {
			verify(req, o.req, 37);
			if (fb_get(&ct.x[X_VBAD])) {
				fb_reporter_stop();
				fb_done("rr-server", &ct, "");
				return 1;
			}
		}
		if (fb_write_full(fd, resp, o.resp)) {
			perror("fb: rr-server send");
			return 1;
		}
		fb_add(&ct.ops[0], 1);
	}
	fb_reporter_stop();
	fb_done("rr-server", &ct, "");
	if (read_result < 0) fprintf(stderr, "fb: rr-server: incomplete request or read error\n");
	return read_result < 0;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return x < y ? -1 : x > y;
}

static int run_rr_client(void)
{
	int fd = fb_connect(o.connect, o.bind, o.dev);
	char *req = calloc(1, o.req), *resp = malloc(o.resp), r, extra[160];
	size_t n = 0, cap = 1u << 20;
	uint64_t *lat = malloc(cap * sizeof(*lat)), start, measure, end, sum = 0;
	struct rrhist hist = {0};
	struct timespec rt;
	uint64_t begin_rt, end_rt;
	struct rrh_clock clock;

	if (fd < 0 || !req || !resp || !lat || rrh_init(&hist))
		return 1;
	if (o.verify) {
		verify_init();
		for (size_t i = 0; i < o.req; i++) req[i] = (char)(i + 37);
	}
	if (fb_read_full(fd, &r, 1)) {
		fprintf(stderr, "fb: rr-client: no READY byte\n");
		return 1;
	}
	fb_reporter_start("rr-client", &ct);
	clock_gettime(CLOCK_REALTIME, &rt);
	begin_rt = (uint64_t)rt.tv_sec * 1000000000ull + rt.tv_nsec;
	start = fb_mono_ns();
	clock = (struct rrh_clock){ .real = begin_rt, .mono = start };
	measure = start + (uint64_t)(o.warmup * 1e9);
	end = measure + (uint64_t)(o.secs * 1e9);
	for (;;) {
		uint64_t t0 = fb_mono_ns(), t1;

		if (t0 >= end)
			break;
		if (fb_write_full(fd, req, o.req) || fb_read_full(fd, resp, o.resp)) {
			fprintf(stderr, "fb: rr-client: transaction failed\n");
			return 1;
		}
		t1 = fb_mono_ns();
		clock_gettime(CLOCK_REALTIME, &rt);
		uint64_t now_rt = (uint64_t)rt.tv_sec * 1000000000ull + rt.tv_nsec;
		rrh_observe(&hist, &clock, now_rt, t1);
		rrh_add(&hist, now_rt, t1 - t0);
		if (o.verify) {
			verify(resp, o.resp, 149);
			if (fb_get(&ct.x[X_VBAD])) {
				fb_reporter_stop();
				fb_done("rr-client", &ct, "");
				return 1;
			}
		}
		fb_add(&ct.ops[0], 1);
		if (t0 < measure)
			continue;
		if (n == cap) {
			cap *= 2;
			lat = realloc(lat, cap * sizeof(*lat));
			if (!lat)
				return 1;
		}
		lat[n++] = t1 - t0;
		sum += t1 - t0;
	}
	clock_gettime(CLOCK_REALTIME, &rt);
	end_rt = (uint64_t)rt.tv_sec * 1000000000ull + rt.tv_nsec;
	rrh_observe(&hist, &clock, end_rt, fb_mono_ns());
	shutdown(fd, SHUT_WR);
	while (recv(fd, resp, o.resp, 0) > 0)
		;
	fb_reporter_stop();
	if (!n) {
		fprintf(stderr, "fb: rr-client: no measured transactions\n");
		return 1;
	}
	qsort(lat, n, sizeof(*lat), cmp_u64);
#define PCT(p) (lat[(size_t)((double)(n - 1) * (p))] / 1000.0)
	snprintf(extra, sizeof(extra),
		 " samples=%zu tps=%.1f mean_us=%.2f p50_us=%.2f p90_us=%.2f p99_us=%.2f p999_us=%.2f max_us=%.2f",
		 n, n / o.secs, sum / 1000.0 / n, PCT(0.50), PCT(0.90), PCT(0.99),
		 PCT(0.999), lat[n - 1] / 1000.0);
#undef PCT
	rrh_emit(&hist, begin_rt, end_rt);
	fb_done("rr-client", &ct, extra);
	free(hist.entries);
	free(lat);
	return 0;
}

int main(int argc, char **argv)
{
	parse(argc, argv);
	if (o.compare_ms) {
		if (strcmp(o.mode, "source") || o.rate || !o.connect_once || !strcmp(fb_rx_id(), "unknown") ||
		    o.obj || o.objects_given || o.tail_given || o.verify ||
		    (o.secs && o.secs != o.compare_ms / 1000.0) ||
		    (o.buf != 1024 && o.buf != 4096 && o.buf != 16384 && o.buf != 65536)) {
			fprintf(stderr, "fb: --compare-ms requires unpaced source, --connect-once, matching --secs, matrix N and FB_RUN_NONCE\n");
			return 2;
		}
		o.secs = o.compare_ms / 1000.0;
	}
	if (o.verify && strcmp(o.mode, "sink") && strcmp(o.mode, "recv-frame") && strcmp(o.mode, "recv-own") &&
	    strcmp(o.mode, "rr-client") && strcmp(o.mode, "rr-server")) {
		fprintf(stderr, "fb: --verify applies to sink, buffered receive controls and RR endpoints only\n");
		return 2;
	}
	if (o.connect_once && strcmp(o.mode, "source")) {
		fprintf(stderr, "fb: --connect-once applies to source only\n");
		return 2;
	}
	signal(SIGPIPE, SIG_IGN);
	if (!strcmp(o.mode, "sink") && o.listen)
		return run_sink();
	if ((!strcmp(o.mode, "recv-frame") || !strcmp(o.mode, "recv-own")) && o.listen)
		return run_framed_sink(!strcmp(o.mode, "recv-own"));
	if (!strcmp(o.mode, "source") && o.connect && (o.secs > 0 || o.objects_given))
		return run_source();
	if (!strcmp(o.mode, "zsource") && o.connect && o.secs > 0)
		return run_zsource();
	if (!strcmp(o.mode, "fsource") && o.connect && o.secs > 0)
		return run_fsource();
	if (!strcmp(o.mode, "vsource") && o.connect && o.secs > 0)
		return run_vsource();
	if (!strcmp(o.mode, "relay") && o.listen && o.connect)
		return run_forwarder(false);
	if (!strcmp(o.mode, "splice") && o.listen && o.connect)
		return run_forwarder(true);
	if (!strcmp(o.mode, "rr-server") && o.listen)
		return run_rr_server();
	if (!strcmp(o.mode, "rr-client") && o.connect && o.secs > 0)
		return run_rr_client();
	usage();
	return 2;
}
