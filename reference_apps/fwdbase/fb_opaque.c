/* SPDX-License-Identifier: MIT */
/*
 * fb_opaque: the OPAQUE forwarder of the forwarding baseline (README.md).
 * One thread, one libdp ring, two connections, and a byte-transparent
 * pipeline per direction:
 *
 *   AVAILABLE(off, cap) -> TAKE(off, n) [-> COMPACT] -> SEND(last)
 *
 * AVAILABLE reports how many bytes have arrived without copying them, and
 * the chunk is whatever arrived: chunks grow under load and stay small when
 * traffic is light. The next AVAILABLE is staged together with the TAKE.
 * Bytes taken but not yet sent are bounded by --window; past it a direction
 * stops querying and TCP flow control slows its sender.
 *
 * Waiting is dp_reap_interruptible(wait), i.e. io_uring_enter(min_complete=1,
 * GETEVENTS) on a DEFER_TASKRUN ring. The thread sleeps in the kernel until
 * a completion is posted and returns at once while completions are pending:
 * interrupt-like when idle, polling-like under load, never spinning.
 *
 *   fb_opaque --listen IP:PORT [--dev IF] --connect IP:PORT [--bind IP]
 *             [--bind-dev IF] [--compact] [--cap N] [--window N] [--mem N]
 *             [--maio IF [--area N]]
 *
 * --maio IF (mopaque in run.sh): the store is bound to a MAIO instance, the kernel-allocated receive area of io_uring
 * zero-copy receive (Documentation/networking/iou-zcrx.rst, "MAIO mode"), registered on IF, the front NIC (--dev):
 * the same pipeline, the same object interface, the same sends, but every byte the store captures is in the area,
 * which this process maps, so it could read and edit the payload in place. libdp registers the instance in dp_open()
 * (before the listener: it restarts the NIC's receive queues, and a failure shows before the relay is reachable)
 * and posts no RECV_ZC. --area N is the area's bytes (256 MiB by default: the pages the front queues hold, the
 * window, and the pages of bytes in flight to the back NIC, which wait in limbo until TCP has them acked). Needs
 * CAP_NET_ADMIN (run.sh: systemd-run -p AmbientCapabilities=CAP_NET_ADMIN) and memlock for the area and the
 * budget. --compact is refused: a mapped object is never compacted. The bytes that arrive on the back NIC (the
 * answers of a request/response run) are not in the instance's pools and are copied into the area: copied= in the
 * done line counts exactly that. Before the done line one "zcrx" line (fb_zcrx.h) carries the counters of the
 * instance and of the store, and the done line gains mapped=, the values taken with DP_EV_MAPPED.
 */
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dp.h"
#include "fb_common.h"
#include "fb_zcrx.h"
#include "fb_maio_multi.h"

static struct fm_options fm_opts = { .workers = 1 };
static int fm_import_fd;

#define RING	256		/* chunks in flight per direction */

enum kind { K_CONN = 1, K_READY, K_AVAIL, K_TAKE, K_COMPACT, K_SEND, K_TAIL_AVAIL, K_TAIL_TAKE, K_TAIL_SEND };
#define TAG(k, d, aux)	((uint64_t)(k) << 56 | (uint64_t)(d) << 48 | ((uint64_t)(aux) & 0xffffffffffffull))
#define TAG_KIND(t)	((int)((t) >> 56))
#define TAG_DIR(t)	((int)(((t) >> 48) & 0xff))
#define TAG_AUX(t)	((t) & 0xffffffffffffull)

enum est { E_FREE, E_NEED_TAKE, E_TAKING, E_NEED_COMPACT, E_COMPACTING, E_READY };

struct ent {
	enum est st;
	uint32_t len;
	uint64_t off;
	struct dp_value *v;
};

struct dir {
	int id;
	struct dp_conn *in, *out;
	uint64_t off;			/* next stream offset to query */
	struct ent e[RING];
	uint32_t head, tail;		/* head: next to send; tail: next free */
	uint64_t held;			/* taken, send not yet completed */
	uint32_t sending, need;		/* sends in flight; entries in E_NEED_* */
	bool avail_pending, eof, shut;
	uint64_t tail_off, tail_len;
	struct dp_value *tail_value;
	bool tail_pending, tail_checked, tail_take_pending, tail_taken, tail_sent;
};

static struct {
	const char *listen, *dev, *connect, *bind, *bind_dev, *maio;
	bool compact;
	uint32_t cap, obj;
	uint64_t window, mem, area;
} o = { .cap = 1u << 20, .window = 4u << 20, .mem = 64u << 20, .area = 256u << 20 };

enum { X_ENTERS, X_SQES, X_CQES, X_AVAILS, X_TAKES, X_COMPACTS, X_PRESSURE };
enum { X_TAIL0 = 7, X_TAIL1, X_TAILERR0, X_TAILERR1, X_OBJ_SIZE };
static struct fb_counters ct;
static struct dir d[2];
static struct dp *dp;
static volatile sig_atomic_t stop;
static bool conn_ready[2], conn_terminal[2];
static uint64_t taken_bytes, takes, mapped, forward_only;	/* successful TAKE flags, including tail TAKEs */

static const char *mode_name(void)
{
	return o.maio ? "mopaque" : o.compact ? "opaque-c" : "opaque";
}

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static void die(const char *what, int err)
{
	fprintf(stderr, "fb_opaque: %s: %s (%d)\n", what, strerror(err < 0 ? -err : err), err);
	exit(1);
}

static void usage(void)
{
	fprintf(stderr, "usage: fb_opaque --listen IP:PORT [--dev IF] --connect IP:PORT [--bind IP] "
		"[--bind-dev IF] [--compact] [--cap N] [--object-size N] [--object-policy receiver] [--window N] [--mem N] [--maio IF [--area N]]\n");
	exit(2);
}

/* Stage whatever this direction can do now; idempotent, retries -EBUSY. */
static void pump(struct dir *x)
{
	int rc;

	for (uint32_t i = x->head; x->need && i != x->tail; i++) {
		struct ent *e = &x->e[i % RING];

		if (e->st == E_NEED_TAKE) {
			rc = dp_take(x->in, e->off, e->len, TAG(K_TAKE, x->id, i % RING));
			if (rc == -EBUSY)
				return;
			if (rc)
				die("take", rc);
			e->st = E_TAKING;
			x->need--;
			fb_add(&ct.x[X_TAKES], 1);
		} else if (e->st == E_NEED_COMPACT) {
			rc = dp_compact(e->v, TAG(K_COMPACT, x->id, i % RING));
			if (rc == -EBUSY)
				return;
			if (rc)
				die("compact", rc);
			e->st = E_COMPACTING;
			x->need--;
			fb_add(&ct.x[X_COMPACTS], 1);
		}
	}
	while (x->head != x->tail && x->e[x->head % RING].st == E_READY) {
		struct ent *e = &x->e[x->head % RING];
		struct dp_frame f = { .value = e->v, .len = e->len, .last = true };

		rc = dp_send(x->out, &f, TAG(K_SEND, x->id, e->len));
		if (rc == -EBUSY)
			break;
		if (rc)
			die("send", rc);
		e->st = E_FREE;
		e->v = NULL;
		x->head++;
		x->sending++;
	}
	if (o.obj) {
		/* One exact range per direction, held until its LAST send completes.
		 * Its length is known before posting; AVAILABLE is not on the
		 * successful-object path. */
		if (!x->eof && x->head == x->tail && !x->sending) {
			struct ent *e = &x->e[x->tail % RING];

			if (e->st != E_FREE || x->off > UINT64_MAX - o.obj)
				die("fixed object range", -EOVERFLOW);
			rc = dp_take(x->in, x->off, o.obj, TAG(K_TAKE, x->id, x->tail % RING));
			if (rc && rc != -EBUSY)
				die("take", rc);
			if (!rc) {
				*e = (struct ent){ .st = E_TAKING, .len = o.obj, .off = x->off };
				x->tail++;
				x->off += o.obj;
				x->held += o.obj;
				fb_add(&ct.x[X_TAKES], 1);
			}
		}
		/* Failed exact TAKE restored its undecided prefix. Inspect the tail
		 * length only after that failure, then forward it as an error tail,
		 * not as a full logical object. */
		if (x->eof && !x->tail_checked && !x->tail_pending) {
			rc = dp_available(x->in, x->tail_off + x->tail_len, o.obj,
					  TAG(K_TAIL_AVAIL, x->id, 0));
			if (rc && rc != -EBUSY)
				die("tail available", rc);
			if (!rc)
				x->tail_pending = true;
		}
		if (x->eof && x->tail_checked && x->tail_len && !x->tail_taken && !x->tail_take_pending) {
			rc = dp_take(x->in, x->tail_off, (uint32_t)x->tail_len, TAG(K_TAIL_TAKE, x->id, 0));
			if (rc && rc != -EBUSY)
				die("tail take", rc);
			if (!rc) {
				x->tail_take_pending = true;
				fb_add(&ct.x[X_TAKES], 1);
			}
		}
		if (x->tail_value && !x->tail_sent && !x->sending) {
			struct dp_frame f = { .value = x->tail_value, .len = (uint32_t)x->tail_len, .last = true };

			rc = dp_send(x->out, &f, TAG(K_TAIL_SEND, x->id, x->tail_len));
			if (rc && rc != -EBUSY)
				die("tail send", rc);
			if (!rc) {
				x->tail_value = NULL;
				x->sending++;
			}
		}
		if (x->eof && x->tail_checked && (!x->tail_len || x->tail_sent) && !x->sending && !x->shut) {
			if (shutdown(dp_conn_fd(x->out), SHUT_WR))
				die("shutdown", -errno);
			x->shut = true;
		}
		return;
	}
	if (!x->avail_pending && !x->eof && x->held < o.window && x->tail - x->head < RING) {
		rc = dp_available(x->in, x->off, o.cap, TAG(K_AVAIL, x->id, 0));
		if (rc && rc != -EBUSY)
			die("available", rc);
		if (!rc) {
			x->avail_pending = true;
			fb_add(&ct.x[X_AVAILS], 1);
		}
	}
	if (x->eof && x->head == x->tail && !x->sending && !x->shut) {
		/* Everything this direction received is queued to TCP: pass EOF on. */
		if (shutdown(dp_conn_fd(x->out), SHUT_WR))
			die("shutdown", -errno);
		x->shut = true;
	}
}

static void on_event(const struct dp_event *ev)
{
	int k = TAG_KIND(ev->tag), di = TAG_DIR(ev->tag);
	uint64_t aux = TAG_AUX(ev->tag);
	struct dir *x = &d[di & 1];
	struct ent *e = &x->e[aux % RING];

	switch (k) {
	case K_CONN:
		if (!(ev->flags & DP_EV_MORE))
			conn_terminal[di] = true;
		else if (ev->flags & DP_EV_PRESSURE)
			fb_add(&ct.x[X_PRESSURE], 1);
		else if (ev->res < 0)
			die("stream", ev->res);
		else if (!(ev->flags & DP_EV_EOF))
			conn_ready[di] = true;
		return;
	case K_READY:
		if (ev->res != 1)
			die("ready send", ev->res < 0 ? ev->res : -EPROTO);
		return;
	case K_AVAIL:
		x->avail_pending = false;
		if (ev->res < 0)
			die("available completion", ev->res);
		if (!ev->res) {
			x->eof = true;
			return;
		}
		if (x->tail - x->head == RING)
			die("chunk ring", -EOVERFLOW);
		e = &x->e[x->tail % RING];
		*e = (struct ent){ .st = E_NEED_TAKE, .len = (uint32_t)ev->res, .off = x->off };
		x->need++;
		x->tail++;
		x->off += (uint32_t)ev->res;
		x->held += (uint32_t)ev->res;
		return;
	case K_TAKE:
		if (o.obj && e->st != E_TAKING)
			die("unexpected fixed take completion", -EPROTO);
		if (o.obj && ev->res == -ENODATA) {
			if (x->head == x->tail || &x->e[x->head % RING] != e || x->held != o.obj)
				die("fixed EOF range", -EPROTO);
			x->tail_off = e->off;
			e->st = E_FREE;
			x->head++;
			x->held -= o.obj;
			x->eof = true;
			return;
		}
		if (ev->res != (int32_t)e->len || !ev->extra[0])
			die("take completion", ev->res < 0 ? ev->res : -EPROTO);
		e->v = (struct dp_value *)(uintptr_t)ev->extra[0];
		forward_only += !!(ev->flags & DP_EV_FORWARD_ONLY);
		e->st = o.compact ? E_NEED_COMPACT : E_READY;
		x->need += o.compact;
		if (o.maio) {
			taken_bytes += e->len;
			takes++;
			mapped += !!(ev->flags & DP_EV_MAPPED);
		}
		return;
	case K_TAIL_AVAIL:
		if (!o.obj || !x->tail_pending || ev->res < 0)
			die("tail available completion", ev->res < 0 ? ev->res : -EPROTO);
		x->tail_pending = false;
		if (!ev->res) {
			x->tail_checked = true;
			return;
		}
		if ((uint64_t)ev->res >= o.obj - x->tail_len)
			die("invalid fixed object tail", -EPROTO);
		if (!x->tail_len)
			fb_add(&ct.x[X_TAILERR0 + x->id], 1);
		x->tail_len += (uint32_t)ev->res;
		fb_add(&ct.x[X_TAIL0 + x->id], (uint32_t)ev->res);
		return;
	case K_TAIL_TAKE:
		if (!o.obj || !x->tail_take_pending || ev->res != (int32_t)x->tail_len || !ev->extra[0])
			die("tail take completion", ev->res < 0 ? ev->res : -EPROTO);
		x->tail_take_pending = false;
		x->tail_taken = true;
		x->tail_value = (struct dp_value *)(uintptr_t)ev->extra[0];
		forward_only += !!(ev->flags & DP_EV_FORWARD_ONLY);
		if (o.maio) {
			taken_bytes += x->tail_len;
			takes++;
			mapped += !!(ev->flags & DP_EV_MAPPED);
		}
		return;
	case K_TAIL_SEND:
		if (!o.obj || !x->sending || ev->res != (int32_t)aux)
			die("tail send completion", ev->res < 0 ? ev->res : -EPROTO);
		x->sending--;
		x->tail_sent = true;
		fb_add(&ct.bytes[x->id], aux);
		return;
	case K_COMPACT:
		if (ev->res)
			die("compact completion", ev->res);
		e->st = E_READY;
		return;
	case K_SEND:
		if (ev->res != (int32_t)aux)
			die("send completion", ev->res < 0 ? ev->res : -EPROTO);
		x->held -= aux;
		x->sending--;
		fb_add(&ct.bytes[x->id], aux);
		fb_add(&ct.ops[x->id], 1);
		return;
	}
	die("unknown completion tag", -EPROTO);
}

static void publish_counters(void)
{
	struct dp_counters c;

	dp_counters(dp, &c);
	fb_set(&ct.x[X_ENTERS], c.enters);
	fb_set(&ct.x[X_SQES], c.sqes);
	fb_set(&ct.x[X_CQES], c.cqes);
}

static int reap_and_handle(const volatile sig_atomic_t *stop_arg, bool closing)
{
	struct dp_event ev[64];
	int n = dp_reap_interruptible(dp, ev, 64, true, stop_arg);

	if (n == -EINTR)
		return stop ? -EINTR : 0;
	if (n < 0)
		die("reap", n);
	for (int i = 0; i < n; i++) {
		/* Closing can cancel an outstanding application request. Its libdp
		 * record is retired; it must not be treated as object success. */
		if (closing && ev[i].res == -ECANCELED &&
		    (TAG_KIND(ev[i].tag) != K_CONN || (ev[i].flags & DP_EV_MORE)))
			continue;
		on_event(&ev[i]);
	}
	return n;
}

static int run_relay(void);

static int fm_opaque_worker(unsigned int i, int fd, const char *listen, const char *connect)
{
	(void)i;
	fm_import_fd = fd;
	o.listen = listen;
	o.connect = connect;
	return run_relay();
}

int main(int argc, char **argv)
{
	bool area_given = false, cap_given = false, window_given = false;
	bool object_size_given = false, object_policy_given = false;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		bool inline_value = false;

		if (!strncmp(a, "--object-size=", 14)) { v = a + 14; a = "--object-size"; inline_value = true; }
		else if (!strncmp(a, "--obj=", 6)) { v = a + 6; a = "--obj"; inline_value = true; }
		else if (!strncmp(a, "--object-policy=", 16)) { v = a + 16; a = "--object-policy"; inline_value = true; }

		if (!strcmp(a, "--compact")) {
			o.compact = true;
			continue;
		}
		if (!v)
			usage();
		if (!inline_value) i++;
		if (!strcmp(a, "--listen")) o.listen = v;
		else if (!strcmp(a, "--dev")) o.dev = v;
		else if (!strcmp(a, "--connect")) o.connect = v;
		else if (!strcmp(a, "--bind")) o.bind = v;
		else if (!strcmp(a, "--bind-dev")) o.bind_dev = v;
		else if (!strcmp(a, "--cap")) { o.cap = (uint32_t)strtoul(v, NULL, 0); cap_given = true; }
		else if (!strcmp(a, "--object-size") || !strcmp(a, "--obj")) {
			char *end;
			unsigned long long n;

			if (object_size_given || !*v || strspn(v, "0123456789") != strlen(v)) usage();
			errno = 0;
			n = strtoull(v, &end, 10);
			if (errno || *end || !n || n > (64u << 20)) usage();
			o.obj = (uint32_t)n;
			object_size_given = true;
		}
		else if (!strcmp(a, "--object-policy")) {
			if (object_policy_given || strcmp(v, "receiver")) usage();
			object_policy_given = true;
		}
		else if (!strcmp(a, "--window")) { o.window = strtoull(v, NULL, 0); window_given = true; }
		else if (!strcmp(a, "--mem")) o.mem = strtoull(v, NULL, 0);
		else if (!strcmp(a, "--maio")) o.maio = v;
		else if (!strcmp(a, "--area")) { o.area = strtoull(v, NULL, 0); area_given = true; }
		else if (!strcmp(a, "--workers")) {
			char *end; unsigned long n;
			errno = 0; n = strtoul(v, &end, 10);
			if (!*v || *end || errno || !n || n > FM_MAX) return 2;
			fm_opts.workers = (unsigned int)n;
		}
		else if (!strcmp(a, "--worker-cpus")) fm_opts.cpus = v;
		else if (!strcmp(a, "--flow-log-prefix")) fm_opts.prefix = v;
		else usage();
	}
	if (!o.listen || !o.connect || !o.cap || !o.window || (object_policy_given && !o.obj))
		usage();
	if (o.obj) {
		if (cap_given || o.compact || (window_given && o.window != o.obj)) {
			fprintf(stderr, "fb_opaque: --object-size uses one object per direction; --cap/--compact or a different --window are incompatible\n");
			return 2;
		}
		o.window = o.obj;
	}
	if (o.maio && o.compact) {
		fprintf(stderr, "fb_opaque: --maio and --compact do not combine: an object of a store in the area of a MAIO "
			"instance is never compacted (COMPACT answers EOPNOTSUPP), so opaque-c has no MAIO configuration\n");
		return 2;
	}
	if (area_given && !o.maio) {
		fprintf(stderr, "fb_opaque: --area applies to --maio only\n");
		return 2;
	}
	if (o.maio && (!o.area || o.area % (uint64_t)sysconf(_SC_PAGESIZE))) {
		fprintf(stderr, "fb_opaque: --area wants a non-zero multiple of the page size, got %llu\n",
			(unsigned long long)o.area);
		return 2;
	}
	if (fm_opts.workers > 1) {
		struct fm_plan plan;
		if (!o.maio || fm_plan_make(&fm_opts, o.listen, o.connect, &plan)) {
			fprintf(stderr, "fb_opaque: multi-worker mode requires --maio, valid CPUs, ports and log prefix\n");
			return 2;
		}
		return fm_run(&plan, o.maio, o.area, 0, fm_opaque_worker, false);
	}
	if (fm_opts.cpus || fm_opts.prefix) {
		fprintf(stderr, "fb_opaque: --worker-cpus and --flow-log-prefix require --workers above 1\n");
		return 2;
	}
	return run_relay();
}

static int run_relay(void)
{
	struct dp_cfg cfg = { .backend = DP_BACKEND_OPAQUE };
	struct dp_conn *conn[2];
	struct dp_limits lim;
	struct dp_stat st = { 0 };
	struct dp_maio_stat window_base = { 0 };
	struct fb_snap done_snap;
	char extra[512];
	int fd[2], rc, base_rc = -EOPNOTSUPP, close_stage_rc = 0, n;
	bool interrupted, tail;
	char r;

	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	fb_xnames[X_ENTERS] = "enters";
	fb_xnames[X_SQES] = "sqes";
	fb_xnames[X_CQES] = "cqes";
	fb_xnames[X_AVAILS] = "avails";
	fb_xnames[X_TAKES] = "takes";
	fb_xnames[X_COMPACTS] = "compacts";
	fb_xnames[X_PRESSURE] = "pressure";
	if (o.obj) {
		fb_xnames[X_TAIL0] = "tail_bytes0";
		fb_xnames[X_TAIL1] = "tail_bytes1";
		fb_xnames[X_TAILERR0] = "tail_errors0";
		fb_xnames[X_TAILERR1] = "tail_errors1";
		fb_xnames[X_OBJ_SIZE] = "object_bytes";
		fb_xlevel |= 1u << X_OBJ_SIZE;
		fb_set(&ct.x[X_OBJ_SIZE], o.obj);
	}

	cfg.mem = o.mem;
	if (o.compact)	/* each pending compaction reserves its length; cover both windows */
		cfg.compact_headroom = 4 * o.window;
	if (o.maio) {
		/*
		 * The instance and the store that binds it, before the listener: registering restarts every receive
		 * queue of the NIC, and a kernel without MAIO mode, a missing capability or too little memlock should
		 * fail here, in front of the listener, where run.sh sees MIDDLE_NOT_READY and the log says why.
		 */
		if (fm_import_fd) cfg.maio.import_fd = fm_import_fd;
		else { cfg.maio.dev = o.maio; cfg.maio.area_bytes = o.area; }
		rc = dp_open(&cfg, &dp);
		if (rc)
			die("dp_open with the MAIO binding (CAP_NET_ADMIN? MAIO kernel? memlock?)", rc);
		if (!fm_shared) base_rc = dp_maio_stat(dp, &window_base);
		{
			struct dp_maio_stat ms;

			if (!dp_maio_stat(dp, &ms))
				fprintf(stderr, "fb_opaque: MAIO instance %u on %s: area %zu bytes (%zu slots), refill ring %u entries\n",
					ms.zcrx_id, o.maio, ms.area_len, ms.area_len / (size_t)sysconf(_SC_PAGESIZE), ms.rq_entries);
		}
	}

	fd[0] = fb_accept_one(o.listen, o.dev);
	if (fd[0] < 0)
		return 1;
	fd[1] = fb_connect(o.connect, o.bind, o.bind_dev);
	if (fd[1] < 0 || fb_read_full(fd[1], &r, 1)) {
		fprintf(stderr, "fb_opaque: no READY byte from the server\n");
		return 1;
	}

	if (!dp) {
		rc = dp_open(&cfg, &dp);
		if (rc)
			die("dp_open (memlock?)", rc);
	}
	dp_limits(dp, &lim);
	fprintf(stderr, "fb_opaque: hard_limit=%llu capture=%llu compact_headroom=%llu "
		"max_requests=%u compact=%d cap=%u window=%llu\n",
		(unsigned long long)lim.hard_limit, (unsigned long long)lim.capture,
		(unsigned long long)lim.compact_headroom, lim.max_requests,
		o.compact, o.cap, (unsigned long long)o.window);
	for (int i = 0; i < 2; i++) {
		rc = dp_conn_open(dp, fd[i], TAG(K_CONN, i, 0), &conn[i]);
		if (rc)
			die("dp_conn_open", rc);
	}
	while (!(conn_ready[0] && conn_ready[1]))
		if (reap_and_handle(&stop, false) == -EINTR)
			return 1;
	d[0] = (struct dir){ .id = 0, .in = conn[0], .out = conn[1] };
	d[1] = (struct dir){ .id = 1, .in = conn[1], .out = conn[0] };

	if (o.obj) fb_object_contract("middle", mode_name(), o.obj, 1, "single-object-per-direction", "unknown");
	fb_reporter_start(mode_name(), &ct);
	{
		struct dp_frame ready = { .prefix = "R", .prefix_len = 1 };

		rc = dp_send(conn[0], &ready, TAG(K_READY, 0, 0));
		if (rc)
			die("ready", rc);
	}
	pump(&d[0]);
	pump(&d[1]);
	while (!(d[0].shut && d[1].shut)) {
		if (reap_and_handle(&stop, false) == -EINTR)
			break;
		pump(&d[0]);
		pump(&d[1]);
		publish_counters();
	}
	publish_counters();
	fb_reporter_stop();

	rc = dp_stat(dp, &st);
	if (o.maio) {
		/* the counters line of fb_zcrx.h, before the done line: bytes by reference are the bytes the store did not copy */
		struct dp_maio_stat ms;
		struct dp_stat kept = { 0 };
		uint64_t copied;

		if (!rc)
			kept = st;
		copied = kept.copied_bytes;
		int maio_rc = dp_maio_stat(dp, &ms);
		fb_zl_begin("mopaque");
		if (!maio_rc) fb_zl_instance(o.maio, &ms);
		else fb_zl_s("instance_status", maio_rc == -ENODATA ? "unavailable" : "error");
		fb_zl_u("bytes", taken_bytes);
		fb_zl_u("ref_bytes", taken_bytes > copied ? taken_bytes - copied : 0);
		if (!maio_rc) {
			fb_zl_kernel(&ms);
			fb_zl_window(&window_base, &ms, !base_rc && !fm_shared);
		}
		fb_zl_store(&kept, takes, mapped);
		fb_zl_end();
	}
	n = snprintf(extra, sizeof(extra), " copied=%llu compacted=%llu backing=%llu stat_rc=%d forward_only=%llu",
		     (unsigned long long)st.copied_bytes, (unsigned long long)st.compacted_bytes,
		     (unsigned long long)st.backing_bytes, rc, (unsigned long long)forward_only);
	if (o.maio && n > 0 && (size_t)n < sizeof(extra))
		n += snprintf(extra + n, sizeof(extra) - (size_t)n, " mapped=%llu", (unsigned long long)mapped);
	interrupted = stop || !(d[0].shut && d[1].shut);
	done_snap = fb_snap_now(&ct);
	for (int i = 0; i < 2; i++) {
		int close_rc = dp_conn_close(conn[i]);
		if (close_rc && !close_stage_rc) close_stage_rc = close_rc;
	}
	while (!close_stage_rc && !(conn_terminal[0] && conn_terminal[1]))
		reap_and_handle(NULL, true);
	interrupted |= stop != 0;
	tail = d[0].tail_len || d[1].tail_len;
	if (o.obj && n > 0 && (size_t)n < sizeof(extra))
		snprintf(extra + n, sizeof(extra) - (size_t)n,
			 " object_policy=exact depth=1 window=%u tail_status=%s close_checked_rc=0 failure_reason=%s",
			 o.obj, interrupted ? "unknown" : tail ? "error" : "none",
			 interrupted ? "interrupted" : tail ? "tail" : "none");
	rc = dp_close_checked(dp);
	if (!rc) rc = close_stage_rc;
	if (rc) {
		fprintf(stderr, "fb_opaque: close failed (%d); refusing the run\n", rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=close\n", mode_name(), rc);
		return 1;
	}
	if (o.obj && stop && !interrupted) {
		fprintf(stderr, "fb_opaque: interrupted during checked close; refusing the run\n");
		return 1;
	}
	fb_done_snapshot(mode_name(), &done_snap, extra);
	return o.obj && (interrupted || tail) ? 1 : 0;
}
