/* SPDX-License-Identifier: MIT */
/*
 * fb_sockmap: the ordinary in-kernel sockmap forwarder of the forwarding
 * baseline (README.md). Two SK_SKB verdict programs, attached as
 * BPF_SK_SKB_VERDICT (no stream parser), redirect every received skb to the
 * egress of the peer socket: the front socket sits in map F, whose program
 * redirects into map B, and the back socket sits in map B, whose program
 * redirects into map F. A per-CPU array counts bytes and skbs per direction.
 * The programs are a few raw instructions loaded with bpf(2): no ELF, libbpf
 * or clang dependency.
 *
 * The loader does no data-path work. It sleeps in poll() for POLLRDHUP and
 * wakes once per wall-clock second to report. When one side has sent FIN, it
 * waits until the peer has acknowledged every byte the verdict redirected
 * toward it (TCP_INFO bytes_acked), then shuts down that write half. The
 * redirect queue is invisible from userspace and unbounded, so neither the
 * send-queue length nor a quiet period proves it has drained.
 *
 *   fb_sockmap --listen IP:PORT [--dev IF] --connect IP:PORT [--bind IP] [--bind-dev IF]
 */
#include <errno.h>
#include <linux/bpf.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "fb_common.h"

#define INSN(c, d, s, o, i) ((struct bpf_insn){ .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) })
#define MOV64_REG(d, s)		INSN(BPF_ALU64 | BPF_MOV | BPF_X, d, s, 0, 0)
#define MOV64_IMM(d, i)		INSN(BPF_ALU64 | BPF_MOV | BPF_K, d, 0, 0, i)
#define ADD64_IMM(d, i)		INSN(BPF_ALU64 | BPF_ADD | BPF_K, d, 0, 0, i)
#define ADD64_REG(d, s)		INSN(BPF_ALU64 | BPF_ADD | BPF_X, d, s, 0, 0)
#define LDX_MEM(sz, d, s, o)	INSN(BPF_LDX | (sz) | BPF_MEM, d, s, o, 0)
#define STX_MEM(sz, d, s, o)	INSN(BPF_STX | (sz) | BPF_MEM, d, s, o, 0)
#define ST_MEM(sz, d, o, i)	INSN(BPF_ST | (sz) | BPF_MEM, d, 0, o, i)
#define JEQ_IMM(d, i, o)	INSN(BPF_JMP | BPF_JEQ | BPF_K, d, 0, o, i)
#define CALL(fn)		INSN(BPF_JMP | BPF_CALL, 0, 0, 0, fn)
#define EXIT()			INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
#define LD_MAP_FD(d, fd)	INSN(BPF_LD | BPF_DW | BPF_IMM, d, BPF_PSEUDO_MAP_FD, 0, fd), INSN(0, 0, 0, 0, 0)

struct cnt {
	uint64_t bytes, skbs;
};

static struct fb_counters ct;
static volatile sig_atomic_t stop;
static int ncpu;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static long sys_bpf(int cmd, union bpf_attr *attr)
{
	return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int map_create(enum bpf_map_type type, uint32_t ksz, uint32_t vsz, uint32_t n)
{
	union bpf_attr a = { .map_type = type, .key_size = ksz, .value_size = vsz, .max_entries = n };

	return (int)sys_bpf(BPF_MAP_CREATE, &a);
}

/* Count the skb in cnt[idx], then redirect it to egress of target[0]. */
static int prog_load(int target, int cnt, int idx)
{
	static char log[65536];
	struct bpf_insn insns[] = {
		MOV64_REG(BPF_REG_6, BPF_REG_1),
		LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, offsetof(struct __sk_buff, len)),
		ST_MEM(BPF_W, BPF_REG_10, -4, idx),
		LD_MAP_FD(BPF_REG_1, cnt),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ADD64_IMM(BPF_REG_2, -4),
		CALL(BPF_FUNC_map_lookup_elem),
		JEQ_IMM(BPF_REG_0, 0, 6),
		LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, 0),
		ADD64_REG(BPF_REG_1, BPF_REG_7),
		STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_1, 0),
		LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, 8),
		ADD64_IMM(BPF_REG_1, 1),
		STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_1, 8),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		LD_MAP_FD(BPF_REG_2, target),
		MOV64_IMM(BPF_REG_3, 0),
		MOV64_IMM(BPF_REG_4, 0),
		CALL(BPF_FUNC_sk_redirect_map),
		EXIT(),
	};
	union bpf_attr a = {
		.prog_type = BPF_PROG_TYPE_SK_SKB,
		.insns = (uintptr_t)insns,
		.insn_cnt = sizeof(insns) / sizeof(insns[0]),
		.license = (uintptr_t)"GPL",
		.log_buf = (uintptr_t)log,
		.log_size = sizeof(log),
		.log_level = 1,
	};
	int fd = (int)sys_bpf(BPF_PROG_LOAD, &a);

	if (fd < 0)
		fprintf(stderr, "fb_sockmap: prog load: %s\n%s\n", strerror(errno), log);
	return fd;
}

static int attach(int map, int prog)
{
	union bpf_attr a = { .target_fd = (uint32_t)map, .attach_bpf_fd = (uint32_t)prog,
			     .attach_type = BPF_SK_SKB_VERDICT };

	return (int)sys_bpf(BPF_PROG_ATTACH, &a);
}

static int map_put(int map, uint32_t key, uint64_t val)
{
	union bpf_attr a = { .map_fd = (uint32_t)map, .key = (uintptr_t)&key,
			     .value = (uintptr_t)&val, .flags = BPF_ANY };

	return (int)sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
}

static struct cnt read_cnt(int map, uint32_t key)
{
	struct cnt v[ncpu], sum = { 0, 0 };
	union bpf_attr a = { .map_fd = (uint32_t)map, .key = (uintptr_t)&key, .value = (uintptr_t)v };

	if (!sys_bpf(BPF_MAP_LOOKUP_ELEM, &a))
		for (int i = 0; i < ncpu; i++) {
			sum.bytes += v[i].bytes;
			sum.skbs += v[i].skbs;
		}
	return sum;
}

static int possible_cpus(void)
{
	FILE *f = fopen("/sys/devices/system/cpu/possible", "r");
	int lo = 0, hi = 0;

	if (!f || fscanf(f, "%d-%d", &lo, &hi) < 1)
		return 1024;
	fclose(f);
	return (hi > lo ? hi : lo) + 1;
}

/* Payload bytes the peer has acknowledged on fd. */
static uint64_t acked(int fd)
{
	struct tcp_info ti;
	socklen_t len = sizeof(ti);

	memset(&ti, 0, sizeof(ti));
	return getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) ? 0 : ti.tcpi_bytes_acked;
}

int main(int argc, char **argv)
{
	const char *listen = NULL, *dev = NULL, *conn = NULL, *bind_ip = NULL, *bind_dev = NULL;
	int fd[2], map[2], prog[2], cntmap, done[2] = { 0, 0 }, fin[2] = { 0, 0 };
	uint64_t own[2] = { 1, 0 };	/* bytes the loader itself sent: READY on front */
	struct fb_snap prev, now;
	struct timespec ts;
	time_t tick;
	char r;

	for (int i = 1; i + 1 < argc; i += 2) {
		if (!strcmp(argv[i], "--listen")) listen = argv[i + 1];
		else if (!strcmp(argv[i], "--dev")) dev = argv[i + 1];
		else if (!strcmp(argv[i], "--connect")) conn = argv[i + 1];
		else if (!strcmp(argv[i], "--bind")) bind_ip = argv[i + 1];
		else if (!strcmp(argv[i], "--bind-dev")) bind_dev = argv[i + 1];
		else listen = NULL, i = argc;
	}
	if (!listen || !conn) {
		fprintf(stderr, "usage: fb_sockmap --listen IP:PORT [--dev IF] --connect IP:PORT "
			"[--bind IP] [--bind-dev IF]\n");
		return 2;
	}
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	ncpu = possible_cpus();
	fb_xnames[0] = "acked0";	/* delivered toward the server (acked by it) */
	fb_xnames[1] = "acked1";

	fd[0] = fb_accept_one(listen, dev);
	if (fd[0] < 0)
		return 1;
	fd[1] = fb_connect(conn, bind_ip, bind_dev);
	if (fd[1] < 0 || fb_read_full(fd[1], &r, 1)) {
		fprintf(stderr, "fb_sockmap: no READY byte from the server\n");
		return 1;
	}
	map[0] = map_create(BPF_MAP_TYPE_SOCKMAP, 4, 8, 1);
	map[1] = map_create(BPF_MAP_TYPE_SOCKMAP, 4, 8, 1);
	cntmap = map_create(BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct cnt), 2);
	if (map[0] < 0 || map[1] < 0 || cntmap < 0) {
		perror("fb_sockmap: map create");
		return 1;
	}
	/* front's program sends toward the server (map B), back's toward the client */
	prog[0] = prog_load(map[1], cntmap, 0);
	prog[1] = prog_load(map[0], cntmap, 1);
	if (prog[0] < 0 || prog[1] < 0)
		return 1;
	for (int i = 0; i < 2; i++)
		if (attach(map[i], prog[i]) || map_put(map[i], 0, (uint64_t)fd[i])) {
			perror("fb_sockmap: attach/insert");
			return 1;
		}
	if (fb_write_full(fd[0], "R", 1))
		return 1;

	prev = fb_snap_now(&ct);
	clock_gettime(CLOCK_REALTIME, &ts);
	tick = ts.tv_sec;
	while (!stop && !(done[0] && done[1])) {
		/* POLLRDHUP stays set after FIN: stop polling that socket then. */
		struct pollfd p[2] = { { .fd = fin[0] ? -1 : fd[0], .events = POLLRDHUP },
				       { .fd = fin[1] ? -1 : fd[1], .events = POLLRDHUP } };
		int timeout;

		clock_gettime(CLOCK_REALTIME, &ts);
		timeout = (int)(1000 - ts.tv_nsec / 1000000);
		/* After a FIN, recheck every 20 ms until the redirected bytes are acked. */
		for (int i = 0; i < 2; i++)
			if (fin[i] && !done[i] && timeout > 20)
				timeout = 20;
		if (poll(p, 2, timeout) < 0 && errno != EINTR) {
			perror("fb_sockmap: poll");
			return 1;
		}
		for (int i = 0; i < 2; i++) {
			struct cnt c = read_cnt(cntmap, (uint32_t)i);
			uint64_t a = acked(fd[!i]) - own[!i];

			fb_set(&ct.bytes[i], c.bytes);
			fb_set(&ct.ops[i], c.skbs);
			fb_set(&ct.x[i], a);
			if (p[i].revents & (POLLRDHUP | POLLHUP | POLLERR))
				fin[i] = 1;
			/* After FIN the verdict count is final; done once all is acked. */
			if (fin[i] && !done[i] && a >= c.bytes) {
				shutdown(fd[!i], SHUT_WR);
				done[i] = 1;
			}
		}
		clock_gettime(CLOCK_REALTIME, &ts);
		if (ts.tv_sec > tick) {
			tick = ts.tv_sec;
			now = fb_snap_now(&ct);
			fb_print("tick", (long)tick, "sockmap", &now, &prev);
			printf("\n");
			fflush(stdout);
			prev = now;
		}
	}
	fb_done("sockmap", &ct, "");
	return 0;
}
