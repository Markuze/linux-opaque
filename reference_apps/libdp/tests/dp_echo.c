/* SPDX-License-Identifier: MIT */
/*
 * dp_echo: libdp's own test (DESIGN.md section 6). An echo server over
 * the stream interface -- inspect the 8-byte little-endian length header,
 * take the body, send one frame with the header as prefix, the body and
 * last -- plus a client in a forked process using plain sockets.
 *
 * Cases, each a flag: basic, pipelined, split, large, eof-mid, order,
 * many, pressure. --all runs every case. The client verifies every
 * echoed byte; the server verifies library counters where the case
 * defines them. Exit status 0 iff every selected case passed.
 *
 * The payload pattern is a closed form of the byte index, so any range
 * of any message can be generated and checked independently.
 */
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "dp.h"
#include "dp_internal.h"	/* private fault-injection counters, no ABI */

#define HDR_LEN		8
#define TAG_ACCEPT	0x4143435054ull	/* 'ACPT' */
/* More than the 1,024 connections that libdp used to turn away: it refuses a connection for want of a descriptor and for nothing else. */
#define MANY_CONNS	1100
#define MAX_HOLDS	4096

/* ---- deterministic payload ---- */

static uint8_t pat_byte(uint64_t seed, uint64_t i)
{
	uint64_t v = seed * 2654435761ull + i * 40503ull;

	v ^= v >> 13;
	return (uint8_t)((v * 2654435761ull) >> 24);
}

static void fill_range(uint8_t *buf, uint64_t base, uint32_t len, uint64_t seed)
{
	for (uint32_t i = 0; i < len; i++)
		buf[i] = pat_byte(seed, base + i);
}

static int range_matches(const uint8_t *buf, uint64_t base, uint32_t len,
			 uint64_t seed)
{
	for (uint32_t i = 0; i < len; i++)
		if (buf[i] != pat_byte(seed, base + i))
			return 0;
	return 1;
}

static void put_le64(uint8_t *h, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		h[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_le64(const uint8_t *h)
{
	uint64_t v = 0;

	for (int i = 7; i >= 0; i--)
		v = (v << 8) | h[i];
	return v;
}

/* ---- client side: plain blocking sockets ---- */

static int write_full(int fd, const void *buf, size_t len)
{
	const uint8_t *p = buf;

	while (len) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= n;
	}
	return 0;
}

static int read_full(int fd, void *buf, size_t len)
{
	uint8_t *p = buf;

	while (len) {
		ssize_t n = read(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (!n)
			return -2;		/* early EOF */
		p += n;
		len -= n;
	}
	return 0;
}

static int connect_port(int port)
{
	struct sockaddr_in a = { 0 };
	int fd, one = 1;

	a.sin_family = AF_INET;
	a.sin_port = htons((uint16_t)port);
	a.sin_addr.s_addr = htonl(0x7f000001);
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	if (connect(fd, (void *)&a, sizeof(a)) < 0) {
		close(fd);
		return -1;
	}
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	return fd;
}

static int tcp_listen(int *out_port)
{
	struct sockaddr_in a = { 0 };
	socklen_t len = sizeof(a);
	int one = 1, fd = socket(AF_INET, SOCK_STREAM, 0);

	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (fd < 0)
		return -1;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    bind(fd, (void *)&a, sizeof(a)) || listen(fd, 1024) ||
	    getsockname(fd, (void *)&a, &len)) {
		close(fd);
		return -1;
	}
	*out_port = ntohs(a.sin_port);
	return fd;
}

/* Reads and verifies count echoed messages. */
static int client_verify_echo(int fd, int count, const uint32_t *lens,
			      uint64_t seed)
{
	size_t bufsz = 1u << 20;
	uint8_t *buf = malloc(bufsz);

	if (!buf)
		return -1;
	for (int m = 0; m < count; m++) {
		uint8_t hdr[HDR_LEN], expect[HDR_LEN];
		uint32_t len = lens[m];

		put_le64(expect, len);
		if (read_full(fd, hdr, HDR_LEN)) {
			fprintf(stderr, "client: hdr read fail\n");
			goto bad;
		}
		if (memcmp(hdr, expect, HDR_LEN)) {
			fprintf(stderr, "client: hdr mismatch m=%d got=%llu want=%u\n",
				m, (unsigned long long)get_le64(hdr), len);
			goto bad;
		}
		for (uint32_t done = 0; done < len;) {
			uint32_t chunk = len - done;

			if (chunk > bufsz)
				chunk = bufsz;
			if (read_full(fd, buf, chunk)) {
				fprintf(stderr, "client: body read fail m=%d off=%u\n", m, done);
				goto bad;
			}
			if (!range_matches(buf, done, chunk,
					   seed + (uint64_t)m * 7919 + 13)) {
				uint32_t i;
				for (i = 0; i < chunk; i++)
					if (buf[i] != pat_byte(seed + (uint64_t)m * 7919 + 13, done + i))
						break;
				fprintf(stderr, "client: body mismatch m=%d off=%u first-bad+%u got=%#x want=%#x\n",
					m, done, i, buf[i],
					pat_byte(seed + (uint64_t)m * 7919 + 13, done + i));
				goto bad;
			}
			done += chunk;
		}
	}
	free(buf);
	return 0;
bad:
	free(buf);
	return -1;
}

/* Writes count messages, in small random pieces when split is nonzero. */
static int client_send_msgs(int fd, int count, const uint32_t *lens,
			    uint64_t seed, unsigned split)
{
	uint8_t hdr[HDR_LEN], body[4096];

	for (int m = 0; m < count; m++) {
		uint32_t len = lens[m];
		uint64_t mseed = seed + (uint64_t)m * 7919 + 13;

		put_le64(hdr, len);
		if (!split) {
			size_t total = HDR_LEN + len;
			uint8_t *big = malloc(total);

			if (!big)
				return -1;
			memcpy(big, hdr, HDR_LEN);
			fill_range(big + HDR_LEN, 0, len, mseed);
			if (write_full(fd, big, total)) {
				free(big);
				return -1;
			}
			free(big);
			continue;
		}
		for (uint32_t at = 0; at < HDR_LEN;) {
			uint32_t piece = 1 + (uint32_t)(rand() % split);

			if (at + piece > HDR_LEN)
				piece = HDR_LEN - at;
			if (write_full(fd, hdr + at, piece))
				return -1;
			at += piece;
			usleep(1000 + rand() % 3000);
		}
		for (uint32_t at = 0; at < len;) {
			uint32_t piece = 1 + (uint32_t)(rand() % split);
			uint32_t n = len - at < piece ? len - at : piece;

			if (n > sizeof(body))
				n = sizeof(body);
			fill_range(body, at, n, mseed);
			if (write_full(fd, body, n))
				return -1;
			at += n;
			usleep(1000 + rand() % 3000);
		}
	}
	return 0;
}

static void die(const char *what)
{
	perror(what);
	_exit(1);
}

static void cl_basic(int port)
{
	const uint32_t lens[5] = { 1, 64, 1023, 4096, 65536 };
	int fd = connect_port(port);

	if (fd < 0)
		die("connect");
	fprintf(stderr, "client: connected, sending\n");
	if (client_send_msgs(fd, 5, lens, 1, 0)) {
		fprintf(stderr, "client: send failed\n");
		_exit(1);
	}
	fprintf(stderr, "client: sent, verifying\n");
	if (client_verify_echo(fd, 5, lens, 1)) {
		fprintf(stderr, "client: verify failed\n");
		_exit(1);
	}
	close(fd);
	_exit(0);
}

static void cl_pipelined(int port)
{
	enum { N = 100 };
	static uint32_t lens[N];
	int fd = connect_port(port);
	size_t total = 0;
	uint8_t *blob;

	for (int i = 0; i < N; i++) {
		lens[i] = (uint32_t)(1 + (i % 37) * 111);
		total += HDR_LEN + lens[i];
	}
	if (fd < 0)
		die("connect");
	blob = malloc(total);
	if (!blob)
		_exit(1);
	{
		size_t at = 0;

		for (int i = 0; i < N; i++) {
			put_le64(blob + at, lens[i]);
			at += HDR_LEN;
			fill_range(blob + at, 0, lens[i], 1 + (uint64_t)i * 7919 + 13);
			at += lens[i];
		}
	}
	if (write_full(fd, blob, total))
		_exit(1);
	free(blob);
	if (client_verify_echo(fd, N, lens, 1))
		_exit(1);
	close(fd);
	_exit(0);
}

static void cl_split(int port)
{
	const uint32_t lens[10] = { 3, 17, 100, 511, 1000, 2049, 5000, 12345,
				    30000, 60000 };
	int fd = connect_port(port);

	srand(12345);
	if (fd < 0)
		die("connect");
	if (client_send_msgs(fd, 10, lens, 99, 7) ||
	    client_verify_echo(fd, 10, lens, 99))
		_exit(1);
	close(fd);
	_exit(0);
}

static void cl_large(int port)
{
	const uint32_t lens[3] = { 1u << 20, 8u << 20, 32u << 20 };
	int fd = connect_port(port);

	if (fd < 0)
		die("connect");
	if (client_send_msgs(fd, 3, lens, 7, 0) ||
	    client_verify_echo(fd, 3, lens, 7))
		_exit(1);
	close(fd);
	_exit(0);
}

static void cl_eof_mid(int port)
{
	enum { LEN = 1u << 20, PARTIAL = 30000 };
	uint8_t hdr[HDR_LEN], body[PARTIAL];
	int fd = connect_port(port);

	if (fd < 0)
		die("connect");
	put_le64(hdr, LEN);
	fill_range(body, 0, PARTIAL, 4242);
	if (write_full(fd, hdr, HDR_LEN) || write_full(fd, body, PARTIAL))
		_exit(1);
	shutdown(fd, SHUT_WR);
	{
		uint8_t sink[4096];

		while (read(fd, sink, sizeof(sink)) > 0)
			;
	}
	close(fd);
	_exit(0);
}

static void cl_order(int port)
{
	enum { N = 10 };
	static uint32_t lens[N];
	int fd = connect_port(port);
	size_t total = 0;
	uint8_t *blob;

	for (int i = 0; i < N; i++) {
		lens[i] = 4096;
		total += HDR_LEN + lens[i];
	}
	if (fd < 0)
		die("connect");
	blob = malloc(total);
	if (!blob)
		_exit(1);
	{
		size_t at = 0;

		for (int i = 0; i < N; i++) {
			put_le64(blob + at, lens[i]);
			at += HDR_LEN;
			fill_range(blob + at, 0, lens[i], 1 + (uint64_t)i * 7919 + 13);
			at += lens[i];
		}
	}
	if (write_full(fd, blob, total))
		_exit(1);
	free(blob);
	usleep(200000);		/* let the server admit every frame first */
	if (client_verify_echo(fd, N, lens, 1))
		_exit(1);
	close(fd);
	_exit(0);
}

static void cl_many(int port)
{
	static const uint32_t lens[1] = { 4096 };
	int fds[MANY_CONNS];

	for (int i = 0; i < MANY_CONNS; i++) {
		fds[i] = connect_port(port);
		if (fds[i] < 0)
			die("connect");
	}
	for (int i = 0; i < MANY_CONNS; i++) {
		uint64_t seed = (uint64_t)i * 131 + 7;

		if (client_send_msgs(fds[i], 1, lens, seed, 0) ||
		    client_verify_echo(fds[i], 1, lens, seed))
			_exit(1);
	}
	for (int i = 0; i < MANY_CONNS; i++)
		close(fds[i]);
	_exit(0);
}

static void cl_pressure(int port)
{
	enum { N = 24 };
	const uint32_t len = 1u << 20;
	static uint32_t lens[N];
	const uint64_t seed = 555;
	pid_t rd;
	int fd, status = 0;

	for (int i = 0; i < N; i++)
		lens[i] = len;
	fd = connect_port(port);
	if (fd < 0)
		die("connect");

	rd = fork();
	if (rd == 0) {
		/* the reader drains the echo concurrently */
		if (client_verify_echo(fd, N, lens, seed))
			_exit(1);
		close(fd);
		_exit(0);
	}
	if (client_send_msgs(fd, N, lens, seed, 0))
		_exit(1);
	shutdown(fd, SHUT_WR);
	if (waitpid(rd, &status, 0) < 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status))
		_exit(1);
	close(fd);
	_exit(0);
}

/* --restore: two connections whose body take fails at EOF mid-body;
 * the restored prefix is inspected, retaken, read back and the retained
 * tail is inspected again before EOF. */
static void cl_restore(int port)
{
	enum { LEN = 1000, PARTIAL = 300, NCONN = 2 };

	for (int c = 0; c < NCONN; c++) {
		uint8_t hdr[HDR_LEN], body[PARTIAL], sink[4096];
		int fd = connect_port(port);

		if (fd < 0)
			die("connect");
		put_le64(hdr, LEN);
		fill_range(body, 0, PARTIAL, 4242);
		if (write_full(fd, hdr, HDR_LEN) ||
		    write_full(fd, body, PARTIAL))
			_exit(1);
		shutdown(fd, SHUT_WR);
		while (read(fd, sink, sizeof(sink)) > 0)
			;
		close(fd);
		usleep(100000);		/* deterministic accept order */
	}
	_exit(0);
}

/* --alloc-fail: one connection, two messages; the server fails the
 * first take's decision node at staging and the second take's value
 * buffer at admission, then retakes both ranges. The client only sees
 * correct echoes. */
static void cl_alloc_fail(int port)
{
	const uint32_t lens[2] = { 16, 300 };
	int fd = connect_port(port);

	if (fd < 0)
		die("connect");
	if (client_send_msgs(fd, 2, lens, 31, 0) ||
	    client_verify_echo(fd, 2, lens, 31))
		_exit(1);
	close(fd);
	_exit(0);
}

/* --parked: five connections, each with one 1 MiB message against a
 * 3 MiB allowance. All headers first (the server stages every take),
 * then the bodies; the fifth connection only offers a prefix because
 * its take is canceled while parked. */
static void cl_parked(int port)
{
	enum { NCONN = 5, LEN = 1u << 20, CHUNK = 65536, LAST_PREFIX = 1024 };
	const uint64_t seed = 77;
	int fds[NCONN];
	uint8_t hdr[HDR_LEN];
	static uint8_t chunk[CHUNK];

	put_le64(hdr, LEN);
	for (int i = 0; i < NCONN; i++) {
		fds[i] = connect_port(port);
		if (fds[i] < 0)
			die("connect");
		if (write_full(fds[i], hdr, HDR_LEN))
			_exit(1);
		usleep(50000);		/* the server parses each header */
	}
	for (int i = 0; i < NCONN - 1; i++) {
		uint64_t mseed = seed + (uint64_t)i * 131;

		for (uint32_t at = 0; at < LEN; at += CHUNK) {
			uint32_t n = LEN - at < CHUNK ? LEN - at : CHUNK;

			fill_range(chunk, at, n, mseed);
			if (write_full(fds[i], chunk, n))
				break;	/* the server closed us early */
		}
		shutdown(fds[i], SHUT_WR);
	}
	fill_range(chunk, 0, LAST_PREFIX, seed + 4 * 131);
	/* The parked take can be canceled under this write; either outcome
	 * is fine because this connection's bytes are never verified. */
	write_full(fds[NCONN - 1], chunk, LAST_PREFIX);
	shutdown(fds[NCONN - 1], SHUT_WR);
	for (int i = 0; i < NCONN; i++) {
		uint8_t sink[4096];

		while (read(fds[i], sink, sizeof(sink)) > 0)
			;
		close(fds[i]);
	}
	_exit(0);
}

/* ---- server side ---- */

enum cr_kind {
	CR_HDR = 1,		/* header inspect */
	CR_SKIP,		/* explicit decision for the inspected header */
	CR_TAKE,		/* body take */
	CR_SEND,		/* echo frame */
	CR_CHECK1,		/* eof-mid: inspect the restored bytes */
	CR_CHECK2,		/* eof-mid: expect EOF */
	CR_RETAKE,		/* restore: re-take a subrange of the prefix */
	CR_READ,		/* restore: read the retaken value back */
	CR_RCHK,		/* restore: inspect the remaining retained bytes */
};

struct creq {
	struct econn *ec;
	uint8_t hdr[HDR_LEN];
	uint8_t kind;
	bool held;		/* hold-mode: sent from the pressure flush */
	uint32_t body_len;
};

struct hold {
	struct creq *cr;
	struct dp_value *v;
};

struct case_env;

struct econn {
	struct case_env *env;
	struct dp_conn *dc;
	uint64_t off;			/* header start of the current message */
	uint32_t have;			/* header bytes already inspected */
	uint32_t len;			/* declared body length */
	struct creq *cr;		/* the parser's current request */
	struct creq *send_cr;		/* the echo frame in flight (or to retry) */
	struct dp_value *pending_v;	/* send_cr's value until staged */
	struct dp_value *retake_v;	/* restore: the retaken subrange */
	uint8_t *check;			/* eof-mid verify buffer */
	int n_send;			/* echo frames in flight */
	bool retry, retry_send, closing, dead, saw_eof;
};

struct case_env {
	const char *name;
	struct dp *dp;
	struct dp_cfg cfg;
	int want, accepted, done, failures;
	int pressure_seen;
	bool hold_mode, check_copies, eof_mid;
	bool alloc_fail_mode, restore_mode, parked_mode;
	int take_stage_enomem, take_cqe_enomem;
	int takes_staged, msgs_hdr;
	int park_phase;
	uint64_t park_resume_mark;
	uint32_t retake_len;
	uint64_t body_total, hdr_copies;
	uint32_t partial_len;
	int take_fail_res;
	struct econn *conns[MANY_CONNS];
	int n_conns;
	struct hold holds[MAX_HOLDS];
	int n_holds;
	char why[256];
};

static void env_fail(struct case_env *env, const char *fmt, ...)
{
	va_list ap;

	if (env->failures++)
		return;
	va_start(ap, fmt);
	vsnprintf(env->why, sizeof(env->why), fmt, ap);
	va_end(ap);
}

/* Disarm every private allocation fault (retry and cleanup paths). */
static void faults_disarm(void)
{
	dp_test_fail_decision = 0;
	dp_test_fail_restore = 0;
	dp_test_fail_admit = 0;
}

static struct creq *creq_new(struct econn *ec, uint8_t kind)
{
	struct creq *cr = calloc(1, sizeof(*cr));

	if (cr) {
		cr->ec = ec;
		cr->kind = kind;
	}
	return cr;
}

static void conn_close(struct econn *ec)
{
	if (!ec->closing) {
		ec->closing = true;
		dp_conn_close(ec->dc);
	}
}

static void hold_flush(struct case_env *env);

/* Stage the echo frame of a completed take (its own retry slot). */
static void conn_stage_send(struct econn *ec)
{
	struct case_env *env = ec->env;
	struct dp_frame f = { 0 };
	int rc;

	if (!ec->send_cr || !ec->pending_v || ec->closing || ec->dead)
		return;
	f.prefix = ec->send_cr->hdr;
	f.prefix_len = HDR_LEN;
	f.value = ec->pending_v;
	f.off = 0;
	f.len = ec->send_cr->body_len;
	f.last = true;
	rc = dp_send(ec->dc, &f, (uintptr_t)ec->send_cr);
	if (rc == -EBUSY) {
		ec->retry_send = true;
		return;
	}
	ec->retry_send = false;
	if (!rc) {
		ec->pending_v = NULL;		/* transferred */
		ec->n_send++;
	} else {
		env_fail(env, "%s: send stage rc %d", env->name, rc);
	}
}

/* Stage the parser's next request for the current message. */
static void conn_stage(struct econn *ec)
{
	struct case_env *env = ec->env;
	int rc = 0;

	ec->retry = false;
	switch (ec->cr ? ec->cr->kind : 0) {
	case CR_HDR:
		rc = dp_inspect(ec->dc, ec->off + ec->have,
				ec->cr->hdr + ec->have, HDR_LEN - ec->have,
				(uintptr_t)ec->cr);
		break;
	case CR_TAKE:
		rc = dp_take(ec->dc, ec->off + HDR_LEN, ec->len,
			     (uintptr_t)ec->cr);
		if (!rc)
			env->takes_staged++;
		break;
	case CR_SKIP:
		rc = dp_skip(ec->dc, ec->off, HDR_LEN,
			     (uintptr_t)ec->cr);
		break;
	case CR_CHECK1:
		rc = dp_inspect(ec->dc, ec->off + HDR_LEN, ec->check,
				env->partial_len, (uintptr_t)ec->cr);
		break;
	case CR_CHECK2:
		rc = dp_inspect(ec->dc, ec->off + HDR_LEN + env->partial_len,
				ec->check, 64, (uintptr_t)ec->cr);
		break;
	case CR_RETAKE:
		rc = dp_take(ec->dc, ec->off + HDR_LEN, env->retake_len,
			     (uintptr_t)ec->cr);
		break;
	case CR_READ:
		rc = dp_read(ec->retake_v, 0, ec->check, env->retake_len,
			     (uintptr_t)ec->cr);
		break;
	case CR_RCHK:
		rc = dp_inspect(ec->dc, ec->off + HDR_LEN + env->retake_len,
				ec->check, env->partial_len - env->retake_len,
				(uintptr_t)ec->cr);
		break;
	default:
		break;
	}
	if (rc == -EBUSY) {
		ec->retry = true;
	} else if (rc == -ENOMEM && env->alloc_fail_mode) {
		/* The reserved decision or restore node failed: the request
		 * was refused before staging and no byte was consumed, so
		 * the same range can simply be staged again. */
		faults_disarm();
		env->take_stage_enomem++;
		ec->retry = true;
	} else if (rc) {
		env_fail(env, "%s: stage failed, kind %d rc %d", env->name,
			 ec->cr ? ec->cr->kind : 0, rc);
	}
}

static void conn_next_message(struct econn *ec)
{
	ec->off += HDR_LEN + ec->len;
	ec->have = 0;
	ec->len = 0;
	ec->cr = creq_new(ec, CR_HDR);
	if (ec->cr)
		conn_stage(ec);
	else
		env_fail(ec->env, "%s: out of memory", ec->env->name);
}

static bool holds_reference(struct case_env *env, struct econn *ec)
{
	for (int i = 0; i < env->n_holds; i++)
		if (env->holds[i].cr->ec == ec)
			return true;
	return false;
}

/* After EOF: close once every echo frame of this connection completed. */
static void conn_maybe_close(struct econn *ec)
{
	struct case_env *env = ec->env;

	if (ec->closing || ec->dead || !ec->saw_eof)
		return;
	if (ec->n_send || holds_reference(env, ec))
		return;
	if (ec->cr)
		return;
	if (ec->cr && (ec->cr->kind == CR_CHECK1 || ec->cr->kind == CR_CHECK2))
		return;		/* eof-mid checks still in flight */
	conn_close(ec);
}

/* ---- event dispatch ---- */

static void on_request_event(struct case_env *env, struct dp_event *e)
{
	struct creq *cr = (void *)(uintptr_t)e->tag;
	struct econn *ec = cr->ec;

	if (ec->closing || ec->dead) {
		if (ec->cr == cr)
			ec->cr = NULL;
		if (ec->send_cr == cr)
			ec->send_cr = NULL;
		free(cr);
		return;
	}
	switch (cr->kind) {
	case CR_HDR:
		if (e->res == 0) {			/* clean EOF */
			free(cr);
			ec->cr = NULL;
			ec->saw_eof = true;
			if (env->hold_mode)
				hold_flush(env);
			conn_maybe_close(ec);
			break;
		}
		if (e->res < 0) {
			env_fail(env, "%s: inspect res %d", env->name, e->res);
			free(cr);
			ec->cr = NULL;
			conn_close(ec);
			break;
		}
		ec->have += (uint32_t)e->res;
		if (ec->have < HDR_LEN) {		/* split header */
			env->hdr_copies += (uint32_t)e->res;
			conn_stage(ec);
			break;
		}
		env->hdr_copies += (uint32_t)e->res;
		ec->len = (uint32_t)get_le64(cr->hdr);
		if ((uint64_t)ec->len > (64u << 20)) {
			env_fail(env, "%s: header declares %u bytes",
				 env->name, ec->len);
			conn_close(ec);
			break;
		}
		if (env->alloc_fail_mode) {
			env->msgs_hdr++;
			if (env->msgs_hdr == 1) {
				/* Let the header skip's decision node through,
				 * fail the body take's: dp_take must refuse
				 * synchronously and consume nothing. */
				dp_test_fail_decision = 2;
			} else if (env->msgs_hdr == 2) {
				/* Fail the take's value buffer at admission:
				 * the request is staged and completes with
				 * -ENOMEM, bytes retained. */
				dp_test_fail_admit = 1;
			}
		}
		cr->kind = CR_SKIP;
		cr->body_len = ec->len;
		conn_stage(ec);
		break;
	case CR_SKIP:
		if (e->res != HDR_LEN) {
			env_fail(env, "%s: header skip res %d", env->name,
				 e->res);
			conn_close(ec);
			break;
		}
		cr->kind = CR_TAKE;
		conn_stage(ec);
		break;
	case CR_TAKE:
		if (e->res == (int32_t)ec->len) {
			struct dp_value *v = (void *)(uintptr_t)e->extra[0];

			env->body_total += ec->len;
			if (env->hold_mode || env->parked_mode) {
				cr->held = true;
				if (env->n_holds < MAX_HOLDS) {
					env->holds[env->n_holds].cr = cr;
					env->holds[env->n_holds].v = v;
					env->n_holds++;
				} else {
					env_fail(env, "%s: holds full",
						 env->name);
					dp_value_put(v);
					free(cr);
				}
				ec->cr = NULL;
				conn_next_message(ec); /* keep parsing */
				/* Held values persist until a pressure event or
				 * EOF flushes them: the store must actually
				 * fill, or no admission ever parks. */
				break;
			}
			/*
			 * Admit the echo frame, then keep parsing at once:
			 * a pipelined peer may still be writing while its
			 * earlier replies are queued, so reading must not
			 * wait for the send.
			 */
			ec->pending_v = v;
			cr->kind = CR_SEND;
			ec->send_cr = cr;
			conn_stage_send(ec);
			ec->cr = NULL;
			conn_next_message(ec);
			break;
		}
		if (e->res == -ENODATA && (env->eof_mid || env->restore_mode)) {
			env->take_fail_res = e->res;
			if (!ec->check)
				ec->check = malloc(env->partial_len);
			if (!ec->check) {
				env_fail(env, "%s: check buffer oom",
					 env->name);
				conn_close(ec);
				break;
			}
			ec->cr->kind = CR_CHECK1;
			conn_stage(ec);
			break;
		}
		if (e->res == -ENOMEM && env->alloc_fail_mode) {
			/* Admission failed after staging: the bytes stayed in
			 * the stream, so the same range is retaken. */
			faults_disarm();
			env->take_cqe_enomem++;
			conn_stage(ec);
			break;
		}
		env_fail(env, "%s: take res %d len %u", env->name, e->res,
			 ec->len);
		free(cr);
		if (ec->cr == cr)
			ec->cr = NULL;
		if (ec->send_cr == cr)
			ec->send_cr = NULL;
		conn_close(ec);
		break;
	case CR_SEND:
		ec->n_send--;
		if (e->res != (int32_t)(HDR_LEN + cr->body_len)) {
			env_fail(env, "%s: send res %d want %u", env->name,
				 e->res, HDR_LEN + cr->body_len);
			free(cr);
			if (ec->send_cr == cr)
				ec->send_cr = NULL;
			conn_close(ec);
			break;
		}
		if (!(e->flags & DP_EV_CONSUMED))
			env_fail(env, "%s: last frame not consumed",
				 env->name);
		free(cr);
		if (ec->send_cr == cr)
			ec->send_cr = NULL;
		conn_maybe_close(ec);
		break;
	case CR_CHECK1:
		if (e->res != (int32_t)env->partial_len ||
		    !range_matches(ec->check, 0, env->partial_len, 4242)) {
			env_fail(env, "%s: restored bytes wrong (res %d)",
				 env->name, e->res);
			conn_close(ec);
			break;
		}
		/* restore: prove the retained prefix is retakeable and that
		 * the tail stays inspectable in stream order afterwards */
		ec->cr->kind = env->restore_mode ? CR_RETAKE : CR_CHECK2;
		conn_stage(ec);
		break;
	case CR_CHECK2:
		if (e->res != 0)
			env_fail(env, "%s: expected EOF, got %d", env->name,
				 e->res);
		conn_close(ec);
		break;
	case CR_RETAKE: {
		struct dp_value *v = (void *)(uintptr_t)e->extra[0];

		if (e->res != (int32_t)env->retake_len || !v) {
			env_fail(env, "%s: retake res %d want %u", env->name,
				 e->res, env->retake_len);
			conn_close(ec);
			break;
		}
		ec->retake_v = v;		/* the app's one reference */
		ec->cr->kind = CR_READ;
		conn_stage(ec);
		break;
	}
	case CR_READ:
		if (e->res != (int32_t)env->retake_len ||
		    !range_matches(ec->check, 0, env->retake_len, 4242)) {
			env_fail(env, "%s: retaken bytes wrong (res %d)",
				 env->name, e->res);
			dp_value_put(ec->retake_v);
			ec->retake_v = NULL;
			conn_close(ec);
			break;
		}
		dp_value_put(ec->retake_v);	/* the app releases its ref */
		ec->retake_v = NULL;
		ec->cr->kind = CR_RCHK;
		conn_stage(ec);
		break;
	case CR_RCHK:
		if (e->res != (int32_t)(env->partial_len - env->retake_len) ||
		    !range_matches(ec->check, env->retake_len,
				   env->partial_len - env->retake_len, 4242)) {
			env_fail(env, "%s: retained tail wrong (res %d)",
				 env->name, e->res);
			conn_close(ec);
			break;
		}
		ec->cr->kind = CR_CHECK2;
		conn_stage(ec);
		break;
	default:
		env_fail(env, "%s: event with kind %d", env->name, cr->kind);
		break;
	}
}

static void on_conn_event(struct case_env *env, struct dp_event *e)
{
	struct econn *ec = (void *)(uintptr_t)(e->tag - 1);

	if (!(e->flags & DP_EV_MORE)) {			/* terminal */
		if (!ec->closing)
			env_fail(env, "%s: terminal without close", env->name);
		if (ec->cr) {
			free(ec->cr);
			ec->cr = NULL;
		}
		if (ec->pending_v) {
			dp_value_put(ec->pending_v);
			ec->pending_v = NULL;
		}
		if (ec->retake_v) {
			dp_value_put(ec->retake_v);
			ec->retake_v = NULL;
		}
		if (ec->send_cr) {
			free(ec->send_cr);
			ec->send_cr = NULL;
		}
		dp_conn_free(ec->dc);
		ec->dead = true;		/* freed by run_case */
		env->done++;
		return;
	}
	if (e->flags & DP_EV_PRESSURE) {
		env->pressure_seen++;
		if (env->hold_mode && !env->parked_mode)
			hold_flush(env);
		return;
	}
	if (e->flags & DP_EV_EOF) {
		ec->saw_eof = true;
		if (env->hold_mode && !env->parked_mode)
			hold_flush(env);
		conn_maybe_close(ec);
		return;
	}
	if (e->res == 0) {				/* ready */
		if (!ec->cr) {
			ec->cr = creq_new(ec, CR_HDR);
			if (ec->cr)
				conn_stage(ec);
			else
				env_fail(env, "%s: oom", env->name);
		}
		return;
	}
	env_fail(env, "%s: connection error %d", env->name, e->res);
	conn_close(ec);
}

/* Send every held value (pressure or end-of-stream flush). */
static void hold_flush(struct case_env *env)
{
	int left = 0;
	int rc;

	for (int i = 0; i < env->n_holds; i++) {
		struct hold *h = &env->holds[i];
		struct econn *ec = h->cr->ec;
		struct dp_frame f = { 0 };

		if (ec->dead) {
			dp_value_put(h->v);
			free(h->cr);
			continue;
		}
		if (ec->closing) {
			dp_value_put(h->v);
			free(h->cr);
			continue;
		}
		f.prefix = h->cr->hdr;
		f.prefix_len = HDR_LEN;
		f.value = h->v;
		f.off = 0;
		f.len = (uint32_t)dp_value_len(h->v);
		f.last = true;
		h->cr->kind = CR_SEND;		/* its completion is a send */
		h->cr->body_len = f.len;
		rc = dp_send(ec->dc, &f, (uintptr_t)h->cr);
		if (rc == -EBUSY) {
			env->holds[left++] = *h;
			continue;
		} else if (rc) {
			env_fail(env, "%s: hold send rc %d", env->name, rc);
			dp_value_put(h->v);
			free(h->cr);
			continue;
		}
		ec->n_send++;
	}
	env->n_holds = left;
}

static void on_event(struct case_env *env, struct dp_event *e)
{
	if (getenv("DP_ECHO_TRACE"))
		fprintf(stderr, "ev tag=%llx res=%d flags=%x e0=%llx e1=%llx\n",
			(unsigned long long)e->tag, e->res, e->flags,
			(unsigned long long)e->extra[0],
			(unsigned long long)e->extra[1]);
	if (e->tag == TAG_ACCEPT) {
		if (e->res >= 0) {
			struct econn *ec;

			if (env->accepted >= env->want) {
				close(e->res);
				return;
			}
			ec = calloc(1, sizeof(*ec));
			if (!ec) {
				close(e->res);
				env_fail(env, "%s: accept oom", env->name);
				return;
			}
			ec->env = env;
			if (dp_conn_open(env->dp, e->res,
					 (uintptr_t)ec | 1, &ec->dc)) {
				close(e->res);
				free(ec);
				env_fail(env, "%s: conn_open", env->name);
				return;
			}
			env->conns[env->n_conns++] = ec;
			env->accepted++;
			return;
		}
		if (!(e->flags & DP_EV_MORE))
			return;		/* the multishot accept retired */
		env_fail(env, "%s: accept error %d", env->name, e->res);
		return;
	}
	if (e->tag & 1)
		on_conn_event(env, e);
	else
		on_request_event(env, e);
}

/* ---- parked-take driver (--parked) ---- */

/*
 * Five connections, each with one 1 MiB message against a 3 MiB
 * allowance: takes 1-3 are admitted, takes 4 and 5 park. Then:
 * phase 0: two parked requests exist, hold no memory, two pressure
 *          onsets were reported, and the live budget is exactly the
 *          three admitted values;
 * phase 1: cancel connection 5's parked take: no value may appear;
 * phase 2: release one held value: the sweep must admit the parked
 *          take (FIFO) and let it complete with no new pressure event;
 * phase 4: release the rest and close, so the case can drain.
 */
static void parked_drive(struct case_env *env)
{
	struct dp *dp = env->dp;
	struct dp_stat st;
	struct dp_counters ct;

	if (env->failures)
		return;
	switch (env->park_phase) {
	case 0:
		if (env->takes_staged < 5)
			return;
		dp_stat(dp, &st);
		if (st.objects != 3 || st.bytes_held != 3u << 20) {
			env_fail(env, "%s: parked: objects %u held %llu "
				 "(want 3 / %u)", env->name, st.objects,
				 (unsigned long long)st.bytes_held, 3u << 20);
			return;
		}
		dp_counters(dp, &ct);
		if (ct.pressure_events != 2) {
			env_fail(env, "%s: parked: %llu pressure events "
				 "(want 2)", env->name,
				 (unsigned long long)ct.pressure_events);
			return;
		}
		env->park_phase = 1;
		conn_close(env->conns[4]);	/* cancel a parked take */
		return;
	case 1:
		if (!env->conns[4]->dead)
			return;
		dp_stat(dp, &st);
		if (st.objects != 3) {
			env_fail(env, "%s: parked: cancel created a value "
				 "(objects %u)", env->name, st.objects);
			return;
		}
		if (env->n_holds < 3)
			return;			/* takes 1-3 still filling */
		env->park_phase = 2;
		return;
	case 2:
		/* Release one held value; the sweep runs inside the put. */
		dp_counters(dp, &ct);
		env->park_resume_mark = ct.pressure_events;
		dp_value_put(env->holds[2].v);
		free(env->holds[2].cr);
		env->holds[2] = env->holds[env->n_holds - 1];
		env->n_holds--;
		env->park_phase = 3;
		return;
	case 3:
		dp_counters(dp, &ct);
		if (ct.pressure_events != env->park_resume_mark) {
			env_fail(env, "%s: parked: resume pushed a pressure "
				 "event (%llu)", env->name,
				 (unsigned long long)ct.pressure_events);
			return;
		}
		if (env->n_holds < 3)
			return;			/* resumed take still filling */
		dp_stat(dp, &st);
		if (st.objects != 3 || st.bytes_held != 3u << 20) {
			env_fail(env, "%s: parked: after resume objects %u "
				 "held %llu", env->name, st.objects,
				 (unsigned long long)st.bytes_held);
			return;
		}
		env->park_phase = 4;
		return;
	case 4:
		for (int i = 0; i < env->n_holds; i++) {
			dp_value_put(env->holds[i].v);
			free(env->holds[i].cr);
		}
		env->n_holds = 0;
		for (int i = 0; i < env->n_conns; i++)
			if (!env->conns[i]->dead)
				conn_close(env->conns[i]);
		env->park_phase = 5;
		return;
	default:
		return;
	}
}

/* ---- case runner ---- */

struct case_def {
	const char *name;
	void (*client)(int port);
	uint32_t timeout;		/* seconds */
	bool check_copies, hold_mode, eof_mid;
	bool alloc_fail_mode, restore_mode, parked_mode;
	uint32_t partial_len;
	int want;			/* accepted connections; 0 = 1 */
	uint64_t mem, headroom, reserve, high, low;
	uint32_t rx_buf;
};

static int run_case(const struct case_def *def)
{
	struct case_env env = { 0 };
	struct dp_cfg cfg = { 0 };
	struct dp_event ev[32];
	pid_t client;
	int port, listen_fd, status = 0, rc = 0, i;
	struct dp *dp;
	struct dp_counters ct;
	int target;

	listen_fd = tcp_listen(&port);
	if (listen_fd < 0) {
		fprintf(stderr, "FAIL %s: listen setup\n", def->name);
		return 1;
	}
	client = fork();
	if (client < 0) {
		close(listen_fd);
		fprintf(stderr, "FAIL %s: fork\n", def->name);
		return 1;
	}
	if (client == 0) {
		close(listen_fd);
		signal(SIGPIPE, SIG_IGN);
		def->client(port);
		_exit(1);		/* clients _exit themselves */
	}

	cfg.backend = DP_BACKEND_COPY;
	cfg.mem = def->mem;
	cfg.compact_headroom = def->headroom;
	cfg.reply_reserve = def->reserve;
	cfg.high_watermark = def->high;
	cfg.low_watermark = def->low;
	cfg.rx_buf = def->rx_buf;
	if (dp_open(&cfg, &dp)) {
		fprintf(stderr, "FAIL %s: dp_open\n", def->name);
		kill(client, SIGKILL);
		waitpid(client, &status, 0);
		close(listen_fd);
		return 1;
	}
	env.name = def->name;
	env.dp = dp;
	env.want = def->want ? def->want :
		   (!strcmp(def->name, "many") ? MANY_CONNS : 1);
	env.check_copies = def->check_copies;
	env.hold_mode = def->hold_mode;
	env.eof_mid = def->eof_mid;
	env.alloc_fail_mode = def->alloc_fail_mode;
	env.restore_mode = def->restore_mode;
	env.parked_mode = def->parked_mode;
	env.partial_len = def->partial_len;
	env.retake_len = def->partial_len / 2;

	if (dp_accept(dp, listen_fd, TAG_ACCEPT)) {
		fprintf(stderr, "FAIL %s: dp_accept\n", def->name);
		env.failures++;
		goto out;
	}

	alarm(def->timeout);
	for (;;) {
		int n;

		target = env.failures ? env.n_conns : env.want;
		if (env.done >= target)
			break;
		n = dp_reap(dp, ev, 32, true);
		if (n < 0) {
			env_fail(&env, "%s: reap %d", def->name, n);
			break;
		}
		for (i = 0; i < n; i++)
			on_event(&env, &ev[i]);
		for (i = 0; i < env.n_conns; i++) {
			struct econn *ec = env.conns[i];

			if (!ec->dead && !ec->closing) {
				if (ec->retry)
					conn_stage(ec);
				if (ec->retry_send)
					conn_stage_send(ec);
			}
		}
		if (env.parked_mode)
			parked_drive(&env);
		if (env.failures)
			for (i = 0; i < env.n_conns; i++)
				if (!env.conns[i]->dead &&
				    !env.conns[i]->closing)
					conn_close(env.conns[i]);
	}
	alarm(0);

	if (def->eof_mid && env.take_fail_res != -ENODATA)
		env_fail(&env, "%s: take did not fail with ENODATA (%d)",
			 def->name, env.take_fail_res);

	if (env.check_copies) {
		dp_counters(dp, &ct);
		if (ct.copy_value_bytes != env.body_total)
			env_fail(&env, "%s: copy_value_bytes %llu != %llu",
				 def->name,
				 (unsigned long long)ct.copy_value_bytes,
				 (unsigned long long)env.body_total);
		if (ct.copy_inspect_bytes != env.hdr_copies)
			env_fail(&env, "%s: copy_inspect_bytes %llu != %llu",
				 def->name,
				 (unsigned long long)ct.copy_inspect_bytes,
				 (unsigned long long)env.hdr_copies);
	}
	if (def->hold_mode) {
		struct dp_stat st;

		dp_stat(dp, &st);
		if (!env.pressure_seen)
			env_fail(&env, "%s: no pressure event", def->name);
		if (st.bytes_held)
			env_fail(&env, "%s: %llu bytes still held",
				 def->name,
				 (unsigned long long)st.bytes_held);
	}
	if (def->alloc_fail_mode) {
		struct dp_counters ct;

		dp_counters(dp, &ct);
		if (env.take_stage_enomem != 1 || env.take_cqe_enomem != 1)
			env_fail(&env, "%s: enomem paths %d/%d (want 1/1)",
				 def->name, env.take_stage_enomem,
				 env.take_cqe_enomem);
		if (ct.values_created != 2 || ct.values_released != 2)
			env_fail(&env, "%s: values %llu/%llu (want 2/2)",
				 def->name,
				 (unsigned long long)ct.values_created,
				 (unsigned long long)ct.values_released);
	}
	if (def->parked_mode) {
		struct dp_counters ct;

		dp_counters(dp, &ct);
		if (ct.values_created != 4)
			env_fail(&env, "%s: %llu values created (want 4: the "
				 "canceled parked take creates none)",
				 def->name,
				 (unsigned long long)ct.values_created);
		if (ct.values_released != ct.values_created)
			env_fail(&env, "%s: %llu of %llu values released",
				 def->name,
				 (unsigned long long)ct.values_released,
				 (unsigned long long)ct.values_created);
	}

out:
	faults_disarm();
	/* Drain before dp_close: collect the accepted connections' remaining
	 * completions and their terminal events, so every application-owned
	 * value reference (a take not yet sent, a held value) is released by
	 * the application. dp_close must never be the one dropping them. */
	alarm(def->timeout);
	for (;;) {
		int all_dead = 1, n;

		for (i = 0; i < env.n_conns; i++)
			if (!env.conns[i]->dead)
				conn_close(env.conns[i]);
		if (!env.n_conns)
			break;
		for (i = 0; i < env.n_conns; i++)
			if (!env.conns[i]->dead)
				all_dead = 0;
		if (all_dead)
			break;
		n = dp_reap(dp, ev, 32, true);
		if (n < 0) {
			env_fail(&env, "%s: drain reap %d", def->name, n);
			break;
		}
		for (i = 0; i < n; i++)
			on_event(&env, &ev[i]);
	}
	alarm(0);
	for (i = 0; i < env.n_conns; i++) {
		struct econn *ec = env.conns[i];

		/* Residual references the drain could not complete; with
		 * dp_send's contract a failed staging left them to us. */
		if (ec->pending_v) {
			dp_value_put(ec->pending_v);
			ec->pending_v = NULL;
		}
		if (ec->retake_v) {
			dp_value_put(ec->retake_v);
			ec->retake_v = NULL;
		}
	}
	for (i = 0; i < env.n_holds; i++) {	/* the caller releases first */
		dp_value_put(env.holds[i].v);
		free(env.holds[i].cr);
	}
	env.n_holds = 0;
	dp_close(dp);
	for (i = 0; i < env.n_conns; i++) {	/* dp_close freed the dp side */
		free(env.conns[i]->cr);
		free(env.conns[i]->send_cr);
		free(env.conns[i]->check);
		free(env.conns[i]);
	}
	close(listen_fd);

	if (waitpid(client, &status, 0) < 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status)) {
		fprintf(stderr, "client status: %#x exited=%d code=%d sig=%d\n",
			status, WIFEXITED(status),
			WIFEXITED(status) ? WEXITSTATUS(status) : -1,
			WIFSIGNALED(status) ? WTERMSIG(status) : 0);
		if (!env.failures)
			env_fail(&env, "%s: client failed", def->name);
		rc = 1;
	}
	if (env.failures) {
		printf("FAIL %s: %s\n", def->name,
		       env.why[0] ? env.why : "unknown");
		return 1;
	}
	printf("PASS %s\n", def->name);
	return rc;
}

int main(int argc, char **argv)
{
	const uint64_t M = 1u << 20;
	const uint64_t allowance = 8 * M - 2 * 512 * 1024;
	const uint64_t parked_allowance = 4 * M - 2 * 512 * 1024;

	setvbuf(stdout, NULL, _IONBF, 0);
	{	/* the server and the client each hold MANY_CONNS descriptors at once */
		struct rlimit rl;

		if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur < rl.rlim_max) {
			rl.rlim_cur = rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 65536 ? 65536 : rl.rlim_max;
			setrlimit(RLIMIT_NOFILE, &rl);
		}
	}
	struct case_def defs[] = {
		{ .name = "basic", .client = cl_basic, .timeout = 60,
		  .check_copies = true },
		{ .name = "pipelined", .client = cl_pipelined, .timeout = 60,
		  .check_copies = true },
		{ .name = "split", .client = cl_split, .timeout = 120,
		  .check_copies = true },
		{ .name = "large", .client = cl_large, .timeout = 300,
		  .check_copies = true },
		{ .name = "eof-mid", .client = cl_eof_mid, .timeout = 60,
		  .eof_mid = true, .partial_len = 30000 },
		{ .name = "order", .client = cl_order, .timeout = 60,
		  .check_copies = true },
		{ .name = "many", .client = cl_many, .timeout = 300,
		  .check_copies = true, .rx_buf = 64u << 10,
		  .want = MANY_CONNS },
		{ .name = "pressure", .client = cl_pressure, .timeout = 300,
		  .check_copies = true, .hold_mode = true,
		  .mem = 8 * M, .headroom = 512 * 1024,
		  .reserve = 512 * 1024,
		  .high = (allowance * 9 / 10) & ~4095ull,
		  .low = (allowance * 4 / 5) & ~4095ull },
		{ .name = "alloc-fail", .client = cl_alloc_fail, .timeout = 60,
		  .check_copies = true, .alloc_fail_mode = true },
		{ .name = "restore", .client = cl_restore, .timeout = 60,
		  .restore_mode = true, .partial_len = 300, .want = 2 },
		{ .name = "parked", .client = cl_parked, .timeout = 120,
		  .parked_mode = true, .want = 5,
		  .mem = 4 * M, .headroom = 512 * 1024,
		  .reserve = 512 * 1024,
		  .high = (parked_allowance * 9 / 10) & ~4095ull,
		  .low = (parked_allowance * 4 / 5) & ~4095ull },
	};
	enum { NDEFS = sizeof(defs) / sizeof(defs[0]) };
	bool want[NDEFS] = { 0 };
	bool all = false;
	int selected = 0, failed = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: dp_echo --backend copy [--all | "
			"--basic --pipelined --split --large --eof-mid "
			"--order --many --pressure --alloc-fail --restore "
			"--parked]\n");
		return 2;
	}
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--backend")) {
			if (i + 1 >= argc || strcmp(argv[i + 1], "copy")) {
				fprintf(stderr, "dp_echo: only the copy "
					"backend is built (W1)\n");
				return 2;
			}
			i++;
		} else if (!strcmp(argv[i], "--all")) {
			all = true;
		} else {
			int j;

			for (j = 0; j < NDEFS; j++)
				if (!strcmp(argv[i] + 2, defs[j].name))
					break;
			if (j >= NDEFS || argv[i][0] != '-' ||
			    argv[i][1] != '-') {
				fprintf(stderr, "dp_echo: unknown case %s\n",
					argv[i]);
				return 2;
			}
			want[j] = true;
		}
	}

	for (int j = 0; j < NDEFS; j++) {
		if (!(all || want[j]))
			continue;
		selected++;
		if (run_case(&defs[j]))
			failed++;
	}
	if (!selected) {
		fprintf(stderr, "dp_echo: no case selected\n");
		return 2;
	}
	printf("# Totals: pass:%d fail:%d\n", selected - failed, failed);
	return failed ? 1 : 0;
}
