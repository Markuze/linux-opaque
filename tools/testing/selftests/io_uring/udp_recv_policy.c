// SPDX-License-Identifier: GPL-2.0
/* Owner-lab test: existing AppArmor profile must deny UDP receive with EACCES.
 * No policy is installed here. Enter the profile only after normal setup.
 * Parent control verifies that neither denied receive consumed its datagram.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/io_uring/opaque.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct ring {
	int fd;
	struct io_uring_sqe *sqes;
	unsigned int *sq_tail, *sq_mask, *array, *cq_head, *cq_tail, *cq_mask;
	char *cqes;
	int collector_terminal, collector_result;
};

static void require(int ok, const char *what)
{
	if (!ok) {
		fprintf(stderr, "FAIL %s (errno %d)\n", what, errno);
		exit(1);
	}
}

static void ring_init(struct ring *r)
{
	struct io_uring_params p = { .flags = IORING_SETUP_CQE32 |
		IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN };
	size_t sq_len, cq_len;
	char *sq, *cq;

	memset(r, 0, sizeof(*r));
	r->fd = syscall(__NR_io_uring_setup, 8, &p);
	require(r->fd >= 0, "io_uring_setup");
	sq_len = p.sq_off.array + p.sq_entries * sizeof(unsigned int);
	cq_len = p.cq_off.cqes + p.cq_entries * 32;
	if (p.features & IORING_FEAT_SINGLE_MMAP) {
		if (sq_len < cq_len)
			sq_len = cq_len;
		cq_len = sq_len;
	}
	sq = mmap(NULL, sq_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_SQ_RING);
	cq = p.features & IORING_FEAT_SINGLE_MMAP ? sq :
		mmap(NULL, cq_len, PROT_READ | PROT_WRITE, MAP_SHARED,
		     r->fd, IORING_OFF_CQ_RING);
	r->sqes = mmap(NULL, p.sq_entries * sizeof(*r->sqes), PROT_READ | PROT_WRITE,
			MAP_SHARED, r->fd, IORING_OFF_SQES);
	require(sq != MAP_FAILED && cq != MAP_FAILED && r->sqes != MAP_FAILED, "ring mmap");
	r->sq_tail = (void *)(sq + p.sq_off.tail);
	r->sq_mask = (void *)(sq + p.sq_off.ring_mask);
	r->array = (void *)(sq + p.sq_off.array);
	r->cq_head = (void *)(cq + p.cq_off.head);
	r->cq_tail = (void *)(cq + p.cq_off.tail);
	r->cq_mask = (void *)(cq + p.cq_off.ring_mask);
	r->cqes = cq + p.cq_off.cqes;
}

static void submit(struct ring *r, const struct io_uring_sqe *sqe)
{
	unsigned int tail = *r->sq_tail, index = tail & *r->sq_mask;

	r->sqes[index] = *sqe;
	r->array[index] = index;
	__atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
	require(syscall(__NR_io_uring_enter, r->fd, 1, 0, 0, NULL, 0) == 1, "submit");
}

static int completion(struct ring *r, uint64_t id, uint64_t *extra)
{
	for (;;) {
		while (*r->cq_head == __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE))
			require(syscall(__NR_io_uring_enter, r->fd, 0, 1,
					IORING_ENTER_GETEVENTS, NULL, 0) >= 0, "CQE wait");
		unsigned int head = *r->cq_head;
		struct io_uring_cqe *cqe = (void *)(r->cqes + (head & *r->cq_mask) * 32);
		int result = cqe->res;
		uint64_t user_data = cqe->user_data;

		if (user_data == 1 && !(cqe->flags & IORING_CQE_F_MORE)) {
			r->collector_terminal = 1;
			r->collector_result = result;
		}
		if (extra)
			memcpy(extra, (char *)cqe + 16, sizeof(*extra));
		__atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
		if (user_data == id)
			return result;
	}
}

static void denied_child(int fd, const char *profile)
{
	struct ring r;
	struct io_uring_opaque_config cfg = {
		.hard_limit = 16U << 20, .compact_headroom = 1U << 20,
		.max_object_size = 65507,
	};
	struct io_uring_opaque_register reg = {
		.size = sizeof(reg), .fd = -1, .config = (uintptr_t)&cfg,
		.config_size = sizeof(cfg),
	};
	struct io_uring_opaque_datagram meta = { .size = sizeof(meta) };
	struct io_uring_sqe sqe = { .opcode = IORING_OP_OPAQUE_COLLECT,
		.fd = fd, .user_data = 1 };
	char command[512], byte;
	uint64_t token;
	int attr, n;

	alarm(10);
	ring_init(&r);
	require(syscall(__NR_io_uring_register, r.fd, IORING_REGISTER_OPAQUE_STORE,
			&reg, 1) >= 0, "plain store CREATE");
	sqe.opaque_store_id = reg.store_id;
	submit(&r, &sqe);
	require(completion(&r, 1, &token) == 0 && token, "UDP claim");
	n = snprintf(command, sizeof(command), "changeprofile %s", profile);
	require(n > 0 && n < (int)sizeof(command), "profile name length");
	attr = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
	require(attr >= 0, "AppArmor profile transition open");
	require(write(attr, command, n) == n, "AppArmor profile transition");
	close(attr);
	errno = 0;
	require(recv(fd, &byte, 1, MSG_DONTWAIT) == -1 && errno == EACCES,
		"ordinary receive denial control");
	sqe = (struct io_uring_sqe) {
		.opcode = IORING_OP_OPAQUE_OBJ, .fd = -1, .user_data = 2,
		.ioprio = IORING_OPAQUE_RECV_DATAGRAM, .opaque_store_id = reg.store_id,
		.addr = token, .addr3 = (uintptr_t)&meta, .len = sizeof(meta),
	};
	submit(&r, &sqe);
	require(completion(&r, 2, NULL) == -EACCES, "named receive denial");
	sqe = (struct io_uring_sqe) { .opcode = IORING_OP_OPAQUE_OBJ, .fd = -1,
		.user_data = 3, .ioprio = IORING_OPAQUE_STREAM_CLOSE,
		.opaque_store_id = reg.store_id, .addr = token };
	submit(&r, &sqe);
	require(completion(&r, 3, NULL) == 0, "release claim");
	close(r.fd);
	_exit(0);
}

static void authorized_capture(void)
{
	struct ring r;
	struct io_uring_opaque_config cfg = {
		.hard_limit = 4U << 20, .compact_headroom = 1U << 20,
		.max_object_size = 4096,
	};
	struct io_uring_opaque_register reg = { .size = sizeof(reg), .fd = -1,
		.config = (uintptr_t)&cfg, .config_size = sizeof(cfg) };
	struct sockaddr_in dst = { .sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK) }, src = dst, peer = {};
	struct sockaddr_in expected;
	struct io_uring_opaque_datagram meta = { .size = sizeof(meta) };
	unsigned char payload[257], ordinary[257], object[257];
	struct iovec iov = { .iov_base = ordinary, .iov_len = sizeof(ordinary) };
	struct msghdr msg = { .msg_name = &peer, .msg_namelen = sizeof(peer),
		.msg_iov = &iov, .msg_iovlen = 1 };
	struct io_uring_sqe sqe;
	const char *rewrite = getenv("UDP_EXPECT_PEER");
	socklen_t addrlen = sizeof(dst);
	uint64_t token = 0, handle = 0;
	int fd, tx;

	alarm(10);
	for (unsigned int i = 0; i < sizeof(payload); i++)
		payload[i] = (unsigned char)(i * 131U + 17U);
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	tx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	require(fd >= 0 && tx >= 0, "authorized sockets");
	require(bind(fd, (struct sockaddr *)&dst, sizeof(dst)) == 0, "control bind");
	require(getsockname(fd, (struct sockaddr *)&dst, &addrlen) == 0, "control tuple");
	require(bind(tx, (struct sockaddr *)&src, sizeof(src)) == 0, "sender bind");
	addrlen = sizeof(src);
	require(getsockname(tx, (struct sockaddr *)&src, &addrlen) == 0, "sender tuple");
	expected = src;
	if (rewrite) {
		char value[64], *colon, *end;
		unsigned long port;

		require(strlen(rewrite) < sizeof(value), "expected transformed peer length");
		strcpy(value, rewrite);
		colon = strrchr(value, ':');
		require(!!colon, "expected IPv4:port");
		*colon++ = 0;
		port = strtoul(colon, &end, 10);
		require(*colon && !*end && port > 0 && port <= 65535, "expected transformed port");
		require(inet_pton(AF_INET, value, &expected.sin_addr) == 1,
			"expected transformed IPv4");
		expected.sin_port = htons((uint16_t)port);
		require(expected.sin_addr.s_addr != src.sin_addr.s_addr ||
			expected.sin_port != src.sin_port, "rewrite must differ from raw sender");
	}
	require(sendto(tx, payload, sizeof(payload), 0, (struct sockaddr *)&dst,
		       sizeof(dst)) == (ssize_t)sizeof(payload), "ordinary control send");
	require(recvmsg(fd, &msg, MSG_DONTWAIT) == (ssize_t)sizeof(payload),
		"ordinary control recvmsg");
	require(!memcmp(ordinary, payload, sizeof(payload)), "ordinary bytes");
	require(msg.msg_namelen == sizeof(peer) && peer.sin_family == AF_INET &&
		peer.sin_addr.s_addr == expected.sin_addr.s_addr &&
		peer.sin_port == expected.sin_port,
		"ordinary peer equals explicit expected peer");
	close(fd);
	/* Same network namespace, sender FD/source and destination tuple, sequentially. */
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	require(fd >= 0 && bind(fd, (struct sockaddr *)&dst, sizeof(dst)) == 0,
		"matched named socket");
	ring_init(&r);
	require(syscall(__NR_io_uring_register, r.fd, IORING_REGISTER_OPAQUE_STORE,
			&reg, 1) >= 0, "authorized plain store");
	sqe = (struct io_uring_sqe) { .opcode = IORING_OP_OPAQUE_COLLECT,
		.fd = fd, .user_data = 1, .opaque_store_id = reg.store_id };
	submit(&r, &sqe);
	require(completion(&r, 1, &token) == 0 && token, "authorized COLLECT");
	require(sendto(tx, payload, sizeof(payload), 0, (struct sockaddr *)&dst,
		       sizeof(dst)) == (ssize_t)sizeof(payload), "matched named send");
	sqe = (struct io_uring_sqe) { .opcode = IORING_OP_OPAQUE_OBJ, .fd = -1,
		.user_data = 2, .ioprio = IORING_OPAQUE_RECV_DATAGRAM,
		.opaque_store_id = reg.store_id, .addr = token,
		.addr3 = (uintptr_t)&meta, .len = sizeof(meta) };
	submit(&r, &sqe);
	require(completion(&r, 2, &handle) == (int)sizeof(payload) && handle,
		"authorized capture");
	require(meta.size == sizeof(meta) && !meta.reserved &&
		meta.peer_addr == peer.sin_addr.s_addr && meta.peer_port == peer.sin_port &&
		meta.peer_addr == expected.sin_addr.s_addr && meta.peer_port == expected.sin_port &&
		meta.local_addr == dst.sin_addr.s_addr && meta.local_port == dst.sin_port &&
		meta.copied_bytes + meta.retained_bytes == sizeof(payload), "exact datagram metadata");
	sqe.ioprio = IORING_OPAQUE_READ_OBJECT;
	sqe.user_data = 3;
	sqe.addr = handle;
	sqe.addr3 = (uintptr_t)object;
	sqe.len = sizeof(object);
	submit(&r, &sqe);
	require(completion(&r, 3, NULL) == (int)sizeof(object), "READ_OBJECT");
	require(!memcmp(object, payload, sizeof(payload)), "every object byte");
	sqe.ioprio = IORING_OPAQUE_FREE;
	sqe.user_data = 4;
	sqe.addr3 = 0;
	sqe.len = 0;
	submit(&r, &sqe);
	require(completion(&r, 4, NULL) == 0, "FREE");
	sqe.ioprio = IORING_OPAQUE_STREAM_CLOSE;
	sqe.user_data = 5;
	sqe.addr = token;
	submit(&r, &sqe);
	require(completion(&r, 5, NULL) == 0, "authorized close");
	if (!r.collector_terminal)
		(void)completion(&r, 1, NULL);
	require(r.collector_terminal && r.collector_result == -ECANCELED, "collector drained");
	close(fd);
	close(tx);
	close(r.fd);
	puts("PASS: authorized capture, exact metadata, READ_OBJECT bytes, FREE/close/drain");
	puts(rewrite ? "PASS: explicit transformed peer matches ordinary matched-tuple control" :
		"PREREQUISITE MISSING: UDP_EXPECT_PEER and reviewed cgroup rewrite fixture; rewrite unqualified");
	fflush(stdout);
}

int main(int argc, char **argv)
{
	struct sockaddr_in addr = { .sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	static const char payload[] = "bounded UDP policy control";
	char result[sizeof(payload)] = {};
	socklen_t len = sizeof(addr);
	int fd, tx, status;
	pid_t child;

	require(argc <= 2, "usage: udp_recv_policy [existing-deny-profile]");
	child = fork();
	require(child >= 0, "positive fork");
	if (!child) {
		authorized_capture();
		_exit(0);
	}
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status),
		"authorized child results");
	if (argc == 1) {
		puts("PREREQUISITE MISSING: optional reviewed AppArmor denial fixture; denial unqualified");
		return 4; /* Positive-only coverage is not a full policy PASS. */
	}
	alarm(15);
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	tx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	require(fd >= 0 && tx >= 0, "ordinary sockets");
	require(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
	require(getsockname(fd, (struct sockaddr *)&addr, &len) == 0, "getsockname");
	require(sendto(tx, payload, sizeof(payload), 0, (struct sockaddr *)&addr,
		       sizeof(addr)) == sizeof(payload), "queue ordinary datagram");
	child = fork();
	require(child >= 0, "fork");
	if (!child)
		denied_child(fd, argv[1]);
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status),
		"denied child results");
	require(recv(fd, result, sizeof(result), MSG_DONTWAIT) == sizeof(payload),
		"denial left complete datagram queued");
	require(!memcmp(result, payload, sizeof(payload)), "ordinary receive success control");
	close(tx);
	close(fd);
	puts("PASS: ordinary and named denial; queue preserved; ordinary success");
	if (!getenv("UDP_EXPECT_PEER")) {
		puts("INCOMPLETE: rewrite fixture missing; no full policy PASS");
		return 4;
	}
	puts("PASS: full positive, transformed-peer and denial policy coverage");
	return 0;
}
