/* SPDX-License-Identifier: MIT */
/* One-worker IPv4 UDP relay. No QUIC termination. */
#include "fb_udp_copy.h"
#include "fb_udp_named.h"
#include "fb_common.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UDP_FLOW_LIMIT 64U
#define UDP_UPSTREAM_LIMIT 2U
#define UDP_CANCEL_TAG 3U

struct udp_options {
	struct sockaddr_in listen, upstream[UDP_UPSTREAM_LIMIT], clients[UDP_FLOW_LIMIT];
	struct in_addr egress;
	unsigned int n_upstream, n_clients, flows, rx_size, quiet_ms, drain_ms;
	unsigned int audit_timeout_ms;
	int audit_fd;
	enum fb_udp_route_mode route;
	bool have_listen, have_egress, have_backend, named;
};

struct udp_runtime_slot {
	struct fb_udp_copy packet;
	struct fb_udp_named named;
	struct fb_udp_slot cancel;
	struct sockaddr_in send_to, local;
	int fd, send_fd;
	unsigned int flow;
	uint32_t flow_generation;
	uint64_t retry_after;
	unsigned int retry_count;
	bool sending_to, has_ref, cancel_requested, head_pressure;
};

struct udp_runtime {
	struct udp_options o;
	struct ring ring;
	struct fb_udp_flow flows[UDP_FLOW_LIMIT];
	struct fb_udp_flow_table table;
	struct sockaddr_in flow_client[UDP_FLOW_LIMIT];
	uint64_t flow_bytes[UDP_FLOW_LIMIT][2], flow_packets[UDP_FLOW_LIMIT][2];
	struct udp_runtime_slot slot[UDP_FLOW_LIMIT + 1];
	unsigned char *storage;
	struct fb_counters ct;
	unsigned int slots, admitted, stage_cursor;
	uint32_t store;
	uint64_t rx[2], trunc, unauthorized, full, mismatch, draining_drop, late_drop;
	uint64_t rx_error, tx_error, cancel_error, transient, overflow_seen;
	uint64_t named_copied, named_retained, named_oversize, named_unsupported, named_unreadable, named_checksum;
	bool draining, quiescing, failed;
	uint64_t drain_start, activity, cancel_start;
};

static volatile sig_atomic_t udp_signals;

static void udp_signal(int sig)
{
	(void)sig;
	if (udp_signals < 2)
		udp_signals++;
}

static void usage(FILE *f)
{
	fprintf(f, "usage: fb_udp --backend copy|named --listen IP:PORT --egress-ip IP\n"
		"              --upstream IP:PORT [--upstream IP:PORT] --client IP:PORT ...\n"
		"              [--route hash|prefix] [--flows N] [--rx-size N]\n"
		"              [--quiet-ms N] [--drain-ms N] [--audit-fd FD] [--audit-timeout-ms N]\n"
		"Clients must keep their distinct source ports exclusive for the run.\n"
		"Stop production first, then SIGTERM the relay for bounded quiet/drain.\n");
}

static int parse_uint(const char *s, unsigned int min, unsigned int max, unsigned int *out)
{
	char *end;
	unsigned long n;

	if (!s || !*s || *s == '-')
		return -EINVAL;
	errno = 0;
	n = strtoul(s, &end, 10);
	if (errno || *end || n < min || n > max)
		return -EINVAL;
	*out = (unsigned int)n;
	return 0;
}

static int parse_address(const char *s, struct sockaddr_in *a, bool allow_zero)
{
	char ip[INET_ADDRSTRLEN];
	const char *colon = s ? strrchr(s, ':') : NULL;
	unsigned int port;
	size_t n;

	if (!colon || !(n = (size_t)(colon - s)) || n >= sizeof(ip) ||
	    parse_uint(colon + 1, allow_zero ? 0 : 1, 65535, &port))
		return -EINVAL;
	memcpy(ip, s, n);
	ip[n] = 0;
	*a = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
	if (inet_pton(AF_INET, ip, &a->sin_addr) != 1 || !a->sin_addr.s_addr ||
	    IN_MULTICAST(ntohl(a->sin_addr.s_addr)) || a->sin_addr.s_addr == INADDR_BROADCAST)
		return -EINVAL;
	return 0;
}

static bool same_addr(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
	return a->sin_family == AF_INET && b->sin_family == AF_INET &&
	       a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}

static int options(int argc, char **argv, struct udp_options *o)
{
	*o = (struct udp_options){ .flows = 64, .rx_size = FB_UDP_MAX_PAYLOAD,
		.quiet_ms = 200, .drain_ms = 5000, .route = FB_UDP_ROUTE_HASH,
		.audit_fd = -1, .audit_timeout_ms = 10000 };
	for (int i = 1; i < argc; i++) {
		const char *arg = argv[i], *v;

		if (!strcmp(arg, "--help")) {
			usage(stdout);
			return 1;
		}
		if (i + 1 >= argc)
			return -EINVAL;
		v = argv[++i];
		if (!strcmp(arg, "--backend")) {
			if (o->have_backend || (strcmp(v, "copy") && strcmp(v, "named")))
				return -EOPNOTSUPP;
			o->named = !strcmp(v, "named");
			o->have_backend = true;
		} else if (!strcmp(arg, "--listen")) {
			if (o->have_listen || parse_address(v, &o->listen, true))
				return -EINVAL;
			o->have_listen = true;
		} else if (!strcmp(arg, "--egress-ip")) {
			if (o->have_egress || inet_pton(AF_INET, v, &o->egress) != 1 ||
			    !o->egress.s_addr || IN_MULTICAST(ntohl(o->egress.s_addr)) ||
			    o->egress.s_addr == INADDR_BROADCAST)
				return -EINVAL;
			o->have_egress = true;
		} else if (!strcmp(arg, "--upstream")) {
			if (o->n_upstream == UDP_UPSTREAM_LIMIT ||
			    parse_address(v, &o->upstream[o->n_upstream], false))
				return -EINVAL;
			o->n_upstream++;
		} else if (!strcmp(arg, "--client")) {
			if (o->n_clients == UDP_FLOW_LIMIT ||
			    parse_address(v, &o->clients[o->n_clients], false))
				return -EINVAL;
			for (unsigned int j = 0; j < o->n_clients; j++)
				if (same_addr(&o->clients[j], &o->clients[o->n_clients]))
					return -EINVAL;
			o->n_clients++;
		} else if (!strcmp(arg, "--route")) {
			if (!strcmp(v, "hash"))
				o->route = FB_UDP_ROUTE_HASH;
			else if (!strcmp(v, "prefix"))
				o->route = FB_UDP_ROUTE_PREFIX;
			else
				return -EINVAL;
		} else if (!strcmp(arg, "--flows")) {
			if (parse_uint(v, 1, UDP_FLOW_LIMIT, &o->flows))
				return -EINVAL;
		} else if (!strcmp(arg, "--rx-size")) {
			if (parse_uint(v, 1, FB_UDP_MAX_PAYLOAD, &o->rx_size))
				return -EINVAL;
		} else if (!strcmp(arg, "--quiet-ms")) {
			if (parse_uint(v, 1, 60000, &o->quiet_ms))
				return -EINVAL;
		} else if (!strcmp(arg, "--drain-ms")) {
			if (parse_uint(v, 1, 60000, &o->drain_ms))
				return -EINVAL;
		} else if (!strcmp(arg, "--audit-fd")) {
			unsigned int fd;

			if (o->audit_fd >= 0 || parse_uint(v, 0, 1024, &fd))
				return -EINVAL;
			o->audit_fd = (int)fd;
		} else if (!strcmp(arg, "--audit-timeout-ms")) {
			if (parse_uint(v, 1, 60000, &o->audit_timeout_ms))
				return -EINVAL;
		} else {
			return -EINVAL;
		}
	}
	if (!o->have_backend || !o->have_listen || !o->have_egress ||
	    !o->n_upstream || !o->n_clients || o->drain_ms < o->quiet_ms ||
	    (o->named && o->rx_size != FB_UDP_MAX_PAYLOAD) ||
	    (o->route == FB_UDP_ROUTE_PREFIX && o->n_upstream != 2))
		return -EINVAL;
	if (o->n_upstream == 2 && same_addr(&o->upstream[0], &o->upstream[1]))
		return -EINVAL;
	return 0;
}

static int udp_socket(const struct sockaddr_in *bind_to, const struct sockaddr_in *peer)
{
	int fd, off = 0, gro = -1;
	socklen_t len = sizeof(gro);
	int rc;

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, IPPROTO_UDP, UDP_GRO, &off, sizeof(off)) ||
	    getsockopt(fd, IPPROTO_UDP, UDP_GRO, &gro, &len))
		goto sys_error;
	if (gro || len != sizeof(gro)) {
		rc = -EOPNOTSUPP;
		goto fail;
	}
	if (bind(fd, (const struct sockaddr *)bind_to, sizeof(*bind_to)) ||
	    (peer && connect(fd, (const struct sockaddr *)peer, sizeof(*peer))))
		goto sys_error;
	return fd;
sys_error:
	rc = -errno;
fail:
	close(fd);
	return rc;
}

static bool allowed(const struct udp_runtime *u, const struct sockaddr_in *client)
{
	for (unsigned int i = 0; i < u->o.n_clients; i++)
		if (same_addr(&u->o.clients[i], client))
			return true;
	return false;
}

static bool active_flow(const struct udp_runtime *u, const struct fb_udp_key *key)
{
	for (unsigned int i = 0; i < u->o.flows; i++) {
		const struct fb_udp_flow *f = &u->flows[i];

		if (f->active && f->key.peer_addr == key->peer_addr && f->key.peer_port == key->peer_port &&
		    f->key.local_addr == key->local_addr && f->key.local_port == key->local_port &&
		    f->key.protocol == key->protocol)
			return true;
	}
	return false;
}

static const struct sockaddr_in *packet_peer(const struct udp_runtime *u,
					    const struct udp_runtime_slot *s)
{
	return u->o.named ? &s->named.peer : &s->packet.peer;
}

static uint32_t packet_length(const struct udp_runtime *u, const struct udp_runtime_slot *s)
{
	return u->o.named ? s->named.length : (uint32_t)s->packet.length;
}

static int packet_drop(const struct udp_runtime *u, struct udp_runtime_slot *s)
{
	return u->o.named ? fb_udp_named_drop(&s->named) : fb_udp_copy_drop(&s->packet);
}

/* A received packet owns its buffer or handle until terminal send/FREE. */
static int route_packet(struct udp_runtime *u, unsigned int index)
{
	struct udp_runtime_slot *s = &u->slot[index];
	const struct sockaddr_in *peer = packet_peer(u, s);
	uint32_t length = packet_length(u, s);
	struct fb_udp_flow *flow;
	size_t fi;
	bool created;
	int rc;

	if (u->o.named && !same_addr(&s->named.local, &s->local))
		return -EPROTO;
	if (!index) {
		struct fb_udp_key key = { .peer_addr = peer->sin_addr.s_addr,
			.peer_port = peer->sin_port, .local_addr = u->o.listen.sin_addr.s_addr,
			.local_port = u->o.listen.sin_port, .protocol = IPPROTO_UDP };
		int selector = -1;

		if (!allowed(u, peer)) {
			u->unauthorized++;
			return packet_drop(u, s);
		}
		if (u->o.route == FB_UDP_ROUTE_PREFIX) {
			unsigned char prefix = u->o.named ? s->named.prefix : s->packet.buffer[0];

			if (!length || (u->o.named && !s->named.prefix_valid) || prefix > 1) {
				u->mismatch++;
				u->failed = true;
				return packet_drop(u, s);
			}
			selector = prefix;
		}
		if (u->draining && !active_flow(u, &key)) {
			u->draining_drop++;
			return packet_drop(u, s);
		}
		rc = fb_udp_flow_route(&u->table, &key, u->o.n_upstream,
				       u->o.route, selector, fb_mono_ns(), &fi, &created);
		if (rc) {
			if (rc == -ENOSPC)
				u->full++;
			else if (rc == -EPROTO) {
				u->mismatch++;
				u->failed = true;
			} else if (rc != -EADDRINUSE)
				return rc;
			return packet_drop(u, s);
		}
		flow = &u->flows[fi];
		if (created) {
			struct sockaddr_in local = { .sin_family = AF_INET, .sin_addr = u->o.egress };
			socklen_t len = sizeof(local);

			rc = udp_socket(&local, &u->o.upstream[flow->backend]);
			if (rc < 0) {
				(void)fb_udp_flow_release(flow, flow->generation);
				return rc;
			}
			if (getsockname(rc, (struct sockaddr *)&local, &len)) {
				int error = -errno;

				close(rc);
				(void)fb_udp_flow_release(flow, flow->generation);
				return error;
			}
			if (len != sizeof(local) || local.sin_family != AF_INET || !local.sin_port) {
				close(rc);
				(void)fb_udp_flow_release(flow, flow->generation);
				return -EPROTO;
			}
			u->slot[fi + 1].fd = rc;
			u->slot[fi + 1].local = local;
			u->flow_client[fi] = *peer;
			u->admitted++;
		}
		s->send_fd = u->slot[fi + 1].fd;
		s->sending_to = u->o.named;
		if (u->o.named)
			s->send_to = u->o.upstream[flow->backend];
	} else {
		fi = index - 1;
		flow = &u->flows[fi];
		if (!flow->active || !same_addr(peer, &u->o.upstream[flow->backend]))
			return -EPROTO;
		if (flow->mode == FB_UDP_ROUTE_PREFIX &&
		    (!length || (u->o.named && !s->named.prefix_valid) ||
		     (u->o.named ? s->named.prefix : s->packet.buffer[0]) != flow->selector)) {
			u->mismatch++;
			u->failed = true;
			return packet_drop(u, s);
		}
		s->send_fd = u->slot[0].fd;
		s->send_to = u->flow_client[fi];
		s->sending_to = true;
	}
	rc = fb_udp_flow_ref(flow, flow->generation);
	if (rc)
		return rc;
	s->flow = (unsigned int)fi;
	s->flow_generation = flow->generation;
	s->has_ref = true;
	return 0;
}

static int stage_named(struct udp_runtime *u, unsigned int i)
{
	struct udp_runtime_slot *s = &u->slot[i];
	struct fb_udp_named *p = &s->named;
	struct fb_udp_slot *generation = &p->op;
	struct io_uring_sqe *sqe;
	unsigned int action = 0;
	int rc;

	if (p->collector_state == FB_UDP_COLLECT_NONE) {
		if (u->quiescing) {
			p->collector_state = FB_UDP_COLLECT_TERMINAL;
			p->close_done = true;
			return 0;
		}
		action = FB_UDP_NAMED_COLLECT;
		generation = &p->collector;
	} else if (p->collector_state != FB_UDP_COLLECT_LIVE) {
		return 0;
	} else if (p->state == FB_UDP_NAMED_IDLE) {
		if (u->quiescing) {
			if (s->cancel.active)
				return 0;
			action = FB_UDP_NAMED_CLOSE;
			generation = &p->close;
		} else if (fb_mono_ns() >= s->retry_after) {
			action = FB_UDP_NAMED_POLL;
		}
	} else if (p->state == FB_UDP_NAMED_POLL_READY) {
		if (u->quiescing) {
			p->state = FB_UDP_NAMED_IDLE;
			u->late_drop++;
			u->failed = true;
			return 0;
		}
		action = FB_UDP_NAMED_RECV;
	} else if (p->state == FB_UDP_NAMED_OWNED) {
		if (u->quiescing && !s->has_ref && !p->drop_requested) {
			u->late_drop++;
			u->failed = true;
			rc = fb_udp_named_drop(p);
			if (rc)
				return rc;
		}
		if (p->drop_requested)
			action = FB_UDP_NAMED_FREE;
		else if (s->has_ref)
			action = FB_UDP_NAMED_SEND;
		else if (u->o.route == FB_UDP_ROUTE_PREFIX && p->length && !p->prefix_valid)
			action = FB_UDP_NAMED_READ;
		else
			return -EPROTO;
	} else if (u->quiescing &&
		   (p->state == FB_UDP_NAMED_POLLING || p->state == FB_UDP_NAMED_RECEIVING) &&
		   !s->cancel_requested) {
		action = UDP_CANCEL_TAG;
		generation = &s->cancel;
	}
	if (!action)
		return 0;
	if (generation->generation == UINT32_MAX)
		return -EOVERFLOW;
	sqe = ring_sqe(&u->ring);
	if (!sqe)
		return -EAGAIN;
	switch (action) {
	case FB_UDP_NAMED_COLLECT:
		rc = fb_udp_named_collect(p, sqe, s->fd);
		break;
	case FB_UDP_NAMED_POLL:
		rc = fb_udp_named_poll(p, sqe, s->fd);
		break;
	case FB_UDP_NAMED_RECV:
		rc = fb_udp_named_recv(p, sqe);
		break;
	case FB_UDP_NAMED_READ:
		rc = fb_udp_named_read(p, sqe);
		break;
	case FB_UDP_NAMED_SEND:
		rc = fb_udp_named_send(p, sqe, s->send_fd, &s->send_to);
		break;
	case FB_UDP_NAMED_FREE:
		rc = fb_udp_named_free(p, sqe);
		break;
	case FB_UDP_NAMED_CLOSE:
		rc = fb_udp_named_close(p, sqe);
		break;
	case UDP_CANCEL_TAG: {
		uint64_t tag;

		rc = fb_udp_slot_arm(&s->cancel, u->slots + i, UDP_CANCEL_TAG, &tag);
		if (!rc) {
			*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_ASYNC_CANCEL, .fd = -1,
				.addr = p->op.tag, .user_data = tag };
			s->cancel_requested = true;
		}
		break;
	}
	default:
		return -EPROTO;
	}
	return rc ? rc : 1;
}

static int stage_ops(struct udp_runtime *u)
{
	unsigned int start = u->stage_cursor;

	for (unsigned int n = 0; n < u->slots; n++) {
		unsigned int i = (start + n) % u->slots;
		struct udp_runtime_slot *s = &u->slot[i];
		struct io_uring_sqe *sqe;
		int rc;
		bool staged = false;

		if (s->fd < 0)
			continue;
		if (u->o.named) {
			rc = stage_named(u, i);
			if (rc == -EAGAIN) {
				u->stage_cursor = i;
				break;
			}
			if (rc < 0)
				return rc;
			if (rc > 0)
				u->stage_cursor = (i + 1) % u->slots;
			continue;
		}
		if (s->packet.state == FB_UDP_COPY_READY) {
			if (!s->has_ref || s->packet.slot.generation == UINT32_MAX)
				return -EPROTO;
			sqe = ring_sqe(&u->ring);
			if (!sqe) {
				u->stage_cursor = i;
				break;
			}
			rc = fb_udp_copy_send(&s->packet, sqe, s->send_fd,
					      s->sending_to ? &s->send_to : NULL);
			if (rc)
				return rc;
			staged = true;
		} else if (s->packet.state == FB_UDP_COPY_FREE && !u->quiescing) {
			if (s->packet.slot.generation == UINT32_MAX)
				return -EOVERFLOW;
			sqe = ring_sqe(&u->ring);
			if (!sqe) {
				u->stage_cursor = i;
				break;
			}
			rc = fb_udp_copy_recv(&s->packet, sqe, s->fd);
			if (rc)
				return rc;
			staged = true;
		} else if (u->quiescing && s->packet.state == FB_UDP_COPY_RECEIVING &&
			   !s->cancel_requested) {
			uint64_t tag;

			if (s->cancel.generation == UINT32_MAX)
				return -EOVERFLOW;
			sqe = ring_sqe(&u->ring);
			if (!sqe) {
				u->stage_cursor = i;
				break;
			}
			rc = fb_udp_slot_arm(&s->cancel, u->slots + i, UDP_CANCEL_TAG, &tag);
			if (rc)
				return rc;
			*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_ASYNC_CANCEL, .fd = -1,
				.addr = s->packet.slot.tag, .user_data = tag };
			s->cancel_requested = true;
			staged = true;
		}
		if (staged)
			u->stage_cursor = (i + 1) % u->slots;
	}
	return 0;
}

static bool settled(const struct udp_runtime *u)
{
	for (unsigned int i = 0; i < u->slots; i++) {
		const struct udp_runtime_slot *s = &u->slot[i];

		if (s->fd < 0)
			continue;
		if (s->cancel.active || s->has_ref)
			return false;
		if (u->o.named && (s->named.state != FB_UDP_NAMED_IDLE ||
				   s->named.collector_state != FB_UDP_COLLECT_TERMINAL ||
				   !s->named.close_done))
			return false;
		if (!u->o.named && s->packet.state != FB_UDP_COPY_FREE)
			return false;
	}
	return !ring_sq_pending(&u->ring);
}

static bool sends_pending(const struct udp_runtime *u)
{
	for (unsigned int i = 0; i < u->slots; i++) {
		if (u->o.named && u->slot[i].fd >= 0 && u->slot[i].head_pressure)
			return true;
		if (u->o.named && (u->slot[i].named.state == FB_UDP_NAMED_RECEIVING ||
				   u->slot[i].named.state == FB_UDP_NAMED_OWNED ||
				   u->slot[i].named.state == FB_UDP_NAMED_READING ||
				   u->slot[i].named.state == FB_UDP_NAMED_SENDING ||
				   u->slot[i].named.state == FB_UDP_NAMED_FREEING))
			return true;
		if (!u->o.named && (u->slot[i].packet.state == FB_UDP_COPY_READY ||
				    u->slot[i].packet.state == FB_UDP_COPY_SENDING))
			return true;
	}
	return false;
}

static void notice_stop(struct udp_runtime *u, uint64_t now)
{
	if (udp_signals && !u->draining) {
		u->draining = true;
		u->drain_start = u->activity = now;
		printf("draining mode=udp-%s\n", u->o.named ? "named" : "copy");
		fflush(stdout);
	}
	if (udp_signals > 1)
		u->failed = true;
}

/* An ambiguous completion is activity for the quiet timer, but does not
 * assert that a packet was dropped. In quiescing, ambiguity fails closed. */
static void receive_activity(struct udp_runtime *u, bool definite_packet)
{
	uint64_t now = fb_mono_ns();

	notice_stop(u, now);
	u->activity = now;
	if (u->quiescing) {
		if (definite_packet)
			u->late_drop++;
		u->failed = true;
	}
}

static void named_fail_and_quiesce(struct udp_runtime *u)
{
	uint64_t now = fb_mono_ns();

	u->failed = true;
	if (!u->draining) {
		u->draining = true;
		u->drain_start = u->activity = now;
		printf("draining mode=udp-named\n");
		fflush(stdout);
	}
	if (!u->quiescing) {
		u->quiescing = true;
		u->cancel_start = now;
	}
}

static int named_route(struct udp_runtime *u, unsigned int index)
{
	struct udp_runtime_slot *s = &u->slot[index];
	int rc = route_packet(u, index);

	if (!rc)
		return 0;
	if (s->named.state != FB_UDP_NAMED_OWNED || s->named.drop_requested)
		return rc;
	u->rx_error++;
	named_fail_and_quiesce(u);
	return fb_udp_named_drop(&s->named);
}

static int named_event(struct udp_runtime *u, unsigned int index,
		       unsigned int op, const struct ring_event *ev)
{
	struct udp_runtime_slot *s = &u->slot[index];
	struct fb_udp_named *p = &s->named;
	int rc;

	switch (op) {
	case FB_UDP_NAMED_COLLECT:
		return fb_udp_named_collected(p, ev);
	case FB_UDP_NAMED_POLL:
		rc = fb_udp_named_polled(p, ev);
		if ((rc == -ECANCELED || rc == -EINTR) && u->quiescing)
			return 0;
		if (rc == -EINTR) {
			u->transient++;
			return 0;
		}
		if (rc)
			return rc;
		if (u->quiescing) {
			p->state = FB_UDP_NAMED_IDLE;
			u->late_drop++;
			u->failed = true;
		}
		return 0;
	case FB_UDP_NAMED_RECV:
		rc = fb_udp_named_received(p, ev);
		if (rc) {
			if ((rc == -ECANCELED || rc == -EINTR) && u->quiescing)
				return 0;
			if (p->state == FB_UDP_NAMED_OWNED) {
				u->rx_error++;
				named_fail_and_quiesce(u);
				return fb_udp_named_drop(p);
			}
			if (p->state != FB_UDP_NAMED_IDLE)
				return rc;
			if (rc == -EAGAIN || rc == -EINTR || rc == -ENOMEM || rc == -ENOBUFS || rc == -EFAULT) {
				u->transient++;
				if (rc == -ENOMEM || rc == -ENOBUFS || rc == -EFAULT)
					s->head_pressure = true;
				if (++s->retry_count > 128) {
					named_fail_and_quiesce(u);
					return 0;
				}
				/* EAGAIN can follow silently skipped bad checksums; it is
				 * not itself proof that a packet was dropped. */
				if (rc != -EINTR)
					receive_activity(u, false);
				s->retry_after = fb_mono_ns() + 5000000;
				return 0;
			}
			s->retry_count = 0;
			s->head_pressure = false;
			if (rc == -EMSGSIZE)
				u->named_oversize++;
			else if (rc == -EOPNOTSUPP) {
				u->named_unsupported++;
				u->failed = true; /* GSO packet or a now-unsupported socket. */
			} else if (rc == -EIO)
				u->named_unreadable++;
			else if (rc == -EBADMSG)
				u->named_checksum++;
			else
				return rc;
			/* EOPNOTSUPP can also mean an unsupported socket, without a
			 * packet. The other three errors prove at least one drop. */
			receive_activity(u, rc != -EOPNOTSUPP);
			return 0;
		}
		s->retry_count = 0;
		s->head_pressure = false;
		u->named_copied += p->meta.copied_bytes;
		u->named_retained += p->meta.retained_bytes;
		u->rx[index ? 1 : 0]++;
		receive_activity(u, true);
		if (u->quiescing) {
			return fb_udp_named_drop(p);
		}
		if (u->o.route == FB_UDP_ROUTE_PREFIX && p->length)
			return 0; /* READ_OBJECT follows in stage_named. */
		return named_route(u, index);
	case FB_UDP_NAMED_READ:
		rc = fb_udp_named_read_done(p, ev);
		if (rc) {
			if (p->state != FB_UDP_NAMED_OWNED)
				return rc;
			u->rx_error++;
			named_fail_and_quiesce(u);
			return fb_udp_named_drop(p);
		}
		if (u->quiescing) {
			u->late_drop++;
			u->failed = true;
			return fb_udp_named_drop(p);
		}
		return named_route(u, index);
	case FB_UDP_NAMED_SEND: {
		uint32_t length = p->length;

		rc = fb_udp_named_sent(p, ev);
		if (p->state == FB_UDP_NAMED_UNCERTAIN || p->state == FB_UDP_NAMED_SENDING)
			return rc ? rc : -EPROTO;
		if (rc) {
			u->tx_error++;
			named_fail_and_quiesce(u);
			if (p->state == FB_UDP_NAMED_OWNED)
				return 0; /* No CONSUMED: FREE before releasing flow ref. */
		}
		if (!s->has_ref || fb_udp_flow_unref(&u->flows[s->flow], s->flow_generation))
			return -ESTALE;
		s->has_ref = false;
		if (!rc) {
			fb_add(&u->ct.bytes[index ? 1 : 0], length);
			fb_add(&u->ct.ops[index ? 1 : 0], 1);
			u->flow_bytes[s->flow][index ? 1 : 0] += length;
			u->flow_packets[s->flow][index ? 1 : 0]++;
			u->activity = fb_mono_ns();
		}
		return 0;
	}
	case FB_UDP_NAMED_FREE:
		rc = fb_udp_named_freed(p, ev);
		if (rc)
			return rc;
		if (s->has_ref) {
			if (fb_udp_flow_unref(&u->flows[s->flow], s->flow_generation))
				return -ESTALE;
			s->has_ref = false;
		}
		return 0;
	case FB_UDP_NAMED_CLOSE:
		return fb_udp_named_closed(p, ev);
	default:
		return -ESTALE;
	}
}

static int event_one(struct udp_runtime *u, const struct ring_event *ev)
{
	unsigned int index = (unsigned int)((ev->tag >> 8) & FB_UDP_MAX_SLOT);
	unsigned int op = (unsigned int)(ev->tag & 0xff);
	struct udp_runtime_slot *s;
	int rc;

	if (op == UDP_CANCEL_TAG) {
		if (index < u->slots || index >= 2 * u->slots)
			return -ESTALE;
		s = &u->slot[index - u->slots];
		if (ev->flags || fb_udp_slot_complete(&s->cancel, ev->tag))
			return -EPROTO;
		if (ev->res && ev->res != -ENOENT && ev->res != -EALREADY) {
			u->cancel_error++;
			return ev->res < 0 ? ev->res : -EPROTO;
		}
		return 0;
	}
	if (index >= u->slots)
		return -ESTALE;
	if (u->o.named)
		return named_event(u, index, op, ev);
	if (op != 1 && op != 2)
		return -ESTALE;
	s = &u->slot[index];
	if (op == 1) {
		rc = fb_udp_copy_received(&s->packet, ev);
		if (rc) {
			if (rc == -ECANCELED && u->quiescing)
				return 0;
			if (rc == -EMSGSIZE && ev->res >= 0) {
				u->trunc++;
				receive_activity(u, true);
				return 0;
			}
			if (rc == -EAGAIN || rc == -EINTR) {
				u->transient++;
				return 0;
			}
			u->rx_error++;
			return rc;
		}
		u->rx[index ? 1 : 0]++;
		receive_activity(u, true);
		if (u->quiescing) {
			return fb_udp_copy_drop(&s->packet);
		}
		return route_packet(u, index);
	}
	{
		size_t length = s->packet.length;

		rc = fb_udp_copy_sent(&s->packet, ev);
		/* A nonterminal or mismatched CQE does not release the flow. */
		if (s->packet.state != FB_UDP_COPY_FREE)
			return rc ? rc : -EPROTO;
		if (!s->has_ref || fb_udp_flow_unref(&u->flows[s->flow], s->flow_generation))
			return -ESTALE;
		s->has_ref = false;
		if (rc) {
			u->tx_error++;
			return rc;
		}
		fb_add(&u->ct.bytes[index ? 1 : 0], length);
		fb_add(&u->ct.ops[index ? 1 : 0], 1);
		u->flow_bytes[s->flow][index ? 1 : 0] += length;
		u->flow_packets[s->flow][index ? 1 : 0]++;
		u->activity = fb_mono_ns();
	}
	return 0;
}

static int run_loop(struct udp_runtime *u)
{
	for (;;) {
		struct ring_event event;
		struct timespec ts;
		struct __kernel_timespec until;
		uint64_t now = fb_mono_ns();
		int rc;

		notice_stop(u, now);
		if (u->draining && !u->quiescing &&
		    (udp_signals > 1 || now - u->drain_start >= (uint64_t)u->o.drain_ms * 1000000 ||
		     (!sends_pending(u) && now - u->activity >= (uint64_t)u->o.quiet_ms * 1000000))) {
			if (udp_signals > 1 || now - u->drain_start >= (uint64_t)u->o.drain_ms * 1000000)
				u->failed = true;
			u->quiescing = true;
			u->cancel_start = now;
		}
		if (ring_cq_dropped(&u->ring))
			return -EOVERFLOW;
		if (ring_cq_overflowing(&u->ring))
			u->overflow_seen++;
		rc = stage_ops(u);
		if (rc)
			return rc;
		if (u->quiescing && settled(u)) {
			/* A second signal can arrive while staging or checking settlement. */
			if (udp_signals > 1)
				u->failed = true;
			return u->failed ? -EIO : 0;
		}
		if (u->quiescing && now - u->cancel_start >= 3000000000ULL)
			return -ETIMEDOUT;
		if (clock_gettime(CLOCK_MONOTONIC, &ts))
			return -errno;
		until.tv_sec = ts.tv_sec;
		until.tv_nsec = ts.tv_nsec + 20000000;
		if (until.tv_nsec >= 1000000000) {
			until.tv_sec++;
			until.tv_nsec -= 1000000000;
		}
		rc = ring_submit_until(&u->ring, &until, NULL);
		if (rc < 0 && rc != -EINTR && rc != -ETIME)
			return rc;
		while (ring_peek(&u->ring, &event)) {
			rc = event_one(u, &event);
			if (rc)
				return rc;
		}
	}
}

static int named_store(struct udp_runtime *u)
{
	struct io_uring_opaque_config cfg = {
		.hard_limit = 8U << 20, .compact_headroom = 1U << 20,
		.max_object_size = FB_UDP_MAX_PAYLOAD,
	};
	struct io_uring_opaque_register reg = {
		.size = sizeof(reg), .fd = -1, .config = (uintptr_t)&cfg,
		.config_size = sizeof(cfg),
	};
	int rc = ring_register(&u->ring, IORING_REGISTER_OPAQUE_STORE, &reg, 1);

	if (rc < 0)
		return rc;
	u->store = reg.store_id;
	for (unsigned int i = 0; i < u->slots; i++) {
		rc = fb_udp_named_init(&u->slot[i].named, i, u->store);
		if (rc)
			return rc;
	}
	return 0;
}

/* COLLECT attaches immediately on UDP. Do not announce readiness before the
 * token CQE; older kernels and unsupported socket types fail explicitly. */
static int named_front_attach(struct udp_runtime *u)
{
	struct fb_udp_named *p = &u->slot[0].named;
	struct io_uring_sqe *sqe = ring_sqe(&u->ring);
	struct __kernel_timespec until;
	struct timespec ts;
	struct ring_event ev;
	int rc;

	if (!sqe)
		return -ENOSPC;
	rc = fb_udp_named_collect(p, sqe, u->slot[0].fd);
	if (rc)
		return rc;
	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return -errno;
	until = (struct __kernel_timespec){ .tv_sec = ts.tv_sec + 3, .tv_nsec = ts.tv_nsec };
	while (p->collector_state == FB_UDP_COLLECT_WAIT) {
		rc = ring_submit_until(&u->ring, &until, NULL);
		if (rc == -EINTR)
			continue;
		if (rc < 0)
			return rc == -ETIME ? -ETIMEDOUT : rc;
		while (ring_peek(&u->ring, &ev)) {
			rc = fb_udp_named_collected(p, &ev);
			if (rc)
				return rc;
		}
		if (ring_cq_dropped(&u->ring))
			return -EOVERFLOW;
	}
	return p->collector_state == FB_UDP_COLLECT_LIVE ? 0 : -EOPNOTSUPP;
}

static void named_outstanding(const struct udp_runtime *u, unsigned int *handles,
			      unsigned int *collectors)
{
	*handles = *collectors = 0;
	if (!u->o.named)
		return;
	for (unsigned int i = 0; i < u->slots; i++) {
		*handles += !!u->slot[i].named.handle;
		*collectors += u->slot[i].named.collector.active;
	}
}

/* The controller ends its CPU window on this receipt, performs the nudge and
 * post-nudge snapshots, then sends P (pass) or I (inconclusive). This barrier
 * makes no claim that the controller's receipt is truthful or complete. */
static int audit_wait(struct udp_runtime *u, const char **status)
{
	uint64_t deadline;
	char byte;

	if (u->o.audit_fd < 0) {
		*status = "not-requested";
		if (udp_signals > 1) {
			u->failed = true;
			return -EINTR;
		}
		return 0;
	}
	*status = "error";
	printf("drained mode=udp-%s\n", u->o.named ? "named" : "copy");
	fflush(stdout);
	deadline = fb_mono_ns() + (uint64_t)u->o.audit_timeout_ms * 1000000;
	for (;;) {
		struct pollfd pfd = { .fd = u->o.audit_fd, .events = POLLIN };
		uint64_t now = fb_mono_ns();
		int rc;

		if (udp_signals > 1) {
			u->failed = true;
			return -EINTR;
		}
		if (now >= deadline)
			return -ETIMEDOUT;
		rc = poll(&pfd, 1, (int)((deadline - now + 999999) / 1000000));
		if (rc < 0 && errno == EINTR)
			continue;
		if (rc < 0)
			return -errno;
		if (!rc)
			return -ETIMEDOUT;
		if (!(pfd.revents & POLLIN))
			return -EPIPE;
		rc = (int)read(u->o.audit_fd, &byte, 1);
		if (rc < 0 && errno == EINTR)
			continue;
		if (rc != 1)
			return rc < 0 ? -errno : -EPIPE;
		if (udp_signals > 1) {
			u->failed = true;
			return -EINTR;
		}
		if (byte != 'P' && byte != 'I')
			return -EPROTO;
		*status = byte == 'P' ? "pass" : "inconclusive";
		return 0;
	}
}

/* After the reporter has joined and the audit has finished, block stop signals
 * in the only remaining userspace thread. This is the shutdown completion
 * boundary: a signal already pending at the boundary is still a failure. */
static int final_signal_fence(struct udp_runtime *u)
{
	sigset_t stops, pending;

	if (sigemptyset(&stops) || sigaddset(&stops, SIGTERM) || sigaddset(&stops, SIGINT) ||
	    sigprocmask(SIG_BLOCK, &stops, NULL) || sigpending(&pending))
		return -errno;
	if (udp_signals > 1 || (udp_signals &&
	    (sigismember(&pending, SIGTERM) == 1 || sigismember(&pending, SIGINT) == 1))) {
		u->failed = true;
		return -EINTR;
	}
	return 0;
}

int fb_udp_relay_main(int argc, char **argv)
{
	struct udp_runtime *u;
	struct sigaction sa = { .sa_handler = udp_signal };
	sigset_t stops, original_mask;
	socklen_t namelen;
	char addr[INET_ADDRSTRLEN], extra[1024];
	char clients[UDP_FLOW_LIMIT][INET_ADDRSTRLEN] = {};
	char upstreams[UDP_FLOW_LIMIT][INET_ADDRSTRLEN] = {};
	unsigned int handles = 0, collectors = 0;
	const char *mode;
	const char *audit = "not-requested";
	bool ring_open = false, reporter = false;
	int rc, result = 1;

	u = calloc(1, sizeof(*u));
	if (!u)
		return 1;
	rc = options(argc, argv, &u->o);
	if (rc) {
		if (rc < 0) {
			fprintf(stderr, "fb_udp: invalid or unsupported options (%s)\n", strerror(-rc));
			usage(stderr);
		}
		free(u);
		return rc < 0;
	}
	mode = u->o.named ? "udp-named" : "udp-copy";
	if (u->o.audit_fd >= 0 && fcntl(u->o.audit_fd, F_GETFD) < 0) {
		fprintf(stderr, "fb_udp: invalid audit fd: %s\n", strerror(errno));
		free(u);
		return 1;
	}
	u->slots = u->o.flows + 1;
	u->table = (struct fb_udp_flow_table){ .flows = u->flows, .capacity = u->o.flows };
	for (unsigned int i = 0; i < u->slots; i++)
		u->slot[i].fd = -1;
	if (!u->o.named) {
		u->storage = calloc(u->slots, u->o.rx_size);
		if (!u->storage) {
			fprintf(stderr, "fb_udp: no packet storage\n");
			goto out;
		}
		for (unsigned int i = 0; i < u->slots; i++)
			if (fb_udp_copy_init(&u->slot[i].packet, i, u->storage + (size_t)i * u->o.rx_size,
					     u->o.rx_size))
				goto out;
	}
	rc = ring_init(&u->ring, 2 * u->slots + 8, 0, 0);
	if (rc) {
		fprintf(stderr, "fb_udp: ring setup unsupported: %s\n", strerror(-rc));
		goto out;
	}
	ring_open = true;
	rc = ring_probe_abs_timer(&u->ring);
	if (rc) {
		fprintf(stderr, "fb_udp: absolute ring deadline probe failed: %s\n", strerror(-rc));
		goto out;
	}
	if (u->o.named) {
		rc = named_store(u);
		if (rc) {
			fprintf(stderr, "fb_udp: named store registration failed (unsupported or resource limit): %s\n",
				strerror(-rc));
			goto out;
		}
	}
	rc = udp_socket(&u->o.listen, NULL);
	if (rc < 0) {
		fprintf(stderr, "fb_udp: listen: %s\n", strerror(-rc));
		goto out;
	}
	u->slot[0].fd = rc;
	namelen = sizeof(u->o.listen);
	if (getsockname(u->slot[0].fd, (struct sockaddr *)&u->o.listen, &namelen) ||
	    namelen != sizeof(u->o.listen) || !inet_ntop(AF_INET, &u->o.listen.sin_addr, addr, sizeof(addr))) {
		perror("fb_udp: getsockname");
		goto out;
	}
	u->slot[0].local = u->o.listen;
	if (u->o.named) {
		rc = named_front_attach(u);
		if (rc) {
			fprintf(stderr, "fb_udp: named UDP collector probe failed: %s\n", strerror(-rc));
			goto out;
		}
	}
	if (sigemptyset(&sa.sa_mask) || sigaddset(&sa.sa_mask, SIGTERM) ||
	    sigaddset(&sa.sa_mask, SIGINT) || sigaction(SIGTERM, &sa, NULL) ||
	    sigaction(SIGINT, &sa, NULL)) {
		perror("fb_udp: sigaction");
		goto out;
	}
	/* The reporter inherits blocked stop signals; only this thread handles
	 * them, so two handlers cannot race on udp_signals across threads. */
	if (sigemptyset(&stops) || sigaddset(&stops, SIGTERM) || sigaddset(&stops, SIGINT) ||
	    sigprocmask(SIG_BLOCK, &stops, &original_mask)) {
		perror("fb_udp: block reporter signals");
		goto out;
	}
	if (sigismember(&original_mask, SIGTERM) == 1 || sigismember(&original_mask, SIGINT) == 1) {
		fprintf(stderr, "fb_udp: stop signals are blocked by caller\n");
		(void)sigprocmask(SIG_SETMASK, &original_mask, NULL);
		goto out;
	}
	fb_reporter_start(mode, &u->ct);
	rc = sigprocmask(SIG_SETMASK, &original_mask, NULL);
	if (rc) {
		perror("fb_udp: restore stop signal mask");
		if (fb_rep.running)
			fb_reporter_stop();
		goto out;
	}
	if (!fb_rep.running) {
		fprintf(stderr, "fb_udp: reporter thread unavailable\n");
		goto out;
	}
	reporter = true;
	printf("ready mode=%s listen=%s:%u flows=%u rx_size=%u gro=0 route=%s upstreams=%u store_bytes=%u\n",
	       mode, addr, ntohs(u->o.listen.sin_port), u->o.flows, u->o.rx_size,
	       u->o.route == FB_UDP_ROUTE_HASH ? "hash" : "prefix", u->o.n_upstream,
	       u->o.named ? 8U << 20 : 0U);
	fflush(stdout);
	rc = run_loop(u);
	if (rc)
		fprintf(stderr, "fb_udp: run/drain failed: %s\n", strerror(-rc));
	result = rc != 0;
	if (reporter) {
		fb_reporter_stop();
		reporter = false;
	}
	if (u->o.audit_fd >= 0 && settled(u) && !ring_cq_dropped(&u->ring)) {
		rc = audit_wait(u, &audit);
		if (rc) {
			fprintf(stderr, "fb_udp: audit barrier failed: %s\n", strerror(-rc));
			result = 1;
		}
	} else if (u->o.audit_fd >= 0) {
		audit = "error";
		result = 1;
	}
	for (unsigned int i = 0; i < u->o.flows; i++) {
		struct fb_udp_flow *f = &u->flows[i];

		if (f->active &&
		    (!inet_ntop(AF_INET, &u->flow_client[i].sin_addr, clients[i], sizeof(clients[i])) ||
		     !inet_ntop(AF_INET, &u->o.upstream[f->backend].sin_addr, upstreams[i], sizeof(upstreams[i])))) {
			fprintf(stderr, "fb_udp: flow address formatting failed\n");
			result = 1;
		}
	}
	rc = final_signal_fence(u);
	if (rc) {
		fprintf(stderr, "fb_udp: final signal fence failed: %s\n", strerror(-rc));
		result = 1;
	}
	named_outstanding(u, &handles, &collectors);
	snprintf(extra, sizeof(extra),
		 " rx0=%llu rx1=%llu trunc=%llu unauthorized=%llu full=%llu mismatch=%llu"
		 " reuse=%llu drain_drop=%llu late_drop=%llu rx_error=%llu tx_error=%llu"
		 " cancel_error=%llu transient=%llu cq_overflow_seen=%llu cq_dropped=%u"
		 " flows=%u settled=%d clean=%d named_copied=%llu named_retained=%llu"
		 " named_oversize=%llu named_unsupported=%llu named_unreadable=%llu"
		 " named_checksum_events=%llu handles=%u collectors=%u audit=%s",
		 (unsigned long long)u->rx[0], (unsigned long long)u->rx[1],
		 (unsigned long long)u->trunc, (unsigned long long)u->unauthorized,
		 (unsigned long long)u->full, (unsigned long long)u->mismatch,
		 (unsigned long long)u->table.reuse_refused, (unsigned long long)u->draining_drop,
		 (unsigned long long)u->late_drop, (unsigned long long)u->rx_error,
		 (unsigned long long)u->tx_error, (unsigned long long)u->cancel_error,
		 (unsigned long long)u->transient, (unsigned long long)u->overflow_seen,
		 ring_cq_dropped(&u->ring), u->admitted, settled(u), !result,
		 (unsigned long long)u->named_copied, (unsigned long long)u->named_retained,
		 (unsigned long long)u->named_oversize, (unsigned long long)u->named_unsupported,
		 (unsigned long long)u->named_unreadable, (unsigned long long)u->named_checksum,
		 handles, collectors, audit);
	fb_done(mode, &u->ct, extra);
	for (unsigned int i = 0; i < u->o.flows; i++) {
		struct fb_udp_flow *f = &u->flows[i];

		if (!f->active)
			continue;
		printf("flow index=%u generation=%u client=%s:%u upstream=%s:%u n0=%llu n1=%llu b0=%llu b1=%llu\n",
		       i, f->generation, clients[i][0] ? clients[i] : "unknown",
		       ntohs(u->flow_client[i].sin_port), upstreams[i][0] ? upstreams[i] : "unknown",
		       ntohs(u->o.upstream[f->backend].sin_port),
		       (unsigned long long)u->flow_packets[i][0], (unsigned long long)u->flow_packets[i][1],
		       (unsigned long long)u->flow_bytes[i][0], (unsigned long long)u->flow_bytes[i][1]);
	}
	fflush(stdout);
out:
	if (reporter)
		fb_reporter_stop();
	/* Keep request memory and sockets alive until ring teardown completes. */
	if (ring_open)
		ring_exit(&u->ring);
	for (unsigned int i = 0; i < u->slots; i++)
		if (u->slot[i].fd >= 0)
			close(u->slot[i].fd);
	free(u->storage);
	free(u);
	return result;
}
