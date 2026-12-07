/* SPDX-License-Identifier: MIT */
#include "fb_udp_named.h"

#include <errno.h>
#include <poll.h>
#include <string.h>

static int arm(struct fb_udp_named *p, struct fb_udp_slot *slot,
	       struct io_uring_sqe *sqe, unsigned int kind, uint64_t *tag)
{
	if (!sqe)
		return -EAGAIN;
	return fb_udp_slot_arm(slot, p->index, (uint8_t)kind, tag);
}

static int complete(struct fb_udp_slot *slot, const struct ring_event *ev, uint32_t allowed_flags)
{
	if (!ev || !slot->active || slot->tag != ev->tag)
		return -ESTALE;
	if (ev->flags & ~allowed_flags)
		return -EPROTO;
	return fb_udp_slot_complete(slot, ev->tag);
}

int fb_udp_named_init(struct fb_udp_named *p, uint32_t index, uint32_t store)
{
	if (!p || index > FB_UDP_MAX_SLOT)
		return -EINVAL;
	*p = (struct fb_udp_named){ .index = index, .store = store };
	return 0;
}

int fb_udp_named_collect(struct fb_udp_named *p, struct io_uring_sqe *sqe, int fd)
{
	uint64_t tag;
	int rc;

	if (!p || fd < 0 || p->collector_state != FB_UDP_COLLECT_NONE)
		return -EINVAL;
	rc = arm(p, &p->collector, sqe, FB_UDP_NAMED_COLLECT, &tag);
	if (rc)
		return rc;
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_OPAQUE_COLLECT, .fd = fd,
		.opaque_store_id = p->store, .user_data = tag };
	p->collector_state = FB_UDP_COLLECT_WAIT;
	return 0;
}

int fb_udp_named_collected(struct fb_udp_named *p, const struct ring_event *ev)
{
	if (!p || !ev || !p->collector.active || p->collector.tag != ev->tag)
		return -ESTALE;
	if (ev->flags & ~IORING_CQE_F_MORE) {
		p->collector_state = FB_UDP_COLLECT_UNCERTAIN;
		return -EPROTO;
	}
	if (ev->flags & IORING_CQE_F_MORE) {
		if (p->collector_state != FB_UDP_COLLECT_WAIT || ev->res || !ev->extra[0]) {
			p->collector_state = FB_UDP_COLLECT_UNCERTAIN;
			return -EPROTO;
		}
		p->token = ev->extra[0];
		p->collector_state = FB_UDP_COLLECT_LIVE;
		return 0;
	}
	if (fb_udp_slot_complete(&p->collector, ev->tag))
		return -ESTALE;
	if (p->collector_state == FB_UDP_COLLECT_WAIT) {
		p->collector_state = FB_UDP_COLLECT_TERMINAL;
		return ev->res < 0 ? ev->res : -EPROTO;
	}
	if (p->collector_state != FB_UDP_COLLECT_CLOSING || ev->res != -ECANCELED) {
		p->collector_state = FB_UDP_COLLECT_UNCERTAIN;
		return -EPROTO;
	}
	p->collector_state = FB_UDP_COLLECT_TERMINAL;
	return 0;
}

int fb_udp_named_poll(struct fb_udp_named *p, struct io_uring_sqe *sqe, int fd)
{
	uint64_t tag;
	int rc;

	if (!p || fd < 0 || p->state != FB_UDP_NAMED_IDLE ||
	    p->collector_state != FB_UDP_COLLECT_LIVE)
		return -EINVAL;
	rc = arm(p, &p->op, sqe, FB_UDP_NAMED_POLL, &tag);
	if (rc)
		return rc;
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_POLL_ADD, .fd = fd,
		.poll32_events = POLLIN, .user_data = tag };
	p->state = FB_UDP_NAMED_POLLING;
	return 0;
}

int fb_udp_named_polled(struct fb_udp_named *p, const struct ring_event *ev)
{
	int rc;

	if (!p || p->state != FB_UDP_NAMED_POLLING)
		return -ESTALE;
	rc = complete(&p->op, ev, 0);
	if (rc) {
		if (rc == -EPROTO)
			p->state = FB_UDP_NAMED_UNCERTAIN;
		return rc;
	}
	p->state = FB_UDP_NAMED_IDLE;
	if (ev->res < 0)
		return ev->res;
	if (!(ev->res & POLLIN) || (ev->res & POLLNVAL))
		return -EIO;
	p->state = FB_UDP_NAMED_POLL_READY;
	return 0;
}

int fb_udp_named_recv(struct fb_udp_named *p, struct io_uring_sqe *sqe)
{
	uint64_t tag;
	int rc;

	if (!p || p->state != FB_UDP_NAMED_POLL_READY ||
	    p->collector_state != FB_UDP_COLLECT_LIVE)
		return -EINVAL;
	rc = arm(p, &p->op, sqe, FB_UDP_NAMED_RECV, &tag);
	if (rc)
		return rc;
	p->meta = (struct io_uring_opaque_datagram){ .size = sizeof(p->meta) };
	p->prefix_valid = p->drop_requested = false;
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_OPAQUE_OBJ, .fd = -1,
		.ioprio = IORING_OPAQUE_RECV_DATAGRAM, .opaque_store_id = p->store,
		.addr = p->token, .len = sizeof(p->meta), .addr3 = (uintptr_t)&p->meta,
		.user_data = tag };
	p->state = FB_UDP_NAMED_RECEIVING;
	return 0;
}

int fb_udp_named_received(struct fb_udp_named *p, const struct ring_event *ev)
{
	int rc;

	if (!p || p->state != FB_UDP_NAMED_RECEIVING)
		return -ESTALE;
	rc = complete(&p->op, ev, 0);
	if (rc) {
		if (rc == -EPROTO)
			p->state = FB_UDP_NAMED_UNCERTAIN;
		return rc;
	}
	p->state = FB_UDP_NAMED_IDLE;
	if (ev->res < 0 && (ev->extra[0] || ev->extra[1])) {
		p->state = FB_UDP_NAMED_UNCERTAIN;
		return -EPROTO;
	}
	if (ev->res < 0)
		return ev->res;
	p->handle = ev->extra[0];
	if (p->handle)
		p->state = FB_UDP_NAMED_OWNED;
	rc = fb_udp_named_validate(&p->meta, ev->res, p->handle);
	if (rc)
		return rc;
	p->length = (uint32_t)ev->res;
	p->peer = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = p->meta.peer_port,
		.sin_addr.s_addr = p->meta.peer_addr };
	p->local = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = p->meta.local_port,
		.sin_addr.s_addr = p->meta.local_addr };
	return 0;
}

int fb_udp_named_read(struct fb_udp_named *p, struct io_uring_sqe *sqe)
{
	uint64_t tag;
	int rc;

	if (!p || p->state != FB_UDP_NAMED_OWNED || !p->length || p->drop_requested)
		return -EINVAL;
	rc = arm(p, &p->op, sqe, FB_UDP_NAMED_READ, &tag);
	if (rc)
		return rc;
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_OPAQUE_OBJ, .fd = -1,
		.ioprio = IORING_OPAQUE_READ_OBJECT, .opaque_store_id = p->store,
		.addr = p->handle, .len = 1, .addr3 = (uintptr_t)&p->prefix, .user_data = tag };
	p->state = FB_UDP_NAMED_READING;
	return 0;
}

int fb_udp_named_read_done(struct fb_udp_named *p, const struct ring_event *ev)
{
	int rc;

	if (!p || p->state != FB_UDP_NAMED_READING)
		return -ESTALE;
	rc = complete(&p->op, ev, 0);
	if (rc) {
		if (rc == -EPROTO)
			p->state = FB_UDP_NAMED_UNCERTAIN;
		return rc;
	}
	p->state = FB_UDP_NAMED_OWNED;
	if (ev->res != 1)
		return ev->res < 0 ? ev->res : -EIO;
	p->prefix_valid = true;
	return 0;
}

int fb_udp_named_send(struct fb_udp_named *p, struct io_uring_sqe *sqe, int fd,
		      const struct sockaddr_in *destination)
{
	uint64_t tag;
	int rc;

	if (!p || fd < 0 || !destination || destination->sin_family != AF_INET ||
	    p->state != FB_UDP_NAMED_OWNED || p->drop_requested)
		return -EINVAL;
	rc = arm(p, &p->op, sqe, FB_UDP_NAMED_SEND, &tag);
	if (rc)
		return rc;
	p->destination = *destination;
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_OPAQUE_OBJ_SEND, .fd = fd,
		.ioprio = IORING_OPAQUE_SEND_DATAGRAM | IORING_OPAQUE_SEND_LAST,
		.opaque_store_id = p->store, .addr = p->handle, .len = p->length,
		.addr3 = (uintptr_t)&p->destination, .user_data = tag };
	p->state = FB_UDP_NAMED_SENDING;
	return 0;
}

int fb_udp_named_sent(struct fb_udp_named *p, const struct ring_event *ev)
{
	int rc;

	if (!p || p->state != FB_UDP_NAMED_SENDING)
		return -ESTALE;
	rc = complete(&p->op, ev, IORING_CQE_F_OPAQUE_CONSUMED);
	if (rc) {
		if (rc == -EPROTO)
			p->state = FB_UDP_NAMED_UNCERTAIN;
		return rc;
	}
	if (ev->flags & IORING_CQE_F_OPAQUE_CONSUMED) {
		p->handle = 0;
		p->state = FB_UDP_NAMED_IDLE;
		return ev->res == (int)p->length ? 0 : (ev->res < 0 ? ev->res : -EIO);
	}
	/* No terminal send may be replayed; without CONSUMED, FREE once. */
	p->state = FB_UDP_NAMED_OWNED;
	p->drop_requested = true;
	return ev->res < 0 ? ev->res : -EPROTO;
}

int fb_udp_named_drop(struct fb_udp_named *p)
{
	if (!p || p->state != FB_UDP_NAMED_OWNED || p->drop_requested)
		return -EINVAL;
	p->drop_requested = true;
	return 0;
}

int fb_udp_named_free(struct fb_udp_named *p, struct io_uring_sqe *sqe)
{
	uint64_t tag;
	int rc;

	if (!p || p->state != FB_UDP_NAMED_OWNED || !p->drop_requested || !p->handle)
		return -EINVAL;
	rc = arm(p, &p->op, sqe, FB_UDP_NAMED_FREE, &tag);
	if (rc)
		return rc;
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_OPAQUE_OBJ, .fd = -1,
		.ioprio = IORING_OPAQUE_FREE, .opaque_store_id = p->store,
		.addr = p->handle, .user_data = tag };
	p->state = FB_UDP_NAMED_FREEING;
	return 0;
}

int fb_udp_named_freed(struct fb_udp_named *p, const struct ring_event *ev)
{
	int rc;

	if (!p || p->state != FB_UDP_NAMED_FREEING)
		return -ESTALE;
	rc = complete(&p->op, ev, 0);
	if (rc) {
		if (rc == -EPROTO)
			p->state = FB_UDP_NAMED_UNCERTAIN;
		return rc;
	}
	if (ev->res || (ev->flags & IORING_CQE_F_OPAQUE_CONSUMED)) {
		p->state = FB_UDP_NAMED_UNCERTAIN;
		return ev->res < 0 ? ev->res : -EPROTO;
	}
	p->handle = 0;
	p->drop_requested = false;
	p->state = FB_UDP_NAMED_IDLE;
	return 0;
}

int fb_udp_named_close(struct fb_udp_named *p, struct io_uring_sqe *sqe)
{
	uint64_t tag;
	int rc;

	if (!p || p->state != FB_UDP_NAMED_IDLE || p->collector_state != FB_UDP_COLLECT_LIVE ||
	    p->close_done)
		return -EINVAL;
	rc = arm(p, &p->close, sqe, FB_UDP_NAMED_CLOSE, &tag);
	if (rc)
		return rc;
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_OPAQUE_OBJ, .fd = -1,
		.ioprio = IORING_OPAQUE_STREAM_CLOSE, .opaque_store_id = p->store,
		.addr = p->token, .user_data = tag };
	p->collector_state = FB_UDP_COLLECT_CLOSING;
	return 0;
}

int fb_udp_named_closed(struct fb_udp_named *p, const struct ring_event *ev)
{
	int rc;

	if (!p || (p->collector_state != FB_UDP_COLLECT_CLOSING &&
		   p->collector_state != FB_UDP_COLLECT_TERMINAL))
		return -ESTALE;
	rc = complete(&p->close, ev, 0);
	if (rc)
		return rc;
	if (ev->res)
		return ev->res < 0 ? ev->res : -EPROTO;
	p->close_done = true;
	return 0;
}
