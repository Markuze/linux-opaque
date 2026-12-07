/* SPDX-License-Identifier: MIT */
#include "fb_udp_copy.h"

#include <errno.h>
#include <string.h>

enum { FB_UDP_COPY_RX_TAG = 1, FB_UDP_COPY_TX_TAG = 2 };

int fb_udp_copy_init(struct fb_udp_copy *p, uint32_t index, void *buffer, size_t capacity)
{
	if (!p || !buffer || !capacity || capacity > FB_UDP_MAX_PAYLOAD || index > FB_UDP_MAX_SLOT)
		return -EINVAL;
	*p = (struct fb_udp_copy){ .index = index, .buffer = buffer, .capacity = capacity };
	return 0;
}

int fb_udp_copy_recv(struct fb_udp_copy *p, struct io_uring_sqe *sqe, int fd)
{
	uint64_t tag;
	int rc;

	if (!p || fd < 0 || p->state != FB_UDP_COPY_FREE)
		return -EINVAL;
	if (!sqe)
		return -EAGAIN;
	rc = fb_udp_slot_arm(&p->slot, p->index, FB_UDP_COPY_RX_TAG, &tag);
	if (rc)
		return rc;
	memset(&p->peer, 0, sizeof(p->peer));
	p->iov = (struct iovec){ .iov_base = p->buffer, .iov_len = p->capacity };
	p->message = (struct msghdr){ .msg_name = &p->peer, .msg_namelen = sizeof(p->peer),
		.msg_iov = &p->iov, .msg_iovlen = 1 };
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_RECVMSG, .fd = fd,
		.addr = (uintptr_t)&p->message, .len = 1, .msg_flags = MSG_TRUNC,
		.user_data = tag };
	p->state = FB_UDP_COPY_RECEIVING;
	return 0;
}

int fb_udp_copy_received(struct fb_udp_copy *p, const struct ring_event *event)
{
	if (!p || !event || p->state != FB_UDP_COPY_RECEIVING || p->slot.tag != event->tag)
		return -ESTALE;
	if (event->flags & IORING_CQE_F_MORE) {
		p->state = FB_UDP_COPY_UNCERTAIN;
		return -EPROTO;
	}
	if (fb_udp_slot_complete(&p->slot, event->tag))
		return -ESTALE;
	p->state = FB_UDP_COPY_FREE;
	if (event->res < 0)
		return event->res;
	if ((size_t)event->res > p->capacity || (p->message.msg_flags & MSG_TRUNC))
		return -EMSGSIZE;
	if (p->message.msg_namelen != sizeof(p->peer) || p->peer.sin_family != AF_INET)
		return -EPROTO;
	p->length = (size_t)event->res;
	p->state = FB_UDP_COPY_READY;
	return 0;
}

int fb_udp_copy_send(struct fb_udp_copy *p, struct io_uring_sqe *sqe, int fd,
		     const struct sockaddr_in *destination)
{
	uint64_t tag;
	int rc;

	if (!p || fd < 0 || p->state != FB_UDP_COPY_READY ||
	    (destination && destination->sin_family != AF_INET))
		return -EINVAL;
	if (!sqe)
		return -EAGAIN;
	rc = fb_udp_slot_arm(&p->slot, p->index, FB_UDP_COPY_TX_TAG, &tag);
	if (rc)
		return rc;
	p->iov = (struct iovec){ .iov_base = p->buffer, .iov_len = p->length };
	p->message = (struct msghdr){ .msg_iov = &p->iov, .msg_iovlen = 1 };
	if (destination) {
		p->destination = *destination;
		p->message.msg_name = &p->destination;
		p->message.msg_namelen = sizeof(p->destination);
	}
	*sqe = (struct io_uring_sqe){ .opcode = IORING_OP_SENDMSG, .fd = fd,
		.addr = (uintptr_t)&p->message, .len = 1, .msg_flags = MSG_NOSIGNAL,
		.user_data = tag };
	p->state = FB_UDP_COPY_SENDING;
	return 0;
}

int fb_udp_copy_sent(struct fb_udp_copy *p, const struct ring_event *event)
{
	if (!p || !event || p->state != FB_UDP_COPY_SENDING || p->slot.tag != event->tag)
		return -ESTALE;
	if (event->flags & IORING_CQE_F_MORE) {
		p->state = FB_UDP_COPY_UNCERTAIN;
		return -EPROTO;
	}
	if (fb_udp_slot_complete(&p->slot, event->tag))
		return -ESTALE;
	p->state = FB_UDP_COPY_FREE;
	if (event->res < 0)
		return event->res;
	/* Never replay a positive short UDP send: the fate of the packet is unknown. */
	return (size_t)event->res == p->length ? 0 : -EIO;
}

int fb_udp_copy_drop(struct fb_udp_copy *p)
{
	if (!p || p->state != FB_UDP_COPY_READY)
		return -EINVAL;
	p->state = FB_UDP_COPY_FREE;
	return 0;
}
