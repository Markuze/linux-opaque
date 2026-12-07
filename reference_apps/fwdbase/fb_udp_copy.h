/* SPDX-License-Identifier: MIT */
/* One preallocated packet slot for the UDP io_uring copy path. */
#ifndef FB_UDP_COPY_H
#define FB_UDP_COPY_H

#include "fb_udp.h"
#include "ring.h"
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/uio.h>

enum fb_udp_copy_state {
	FB_UDP_COPY_FREE,
	FB_UDP_COPY_RECEIVING,
	FB_UDP_COPY_READY,
	FB_UDP_COPY_SENDING,
	FB_UDP_COPY_UNCERTAIN,
};

struct fb_udp_copy {
	struct fb_udp_slot slot;
	enum fb_udp_copy_state state;
	uint32_t index;
	unsigned char *buffer;
	size_t capacity, length;
	struct sockaddr_in peer, destination;
	struct msghdr message;
	struct iovec iov;
};

/* Initialize each slot only once for a ring's lifetime: reinitialization would
 * reset its generation and defeat stale-CQE detection. An SQE pointer of NULL
 * means queue full and changes no state. The caller must keep the packet and
 * its storage alive until the terminal completion.
 */
int fb_udp_copy_init(struct fb_udp_copy *p, uint32_t index, void *buffer, size_t capacity);
int fb_udp_copy_recv(struct fb_udp_copy *p, struct io_uring_sqe *sqe, int fd);
/* -EMSGSIZE means the datagram was truncated and the caller must count a drop. */
int fb_udp_copy_received(struct fb_udp_copy *p, const struct ring_event *event);
int fb_udp_copy_send(struct fb_udp_copy *p, struct io_uring_sqe *sqe, int fd,
		     const struct sockaddr_in *destination);
int fb_udp_copy_sent(struct fb_udp_copy *p, const struct ring_event *event);
int fb_udp_copy_drop(struct fb_udp_copy *p);

#endif
