/* SPDX-License-Identifier: MIT */
/* One socket's named UDP collector and one-shot datagram ownership. */
#ifndef FB_UDP_NAMED_H
#define FB_UDP_NAMED_H

#include "fb_udp.h"
#include "ring.h"
#include <netinet/in.h>

enum fb_udp_named_op {
	FB_UDP_NAMED_COLLECT = 10, FB_UDP_NAMED_POLL, FB_UDP_NAMED_RECV,
	FB_UDP_NAMED_READ, FB_UDP_NAMED_SEND, FB_UDP_NAMED_FREE,
	FB_UDP_NAMED_CLOSE,
};
enum fb_udp_named_state {
	FB_UDP_NAMED_IDLE, FB_UDP_NAMED_POLLING, FB_UDP_NAMED_POLL_READY,
	FB_UDP_NAMED_RECEIVING, FB_UDP_NAMED_OWNED, FB_UDP_NAMED_READING,
	FB_UDP_NAMED_SENDING, FB_UDP_NAMED_FREEING, FB_UDP_NAMED_UNCERTAIN,
};
enum fb_udp_collector_state {
	FB_UDP_COLLECT_NONE, FB_UDP_COLLECT_WAIT, FB_UDP_COLLECT_LIVE,
	FB_UDP_COLLECT_CLOSING, FB_UDP_COLLECT_TERMINAL, FB_UDP_COLLECT_UNCERTAIN,
};

struct fb_udp_named {
	struct fb_udp_slot op, collector, close;
	enum fb_udp_named_state state;
	enum fb_udp_collector_state collector_state;
	uint32_t index, store;
	uint64_t token, handle;
	uint32_t length;
	struct io_uring_opaque_datagram meta;
	struct sockaddr_in peer, local, destination;
	unsigned char prefix;
	bool prefix_valid, drop_requested, close_done;
};

/* Initialize exactly once per ring lifetime. A NULL SQE changes no state. */
int fb_udp_named_init(struct fb_udp_named *p, uint32_t index, uint32_t store);
int fb_udp_named_collect(struct fb_udp_named *p, struct io_uring_sqe *sqe, int fd);
int fb_udp_named_collected(struct fb_udp_named *p, const struct ring_event *event);
int fb_udp_named_poll(struct fb_udp_named *p, struct io_uring_sqe *sqe, int fd);
int fb_udp_named_polled(struct fb_udp_named *p, const struct ring_event *event);
int fb_udp_named_recv(struct fb_udp_named *p, struct io_uring_sqe *sqe);
int fb_udp_named_received(struct fb_udp_named *p, const struct ring_event *event);
int fb_udp_named_read(struct fb_udp_named *p, struct io_uring_sqe *sqe);
int fb_udp_named_read_done(struct fb_udp_named *p, const struct ring_event *event);
int fb_udp_named_send(struct fb_udp_named *p, struct io_uring_sqe *sqe, int fd,
		      const struct sockaddr_in *destination);
int fb_udp_named_sent(struct fb_udp_named *p, const struct ring_event *event);
int fb_udp_named_drop(struct fb_udp_named *p);
int fb_udp_named_free(struct fb_udp_named *p, struct io_uring_sqe *sqe);
int fb_udp_named_freed(struct fb_udp_named *p, const struct ring_event *event);
int fb_udp_named_close(struct fb_udp_named *p, struct io_uring_sqe *sqe);
int fb_udp_named_closed(struct fb_udp_named *p, const struct ring_event *event);

#endif
