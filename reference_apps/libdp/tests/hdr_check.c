/* SPDX-License-Identifier: MIT */
/* Compiles every public header together: the contract must at least parse. */
#include <linux/io_uring.h>
#include <linux/io_uring/opaque.h>
#include <stddef.h>
#include "ring.h"
#include "dp.h"
#include "maio.h"
#include "../../okvs/proto_mc.h"
#include "../../okvs/index.h"

int main(void)
{
	struct dp_cfg cfg = { .backend = DP_BACKEND_OPAQUE, .mem = 1u << 30, .maio = { .dev = "ens4", .import_fd = -1 } };
	struct dp_extent x = { .len = 1 };
	struct dp_maio_stat ms = { .zcrx_id = 1 };
	struct dp_frame f = { .last = true };
	struct mc_cmdline cl = { .cmd = MC_GET };

	(void)x;	/* the MAIO API of dp.h and maio.h compiles with the rest */
	(void)ms;
	_Static_assert(DP_EV_MAPPED == 1u << 5 && sizeof(struct maio) > 0, "MAIO API");
	_Static_assert(IORING_OPAQUE_INSPECT == 0 && IORING_OPAQUE_RECV_OBJECT == 1 &&
		       IORING_OPAQUE_DISCARD == 2 && IORING_OPAQUE_READ_OBJECT == 3 &&
		       IORING_OPAQUE_FREE == 4 && IORING_OPAQUE_STAT == 5 &&
		       IORING_OPAQUE_OBJECT_STAT == 6 && IORING_OPAQUE_STREAM_STAT == 7 &&
		       IORING_OPAQUE_STREAM_CLOSE == 8 && IORING_OPAQUE_COMPACT == 9 &&
		       IORING_OPAQUE_SET_POLICY == 10 && IORING_OPAQUE_CREATE == 11 &&
		       IORING_OPAQUE_AVAILABLE == 12 && IORING_OPAQUE_OBJECT_EXTENTS == 13 &&
		       IORING_OPAQUE_RECV_DATAGRAM == 14 && IORING_OPAQUE_DISCARD_MULTISHOT == 15,
		       "UDP and multishot suboperation values");
	_Static_assert(sizeof(struct io_uring_opaque_datagram) == 32 &&
		       offsetof(struct io_uring_opaque_datagram, copied_bytes) == 24 &&
		       offsetof(struct io_uring_opaque_datagram, retained_bytes) == 28, "UDP ABI layout");
	_Static_assert(sizeof(struct io_uring_opaque_recv_stream) == 32 &&
		       offsetof(struct io_uring_opaque_recv_stream, byte_limit) == 16 &&
		       offsetof(struct io_uring_opaque_recv_stream, reserved2) == 24, "receive-stream ABI layout");
	/* prepared vectors and registered files: declared, with the types dp.h gives them */
	int (*prepare)(struct dp_conn *, const struct dp_vframe *, struct dp_vsend **) = dp_vsend_prepare;
	int (*submit)(struct dp_vsend *, uint64_t) = dp_vsend_submit;
	void (*vfree)(struct dp_vsend *) = dp_vsend_free;
	bool (*fixed)(const struct dp_conn *) = dp_conn_fixed;

	cfg.no_fixed_file = prepare && submit && vfree && fixed;
	return (int)(cfg.mem >> 30) + (int)f.last + (int)cl.cmd + (int)sizeof(struct ring_event)
		- (int)sizeof(struct dp_event);
}
