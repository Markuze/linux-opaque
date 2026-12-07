/* SPDX-License-Identifier: MIT */
/* UDP-specific foundation. No stream offsets, EOF, or implicit copy fallback. */
#ifndef FB_UDP_H
#define FB_UDP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <linux/io_uring.h>
#include <linux/io_uring/opaque.h>

#define FB_UDP_MAX_PAYLOAD 65507U
#define FB_UDP_MAX_SLOT 0xffffffU

/* These are the layouts and enum values of the complete UAPI in uapi/PIN. */
_Static_assert(sizeof(struct io_uring_sqe) == 64, "SQE ABI");
_Static_assert(IORING_OP_RECV_ZC == 58 && IORING_OP_OPAQUE_OBJ == 65 &&
	       IORING_OP_OPAQUE_OBJ_SEND == 66 && IORING_OP_OPAQUE_COLLECT == 67,
	       "operation ABI");
_Static_assert(IORING_REGISTER_OPAQUE_STORE == 38 && IORING_OPAQUE_RECV_DATAGRAM == 14,
	       "opaque registration and datagram ABI");
_Static_assert(IORING_OPAQUE_SEND_LAST == 1 && IORING_OPAQUE_SEND_DATAGRAM == 4 &&
	       IORING_CQE_F_OPAQUE_CONSUMED == 64, "send ownership ABI");
_Static_assert(sizeof(struct io_uring_opaque_datagram) == 32 &&
	       offsetof(struct io_uring_opaque_datagram, peer_addr) == 8 &&
	       offsetof(struct io_uring_opaque_datagram, ifindex) == 20 &&
	       offsetof(struct io_uring_opaque_datagram, retained_bytes) == 28,
	       "named UDP metadata ABI");
_Static_assert(sizeof(struct io_uring_zcrx_dgram_range) == 16 &&
	       sizeof(struct io_uring_zcrx_dgram) == 1328 &&
	       offsetof(struct io_uring_zcrx_dgram, peer) == 48 &&
	       offsetof(struct io_uring_zcrx_dgram, local) == 176 &&
	       offsetof(struct io_uring_zcrx_dgram, ranges) == 304,
	       "mapped UDP metadata ABI");
_Static_assert(IORING_ZCRX_RECV_DGRAM == (1U << 15) &&
	       IORING_ZCRX_DGRAM_MAX_RANGES == 64 && ZCRX_FEATURE_MAIO_DGRAM == 4,
	       "mapped UDP flag ABI");

/* All address and port fields retain network byte order. */
struct fb_udp_key {
	uint32_t peer_addr, local_addr;
	uint16_t peer_port, local_port;
	uint8_t protocol;
};

enum fb_udp_route_mode {
	FB_UDP_ROUTE_HASH,
	FB_UDP_ROUTE_PREFIX,
};

/* One worker owns a bounded array. No implicit eviction or socket closure.
 * generation==0 means never used; a released entry remains a tombstone until
 * the end of the run, so total admissions (not just live flows) are bounded.
 */
struct fb_udp_flow {
	struct fb_udp_key key;
	uint64_t last_ns;
	uint32_t generation, refs, backend, backend_count;
	enum fb_udp_route_mode mode;
	int selector;
	bool active;
};

/* Zero-initialize the table and every entry once per run. Do not clear,
 * reinitialize or replace entries while that run is live. */
struct fb_udp_flow_table {
	struct fb_udp_flow *flows;
	size_t capacity;
	uint64_t reuse_refused;
};

/* Caller authorizes the peer before admission. selector is -1 in hash mode;
 * prefix mode requires 0 or 1 on every packet and exactly two backends.
 * Existing flows retain their destination; changed selectors/configs fail.
 * An explicitly released tuple is never re-admitted: -EADDRINUSE increments
 * reuse_refused (counter overflow is fatal). A live tuple is a continuing
 * flow; UDP alone cannot detect that its source process has been replaced.
 */
int fb_udp_flow_route(struct fb_udp_flow_table *table, const struct fb_udp_key *key,
		      uint32_t backend_count,
		      enum fb_udp_route_mode mode, int selector, uint64_t now_ns,
		      size_t *index, bool *created);
int fb_udp_flow_ref(struct fb_udp_flow *flow, uint32_t generation);
int fb_udp_flow_unref(struct fb_udp_flow *flow, uint32_t generation);
bool fb_udp_flow_expired(const struct fb_udp_flow *flow, uint64_t now_ns,
			 uint64_t idle_ns);
/* Caller must first detach and close that flow's socket and settle collectors,
 * requests and notifications. The ref count is an additional guard only.
 * Generation tags protect asynchronous state, not old datagrams on the wire.
 * The harness must keep each authorized source port exclusive while its flow
 * is live and retire it when that source ends. Each run uses fresh source
 * ports. Restart/reuse fencing is outside the MVP; a delayed datagram carries
 * no generation here.
 */
int fb_udp_flow_release(struct fb_udp_flow *flow, uint32_t generation);

/* A tag is generation:32 | slot:24 | operation:8. An outstanding operation
 * keeps the slot busy. A wrapped generation retires the slot; stale or
 * duplicate CQEs must never retire a newer operation.
 */
struct fb_udp_slot {
	uint64_t tag;
	uint32_t generation;
	bool active;
};
int fb_udp_slot_arm(struct fb_udp_slot *slot, uint32_t index, uint8_t operation,
		    uint64_t *tag);
int fb_udp_slot_complete(struct fb_udp_slot *slot, uint64_t tag);

/* Validate only nonnegative terminal CQEs. A negative result transfers no
 * object/leases and the metadata pointer is not read. A malformed *positive*
 * descriptor makes ownership uncertain: fail the run, do not guess refills.
 */
int fb_udp_named_validate(const struct io_uring_opaque_datagram *m, int res,
			  uint64_t handle);
int fb_udp_mapped_validate(const struct io_uring_zcrx_dgram *m, int res,
			   uint64_t area_token, uint64_t area_len, size_t page_size);

#endif
