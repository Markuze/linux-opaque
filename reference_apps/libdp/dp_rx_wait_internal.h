/* SPDX-License-Identifier: MIT */
/* Private to the matched R1 receive experiment; not a public libdp API. */
#ifndef DP_RX_WAIT_INTERNAL_H
#define DP_RX_WAIT_INTERNAL_H

#include "dp.h"

#define DP_RX_WAIT_TIMEOUT_NS 100000000ULL

struct dp_rx_wait_record {
	bool entered;
	unsigned int min_complete;
	uint64_t timeout_ns;
	uint64_t cqes_drained;
	int enter_result;
};

/* R1-only: flush locally staged backend work, enter once with GETEVENTS,
 * min_complete=1 and a 100-ms relative EXT_ARG timeout, then drain the CQ
 * to empty. A nonempty library FIFO before or after flush, unsupported
 * ring/group state, failed flush and CQ loss refuse the wait. A cleanup error
 * discovered while draining also fails the round, retaining queued events.
 * If SQEs remain unsubmitted immediately after enter, drain the CQ but return
 * -EIO and retain application events: a partial round is not admissible.
 * If events cannot fit, retain the whole FIFO and return -EOVERFLOW. rec
 * describes this call, including a skipped enter; the caller must persist
 * every record and refuse incomplete traces or any failed round. */
int dp_reap_min_relative_observed(struct dp *dp, struct dp_event *ev, int max,
				  unsigned int min_complete, struct dp_rx_wait_record *rec);

#endif
