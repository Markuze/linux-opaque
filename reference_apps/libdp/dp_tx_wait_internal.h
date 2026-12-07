/* SPDX-License-Identifier: MIT */
/* Private to the matched TX experiment; not part of libdp's public API. */
#ifndef DP_TX_WAIT_INTERNAL_H
#define DP_TX_WAIT_INTERNAL_H

#include "dp.h"

/* Flush the backend, submit staged SQEs in one GETEVENTS enter with the
 * requested minimum, then drain all visible CQEs and application events.
 * Never pre-drain a ready kernel CQE. Fail with -EALREADY if a userspace FIFO
 * was already nonempty, or -EOVERFLOW if all events cannot fit in max; those
 * events remain queued. A partial successful submission fails with -EIO.
 * Group/closing dps are not supported. A pre-entry stop returns -EINTR
 * without entering; *entered says whether a syscall was attempted. The
 * caller must ensure a wait can complete. This does not change the public
 * dp_reap_min_observed buffered-first API. */
int dp_reap_enter_first(struct dp *dp, struct dp_event *ev, int max,
			unsigned int min_complete, const volatile sig_atomic_t *stop_flag, bool *entered);

#endif
