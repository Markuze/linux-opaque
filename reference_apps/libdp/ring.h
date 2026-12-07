/* SPDX-License-Identifier: MIT */
/*
 * ring: the raw io_uring layer of libdp.
 *
 * No liburing: the opaque opcodes, the opaque_store_id SQE field and the
 * 32-byte CQEs need the raw ABI. Modeled on the v9 selftest
 * (tools/testing/selftests/io_uring/opaque_obj.c, lines 31-135 at
 * 875cf36709ca). One ring per thread; nothing here is thread-safe.
 */
#ifndef LIBDP_RING_H
#define LIBDP_RING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>

/* One completion. With IORING_SETUP_CQE32 every CQE carries extra[2]. */
struct ring_event {
	uint64_t tag;		/* sqe->user_data */
	int32_t res;
	uint32_t flags;		/* IORING_CQE_F_* */
	uint64_t extra[2];	/* the opaque ABI's extra words */
};

struct ring {
	int fd;
	struct io_uring_params p;
	void *sq, *cq;
	struct io_uring_sqe *sqes;
	unsigned int *sq_head, *sq_tail, *sq_mask, *sq_array, *sq_flags;
	unsigned int *cq_head, *cq_tail, *cq_mask, *cq_overflow;
	void *cqes;
	size_t sq_size, cq_size;
	unsigned int sq_entries, cq_entries;
	int exit_error;		/* first close/unmap error from the most recent ring_exit */
	/* counters for the experiments */
	uint64_t n_sqes, n_enters, n_cqes;
};

/*
 * Set up a ring with IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN |
 * IORING_SETUP_CQE32, plus extra_flags. Returns 0 or -errno. cq_entries of
 * 0 means 4 * sq_entries. The opaque ABI requires exactly these setup flags.
 */
int ring_init(struct ring *r, unsigned int sq_entries, unsigned int cq_entries,
	      unsigned int extra_flags);
void ring_exit(struct ring *r);

/* Next free SQE, zeroed, or NULL when the SQ is full. Fill it, then ring_submit(). */
struct io_uring_sqe *ring_sqe(struct ring *r);

/* SQEs staged and not yet submitted. */
unsigned int ring_sq_pending(const struct ring *r);

/*
 * io_uring_enter() with IORING_ENTER_GETEVENTS: submits every staged SQE and
 * waits until at least wait_nr completions are available (0: do not wait).
 * With DEFER_TASKRUN, completions are only produced by this call, so call it
 * before ring_peek() even with nothing staged. Returns submitted or -errno;
 * -EINTR and -EBUSY are returned to the caller, not retried.
 */
int ring_submit(struct ring *r, unsigned int wait_nr);

/* Absolute ring-clock GETEVENTS wait, optionally with an atomic sigmask. */
int ring_submit_until(struct ring *r, const struct __kernel_timespec *deadline,
		      const sigset_t *sigmask);
/* Fail-closed disposable-ring ABS_TIMER probe; does not touch r's counters. */
int ring_probe_abs_timer(const struct ring *r);

/* Pop one completion; false when the CQ is empty. Never blocks. */
bool ring_peek(struct ring *r, struct ring_event *ev);

/* Completions waiting in the CQ. */
unsigned int ring_cq_ready(const struct ring *r);

/*
 * True while the kernel holds CQEs on its overflow list because the CQ ring was full (IORING_SQ_CQ_OVERFLOW in the SQ
 * ring's flags). ring_submit() moves them into the CQ ring as there is room; the flag clears when the list is empty.
 */
bool ring_cq_overflowing(const struct ring *r);

/*
 * CQEs the kernel dropped for lack of memory to list them (the CQ ring's overflow counter, cumulative): 0 unless the
 * system is out of memory.
 */
unsigned int ring_cq_dropped(const struct ring *r);

/* io_uring_register() wrapper: returns the syscall's result or -errno. */
int ring_register(struct ring *r, unsigned int opcode, void *arg, unsigned int nr_args);

#endif
