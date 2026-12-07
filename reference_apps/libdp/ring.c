/* SPDX-License-Identifier: MIT */
/*
 * ring: the raw io_uring layer of libdp. Modeled on the v9 selftest
 * (tools/testing/selftests/io_uring/opaque_obj.c at 875cf36709ca): the
 * 64-byte SQE and 32-byte CQE ABI without liburing. One thread per ring;
 * DEFER_TASKRUN means completions appear only inside io_uring_enter().
 */
#include <errno.h>
#include <linux/io_uring.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "ring.h"

static long uring_enter(int fd, unsigned int to_submit, unsigned int min_complete,
			unsigned int flags)
{
	return syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags,
		       NULL, 0);
}

int ring_init(struct ring *r, unsigned int sq_entries, unsigned int cq_entries,
	      unsigned int extra_flags)
{
	int fd;

	memset(r, 0, sizeof(*r));
	if (!sq_entries)
		return -EINVAL;

	r->p.flags = IORING_SETUP_SINGLE_ISSUER |
		     IORING_SETUP_DEFER_TASKRUN |
		     IORING_SETUP_CQE32 |
		     IORING_SETUP_CQSIZE | extra_flags;
	r->p.cq_entries = cq_entries ? cq_entries : 4 * sq_entries;
	fd = syscall(__NR_io_uring_setup, sq_entries, &r->p);
	if (fd < 0)
		return -errno;
	r->fd = fd;

	r->sq_size = r->p.sq_off.array + r->p.sq_entries * sizeof(unsigned int);
	r->cq_size = r->p.cq_off.cqes +
		     r->p.cq_entries * sizeof(struct ring_event);
	if (r->p.features & IORING_FEAT_SINGLE_MMAP) {
		r->sq_size = r->sq_size > r->cq_size ? r->sq_size : r->cq_size;
		r->cq_size = r->sq_size;
	}
	r->sq = mmap(NULL, r->sq_size, PROT_READ | PROT_WRITE, MAP_SHARED,
		     r->fd, IORING_OFF_SQ_RING);
	r->cq = (r->p.features & IORING_FEAT_SINGLE_MMAP) ? r->sq :
		mmap(NULL, r->cq_size, PROT_READ | PROT_WRITE, MAP_SHARED,
		     r->fd, IORING_OFF_CQ_RING);
	r->sqes = mmap(NULL, r->p.sq_entries * sizeof(*r->sqes),
		       PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
		       IORING_OFF_SQES);
	if (r->sq == MAP_FAILED || r->cq == MAP_FAILED || r->sqes == MAP_FAILED) {
		int rc = -errno;

		ring_exit(r);
		return rc;
	}

	r->sq_head = r->sq + r->p.sq_off.head;
	r->sq_tail = r->sq + r->p.sq_off.tail;
	r->sq_mask = r->sq + r->p.sq_off.ring_mask;
	r->sq_array = r->sq + r->p.sq_off.array;
	r->sq_flags = r->sq + r->p.sq_off.flags;
	r->cq_head = r->cq + r->p.cq_off.head;
	r->cq_tail = r->cq + r->p.cq_off.tail;
	r->cq_mask = r->cq + r->p.cq_off.ring_mask;
	r->cq_overflow = r->cq + r->p.cq_off.overflow;
	r->cqes = r->cq + r->p.cq_off.cqes;
	r->sq_entries = r->p.sq_entries;
	r->cq_entries = r->p.cq_entries;
	return 0;
}

void ring_exit(struct ring *r)
{
	int error = 0;

	if (r->sqes && r->sqes != MAP_FAILED)
		if (munmap(r->sqes, r->p.sq_entries * sizeof(*r->sqes)) && !error) error = -errno;
	if (r->cq && r->cq != MAP_FAILED && r->cq != r->sq)
		if (munmap(r->cq, r->cq_size) && !error) error = -errno;
	if (r->sq && r->sq != MAP_FAILED)
		if (munmap(r->sq, r->sq_size) && !error) error = -errno;
	if (r->fd >= 0)
		if (close(r->fd) && !error) error = -errno;
	memset(r, 0, sizeof(*r));
	r->fd = -1;
	r->exit_error = error;
}

struct io_uring_sqe *ring_sqe(struct ring *r)
{
	unsigned int tail = __atomic_load_n(r->sq_tail, __ATOMIC_RELAXED);
	unsigned int head = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
	unsigned int index;

	if (tail - head >= r->sq_entries)
		return NULL;
	index = tail & *r->sq_mask;
	memset(&r->sqes[index], 0, sizeof(r->sqes[index]));
	r->sq_array[index] = index;
	__atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
	r->n_sqes++;
	return &r->sqes[index];
}

unsigned int ring_sq_pending(const struct ring *r)
{
	return __atomic_load_n(r->sq_tail, __ATOMIC_RELAXED) -
	       __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
}

int ring_submit(struct ring *r, unsigned int wait_nr)
{
	unsigned int pending = ring_sq_pending(r);
	unsigned int flags = IORING_ENTER_GETEVENTS;
	long rc;

	/* DEFER_TASKRUN also needs an enter when there are no SQEs.  The
	 * enter is the userspace-to-kernel progress point for CQEs. */
	rc = uring_enter(r->fd, pending, wait_nr, flags);
	r->n_enters++;
	if (rc < 0)
		return -errno;
	return (int)rc;
}

int ring_submit_until(struct ring *r, const struct __kernel_timespec *deadline,
		      const sigset_t *sigmask)
{
	struct io_uring_getevents_arg arg = {0};
	long rc;

	arg.ts = (uintptr_t)deadline;
	if (sigmask) {
		arg.sigmask = (uintptr_t)sigmask;
		arg.sigmask_sz = _NSIG / 8;
	}
	rc = syscall(__NR_io_uring_enter, r->fd, ring_sq_pending(r), 1,
		     IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG |
		     IORING_ENTER_ABS_TIMER, &arg, sizeof(arg));
	r->n_enters++;
	return rc < 0 ? -errno : (int)rc;
}

static bool ring_abs_config(const struct ring *r)
{
	const unsigned int required = IORING_SETUP_SINGLE_ISSUER |
		IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQE32;

	return (r->p.features & IORING_FEAT_EXT_ARG) &&
	       (r->p.flags & required) == required &&
	       !(r->p.flags & (IORING_SETUP_IOPOLL | IORING_SETUP_SQPOLL));
}

int ring_probe_abs_timer(const struct ring *r)
{
	const struct __kernel_timespec expired = { .tv_sec = 0, .tv_nsec = 100000000 };
	struct timespec before, after;
	struct ring probe;
	int rc;

	if (!ring_abs_config(r))
		return -EOPNOTSUPP;
	rc = ring_init(&probe, 2, 2, 0);
	if (rc)
		return rc == -EINVAL || rc == -ENOSYS ? -EOPNOTSUPP : rc;
	if (!ring_abs_config(&probe)) {
		rc = -EOPNOTSUPP;
		goto out;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &before)) {
		rc = -errno;
		goto out;
	}
	if (before.tv_sec < 0 ||
	    (before.tv_sec == 0 && before.tv_nsec <= expired.tv_nsec)) {
		rc = -EAGAIN;
		goto out;
	}
	rc = ring_submit_until(&probe, &expired, NULL);
	if (rc == -EINVAL || rc == -ENOSYS) {
		rc = -EOPNOTSUPP;
		goto out;
	}
	if (rc != -ETIME) {
		if (rc >= 0)
			rc = -EIO; /* an empty ring cannot satisfy min_complete=1 */
		goto out;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &after)) {
		rc = -errno;
		goto out;
	}
	/* At least 50 ms, including a backwards clock, is inconclusive. */
	if (after.tv_sec == before.tv_sec && after.tv_nsec >= before.tv_nsec &&
	    after.tv_nsec - before.tv_nsec < 50000000)
		rc = 0;
	else if (after.tv_sec > before.tv_sec && after.tv_sec - 1 == before.tv_sec &&
		 after.tv_nsec < before.tv_nsec &&
		 1000000000L - before.tv_nsec + after.tv_nsec < 50000000)
		rc = 0;
	else
		rc = -EAGAIN;
out:
	ring_exit(&probe);
	return rc;
}

bool ring_peek(struct ring *r, struct ring_event *ev)
{
	unsigned int head = *r->cq_head;
	struct ring_event *cqes = r->cqes;
	struct ring_event *slot;

	if (head == __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE))
		return false;
	slot = cqes + (head & *r->cq_mask);
	memcpy(ev, slot, sizeof(*ev));
	__atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
	r->n_cqes++;
	return true;
}

unsigned int ring_cq_ready(const struct ring *r)
{
	return __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE) - *r->cq_head;
}

bool ring_cq_overflowing(const struct ring *r)
{
	return __atomic_load_n(r->sq_flags, __ATOMIC_RELAXED) & IORING_SQ_CQ_OVERFLOW;
}

unsigned int ring_cq_dropped(const struct ring *r)
{
	return __atomic_load_n(r->cq_overflow, __ATOMIC_RELAXED);
}

int ring_register(struct ring *r, unsigned int opcode, void *arg,
		  unsigned int nr_args)
{
	long rc = syscall(__NR_io_uring_register, r->fd, opcode, arg, nr_args);

	return rc < 0 ? -errno : (int)rc;
}
