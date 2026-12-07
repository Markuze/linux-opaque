# `dp_reap_until`: explicit, completion-driven wait

This is an opt-in libdp primitive, not an application deployment or a
performance claim. A successful probe is **not** runtime or teardown
qualification. No application should enable this path for an experiment
until both source-matched isolated runtime tests and fatal-error cleanup have
been qualified separately.

## Capability and clock contract

`dp_enable_reap_until(dp)` is called on the same single owner thread as the
other dp operations. It returns 0 on success and caches success on this dp;
before success `dp_reap_until()` returns `-EOPNOTSUPP`. There is no automatic
fallback to legacy. Null `dp` returns `-EINVAL`. Opt-in failure must be
reported and the trial stopped rather than silently changing the wait mode.

The inspected source mechanism is limited to the specified old and candidate
7.3.0-rc6 source trees, not arbitrary deployed kernels. The actual dp ring
must advertise EXT_ARG, use SINGLE_ISSUER, DEFER_TASKRUN and CQE32, and use
neither IOPOLL nor SQPOLL. The application must leave the ring clock at its
default CLOCK_MONOTONIC: in particular it must not register or re-register a
clock through `dp_fd()` before enabling or while using this API. The library
cannot detect prior external clock registration. Violating this contract can
make the deadline incorrect.

Enablement creates a separate, empty, same-configuration disposable ring and
verifies that 100 ms from the monotonic epoch has already passed. It then
issues a zero-submit absolute GETEVENTS wait for that timestamp. `-ETIME`
strictly under 50 ms succeeds; `-ETIME` at or above 50 ms, or a clock not yet
past 100 ms, is inconclusive (`-EAGAIN`). Missing EXT_ARG or rejection of the
required setup/flags is `-EOPNOTSUPP`; other syscall errors, including
`-EINTR`, remain distinct. A nonnegative empty-ring wait is `-EIO`. A scheduler
stall may cause an inconclusive result even on a supported kernel. Probe
counters are excluded from the workload dp. The probe assumes a target whose
timeout implementation is source-verified; for actual capability qualification
run it only in an externally watchdog-bounded isolated process. A completely
broken kernel that ignores the timeout could otherwise hang in the probe.

## Reaping and ownership

`dp_reap_until(dp, ev, max, abs_monotonic, stop)` takes a valid non-null dp,
event array and absolute CLOCK_MONOTONIC `timespec`; `max` must be positive,
seconds nonnegative and representable as kernel signed 64-bit seconds, and
nanoseconds in `[0, 1000000000)`. Invalid arguments return `-EINVAL`. The
optional `stop` is a pointer to a `volatile sig_atomic_t` flag, not an `int *`;
neither pointer is retained beyond the call. All operations remain single-owner
thread operations.

* A positive return transfers up to `max` events exactly once in the existing
  synthesized FIFO order. The function translates up to the remaining CQE
  budget from each acquired snapshot before popping the FIFO, preserving CQE32
  translation and request lifetime rules. CQEs outside that processed portion,
  or arriving after the final snapshot, can be left for the next call.
  Returning events can leave newly staged SQEs unsubmitted;
  subsequent `dp_reap_until()` or `dp_submit()` advances them. Legacy reap
  still submits first.
* 0 means an expired deadline, an internal FREE completion, a fully drained
  close, or a bounded voluntary yield. A yield can leave actionable work or
  CQEs for the next call. It is not necessarily an OS scheduling yield.
* `-EINTR` means no returned application event and either a set stop flag or
  an observed unrelated interruption. A set stop and an already-expired
  deadline each cause one nonblocking GETEVENTS progress enter before their
  outcome if this call has not already entered; an available event still wins.
* Other negative errno values are errors. Observed fatal errors, including a
  signal-mask blocking or restoration failure, are retained privately if events or stop
  (or internal cleanup progress) take precedence; they remain until reported
  by a later call or the dp is closed. Distinct Linux errnos are retained;
  repeated instances of the same errno may be coalesced. The first error is
  reported first, with later distinct errors reported in errno order.
  When a persistent receive-stream arm has been staged, CQ loss is the
  exception: `-EBADR` takes precedence over events and remains sticky for
  the ring. Its byte cursors and totals are invalid; see `dp_recv_stream`
  and `dp_close` in `dp.h`. On any ring, observed CQ loss or an incomplete
  close drain quarantines potentially live request and caller-buffer
  ownership; a normal drain is not promised. `-ETIME` is a timeout only after
  event and stop checks; `-EBADR` and other unexpected errors are not timeouts.
  Three consecutive no-progress enters returning `-EBUSY`/`-EAGAIN` are
  explicitly reported, not treated as a successful wait; `-EAGAIN` can also
  originate from a clock or signal-mask error. Positive submission counts can
  hide a wait error in the kernel ABI: a hidden unrelated signal or other
  error cannot be reconstructed or retained. Stop, time, CQ and SQ state are
  checked again even after positive submission.

The internal checked-flush contract reports 0 only when there is no
immediately actionable unstaged backend or common accept-cancel work;
`-EBUSY` means such work remains owned locally because the SQ is full, and
allocation failure is `-ENOMEM`. Eligibility matters: user/budget-blocked
parked takes, capture holds, and sends queued behind an in-flight send are not
actionable. A nonblocking enter and another flush are required for SQ pressure;
the function never intentionally blocks with known actionable backlog. COPY
receive/send/close, OPAQUE deferred FREE/cancel/stream-close and common accept
cancellation participate. Internal CQEs cause another checked flush before a
wait. Partial submissions are accounted using the kernel SQ head and are not
restaged or replayed.

Each call processes at most 256 CQEs and normally at most 32 flush/snapshot
passes. The mandatory initial nonblocking progress enter for a pre-existing
stop or deadline can require one additional pass. On budget exhaustion it
returns 0 without blocking; the original absolute deadline is never reset.
These budgets bound decisions, not time spent in an individual flush, kernel
syscall, translation, scheduler, or caller. Existing counters retain their
meaning: SQEs count at staging, enters once per workload enter, submits once
per positive-return workload enter (not per SQE), and CQEs at consumption.

## Signals and teardown

With a non-null stop flag, signals are blocked while the flag is checked and
the caller's original mask is passed in the EXT_ARG structure for atomic
unmasking during the wait. The caller's mask is restored after the enter or
the pre-enter stop check; a restoration failure is fatal and is not described
as successful restoration. Signals deliberately blocked by the caller remain
blocked during the wait. This protocol covers signals delivered to the ring
owner, not arbitrary cross-thread cancellation. A null stop pointer uses no
signal mask. Converting an application signal handler to use a signal-safe
flag and handling controlled STOP independently are application work.

This API does not bound `dp_close()`. Existing `dp_close()` uses an unbounded
legacy drain and breaks it on unexpected errors before destroying backend and
connection state and ultimately closing the ring. Outstanding kernel
references after a fatal wait error therefore have an unresolved teardown
lifetime risk. Do not enable a deployment or claim safe fatal teardown until
that path has been separately investigated, repaired if needed, and tested in
isolated source-matched guests under an external watchdog.
