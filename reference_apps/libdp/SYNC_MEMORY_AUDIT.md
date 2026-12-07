# Synchronous kernel-facing memory: CQ-loss audit

This is a userspace source audit, not a target-kernel teardown qualification.
The kernel references below are to historical source
`cfa3bdc3c822b4e6816fe5e9631999fcfdc2ea25`, not a claim about the final FULL
kernel. Its `io_uring/opaque.c:5145` stores `addr3` as a userspace pointer;
`io_opaque_stat_copy` writes through it at issue time, and
`io_uring/opaque_compact.c:924` reads the policy through it at issue time.

| Call/path | Kernel-facing memory and lifetime |
|---|---|
| `dp_stat` / opaque `STAT` | The synchronous caller's output is populated only after the terminal CQE. The SQE instead names a heap allocation owned by its request. On an unretired enter error or CQ loss, neither allocation is recycled; a later terminal dispatch releases them, or fatal close retains them until worker exit. |
| `dp_open` / opaque `SET_POLICY` | A setup SQE previously named a stack policy. It now names request-owned heap memory. An error or CQ loss before retirement closes the unpublished ring but retains the dp, backend, request and policy until worker exit. An observed terminal CQE permits normal release. The normal setup starts on a fresh ring with one policy SQE, but the code does not rely on that to reclaim an unretired request. |
| `dp_reap*`, `dp_submit`, `dp_enable_reap_until` | Signal masks and EXT_ARG timespecs are arguments to the synchronous enter, not buffers named by a submitted request. Historical `io_get_ext_arg` copies the argument and timespec during the syscall. Requests already on the ring retain their own documented lifetimes. |
| Store, file, eventfd and MAIO registration | `ring_register` is a synchronous `io_uring_register` call, not a staged SQE. The historical opaque registration copies the registration and config within the syscall (`opaque_register.c:287`); MAIO registration's temporary descriptors are syscall arguments, while the resulting mappings and kernel registrations have separate lifetimes. The exact final kernel's registration paths still require source-matched review. |
| Local observations | `dp_limits`, `dp_counters`, `dp_ring_sizes`, `dp_maio_stat` and connection accessors do not submit a request that retains the caller's output buffer. MAIO stats read the mapped counter region in place. |

Tagged `dp_inspect`, `dp_read`, `dp_value_extents` and `dp_create` are
asynchronous, not synchronous queries. Their caller-provided buffers must
remain valid through the corresponding terminal completion. On observed CQ
loss or a drain error leaving requests/connections unretired, that terminal
cannot be relied upon: `dp_close` quarantines the ring-owned state on **any**
ring, and the caller must not free/reuse any potentially referenced buffer or
continue group teardown before worker exit. Close also drains FREE requests
created by releasing forgotten values before normal backend cleanup.
The fake regression covers a pending `dp_inspect` without a receive-stream
arm as well as the two synchronous SQE paths. It cannot establish real kernel
ordering or asynchronous process-exit safety; those need separately scoped,
source-matched operator qualification.
