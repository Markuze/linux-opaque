# Future work

This is a roadmap, not a claim that a reviewed issue occurred in the lab. Historical donor validation
does not qualify the actual combined kernel. Establish its exact source and configuration before integration
review, builds and native tests; see [PATCHSET-MAP.md](PATCHSET-MAP.md).

## MAIO slot ownership
**Expected:** Preserve ordinary `mmap`, registered-buffer and `SEND_ZC` interfaces. A late external
reference can overlap an already-posted descriptor but must block the next device or COPY handoff;
references preserve lifetime, not immutable bytes. A refcount snapshot is not a slot handoff.
**Evidence:** Source review and an unexecuted race model; an admission contract is not proven.
**Verify:** Test `io_uring/zcrx.c` and actual descriptor/fragment submission with fixed buffers, cross-ring
mappings, secondary MMUs, late references, exhaustion/fallback, release and recovery.

## Queue lifecycle and retention
**Expected:** Ambiguous detach or rollback retains physical ownership, registry and backing until detach is
confirmed and outstanding references drain. Quiescing is not a hardware drain; no automatic interface-down
action occurs, and retention can be indefinite.
**Evidence:** Separate lifecycle/provider candidates and compatibility checks; combined native qualification is pending.
**Verify:** Exercise `net/core/netdev_rx_queue.c` paths for failure, rollback, freeze, lease teardown and unregister.

## Timed block requests
**Expected:** A linked deadline covers eligible queued work, including async and drain paths, without arming
later chain members early. Once timeout wins admission, no new child is admitted; already-admitted I/O drains.
A failed or timed-out WRITE can have partial device effects. Task-work service and backing I/O preclude a hard
wall-clock completion guarantee.
**Evidence:** An R3 candidate has bounded mock/model checks; integrated kernel validation is pending.
**Verify:** Test queued/running requests, deadline/child races, completion ownership, later media errors, task exit,
linked successors and untimed controls on the combined kernel.

## Receive authorization and terminal state
**Expected:** Acquisition and each capture, retained-byte replay or discard decision use the appropriate request
credentials. Queued bytes precede FIN or error delivery; ordinary transient errors do not become sticky terminal
state. A parked stream distinguishes pending termination from drained EOF without consuming data.
**Evidence:** Private receive candidates have source and host-fixture checks; the proposed status flag is unqualified.
**Verify:** Test `io_uring/opaque.c` and receive paths with personalities, allowed/denied decisions, retained bytes,
FIN, reset, transient errors, parked status, polling and cancellation without consuming a refused portion.

## UDP, UAPI and dense buffers
**Expected:** Reconcile proposed 104-byte ZCRX statistics and 16/48-byte defaults with D5's 448-byte vector STAT;
diagnostic writes respect admitted capacity and default-off configuration.
Dense/HOLD packing must not turn uncertain mutable input into proof of stable input.
**Evidence:** UDP layout/fixture compilation and dense bounded models are not combined native runs.
**Verify:** Check `include/uapi/linux/io_uring/zcrx.h`, merged callers, prefixes/canaries, diagnostics off/on,
UDP policy outcomes, dense admission, high-order inventory and WRITE/CONSUME behavior.

## Raw block device qualification
**Expected:** Positive driver admission is limited to BRD in the proposed design; even BRD needs native qualification.
Virtio-blk is not qualified, including capacity-change handling.
**Evidence:** Source-level driver analysis and a BRD-only candidate, not device qualification.
**Verify:** Test BRD scan, partitions, aliases and lifecycle; establish a capacity-change and in-flight-I/O
contract before considering additional drivers such as `drivers/block/virtio_blk.c`.

## NET and mapped receive
**Expected:** `net/core/skbuff.c` accounting and cleanup preserve accepted-prefix semantics; mapped receive and D5
preserve page provenance, clipping, packing and diagnostic accounting.
**Evidence:** The NET check-in and M3a source/host checks are not a combined kernel build or runtime result;
retained KUnit expectations were not executed there.
**Verify:** Build and run combined NET and receive tests, including mapped-page lifetimes, fragment cleanup,
D5 packing, park accounting and diagnostics in both configurations.

## Current source disposition after M3c

The live combined candidate now includes named/mapped IPv4 UDP, its existing compact tests,
the 104-byte ZCRX statistics capacity contract, provider-aware skb coalesce/condense, and the
fixed-buffer-only `SEND_ZC_NO_RX_COPY` and Opaque managed-ubuf donor paths. These are source integrations,
not native qualification or resolutions of the outstanding ownership/lifecycle work above.
The target's ordinary fallback-CQE copy-count/event semantics are retained; the donor's
different common receive fragment-call cadence is intentionally not ported. UDP descriptor
copy accounting remains specific to that new path. The reviewed NET splice/accounting
implementation and M3b BIO/DENSE/HOLD/FREE source are retained. No new MM policy, provider
teardown redesign, FUSE implementation or reviewer-remediation project is included.
