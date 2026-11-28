.. SPDX-License-Identifier: GPL-2.0

===================================
io_uring opaque TCP payload objects
===================================

OPAQUE_OBJ retains TCP payloads in the kernel. Applications inspect framing
through bounded copies, select complete payload ranges, and transmit or cache
those ranges through generation handles. The payload is not mapped into the
application's address space, and the application cannot change it. One
exception exists. A privileged process can bind a store to the area of a MAIO
zcrx instance. It maps the area, and it reads and writes the payload in place.
A store that is not bound can hold pages of the area too, if it captures from a
queue that the instance owns. See "Stores in the area of a MAIO instance" and
"Writes". Eligible ordinary RX pages are
retained; unsafe backing is copied into independently owned pages. An
allocation larger than the entire capture limit also uses this fallback so
that small stores can make progress.

Exclusive vector receive: named and mapped (experimental)
========================================================

This is a separate, capture-only store mode, not a conversion of a shared
store. Its draft ABI uses ``IORING_REGISTER_OPAQUE_RX`` (40), and the
``IORING_OP_OPAQUE_OBJ`` suboperations ``RECV_VECTOR`` (16) and
``FREE_VECTOR`` (17). Suboperation 14 is reserved for UDP; consume-only
``DISCARD_MULTISHOT`` uses 15. The experimental implementation
requires independent review and correctness/sanitizer qualification before use;
the presence of header constants is not evidence of a qualified feature.

Setup and attachment
--------------------

The owning ring must have ``SINGLE_ISSUER | DEFER_TASKRUN | CQE32``. CQE16,
CQE_MIXED, SQPOLL and IOPOLL are rejected. Vector registration is unsupported
on 32-bit kernels or without MMU; ordinary scalar OPAQUE is not disabled.
The fixed-width/aligned ABI is also intended for compat32 callers on a 64-bit
kernel, but that compilation/runtime gate is separate. Owner state is
serialized by the core ring lock; it is never issued on io-wq. SQE flags,
including ASYNC, links and CQE_SKIP_SUCCESS, are rejected for these commands.

Register with ``nr_args = 1`` and ``io_uring_opaque_rx_register``. CREATE
requires ``IORING_OPAQUE_RX_EXCLUSIVE`` and zero output/reserved fields.
Named CREATE requires ``zcrx_id = 0``, does not look up that ID and returns
capabilities ``NAMED|READ``. Mapped CREATE requires ``EXCLUSIVE|MAPPED`` and
configured ZCRX/page_pool support. It looks up ``zcrx_id`` in the owning ring,
including a real instance at ID zero, and binds an open kernel MAIO area.
Missing, closed and non-MAIO IDs return -ENXIO, never named output.
Unsupported kernels return -EOPNOTSUPP. Mapped CREATE returns capabilities
``MAPPED_EXTENTS|READ``, not ``NAMED``.
Limits include at most 1024 power-of-two data slots, 64 entries/vector, one
stream/status slot, 65536 live objects, 65536 bytes/object, 1024 control
requests, a 1 GiB page-aligned hard limit and a 64 MiB metadata limit. Zero
limits and configurations unable to admit a worst-case builder plus restore
headroom are rejected. Smaller resource limits may reject otherwise legal
combinations.

Vector RX requires ``max_arms = 1`` per domain. A request for more than
one slot within the ABI's reserved limit returns -EOPNOTSUPP; zero or values
outside that limit return -EINVAL. A second prepared or active RECV_VECTOR
returns -EBUSY without consuming bytes or replacing the first arm. A second
STREAM_ATTACH while the single stream slot is occupied returns -ENOSPC.
Cancellation restores at most one incomplete suffix, so the setup-reserved
builder headroom permits its rearm after published handles have been freed.
Stream/domain close releases that retained suffix. Multi-arm/multi-stream
cancellation needs a separate headroom design and is deferred. Four-core
capture uses one ring and domain per worker, not four slots in one domain.

In named mode, metadata, external retained-page capacity and the complete resident private
copy inventory fit the admitted hard limit. Allocation rounding is included
conservatively. Setup precharges memcg retention and actual allocated storage;
memlock reserves the hard limit and core separately accounts the mapped
regions. These reservations can exceed current live-payload use. Unused copy
stock and unused reservations are not live object backing. Ordinary store
accounting is unchanged.

STREAM_ATTACH uses ``io_uring_opaque_rx_stream`` under the same registration
selector. It returns a generation token and status index without consuming
bytes. Only a connected TCP socket without another RX owner, custom protocol,
repair or urgent data is accepted. ``SO_RCVLOWAT`` must be 1 at attachment.
While attached, non-1 low-watermark changes return -EBUSY (0, which normalizes
to 1, remains valid), so they cannot hide native readiness. Ordinary RX owners
do not acquire this restriction. Scalar COLLECT, shared-store import/export,
SEND, CREATE, compaction and policy changes are unsupported
on an exclusive domain. READ_OBJECT, OBJECT_STAT, STAT, STREAM_STAT,
STREAM_CLOSE and scalar FREE are owner-local adapters.

Mapped area, credits and accounting
----------------------------------

Let ``P = PAGE_SIZE``, ``S = max_object_size``, ``L = max_live`` and
``R = ceil(S / P) + 1``. Mapped CREATE requires at least ``(L + 2) * R`` area
slots, otherwise -ENOSPC. It allocates ``(L + 1) * R`` typed-root descriptors,
twice as many extent descriptors, a direct owner-local lookup indexed by area
slot and reference kind, and an ``R``-entry copy-credit array. The extra root
margin covers one restored suffix; one builder's unused physical-copy reserve
also fits the area bound. Rounded setup metadata, with an additional allocation
overhead margin, must fit ``metadata_limit``. This metadata budget plus
``(L + 2) * R * P`` must fit ``hard_limit``, otherwise -EMSGSIZE.

These are domain retention/reserve credits, not ownership of the whole area.
The actual area allocation remains charged once to its original MAIO memcg
and memlock owner. A mapped domain charges its accounted setup metadata to its
registrant and reserves its conservative metadata budget against memlock;
core also charges the result/ACK regions. It does not precharge area pages a
second time. Imports do not move the area charge to the importer. Named
accounting is unchanged.
With ``N = (L + 1) * R`` root credits and ``C = R`` copy credits, a domain in
memcg X may pin up to ``N + C = (L + 2) * R`` pages
charged to the MAIO owner's memcg Y without a matching physical-page memlock
reservation in X. This policy does not provide tenant isolation; the original
area owner remains responsible for that allocation.

No copy pages are taken at CREATE. Before consuming a builder's first byte,
the owner ensures ``ceil(object_size / P) + 1`` actual area pages of copy credit,
taking only the shortfall. Unused credits belong to the active arm: they survive
completed builders, publication, idle and CQ/result-ring parking. Consecutive
direct-input objects therefore do not take or return copy pages after the first
reserve. Unused credits return through MAIO at arm finalization, cancel, restore
or close. Used credits become mapped-copy roots and return to the provider on
their last local put, not to the arm's reserve. A failed partial top-up returns
all unused credits and terminates with -ENOBUFS through the local-error restore path,
without consuming the unretainable bytes. It does not introduce a shortage
park or a busy retry. Kernel rearm remains possible after terminal/ledger ACK;
an exhaustion invalidates a no-copy comparison cell.

The size check cannot reserve stock held by NIC descriptors, pool caches,
TCP/OFO or other imported/shared users. Competition can therefore still cause
the terminal shortage above. Domain exclusivity is not a whole-area lease.
Measurements need a dedicated instance and an explicit network/receive-buffer
budget; no general progress guarantee follows from the CREATE minimum alone.

Result and acknowledgment mappings
----------------------------------

Map exactly the returned ``result_bytes`` at ``result_offset`` read-only and
the separate ``ack_bytes`` at ``ack_offset`` read-write, both MAP_SHARED.
Result mappings reject PROT_WRITE and cannot be upgraded by mprotect. Both
mapping types reject execution/private mappings and are not inherited on fork.
Existing PTE references retain the metadata pages after domain/ring teardown.
The kernel maintains a private record shadow and never trusts mapped records
for slot release or revoke.
Mapped entries carry ``IORING_OPAQUE_OBJECT_F_MAPPED``; entries still contain
handles and lengths, never payload addresses or area offsets.

Mapped ``OBJECT_EXTENTS`` uses the existing scalar pair format. A zero-length
query or short buffer returns -EOVERFLOW with the required byte count in
CQE32 extra1, without writing pairs. Successful output is the pair-vector byte
count. Every page-bounded pair belongs to the bound area and lengths sum to
the object length. The entire private vector is checked before user writes;
a nonmember or malformed extent returns -EIO, never a successful ``UNMAPPED``
pair. Invalid user output returns -EFAULT and may leave a written prefix,
including part of a pair; discard the entire output on error. Short-buffer
-EOVERFLOW is different and writes nothing. Stale handles return -ESTALE.
Named vector domains continue to reject this operation with -EOPNOTSUPP.
Keep the object held while using its mapped spans; metadata ACK is not FREE.
``READ_OBJECT`` remains supported for both modes.

Acquire-load the result header's 64-bit tail before reading records. Sequence
1 occupies slot 0; slot index is ``(sequence - 1) & (ring_entries - 1)``.
Check record sequence, count, entry sizes, cookie and arm generation. After
copying/retaining every entry, release-store the consumed sequence to the ACK
head. ACK recycles metadata only, never handles. A backward/future head causes
sticky -EPROTO and revocation. Sequences and generations retire instead of
wrapping.

Status slots lie outside the ordinary data ring. Read version with acquire,
retry if odd, copy fields, execute a read barrier before rereading version,
and retry if it changed. A stable snapshot identifies the arm, committed
cursor, last data sequence, park episode/reason, needed credit and terminal
result. After observing finalization and acknowledging its data, release-store
the terminal generation to ``terminal[status_index]``. A new arm cannot replace
that terminal snapshot until both acknowledgments are observed.
Resuming a parked arm republishes a non-terminal NOT_PARKED snapshot with
result and needed credit zero. A later park publishes its new reason normally;
userspace must not keep KICKing based on a superseded park episode.

Arm, completion and release
--------------------------

RECV_VECTOR supplies fd=-1, the store selector, addr=stream token, off=the
current undecided frontier, len=exact object size S, and addr3=a once-snapshotted
``io_uring_opaque_recv_vector``. ``max_per_cqe`` must not exceed ``max_live`` or
the registered vector capacity. The persistent arm cuts consecutive exact-S
objects across receive calls, retaining a private incomplete builder on idle.
It flushes complete objects on a full vector, idle or pressure, not only when
the vector fills. EOF/transport error can produce one final short object;
idle and cancellation cannot. Capture is bounded by vector, byte and visit
budgets per activation. This stage preflights each entire skb layout before
consumption: at most 128 tree/fragment/child-edge visits and depth 8 are
supported. Larger layouts fail with -E2BIG before consuming bytes from that
skb; an incomplete earlier prefix is restored. An admitted layout fits both
preflight and a page-bounded capture within a fresh activation's visit budget,
so a deep-offset budget retry cannot repeat forever without progress.

Mapped capture retains only safe pages of its bound area. Outside-area,
wrong-area, shared/cloned ancestry, locked/slab linear heads, compound pages and
excess fragmentation copy into area credits, counted in ``STAT.copied_bytes``.
Ordinary fallback storage is never published in mapped output. Named skb
preflight continues to reject MAIO-backed trees, even when selecting an
ordinary head. Readability, depth, visit and activation bounds are unchanged.

Like scalar capture, vector capture can retain an unshared page-backed linear
head only when ``!skb_head_is_locked(skb)``. Slab and cloned heads cannot pass
that criterion. Unsafe ancestry, including a frag_list ancestor, still forces
copying. The append clips at a base-page boundary and never retains a compound
allocation against a single-page credit. A recyclable head uses its actual
page-pool reference kind; borrowed pool/provider metadata is inspected only
while the source skb holds its pool unit. The existing bound-area provenance
policy applies to heads exactly as to frags.

Before a budget copy, eligible direct coalescing costs no root or extent, and
last-root/area-slot reuse costs no root and one extent. A new direct root costs
one of each. The operation must leave enough reserved roots and extents for
dense copies of the entire remaining suffix, without assuming that a previous
COPY tail stays usable after a direct append. Named COPY packing, like mapped
COPY packing, applies only to input that must copy or cannot afford that direct
successor. These choices do not enlarge the per-builder reserve formula or
eliminate fallback for arbitrarily fragmented input.

Mapped roots distinguish plain page references, skb-protected same-instance
pool references and synthetic no-pool copy references. The setup-owned
slot/kind lookup shares one underlying reference across adjacent cuts, A/B/A
and retained replay; different reference kinds stay separate. Mapped-copy
roots are sealed before publication or restore. FREE validates the whole batch
before detach and drops only the last local root reference. Logical FREE need
not trigger a provider callback or advance its recycle epoch: generic pool
recycling may retain the page. Plain outsiders can leave a returned slot in
LIMBO until quiet. Close releases roots and unused credits before its MAIO
binding; existing area PTEs can outlive domain/instance close. The area remains
userspace-writable, not an immutable kernel-control store.

Record publication transfers ownership before CQ notification. Only F_MORE
has CQE flag semantics. Extra2 encodes kind in bits 56..63, status index in
32..55 and store id in 0..31. Extra1 is the data sequence for DATA, or coherent
status version for STATUS/FINAL. DATA has positive res=object count and MORE;
STATUS may have negative res=-ENOBUFS with MORE. Decode kind, not result sign.
FINAL is separate, has no MORE, and has res=0 for EOF or a negative errno.

Object, root-metadata, result-ring or CQ pressure parks before unsafe capture.
Mapped physical-copy shortage instead terminates as described above.
Parking disarms native socket readiness: packets do not repeatedly wake a
credit-starved arm. A head store alone is not a wake. Submit a KICK control or
FREE_VECTOR after acknowledging a batch to run the serialized credit recheck.
CQ overflow preserves the published record and parks capture. CQ_DROPPED or a
failed overflow allocation is sticky fatal: no more capture, revoke private
live slots and attempt final completion once. Final CQ delivery cannot be
guaranteed after core CQ loss; the terminal ledger remains authoritative.

FREE_VECTOR supplies fd=-1, store selector, addr=off=0, len=count (1..64) and
addr3=``io_uring_opaque_free_vector``. Prep snapshots the entire handle array.
Execution validates domain, generation and duplicates before detaching any
slot. Success returns count; failure returns errno and the first bad index in
extra1, with no handles consumed. Duplicates are -EINVAL, stale/double FREE is
-ESTALE and wrong-domain handles are -EXDEV. Never blindly retry after CQ loss.
Handles and stream tokens are scoped to their owning ring/domain, not globally
unique or transferable across rings. Re-created domains recycle index ranges
but seed generations above the owning ring's prior generation high-water mark;
stale generations are rejected and exhaustion never wraps.

Cancellation finalizes at an owner safe point, publishes valid completed
objects, restores the incomplete builder and returns final -ECANCELED. It
does not revoke the published prefix. Closing a stream can discard retained
unpublished bytes; domain/ring close revokes remaining handles. Normal
UNREGISTER returns -EBUSY while commands, handles, streams or unacknowledged
records/status remain. Ring close is the force-revoke path.
After a fatal domain revoke, UNREGISTER ignores the invalid head and stale ACKs
once commands and stream references have drained, releasing the domain without
requiring ring close. A small ring-owned identity high-water mark persists
until ring destruction to reject stale identities after re-creation.

``OBJECT_STAT.backing_bytes`` counts unique typed-root charges within that
object, not extent references. ``STAT.backing_bytes`` counts the domain's live
root charges; a shared root may serve multiple objects. For mapped domains,
it excludes unused physical copy credits and is not total area occupancy.
Mapped vector RX uses the MAIO provider's recycle and quiet checks, not a
whole-area lease or a synchronization-compliance guarantee.
Provider telemetry and measurement qualification are separate.

Mapped vector diagnostics
-------------------------

``CONFIG_IO_URING_ZCRX_MAIO_DIAG`` defaults to n and requires ZCRX and DEBUG_FS.
When enabled, each MAIO instance allocates accounted per-CPU task, serving-softirq
and hardirq counters at setup. They survive domain destruction, queue detach and
delayed pool release callbacks, until final instance destruction. Diagnostic
counters use local preemption/IRQ exclusion, not shared diagnostic atomic RMWs.
These probes have substantial unmeasured overhead, including within odd-sequence
intervals. They do not change the provider's authority, finite scans, quiet checks,
exhaustion or fallback policy. ``CONFIG_PAGE_POOL_STATS`` is separate; enable it
for generic page-pool evidence as well. Provider callback counts are not generic
page-pool fast/cache/ring/magazine recycling counts.

The root-readable, read-only debugfs file is
``io_uring_maio/instance-<generation>``. Generation is monotone within a boot;
record the host boot identity separately. Imports share the same instance and
generation. One area belongs to an instance. The area token is not a globally
unique instance identifier. Each pool setup also gets an instance-local generation,
queue and ifindex, retained for diagnostics after that pool is destroyed.

Opening the file retains only diagnostic storage, using a slow control-plane
mutex and an ordinary observer reference count, never an ifq, area-user or pool
reference. The first read or seek freezes a detached, accounted snapshot; later
reads/seeks use that snapshot. To observe terminal close/GC/unmap, open a second
file before teardown but do not read or seek it until instance removal. It
remains readable after unlink and reports ``lifetime final``. Closing the last
observer then frees diagnostic storage. It cannot delay pool or area teardown.
Snapshot census uses the existing allocation lock and walks the area; never read
it inside a measured interval. Its acquisition is the explicitly observer-only
``DIAG_CENSUS_LOCK`` site, not provider work. Final metadata destruction also
caches one census, adding an O(area slots) diagnostic close cost. A ``cached``
census describes authority immediately before area destruction, not live pages
after unmap. ``none``/slots=0 means no attached census (setup failure/unwind), not
a measured empty area. Lifetime is safe during activity, but counter
fields may tear or skew and fast state transitions may race the census. Exact
accounting requires externally established quiescence, including callbacks and
GC, and a stable instance/pool/CPU inventory. NMI entry is unsupported, not a
fourth zero-valued context. No provider decision consumes a diagnostic value.

Schema version 1 is line-oriented, with this order::

  schema <version> generation <g> sites <s> rows <r> quiescence external nmi unsupported lifetime <active|final> census <live|cached|none>
  area <id> slots <a> free <f> owned <o> limbo <l> gone <x> returning <t>
  columns pool cpu context ifindex queue site kind hits ok fail value
  <pool> <cpu> <context> <ifindex> <queue> <site> <kind> <hits> <ok> <fail> <value>
  ...
  end generation <g> rows <r>

The complete site catalogue is ``io_uring/zcrx_diag_sites.h``. Every possible CPU
and context (0=task, 1=serving softirq, 2=hardirq) has a row for every instance
site, including explicit zero rows. Pool=0 denotes the instance aggregate.
Positive pool generations have additional callback-origin rows; do not add them
to pool=0 again. Site, CPU and context identify executions on that CPU, not the
owner CPU of a cache being inspected. Aggregates do not prove a particular page
crossed CPUs. Require complete fields, unique rows, matching header/footer and
generation, and the matching catalogue; missing/truncated evidence is unknown,
never zero. A quiescent state census must conserve the area's slot count.

``hits`` counts executions. CAS sites additionally count successful and failed
attempts in ``ok``/``fail``. Reads, sets, ordinary writes, barriers and locks
use hits, not fictitious successful atomic increments. Automatic guard release
is paired with its counted acquisition; explicit release sites are counted too.
Allocation result sites count outcome and returned pages in value. Callback
entry value is requested pages; raw and kmem results, their partial outcomes and
fallback results are separate. Fallback includes the returned first page plus
cache-filled pages. Root/copy/reserve sites distinguish underlying reference
operations, seeded transfers, local reuse and final releases. Byte-site value
counts bytes. ``ROOT_PEAK`` is a CPU/context-local maximum of observed domain
peaks, not an exact joint area-occupancy high-water. Counters saturate locally;
any nonzero ``DIAG_OVERFLOW.value`` invalidates accounting.

Vector ``STAT`` returns ``struct io_uring_opaque_rx_stat``: the unchanged 88-byte
``io_uring_opaque_stat`` prefix, the diagnostic fields through byte 367,
then park history, for one current layout of 448 bytes. Requests must have
exactly that size; shorter and longer requests fail with -EINVAL. There is no
old-size decoder or layout-version negotiation. Scalar STAT is a distinct
operation, not a legacy vector layout. No vector record is changed. Diagnostic
data is meaningful only when ENABLED is set.
With diagnostics disabled, flags and bytes 88..367 are zero,
meaning unsupported diagnostic data, not measured zeros; the park extension is
still present and the returned base.size is 448. Named domains can also report
diagnostics, with instance_generation=0. READ_OBJECT verification copies do not
contribute to capture copied_bytes.

When STAT diagnostics are enabled, copy causes are disjoint, with precedence:
locked linear head, unsafe/shared ancestry,
compound source, identifiable wrong MAIO area, outside the bound area, then
fragmentation/consolidation (including named retained-copy replay). Only a
source-held pool reference authorizes inspecting a borrowed pool, so an
unidentifiable foreign plain page is classified outside rather than guessed
wrong-area. The six causes sum to copied_bytes. Identifiable bound-provider
fallback-source bytes are an overlapping subset, not a seventh cause; an absent
source pin cannot be used to infer origin. The tail also reports per-domain
root high-water/live inventory, unused mapped arm reserve, metadata reserve and
underlying/local root counts by kind. COPY gets transfer a seeded reference;
private COPY puts return inventory. These are not all TCP/SKB reference ops.
Counters span the whole domain lifetime: align snapshots and delivered-object
denominators, or label ratios as whole-domain including warmup/drain.

Production vector park witness
------------------------------

The park extension is not gated by ``CONFIG_IO_URING_ZCRX_MAIO_DIAG`` and is
available in both named and mapped vector domains, even with diagnostics off.
The full struct size is 448 bytes:

* ``__resv_park`` / ``park_flags``: u32 at offsets 368 / 372;
* ``park_reason_mask``: u64 at offset 376;
* ``park_count[8]``: u64 at offset 384, indexed by ``io_uring_opaque_rx_park``.

Only a transition into a new nonzero park reason sets BIT(reason) and increments
its counter. Retrying the same reason does not double count. NOT_PARKED/resume
does not count; counter[0] and mask bit 0 stay zero. The counters saturate, and
``IORING_OPAQUE_RX_PARK_OVERFLOW`` is sticky if a reason count or the internal
total loses a transition at U64_MAX. Saturated counts are not exact frequencies;
the mask never loses a previously set reason bit. Existing owner serialization
protects both updates and STAT reads: no new lock, shared atomic, allocation or
per-packet logging is needed. FREE, resume, FINAL and rearm never clear history.

Require a successful current-size STAT before interpreting zero as observed
zero. The reserved field is zero; flags report sticky overflow only. Read after FINAL and all
FREEs, before domain close/unregister. A fresh domain's lifetime mask can prove
that no RESULT_RING/CQ park occurred even if every transient status was missed;
a reused domain's mask cannot isolate a later row. Counter baselines can support
interval frequencies only without overflow and with established domain identity.

This is not a no-queued-CQ-overflow witness: a queued overflow can be flushed
without an arm observing it and parking. No ring-level queued-overflow counter
is added here; any policy requiring its cumulative absence still needs separate
evidence or its separately reviewed structural argument. These counters also do
not count errors that terminate without parking, such as mapped-copy reserve
allocation failure. No throughput, eligibility waiver or retrospective result is
implied by adding the witness.

Optional copy-cause journal diagnostics
--------------------------------------

``CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG`` defaults off. When enabled it adds
owner-local, saturating attribution and one bounded ``opaque_rx_copy_diag``
summary at final destruction of a successfully registered vector domain. It
adds no userspace ABI and does not enable the separate MAIO diagnostic STAT
prefix. This is a diagnostic image, not a timing/production image. With the
option disabled its state, arguments and updates are compiled out.

Causes are disjoint: locked linear head, unsafe/shared ancestry, compound,
wrong area, outside area, actual metadata budget fallback, named COPY replay,
then unknown. Budget root-only/extent-only/both are disjoint subsets based on
the actual coalescing/reuse costs and dense suffix reserve, not the old
one-root-per-input rule. Selective packing has no sticky-copy cause; unlocked
safe heads are eligible for retention rather than an observational LINEAR
subset. The journal has one internal shape, not a promised client protocol.

``captured`` counts successful appends, including retained replay, not unique
TCP bytes. ``copied`` is capture copying, not READ_OBJECT verification copying.
``valid`` requires no saturation or unknown cause, equality with copied bytes,
and complete budget-subset reconciliation. UNKNOWN or saturation makes it
invalid, even if final inventory is drained. Budget subsets describe the
rejected direct append at each clipped piece, not allocations for COPY packing:
for 256 one-byte appends, extent-only is 2, both 252, root-only 0. ``drained``
checks final domain/error/inventory state only. Close/discard can release bytes
and leave that state drained: ``close_discarded`` is reported separately, and
neither drained nor valid proves loss-free delivery, physical provider recycle,
or absence of queued CQ overflow. Failed registration emits no summary. Align
whole-domain counters and identity before interpreting ratios.

Registration and sharing
========================

Enable ``CONFIG_IO_URING_OPAQUE_OBJ``. Create a ring with
``IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`` and either
``IORING_SETUP_CQE32`` or ``IORING_SETUP_CQE_MIXED``. Ordinary 64-byte SQEs
suffice. A store that binds no MAIO instance needs no network device
configuration and no CAP_NET_ADMIN.

Register through ``IORING_REGISTER_OPAQUE_STORE`` with ``nr_args = 1`` and
``struct io_uring_opaque_register``. Set ``size`` to the argument size,
``flags = 0``, ``fd = -1``, ``store_id = 0``, ``config`` to the address of
``struct io_uring_opaque_config`` and ``config_size`` to its size. Reserved
fields are zero. The returned ``store_id`` selects the store in that ring.
The feature has no dependency on ZCRX, page-pool or busy-poll support. Only the
optional binding of a store to a MAIO instance needs ``CONFIG_IO_URING_ZCRX``.

Use the same registration operation with ``IORING_OPAQUE_REG_EXPORT``,
``fd = -1`` and an existing ``store_id`` to obtain a close-on-exec store
descriptor. To import, use ``IORING_OPAQUE_REG_IMPORT``, the descriptor in
``fd``, and ``store_id = 0``; the returned ID selects the shared store.
Export/import require zero ``config`` and ``config_size``. Combining the
flags or importing a different kind of file is rejected. Exported descriptors
can keep a store alive after the creating ring closes. No object gets its own
file descriptor.

Set registration and configuration sizes from the corresponding structures in
the kernel's header: registration is 48 bytes, configuration is 112 bytes.
Smaller inputs are rejected, even if omitted bytes would be zero. Arguments
may extend through one page: unknown trailing
input bytes must be zero, otherwise registration returns E2BIG. Known reserved
fields and unknown flags are rejected with EINVAL. Output copies respect the
supplied argument size, zero unknown trailing bytes and report the kernel's
known registration size in ``size``. Failed output copies unwind IDs,
descriptors and references.

Memory bounds a store, and the configuration says how much. ``hard_limit`` and
``compact_headroom`` are page aligned; ordinary capture cannot use headroom.
The hard limit includes headroom, and it counts what the store holds for its
objects: the pages of the payload and the records that describe them (see
`What the hard limit counts`_). ``max_object_size`` bounds one object. At
registration the object table reserves ``max(16, hard_limit / PAGE_SIZE)``
slots and the stream table reserves ``max(1024, hard_limit / PAGE_SIZE)``
slots, with their memory accounted to the store's memory cgroup. Neither
table grows after registration; exhaustion returns ENOMEM. ``max_objects``, ``max_streams``,
``max_extents`` and ``max_requests`` must be zero, as must all reserved fields.
The distinct ``flags`` and ``zcrx_id`` members select MAIO binding, including
registered instance zero. Without the MAIO flag, zcrx_id must be zero and the
store uses private allocation. ``dense_order`` and ``dense_bytes`` are either
both zero (order-0 inventory) or both nonzero (reserved dense inventory).
The folio size is at most 64 KiB and ``dense_bytes`` is folio-aligned; remaining
order-0 inventory covers at least max(16, ceil(max_object_size/PAGE_SIZE) + 1)
pages. Nonzero dense controls with MAIO return EOPNOTSUPP. All inventory and
cache stock is charged; shape admission does not guarantee allocation success.
Registering reserves the hard-limit capacity against the registration owner's
locked-memory accounting, plus its fixed physical destination inventory,
including the possible-CPU stock allowance described below. Inventory pages
are allocated at setup; retained input payload is acquired on demand.

The smallest store is one whose capture limit holds a page and the block of
records that goes with it, 4 KiB. The capture limit is ``hard_limit`` less
``compact_headroom`` and ``reply_reserve``. A smaller store could never capture
a page, and registration refuses it with EINVAL. That is a minimum of structure
and not a limit on what a store holds.

The optional ``high_watermark``, ``low_watermark`` and ``reply_reserve``
fields define a memory-pressure policy at store creation. Omitted fields are
zero and preserve the shared capture/framing allowance. Watermarks and reply
reserve are page aligned. A nonzero high watermark requires a lower low
watermark and a nonzero reply reserve. The high watermark cannot exceed
``hard_limit - compact_headroom - reply_reserve``. The reply reserve must be
smaller than ``hard_limit - compact_headroom``. A reply reserve may also be
enabled without watermarks. Reserved words must be zero.

Registration IDs are ring local; stream and object handles, limits and policy
belong to the shared store. The last ring/export-descriptor user stops
collection and automatic work; ring references remain until requests drain
before the store is destroyed. A store descriptor supports export/import,
not payload mapping or refill queues. The area of a bound store maps through
its MAIO instance. No new syscall is introduced.

Receive and range decisions
===========================

Submit ``IORING_OP_OPAQUE_COLLECT`` on a connected TCP socket, selecting the
store in ``opaque_store_id``, with zero length. ``ioprio`` accepts
``IORING_RECVSEND_POLL_FIRST`` and ``IORING_OPAQUE_COLLECT_F_HOLD``.
HOLD collects only requested ranges and keeps FIN behind held payload pending
demand. ``IORING_OPAQUE_RECV_F_DENSE`` in RECV_OBJECT ``rw_flags`` requests
packed private copying; it is unsupported for bound MAIO stores and vector
stores. Packing alone does not prove stable input for BIO WRITE. Collection is
inherently multishot; ``IORING_RECV_MULTISHOT`` is not an accepted flag. The first
32-byte CQE has result zero, ``IORING_CQE_F_MORE``, and a stream token in its
first extra word. Stream offset zero denotes the first unread byte when
ownership is acquired. No bytes are consumed before this CQE can be posted.
A full completion queue rejects attachment with ENOSPC before acquiring the
receive claim or consuming TCP bytes. Drain completions before retrying attach.
``IORING_RECVSEND_POLL_FIRST`` waits for readiness before collection; attachment
first validates ownership and delivers the stream token.
A backing quota stall produces a nonterminal 32-byte CQE with result
``-ENOBUFS`` and ``IORING_CQE_F_MORE``. Its extra words contain the stream token
and the absolute first unread TCP offset respectively. The notification is
coalesced until that offset advances. The application can release objects,
compact backing or cancel pending work to make capacity available; eligible
collectors resume automatically after release. No replacement COLLECT is needed.
Collection follows the application's capture policy. When collection is
permitted, one pass may take everything that has arrived, bounded by the
256 KiB batch, which a pass exceeds by the rest of the receive buffer it is in,
and the store quota. Undecided bytes stay in their original
receive buffers: the policy never copies them, and only INSPECT copies the
requested header bytes to userspace. The copy fallback described under
"Backing and memory management" still applies. While a stream holds
undecided bytes, no further bytes are collected for it: new bytes stay on
the TCP socket and TCP flow control applies until RECV_OBJECT or DISCARD
decides the held range. Decided bytes are always collected. Two demands
reopen collection. An INSPECT waiting for bytes past what has been
collected pulls the remainder of a header split across arrivals. A decision
that starts beyond the collected bytes makes the gap before it collectable
as undecided, so a body may be declared before its header is decided; this
also holds when that decision becomes the earliest pending one during a
collection pass. INSPECT returns bytes that are already collected; an
application needing more re-INSPECTs at the end offset, which waits and
makes the collector fetch more. While collection is held, a FIN queued
behind held bytes is not consumed, so EOF is reported only after those
bytes are decided or an INSPECT waits past them. Errors and urgent data are
observed on every collector run, held or not. There is no separate resume
CQE. STREAM_STAT reports capture and undecided offsets; bytes held on the
socket are visible with ``ioctl(SIOCINQ)``. The next inspection or range
completion also provides application progress.
Quota is reserved before captured bytes are consumed from TCP. A failed
admission leaves those bytes on the socket; an already admitted prefix may
have advanced the stream. An explicit DISCARD can still skip its declared
range without retaining backing. Pending inspection/range requests and the
stream token remain live during a budget pause, subject to their usual
cancellation and incomplete-object failure rules. Network errors still end
collection. If the pressure notification cannot fit in the CQ, collection
ends with ``ENOSPC``; the token and captured bytes remain available for explicit
STREAM_CLOSE/recovery and no further TCP bytes are collected.
This RFC has no operation to rearm collection on that token. Drain the CQ and
explicitly close the stream; retrying COLLECT while its claim remains held
does not resume the old stream. Stream close releases undecided bytes, so
applications must account for that loss when recovering their protocol state.
A terminal CQE ends the collector on EOF, error, cancellation or stream close.
The RFC collector rejects ``IOSQE_ASYNC`` and CQE suppression.

Every stream token must be released with STREAM_CLOSE, including after EOF
or a network error. The stream holds a socket file reference: closing the
application's descriptor alone does not release the token, receive claim or
connection. STREAM_CLOSE ends that ownership; store teardown also releases
all remaining streams. Disconnecting with ``connect(AF_UNSPEC)`` is rejected
with EBUSY while a stream owns the receive sequence.

The collector uses ordinary io_uring polling and ``tcp_read_sock``. TCP receive
ownership excludes ordinary recv, splice, other actors and zerocopy mappings
while the stream is claimed, including readers already asleep when it is
acquired. TCP ULP replacement, repair and BPF socket redirection cannot acquire
the claimed socket. Existing ULPs, repair and socket callbacks are rejected
when attaching a collector. No registered-page checks are introduced into the
TCP reader. The actor checks backing safety and preserves a successfully
captured prefix if a later capture fails.
Urgent TCP data is unsupported: an existing urgent indication prevents attach,
and a new indication terminates collection with EOPNOTSUPP.

For ``IORING_OP_OPAQUE_OBJ``, use ``fd = -1``, select the control operation in
``ioprio``, the store in ``opaque_store_id``, a handle/token in ``addr``, a byte
offset in ``off``, length in ``len``, and any user pointer in ``addr3``.
Other operation-specific fields are zero. Personality and ordinary io_uring
linking/cancellation retain their usual meaning. CQE suppression is rejected.

.. list-table:: Object controls
   :header-rows: 1
   :widths: 25 75

   * - Control
     - Meaning
   * - INSPECT
     - Copy available contiguous unclassified bytes, at most 64 KiB, without
       consuming them. Length is capacity. If no bytes are available at the
       requested offset, arm asynchronously for the first bytes. Result is
       the actual copied count, or zero at EOF. There is no WAITALL option.
   * - RECV_OBJECT
     - Consume a selected range into private assembly. Publish an object only
       when the entire range and its vector are complete. Result is length;
       the first extra CQE word holds the generation handle and the second
       holds ``IORING_OPAQUE_OBJECT_F_FORWARD_ONLY``,
       ``IORING_OPAQUE_OBJECT_F_MAPPED``, both, or zero.
   * - DISCARD
     - Consume unwanted buffered or future stream bytes. Future bytes can be
       skipped without allocating backing, even when the store is full.
   * - READ_OBJECT
     - Copy an object subrange of at most 64 KiB to the supplied address.
   * - FREE
     - Invalidate a published object handle and release its table reference.
       Already pinned backing versions and TCP page references remain valid.
   * - STAT / OBJECT_STAT / STREAM_STAT
     - Copy the single current UAPI structure; ``len`` must match its size.
       STAT uses a zero handle and offset. The flags of OBJECT_STAT include
       ``IORING_OPAQUE_OBJECT_F_MAPPED`` for an object in the area of a MAIO
       instance.
   * - STREAM_CLOSE
     - Release the receive claim and undecided bytes, terminate pending ranges,
       and remove the stream token. Published objects remain independent.
   * - COMPACT
     - Replace backing under the same object handle; result is zero on success.
       An object that has ``IORING_OPAQUE_OBJECT_F_MAPPED`` returns
       ``EOPNOTSUPP``.
   * - SET_POLICY
     - Replace automatic compaction policy from the supplied UAPI structure.
       Handle and offset are zero; ``len`` supplies the size-versioned input size.
       Automatic compaction skips an object that has
       ``IORING_OPAQUE_OBJECT_F_MAPPED``.
   * - CREATE
     - Copy userspace bytes into a new complete immutable object without TCP.
       Handle and offset are zero; ``addr3`` names the source and ``len``
       supplies its positive length, at most INT_MAX. Result is length;
       the extra CQE words report the generation handle and forwarding-only
       classification, as for RECV_OBJECT. The object is never
       ``IORING_OPAQUE_OBJECT_F_MAPPED``, not even in a store that binds a MAIO
       instance.
   * - AVAILABLE
     - Query the contiguous unclassified byte count without consuming or
       copying payload. ``addr`` is the stream token, ``off`` the stream
       offset, ``len`` a capacity from 1 through INT_MAX, and ``addr3`` zero.
       Like INSPECT, it waits for the first byte, stops at a consumed gap,
       returns zero only at EOF, and shares its cancellation, error, demand
       and first-byte conflict rules. The returned count is limited by ``len``.
   * - OBJECT_EXTENTS
     - List where the bytes of an object are in the area of the MAIO instance
       that the store binds. The handle is in ``addr``, the buffer in
       ``addr3``, and its size in ``len``. The result is the number of bytes
       that the kernel wrote: one ``struct io_uring_opaque_extent`` for each
       extent. ``EOVERFLOW`` and the needed size in the first extra word
       mean that the buffer is too small. A store that binds no instance
       returns ``EOPNOTSUPP``.

CREATE copies synchronously at execution, not preparation, like READ_OBJECT.
It holds the ring submission mutex while allocating, copying and publishing.
The copy may fault or sleep; even a chunk-boundary yield keeps that mutex held.
A large object, up to the configured bound and INT_MAX, can therefore delay
other submissions on the same ring. ``IOSQE_ASYNC`` remains an optional ordinary
io_uring worker dispatch; it does not release the mutex during construction.
Cancellation before issue retains normal io_uring semantics. Once copying
begins, cancellation does not guarantee interruption of the copy.
Resolve source userfaultfd faults independently, not through operations that
need the same ring mutex. Keep the source readable and unchanged until
completion. Concurrent source writes do not provide an atomic snapshot.
After success the kernel owns independent immutable pages. It retains no
source page pins or user buffers. CREATE has one CQE, without MORE or
OPAQUE_CONSUMED. Failed completions expose no handle and zero extra words.
Normal linking, personality and cancellation apply; CQE suppression is rejected.

CREATE rejects a zero length, null source, nonzero handle/offset or unused
operation fields with EINVAL. Lengths beyond the configured object bound or
page-rounded capture allowance return EMSGSIZE. An inaccessible source or
pointer overflow returns EFAULT. Current payload quota exhaustion, which counts
the records of the object as well as its pages, returns ENOBUFS immediately;
CREATE never joins a TCP budget wait list. Allocation failure returns ENOMEM,
as does an exhausted handle table, and
cancellation returns ECANCELED. There is no slot limit to exhaust. Failures
release the reserved slot, partial pages and unused reservation.

CREATE reserves page-rounded ordinary payload capacity before copying.
It cannot use compaction headroom or the protected reply reserve. The
reservation counts toward payload watermarks. Forwarding-only classification
is sampled at slot reservation, before the payload charge, and stays stable.
Owned backing uses chunks of at most 64 KiB with smaller-order fallback.
CREATE produces dense objects, excludes them from automatic compaction, and
makes manual COMPACT a no-op. OBJECT_STAT reports the existing COMPACTED flag
for dense backing; this flag does not prove that a compaction copy ran.
STAT's cumulative ``copied_bytes`` counts actual CREATE copy work, including
copied prefixes of failed requests, together with capture fallback copies.
Framing and compaction copies retain their separate counters.

Each statistics structure begins with ``size``, reporting the current size.
Scalar STAT requires 88 bytes, vector-domain STAT 448 bytes, OBJECT_STAT 32
bytes and STREAM_STAT 56 bytes. Smaller or larger buffers return EINVAL;
there is no alternate stream prefix or layout selected by buffer contents.
SET_POLICY accepts its initial 32-byte prefix through one page,
zero-fills omitted reserved fields and rejects nonzero unknown extensions.
Reserved-field and per-structure flag validation applies to all inputs.

The application owns stream offsets and protocol parsing. It inspects available
headers, declares an object's start and length once its header defines them,
and continues processing other CQEs while the kernel assembles that range
privately. The RECV_OBJECT request's sole successful CQE is its object-ready
notification: user_data identifies the request, result is the complete length,
the first extra word contains the handle, and the second reports whether
lowmem admission made it forwarding-only and whether the object is in the area
of a MAIO instance. There is no per-fragment object
ID or second success notification. READ_OBJECT inspects an already complete
object and cannot wait for future TCP bytes.

For example, INSPECT with a 512-byte destination returns a received 22-byte GET;
it does not wait for 490 unrelated future bytes. An incomplete header is parsed
incrementally: inspect its next missing offset and resume on that CQE. While a
stream holds undecided bytes, inspecting the same offset again returns only the
bytes already collected, however large the destination; only an INSPECT that
waits past them makes the collector fetch more. Arming
and the initial availability check share the stream lock, so arrivals before
or after arming cannot lose a notification. Buffered bytes are returned before
EOF or a stored network error; an unavailable offset at EOF returns zero, a
consumed starting offset returns ENODATA, and a live unavailable offset remains
pending. Cancellation/close returns ECANCELED; a stored network error propagates
when no bytes are available.

RECV_OBJECT/DISCARD ranges do not overlap each other or the starting byte of a
pending INSPECT. Inspection capacity does not reserve a future byte range.
An available window stops at the first consumed gap. Nonconsuming inspections
may overlap each other. Decisions are indexed in stream
order; capture consults the earliest decision rather than scanning all pending
requests. A following header can be read independently of a preceding RECV_OBJECT.
Object slots and private assembly are reserved before a RECV_OBJECT can consume data.
Handles are opaque 64-bit values; applications must not decode their index or
generation. Slots are allocated through rotating bitmaps in fixed tables,
and the current implementation keeps 32 bits of index and 32
bits of generation. A slot that has used its last generation is retired
instead of wrapping a stale handle, is not used again, and permanently reduces
available capacity. Slots retire at the rate of CREATEs divided by 2^32, about 20 a
day at a million a second, each costing 56 bytes.
RECV_OBJECT lengths exceeding either the configured object-size bound or the entire
capture allowance are rejected with EMSGSIZE. Capture falls back to packed
page copies when retaining another allocation would leave no room for dense
backing of the remaining private range. If physical backing or the charge of its
records still stops a partial RECV_OBJECT, it completes with ENOBUFS and restores its prefix;
it does not indefinitely pin quota waiting for its own completion. A range
with no captured prefix can wait for quota release, announced by the collector's
nonterminal ENOBUFS CQE. Deadlines and cancellation
remain available. Compaction operates on published objects.

Retrying an incomplete range while the collector remains budget-blocked leaves
its retained prefix in the stream and waits for capacity. It does not repeatedly
move that prefix into private assembly and return ENOBUFS at unchanged capacity.
On resumption the retained prefix is assembled before new TCP bytes. A consumed
gap or a prefix whose backing plus a densely packed suffix cannot fit still
fails immediately. Ranges already fully buffered can complete, and DISCARD at
the current capture offset can advance without allocating capture backing.
Socket notifications do not bypass the budget or allocation-backoff checks;
terminal socket conditions and cancellation remain observable while waiting.

EOF before completion produces ENODATA; network errors propagate. ASYNC_CANCEL,
linked timeouts, stream close and ring teardown terminate pending ranges.
An unsuccessful RECV_OBJECT restores its private prefix at the original stream
offsets before reporting completion, including cancellation, a linked timeout,
EOF, a network error or vector allocation failure. The application can retry
RECV_OBJECT, inspect that prefix with INSPECT, or DISCARD it. No incomplete object
is published. STREAM_CLOSE and store teardown explicitly release all remaining
stream bytes instead of preserving them for retry. DISCARD remains consuming:
bytes it already discarded are not restored if the rest of its range fails.

Transmission and ownership
==========================

``IORING_OP_OPAQUE_OBJ_SEND`` takes an ordinary destination socket descriptor,
the store ID in ``opaque_store_id``, an object handle in ``addr``, offset in ``off``
and body length in ``len``. Optional ``addr3`` points to a size-versioned
``struct io_uring_opaque_frame`` containing user prefix/suffix pointers and
lengths. Its minimum prefix is 32 bytes; its current size is 48 bytes. Inputs
may extend through one page, with zero unknown/reserved fields and zero flags.
Combined prefix and suffix are bounded by ``IORING_OPAQUE_FRAME_MAX`` (64 KiB),
and the complete prefix/body/suffix length must be positive and fit INT_MAX.
Zero addr3 selects a body-only send. With handle, offset and body length zero,
a nonempty frame sends a generated-only reply through the same queue; LAST is
invalid for that form. ``MSG_MORE`` and ``MSG_DONTWAIT`` are accepted
in ``msg_flags``. ``ioprio`` is zero for a reusable send of one range, and may
contain ``IORING_OPAQUE_SEND_LAST`` for a consuming send and
``IORING_OPAQUE_SEND_VECTOR`` for a send of several ranges, described below.
Other operation-specific fields are zero. SEND_LAST rejects
``IOSQE_CQE_SKIP_SUCCESS`` so ownership transfer is always reported.

With ``IORING_OPAQUE_SEND_VECTOR`` in ``ioprio``, ``addr`` instead points to an
array of ``len`` ``struct io_uring_opaque_send_entry``, from one to
``IORING_OPAQUE_SEND_VEC_MAX`` (1024), and ``off`` is zero. An entry holds a
handle, an offset, a length of at least one byte and a reserved word that is
zero. It names an object range exactly as ``addr``, ``off`` and ``len`` do for
a single send, and the same handle, even the same range, may appear more than
once. The body is the concatenation of the ranges in order, and the optional
``addr3`` frame wraps the whole vector; prefix, body and suffix together must
still fit INT_MAX. The array is copied when the SQE is prepared and need not
stay valid afterwards; the frame keeps its validity rule. A vector is one send,
with one queue entry, one cursor and one CQE, whose result counts the bytes
queued and which has ``IORING_CQE_F_OPAQUE_CONSUMED`` exactly when the request
took ownership of every handle. SEND_LAST applies to every entry: first issue checks
all of them before it pins or removes any, so a vector that fails admission
consumes nothing, and then takes each distinct handle once however often it
appears. All ranges together may span at most 4096 backing segments, one per
extent of the object's bvec array; more fails with EMSGSIZE at first issue,
before anything is pinned.

Ordinary SEND first issue pins the current immutable backing version, leaving
the handle available for caching, further reads and sends to other destinations.
SEND preparation validates SQE fields without resolving the handle. A send
claims what it names, the pin of an ordinary one and, for SEND_LAST, the removal
of the handle with the transfer of the table reference into the request, when
it is admitted to its destination's queue, after destination validation,
framing snapshot and TX queue allocation. One that finds the queue free is the
head at once, and claims with the destination socket owned if that is plain
TCP; an inline issue on such a socket also joins the queue with the socket
owned, and an io-wq issue before it takes the socket. One admitted behind an
earlier send claims before it waits for its turn, and holds what it took while
it waits. A claim uses the version current when it is made, including any
compaction published since preparation, and subsequent retries retain what it
took. Two sends that contend for one SEND_LAST handle are decided by which of
them claims first, not by their place in the queue, and that is not ordered
between rings or between inline and io-wq issue; the loser returns ESTALE
without the consumed flag.

The prefix and suffix are copied into private request storage before admission.
Descriptor and framing faults, invalid lengths, allocation failure or framing
quota failure therefore cannot consume LAST or emit a prefix. User framing
must remain valid until admission; conservatively retain it through completion
unless the application has another way to establish admission. Once admitted,
later mutation/unmapping cannot change queued framing. The snapshot remains
valid across socket backpressure, cancellation and worker retries.

The send CQE has ``IORING_CQE_F_OPAQUE_CONSUMED`` exactly when this request took
ownership, independently of its byte result. Before that point, validation,
admission failure or cancellation does not consume the object. A missing flag
reports that this request did not consume it; another request may still have
freed or consumed the shared handle. After that point the handle stays invalid,
including on short sends, I/O errors and cancellation. The unsent portion is
released with the request and is not restored. A subrange SEND_LAST consumes
the entire object, including bytes outside the selected range. Two prepared
SEND_LAST requests for the same handle cannot both claim it: the loser returns
ESTALE without the consumed flag. Earlier pinned reads and ordinary sends
continue using their version. A SEND_LAST awaiting its first issue has no pin
and fails with ESTALE if another operation removes the handle first.

One SQE, queue item, continuation cursor and CQE cover prefix, opaque body and
suffix, also when the body is a vector of ranges. The body uses the retained
bvec array; private framing uses ordinary copied TCP sends. On a plain TCP
socket that the send owns, the body is added to TCP's skbs as managed
fragments, as ``SEND_ZC`` adds a registered buffer: the skb takes no page
reference for a fragment and charges the socket no memory for its bytes, and a
completion of the skb holds one reference on each distinct folio that the skb
uses until the last skb that shares it is freed, wherever that is. Like the
page references that TCP held before, it ends with the data and not with the
send: it does not hold the request, the store or the version, and a LAST send
still frees the object when it is done. The completion itself, once its last skb
is freed and its folios are released, is kept by the store for the next skb, up
to a small number of them, instead of being freed and allocated again for each;
the store frees them when it goes, and one that an skb still holds then is freed
when that skb is, as it would be with no store. The receive-path copy exemption
is not yet enabled in this integration slice: the ordinary orphaning path can
copy a managed skb before delivering it to a local consumer. On any other socket, such as
one with a ULP, and when ``send_managed`` is off, the body is added with
``MSG_SPLICE_PAGES``, a page reference for each fragment. The skb that a prefix
starts has fragments of its own and takes a page reference for each fragment of
the body that goes into it, and a suffix makes the last skb of the body take
references too. The ``send_copy_max`` evaluation parameter can make TCP copy a
small body instead of either: the object stays immutable and TCP keeps no
reference to it, so nothing else about the send changes. A vector is added or
copied as a whole, by its largest range.
Internal send attempts advance across
these segments, setting MSG_MORE while segments remain. Partial progress resumes
at the saved whole-frame cursor. Without MSG_DONTWAIT,
the request continues until the complete frame is queued or an error/cancellation ends
it. Failure before progress returns a negative errno; failure after progress
returns the positive queued prefix. MSG_DONTWAIT permits a short result. An incomplete send marks link failure
even when its CQE reports a positive prefix, so a soft-linked follower is
canceled before issue and does not claim SEND_LAST ownership.

The store serializes admitted sends to each destination socket. A send leaves
its queue when its whole frame is queued to TCP, not when the request is
cleaned up, so the next send to that socket is the head as soon as it is
admitted and normally issues in the same submission. If the head
attempted TCP transmission and ends before queuing its entire frame, already
admitted followers complete with
ECANCELED rather than inserting another object's bytes after that prefix.
A canceled follower that already claimed SEND_LAST still reports the consumed
flag; so does a send that claimed it while the head was failing. Canceling a
waiting follower does not interrupt an earlier send or cancel
later followers, including when the head's completion promotes it before its
own cleanup runs. Blocking
TCP retries run in io-wq without holding the ring submission lock.

Each send has one application completion. This reports bytes queued to TCP,
including all prefix, body and suffix bytes, not peer delivery or acknowledgment.
An error/short result counts the prefix of the complete response, including
cases where no body byte was queued. The consumed flag is independent of that
total. No user-buffer reuse notification is
needed: userspace cannot overwrite the payload of a store that binds no MAIO
instance and holds no page of one, and TCP, or the completion of its skbs, owns
the page references. A process can overwrite the payload of a bound store, and of
a store that holds pages of an instance, see "Writes". FREE after
queued sends can invalidate the handle while TCP still retains those pages.
SEND_LAST does this without a separate FREE SQE or CQE and transfers a
reference rather than adding and dropping a send pin.
An ordinary SEND awaiting first issue has not acquired its backing reference;
users must order handle release accordingly.

Ordering is per shared store and destination, in the order in which sends join
its queue: sends issued inline from one ring join in submission order, while
sends from different rings, or issued by io-wq, are not ordered by when they
were submitted. It does not serialize another store or ordinary writes to the
same socket. Linked
chains add their normal ordering; independently submitted chains do not form
a single socket-wide chain. A protocol connection must route all its replies,
including generated-only replies, through one shared store's send queue and
admit them in the application's protocol order.

Control operations also resolve stream tokens and object handles at first
issue. A READ_OBJECT or SEND linked after FREE observes ESTALE; one linked after a
successful COMPACT observes the replacement backing. Already issued requests
keep their immutable version through subsequent handle release or compaction.

Caching and fanout applications use ordinary SEND and keep their handle until
eviction or explicit FREE. Forwarders use SEND_LAST for a payload's final use,
then inspect the single completion's byte result and consumed flag. A final
fanout send may also use SEND_LAST once earlier sends have acquired their pins.
Both application patterns use the same store, opcode, range fields and TCP
send machinery. The saved SQE and CQE do not imply a saved system call: SEND
and FREE can already be submitted together in one ``io_uring_enter``.

Object sends are FIFO per shared store and destination socket. Only the queue
head polls for write space; later requests reuse their own request state as
queue entries. On a plain TCP socket the head, whether it found its queue free
or was promoted from behind an earlier send, gives its references back, all but
the last on an object, while it owns the destination socket, and puts the last
as soon as it has released the socket; a SEND_LAST puts all of them then. One
that returns EAGAIN keeps them, and its place at the head, for the next issue,
and cancellation or failure then releases them with the request. The socket's
security hook is asked before the socket is taken, once per issue while the
send stays on this path, for what is left of the frame. Its verdict applies
once the references are taken and the send has started, and a refusal or EAGAIN
from it ends the issue as one from the first part of the frame would. An inline
issue that then finds a frame ahead of it has asked the hook for nothing, and
parks without applying the verdict; an io-wq issue parks before it asks. A
socket whose TCP sendmsg has been replaced, by kTLS or a socket map for
example, takes the ordinary send path instead: references first, then the hook
and TCP for each part, and the references stay with the request until it is
cleaned up. So do the remaining parts of a frame whose socket is found replaced
part-way through, each asking the hook as the ordinary send does. This ordering
does not cover plain writes or other stores.

Backing and memory management
=============================

References move from undecided stream extents into private RECV_OBJECT assembly and
then a published backing version. Reads, sends and compaction pin their
version. FREE drops the table reference; SEND_LAST transfers it into the send;
compaction replaces that reference. Old versions remain charged until their
store references disappear.

Reusable send admission resolves the generation and validates the range while
holding the shared store's table lock, then pins the current version before
releasing that lock. FREE, LAST, compaction publication and store shutdown
serialize with that acquisition even across imported rings. A lookup ordered
after FREE cannot pin the old version merely because another request still
holds it. Operations admitted before removal or replacement retain their own
version pins. The final put releases the descriptor immediately; TCP's page
references can continue to outlive it. This locking and descriptor lifetime are
implementation details, not a change to completion or delivery semantics.

At registration the store allocates a fixed pool of version descriptors. Its
configured capacity is ``V = max(16, 2 * hard_limit / PAGE_SIZE)``; its physical
size includes the additional cache-stock allowance described below. This pool
is separate from the handle table: detached but pinned versions, inspection
snapshots, and compaction replacements all occupy descriptors. In particular,
the capacity is not a guarantee that a compaction can always reserve a new
version. Exhaustion returns ENOMEM immediately; releasing the last pin returns
the descriptor for reuse. The descriptor array and magazine storage are
accounted to the store's memory cgroup at setup, outside the backing byte limit.
Registration fails with ENOMEM if the fixed array is too large for the
allocation or its storage cannot be charged. Free descriptors use per-CPU
magazines as described below, including for asynchronous final puts.
Standalone descriptors for split and inspection extents and backing chunks
share one fixed pool, with configured capacity ``2 * V``, plus the cache-stock
allowance. This pool is memcg-accounted at setup outside the backing-byte
limit; exhausting it returns ENOMEM. Shared backing
references keep a slot until its last extent is released, including old pinned
versions. Standalone extents and backing chunks use the same chunk pool.

For version heads, chunk/extent records, owned-page inventory and fixed TX
ubufs, each possible CPU owns two separate magazine pairs: task and softirq.
Each pair has loaded and previous magazines. Task access pins the CPU with
preemption excluded; it does not disable BH or IRQs. Softirq access uses only
the softirq pair on that CPU. Hard IRQ/NMI allocation is forbidden and warns.
Unexpected frees there warn once and publish to a setup-allocated bitmap;
irq_work schedules a tasklet to return those indices to its softirq pair.
No hard IRQ/NMI touches a pair or allocates return storage. The last pool
holder synchronizes deferred returns before freeing the pairs and bitmap.
On non-RT kernels, local hits and swaps take no spinlock. The task local-lock
primitive provides the corresponding task serialization on RT kernels.

Allocation pops loaded, swapping with previous if necessary. Only when both
are empty does it reach the locked depot for a full magazine. Free pushes
loaded, swapping if previous has room; only when both are full does it exchange
a full magazine for an empty one. Each whole-magazine exchange restores one
full and one empty magazine before the pending pop or push. A final partial
base magazine is accessed under the depot lock rather than exchanged as a
full magazine. No local hit takes the depot lock or disables interrupts.

Metadata magazine depth is 16 entries; inventory-page depth is 4. The latter
trades more depot exchanges for one quarter of the extra resident page cost.
The maximum CPU-cached free stock per pool is
``S = possible CPUs * 2 contexts * 2 magazines * depth``. Every cached pool
is physically provisioned with ``C + S`` entries for its configured capacity
``C``. Free entries cached by other CPUs/contexts cannot starve configured
capacity: if the executing pair and depot/base are empty, at least ``C``
entries are genuinely occupied, not merely cached. Pending emergency returns
remain in-flight until deferred processing finishes; inventory pages held by
TCP are occupied until their outside references end. This is a lower bound on
usable provisioning, not a new atomic admission counter or an increase of
the configured byte/handle limits. There is still no remote-stock recall.

Configured capacities are ``V`` heads, ``2*V`` chunk/extent records, ``V`` fixed
TX ubufs, and ``(hard_limit - reply_reserve) / PAGE_SIZE`` inventory pages.
Each pool receives its own ``S``, not a multiple of another pool's expanded
size. Non-cached TX ordering queues are not expanded. Handoff lifetime tags
track the physical chunk-root count (one per possible root plus one spare),
without another independent cache allowance. Extra
records/pages, magazine containers, per-CPU state and deferred bitmaps are
memcg-accounted at setup, with checked sizing and failure unwind.
This cost scales with possible CPUs, not just online CPUs or rings: four pools
each allocate four containers per possible CPU plus their per-CPU state.
On 64-bit systems, three depth-16 metadata pools and one depth-4 page pool
request 2304 bytes of local containers per possible CPU per store, before
per-CPU state, depot containers and record/page storage.
Exact charges depend on allocator rounding, architecture and debug options.
Each pool also reserves a word-rounded one-bit-per-entry deferred-return bitmap;
inventory entries include a pending-list link. These setup costs are outside
the backing-byte allowance. They are charged even for small stores and offline
CPUs. Cached-stock bounds are not a substitute for this memory accounting.

Inventory over-provisioning costs exactly ``S * PAGE_SIZE`` additional resident
data bytes, plus entry/container/bitmap storage. It is additive, not hidden in
the byte budget: on 4 KiB pages at 4, 8, 32, 128 and 256 possible CPUs it adds
0.25, 0.5, 2, 8 and 16 MiB respectively, even for an eight-page store.
Here ``S = possible CPUs * 4 * 4`` uses page depth, not metadata depth.
These real pages are also
included in locked-memory accounting. Total setup memlock reservation is
``hard_limit + (hard_limit - reply_reserve) + S * PAGE_SIZE``, including the
existing retained-input reservation. Setup can fail if that explicitly larger
memcg or memlock reservation is unavailable. On 4 KiB pages, an unprivileged
user needs 64 KiB per possible CPU per store for surplus inventory alone,
on top of ``2 * hard_limit - reply_reserve`` and the user's ring memory.
For example, at 128 possible CPUs the surplus alone is 8 MiB: the common
8 MiB RLIMIT_MEMLOCK default cannot hold even one store at 128 or more
possible CPUs. The limit is shared with the user's other locked memory;
raise it explicitly before registration. The live data limit is still
enforced by ``io_opaque_charge``/transient accounting: capture uses
``hard_limit - reply_reserve - compact_headroom`` and ordinary copies use
``hard_limit - reply_reserve``. Extra inventory pages do not grant extra
payload quota. Pages still pinned by TCP consume physical inventory despite
object-byte budget having been released; they are not reusable cache stock.

Importing a store does not reclaim CPU stock, and closing a ring does not flush
it. Over-provisioning, rather than recall, supplies configured capacity.
Pool teardown, after the last holder, releases every CPU pair.
Inventory pages still wait for external references before reuse, and ubuf
pools outlive the store until the last skb holder completes. Request vectors,
framing and stream objects retain their existing allocation behavior.
Still-held inventory pages are returned through a lockless pending list;
task-context capture/CREATE/compaction takes batch that list on a miss and
probe a task-only cooling list without IRQ/BH masking. Only the both-empty
magazine miss reaches the depot; cooling publication and probing do not take
the depot lock. No page is reused until only the inventory's base pin remains.

A single-range send walks the pinned immutable version's extents into a bounded
request-owned bvec window. The window remains unchanged across short sends and
is refilled only after it is consumed. Registered versions build an immutable
red-black seek index embedded in their extents at publication, rather than
allocating a per-version bvec or anchor array. Vectored sends use the tree for
logarithmic random seeks and retain their existing request-owned bvec allocation.
This remains a list-and-tree adapter, not the final indexed-chain implementation.

Capture allocates the backing and initial extent metadata of a few dozen
pages at a time, in one block of 4 KiB that lives until the last of those
backings is released,
and coalesces adjacent compatible extents. Successive captures from the same
compound allocation share its backing and charge even when another socket's
data separates their physical offsets. Splits also share the backing reference
and charge. Independent captures can still conservatively charge the same
physical allocation more than once. A retained compound allocation is charged
in full. Retained RX allocations also carry an explicit charge to the store
owner's memory cgroup until the final backing reference is released; the
original network allocation's accounting is independent. A page that a page
pool owns, in a socket buffer marked for page pool recycling, is held by a page
pool fragment reference, as the socket buffer holds it, and goes back to its
pool when the last holder lets go. Any other page is held by a page reference.
A page pool page that an object holds keeps its pool alive until the object is
freed. After the device is removed, or when its driver creates its pools again,
for example after a change of the ring sizes, the old pool stays until the
objects that hold its pages are freed, and the kernel warns of a stalled pool
shutdown every minute meanwhile. Free the objects of a device that goes away.
When a pass consumes a receive buffer to its end, and nothing shares or clones
the buffer, the backings take over the references that the buffer holds to its
fragments from the offset at which the pass began, instead of taking new ones,
and TCP frees the buffer without them. The head of the buffer, the fragment in
which the pass began, and every buffer that a pass leaves before its end are
held by references of the backings' own.
Owned copy and
compaction pages already use accounted allocation and are not charged twice.
Copy fallback appends into unused space in the previous owned page;
it does not allocate a whole page for every small fragment.
Undecided bytes keep their original backing in both memory modes: they are
retained like object ranges when eligible and copied only by the fallback
above. Retained backing is charged by whole allocation, so a short header in
a large receive allocation charges the whole allocation, and many tiny
segments can charge more than their length; the store quota bounds the
total. This does not bound private object assembly. An unsuccessful
assembly restores its admitted bytes as undecided, and the stream then
waits for a decision, a waiting INSPECT or a decision further in the stream
before collecting more.
Vectors are built once at object publication and are charged to the store with
the object, one 16-byte record for each extent.
Releasing backing or metadata wakes eligible collectors suspended on the store
budget in bounded batches. Their native multishot polls remain armed for socket
errors and urgent data. Transient capture ENOMEM backs off for 50 milliseconds
and retries; it does not poison the stream or discard its captured prefix.
Request state uses a bounded per-ring io_uring allocation cache and a union
for operation-specific fields. Object and stream counts are maintained at
publication/removal, so STAT does not scan either table.

Framing snapshots use accounted allocations in the store owner's memory cgroup.
Their allocator bucket size is charged until request cleanup. Capture may use
``hard_limit - compact_headroom - reply_reserve``; replacement reservations
may use ``hard_limit - reply_reserve``. Framing first uses the capture
allowance and takes the separate ``reply_reserve`` allowance, which payload
capture and compaction cannot borrow, only when capture capacity is full. A
nonzero reply reserve is therefore a floor for framing, not a cap. Snapshot
quota failure returns ENOBUFS before admission. STAT exposes current
``framing_bytes`` and cumulative ``framing_copied_bytes`` separately from
retained backing and capture copies; ``backing_bytes`` includes the framing
charge. Per-request framing bounds also apply to generated-only replies.
The protected allowance permits bounded framed and generated-only replies
even when payload capacity is full. A stream that holds undecided bytes
cannot refill capacity freed by the application; it stays held until the
application decides those bytes. Any stream whose collection is permitted
can still take one pass of up to 256 KiB, and the rest of the receive buffer it
is in, which can fill a small store before a reply is admitted; that is what ``reply_reserve`` is for.
Concurrent snapshots can still exhaust the reply reserve once capture capacity
is full, and allocation can fail independently. Framing cannot consume
compaction headroom. With a zero reply reserve, snapshots share ordinary
capture capacity, so an eviction guarantees reply admission only while no
permitted collection pass takes the freed capacity first.

What the hard limit counts
--------------------------

``hard_limit`` bounds charged backing pages and other runtime byte charges such
as framing. Fixed metadata pools and the embedded seek nodes are charged to the
store's memory cgroup at setup, outside this limit; they do not incur a runtime
record charge. ``backing_bytes`` of OBJECT_STAT counts the backing pages, while
``extents`` of STAT counts the records, clamped to 32 bits.

Capture charges pages against the capture limit, ``hard_limit`` less headroom
and the reply reserve. A compaction reserves its destination pages separately;
its metadata comes from the fixed pools. Pool exhaustion can prevent a split,
snapshot or copy even when backing capacity remains. A release wakes collectors
waiting for budget, but a wake is not a reservation: each rechecks capacity.
The order in which waiters are woken is not promised.

Destination unit cache
----------------------

Compaction and CREATE destinations can be recycled through a per-store cache
of whole destination units, compound pages of 32 KiB by default. The cache is
disabled unless the ``cache_bytes`` parameter (see `Evaluation parameters`_)
was nonzero when the store was registered. Only pages the store allocated for
compaction or CREATE enter it; retained RX pages, capture copy pages and
smaller tail chunks are freed as before.

When the last extent reference to a unit drops, the store keeps its own page
reference instead of freeing the page. If nothing else references the page,
the unit becomes idle and the next compaction or CREATE writes it, most
recently released first. If TCP still references it through queued or
unacknowledged data, transmit clones or retransmission copies, the unit cools:
it is reused only once its page reference count shows the cache as the last
holder. A cooling unit still referenced after one second is released to the
allocator; the outside holder keeps that memory valid. Reuse never depends on
the send CQE or SEND_LAST cleanup, which both happen while TCP may still hold
the data.

Cached units are store overhead, not payload. They are outside the hard limit,
``backing_bytes`` and the watermarks, so they never reduce capture or
compaction capacity; a unit taken from the cache consumes the compaction or
CREATE reservation exactly like a fresh allocation. Cached units stay charged
to the registration owner's memory cgroup, and registration reserves the cache
size against locked-memory accounting in addition to the hard limit. The size
is bounded by ``compact_headroom`` and rounded down to whole units; a full
cache frees further units. A failed or canceled compaction returns its partial
destination units to the cache. Store teardown releases every cached unit, and
units released after teardown, for example by a send that outlives the store,
are freed rather than cached.

Watermarks and forwarding-only objects
--------------------------------------

With a nonzero high watermark, STAT reports ``memory_mode`` as
``IORING_OPAQUE_MEMORY_NORMAL`` or ``IORING_OPAQUE_MEMORY_LOWMEM``. The
watermarks measure payload held: cached objects, undecided bytes and objects
being assembled. Payload reaching the high watermark enters lowmem; return to
normal occurs at or below the low watermark. A compaction copy is not counted
until its request completes, so a compaction that lowers occupancy cannot
enter lowmem. Framing snapshots never change the mode. Importing rings
observe the same store mode.

RECV_OBJECT samples the mode when reserving its object slot. Normal admission
creates a cacheable object, even if its later assembly crosses the high
watermark. Lowmem admission marks the object forwarding-only. Headers remain
available through INSPECT, and DISCARD can skip future bodies without
backing. The complete-object notification reports the classification;
OBJECT_STAT also reports ``IORING_OPAQUE_OBJECT_F_FORWARD_ONLY``.

The classification is advisory. It tells the application that the object
arrived under memory pressure and should be forwarded and released promptly,
with SEND_LAST or FREE. The kernel does not restrict how the object is sent:
ordinary SEND, fan-out to several destinations and retry after a failed send
remain available, and READ_OBJECT remains a bounded copy. The classification
survives compaction and a return to normal mode. Automatic compaction skips
forwarding-only objects; manual compaction does not. No new syscall or
application submission flag is required.

Forwarding still needs temporary backing until an object is complete and its
consuming send or discard releases it. The kernel does not expire handles or
drop payloads automatically. Applications must promptly finish forwarding-only
objects; outstanding assemblies and sends remain subject to the hard limit,
and headers can encounter hard-limit backpressure when temporary capacity is
exhausted. Watermarks control admission classification, not an absolute cap on
cacheable bytes or a guarantee of unlimited forwarding progress.

The hard limit bounds store-owned backing, framing and reserved replacement capacity.
It is not a census or bound of all physical memory retained by networking.
TCP can retain pages after the store drops its last reference and accounting
charge. Cached destination units are bounded separately by the cache size.
Socket accounting and shared page-pool/compound-page slack must be
considered separately in physical-memory evaluation. OBJECT_STAT's summed
extent charges can overestimate exclusive reclaimable backing when it is shared.

Compaction algorithm
====================

Manual and automatic compaction use the same copy and publication algorithm:

1. Pin the source version and claim the slot for compaction.
2. Reserve ``round_up(length, PAGE_SIZE)`` destination bytes under the hard
   limit while source backing remains charged.
3. Without a unit cache, allocate chunks of at most 64 KiB: choose the
   largest power of two within the remaining rounded size and fall back
   through smaller orders to base pages. With a unit cache, take every whole
   unit (32 KiB by default) from the cache or allocate it at the unit order,
   and allocate the remainder as above. Only the final page has byte slack;
   the tail is not oversized.
4. Copy with a persistent source cursor outside stream/table locks, one copy
   per contiguous source run within a destination chunk (page-sized pieces
   with HIGHMEM or the ``compact_copy_per_page`` parameter). Check
   cancellation and store shutdown between copies and yield between chunks.
   Replacement allocations use the registration owner's memcg.
5. Build the replacement vector, revalidate generation and source identity,
   and atomically replace the table's backing reference without changing the
   handle. Existing operations continue with their old version.
6. Release the old table reference and unused reservation. On failure, release
   all partial replacement backing and reservations, retaining the original.

Allocated destination bytes consume the reservation rather than adding a
second charge. Thus total accounting is source/other backing plus allocated
destination plus unallocated destination reservation. For a fixture holding
80,000 bytes in 40 independently charged 4 KiB pages, dense backing charges
81,920 bytes and peak source-plus-destination charge is 245,760 bytes.
Without a unit cache the preferred allocations produce two extents (64 and
16 KiB); with 32 KiB units they produce three (32, 32 and 16 KiB). Fallback
may produce more. The charges are the same in both cases.

Automatic compaction is opt-in through ``IORING_OPAQUE_POLICY_F_AUTO_COMPACT``.
Policy exposes only copy bytes per second, burst allowance and maximum
temporary backing. Candidate age, savings and fragmentation selection are
implementation heuristics, not ABI guarantees. The current implementation
waits at least 100 milliseconds and favors worthwhile backing savings or
multiple extents; these thresholds can change without changing the ABI. One
delayed compaction dispatcher per store handles manual requests and automatic
selection. An automatic scan examines at most 32 candidates and copies at
most one object, with the next scan paced independently of manual wakeups.
The single work item serializes its copies without a second worker or copy
mutex; inline manual copies (below) run in their issuing tasks and can overlap
a dispatcher copy of another object.
FREE and SEND_LAST remove
candidates; forwarding-only objects are excluded, dense versions are removed
after success, and failures back off. Publication queues the next paced scan
without resetting its deadline on every new object; manual requests can still
wake the dispatcher immediately.
Ordinary reception cannot consume configured compaction headroom. Neither
policy nor manual requests bypass the hard limit, and no objects are evicted.
Objects exceeding the burst or temporary allowance remain ineligible until
policy changes. Permanently ineligible candidates are removed from the scan
list so they do not keep an idle timer running; a policy update reconsiders
all non-dense objects. A transient token shortage or failed allocation keeps
its candidate for a later retry.

A manual COMPACT of an object no larger than the ``inline_compact_max``
parameter instead runs in the issuing task under the ring submission lock,
like CREATE: it claims the slot, copies, publishes and completes without the
dispatcher or a task-work round trip, and blocks other submissions on that
ring for the duration of the copy. Publication, revalidation and the failure
rules are unchanged. The request is never queued, so there is nothing for
cancellation to claim; store shutdown still stops the copy and rejects
publication. The default of zero sends every manual request to the
dispatcher. Automatic compaction and larger objects always use it.

The dispatcher uses the shared unbound worker pool and processes at most
eight manual requests per invocation before checking automatic policy. Stores
do not create a private rescuer thread. Disabling automatic policy prevents
further automatic attempts without canceling accepted manual requests or
waiting under the submission lock; an already selected copy may finish.
Shutdown closes enrollment and drains every accepted manual request with
cancellation before freeing the store. A separate delayed allocation-retry
work item wakes receive waiters independently of long compaction copies;
ordinary quota release wakes them directly. Store destruction waits for its
own work items.

An in-flight compaction holds its own source reference. If SEND_LAST consumes
the handle before compaction publication, source/generation revalidation
rejects publication and replacement backing is released. A manual COMPACT
returns ESTALE; neither compaction path can restore the handle or overwrite
a reused slot. If compaction publishes first, SEND_LAST claims the replacement
under the same handle. Both send modes use the same compaction machinery.

Evaluation parameters
=====================

The destination unit cache, the unit size, inline manual compaction, the
compaction copy loop, the send copy threshold and managed fragments are
selected by parameters under
``/sys/module/io_uring_opaque/parameters/``, writable by root at run time or
set on the kernel command line as ``io_uring_opaque.<name>=<value>``. They
exist for measurement, are not ABI and may change or disappear. The defaults
keep the behaviour without the cache, without inline compaction and with every
body added to TCP's skbs without a copy; the per-run copy is byte-identical to
the page-split copy it replaces.

``cache_bytes`` (default 0)
    Per-store unit cache size in bytes, sampled when a store is registered;
    0 disables the cache. Bounded by ``compact_headroom`` and rounded down to
    whole units. Existing stores keep their size.
``unit_order`` (default 3, 32 KiB with 4 KiB pages)
    Page order of a unit, 0 to 4, sampled at registration. Used only by stores
    with a cache; without one, chunk selection is unchanged.
``inline_compact_max`` (default 0)
    Largest object in bytes that a manual COMPACT copies in the issuing task;
    0 sends every manual request to the dispatcher. Read at each request.
``compact_copy_per_page`` (default N)
    Y selects the original compaction copy loop, which also cuts at every
    source and destination page. Read at each compaction.
``send_copy_max`` (default 0)
    Largest send body in bytes (``len``, without prefix or suffix) that TCP
    copies instead of adding it to its skbs without a copy; 0 copies none.
    Read at each send.
``send_managed`` (default Y)
    Y adds a body that is not copied to TCP's skbs as managed fragments on a
    plain TCP socket that the send owns. N takes a page reference for each
    fragment, as ``MSG_SPLICE_PAGES`` does, which is what every other socket
    does. Read at each send.

The same directory holds read-only counters summed over all stores. They are
cumulative except ``stat_cached_bytes``. STAT and OBJECT_STAT are unchanged.

``stat_cache_hits``, ``stat_cache_misses``
    Whole-unit destinations taken from the cache, or allocated because no
    cached unit was reusable.
``stat_cache_fallbacks``
    Misses whose unit-order allocation failed and fell back to a smaller order;
    such chunks are not cached later.
``stat_cache_remote``
    Hits on a unit from a different NUMA node than the copying CPU.
``stat_cache_retired``, ``stat_cache_cooled``
    Units accepted by a cache, and those of them still referenced elsewhere
    when accepted.
``stat_cache_cooling_hits``, ``stat_cache_probes_failed``, ``stat_cache_expired``
    Cooling units found unreferenced and made idle, probes of cooling units
    still referenced, and cooling units released after one second.
``stat_cache_trimmed``, ``stat_cache_drained``
    Units freed because a cache was full, and units released at store
    teardown.
``stat_cached_bytes``
    Bytes currently held by all caches, idle and cooling.
``stat_compact_inline``, ``stat_compact_worker``, ``stat_compact_auto``
    Manual compactions run in the issuing task, manual compactions queued to
    the dispatcher, and automatic compactions started.
``stat_compact_bytes``
    Bytes copied into compaction destinations.
``stat_framing_copied``, ``stat_body_copied``
    Prefix and suffix bytes copied from user memory into request storage, and
    body bytes TCP copied under ``send_copy_max``.
``stat_pages_stolen``, ``stat_pages_held``, ``stat_pages_copied``
    Pages of received bytes that capture kept by taking over the reference of
    the skb that carried them, by taking a reference of its own, and by
    copying the bytes into a page of its own. A page that more bytes join
    counts once.
``stat_chunk_blocks``
    Blocks of extent records that streams allocated. A stream allocates a block
    of 4 KiB for every few dozen pages it keeps by reference or by copy, and not
    one record per page.
``stat_send_managed_skbs``, ``stat_send_folio_refs``
    Skbs given a ubuf for managed fragments, and the folio references those
    ubufs took: one for each distinct folio that the fragments of the skbs
    sharing a ubuf use, taken once however many fragments use it.
``stat_send_frag_fallback``
    Fills of an skb that already had fragments of its own, such as the one a
    prefix starts, which took a page reference for each fragment instead.
``stat_send_ubuf_copied``
    Ubufs let go of because somebody copied the data of an skb
    (``skb_copy_ubufs()``, or the stack pulling its last fragment into the
    head) instead of holding it. A local receive consumer can also cause a copy
    while the receive-path copy exemption remains disabled.
    Neither does the transmit path, but for the skb of a bound store, or of a
    store that holds pages of an instance, that the stack sums in software, on a
    device without checksum offload: it copies the fragments first (see
    "Writes"). Otherwise it stays at zero; a count means that something copied
    the data of a managed send.
``stat_send_ubuf_reused``
    Skbs of ``stat_send_managed_skbs`` that were given a ubuf which an earlier
    skb had finished with and the store had kept, instead of one allocated for
    them.
``stat_send_admit_fast``, ``stat_send_admit_slow``
    Vectored sends admitted in one pass over their entries, and those whose
    request had a block too short for the segments that their ranges span,
    which grew it and resolved the vector again, however often that took. The
    block of a request is kept for the next, so a send is slow when its
    request is new or its ranges span more segments than any before it did. A
    send of one range is neither, and neither is a vector that fails.

Stores in the area of a MAIO instance
=====================================

A store can bind a MAIO zcrx instance. A MAIO instance owns an area of kernel
pages, and it installs a provider of readable pages on the receive queues of a
device. See ``Documentation/networking/iou-zcrx.rst``. A *bound* store keeps
every byte that it captures from a stream in the area. A process with
``CAP_NET_ADMIN`` maps the area read-write. It then reads and writes the bytes
of such an object in place. The object interface does not change. The bytes of
an object that ``IORING_OPAQUE_CREATE`` made are the exception: the process
supplied them, and the kernel keeps them outside the area (see Create below).
The binding is optional and needs ``CONFIG_IO_URING_ZCRX``. A store that is not
bound behaves as the rest of this document describes, except for what it holds
of the area of an instance that owns the queue it captures from, see "Writes".

The word "immutable" in this document names the list of pages of a backing
version. It does not name the bytes of a bound store. The kernel never relies
on the bytes of an object for its own safety. It copies framing from user
memory before admission. It reads the bytes of an object only to copy or to
transmit them. It never reads a length or a checksum from them.

Binding
-------

Set ``IORING_OPAQUE_CFG_MAIO`` in ``flags`` of ``struct io_uring_opaque_config``
and the zcrx id of the instance in ``zcrx_id``. The instance belongs to the
ring that registers the store. It is a MAIO instance that this ring
registered or imported. Registration takes the instance under the lock of
the ring. These errors are possible:

* ``EINVAL``: ``zcrx_id`` is not 0 and the flag is not set, or a flag is
  unknown.
* ``ENXIO``: the ring has no MAIO instance with this id. A zcrx instance that
  is not a MAIO instance does not count.
* ``EOPNOTSUPP``: the kernel has no ``CONFIG_IO_URING_ZCRX``.

A configuration with ``IORING_OPAQUE_CFG_MAIO`` and a ``zcrx_id`` of 0 binds
the instance with id 0. One store binds one instance. The store registration
checks no capability. The ring needs the instance, and the registration or
the export of the instance carries the check for ``CAP_NET_ADMIN``.

A ring that imports the store through ``IORING_OPAQUE_REG_IMPORT`` shares the
binding of the creating ring. The importing ring does not need the instance.
It needs an import of the instance to map the area.

Lifetime
--------

The store holds a reference to the instance from registration until the
store is freed. The store is freed after its last object released its pages.
The instance can be unregistered first, for example when the ring that
registered it exits while another ring holds the imported store. The area
then stays, and the store keeps taking free pages from it. The objects keep
their pages, and READ_OBJECT, EXTENTS, new objects and FREE work. A ring that
has no instance cannot map the area. A mapping that exists stays valid.
The store can also end first. Its objects then release their pages into the
instance, and the owner of the instance sees the free pages again.

The provider of the instance can go away while a bound store holds pages. A
queue restart, the removal of the provider and the removal of the device do
that. A page pool that still has pages held by objects cannot finish its
destruction. The kernel can log a stalled pool shutdown for it. The pool ends
when the objects release the pages.

Capture
-------

A bound store decides for each page of a socket buffer how to hold it:

* A page that a page pool of the instance owns in the area is held by a pool
  reference. The socket buffer must be marked for page pool recycling
  (``skb->pp_recycle``). Only such a buffer holds a pool reference of its own,
  and that reference keeps the pool fields of the page stable. The pool
  reference of the store keeps the page out of the pool. When the last holder
  drops its reference, the page returns to the pool.
* Another page of the area is an *outsider page*. For example, the process
  can send its own area memory with ``SEND_ZC`` and receive it back over
  loopback. An outsider page, and a page that a pool owns but an unmarked
  socket buffer holds, is held by a plain page reference. The bytes are in
  the area, so the object counts as mapped. The page waits in limbo when a
  pool releases it while the store holds it.
* The store copies every other byte into free pages of the area. These are
  *copy pages*. The copied bytes include the bytes in pages outside the area.
  They include the bytes in fallback pages that a pool got from the page
  allocator. They also include the bytes that the capture copies today: those
  of shared and cloned socket buffers, and those over the capture limit. The
  store fills a copy page before it takes the next one.

``copied_bytes`` in STAT counts the bytes that the capture copied. A byte
that the store holds by reference is not in it. A bound store copies into area
pages, and an unbound store copies into pages of its own. The retention limit,
the watermarks and the forwarding-only classification apply as before.

The area pages of a bound store are not charged to the memory cgroup of the
store. The instance accounted the area when it was registered. The bytes that
the store holds count against ``hard_limit`` as for any page. The store
registration reserves ``hard_limit`` against the locked memory limit, as for
an unbound store, on top of the pages of the area. The two charges can cover
the same pages.

The area can have no free page when the capture needs a copy page. The
capture then behaves as when a page allocation fails. RECV_OBJECT posts no
CQE. The collector waits 50 milliseconds and tries again. The stream stays
valid, and the captured prefix stays. The request finishes when objects are
freed and pages return. ``IORING_OP_ASYNC_CANCEL`` ends it with ``ECANCELED``
and restores its prefix. A RECV_OBJECT that needs more pages than the area can
ever give waits until the application cancels it. A quota failure is
different. It completes the request with ``ENOBUFS``.

Create
------

``IORING_OPAQUE_CREATE`` works in a bound store as in an unbound one. It copies
the bytes of the process into ordinary pages, from the unit cache or the page
allocator, and not into the area. The process has the bytes already, so there
is nothing to make visible to it. The object does not have
``IORING_OPAQUE_OBJECT_F_MAPPED``, ``IORING_OPAQUE_OBJECT_EXTENTS`` lists each
of its extents with ``IORING_OPAQUE_EXTENT_UNMAPPED``, and FREE returns no page
to the area. The area does not pay for the object. The bytes that it holds count
against ``hard_limit`` as for any page. Sends of the object, READ_OBJECT and
FREE work as for any other object.

Extents
-------

``IORING_OPAQUE_OBJECT_EXTENTS`` lists where the bytes of an object are in
the area. Set the handle in ``addr``, the size of the buffer in ``len`` and
the address of the buffer in ``addr3``. ``off`` is 0. The kernel writes one
``struct io_uring_opaque_extent`` for each extent, in object order::

  struct io_uring_opaque_extent {
    __u64 area_off;
    __u64 len;
  };

``area_off`` has the zcrx offset format: the area id in the bits from
``IORING_ZCRX_AREA_SHIFT`` and the byte offset in the area below. The mapping
of the area gives the bytes at ``area_off & ((1ULL << IORING_ZCRX_AREA_SHIFT)
- 1)``. An extent does not cross a page. The ``len`` values of all extents add
up to the length of the object. The result is the number of bytes written.

If the buffer is too small, nothing is written. The result is ``EOVERFLOW``
and the first extra CQE word holds the needed size. A request with ``len`` 0
and ``addr3`` 0 asks for the size in this way. A ``len`` that is not 0 with an
``addr3`` of 0, or an ``off`` that is not 0, gives ``EINVAL``. A stale handle
gives ``ESTALE``. A store without an instance gives ``EOPNOTSUPP``, also for a
stale handle. ``IORING_OPAQUE_EXTENT_UNMAPPED`` is the ``area_off`` of an
extent that is not in the area. Every extent of an object that CREATE made has
it, also in a bound store. An object that a bound store captured has none.

``IORING_OPAQUE_OBJECT_F_MAPPED`` says that every extent of the object is in
the area. The flag is in ``flags`` of OBJECT_STAT and in the second extra word
of the RECV_OBJECT completion, next to ``IORING_OPAQUE_OBJECT_F_FORWARD_ONLY``.
It is set for every object that a bound store captured. An object that CREATE
made never has it, and neither has an object of an unbound store.

Writes
------

The process can write the bytes of an object through the mapping. A write is
visible to every holder of the page. The holders are other objects that share
it, sends in flight, and sockets whose segments reference it. A send transmits
the bytes that are present when TCP builds the segment. A write that races a
send is a race of the application, as with ``SEND_ZC`` buffers. The skbs of a
bound store are marked as having fragments that can change
(``SKBFL_SHARED_FRAG``), as every skb with spliced pages is, whether their
fragments are managed or not, and so are the skbs that the stack makes from
them. On a device without checksum offload, the stack copies the bytes of such
an skb before it sums them, so that the sum is that of the bytes it sends. A
device that sums them needs no copy. This race does not affect the safety of
the kernel.

A store that binds no instance can hold pages of the area as well. An instance
installs its provider on every receive queue of its device, and a store that
captures from a socket whose segments arrive on one of them holds the pages of
the pool by reference, as it does for any pool. The process that maps the area
can write them. From the first such page on, the skbs of the store are marked
like those of a bound store, for all of its sends and not only for the objects
that hold such a page, and the mark stays for as long as the store lives. A
page that is outside the area, such as a fallback page of the pool, does not
mark the store.

Compaction
----------

A dense copy would move the bytes out of the area. So a manual COMPACT of an
object with ``IORING_OPAQUE_OBJECT_F_MAPPED`` returns ``EOPNOTSUPP``. Automatic
compaction skips these objects. It does so for an object that exists when the
policy changes and for an object that arrives later. The same policy still
compacts the objects of an unbound store, and an object that CREATE made in a
bound store is dense already.

Stream validation debugging
===========================

Normal walks validate each visited extent's own invariants and its link and
ordering against the previous visited extent. Index traversal establishes pool
membership by construction; arbitrary-pointer mutation entry points prove exact
membership before dereferencing. Only insert and remove validate neighbours'
links. A request reuses its own-record proof while the stream lock remains held;
no persistent validated flag survives a mutation or lock interval. Any detected
corruption, including a failed decision-path check, latches
the stream corrupt and makes subsequent decisions fail with ``-EIO`` even if
the damaged metadata is subsequently repaired. A refused mutation also warns
once per boot. Capture preflights insertion before allocating a record or taking
ownership of its page. Teardown always validates the whole chain and retains
its owner-scan fallback for malformed chains.

Record-pool exhaustion is not corruption. Before allocating a capture record,
a stream owning every record returns retryable ``-ENOMEM``, without a warning
or a corruption latch. A count exceeding the pool remains corruption. Coalescing
into an existing extent takes no record and can still succeed with a full pool.
Insertions that already hold their record (split and restore) retain their
stricter capacity checks.

``CONFIG_IO_URING_OPAQUE_STREAM_DEBUG`` (default ``n``) defaults the writable
``io_uring.opaque_stream_debug`` boolean parameter to true. Otherwise it defaults
to false. Set it on the kernel command line, or write ``Y``/``N`` to
``/sys/module/io_uring/parameters/opaque_stream_debug`` (mode 0644), to enable or
disable the additional whole-chain decision walk in the same boot. Local checks
and teardown validation cannot be disabled. The full walk is O(chain length);
local validation is O(visited extents).
Existing from-head seeks, notably the deferred TAKE seek, remain O(position).

Persistent consume-only receive
==============================

``IORING_OPAQUE_DISCARD_MULTISHOT`` is an ``IORING_OP_OPAQUE_OBJ`` suboperation
selected by ``ioprio``. It does not change single-shot DISCARD.

Its numeric value is **15**. Value 14 is reserved for
``IORING_OPAQUE_RECV_DATAGRAM`` and is not implemented by this TCP-only kernel;
submitting 14 returns EINVAL, just like an unknown suboperation. Use the
suboperation constants from this kernel's header.

``fd`` is -1, ``opaque_store_id`` names the local store, ``addr`` names the stream token,
``off`` is the initial consuming offset, and ``len`` is the positive maximum
bytes per data completion (at most INT_MAX). No object or handle is created.
Registration retains its requirement for CQE32 or CQE_MIXED rings; plain CQE16
registrations/imports remain unsupported.

``addr3`` is zero for defaults or points to ``io_uring_opaque_recv_stream``.
It is suboperation-specific; existing opaque suboperations keep their own uses.
The options are copied once at submission. ``size`` must cover the structure;
unknown nonzero extension bytes, flags and reserved fields are rejected.
``byte_limit`` zero is unlimited; nonzero limits the bytes committed by this arm.
``max_live_objects`` must be zero for consume-only receive. Every SQE flag is
rejected, including links, ASYNC, buffer selection and CQE_SKIP_SUCCESS.

Each positive CQE reports a cap/short consuming unit; userspace advances its
cursor by every positive result. MORE means the arm remains live. Both extra
CQE32 words are zero. A byte limit ends with a final positive without MORE.
EOF reports any positive suffix, then zero without MORE; errors end negative.
Already reported bytes remain committed. The original suffix stays exclusively
claimed until termination: overlapping arms or pending/later TAKE, DISCARD,
INSPECT and AVAILABLE are rejected with EBUSY. Already consumed captured holes
are rejected. A preceding nonoverlapping gap remains available to ordinary
collection/range decisions; published-object controls remain independent.

The collector's canonical socket owner/actor remains the only TCP reader,
serialized by the stream mutex. The arm drives the same reader, directly
consuming its suffix without allocating object heads. Retained data uses the
existing release/build step and a persistent extent cursor. Admission validates
the captured chain once. Every unit uses stream-check's latch and local record/
adjacent-link checks; the optional runtime full-walk switch additionally checks
the entire chain, just as for single-shot decisions. With that switch off,
there is no full walk or head seek per arm unit. A refused checked removal
never advances a cursor. Preceding splits and successful rollbacks update it.

Unit state is committed under the stream mutex, which is dropped before CQ
posting/implicit completion flush. The arm holds only its own ring lock, never
a foreign collector's ring lock. After relocking it checks corruption, close,
cancel and store stop before another unit. A pass is bounded to 64 positive
units/256 KiB, then requeues without a new SQE/socket edge. No per-CPU allocator
state survives a call. Ahead-of-frontier admission nudges COLLECT once; idle
RANGE_WAIT does not repeatedly nudge it. A newly observed FIN/error wakes the
collector after cursor advancement, so COLLECT still emits its own terminal.

If a MORE CQE cannot be posted, the committed positive unit becomes the normal
terminal without MORE, using existing terminal CQ overflow allocation. Userspace
drains it and rearms at the reported cursor. Allocation-free parking is deferred.
If overflow allocation fails, the CQE is dropped after consumption: CQ overflow
accounting increments, a completion wait can report EBADR, and no final tag,
result or unit length is delivered. STREAM_STAT rx_next is the capture frontier,
not a recoverable retained-discard cursor. Abandon/reset the stream; there is
no exactly-once cursor recovery guarantee for this loss.

ASYNC_CANCEL serializes with publication and releases the suffix claim when it
wins, not at cleanup. Exactly one ECANCELED terminal follows, with no further
consumption. STREAM_CLOSE, store stop and ring exit cancel/release their arms.
Importer teardown does not close another live ring's collector.

STREAM_STAT appends direct_discard_bytes, retained_discard_bytes and
multishot_yields, serialized by the stream mutex. The first two also count
single-shot DISCARD. These consumption counters remain for telemetry and are
subject to upstream UAPI review. No
allocator internals are UAPI fields.

The single CONFIG_IO_URING_OPAQUE_STREAM_DEBUG option also compiles unstable
OpaqueDebug fdinfo rows: local store id, token, owned count, committed-link
lifetime peak, arm runs/wakes, collector runs, admission nudges and posts that
flush deferred completions. These remain available with the runtime full-walk
switch off. The peak is updated in stream_link, including capture and restore.
Functionally probe the new suboperation with a disposable valid stream and
finite known input; an opcode probe alone
cannot identify suboperation support. There is no automatic single-shot fallback
and no CAPTURE multishot operation in this change.
