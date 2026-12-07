# Overview: control the payload without carrying it

## The problem

A conventional TCP service receives bytes into an application buffer and
sends them from application memory. This is convenient when it reads or
transforms every byte. It can be wasteful when a relay only needs routing
headers, a cache needs a key but not the stored value's contents, or a broker
delivers the same body to several destinations.

Copy avoidance alone does not settle the problem. Someone must own the
backing memory, decide when it may change or be recycled, and account for
retention and slow destinations. User-buffer zero-copy transmission leaves
an application responsible for buffer-reuse notifications. Mapped receive
requires safe placement/isolation and a finite receive area. A pipe or file
has useful retention semantics, but a different identity and lifetime model.

## The model

The application keeps protocol parsing, keys, routing, admission, eviction,
and reply policy. The kernel keeps the payload's memory and the references
needed by outstanding operations. Stream offsets and application decisions
define objects; TCP packets do not.

```text
application: metadata, parser, policy, destination, logical lifetime
                         | commands/completions
kernel: TCP receive -> held pages -> retained value -> TCP send or other consumer
```

### Two modes, and an important composition

| Path | What userspace receives | Trust and lifetime |
|---|---|---|
| Named / opaque objects | A handle to a complete range; selected reads copy bytes out. | This API grants no mapping. Ordinary socket/store authority and the store's limit apply; an object's contents never change, and page references carry outstanding operations. |
| Raw MAIO receive | Offsets/lengths in a kernel-allocated mapped receive area. | Capability-gated registration/import or delegated ring-FD mapping authority; device-backed mode has driver/provider prerequisites; application manages receive returns and raw-send notifications. |
| Mapped objects | A handle plus an extent view into that area. | Kernel object lifetime with authorized direct byte access. Writable contents are not immutable merely because lifetime is reference-counted. |

MAIO receive and mapped **objects** are not synonyms. The latter binds the
named object interface to the former's area. An extent query does not create
an independently owned object reference.

MAIO also supports `ZCRX_REG_MAIO | ZCRX_REG_NODEV`: no device provider is
installed, received data is copied into the area, and returned refill
entries may need an explicit flush. The device-backed driver prerequisites
do not apply to this software-only path.

The mapping's trust boundary also reaches other flows and **unbound** stores
whose objects retain that provider's area pages. An unbound store is not
content-isolated from the area mapper. Shared-fragment marking describes
mutability to the stack; it does not prevent writes. The named-object series
prepared for upstream contains no MAIO, so this caveat does not arise there
([status and lineage](status-and-lineage.md)).

## How the kernel keeps an object

An object is a fixed-size **head** and a chain of fixed-size **segments**,
one per piece of payload: a page, an offset, a length and the index of the
next. Both come from arrays that are made when the store is registered, and
are taken and given back by index through a magazine allocator: every CPU
has a task pair and a softirq pair of magazines, used without a lock and
without masking interrupts or bottom halves.

- **Nothing is allocated for an object while data flows,** and no byte is
  accounted. The memory cgroup is charged once, at registration.
- **The store's limit is the size of its arrays.** Each array has, beyond
  its configured count, as many extra entries as the CPUs' pairs can hold,
  so what CPUs keep never stops the configured count from being taken; the
  data limit, `hard_limit`, stays as configured. A request that neither its
  CPU's pair nor the shared depot can serve fails at once with `-ENOMEM`.
  No byte is lost and nothing waits.
- **No give-back is lost.** One in hardirq context is deferred to the CPU's
  softirq pair. A buffer that the store owns and that is still held outside,
  by an unacknowledged packet for example, waits on a lockless pending list
  until its holders let go.
- **Packets hold pages, never metadata.** TCP keeps its own references on the
  pages it carries until the peer acknowledges, and nothing of the store runs
  at an acknowledgement. An object is never recycled while a send is still
  queuing its bytes.
- **A mapped object uses the same two entries.** The buffers of its area are
  handed out and taken back through the same allocator. Those of an object
  that was sent are found again by a lazy collection, which runs after 1,000
  frees or 100 ms.

The [design specification](design_spec.md) explains each: heads and segments
in [§2.5](design_spec.md#25-heads-segments-and-lifetimes), limits in
[§2.8](design_spec.md#28-limits-memory-and-security), the allocator in
[§2.9](design_spec.md#29-the-magazine-allocator) and mapped buffers in
[§3.3](design_spec.md#33-page-ownership-and-lazy-collection). Which kernels
implement which part is in [status and lineage](status-and-lineage.md).

## Examples

- **Relay:** inspect or count available input, select a range, send it, then
  retire it. A reusable send allows retry policy; LAST consumes the name at
  admission and is not rollback on failure.
- **Cache:** keep a handle in a userspace index and reuse it across sockets.
  A staged send must be protected from eviction until it is admitted.
- **Fan-out:** several sends of the same object, each destination with its
  own TCP progress. Slow readers still consume resources.
- **Mapped consumer:** read through the privileged area view while keeping
  the object alive. Mutating data used by an outstanding send is a separate
  consistency problem, not solved by a reference count.
- **FUSE/CephFS extension:** retain remote file data as objects and fill
  FUSE-owned destination pages without routing the body through daemon
  payload buffers. **The integration code is not tested yet.** The design
  deliberately includes a kernel copy into FUSE destinations and is not an
  end-to-end zero-copy result.

## What the contribution is not

This work does not invent immutable buffers, shared I/O memory, socket
splicing, or the goal of reusing one physical copy. IO-Lite/fbufs, PASTE,
MAIO, and existing Linux interfaces supply essential precedents. The paper
must explain its placement, authority, lifetime, and integration choices,
then support workload-specific benefits with evidence.

It is not a stock-kernel module, a guarantee that every byte is retained by
reference, a proof for every NIC, or a promise that copying always loses.
Capture fallbacks, inspection, generated framing, CREATE, software private
headers, and FUSE destination fills can intentionally copy.
The [technical reference](design_spec.md) explains where and why; the
[evaluation guide](evaluation/README.md) explains what has actually been measured.
