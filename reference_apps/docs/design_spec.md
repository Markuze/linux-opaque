# Technical design specification: opaque objects, MAIO, and net/core

## Reading guide and scope

This system lets an application decide what TCP bytes mean without making the
application carry those bytes through its own buffers. The application parses
the necessary headers, names payload ranges, and decides whether to retain,
forward, replay, fan out, read, or discard them. The kernel manages their
memory and the references needed by outstanding operations.

**This document is the design, and only the current design.** It describes one
system, as it is to be built and measured. It has no history: no earlier
versions, no intermediate stages and no alternatives that were set aside.
When the implementation or the evaluation departs from it for a good reason,
this document is changed to match.

**What it is not.** It does not say which kernel implements which part, and
it gives no measured number. Those live elsewhere:

- [status and lineage](status-and-lineage.md) and the [source map](source-map.md):
  what each existing kernel implements;
- [`CLAIMS.md`](../CLAIMS.md): every measured number, with the kernel it was
  measured on;
- [`eval/2026-11-11-fixed-objects/EVAL.md`](../eval/2026-11-11-fixed-objects/EVAL.md):
  the evaluation of this design.

Design date: 2026-11-11.

The design has three parts:

| Part | What it is | Where |
|---|---|---|
| **Opaque, or named, objects** | An io_uring interface: collect a TCP stream, name ranges of it as objects, send them by reference, free them. Any process can use it. | Sections 1 and 2. |
| **MAIO and mapped objects** | A receive-page provider that fills a kernel-allocated area mapped into a privileged process, raw mapped receive, and named objects whose bytes live in that area. | Section 3. |
| **Networking / net/core** | The exclusive receive claim that collection needs, how an object reaches TCP, and an independent optimization of the stack's splice helper. | Section 4. |

A fourth piece, the FUSE integration, is an extension whose code is not
tested. It is not part of this specification (§5).

### Contents

- [1. Purpose, workloads, and vocabulary](#1-purpose-workloads-and-vocabulary)
- [2. Opaque / named objects](#2-opaque--named-objects)
  - [2.1 Components and the ordinary flow](#21-components-and-the-ordinary-flow)
  - [2.2 Registration and sharing](#22-registration-and-sharing)
  - [2.3 Collection, parsing, and range decisions](#23-collection-parsing-and-range-decisions)
  - [2.4 Control operations and completion semantics](#24-control-operations-and-completion-semantics)
  - [2.5 Heads, segments, and lifetimes](#25-heads-segments-and-lifetimes)
  - [2.6 Framed, vectored, and consuming sends](#26-framed-vectored-and-consuming-sends)
  - [2.7 Concurrency, queues, and cancellation](#27-concurrency-queues-and-cancellation)
  - [2.8 Limits, memory, and security](#28-limits-memory-and-security)
  - [2.9 The magazine allocator](#29-the-magazine-allocator)
  - [2.10 Deferred: slack in held pages, and compaction](#210-deferred-slack-in-held-pages-and-compaction)
- [3. MAIO receive and mapped objects](#3-maio-receive-and-mapped-objects)
  - [3.1 Why mapping is a separate mode](#31-why-mapping-is-a-separate-mode)
  - [3.2 Setup and API](#32-setup-and-api)
  - [3.3 Page ownership and lazy collection](#33-page-ownership-and-lazy-collection)
  - [3.4 Trust, writable data, and hardening](#34-trust-writable-data-and-hardening)
  - [3.5 Provider, driver, and instance internals](#35-provider-driver-and-instance-internals)
- [4. Networking and net/core](#4-networking-and-netcore)
- [5. FUSE and userspace CephFS integration: untested](#5-fuse-and-userspace-cephfs-integration-untested)
- [6. Application examples](#6-application-examples)
- [7. Limits and design tradeoffs](#7-limits-and-design-tradeoffs)
- [8. Implementation and evidence](#8-implementation-and-evidence)
- [9. Open points](#9-open-points)

## 1. Purpose, workloads, and vocabulary

### The workload being served

A relay often needs a routing header, not the body. A cache needs a key and
metadata, then retains a value that it may transmit repeatedly. A broker may
deliver the same immutable message to several subscribers. In these cases,
copying every payload byte into the application's address space does not help
the application make its decision.

The central abstraction is therefore **a retained byte sequence with a name**.
It is not a packet and it is not a userspace buffer. Its boundaries come from
the application protocol, or from an application's buffering policy. The
kernel need not understand HTTP, a cache protocol, or a broker's message
format. It needs to implement range ownership, immutable contents, bounded
retention, and orderly transmission.

The useful workloads divide into three shapes:

- **Transient forwarding:** take an arriving range and hand its ownership to
  one send. Memory follows traffic rather than a cache residence policy.
- **Retained/repeated data:** keep one handle in an application index and send
  it repeatedly, possibly on other connections and after the source closes.
- **Selective access:** copy out small headers or selected object ranges while
  leaving the large body in kernel memory. An application that reads or
  transforms every byte has a different cost model; opaque objects do not
  make those reads free.

`CREATE` extends the second shape to generated data: the application pays one
copy into a kernel object, then reuses the object. It does not make the first
construction zero-copy.

### Relationship to existing interfaces

| Interface | Where payload lives and who manages it | What named objects change |
|---|---|---|
| `recv()` followed by `send()` | Application buffers receive the bytes; ordinary sending copies them into TCP storage. | Payload can remain in kernel memory across the application decision. Header and framing copies remain explicit. |
| `MSG_ZEROCOPY` | The sender supplies userspace memory and keeps it unchanged until error-queue completion permits reuse. | A send names an already kernel-held object. There is no application buffer-reuse notification for that body. |
| io_uring `SEND_ZC` | Similar lifetime obligation, expressed through send and notification CQEs; registered buffers avoid repeated registration/pinning work. | The kernel owns the object and TCP's references. Comparing against a registered, never-rewritten buffer is different from comparing against per-send pinning. |
| Hardware io_uring zero-copy receive (`RECV_ZC`) | An application-visible receive area and a refill protocol; the hardware path needs suitable queue, steering, and header/data-split support. | Ordinary named capture operates on readable pages of ordinary TCP receive buffers, without configuring a device receive area. MAIO is a separate way to provide a mapped area on supported software/driver paths. |
| `splice()` / `tee()` | Pipes can retain, move, and duplicate references, with pipe-buffer and pipe-capacity semantics. | An object has a stable store-relative handle, application-chosen bounds, and random range reads/sends. Pipes are not incapable of retention or duplication; they expose a different abstraction. |
| `sendfile()` | Sends file/page-cache ranges with file-backed lifetime and offset semantics. | Objects can originate directly from a TCP stream or a one-time user copy, without first creating a file. |
| BPF sockmap forwarding | A kernel program redirects traffic under the sockmap/psock contract. | Userspace retains protocol and cache decisions, with named payload lifetime and an explicit store limit. The evaluated egress redirect's queueing behavior must not be generalized to every possible BPF forwarding design. |

These are mechanism comparisons, not promises that one path is always faster.
Request batching, buffer registration, packetization, copy locality, and the
workload's retention pattern all matter. The measured comparisons are in
[`CLAIMS.md`](../CLAIMS.md).

### Vocabulary

| Term | Meaning here |
|---|---|
| **Store** | A shared kernel namespace for objects and streams, with its two arrays of metadata and its per-socket send queues. Each ring has its own ID for an imported or created store. |
| **Stream token** | A store-relative identifier for a collector's receive sequence. Offset zero is the first byte unread when that collector attaches, not necessarily the first byte of the TCP connection. |
| **Decision** | A `RECV_OBJECT` or `DISCARD` declaration for an absolute stream range. It can precede arrival of the bytes. |
| **Undecided bytes** | Bytes already removed from TCP and retained by the stream, but not yet assigned to a decision. |
| **Object / handle** | A complete logical byte sequence and the opaque 64-bit name through which userspace accesses it. No partially ready object handle is returned. |
| **Head** | The fixed-size kernel entry that is an object: its length, its first and last segment, its generation, and a count of sends still in progress. One per object, taken from an array made when the store is registered. |
| **Segment** | The fixed-size kernel entry for one piece of payload: the page, the offset in it, the length, and the index of the next segment. It holds one reference on its page. Taken from a second array made at registration. |
| **Chain** | An object's segments in order, linked by index. A head and its chain are all the kernel keeps about an object. |
| **Magazine / depot** | A small fixed array of free entries that a CPU takes from and gives back to without a lock / the shared stock of full and empty magazines under one lock, touched only when both magazines of a CPU's pair run empty or full (§2.9). |
| **Frame** | The bytes of one object-send request: generated prefix, object body or vector of ranges, generated suffix. This is an application frame, not an Ethernet frame. |
| **Admission** | Issue-time resolution of the handles a send names, and entry into the destination's send ordering. Preparing an SQE is earlier and does not hold the object. |
| **Queued to TCP** | TCP has accepted bytes and owns the necessary references. It does not mean that the NIC transmitted them, the peer acknowledged them, or the peer application consumed them. |
| **Mapped object** | An object whose captured bytes are all in a privileged MAIO mapping. The handle interface remains, and userspace can also address the bytes through reported extents. |
| **Quiet page** | A page of a MAIO area that nobody outside the area still holds (§3.3). |
| **GC zone** | Where the head and segments of a freed mapped object wait while TCP may still hold its pages, until a lazy collection returns its buffers (§3.3). |

“Zero-copy” in this design is conditional. Eligible receive data is retained
by reference; other receive data is copied. A send requests page splicing, but
TCP and the route retain their normal constraints and fallback behavior.
`CREATE` deliberately copies.

## 2. Opaque / named objects

### 2.1 Components and the ordinary flow

The implementation has a control plane in io_uring and a data path through TCP:

```text
 application: parser, routing/index, admission/eviction policy
       | SQEs: inspect / decide / send / free
       | CQEs: token / complete handle / byte result / out of memory
       v
 ring ---- ring-local store ID ---- shared store
                                     |
              +----------------------+----------------------+
              |                      |                      |
        stream table           heads[]  segs[]         TX queues
        token -> stream        handle -> head          per store + socket
              |                      |
 TCP RX -- collector -- segments ----+-- chain --> TCP TX --> NIC
              |
       undecided chain
```

The application creates a suitably configured ring and registers a store.
Registration makes the store's two arrays, one of heads and one of segments;
nothing is allocated for an object afterwards. `OPAQUE_COLLECT` attaches a
connected source socket and returns its stream token. Small `INSPECT` requests
obtain protocol headers. `DISCARD` consumes headers or unwanted bodies;
`RECV_OBJECT` takes a wanted body. Its completion provides a handle only when
the entire declared range exists.

An object send can target any supported destination TCP socket; that socket
does not need its own collector. A reusable send leaves the handle visible.
A `SEND_LAST` send removes it at admission and keeps the object until it has
finished or failed. The application continues servicing all completions,
including the collector's out-of-memory and terminal events.

This division matters: the collector owns stream position, the store owns
names and their metadata, and TCP owns transmitted references. Closing or
replacing one name does not invalidate another component's outstanding
references.

### 2.2 Registration and sharing

#### Ring and ABI requirements

The feature is built into a patched kernel under `CONFIG_IO_URING_OPAQUE_OBJ`,
which depends on io_uring and INET and selects `CONFIG_SOCK_RX_OWNER`. It is not
a loadable implementation for an otherwise stock kernel.

Store registration requires `IORING_SETUP_DEFER_TASKRUN` and either
`IORING_SETUP_CQE32` or `IORING_SETUP_CQE_MIXED`. io_uring itself requires
`IORING_SETUP_SINGLE_ISSUER` with deferred task work; SQPOLL is incompatible
with that configuration. Multiple issuers can use separate rings sharing a
store. Applications must enter the ring to run deferred work and drain
completions; spinning only over shared completion memory is not a substitute.

The registration operation is `IORING_REGISTER_OPAQUE_STORE`, with one
`io_uring_opaque_register` argument (`nr_args == 1`). Registration succeeds
with return value zero and writes its results into that structure. The
liburing wrapper is `io_uring_register_opaque_store()`.

| Registration mode | Input | Output / effect |
|---|---|---|
| Create (`flags = 0`) | `fd = -1`, `store_id = 0`, `config` and `config_size` naming the configuration | A new ring-local `store_id`. |
| Export (`IORING_OPAQUE_REG_EXPORT`, bit 1) | Existing `store_id`, `fd = -1`, no configuration | A close-on-exec anonymous `fd` holding the store. It is a store capability, not a payload file. |
| Import (`IORING_OPAQUE_REG_IMPORT`, bit 0) | Exported `fd`, `store_id = 0`, no configuration | A new ID in the importing ring for the same store, objects, streams, and queues. |

The flags are alternatives, not combinable modes. An unknown store ID gives
`-ENXIO`; an import FD that is not an exported opaque-store file gives
`-EBADF`. Malformed flags, fields, or sizes give `-EINVAL`; user-memory faults
give `-EFAULT`. Allocations, FD allocation, and locked-memory accounting can
also fail. There is no per-store unregister operation: ring exit
releases its registrations, and closing an exported FD releases its hold.

The registration structure and the configuration each carry their own size
and are bounded above by `PAGE_SIZE`. Absent trailing fields are zero-filled; larger structures
are accepted only with zero unknown trailing bytes. A nonzero extension beyond
the known structure yields `-E2BIG`; nonzero known reserved fields yield
`-EINVAL`. Use zero-initialized current structures rather than relying on
truncation.

#### Configuration and limits

| Field | Meaning and validation |
|---|---|
| `hard_limit` | Nonzero, page-aligned, at most 1 TiB. The store's data limit: the memory it may hold, which the extra entries of §2.9 can exceed by at most the stock kept on CPUs. It sets the number of segments, `hard_limit / PAGE_SIZE`. It is reserved against the ring's locked-memory accounting and charged to the memory cgroup once, at registration. |
| `max_object_size` | Between 1 and `INT_MAX` bytes. |
| `max_objects` | The number of heads. Pending receives and creates take a head before publication. |
| `max_streams` | The number of stream slots. A terminal collector does not automatically release its token slot. |
| `flags`, reserved fields | Zero, except for the MAIO binding of §3.2. |

Registration allocates the array of heads and the array of segments from
these fields, and fills the magazines that hand their entries out (§2.9).
Each array also holds the extra entries that §2.9 provisions for the free
entries kept on CPUs. They do not raise `hard_limit`, the data limit (§2.8).
A segment is 24 bytes and a head 40 (§2.5), so the segment array is about
0.6% of `hard_limit`. The arrays are never resized. A store that runs out of
heads or segments fails the request that needed one (§2.8).

There is **no per-store request limit**. The ring and the application bound
outstanding operations.

#### Sharing means shared authority

A store ID is local to a ring; a handle or token is local to its store.
Importing a store grants access to the same namespace, not a copy. One ring
can receive an object and another can send or free it. An exported store FD
can keep that namespace alive after the creating ring exits.

At store creation, locked-memory accounting retains the ring's user and mm
references, while the store's one memory-cgroup charge goes to the registering
task's memory cgroup. These owners can differ when a ring is inherited.
Import does not create fresh capacity or retarget either accounting owner.
Handles are generation-checked identifiers, not unguessable security tokens.
The export FD is the authority boundary: a holder must be trusted with the
store's contents and operations, including reads and frees.

### 2.3 Collection, parsing, and range decisions

#### Attaching and reporting progress

`IORING_OP_OPAQUE_COLLECT` uses a TCP socket FD and `opaque_store_id`.
`addr`, `off`, `addr3`, `len`, `msg_flags`, `buf_index`, and the checked padding
must be zero. Its only operation-specific `ioprio` flag is
`IORING_RECVSEND_POLL_FIRST`. With that flag, attachment is deferred until
ordinary socket polling first reports readiness. No receive-owner callback
exists before that attachment. With a high `SO_RCVLOWAT`, a peer sending a
smaller message and waiting without closing can therefore leave attachment
and its token pending. The attached collector's private wake rule does not
remove this initial POLL_FIRST condition. Collection rejects forced-async
and skip-success-CQE requests.

The socket must be a TCP `SOCK_STREAM` in `ESTABLISHED` or `CLOSE_WAIT`.
Unsupported socket types give `-EOPNOTSUPP`; an unsuitable connection state
gives `-ENOTCONN`. An existing receive owner, replaced protocol operations,
repair mode, urgent data, or occupied `sk_user_data` gives `-EBUSY`. This
excludes an already installed kTLS/ULP or sockmap takeover from ordinary
collection.

The collector is one long-lived, multishot request:

| Event | CQE result and flags | Extended words |
|---|---|---|
| Attachment | `res = 0`, `IORING_CQE_F_MORE` | Stream token; zero. |
| Out of memory | `res = -ENOMEM`, `MORE` | Same token; absolute unread/capture offset `rx_next`. At most one report per stalled offset. |
| Terminal EOF | `res = 0`, no `MORE` | No new token or object is returned. |
| Terminal error/cancellation | Negative result, no `MORE` | No new object is returned. Existing token/lifetime rules still apply. |

There is no CQE for each ordinary batch of received bytes. Range operations
provide useful completions; collector CQEs describe attachment, out of memory,
and termination. An out-of-memory event is not EOF and does not instruct the
application to post another collector.

Attachment fails with `-ENOSPC` if it cannot obtain a stream slot or post its
initial extended CQE; no usable claim is published in that case. If a later
out-of-memory CQE cannot be posted, the stream instead becomes terminal with
`-ENOSPC`. Its token and retained prefix remain available for explicit
recovery, but there is no collector-rearm operation for that stream. The
application must handle already retained ranges and then close/re-establish
its stream context as its protocol permits; it cannot continue ordinary
collection by ignoring the terminal event.

#### How receive bytes become segments

The collector invokes `tcp_read_sock()` with its own actor, consuming bounded
passes of up to 256 KiB. The actor walks the skb's linear head, page fragments,
and fragment-list children. It consumes only bytes that it has successfully
retained, copied, or deliberately discarded. A successful capture advances
the stream's absolute `next` cursor; TCP handles the receive-queue and flow
control consequences of consumption.

For suitable readable, stable data, capture takes one segment per fragment.
It writes the page, the offset and the length into the segment and links it
at the tail of the chain it is filling. Nothing is allocated and nothing is
charged. When the collector consumes an skb to its end and nobody else shares
that skb, the fragment's page reference passes to the segment, and no
reference count is touched. Otherwise the segment takes a reference of its
own.

Cloned/shared fragment data and shared-fragment skbs require copying; a
linear head also has its own shared/locked-head eligibility test. Unreadable
fragments fail with `-EIO`. Copied bytes go into buffers that the store owns,
and segments describe them like any others. The copy does not pass through
userspace. The reason for copying shared data is correctness: an opaque object
must not silently change because some other owner can rewrite the source.

If a pending `RECV_OBJECT` covers the cursor, newly received bytes go directly
into that request's chain. If a pending `DISCARD` covers it, the actor
advances without taking a segment. A persistent discard (§2.4) covers the
stream from its offset on, so nothing is captured ahead of it. Otherwise the
bytes join the stream's undecided chain. A boundary between two ranges that
falls inside a fragment gives each side its own segment on the same page,
each with its own reference.

If no segment is free, the pass stops. The bytes it did not take stay in the
socket, where TCP's flow control applies (§2.8).

#### The capture gate is demand-driven

Keeping completed objects is distinct from leaving the current stream
undecided. Retained completed objects occupy segments, but do not by themselves
stop a collector while segments remain free. In contrast, undecided stream
bytes stop unnecessary lookahead:

```text
At a collection pass:
    process reads and decisions already satisfiable from retained bytes
    permit undecided capture if:
        no undecided bytes remain, or
        an INSPECT/AVAILABLE is still waiting, or
        the earliest pending decision starts beyond the capture cursor
    honor RECV_OBJECT/DISCARD ranges reached by the cursor
    stop when no segment is free, or at the pass limit
```

There is no configurable capture-window field in the interface.
The gate is not a promise to retain exactly one header: a permitted pass may
capture more contiguous data. Its purpose is to stop continuing consumption
when the application has enough information to make the next decision.
Unconsumed data then stays in TCP and naturally applies backpressure.

#### Waiting without losing logical events

The collector uses native io_uring multishot polling, a persistent atomic
`stream->collect_ready`, and the socket waitqueue. There are two producers:

1. A logical change, such as a range decision or closure,
   sets `collect_ready` before waking the socket with the kernel-private
   `POLL_RX_OWNER` key.
2. `tcp_data_ready()` calls `sock_rx_owner_data_ready()` **before** checking
   the ordinary socket's receive low-water mark. The owner's callback sets
   the same bit and sends the same private wake. The callback read-lock pins
   owner/data; it must not acquire the stream or socket locks.

The poll-mask helper first calls `vfs_poll()`, enrolling its waiter, then
combines ordinary socket readiness with the collector predicate. Initial
arming and later rechecks both use that helper. `io_poll_wake()` does not
cache `POLL_RX_OWNER` as readable input: it requests a predicate recheck for
COLLECT or a receive operation affected by a claim, and ignores the private
key for ordinary explicit polling and output-only async polling. A competing
receive must reach its real receive handler and report the claim conflict;
it must not remain asleep merely because ordinary TCP readiness is false.

Only collector issue consumes logical readiness, using `atomic_xchg()` after
taking the stream mutex. A later wake belongs to the next pass. Exhausting a
bounded capture batch preserves readiness for another pass. Native poll
owns scheduling/cancellation; the collector additionally requests non-lazy
poll task-work wakeups because one pass may complete several range requests.

An attached collector therefore loses no wakeup to the socket's low-water
mark, without changing ordinary `SO_RCVLOWAT` semantics or the POLL_FIRST
pre-attachment condition above. A wake is not a promise of room: a pass that
finds no free segment stops (§2.8). Poll-allocation failure can cancel the
collector and discard undecided bytes, so applications cannot treat polling
as an infallible recovery path.

#### Parsing correctly

`INSPECT(off, capacity)` is nonconsuming and **not WAITALL**. It waits until
its first byte is available, then returns the currently contiguous window,
up to capacity. A parser accumulates a split header by asking for its first
missing byte, not by repeatedly asking for a larger window at the same
offset. The latter can immediately return the same retained prefix forever.

`AVAILABLE` follows the same first-byte waiting model, but returns a count
without copying. It stops at a subsequent pending decision, so it does not
report a reserved prefix as unclassified bytes. It is useful when a relay
needs a chunk size rather than a protocol header.

Decisions are stored in an offset-ordered red-black tree. Their ranges may
not overlap each other. A waiting read/query reserves its first byte against
a conflicting decision; its whole capacity is not a locked range. These
conflicts yield `-EBUSY`. A range whose starting bytes have already been
consumed by another decision yields `-ENODATA` rather than rereading TCP.

At EOF a read/query with no byte at the requested future/end offset returns
zero. An available prefix may still be returned before a stream error. A
`RECV_OBJECT` or `DISCARD` needs its whole declared range: premature EOF
returns `-ENODATA`, or a recorded stream error where applicable.

A failed or canceled `RECV_OBJECT` restores its private prefix to the
undecided stream while that stream remains open. It publishes no short
object. A failed `DISCARD` is different: discarded bytes cannot be restored,
and its negative completion does not report how much it already discarded.
Applications must not treat every failed decision as having had no effect.

### 2.4 Control operations and completion semantics

All controls use `IORING_OP_OPAQUE_OBJ`, `fd = -1`, the ring-local store ID,
and the suboperation in `ioprio`. `rw_flags`, `buf_index`, and checked padding
are zero. Fixed-file and skip-success-CQE flags are rejected for controls.
The following table gives the SQE's remaining fields. Control names have the
`IORING_OPAQUE_` prefix. `H` denotes an object handle, `T` a stream token,
and `P` a userspace pointer.

| Control (enum value) | `addr` | `off` | `len` | `addr3` | Successful result |
|---|---|---|---|---|---|
| `INSPECT` (0) | T | Absolute stream offset | Capacity, 1–64 KiB | Destination P | Bytes copied, possibly short; zero at EOF. |
| `RECV_OBJECT` (1) | T | Absolute stream offset | Exact positive body length | 0 | Full length; extended word 0 is H, word 1 object classification flags. |
| `DISCARD` (2) | T | Absolute stream offset | Exact positive length | 0 | Full discarded length. |
| `READ_OBJECT` (3) | H | Object-relative offset | Exact length, 1–64 KiB | Destination P | Requested length copied. |
| `FREE` (4) | H | 0 | 0 | 0 | 0; handle detached. |
| `STAT` (5) | 0 | 0 | Output buffer size in bytes | P | 0; store statistics written. |
| `OBJECT_STAT` (6) | H | 0 | Output buffer size in bytes | P | 0; object statistics written. |
| `STREAM_STAT` (7) | T | 0 | Output buffer size in bytes | P | 0; stream statistics written. |
| `STREAM_CLOSE` (8) | T | 0 | 0 | 0 | 0; token removed and stream closed. |
| (9) | | | | | Reserved for compaction, which is deferred (§2.10). |
| (10) | | | | | Reserved, as 9. |
| `CREATE` (11) | 0 | 0 | Exact positive length | Source P | Full length; extended word 0 is H, word 1 classification flags. |
| `AVAILABLE` (12) | T | Absolute stream offset | Capacity, 1–`INT_MAX` | 0 | Contiguous available count, possibly short; zero at EOF. |
| `DISCARD_MULTISHOT` (14) | T | Absolute stream offset where its claim starts | Most bytes per completion, 1–`INT_MAX` | 0, or options P | Each positive CQE: the bytes discarded, with `MORE` while it continues; zero at EOF. |

Controls other than `DISCARD_MULTISHOT` have one terminal CQE, with no
`MORE`. `RECV_OBJECT`/`CREATE` success carries the object's flags in
extended word 1. `FREE` does not use the send-specific `CONSUMED` flag.

`DISCARD_MULTISHOT` is a persistent, consume-only receive. It claims the
stream from its offset on and discards bytes as they arrive, at most `len`
per completion, without waiting for a full unit. `DISCARD` keeps its
single-shot meaning.

- **Completions.** Each positive CQE reports the bytes discarded, with `MORE`
  while the request continues. An optional structure at `addr3` limits the
  total, and the last positive result then ends the request. At EOF it
  reports any remainder, then zero without `MORE`.
- **Cost.** It takes no head, no segment and no request per unit. Bytes its
  claim covers are discarded straight from the socket; bytes already
  captured are given back. A pass handles a bounded number of units, then
  yields.
- **Conflicts and failures.** A decision that overlaps its claim fails with
  `-EBUSY`, and every SQE flag is rejected. If a `MORE` completion cannot be
  posted, that unit ends the request; if even that cannot be posted, the
  application must abandon the stream.

The result-flag names are:

| Field | Name and value | Meaning |
|---|---|---|
| Object flags | `IORING_OPAQUE_OBJECT_F_MAPPED = 1U << 3` | Every byte of the object is in a MAIO area (§3.2). |
| Stream flags | `IORING_OPAQUE_STREAM_F_EOF = 1U << 0` | Collector observed the receive side end with no queued payload left. |

Object flag bits 0 to 2 are reserved (§2.10, §9).

The shorter names elsewhere in this document refer to these UAPI constants.
Opaque extended words are meaningful for the events identified here, not
for arbitrary failed or ordinary CQEs.

Common failure meanings are:

| Error | Meaning in this interface |
|---|---|
| `-ENXIO` | The ring has no registration for the store ID. |
| `-ESHUTDOWN` | Store shutdown prevents a new issue/admission. Work already waiting may complete canceled instead. |
| `-ESTALE` | Wrong kind, invalid generation, or a removed handle or token. |
| `-EINVAL` | Unsupported suboperation/flags, nonzero forbidden fields, bad size, zero/too-large operation length, or other malformed request. |
| `-EOVERFLOW` | A control's `off + len` overflows. `CREATE` has its separate pointer check; send overflow is rejected as `-EINVAL`. |
| `-EMSGSIZE` | `RECV_OBJECT` or `CREATE` exceeds the configured object size, or what the store can ever hold. |
| `-ERANGE` | An object read/send range is outside the complete object. |
| `-EBUSY` | Overlapping stream decisions or first-byte read reservations. |
| `-ENODATA` | A stream range is missing/consumed, or EOF prevents completing a declared decision. |
| `-EIO` | The stream's chain failed a check, and the stream is corrupt (§2.5). |
| `-ENOSPC` | No stream slot; also the collector's special CQ-posting failures. |
| `-ENOMEM` | No head or segment for the request: neither its CPU's pair nor the depot has one, so the depot is depleted (§2.9). The request fails at once and no byte is lost. The collector also uses it as a nonterminal event (§2.3, §2.8). |
| `-EFAULT` | User-memory access failed. A destination can already contain a copied prefix; the operation is not a transactional userspace-memory write. |
| `-ECANCELED` | Cancellation, stream closure, shutdown of waiting work, or a failed preceding frame as described below. |

Lengths of the stream decisions are bounded by `INT_MAX`. Read copies are
bounded independently by 64 KiB. A `RECV_OBJECT` within the logical size cap
can still fail with `-ENOMEM`: declaring a range is not a promise
that the store has segments for its actual incoming layout.

`CREATE` takes a head and the segments its length needs, then copies from
user memory synchronously during issue under the ring lock, into buffers that
the store owns. Failure gives back what it took; no handle is published. The source must remain valid until
completion. Copy counters can increase even when a later copy fault prevents
publication. A null source pointer is a malformed CREATE (`-EINVAL`);
an overflowing, unrepresentable, inaccessible, or faulting source range is
`-EFAULT`. CREATE does not park as an opaque waiter: cancellation is not a
promise to interrupt its synchronous copy halfway through.

The three statistics outputs accept buffers from four bytes through
`PAGE_SIZE`. They return zero, not the structure length. The first field
reports the kernel's full structure size; shorter outputs are truncated,
larger outputs have zeroed trailing bytes.

- Store statistics report the heads and segments in use and their totals,
  the hard limit, the bytes copied at capture and creation, published
  objects, streams, and framing bytes copied. These fields are observations,
  not a globally atomic snapshot.
- Object statistics describe the object that the request resolved: its
  length, its segment count, and its flags.
- Stream statistics report the capture cursor `rx_next`, retained undecided
  bytes, EOF flag, and recorded negative error. `rx_next` includes discarded
  bytes; it is not the count of bytes still readable from that stream. They
  also count the bytes that discards consumed straight from the socket, the
  bytes they gave back from the chain, and how often a persistent discard
  yielded.

The companion liburing preparation functions mirror these field layouts.
They construct SQEs rather than implementing object ownership. Obtain a
freshly cleared SQE, set an application tag, and retain asynchronous data
buffers appropriately. `io_uring_cqe_get_opaque()` reads the two extended
words only when the ring/CQE format permits it. It does not identify an
operation or determine whether its result succeeded. With mixed CQEs,
applications also need the normal liburing handling of large CQEs and ring
padding.

The liburing submission sanitizer distinguishes handles from addresses:
an opaque object or stream token is not a user buffer. It checks control
buffers, vector-entry arrays, and frame descriptors at submission. These
checks cannot establish their asynchronous lifetime. Nested prefix/suffix
bytes are outside its checks, as are frame-descriptor extensions beyond
64 KiB on larger-page systems; malformed lengths can also make the sanitizer
check storage that the kernel would reject before accessing it.

### 2.5 Heads, segments, and lifetimes

#### What the kernel keeps for an object

```c
struct io_opaque_seg {			/* one per piece of payload: 24 bytes */
	netmem_ref netmem;		/* the page; the segment holds one reference */
	u32 offset;			/* of the bytes in the page */
	u32 length;
	u32 next;			/* index of the next segment, or none */
	u32 flags;			/* the kind of reference: page, pool, area, owned */
};

struct io_opaque_head {			/* one per object: 40 bytes */
	u64 generation;			/* with the index, the handle */
	u64 length;
	u32 first, last;		/* segment indices */
	u32 nsegs;
	u32 sends;			/* sends that have not finished queuing */
	u32 flags;			/* published; was sent; freed while sends > 0 */
	u32 link;			/* the GC zone's list (§3.3) */
};
```

```text
handle --> head --> segment --> segment --> segment --> end
                      |           |           |
                    page ref    page ref    page ref

TCP packet ----------------------------------------> page ref
```

A head and its chain of segments are everything the kernel keeps about an
object. Both come from arrays that are made when the store is registered
(§2.2), and both are taken and given back by index through a magazine (§2.9).
An object's metadata has no part that is allocated while data flows: no
record per page besides the segment, and no array per object.

#### Three lifetimes

1. **The name.** `FREE`, or a send marked as the last, removes the handle at
   once. No later operation can resolve it.
2. **The metadata.** A head and its segments are needed by the handle and by
   a send that has not finished queuing its bytes. The head counts such
   sends. A `FREE` that arrives during one removes the handle and marks the
   head; the last such send gives the head and its segments back. **An object
   is never recycled while a send is queuing.**
3. **The pages.** Every packet that TCP builds holds its own reference on the
   pages it carries, until the peer acknowledges. **Packets hold pages, never
   metadata.** Nothing of the store runs when an acknowledgement arrives, and
   the metadata can go while data is still in flight.

They need not happen together. A send CQE is not a physical-page reclamation
event.

When the metadata goes, each segment drops its page reference by its kind,
the segments go back to the pair of the CPU and context that releases them
(§2.9), and then the head does. A page is freed, or returns to its pool,
when the store has let go of it and every packet that carries it has been
acknowledged, in either order. A mapped object that was sent is the one
exception: its metadata waits in the GC zone until its pages are quiet
(§3.3).

#### Generation checks and publication

A handle is an index into the array of heads and a generation. Stream tokens
also have a tag bit set; object handles do not. Zero is never a published
object handle. Userspace must treat the whole value as opaque rather than
manufacturing one from this encoding.

Taking a head advances its generation, including takes that never publish. A
generation is not allowed to wrap: an exhausted head is retired. This avoids
an old handle becoming valid for a different object after the head is
reused. Stream tokens use the same principle.

Publication installs only a complete object: a head whose chain covers the
whole declared range.

#### Checking a chain

A chain is checked where it is used, so a decision at the front of a long
undecided chain does not walk the rest of it.

- **A decision** checks each segment it visits before relying on it: its
  index lies in the array, its length is not zero, and the bytes visited stay
  within what the stream has captured, without overflow.
- **Linking** a segment in or out checks the links it changes before changing
  them.
- **A failed check** warns once and marks the stream corrupt. Later decisions
  on it fail with `-EIO`, and teardown gives its segments back without
  following its links.
- **Walking the whole chain** before every decision is a debugging option
  that can be switched on and off while the system runs.

#### Removal and teardown

`FREE` removes the handle; an admitted send still has the object, because it
is counted in the head. `SEND_LAST` removes the handle at admission and makes
that send the object's last user. Ordinary repeated sends are each counted.
This is why freeing after admission is safe, but merely preparing a send
does not protect its name from a concurrent `FREE`.

A published object outlives its source stream and source socket. Conversely,
the stream holds a socket-file reference, so closing the application's FD
does not remove the stream token. Use `STREAM_CLOSE` to remove the token,
release the receive claim, give back the undecided chain, and cancel pending
stream work. Already published objects remain.

Collector EOF/error leaves a token for the application to examine and close.
Canceling a live collector closes its stream state and releases its claim,
but also leaves the token slot for explicit `STREAM_CLOSE`. None of these
paths silently retargets a token at a new connection.

Store lifetime distinguishes **users** (ring registrations and exported
files) from references that keep its arrays alive. Losing the last user
stops enrollment, closes streams, and detaches objects. A ring's underlying
reference remains through its request cleanup. Final destruction frees the
arrays and releases the registration's locked-memory reservation and its
memory-cgroup charge. The distinction allows a store to stop work without
freeing memory still reachable by a request.

### 2.6 Framed, vectored, and consuming sends

#### One logical frame per request

`IORING_OP_OPAQUE_OBJ_SEND` uses the destination TCP FD, `opaque_store_id`,
send flags in `ioprio`, and socket send flags in `msg_flags`.

```text
single:  addr = handle, off = object offset, len = body bytes
vector:  addr = entry-array pointer, off = 0, len = entry count
either:  addr3 = optional io_uring_opaque_frame pointer

wire bytes:  prefix | body range(s), in order | suffix
```

The only object-send flags are `IORING_OPAQUE_SEND_LAST` (bit 0) and
`IORING_OPAQUE_SEND_VECTOR` (bit 1). The only accepted user `msg_flags` are
`MSG_MORE` and `MSG_DONTWAIT`; unknown bits yield `-EINVAL`. The kernel adds
`MSG_NOSIGNAL`. It also uses `MSG_MORE` internally between prefix/body/suffix
and `MSG_SPLICE_PAGES` for the body. Userspace does not request
`MSG_SPLICE_PAGES`, `MSG_WAITALL`, or `MSG_EOR` through this opcode.
`buf_index` and the checked padding must also be zero. Both socket operations,
COLLECT and OBJ_SEND, accept `IOSQE_FIXED_FILE`: `fd` then names a registered
file-table index. Controls with `fd = -1` reject that flag.

The optional frame structure is 48 bytes, minimum accepted size 32, maximum
`PAGE_SIZE`. It contains `size`, zero `flags`, prefix/suffix pointers and
their lengths, and zero reserved fields. A zero length requires its pointer
to be zero. Combined generated data is at most 64 KiB, independently of
body size. Total prefix + body + suffix must fit `INT_MAX` and be nonzero.

A generated-only send is allowed: body length, handle, and offset are zero;
the frame supplies nonempty generated data; `SEND_LAST` is not set. A vector
always has nonempty entries, so it is not the generated-only form.

The kernel copies the **frame descriptor** and **vector entries** during SQE
preparation. They can be reused only after the kernel has consumed **that
SQE**. Merely returning from `io_uring_submit()` is insufficient: a short
submission or an error can leave that SQE pending. Keeping descriptor storage
through operation completion is a conservative alternative to tracking
consumption.

The kernel snapshots the **prefix and suffix bytes** on first issue,
before any LAST ownership transfer, into kernel storage that the request owns. The
application must keep those bytes stable until operation completion; with
normal completion reporting, its CQE is the observable lifetime endpoint.
There is no separate notification of the snapshot moment. `CREATE` source
data similarly is not snapshotted by the preparation helper. Output buffers
for reads and statistics must live through their completions.

The body does not go through a userspace pointer. A send walks the object's
chain from the segment that holds its first byte and hands TCP at most one
packet's worth of fragments at a time. It keeps a cursor, so a retry
continues at the first unqueued byte. A vector walks its ranges in order,
after admitting all of them.

#### Vectors and atomic handle consumption

Each 24-byte `io_uring_opaque_send_entry` contains:

```c
{ __u64 handle; __u64 off; __u32 len; __u32 __resv; }
```

There must be 1–1,024 entries. Every length is positive, every reserved field
is zero, offsets must not overflow when length is added, and total body bytes
must fit `INT_MAX`. Handles and even identical ranges may repeat. All handles
belong to the one store selected by the SQE. Admission also limits the total
number of segments spanned by the vector to 4,096 (`-EMSGSIZE`).
This is distinct from the entry limit: one entry can span many segments.

Admission uses **two passes**. The first validates each handle and range and
counts segments, and holds nothing. Only after the whole vector validates
does the second pass count the send in each head, or detach the handles of a
LAST vector. A failure in the first pass consumes no name and has nothing to
unwind. A range that starts inside an object is found by walking that
object's chain from its first segment.

For a LAST vector, every distinct handle is consumed once, all or none at
this acquisition step. A handle that the vector names several times is
counted once in its head. A single frame descriptor wraps the whole vector,
not each entry individually.

“All or none” concerns **handle acquisition**, not delivery. A subsequently
failed send can have consumed every handle while sending no body bytes.

#### Results and the meaning of LAST

With normal completion reporting, one send produces one terminal CQE.
Reusable sends accept `IOSQE_CQE_SKIP_SUCCESS`, but suppressing that CQE
requires an independent completion discipline for application-held resources.
`res` is total bytes queued across all three frame components, or a negative
error if no bytes were queued. It is not a body-only count. There is no later
opaque buffer-reuse notification.

`IORING_CQE_F_OPAQUE_CONSUMED` (bit 6) reports ownership independently of
`res`. It is set exactly when LAST took the handle, or every distinct handle
in a vector. It can accompany success, a positive short result, or a
negative error. It never means that the peer received the data. LAST with
skip-success-CQE is rejected because the ownership outcome must be visible.

| Outcome | Handle ownership | Application consequence |
|---|---|---|
| Preparation, framing import, or range validation fails before acquisition | Not consumed by this request | The caller still owns its valid handles, subject to other concurrent operations. |
| Reusable send completes/fails | Handle remains visible unless another operation removes it | Retry policy belongs to the application; positive `res` includes already queued framing bytes. |
| LAST acquired; later socket, security, cancellation, or queue failure | `CONSUMED` set, even with zero bytes sent | Do not issue `FREE` or retry using the old handle. Its old name is gone. |
| LAST vector acquisition fails on one entry | No handle consumed by the vector | Other entries are not partially transferred. |

Malformed send/frame/vector fields yield `-EINVAL`; descriptor/data faults
yield `-EFAULT`, and nonzero unknown structure extensions give `-E2BIG`.
Allocation of framing storage can fail with `-ENOMEM`, handle
lookup with `-ESTALE`, and range validation with `-ERANGE`. An unsupported
destination gives `-EOPNOTSUPP`. Once admitted, ordinary socket and security
errors can also terminate the request; for example, `-EPIPE` does not undo
LAST consumption.

A normal request retries socket-space shortages through io_uring while
preserving its frame cursor and queue position. `MSG_DONTWAIT` instead makes
a short socket-space result terminal. It does not bypass the ordering queue
or prevent a follower from waiting behind another admitted frame. A later
error after progress becomes a positive short byte result; io_uring still
marks the request failed for link handling. Restart errors are translated
to `-EINTR` when there is no progress.

If a protocol frame ends short, blindly sending a new full frame afterward
would corrupt the application byte stream. The queue therefore needs the
failure rule described next. Even after that rule cancels current followers,
it does not repair bytes already sent; connection-level recovery belongs to
the application.

### 2.7 Concurrency, queues, and cancellation

#### Serialization domains

| Lock/domain | Protects | Why it is separate |
|---|---|---|
| Ring `uring_lock` | Request setup/issue integration, ring-local cancellation enrollment and task work | Each ring progresses independently; sharing a store does not make one ring's issuer run another ring's completions. |
| A CPU's magazine pairs | The free heads, segments and buffers that the store keeps on that CPU: one pair for tasks and one for softirqs (§2.9) | Only that CPU uses a pair, and only in the pair's context. Taking and giving back needs no lock, and masks neither interrupts nor bottom halves. |
| Store `tables` lock | Handle and token tables: publication, lookup and removal of names | Serializes names and ownership transitions between the rings that share a store. It is never held during a payload copy. |
| Stream mutex | The captured chain, decisions, read/query waiters, collector state | Decisions on a stream must agree about which absolute bytes remain available. |
| Depot locks | The store's stock of full and empty magazines, one lock per pool | Taken only when a pair exchanges a whole magazine, or takes from the depot's last partial magazine (§2.9). |
| Store `wait_lock` | Remote wakeup and cancellation phase arbitration | Prevents both a waker and a canceller from independently completing the same request. |
| Store `tx_lock` | TX tree, per-socket request lists including unsettled admissions, failed state, idle-queue list | Cross-ring send ordering requires a shared domain independent of a particular ring. |
| Socket lock | TCP receive/send state | Allows ordinary TCP processing and the object operation to agree about queue progress. |

`tables` and the stream mutex do not nest. `tx_lock` is never held with
`tables`; a queue claim keeps the queue alive while admission acquires the
table separately. Socket ownership can precede `tables` during attachment
and plain-TCP send admission, so no path may take a socket lock while
holding `tables`. Stream processing can take the socket lock. A depot lock
is a leaf: nothing else is taken while holding it. So is the lock of the
cooling list of buffers that the store owns (§2.9), which only tasks take.

#### Per-destination frame queue

There is one queue for each **store/socket pair**, shared by all rings that
import that store. Only the request at its front sends. A backpressured
front request retains its position until its whole frame is queued or it
terminates. A follower is admitted, and so counted in its heads, before
parking; LAST can therefore consume a handle before that request sends its
first byte.

The send state machine is:

```text
prepared
   -> validate/copy framing
   -> claim queue and admit handles
   -> waiting behind the front --------------------+
   -> at the front: prefix -> body/vector -> suffix |
                  |                                |
                  +-- socket wait/retry ------------+ (same cursor/place)
                  |
                  +-- complete frame -> promote next
                  +-- terminate before any byte -> promote next
                  +-- terminate after a partial frame -> fail current queue
                                                       cancel followers
```

Failure is published before testing whether the linked request queue is
empty. A request whose acquisition succeeded but whose queue failed before
settlement observes that failure, uncounts itself from its heads, and
completes canceled; an acquired LAST still reports CONSUMED. An acquisition
that itself failed retains its acquisition error (for example `-ESTALE`),
even if the queue also failed, and did not consume a name. A new join that
finds an already failed queue is rejected before acquisition. Queue items
include unsettled admissions, so failure is not cleared while such items
remain. Applications must inspect progress and CONSUMED independently.

Queued followers are canceled in bounded batches rather than holding the
store's spinlock while walking an arbitrary number of requests. They leave
the queue during their normal cleanup. Once no queued or admitting request
remains, the queue can become idle and clear its failed state. Failure is
not a permanent socket poison. The store retains a bounded cache of idle
queues for reuse.

Ordering begins when requests establish their position in this queue, not
when application code writes an SQE. Separate rings need application-level
ordering if the order of their submissions matters. Ordinary `send()`,
another store's sends to the same socket, and other writers do not
participate in this queue; mixing them cannot be claimed to preserve these
frame boundaries. A frame is a byte-order unit, not an atomic TCP delivery.

#### Wait phases and cancellation

The request phases distinguish `IDLE`, `RANGE_WAIT`, `SEND_WAIT`, and
`QUEUED` task work. The phase records who is allowed to make the next
transition; it is not a second userspace API.

Range waiters join the stream's lists/tree and the originating ring's opaque
cancellation list. A remote stream completion or TX promotion schedules
task work back to that ring. Cancellation marks the request under the
wait-lock arbitration, removes a waiting range's decision, and restores a
private receive prefix when appropriate. Once work is already queued, the
same queued completion observes cancellation instead of a second completion
being scheduled.

No request waits for memory. One that needs a head or a segment and finds
none, in its CPU's pair or in the depot, completes with `-ENOMEM` (§2.8).

Collector socket polling and the front request's socket wait use io_uring's
ordinary polling/cancellation machinery; not every outstanding opaque
request is parked on the custom wait list. For a collector, that machinery
also handles receive-owner private wakes on the socket waitqueue. Stream
closure marks logical readiness and lets the same poll owner issue and
complete the request; it does not independently post a second completion.

Cancellation is not rollback of networking. A send that already queued a
prefix reports its positive progress, and LAST's consumed state survives.
Likewise, a DISCARD can have irrevocably consumed part of its range. Programs
must examine both the original operation's CQE and any cancellation request's
CQE.

### 2.8 Limits, memory, and security

#### The rule

**As little work as possible at runtime.** For an object, nothing is
allocated, nothing is freed and no byte is accounted while data flows.
Everything an object needs is taken from the store's two arrays, which exist
before the first byte arrives, and is given back by index. The few
allocations that remain beside an object's path are listed in §9.

#### The limit is the arrays

- A segment pins at most one receive buffer, so a store holds at most as
  many buffers as it has segments. Its configured segments, with one 4 KiB
  buffer per page, come to `hard_limit`. The extra segments of §2.9 can take
  it past `hard_limit` by at most the stock that its CPUs' pairs keep; the
  data limit stays `hard_limit`. Where a driver's receive pages are larger,
  the bound scales with them.
- Taking a segment is the accounting. Nothing else is charged or counted.
- A page that holds the end of one object and the start of the next uses two
  segments, each with its own reference, and so counts twice against the
  limit. The page's own reference count releases it after both objects go.
- A slice can retain a whole receive buffer: the limit bounds buffers held,
  not payload bytes (§2.10).

The limit does not bound everything. After the store lets go of a page, TCP
may still hold it under its own socket accounting until the peer
acknowledges. The limit is not a bound on rings, requests, or all sockets
combined.

#### What is charged, and when

Store creation reserves `hard_limit` through io_uring's memory-accounting
helpers. A ring created without the initial-namespace `CAP_IPC_LOCK`
exemption is constrained by `RLIMIT_MEMLOCK`; exhaustion returns `-ENOMEM`.
This reservation is not allocation of that many physical pages at setup.

The memory cgroup is charged once, at registration, for the store's whole
limit and for its arrays, and uncharged at teardown. No cgroup call is made
while data flows. The charge follows the store registrant's memory cgroup;
the ring's original user and mm still supply locked-memory accounting.
Pinning the ring's mm structure does not ensure that it retains a live task
owner, so that mm is not used to choose the store's memory cgroup.

#### Out of memory, and progress

Nothing waits for memory. A request that needs a head or a segment and finds
none, neither in its CPU's pair nor in the depot (§2.9), fails at once with
`-ENOMEM`:

- **A capture pass** stops. It keeps what it already took, and the bytes it
  did not take stay in the socket, so TCP's flow control slows the sender.
  The collector posts one nonterminal `-ENOMEM` event for the stalled offset
  (§2.3).
- **A `RECV_OBJECT`** that cannot complete for lack of segments fails, and
  its private prefix returns to the undecided stream. It publishes no short
  object.
- **`CREATE`** fails and publishes nothing.

No byte is lost in any of these. The application frees retained objects or
discards unwanted input, and tries again: its next request on the stream
runs a collection pass. A `FREE` wakes nobody, and the kernel keeps no queue
of requests waiting for room.

An already declared `DISCARD` at the capture cursor can progress without
taking a segment, including when none is free. FIN-only processing, socket
errors, and urgent-data detection are still observed while capture is
stopped. Urgent data arriving after attachment terminates collection with
`-EOPNOTSUPP` rather than creating ambiguous byte offsets.

The application needs its own bounded in-flight window and its own eviction
policy. One that waits only for an object's completion while ignoring the
collector's out-of-memory event can deadlock itself: it must release memory
to let that object arrive.

#### Security

The ordinary named-object API requires no `CAP_NET_ADMIN` and no NIC
configuration. Its resource authority is the ring/store registration and
socket access.

Exclusive receive ownership protects byte offsets; authorization is a
separate check. COLLECT calls `security_socket_recvmsg()` once at
attachment, with length zero and `MSG_DONTWAIT`, before taking the socket
lock. A denial prevents attachment. This authorizes the collector lifetime;
it is **not** per-pass reauthorization. Request/personality credentials at
attachment therefore matter, and no new per-range permission check is
promised for the lifetime of an existing collector. Send-hook coverage is
separate (§4.2), as is authority over already stored data.

The named API does not map receive pages into userspace. `INSPECT` and
`READ_OBJECT` copy only requested valid bytes. Page references are retained
only where capture can preserve immutable payload; unsafe data is copied.
Store export intentionally shares access rather than creating an isolated
sub-namespace.

### 2.9 The magazine allocator

Everything that is recycled is recycled through a magazine allocator. Its
operations are local to a CPU, and the shared lock is touched only when a
whole magazine is exchanged or the depot is nearly empty.

#### Magazines, pairs, and the depot

- **A magazine** is a small fixed array of free entries and a count.
- **A pair** is two of them, the loaded one and the previous one. A take pops
  from the loaded magazine and a give-back pushes onto it, last freed first
  used. No lock and no atomic operation is involved.
- **The depot** keeps the stock of full magazines and of empty ones under one
  lock.
  - A take that finds the loaded magazine empty swaps in the previous one if
    it is full. Otherwise both are empty: it gives one to the depot and takes
    a full one.
  - A give-back that finds the loaded magazine full swaps in the previous one
    if it is empty. Otherwise both are full: it gives one to the depot and
    takes an empty one.
  - Either exchange leaves the pair with one full magazine and one empty one.
    The lock is therefore taken at most once per magazine of operations, and
    a pair that takes and gives back at the same rate stays within its two
    magazines and does not take it at all.
  - The depot's last magazine can be partly full. It is never given to a
    pair: a take uses it one entry at a time, under the lock.
- **Nothing is allocated at runtime.** Registration makes every pair, with
  two empty magazines, and packs every entry into magazines in the depot.
- **Out of memory,** `-ENOMEM` for a request (§2.8), is a take that neither
  its pair nor the depot can serve: the depot is depleted. Nothing takes free
  entries back from another pair before teardown.

#### A task pair and a softirq pair on every CPU

The store's own pools, of heads, of segments and of the buffers it owns, have
two pairs on every possible CPU: one for tasks and one for softirqs. An entry
is taken from, and given back to, the pair of the CPU and context that runs
the operation, whichever ring, CPU or context took it before.

| Context | Pair | What keeps the pair to itself |
|---|---|---|
| A task, including a work item and a task section with bottom halves disabled, such as threaded NAPI, busy polling or transmit | The task pair | Preemption is off while the pair is used. Neither interrupts nor bottom halves are masked. |
| A softirq being served, also in `ksoftirqd` | The softirq pair | Nothing more: a CPU's softirqs neither nest nor migrate. |
| A hardirq or an NMI | Neither | A take fails. A give-back is deferred, as below. |

A softirq that interrupts a task while the task uses its pair uses the other
pair, so the two never meet. That is why there are two: a take or a
give-back that its pair can serve takes no lock and masks neither interrupts
nor bottom halves. Only the depot's lock masks interrupts, and it is taken
once per whole magazine, or once per entry of the depot's last partial
magazine.

- **A give-back in hardirq or NMI context** is not expected, and warns once.
  It touches no pair and allocates nothing: it marks the entry in a bitmap
  made at registration, and deferred work gives the entry to the softirq pair
  of the CPU. Teardown waits for that work before it releases the pairs, so no
  give-back is lost.
- **No pair is held across** a sleep, a socket call or a migration.
- **No ring owns a pair.** A ring that imports a store takes from the pairs
  of its CPU and from the depot, as the ring that created the store does.
- **A CPU that goes offline** keeps its stock until the store is torn down.

#### Provisioned for the stock in pairs

Free entries in a pair are not seen by other CPUs and contexts, and nothing
takes them back before teardown. So that this stock never keeps a pool's
configured count from being taken, each of the store's pools has, beyond that
count, as many extra entries as all its pairs can hold: two magazines in each
of two pairs, on every possible CPU.

- **A take therefore fails only when at least the configured count is
  taken,** or, for buffers that the store owns, still held outside (below).
  The depot runs dry through use, never through what the pairs keep.
- **The extra entries are made and charged at registration** with the rest
  (§2.8). Extra buffers that the store owns are also reserved against locked
  memory.
- **A store whose pairs are empty can hold more** than its configured counts,
  by at most those extra entries.

#### Buffers that the store owns and that are held outside

A buffer that the store owns can still be held outside the store when the
store gives it back, for example by a packet that the peer has not yet
acknowledged. It is not reused while that holder has it.

- **It goes on a pending list,** to which any context adds without a lock.
- **Only tasks take these buffers.** A take that neither its pair nor the
  depot can serve moves the pending list onto a cooling list, under a lock of
  its own that masks nothing and is not the depot's. It takes a buffer from
  there only once the buffer's outside holders have let go.

#### Its users

It is one stand-alone utility. Each pool has its own magazine size and one of
two local units:

| Entries | Local unit | Why |
|---|---|---|
| Heads | A CPU and context | Rings that share a store take and give back the same entries, from whatever CPU their requests run on, and the collector of §3.3 gives them back too. Pairs that belong to no ring serve all of them, without a lock and without masking. |
| Segments | A CPU and context | The same. |
| Buffers that the store owns | A CPU and context | The same. Capture's copies and `CREATE` take them (§9). |
| Buffers of a MAIO area | The CPU | They belong to the page pool, which keeps one pair on each CPU and uses it with bottom halves off, like the networking stack's other per-CPU caches. Buffers come back from several contexts: the NIC's refill, the collector of §3.3, and the page pool. |

An entry is a machine word, so an index and a page pointer both fit.

### 2.10 Deferred: slack in held pages, and compaction

A held piece of payload keeps its whole receive buffer. With a 1500-byte MTU
and 4 KiB pages, a NIC that delivers one frame per buffer leaves most of
each held page unused. This is internal fragmentation, and the design does
nothing about it yet.

- **It costs memory in what is held,** not CPU per byte: a store's capacity,
  and the size of a MAIO area. A relay holds a page only until the
  acknowledgement, so there it multiplies the memory in flight and nothing
  else.
- **How large it is depends on the driver.** A NIC that coalesces packets
  into page-size buffers leaves little slack. One frame per 4 KiB buffer
  leaves about 2.8 times the payload in pages.

Three ways to reduce it are known, and none is chosen:

1. **Buffers smaller than a page, as a property of the pool:** two 2 KiB
   buffers per 4 KiB page, each with its own segment. The stack counts
   references per page, so a page goes back only when both halves are free.
   That suits a relay, and suits held objects less.
2. **Compaction:** a dense copy for objects that stay. It copies the object
   into buffers the store owns, builds a new chain, swaps it into the head
   when no send is queuing, and releases the old chain as a `FREE` would. It
   is the only way to reach the payload's own size, at the price of one
   copy. It cannot apply to mapped objects, whose offsets the application
   holds.
3. **Letting the NIC fill the page,** by coalescing in the host or in
   hardware.

Control values 9 and 10 and object flag bits 0 and 1 are reserved for
compaction (§2.4).

## 3. MAIO receive and mapped objects

### 3.1 Why mapping is a separate mode

Opaque objects suit applications that do not need to touch most payload.
Some applications do need direct reads or edits, while still wanting
kernel-managed object retention, fan-out, and send lifetime. The
mapped-object mode binds a store to the kernel-allocated area of a
**MAIO io_uring zero-copy-receive instance**.

This is not an `mmap()` of one opaque handle. An authorized area holder maps
a whole receive area once. Registration/import require `CAP_NET_ADMIN`,
but access to an already-registered ring FD can delegate mapping authority
without another capability check at mmap (§3.5). Object extents identify
byte ranges within that area. The handle still controls logical lifetime.

MAIO supplies readable kernel pages to supported receive page pools, including
virtio-net. It avoids relying on the hardware zcrx path's
header/data split and flow steering. This broader compatibility comes with a
different trust boundary: an area can contain traffic from the device's
receive queues, rather than pages isolated to one ordinary socket owner.
Registration requires `CAP_NET_ADMIN`.

There are two consumers of this machinery:

```text
raw mapped receive:
    device -> MAIO pages -> RECV_ZC CQEs -> application -> refill entries

mapped objects:
    device -> MAIO pages -> opaque collector -> complete object handle
                                             |             |
                                        OBJECT_EXTENTS   SEND / FREE
                                             |             |
                                      application view  kernel lifetime
```

The second path uses the instance as a provider of pages, not a second
`RECV_ZC` reader on the collected socket. It combines direct addressability
with object ownership. The first exposes per-receive references that the
application itself returns.

### 3.2 Setup and API

#### Registering and mapping an instance

MAIO registration uses `IORING_REGISTER_ZCRX_IFQ` with
`ZCRX_REG_MAIO` (value 4), the device's `if_idx`, and `if_rxq = 0`: one
instance covers all its receive queues. The area uses
`IORING_ZCRX_AREA_KERNEL` (value 2), a page-multiple `len`, and initially
zero other fields. The kernel allocates the area and returns `mmap_offset`.
The application maps it read-write with `MAP_SHARED` on the ring FD.

This is a device-level operation requiring the MAIO/provider/driver
implementation as well as the registration capability. It is not enabled
by adding a flag to an unmodified virtio-net kernel. The area has its own
memory-accounting reservation; binding an opaque store does not replace its
ordinary hard-limit reservation.

For raw `RECV_ZC`, a CQE describes `res` bytes and an encoded area offset.
Each such completion carries a user reference to return with a refill-ring
entry. The payload address is:

```text
area_base + (encoded_offset & ((1ULL << IORING_ZCRX_AREA_SHIFT) - 1))
```

The application must also identify the correct area from the encoded area
ID. The interface uses the ordinary zcrx CQE/refill format rather
than opaque-object handles. An exhausted area can terminate a raw receive
request with `-ENOMEM`; the consumer returns references and rearms according
to that API.

`zcrx_stats` counts copies and copied bytes, pages that waited for an outside
holder, fallback pages, and exhaustion episodes. With
`ZCRX_EVENT_DESC_FLAG_STATS`, the application chooses `stats_offset` inside
its refill-ring region; registration validates its placement, bounds, and
alignment. The query supplies `stats_size` and `stats_off_alignment`, not
the application's chosen offset. Exhaustion, fallback, and copying are
different events. The statistics reside in user-accessible memory, and
they are not exact under concurrent copying through a shared instance.

#### Binding an opaque store

Store configuration has the flag `IORING_OPAQUE_CFG_MAIO` (bit 0) and a
`zcrx_id` field. That ID selects a MAIO instance registered with the ring.
The errors are `-ENXIO` for a missing matching MAIO instance,
`-EOPNOTSUPP` when the kernel lacks zero-copy receive support, and `-EINVAL`
for an unknown flag or an ID supplied without the flag. Binding itself adds
no capability check; privileged registration established the area authority.

A bound store retains **eligible** area pages by reference. Area
membership alone is insufficient: the collector copies shared or
cloned area-backed input into another area page. Readable input from other
memory is also copied into area pages; these copies count toward the
store's `copied_bytes`. Thus a captured object's `OBJECT_F_MAPPED` means
**every byte has an area location**, not that every byte arrived without a
copy. This includes fallback for pre-install receive buffers and input from
another NIC.

`CREATE` is an important exception: in a bound store it still uses
store-owned buffers outside the area. That object is not
MAPPED. Binding is not a promise that every kind of object construction uses
the area.

A mapped object is never moved: its area offsets must remain useful while
the object lives. Moving it would need a new contract for keeping the
application's view in step.

#### Getting object extents

`IORING_OPAQUE_OBJECT_EXTENTS` is control **13**, and
`IORING_OPAQUE_OBJECT_F_MAPPED` is object flag bit 3.

`OBJECT_EXTENTS` uses `fd = -1`, store ID, handle in `addr`, `off = 0`, output
pointer in `addr3`, and output size **in bytes** in `len`:

```c
struct io_uring_opaque_extent {
        __u64 area_off;
        __u64 len;
};
```

- Success returns the number of **bytes written**, a multiple of 16, not the
  number of extents. Extents appear in object order, and their lengths sum
  to the object's length. A captured extent in the area is at most one
  page. An UNMAPPED `CREATE` extent can be larger (§9).
- A too-small buffer gives `-EOVERFLOW`, writes no extent array, and returns
  the required byte size in extended word 0. `len = 0, addr3 = 0` is a
  size query using that rule.
- A nonzero size without a buffer or a nonzero `off` gives `-EINVAL`;
  a stale handle gives `-ESTALE`; an unbound store gives `-EOPNOTSUPP`.
- `area_off` uses the zcrx offset format. An extent outside the area has
  `IORING_OPAQUE_EXTENT_UNMAPPED`, equal to `~0ULL`. The CREATE exception
  therefore produces UNMAPPED entries even in a bound store.

The extent list is a view, not a new independent reference on the value.
Application access must remain within the object's live ownership and its
mapping. A mapped pointer does not remain valid for that value after FREE
or consuming LAST merely because the virtual mapping itself still exists.
The application library exposes this through `dp_value_extents()`
and a mapped-value event flag; those wrappers are separate from the kernel's
byte-count convention.

### 3.3 Page ownership and lazy collection

A mapped object uses the same heads and segments as any other (§2.5). It
differs in one thing: where a buffer goes when its last holder lets go. A
buffer of the area must return to the area, to be given to the NIC again.

#### Who holds a page of the area

The area itself holds one reference on each of its pages, and the mapping
adds another. Page pools have their own reference accounting: a received
packet holds a pool reference, and so does a segment of a bound store.
Other subsystems can take ordinary page references. TCP transmit, a pipe
holding spliced data, or an unbound store are examples of such **outside
holders**.

Reusing a page for new receive DMA while an outside holder still needs its
bytes would be corruption. So a page's count never reaches zero, and "free"
has to be tested: a page is **quiet** when its count is back to the area's
own reference and the mapping's. Only a quiet page is given to the NIC
again.

#### Buffers are magazine-managed

Free buffers are handed out and taken back through the magazine allocator
of §2.9, with the CPU as the local unit. The NIC's refill takes from its
CPU's magazine, and a returned quiet buffer goes into the magazine of the
CPU that returned it. The area's lock is taken only when a magazine is
exchanged with the depot.

#### An object that was never sent

Its pages normally have no outside holder. `FREE` drops each segment's pool
reference, and a page that is quiet goes to the magazines at once.

#### An object that was sent: lazy collection

Only an object that was sent can have pages in flight when it is freed: the
packets that carry them hold ordinary page references until the peer
acknowledges, and nothing tells the area when TCP lets go. There is no
callback for it and no record per packet. The buffers are found again by a
lazy garbage collection.

```text
FREE of a sent object
   handle dies at once
   head + chain  ----------->  GC zone (oldest first)
                                   |
                         collector tests each page
                                   |
              +--------------------+--------------------+
              |                                         |
        every page quiet                         a page still held
              |                                         |
   buffers -> magazines                         stays in the zone;
   segments and head -> the store               the scan goes on past it
```

- **`FREE` touches no page.** The handle dies at once. The object keeps its
  pool references, and its head and segments move to the pool's GC zone, at
  the tail.
- **The collector scans from the oldest.** It makes the quiet test on each
  page of an object. When every page is quiet it drops the pool references,
  so the buffers go straight to the magazines, and then it gives the
  segments and the head back to the store.
- **It scans past an object that is still held.** One stalled connection
  does not keep younger objects waiting.
- **The collector is a property of the memory pool.** It runs after 1,000
  frees or 100 ms, whichever comes first, and never when the zone is empty.
- The head and segments of an object in the zone stay taken. The store's
  arrays are sized for objects in flight as well as for objects held.

This is the one case in which metadata outlives `FREE`: the chain is the
list of pages to test. A send marked as the last frees its object when it
has queued its bytes, so a forwarded object enters the zone then.

The test does not care who holds a page. A tap's copy or a pipe delays an
object in the zone exactly as an unacknowledged packet does.

A page can also come back to the area while an outside holder still has it
and no object in the zone accounts for it, for example a page of an object
that was never sent but that a pipe still holds. Such a page is not reused
either: it waits, and the same collector tests it.

#### What a raw consumer must do

For **raw `RECV_ZC` → `SEND_ZC` forwarding**, the application has an explicit
reuse obligation: retain each received reference until every send naming
those bytes has delivered its buffer-reuse notification, then return the
corresponding refill entries. Send acceptance alone is insufficient.
Permanently registering the entire receive area as a fixed send buffer
would keep an outside reference on every page, so no page would ever be
quiet; a raw relay pins per send.

For **mapped object forwarding**, the kernel covers those lifetimes.
`SEND_LAST` can remove a handle at admission and free the object after
queueing without returning a still-referenced page to the device. This is a
lifetime advantage, not a guarantee of immutable contents in a writable
mapping.

#### Sizing

The area must cover pages posted to device queues, pool caches, captured
objects, pending sends, and pages of objects waiting in the GC zone. A store
with free segments can still meet an exhausted area. Conversely, a large
area does not override the store's own limit.

### 3.4 Trust, writable data, and hardening

Named objects do not grant payload mappings. Mapping an area changes the
trust model of **all traffic using that provider's receive queues**, not
only stores explicitly bound to MAIO. An unbound store can retain an area
page by reference, and then acquires a sticky shared-fragment
classification. The area mapper can then read or change
that object's bytes, other flows' bytes on the page, and in-flight sends.
Not binding the store does **not** restore content isolation or immutability
from that mapper. Kernel-owned **lifetime** and userspace-writable
**contents** are separate facts:

- A reference can prevent reuse/free without preventing the area owner from
  writing the bytes.
- An object send's CQE reports queueing, not the disappearance of all TCP
  references. It is not permission to mutate bytes still used by an earlier
  send. The mapped interface does not promise a send-time content snapshot
  or coherent arbitrary concurrent edits.
- The mapping is broader than one logical object's extent list. Its safety
  depends on the privileged/device trust model, not on per-handle secrecy.
  Passing an instance's mapping authority to another process passes that
  trust as well.

That model requires five things of the implementation:

1. **The quiet test on every return path.** A page is given to the NIC again
   only after the test of §3.3, whichever path returned it, the refill fast
   path included. An application that follows the raw-send notification rule
   cannot by itself protect another flow that shares the page.
2. **No unprivileged mapping of area pages.** `TCP_ZEROCOPY_RECEIVE` could
   otherwise map an area page from an ordinary socket and keep seeing later
   traffic after reuse. Area pages are marked so that this path refuses
   them.
3. **Private driver metadata.** Writable receive-area bytes cannot be trusted
   as stable virtio header fields across repeated reads. The driver takes a
   private header copy and bounds the mergeable-buffer count.
4. **Provider-backed payload stays where it is.** Provider pages are kept out
   of payload condensation into an skb head, and out of copying through
   `skb_try_coalesce()`.
5. **Transmit mutability marking.** A send of a bound store's pages is marked
   `SKBFL_SHARED_FRAG`, and an unbound store that has retained an area page
   acquires the same classification. An skb tail is reused only when the
   classification matches. This keeps networking consumers from treating
   externally writable data as privately immutable; it does not prevent the
   mapper from writing those bytes or supply content isolation.

### 3.5 Provider, driver, and instance internals

#### Allocation and address translation

The area is allocated by the kernel, not imported from user UMEM. Its page
count is charged against io_uring locked-memory accounting before
allocation, and it uses accounted, zeroed pages. Allocation tries chunks up to
2 MiB, falls back to smaller orders, and splits successful high-order chunks
into independently referenced order-0 pages. This is an allocation strategy,
not a hugepage-mapping guarantee. Unsupported MMU/cache-aliasing configurations
are rejected rather than assumed safe.

An immutable chunk table groups runs of consecutive PFNs occupying
consecutive slots. A binary search translates an area page to its slot;
the slot determines the area-encoded byte offset. This avoids assuming that
the whole area is physically contiguous. Per-slot bookkeeping tracks free,
owned, waiting for an outside holder, and, during closure, gone. A held
object or raw reference is a reference condition, not a separate state.

#### Installation, driver requirements, and private metadata

Device-backed registration installs `io_uring_pp_maio_ops` through the
receive-queue memory-provider machinery on the device's receive queues.
`ZCRX_REG_MAIO | ZCRX_REG_NODEV` is also permitted: no device provider
is installed, receive data is copied into the area, and returned refill
entries can require an explicit flush. The following driver requirements
refer to the device-backed path. Page pools need
order zero; DMA-using pools require `DMA_FROM_DEVICE`. The first such pool
maps the area's scatter-gather table for its DMA device. Later pools must
use that same device. Mapping is not performed unconditionally for every
device at registration. Pool references keep the instance alive until the
pool is gone, including old pools whose posted buffers are still outstanding.

**A page pool alone is not sufficient driver support.** The queue-management
API must allow installing/replacing the provider, and any header the kernel
parses must be private from the writable mapping. Readable-provider support
uses `PP_FLAG_PRIVATE_HEADERS`, or an appropriate hardware split/unreadable
netmem capability. It cannot be advertised as an unchanged arbitrary driver.

For virtio-net, provider receive paths copy protocol headers into a private
skb head. The head-length helper caps its initial copy at
`GOOD_COPY_LEN` (128 bytes); longer headers can be pulled into private linear
storage by the stack. The driver also reads the virtio header from a private
copy, including the mergeable-buffer count and checksum/GSO metadata. A
software private-header copy is not hardware header/data split and is not a
claim that the CPU touches no received bytes.

The no-DMA-API virtio path can replace pools without resetting the
virtqueue. Buffers posted from an older pool remain on that queue and must
return to their originating pool. Their traffic can take an installation
copy transient; it is not evidence of sustained copying of newly posted area
pages. This special path must not be generalized to every DMA device. Channel-count changes and ring-size
changes also take different control paths; there is no universal claim that
every `ethtool` reconfiguration is refused or safe.

#### Fast reference path, fallback, and exhaustion

Raw `RECV_ZC` passes bytes by reference only when the receive path can prove
they are in an owned slot of this instance. The slot lookup requires the
appropriate page-pool recycling reference (`skb->pp_recycle`), checks pool
identity and area membership, and requires the selected bytes to fit one
slot. Raw receive does **not** blanket-copy cloned/shared skbs: cloning can
preserve `pp_recycle`, and qualifying bytes can still pass this slot test.
Readable non-area/unmarked input takes copy handling. Unreadable `net_iov`
memory from another provider cannot be copied and is rejected with
`-EFAULT`; it is not a generic fallback-copy case. The opaque collector has
its own shared/cloned-fragment copy checks, separate from raw RECV_ZC.
Readable ordinary fallback pages are **not** mapped area slots.

The provider tries returned refill entries, then its CPU's magazine of free
buffers (§3.3), then ordinary allocator fallback pages. A
fallback allocation can itself fail; "keep the host receiving" describes
the intention, not an unconditional progress guarantee. Raw MAIO receive
must eventually obtain an area slot to expose copied data. If no slot is
available, the receive request can end with `-ENOMEM`; return references and
rearm under the raw API. Bound-object capture similarly needs free buffers
in the area as well as free segments in the store. No area size eliminates the need to bound held
objects and outstanding network users.

Exhaustion events count episodes, not every unsuccessful allocation.
Fallback-page counts, copied-byte counts, and waiting pages measure distinct
events. Returning a user reference is not a send completion, and an object
send completion is not a slot-reuse notification.

#### Instance sharing and teardown

Registration and instance import both pass the `CAP_NET_ADMIN` check at the
entry to `io_register_zcrx()`. An imported ring gets its own zcrx ID and
mapping offset. That does not create another independent device provider.
`io_uring_mmap()` does not repeat that capability check when mapping an
existing registration. A recipient of a suitable registered ring FD can
therefore receive mapping authority through FD delegation, subject to the
ordinary FD/security controls. "Privileged area" describes the registration
trust model, not a CAP_NET_ADMIN test on every mmap call.
Opaque-store FD import is a separate authority path; sharing a bound store
must not be described as a newly demonstrated tenant-isolation boundary.

There are separate transitions, not one last-user event:

1. Losing the last **ring/exported-file user** removes device providers and
   scrubs raw receive references. A bound store can still exist at this point.
2. Losing the last **area user**, including bound stores, starts area closure
   and releases its user-owned accounting reservation. A store can keep the
   area and its charge alive after the provider has already left the NIC;
   later bound capture may need copying rather than direct NIC placement.
3. Pool, page, mapping, and instance references can outlast those transitions.
   Without an outstanding DMA mapping, closure releases free and waiting
   pages, marks them gone, and releases later returns instead of recycling. A
   DMA-mapped area remains until final unmapping makes release safe.

A bound-store reference keeps the area alive, not the provider installed.
These ownership classes must remain distinct when discussing teardown,
continued receive placement, or physical reclamation.

These details explain why raw mapped receive and mapped **objects** are two
different interfaces over one provider. Raw users manage CQE/refill and send
notification discipline. Bound objects keep handles and kernel-managed
references, while granting direct byte access to the authorized mapper. Neither grants immutable contents in a writable area,
and unbound stores sharing those provider queues have the same external
mutability caveat.

## 4. Networking and net/core

### 4.1 Exclusive receive ownership is necessary for offsets

The required networking change adds `sk_rx_owner`, naming the owning
`tcp_read_sock()` actor, its data, and a receive-owner data-ready callback.
It is published/cleared under the
socket and callback locks. Without this claim, a concurrent `recv()` or
`splice()` could advance TCP's receive position behind the collector's back;
an application would then name the wrong bytes with an otherwise valid
absolute offset.

While the claim exists:

- `tcp_read_sock()` and `tcp_read_sock_noack()` accept only the matching
  actor and data; competing callers get `-EBUSY`.
- `tcp_recvmsg_locked()`, `tcp_read_skb()`, and `TCP_ZEROCOPY_RECEIVE` reject
  competing reads. A reader that was already asleep is woken; if it had
  copied bytes before the claim appeared it can return that partial result,
  otherwise `-EBUSY`.
- Disconnect/reset of the sequence, `connect(AF_UNSPEC)`, TCP repair,
  installing a ULP, and psock creation are refused while owned.
- Cloned child sockets start without an inherited owner.

This is receive-sequence ownership, not exclusive ownership of all socket
activity. TCP continues ACK, retransmission, congestion-control, and send
processing. With `CONFIG_SOCK_RX_OWNER` disabled, the pointer and checks
compile away. Named receive requires no driver-specific change beyond a
normal readable TCP receive path.

The owner's arrival callback is invoked independently of ordinary
`SO_RCVLOWAT` wakeups. It uses the private poll key described in §2.3, not a
new userspace readiness bit. Ordinary `poll()`/epoll and output-only io_uring
polling must not receive false readable/output events from a range
decision wake. Conversely, a competing sleeping receive needs to run and
observe `-EBUSY`. Those distinctions are part of collector integration, not
of the independent splice optimization of §4.3.

### 4.2 How an object frame reaches TCP

The send side uses ordinary TCP, preserving its send-buffer backpressure and
route behavior. Generated prefix/suffix bytes use a kernel-vector iterator
and are copied into TCP send storage. The object body is handed over with
`MSG_SPLICE_PAGES`, a window of the chain's segments at a time; suitable
pages become skb fragments by reference.
If the route lacks scatter-gather support, TCP can take its copy path. Other
networking consumers can also impose their own copying requirements.

On a plain connected TCP socket, the implementation uses a direct path to
`tcp_sendmsg_locked()`. A predicate verifies ordinary TCP operations and is
checked again with the socket owned. The issue's security hook is called
**before** taking the socket lock, because a hook may itself query an address
under that lock. Its verdict is applied after acquisition, retaining LAST's
normal ownership semantics even if the hook rejects sending.

The direct path then admits the frame's handles, sends frame components,
hands off the queue, and uncounts the send from its heads in one
socket-owned interval. Giving back an object whose last user that send was,
which walks its whole chain, happens after releasing the socket. This
organization reduces
work done in the window when ACK/TSQ transmit processing can contend for
the unowned socket. It is a lock-placement choice, not a different transport.

When protocol operations are replaced, the send uses `sock_sendmsg()` for
each component. That path performs its usual security checks. A takeover
while TCP sleeps for space is rechecked between components before continuing
the direct optimization. Acceptance of a destination by OBJ_SEND is not a
claim that kTLS or every ULP preserves the named object's zero-copy data path;
receive attachment has the stricter rejection described above.

TCP's splice branch schedules and charges the bytes added to socket send
memory and handles fragment exhaustion by starting another skb. Each packet
holds its own references on the pages it carries, and holds nothing of the
store's metadata (§2.5).

### 4.3 Separate folio/bvec splice series

The independent `netdev-splice-bvec` series optimizes the generic
`skb_splice_from_iter()` helper. Both `sendfile()`/pipe-to-socket splice and
kernel bvec senders can use it. Named objects work without it; applying it
changes the common page-attachment cost rather than the object API.

Without the series, the extraction path receives page pointers one base
page at a time. Adjacent tail pages of the same compound folio have different page
pointers, so treating them independently defeats fragment coalescing.
On builds without `CONFIG_HIGHMEM`, a folio run is described by a
**head or tail anchor page** and a representable byte offset/length. There
is no device-sized cap on a fragment.

```text
same folio, 4-KiB pages:
             [page 0] ... [page 7][page 8] ... [page 15]
ungrouped:    one fragment per page
grouped:     (anchor page in folio, offset, length) fragments
             split at folio/representation boundaries, not every base page

different folios, even physically adjacent:
             [folio A] | [folio B]  -> distinct fragment ownership
```

A fragment must not cross a folio boundary: its destructor drops one
reference to the folio identified by its page. Physical adjacency alone is
not sufficient. New fragments take a page/folio reference; extending a
coalescible existing fragment requires no new reference. This changes
metadata and reference-count work, not the payload byte sequence.

A folio boundary is necessary but not sufficient for a valid fragment.
Socket-to-pipe splice and Thunderbolt transmit paths include consumers that
map one page at a time. On `CONFIG_HIGHMEM` builds, the helper therefore
retains the **actual page**, an **in-page offset**, and a range contained
within that page. This representation applies even when the particular
allocation came from lowmem. It does not promise one fragment per page:
separate appends can leave smaller fragments.

`skbuff_splice.h` normalizes a 64-bit byte position within the live folio
into page-aligned windows of `INT_MAX + 1` bytes. The anchor is the window's
base position, the offset is within it, and the appended length is limited
by the window's remaining space and `INT_MAX`. Thus helper arguments fit
their signed types, and the fragment's offset plus length fits its unsigned
representation. Wide endpoint arithmetic prevents a coalescing test from
wrapping. A tail anchor still owns a reference to the same folio. Tests of
gigantic-folio coordinates exercise that arithmetic without allocating a
gigantic folio.

These are **representation** boundaries, not a certificate that every NIC
can DMA every resulting fragment. bnxt descriptor-width and mlx5
whole-fragment DMA constraints at large configured GSO sizes remain
unvalidated. HIGHMEM retains actual-page, in-page, page-bounded
fragments even when a particular allocation happens to be low memory.

The series has four patches. The first repairs iterator progress on
rejection; the second groups extracted pages; the third walks `ITER_BVEC`
segments directly, avoiding the temporary page-pointer array; the fourth
adds tests:

```text
for each bvec segment intersecting the remaining iterator:
    account for iterator offset and the segment's byte offset
    split at folio and representation boundaries
    append each sendable piece, coalescing only within the size bound
    stop if another fragment cannot fit
advance the bvec iterator by the bytes actually appended
return that positive count, or the error if nothing was appended
```

Offsets can exceed one base page, segments can be empty, and a short append
can resume inside a segment. The amount is clamped to both iterator count
and the caller's maximum size. Even at the fragment limit, extending a
coalescible last fragment can still make progress. Other iterator types
retain the page-extraction path, with bounded folio grouping and subpage
splitting where required. Extraction-batch boundaries can change packing,
so equal bytes do not imply identical fragment counts in the two paths.

`sendpage_ok()` checks the referenced page: the selected anchor in grouped mode
and the actual page on HIGHMEM builds. The helper's unsendable-page
case reports `-EIO` when it has no earlier progress; it is not an arbitrary
slab-memory copying service.
Fragment exhaustion gives `-EMSGSIZE` if nothing fits, or a positive short
count when some bytes fit. TCP can continue the latter on another skb.
Both unsendable-page rejection and fragment exhaustion restore the
unappended extracted remainder. The direct BVEC path advances only by
appended bytes. Zero-length calls consume no input, and BVEC input-count
bounding happens in an unsigned domain before signed assignment. These
progress rules prevent a failed append from silently dropping source bytes.

Without checksum offload, the checksum still walks base pages with local
mappings, preserving byte position and odd-byte alignment across pieces.
With offload, the optimized metadata work follows folio runs rather than
requiring a separate append for every base page. This does not make a whole
network send independent of payload length.

### 4.4 Packet taps

An opaque send does not attach a notification-backed ubuf to a fresh skb.
Opaque traffic by itself therefore avoids the `SEND_ZC` orphan/copy
mechanism that a packet tap triggers. This is not a per-byte immunity to that copy path. If an earlier
SEND_ZC or MSG_ZEROCOPY write leaves a notification-backed, non-EOR TCP tail
skb (for example under MSG_MORE), an opaque splice-page send can append to
it. A tap cloning that **mixed skb** can invoke `skb_copy_ubufs()` and copy
all its fragments, including opaque data. Downgrading managed references
does not remove the skb's notification association.

## 5. FUSE and userspace CephFS integration: untested

The FUSE integration is an extension, not part of this specification. It
would let userspace ceph-fuse keep file data in opaque objects until the
kernel copies it into the destination pages that FUSE already owns for a
READ request. **Its code is not tested**, and its design has open joins.

Its design reconstruction and the documents it was recovered from are in the
[FUSE dossier](research/fuse/README.md). Nothing about FUSE may be claimed
as correct, ready or fast.

## 6. Application examples

The examples below show ownership decisions; `await` represents an event
loop that continues handling collector out-of-memory events, socket completions, and
cancellation. For control operations it stops/raises on a negative CQE;
the pseudocode continues only on success. Its recovery boundary must retain
the documented partial effects: failed DISCARD can already have discarded
bytes and is not rollback. SEND results are inspected explicitly for byte
progress and CONSUMED. The event loop must not block all other work while
waiting for one value.

### 6.1 Length-prefixed relay

For an illustrative protocol with a four-byte length header:

```text
token = await collector attachment
off = 0
repeat:
    have = 0
    while have < 4:
        n = await INSPECT(token, off + have, 4 - have, header + have)
        if n == 0:
            await STREAM_CLOSE(token)
            if have == 0:
                return clean_EOF
            raise truncated_header
        have += n
    body_len = validate_protocol_length(header)
    await DISCARD(token, off, 4)
    handle = await RECV_OBJECT(token, off + 4, body_len)
    result = await OBJ_SEND(destination, handle, 0, body_len,
                            LAST, frame = generated_header_and_trailer)
    if result.CONSUMED:
        forget handle even if result is short or negative
    else:
        retain/free handle according to the failure path
    require result.bytes == full_frame_length before advancing normal protocol flow
    off += 4 + body_len
```

Zero-length protocol bodies need a generated-only reply or another
application decision, because `RECV_OBJECT` requires a positive length.
Production code also bounds lengths and the aggregate in-flight window.
After a short send it closes or explicitly recovers the connection rather
than pretending the next frame will begin at a clean boundary.

A byte-stream relay need not inspect even this header. It can issue
`AVAILABLE(token, off, cap)`, take exactly the reported bytes, and send that
object with LAST. Chunk boundaries do not appear on the wire. This is the
shape of `apps/fwdbase/fb_opaque.c`. It copies nothing.

### 6.2 Cache with replacement during a GET

The application keeps an index from key to handle, length, and metadata.
A SET parses and discards its command line, takes the value range, validates
the protocol trailer, and installs the completed handle. GET constructs a
small response prefix and suffix and sends a reusable range of that handle.

The subtlety is **staging versus admission**. An SQE naming the old handle
has not necessarily acquired it. The index/library therefore keeps a
logical reference or lease while that send is staged; replacing the key
does not immediately issue FREE if such a lease can still require admission.
Once a send is admitted, the kernel keeps the object until that send has
queued its bytes, whatever `FREE` does. Holding the application lease
through its CQE is a simple conservative discipline.

```text
index: key -> H_old          GET has an application lease on H_old
SET completes H_new
index: key -> H_new          old GET still names/holds H_old
old GET finishes            last application lease releases H_old with FREE
```

Eviction, and admission when the store is nearly full, remain application
policies: the kernel does not know which cache item is valuable. The
application leaves room for incoming decisions and pending requests, and
treats `-ENOMEM` as the signal to evict.

`apps/okvs/okvs.c` implements a single-threaded memcached-text store over
libdp with explicit command-line skips, body takes, and per-send value
references.

### 6.3 Fan-out, replay, and slow subscribers

Receive one complete object and submit reusable sends to several destination
sockets. Each destination has its own progress and queue. Each admitted
request is counted in the object's head, so a slow subscriber does not
invalidate the sends that finish earlier.

Keep the handle until all intended sends have at least acquired it; holding
it until their CQEs is the straightforward rule. Do not make the last
*submitted* send LAST while other requests might still be unadmitted on
another ring. FREE after the application has finished naming the object is
clearer for concurrent fan-out. A later retry or replay can use the same
handle if it was retained.

Fan-out avoids creating a separate payload copy per receiver in the ordinary
reference path. It does not eliminate per-destination TCP state, requests,
fragment references, or slow-receiver memory retention. The application
must decide whether to bound, disconnect, or drop work for a slow subscriber.
`apps/obench` includes fan-out and retained-value workloads that exercise
this shape.

### 6.4 Mapped inspection and forwarding

In the bound-store path, setup additionally creates/maps the MAIO
area and binds the store. A complete received value reports MAPPED. The
application queries EXTENTS, checks for a sufficient buffer and valid area
locations, and reads only the listed bytes while retaining the object.
It can then use the same object send/LAST or FREE operations.

The application does not return raw zcrx refill entries for that object's
capture. The kernel returns the buffers when the object and the networking
holders are finished (§3.3). Conversely, a raw MAIO relay
using RECV_ZC and SEND_ZC must track those refill references and send
notifications itself. These two examples have different ownership work even
though both can expose receive pages to userspace.

## 7. Limits and design tradeoffs

1. **Application protocol knowledge stays in userspace.** This keeps the
   kernel interface general, but parsing still requires bounded header
   copies and asynchronous decision handling. There is no in-kernel cache
   lookup or protocol parser.
2. **Immutability makes cheap reuse possible.** It permits sharing an object
   across reads and sends without application buffer-reuse tracking. It also
   means the named API has no in-place write, object splice, concatenation
   publication, or mutable alias operation. Vector send gathers ranges for
   one transmission; it does not publish a new composite object.
3. **Receive compatibility is broad, but not universal.** Ordinary readable
   TCP buffers need no NIC setup. Unreadable device-memory fragments,
   competing receive owners, urgent data, repair, kTLS/ULP takeover, and
   sockmap attachment impose the stated exclusions.
4. **Retention competes with receiving.** Held objects use segments and keep
   receive buffers out of immediate reuse. Eviction and discard help, but no
   zero-copy abstraction eliminates that resource cost. Published-object
   retention and undecided-stream backpressure are separate controls.
5. **The hard limit is deliberately not a system-wide memory bound.** It
   bounds the buffers a store holds, apart from the bounded stock that CPUs
   keep (§2.9). Requests, framing, socket memory, and mapped-area capacity
   have their own limits.
6. **The arrays are fixed.** A store cannot hold more objects or more pieces
   of payload than it was registered for, and it fails a request at once
   when it is full. That is the price of allocating nothing while data flows.
7. **A held slice keeps its whole buffer.** The limit counts buffers, not
   payload bytes, and nothing reduces the slack yet (§2.10).
8. **Framing requires serialization across retries.** Holding a socket lock
   during one call is insufficient once TCP waits or io_uring retries.
   The explicit queue keeps one logical frame at its front and cancels its
   current followers after an incomplete frame. It applies only to writers
   using the same store/socket queue.
9. **Shared stores have shared synchronization.** Names are serialized by a
   store-wide lock and send ordering by a store-wide TX lock. Taking and
   giving back metadata is local to a CPU and context.
10. **Completion has precise, limited meaning.** Object ready means a complete
    captured sequence; send complete means queued bytes; CONSUMED means the
    handle was taken. None means remote application delivery. A canceled
    DISCARD or short framed send can have irreversible effects.
11. **Mapped mode changes the trust model.** It adds privileged area access,
    provider/driver dependencies, mutable contents, and area
    exhaustion. Kernel reference safety does not make arbitrary concurrent
    writes semantically safe. A mapped object is never moved.
12. **Buffers of a mapped area come back lazily.** A sent object's buffers
    return after a collection, not at the acknowledgement, and its metadata
    waits with them. The area and the arrays are sized for that.

## 8. Implementation and evidence

This document is the design. Three other places say what exists and what was
measured, and none of them is repeated here:

- **What each kernel implements:** [status and lineage](status-and-lineage.md)
  and the [source map](source-map.md). They name the kernels, their commits
  and their source files, and say how each differs from this design.
- **What was measured:** [`CLAIMS.md`](../CLAIMS.md), the sole authority for
  numbers, with the kernel and campaign of each. The
  [claims-to-results map](evaluation/claims-to-results.md) finds a row by
  the question it answers.
- **How this design is evaluated:**
  [`eval/2026-11-11-fixed-objects/EVAL.md`](../eval/2026-11-11-fixed-objects/EVAL.md):
  send, receive, forwarding, request/response and a key-value store, each by
  size, at full speed, on one core and on four.

The claim the evaluation tests: the named and the mapped mode perform alike,
and both are as fast as or faster than the existing zero-copy mechanisms.

Applications that use the interface are `apps/libdp/`,
`apps/fwdbase/fb_opaque.c`, `apps/fwdbase/fb_uring.c`, `apps/obench/`, and
`apps/okvs/`.

## 9. Open points

These are the details the design has not fixed. Each is a question for the
implementation; none changes a rule stated above.

**Named objects.**

- **What restarts a collector that reported out of memory.** The rule is that
  nothing waits and the application's next request on the stream runs a pass
  (§2.8). Whether a `FREE` on the same ring should also run one is open.
- **Where copied bytes go.** Capture's copies and `CREATE` need buffers that
  the store owns (§2.3, §2.4). To keep the rule of §2.8 they come from a
  pool made at registration, through the magazine utility. Its size and its
  place in the limit are not fixed.
- **The remaining allocations at runtime:** the framing copy of a framed
  send, the entries of a vectored send, and the queue of a socket's sends,
  made once per socket and kept (§2.6, §2.7). The rule of §2.8 should reach
  them next.
- **The count of queuing sends:** a plain integer under the ring's lock when
  a store has one ring, and what it is when rings share a store.
- **Magazine sizes.** Starting values are 32 heads, 128 segments and 64
  buffers.
- **The magazine size for buffers that the store owns.** Their pool makes,
  charges and locks a page for every entry that its pairs can hold (§2.9). A
  smaller magazine costs fewer such pages and takes the depot's lock more
  often.
- **A send that starts deep inside a large object** walks the chain to its
  start. A skip link every so many segments would shorten the walk.
- **How teardown finds a corrupt stream's segments** without following its
  links (§2.5): a segment does not name its stream.
- **Growing the arrays** when free entries run low. They are fixed at
  registration.
- **The largest `max_objects` and `max_streams`** that a registration
  accepts.
- **An advisory low-memory class for objects,** set from the count of free
  segments, for an application that wants to forward and not retain while
  the store is nearly full.
- **Batching the page releases of one `FREE`** into one return to their pool.

**Mapped objects.**

- **How the collector is built:** one work item of the pool on its NUMA node
  for both triggers; a hand-over from `FREE` without a lock; a first test one
  period after `FREE`; a bound on the objects one run tests.
- **Whether `OBJECT_EXTENTS` promises page-bounded extents** for an object
  made by `CREATE` in a bound store, whose buffers lie outside the area
  (§3.2).
- **One store over the areas of several NICs.** A store binds one instance.

**Deferred, with the options listed:** slack in held pages, and compaction
(§2.10).
