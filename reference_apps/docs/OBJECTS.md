# Opaque objects: the kernel interface

Status: broader design proposed 2026-10-03, with historical module reasoning
below. **Current implementation checkpoint, 2026-10-13:** the native io_uring
RFC is documented in [`KPASS.md`](KPASS.md) and summarized by the
implementation side in [`PROJECT_MAP.md`](PROJECT_MAP.md), pinned to v9
`875cf36709cab532cacc3646ab7ac8511433109c`. It uses store registration,
ordinary application TCP descriptors and 64-byte SQEs, supports reusable
SEND/SEND_LAST and manual/automatic stable-handle compaction, and has 28 KUnit
cases and 97 selftest results passing in the v9 KASAN/lockdep record. It implements
available INSPECT, complete RECV_OBJECT/READ_OBJECT and one-command framed SEND,
with quota-pressure notifications and reserve-before-capture behavior. V5
fixes cross-ring SEND claims, disconnect side effects and failed-receive prefix
visibility, and reduces small framing charges. V6 shares one compaction
dispatcher, removes the copy mutex and idle scans for ineligible candidates,
and keeps receive allocation retry independent. V7 adds automatic lowmem
forwarding-only admission, protected framing and dense bounded lookahead;
it fixes waiting-SEND cleanup order and patch-by-patch KUnit buildability.
Hard-limit header pressure, private receive isolation and collector rearm
remain follow-up work; see the
[review status](KPASS.md#v7-review-fixes-and-memory-policy).

The session device, module sockets, uring_cmd transport, large-SQE sketches,
BPF hooks, split/gather and WRITE/storage APIs below are historical proposals,
not descriptions of the native RFC. The older implementation record in §10
is explicitly dated. Use KPASS.md for current field names, limits, ownership,
compaction policy and receive/send-ZC comparison. Application benefit, not
kernel implementation size, governs further changes. Broader operations and
BPF remain unimplemented. Kernel facts checked on 2026-10-03 (§14) are a
dated source snapshot, not current-release verification.

**Receive clarification, 2026-10-10 (owner).** Stream offsets remain part of
the application model. Inspect framing already available without waiting for
an arbitrary requested window to fill, then declare the complete object's
range from the header and receive one object-ready CQE when it is assembled.
READ_OBJECT inspects completed objects. This supersedes the exact-length
header-wait sketches below, while retaining private assembly and complete-only
IDs. See the [implemented asynchronous receive contract](KPASS.md#asynchronous-object-receive-and-header-inspection).
The old exact-wait sketches and operation names below remain historical.

This is the design of record for the kernel side: kpass as a generic facility
for opaque data objects. [`KV_CACHE.md`](KV_CACHE.md) is the store built on
it. [`KPASS.md`](KPASS.md) describes the native RFC as it is; §12 preserves
the earlier module gap analysis for historical context.

## 1. Two layers

```
 KV service: userspace + eBPF                       kpass: generic kernel infrastructure
 ┌──────────────────────────────────┐   io_uring    ┌──────────────────────────────────────┐
 │ store (userspace)                │──uring_cmd───►│ sessions, sockets, byte streams      │
 │  RESP parser, index, admission,  │◄────CQEs──────│ objects: bytes held by page reference│
 │  eviction, expiry, compaction    │               │ handles with generations             │
 │  policy                          │               │ one ordered transmit queue per socket│
 ├──────────────────────────────────┤  struct_ops   │ limits and accounting                │
 │ BPF program + directory map      │◄─rx callback──│ BPF attach point and kfuncs          │
 │  parse GET, look up the key,     │───kfuncs─────►│                                      │
 │  queue the reply by handle       │               │                                      │
 └──────────────────────────────────┘               └──────────────────────────────────────┘
```

The module knows sockets, streams, objects, byte ranges and budgets. It does
not know keys, requests, protocols or policy, and it reads payload only to
copy a requested prefix/range or compact an object. Everything that knows RESP
belongs to the KV service: the userspace store and the BPF program that ships
with it. A relay, a pub/sub fan-out or another cache uses the same module
unchanged.

## 2. Model

| | |
| --- | --- |
| **Session** | An open file of `/dev/kpass`. Holds the handle table, the sockets, the limits and at most one BPF program. All threads of a service share one session and submit through their own rings. Passing the session fd to another process passes everything it holds, which gives the store a warm restart. |
| **Socket** | A TCP socket held by the session and named by a socket ID. Its receive side belongs to kpass. Its transmit side is one queue shared by userspace sends and BPF replies. |
| **Receive stream** | Per-socket page extents with stream byte offsets. Incoming bytes accumulate while userspace or eBPF decides which ranges to keep, assemble or discard. Incomplete ranges have no public object ID. |
| **Object** | A complete, selected byte range held by page reference and named by one handle. Repeated sends use the same bytes. Its lifetime is independent of any socket. Compaction changes its backing while preserving its bytes and handle (§10). |
| **Handle** | 64 bits: slot index and generation, scoped to the session. A released or stale handle fails with `ESTALE`; it never names a different object. |
| **Operation** | One ring command. Operations are separate from objects: any number of them can use one object, and each holds its own reference and cursor. |

Invariants:

1. Nothing is mapped. Userspace receives copies (prefixes, and ranges it
   reads) and handles.
2. Bytes in an object never change. Data that could change behind the
   module's back is copied at capture (§5).
3. An object lives until its handle is released and the last operation using
   it has finished.
4. Policy belongs to userspace, directly or through its BPF program: what to
   keep, for how long, when to compact, what to evict.
5. A receive-created object gets its public ID only after its selected
   range is complete. Header inspection and pending assembly use the socket,
   stream offsets and an operation tag, without issuing a partial-object ID.

## 3. Transport: io_uring

Requests and completions go through io_uring (decided 2026-10-03). The open
question was whether to build a ring of our own. What already exists,
verified on upstream master:

| Facility | Use here |
| --- | --- |
| `IORING_OP_URING_CMD` on a device file | Driver-defined asynchronous commands with batching, links, SQPOLL and cancellation. NVMe passthrough, ublk and sockets use it; so does the prototype. |
| `IORING_SETUP_SQE128` and `CQE32`; `SQE_MIXED` and `CQE_MIXED` with `IORING_OP_URING_CMD128` and `IORING_CQE_F_32` | 80 bytes of arguments per command and a second 64-bit result per completion. In the mixed modes only the kpass entries are large. |
| `io_uring_sqe128_cmd()`, `io_uring_cmd_done32()` | Accessor for the 80-byte area; completion with the extra result. |
| `io_uring_cmd_complete_in_task()` | Finishes a command in the submitter's task, where `copy_to_user` works. NVMe passthrough uses it from its completion path (from memory). |
| `io_uring_cmd_mark_cancelable()` | Ring/task teardown reaches pending commands. On pinned 7.2.9, individual `ASYNC_CANCEL` does not dispatch to this driver; the first ABI supplies explicit CANCEL. |
| `IORING_URING_CMD_MULTISHOT`, `io_uring_cmd_buffer_select()`, `io_uring_mshot_cmd_post_cqe()` | One command, many completions, each written into a provided buffer: a multishot capture. |
| `io_buffer_register_bvec()` | A driver lends a `bio_vec` array to the ring's fixed-buffer table; stock opcodes (`WRITE_FIXED`, `SEND_ZC`) then use those pages. |
| `IORING_OP_SOCKET`, `BIND`, `LISTEN`, `ACCEPT`, `CONNECT`, `FIXED_FD_INSTALL` | The stock socket lifecycle, and the precedent for installing an fd for a descriptor the ring holds. |

A ring of our own, with mapped queues as in AF_XDP, would allow completion
records with the prefix inline and no io_uring request per operation. It
would also mean re-implementing waiting, cancellation, overflow, links and
SQPOLL, and the service would have two event sources instead of one ring for
sockets, timers, files and objects. Use io_uring. Revisit only if
per-operation overhead dominates at small objects (TODO(measure)), and then
behind the same verbs.

Conventions:

- The session fd is a registered file. `cmd_op` is the opcode; the 80-byte
  area holds the arguments. Rings are created with SQE128 and CQE32, or with
  the mixed modes where the pinned kernel has them (TODO(verify)).
- `res` is the primary result (bytes, a count or a socket ID) or −errno. An
  operation that finishes creating an object returns its handle in the
  CQE's extra field. Stream inspection returns bytes and no object handle.
- An operation that writes user memory (a prefix, a READ, SPLIT's handle
  vector) writes it before its CQE is posted. Captures finish in the
  submitter's task for that reason.
- Object operations (SPLIT, SPLICE, READ, WRITE, PRUNE, STAT, REPLACE)
  complete inline: their CQEs are ready when `io_uring_enter` returns. Socket
  operations complete when the network event happens. COMPACT completes
  asynchronously after the background copy and backing publication.
- Receive decisions name ranges by stream offset. Future header reads can
  be queued while an earlier object is being assembled. Transmit operations
  reach the wire in issue order. A socket's receive policy is driven from
  one ring or the attached BPF program at a time.
- Every pending command is cancelable. Pending commands keep the session
  file alive, so a session is never torn down under them.
- The library prepares SQEs and decodes CQEs. It never waits internally and
  never consumes another caller's completions, as the prototype's synchronous
  calls did. There is no userspace fallback mode; the store's copy backend is
  a separate backend.

The argument area, as a sketch:

```c
struct kpass_cmd {                  /* 80 bytes: SQE128 or URING_CMD128 */
	__u32 sock;                 /* socket ID */
	__u32 flags;                /* KPASS_F_* */
	__u64 obj;                  /* handle */
	__u64 off;                  /* object offset or socket stream offset */
	__u64 len;                  /* length of the requested range */
	__u64 arg;                  /* operation-specific argument */
	__u64 addr;                 /* user pointer: prefix buffer, vector, sockaddr */
	__u32 addr_len;             /* its size or element count */
	__u8  head_len, tail_len;   /* SEND: inline framing bytes in inl[] */
	__u16 rsvd;
	__u8  inl[24];              /* SEND: head bytes, then tail bytes */
};
```

## 4. Operations

| | Operation | Arguments | Result |
| --- | --- | --- | --- |
| Sockets | SOCKET | family | socket ID of an unconnected socket |
| | CONNECT | socket, address | 0 once established, not at `EINPROGRESS` |
| | LISTEN | socket, address, backlog | 0 |
| | ACCEPT | listener | socket ID of the new connection |
| | ATTACH | fd of a TCP socket the application already has | socket ID |
| | SOCKOPT | socket, level, name, value; get or set | as `getsockopt` and `setsockopt` |
| | GETFD | socket | an fd for control calls |
| | RXMODE | socket, USER or BPF | 0 (§9) |
| | SHUTDOWN | socket, direction | 0 |
| | CLOSE | socket; drain or abort transmit | 0; pending stream operations complete with `ECANCELED` |
| Receive | READ_STREAM | socket, stream offset, length, user buffer | requested header/window bytes copied; no object ID; waits for future bytes |
| | KEEP | socket, stream offset, length | complete object length and handle, once the whole range is available |
| | DISCARD | socket, stream offset, length | bytes discarded; releases buffered bytes and skips future bytes in the range |
| Objects | SPLIT | object; vector of (offset, length) | count; a new handle per range, written into the vector; CONSUME releases the source. SLICE is SPLIT with one range. |
| | SPLICE | vector of (handle, offset, length) | length; handle of the assembled object |
| | READ | object, offset, length, user buffer | bytes copied |
| | WRITE | user buffer, length | bytes; handle of a complete object in newly allocated dense pages |
| | PRUNE | vector of handles | count released |
| | REPLACE | object; source object with the same bytes; VERIFY | 0; the object now uses the source's pages and the source handle is released. The length is always checked; with VERIFY the bytes are compared too (§10) |
| | COMPACT | object | 0; publish a dense copy made by a background kernel worker under the same handle (§10); implemented as OBJECT_COMPACT |
| | STAT | object, socket or session | length, backing bytes, extents, bytes copied as exceptions, pending operations |
| Send | SEND | socket; one object range with inline head and tail bytes, or a vector of segments | bytes, once all are queued to TCP |
| Session | LIMIT | backing limit, high and low watermarks, object count, STALL or FAIL at the limit | 0 |
| | NOTIFY | none | completes on a session event: high watermark crossed, budget free again, BPF program detached |

Sockets are created in the submitting task's network namespace with the
usual LSM checks, IPv4 or IPv6. Each socket has a `struct file`; the session
holds a reference, and GETFD installs an fd that shares it, as
`IORING_OP_FIXED_FD_INSTALL` does for io_uring's own descriptors. ATTACH
adopts a socket the application created or accepted itself, which is how
HAProxy's connections would enter (TODO(decide) with that port). Once a
socket belongs to kpass, reading from an fd that refers to it is unsupported:
it would take bytes from a stream the module owns, and the module cannot
prevent it.

ACCEPT is single-shot and re-armed. A multishot ACCEPT is possible if the
pinned kernel's multishot commands allow completions without a provided
buffer (TODO(verify)).

## 5. Receive

### Stream assembly and object IDs (owner clarification, 2026-10-05)

Once kpass owns a socket's RX path, it collects incoming TCP bytes by
reference into a per-socket accumulator, subject to the memory budget.
Collection continues while the reader decides what each range represents.
Receive calls, packet boundaries, and GRO boundaries do not define objects.
The reader is userspace or its eBPF program.

Use monotonically increasing byte offsets from the start of this socket's
stream. These are not raw wrapping TCP sequence numbers. All ranges below
are half-open: `[a, b)` contains `b - a` bytes.

- **Inspect.** The reader asks for `H` bytes at a stream offset. Userspace
  receives a bounded copy; BPF reads the corresponding parsing window.
  Inspection leaves payload in the accumulator and issues no object ID.
  A read extending beyond received data waits for the requested bytes.
- **Keep and assemble.** The reader declares the start and length of an
  object. The kernel attaches the already-received extents and appends
  references to subsequent bytes up to the declared end. This pending
  assembly is identified by its operation tag and stream range. Joining
  extents does not copy their payload.
- **Publish.** Once the entire selected range is available, create its entry
  in the session's object table and return the object ID with the request
  tag and length. No incomplete object handle is exposed. If all bytes
  were already buffered, this can finish immediately.
- **Discard.** The reader releases unwanted buffered ranges or declares
  future ranges to skip. Data beyond a completed object remains available
  for subsequent decisions; completing one object does not discard the
  rest of a receive batch.
- **Continue parsing.** A request for the next `H` bytes can be queued at
  the known next-header offset while the preceding object is incomplete.
  Header-read completion and object-ready completion are separate events.
  Both userspace and BPF use these semantics; exact command/kfunc names and
  BPF completion delivery remain ABI design work.

READ_STREAM, KEEP and DISCARD are also the initial userspace operation names;
the BPF equivalents remain proposals. This replaces the earlier proposal to
return an object handle on every capture and append further receives through
that public handle.

**Implementation checkpoint (2026-10-05).** Those three operations now exist
in the userspace ABI. KEEP moves received extents into a private pending
assembly; its CQE returns the handle only once complete. A 64-bit handle
encodes generation and slot+1, and stale handles fail with ESTALE. Header
reads wait for the full requested window, copy in the submitter's task, and
preserve stream bytes. Pending consuming decisions cannot overlap another
decision or a pending read (EBUSY); already consumed ranges give ENODATA.
EOF before the requested end gives ENODATA without a handle. Cancellation
releases the assembled prefix; undecided data remains available. DISCARD
waits until its future range has been skipped. These are the implemented
choices for the previously open error/lifetime fields, not a claim that
the entire operation table is available.

The first implementation uses a session worker and mutex. It has a
conservative full-compound-page budget, separate fixed metadata/operation
caps, and explicit CANCEL by full 64-bit tag on the same ring. The pinned
kernel's cancelable-command hook covers ring/task teardown; individual
ASYNC_CANCEL does not reach this driver. BPF entry points, direct softirq
execution, exact accounting and watermark notifications remain to build.

```
Already received:              [.........................N)
Selected object:                    [m...................N........N+X)
Available part attached now:         [m...................N)
Future bytes appended by reference:                       [N......N+X)

KEEP(socket, offset=m, length=N+X-m, tag=t)
    waits until the selected range is complete
    -> OBJECT_READY(tag=t, object_id, length=N+X-m)
```

The next-header pattern is:

```
READ_STREAM(socket, offset=p, length=H)      -> header bytes, no object ID
parse header -> total object size O        (O includes this header here)
queue KEEP(socket, offset=p, length=O, tag=t)
queue READ_STREAM(socket, offset=p+O, length=H)

as bytes arrive:
    append references to the pending range [p, p+O)
    at completion -> OBJECT_READY(tag=t, object_id, length=O)
    when available -> next header bytes at [p+O, p+O+H)
```

If the object contains only the body, the reader instead selects its body
start and length, and discards the header/trailer ranges. If the header is
incomplete, it requests more header bytes before declaring the range. If a
receive contains several complete objects and part of another, the reader
can declare each range: complete ones receive IDs, and the final range
continues collecting without an ID.

The module does not need a new sealing or immutability mechanism. The stream
and completed objects hold ordinary page references; sending an object again
uses its current backing. Pending assembly appends extent metadata.
Compaction builds new backing and changes the handle's table entry after the
copy completes; existing operations keep their original references (§10).

EOF, cancellation, or failure before the declared end produces an operation
result without an object ID. Cleanup releases the pending references. The
implementation checkpoint above records the initial userspace error/results;
the BPF result ABI remains TODO(decide). Memory limits apply to unclassified
bytes and incomplete objects as well as published ones: at the limit, stop
consuming TCP data and let receive-window backpressure apply (§8).

How a capture runs, for the implementation:

- The module's `sk_data_ready` reads the socket directly, in softirq with
  the socket bh-locked, and defers to a per-socket work item when a task owns
  the socket. `strp_data_ready` does exactly this (verified). The prototype
  schedules a workqueue item for every receive. Completions reach the
  submitter's task through `io_uring_cmd_complete_in_task`, where the prefix
  is copied out.
- Uniform capture (decided): fragments by page reference; linear data by page
  reference when the head is page-backed, following the splice path's rule;
  a slab-backed head copied once into a page, because TCP refuses slab pages;
  chained skbs (`frag_list`) walked.
- Same-host senders: an skb with `SKBFL_SHARED_FRAG` set, which marks
  fragments that "might be overwritten (as in vmsplice(), sendfile() ...)"
  (verified), is copied at capture. This keeps objects immutable over loopback
  and veth; STAT counts the copied bytes as exceptions.
- Unreadable fragments (device memory, zcrx; `skb_frags_readable()` false,
  verified) cannot be captured; the capture fails with `EIO`.
- Reading frees the skb, so TCP uncharges it and reopens the window; the
  session charges the accumulated and selected pages (§8). Collection does
  not require a posted object buffer or a pending header read. When its
  budget is exhausted, the module stops consuming and TCP applies
  backpressure.

## 6. Objects

- **SPLIT** is "this chunk is four objects". Each range becomes an object
  that holds only the pages it covers, so pruning one value frees its pages
  and not its neighbours'. Ranges may overlap. With CONSUME the module moves
  extents out of the source instead of copying descriptors and taking page
  references; only a page shared by two ranges gains a reference.
- **SPLICE** concatenates ranges of complete objects into a new complete
  object by referencing their extents.
- **Complete when named.** Incoming bytes are appended to an internal
  pending assembly until the reader's selected range is complete. The
  public object ID then names its fixed range. Repeated sends use the same
  bytes and length; future receives collect into the stream accumulator.
  Compaction can change which pages back the handle.
- **One handle per object.** There is no DUP. A second holder of the same
  bytes shares the handle through the service's bookkeeping, or SPLICEs an
  object of its own over the same pages.
- **READ and WRITE** are explicit copies: READ for headers past the
  prefix, small values and a future userspace compaction comparison; WRITE
  to create an object from user bytes, in newly allocated dense pages
  (high-order folios where available). STAT counts both.
- **PRUNE** releases a batch of handles and their object references. Pages
  go when their last reference is released, including any held by TCP after
  a SEND operation completes.

Initial internal shape: a socket holds accumulated extents, stream offsets
and pending range decisions. An object holds its length, extent list, page
references and charge. A pending SEND holds the object while submitting;
TCP takes its own page references as it attaches pages. The prototype now
tests these page lifetimes on Linux 7.2.9. Compaction constructs another
internal object containing the packed extents and swaps it into the same
handle slot under the session mutex. Operations retain whichever internal
object they acquired at issue. No public replacement handle or sealing state
is needed. General REPLACE remains a proposal.

## 7. Send

- SEND names a socket and either one object range with inline head and tail
  bytes, or a vector of segments, each user bytes or (handle, offset, length).
  The inline form carries a RESP bulk reply, `$<n>\r\n` + value + `\r\n`, in
  one SQE that references no user memory.
- Everything is resolved at issue: user bytes are copied into page fragments
  and object ranges are bound to their backing. After that the operation
  needs nothing from the caller; the handle can be pruned at once and the
  send still completes.
- Each socket has one transmit queue. Operations reach the wire in issue
  order, each contiguous. The first attempt runs in the submitting task
  (`MSG_SPLICE_PAGES | MSG_DONTWAIT`); what does not fit continues from
  `sk_write_space` in the socket's work item. The CQE is posted when the last
  byte has been queued to TCP, not when it is acknowledged. BPF replies (§9)
  enter the same queue.
- This changes the stateless SEND of `KV_CACHE.md` §3: each operation keeps a
  cursor in the kernel. Objects still keep no send state, so concurrent sends
  of one object stay independent. The reasons: a 32 MB value spans many
  send-buffer windows, and continuing from userspace costs a completion and a
  submission per window; BPF replies have no userspace task to continue them;
  and one queue per socket is what keeps replies from two producers
  contiguous.
- Fan-out is N operations over one backing.

## 8. Limits and pruning

- LIMIT sets a hard limit on backing bytes, high and low watermarks, a
  maximum object count, and what happens at the hard limit: STALL (captures
  stop consuming and TCP's window closes) or FAIL (captures complete with
  `ENOBUFS`). The budget covers bytes awaiting classification, pending
  assemblies and complete objects. Per-connection limits are part of LIMIT;
  exact fields are TODO(decide).
- NOTIFY completes when backing crosses the high watermark, so that the
  service prunes by its eviction policy down to the low watermark, and when
  budget is free again after a stall.
- Backing bytes are the memory the session pins, slack included, plus object
  and operation metadata. Captured pages are outside TCP's accounting
  (decided), so this limit is the only bound on them.
- Accounting, proposed: each captured extent is charged its share of its
  skb's data truesize, and SPLIT and SPLICE move charges with extents. It is
  cheap. It undercounts when objects that shared a page are released
  separately, because the survivor keeps the whole page pinned. An exact mode
  for the memory experiments charges each distinct folio once per session
  through a per-session folio table; it is for measurement runs, not
  throughput runs (cost TODO(measure)).
- Global memory pressure stays secondary (decided). Direction: a NOTIFY event
  asks the service to prune, and STALL stops the module taking more.
  TODO(decide) whether the signal is PSI watched by the service or a callback
  in the module.

## 9. eBPF: lookup and send in the receive path

**Attach point.** A struct_ops type defined by the module. A loadable module
can do this: `struct bpf_struct_ops` has an `owner` module, and the selftest
module `bpf_testmod` registers struct_ops types and a kfunc set for
`BPF_PROG_TYPE_STRUCT_OPS` (verified). An instance binds to a session through
a field set before load, as HID-BPF binds to a device with `hid_id`
(verified). Each socket opts in with RXMODE or a flag at ACCEPT, CONNECT or
ATTACH. TCP congestion control is the precedent for struct_ops programs that
run in softirq (from memory).

```c
struct kpass_ops {
	int  (*rx)(struct kpass_rx_ctx *ctx);   /* one request at the stream head */
	u32  session;                           /* set before load */
	char name[16];
};

struct kpass_rx_ctx {                           /* read-only */
	u32 sock;                               /* socket ID */
	u32 avail;                              /* bytes in the receive queue */
	u32 win;                                /* bytes copied into the window */
	u64 stream_off;                         /* stream offset of the window */
};
```

| kfunc | Does |
| --- | --- |
| `kpass_rx_read(ctx, off, buf, buf__sz)` | copies window bytes into program memory for parsing |
| `kpass_obj_get(ctx, handle)` | `KF_ACQUIRE \| KF_RET_NULL`: resolves a handle of this session; NULL if released or stale |
| `kpass_obj_put(obj)` | `KF_RELEASE` |
| `kpass_obj_len(obj)` | the object's length |
| `kpass_tx_bytes(ctx, sock, buf, len)` | queues bytes, copied, on a socket of this session |
| `kpass_tx_obj(ctx, sock, obj, off, len)` | queues an object range; consumes the reference |
| `kpass_rx_keep(ctx, off, len, tag)` | declares a stream range, including future bytes; object-ready reports a handle only when complete (§5); exact asynchronous BPF result ABI is TODO(decide) |
| `kpass_rx_discard(ctx, off, len)` | releases or skips the selected stream range |
| `kpass_rx_frame(ctx, head, body, trailer)` | optional convenience over header inspection, KEEP and DISCARD; one object-ready completion for the complete body |

`rx` returns n > 0 when it has handled a request of n bytes (n ≤ `win`),
which commits the transmits it queued during the call; PASS to hand the
stream policy to userspace; MORE to wait for more bytes. Collection into the
bounded stream accumulator continues while the program waits. Transmits
queued in a call that returns PASS or MORE are dropped, so a request is
answered whole by the program or not at all.

**Execution.** In BPF mode the module copies up to the window size (for
example 256 bytes) from the head of the stream and calls `rx` from
`sk_data_ready`, deferring to the work item when a task owns the socket, as
capture does. It calls again while the program consumes, up to a budget per
wakeup. The program never sends: its transmits enter the socket's queue (§7)
and the work item drains them.

**Lookup belongs to the service.** The directory is the KV service's BPF map,
key → (handle, offset, length, expiry, access time). The module only resolves
handles and refuses released or stale ones, so an out-of-date entry falls
back to userspace instead of sending the wrong bytes. The store publishes an
entry only after the object-ready completion supplies the complete object's
ID. No partial-object handle is available for early publication.

Pullela and Acharya, "Disaggregated LLM KV-Cache Storage Requires
Coordination-Free Consistency Abstractions" (HotStorage '26,
`refs/kvcalm-hotstorage26.pdf`, written up in `refs/papers.md` §3), state
when a KV-cache tier can hand out a cached entry safely. Their Proposition 1
has five premises:

1. Publication follows sealing.
2. Acquisition checks the generation and pins it atomically.
3. An acquired generation stays unchanged and unreclaimed until release.
4. A semantic or positional rewrite gets a new logical identity, and a byte
   replacement gets a new generation.
5. The consumer validates every block before committing it.

The store's publication rule gives the first. The module gives the second,
the third and the byte half of the fourth for every object: new bytes are a
new object with a new handle. The other half of the fourth, and the fifth,
belong to the client (LMCache and the engine), whose key carries the model,
position and tenant identity. The paper allows an equivalent integrity
mechanism in place of a digest check on every hit. Within the store,
immutable objects named by generation-checked handles are that mechanism.
Their constructed failure, a rewrite in place under an unchanged name while a
reader overlaps it, cannot happen here unless REPLACE is misused (§10).

**Stream handoff in place of reply slots (proposed).** In BPF mode the
program owns the head of the stream. When it returns PASS the socket switches
to USER mode: userspace inspects and classifies that request and subsequent
stream ranges, in order, starting at a request boundary. Userspace switches back with
RXMODE(BPF) once it has queued replies for all it consumed, linking the
RXMODE behind its last SEND. This gives:

- contiguous replies in request order, because only one producer owns any
  stretch of the stream and both use the socket's one transmit queue;
- the barrier after writes for free: a SET goes to userspace, so a GET behind
  it on the same connection does too, until the SET is published and
  acknowledged;
- a program that holds no per-connection state of the service's.

It costs the hits that sit behind a miss on a pipelined connection: userspace
serves them. The slot-based reply queue of `KV_CACHE.md` §8.1 removes that
cost and can be added behind the same kfuncs if measured traffic shows it
matters (TODO(measure); TODO(verify) whether LMCache pipelines requests on one
connection at all).

**Detach.** When the struct_ops link goes away, sockets revert to USER mode
and accumulated bytes remain available for userspace inspection and range
decisions. Nothing is lost.

**Safety.** Handles and sockets resolve only within the program's session;
generations make stale handles harmless; the verifier enforces the acquire
and release pairing on objects.

## 10. Compaction

### Historical module worker (2026-10-05)

The record below concerns the old module ABI. The native replacement
algorithm, unchanged handle, shared worker pool and implemented automatic
rate/burst/temporary policy are in
[`KPASS.md`](KPASS.md#memory-management-and-compaction). Older statements below
about policy remaining unimplemented do not apply to the native RFC.

The owner requested copying scatter-gather data into contiguous buffers in a
compaction worker. This supersedes the earlier deferral and userspace-first
sequence. The initial implementation uses an explicit per-object command and
private compound pages. Chunk sizing and triggering below are implementation
defaults; automatic policy and a page-cache comparison remain open.

`OBJECT_COMPACT` (`0x59`) names a completed handle and returns `res = 0` after
publication, with no new handle in the CQE. Its offset, length and address
fields are zero. `OBJECT_STAT` (`0x5a`) copies a 24-byte structure with length,
backing charge, extent count and COMPACTED/COMPACTING flags to user memory.
The [concrete ABI](https://github.com/Markuze/ceph-client/blob/opaqu_objects/kpass/include/uapi/ceph_kpass.h)
and [preparation helper](https://github.com/Markuze/ceph-client/blob/opaqu_objects/kpass/lib/kpass_objects.h)
retain the existing SQE128/CQE32 transport.

The implementation in
[`ceph_kpass_compact.c`](https://github.com/Markuze/ceph-client/blob/opaqu_objects/kpass/kernel/ceph_kpass_compact.c)
has this lifecycle:

1. Resolve the handle, pin its current internal object and mark compaction
   pending. A second pending compaction returns EBUSY. An already compacted
   object succeeds without another copy.
2. On a separate ordered workqueue, reserve the complete destination charge
   before allocation. Source and destination must fit the session limit
   together; otherwise return ENOBUFS. The destination charge is the object's
   length rounded up to a base page. Reserved bytes count in STREAM_STAT.
3. Gather source extents into physically contiguous chunks, preferring 64 KiB
   on the x86-64 baseline and falling back through smaller allocation orders
   to base pages. Each allocation is one extent, starts at offset zero and
   is filled except for the final page's tail. Large objects span multiple
   chunks. Payload copying runs outside the session mutex, checks cancellation
   between base-page copies and yields between chunks.
4. In the submitter's completion task, revalidate the handle and replace its
   table entry under the session mutex. Its slot, generation, bytes and length
   stay the same. Reads and sends already holding the source finish on that
   backing; later operations acquire the packed backing. TCP retains its own
   references for queued data.
5. Drop old references as operations finish. Failure or cancellation releases
   partial output and unused reservations. Freeing/reusing the handle during
   the copy makes publication fail with ESTALE; it cannot revive an old ID or
   overwrite the new occupant. Ring teardown waits for the worker to stop
   using its request before completion cleanup.

Allocation failure returns ENOMEM; extent/pending-operation caps return
ENOSPC. Explicit CANCEL produces ECANCELED and leaves the original backing
intact. Source socket closure does not cancel object compaction. OBJECT_STAT
describes the backing currently reachable through the handle; STREAM_STAT
also includes replacement reservations and older backing held by operations.
These are conservative retention charges, not a unique physical-memory
census. Compaction copies are separate from the RX fallback counter.

The VM tests check packed bytes, physical contiguity within each allocation,
base-page representation, memory limits, partial-copy cleanup, cancellation
and stale/reused handles. Public API tests compact during a blocked 4 MiB
send and verify that both the old and new backing send the original bytes.
They also cancel the actual worker and tear down a ring with compaction in
flight, checking that temporary references drain. One constructed 80,000-byte
fixture changes from 40 extents / 163,840 charged bytes to 2 extents / 81,920
charged bytes. This is correctness evidence; throughput and CPU costs are
`TODO(measure)`. Allocation failure injection and physical NIC tests remain
outstanding.

### Policy and later comparisons

- Userspace chooses when to submit COMPACT. Off/eager/fixed-age controls and
  a measured slack policy remain to implement, together with copy-rate and
  CPU/bandwidth budgets. The current worker has memory and metadata limits
  and cooperative yielding, but no byte-rate throttle.
- The proposed READ → WRITE → REPLACE path remains a userspace comparison
  baseline. WRITE and general REPLACE are not implemented. REPLACE would
  need identical bytes and length; VERIFY would compare the two copies.
- Page-cache backing is a future comparison to the current private pages.
  Lending pages to io_uring through `io_buffer_register_bvec()` and using
  `WRITE_FIXED` for storage remain proposals (`KV_CACHE.md` §6). Packed
  allocation alignment alone does not satisfy every `O_DIRECT` constraint:
  object length, file offset and device alignment still need handling.

## 11. The KV on top

| The store needs | With this interface |
| --- | --- |
| SET of a large value | READ_STREAM for the header; KEEP the value's stream range, DISCARD framing, and queue the next header read; publish the key only after object-ready returns its ID, then SEND `+OK` |
| Several SETs in one receive batch | Classify each stream range; complete ranges get IDs and the final incomplete range keeps collecting |
| GET, in userspace | SEND with inline head and tail |
| GET, in BPF | `rx`: parse, look up the map, `kpass_obj_get`, queue head, object and tail, consume |
| MGET | SEND with a vector |
| DEL, eviction | remove from the directory, then PRUNE |
| Small values | READ into the store's memory, then PRUNE (the threshold `T` is the store's policy) |
| Oversized value | reply with an error, DISCARD its stream range |
| Memory budget | LIMIT, NOTIFY, PRUNE |
| Compaction | OBJECT_STAT and background OBJECT_COMPACT under the same handle; the store supplies policy |
| Eviction during a GET, slow readers | the send holds the backing; PRUNE is safe at any time |
| Disconnect during a SET | pending KEEP fails without an object ID; release its pending references |
| Restart | hand the session fd to the new process; pin the directory map |
| Pub/sub, replication | SEND of one handle to many sockets |

Needed by the store beyond the list in the request, each small: skip
(DISCARD), SEND with inline framing and vectors, the ordered transmit queue
with continuation, the handoff between BPF and userspace, generation handles,
watermark events, and compaction selection/rate policy. WRITE plus REPLACE
remain useful for a userspace comparison baseline.

On the KV side, not in the module: keys of fixed size in the map, with longer
keys handled in userspace; publication before the reply; expiry checked by the
program; and hits recorded in the entry (access time), so that eviction still
sees recency for requests userspace never saw.

## 12. From the prototype (historical module plan)

This table preserves the original module-to-target comparison, not the
native RFC's current gaps. The old code reference is
[archived here](https://github.com/Markuze/zc_proxy/blob/9dc57292a246f8705e3f083eb74dcb94ccd4fccc/KPASS.md).

| Original module prototype | Historical target design |
| --- | --- |
| `uring_cmd` with a 64-byte payload in a 16-byte area; reads `ioucmd->cmd`, which does not exist | `uring_cmd` with SQE128 or URING_CMD128 through `io_uring_sqe128_cmd()`; feature probes that work |
| Fixed `vmalloc` pool, 128 KiB per buffer, IDs without generations | No pool; objects of any size; 64-bit handles with generations |
| A buffer is an operation, one outstanding at a time | Operations separate from objects, each with its own reference and cursor |
| RECV posts a buffer ID before receiving; a workqueue hop per receive; the import copied all linear data and ignored `frag_list` | Bounded stream accumulation, header reads and keep/discard decisions; IDs only for complete ranges. The 7.2.9 branch implements these semantics in a separate stream mode and retains the tested RX page/copy rules. BPF and direct softirq execution remain to build |
| Automatic peek: an extra ioctl per completion in the library | Prefix copied by the kernel before the CQE |
| Captured send ignores the length, miscounts resumed sends, no gather | Exact ranges, inline framing, vectors; one ordered queue per socket; continuation in the kernel |
| Module sockets in `init_net`, IPv4 only, no fd, one pending accept | Sockets in the caller's namespace, IPv4 and IPv6, fd on request, ATTACH, re-armed ACCEPT |
| Peek and poke | READ and WRITE |
| No limits or accounting | LIMIT, NOTIFY, STAT, backing accounting |
| No cancellation; teardown ordering unresolved | Cancelable commands; pending commands keep the session alive |
| Synchronous library calls that consume other completions; a partial fallback | A library that prepares and decodes only; no fallback |
| No BPF | struct_ops `rx` hook and kfuncs |

The historical recommendation was to keep the misc device with one session
per open file, the `tcp_read_sock`
actor, `bio_vec` plus `MSG_SPLICE_PAGES` for transmit, and the demo relay as
an API smoke test. Rename the device: `/dev/ceph_kpass` reflects the tree the
prototype lives in, not what it is. The native RFC instead uses registered
stores and ordinary fds; it retains the TCP reader and page-based send path.

## 13. Decisions and remaining proposals

The list below records the earlier target. Items about module sockets,
large SQEs/device commands and unimplemented automatic policy are superseded
by the native checkpoint above and the [README decisions](README.md#decisions-taken).

1. Sockets created and held by the module through the ring, as requested,
   plus ATTACH for sockets the application already has and an fd on request.
   This would settle the README's socket-ownership question as "both".
2. io_uring with large SQEs and CQEs; no ring of our own.
3. Stream accumulation with reader-selected ranges and an object ID only
   after assembly is complete (decided 2026-10-05). Session handles with
   generations and SPLIT/SPLICE over shared pages remain the proposed ABI.
4. Send continuation in the kernel, per operation, with one ordered transmit
   queue per socket. This replaces the stateless SEND of `KV_CACHE.md` §3.
5. BPF and userspace share a connection by stream handoff; reply slots only
   if measurements call for them. This replaces the first-version direction
   in `KV_CACHE.md` §8.1.
6. A kernel compaction worker, requested and implemented on 2026-10-05.
   Explicit per-object triggering and packed private chunks are the starting
   implementation; userspace policy, rate controls and backing comparisons
   remain to build (§10).
7. Limits on truesize shares; exact per-folio accounting for the memory
   experiments.

## 14. How the kernel facts were checked

Verified on 2026-10-03 against upstream master on GitHub (`torvalds/linux`):

- `include/uapi/linux/io_uring.h`: the SQE layout (`cmd` in the last 16 bytes
  of a 64-byte SQE, 80 bytes with SQE128); the setup flags, including
  `SQE_MIXED` and `CQE_MIXED`; opcodes including `BIND`, `LISTEN`,
  `FIXED_FD_INSTALL`, `RECV_ZC` and `URING_CMD128`;
  `IORING_URING_CMD_MULTISHOT`; `IORING_CQE_F_32`.
- `include/linux/io_uring/cmd.h`: `io_uring_cmd_done(cmd, ret, issue_flags)`,
  `io_uring_cmd_done32(cmd, ret, res2, issue_flags)`, `io_uring_sqe_cmd` and
  `io_uring_sqe128_cmd`, `io_uring_cmd_complete_in_task`,
  `io_uring_cmd_mark_cancelable`, `io_uring_cmd_buffer_select`,
  `io_uring_mshot_cmd_post_cqe`, and `io_buffer_register_bvec(cmd, bvs,
  nr_bvecs, release, priv, dir, index, issue_flags)`. Several of these have
  changed signature across releases; write against the pinned kernel.
- `include/linux/bpf.h`: `struct bpf_struct_ops` with `owner`, and
  `register_bpf_struct_ops`. `tools/testing/selftests/bpf/test_kmods/bpf_testmod.c`:
  a module that registers struct_ops types and a kfunc set for
  `BPF_PROG_TYPE_STRUCT_OPS`.
- `include/linux/hid_bpf.h`: `struct hid_bpf_ops` binds to a device through
  `hid_id`, writable before load.
- `net/strparser/strparser.c`: `strp_data_ready` defers to a workqueue when a
  task owns the socket and otherwise calls `read_sock` directly.
- `include/linux/skbuff.h`: `SKBFL_SHARED_FRAG` and `skb_frags_readable()`.
- elixir.bootlin.com lists v7.2.8 as the latest release, and v7.3-rc5.

From memory, not re-checked: `tcp_read_sock` is exported;
`skb_append_pagefrags` takes a page reference for each new fragment; TCP
congestion-control struct_ops run in softirq; NVMe passthrough completes
through task work from its completion path; the first release of each
facility above.
