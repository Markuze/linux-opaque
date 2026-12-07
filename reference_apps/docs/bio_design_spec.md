# Block I/O for named objects: the design, and the case for this submission

**Status: proposed on 2026-11-16. Nothing in this document is built, and
nothing in it is measured with a block device.**

## Paper-integration audit (2026-11-16)

**Decision:** retain a short storage-backed-object example in the paper's
Discussion. Do not add a block-I/O contribution, result figure or predicted
speedup. A flash-backed server that reads a value into an object and serves
it repeatedly is a useful extension of named retention. These objects would
not initially live in the mapped receive area, so this is not new mapped-mode
evidence.

The proposal below is retained for design work. The following assertions
need revision before they become an implementation contract:

- **Existing paths already avoid an application copy.** Linux's
  [`copy_splice_read`](https://github.com/torvalds/linux/blob/v6.18/fs/splice.c#L283-L378)
  can supply kernel pages to a direct read and then splice them onward;
  `O_DIRECT` selects that read path. Registered-buffer paths and
  [ublk kernel-buffer registration](https://docs.kernel.org/6.18/block/ublk.html#zero-copy)
  also deserve credit. The case is explicit retention and reuse under checked
  handles, not the first copy-free device-to-socket path.
- **Arbitrary-byte reads are not universally dense and aligned.** Reading
  device byte 1 by reading the covering block leaves the selected payload at
  buffer offset 1. Hiding the prefix through bounds checks does not make it
  an offset-zero dense layout. Start with aligned ranges on explicitly
  supported paths; file-system and device requirements both matter.
- **Padding must preserve live contents.** Zeroing after a selected write
  range can overwrite other bytes of the object or an in-flight send, and
  also writes a larger device extent. Initially require full-block lengths,
  or specify private tail storage and ownership of the padded device range.
- **Scope copy/allocation guarantees.** A dense buffer does not bypass every
  DMA constraint: [bounce buffering](https://docs.kernel.org/core-api/swiotlb.html)
  can copy. Preallocated object metadata does not make the whole direct-I/O
  stack allocation-free. Completion context, cancellation, permission checks
  and the lifetime of the segment list need an implemented path; calling
  `read_iter` or `write_iter` alone does not establish those contracts.
- **Network results do not predict storage gains.** Prepared-object sends
  exclude the device read. They establish neither equal read costs nor a
  block-path pinning cost or end-to-end speedup. Evaluate read, retain and
  repeated send against registered `READ_FIXED` plus `SEND_ZC`, page-cache
  `sendfile`, and a supported direct-I/O splice/sendfile path, with matched
  batching and depth. A memory-backed device isolates software work but does
  not establish flash performance or durability.

The main proposal continues below; its universal and quantitative claims
are not accepted guarantees for the paper.

- It extends §2 of the [design specification](design_spec.md) with two
  operations. The store, the handles, the heads and the segments are the
  same.
- The numbers in §3 are rows of [`CLAIMS.md`](../CLAIMS.md) as it stands on
  that day, after its CPU figures were recomputed (`precise-floor-v1`). They
  were measured on the network path, on kernels that predate the
  specification's object metadata.
- CLAIMS says which rows are currently qualified, that the others are
  historical estimates, and that the corrected claims await independent
  review. Two rows quoted here are marked there as unmatched comparisons,
  pending a matched campaign; §3 says which.
- The campaign of
  [`eval/2026-11-11-fixed-objects/EVAL.md`](../eval/2026-11-11-fixed-objects/EVAL.md)
  restates these rows and has no qualified cell yet. The case rests on the
  rows as they stand after it.
- The kernel facts of §7 were read on 2026-11-16 in `torvalds/linux` at
  master (7.4-rc3).

## 1. In short

**What it is.** Two `io_uring` operations on a block device.

- **Read:** a range of the device becomes a new object. The device writes
  straight into memory that the store owns. Nothing is copied.
- **Write:** an object goes to a range of the device by reference. Nothing
  is copied.

An object read from a device is sent, cut, kept and freed like any other.
Received payload that is meant for a device is captured into the store's own
memory, with the one copy that `recv()` makes today.

**Why.** Today an object can be filled only from a TCP stream, or by
`CREATE`, which copies. So the savings that the record holds for sending an
object are out of reach for data that lives on a device: a service that
serves from flash has to copy the data in, and that copy gives back what the
send saves. A block read removes that copy. §3 lists what a service then
saves, by what it runs today.

## 2. What it is

### 2.1 Two forms of an object

| Form | Its memory | How it is made |
|---|---|---|
| **As captured** | Pieces of the receive buffers that the NIC filled. A piece starts and ends wherever a packet's payload does. | `RECV_OBJECT` |
| **Dense** | Buffers that the store owns, each filled from its start and full except the last. | `CREATE`; a block read; `RECV_OBJECT` with the dense flag (§2.5) |

Both forms are one head and a chain of segments (specification §2.5), and
every existing operation takes both. Only the block write tells them apart.
A device accepts only memory that meets its rules (§7), and a dense object
meets every device's rules by construction.

### 2.2 The operations

Both take the descriptor of a block device, or of a file, opened with
`O_DIRECT`, and `opaque_store_id`, as `IORING_OP_OPAQUE_OBJ_SEND` takes a
socket. The field layout is a proposal.

| Operation | `addr` | `off` | `len` | `addr3` | Flags | Successful result |
|---|---|---|---|---|---|---|
| `IORING_OP_OPAQUE_OBJ_READ` | 0 | Position on the device, in bytes | Object length, in bytes | 0 | none | Full length; extended word 0 is the handle, word 1 the object's flags |
| `IORING_OP_OPAQUE_OBJ_WRITE` | Handle | Position on the device, a multiple of the logical block size | Bytes to write | Offset in the object | `LAST` | Full length; `CONSUMED` when `LAST` took the handle |

Each has one CQE, posted when the device has completed the request.

### 2.3 Read

- **It takes** a head, and the owned buffers and segments that the range
  needs, when it is issued. A request that finds none free fails at once
  with `-ENOMEM` (specification §2.8).
- **Position and length are in bytes.** The kernel reads the blocks that
  cover the range, and the object is exactly the bytes asked for. The other
  bytes of those blocks stay in the buffers and cannot be reached through
  the handle.
- **The handle is published when the read completes,** whole or not at all.
  A device error, or a device that ends before the range does, publishes
  nothing and gives everything back.
- **The object is dense.**

### 2.4 Write

- **It takes an object that the device accepts.** Every piece starts on the
  device's DMA alignment, and every piece but the last ends where its buffer
  ends. A dense object written from an offset that is a multiple of the
  logical block size always qualifies, on every device.
- **Any other object fails with `-EINVAL`,** the error that a misaligned
  direct write gets. The kernel copies nothing on its own. An application
  that means to store received payload asks for a dense object at capture
  (§2.5).
- **The last block is padded with zeros.** An object need not be a multiple
  of the block size. The bytes after it in its last buffer are zeroed up to
  the block boundary before the request goes out, so a write owns whole
  blocks of the device.
- **`LAST`** removes the handle at admission, as on a send. The object goes
  when the device has completed the write.

### 2.5 Received payload that is meant for a device

`RECV_OBJECT` gets a flag, `DENSE`. The range's bytes are copied into owned
buffers as they are captured, and the receive buffers are let go at once.

- **It is the copy that `recv()` makes,** made in the kernel and counted in
  the store's `copied_bytes`.
- **Declared before the bytes arrive,** it copies them as they arrive, when
  `recv()` would. Copying an object after its capture is the other way to
  make it dense, and the record has what that adds: a relay that copies
  every captured object costs 16% more host CPU at full speed than one that
  does not (CLAIMS F3).
- **The object holds no receive buffer.** It has no slack (specification
  §2.10) and keeps no page from the NIC.

### 2.6 Lifetimes and completion

The three lifetimes of the specification (§2.5) stand. A block request adds
to the second.

- **An object is never recycled while a send is queuing or a block request
  on it is in flight.** The head's count covers both. A `FREE` during a
  write removes the handle at once, and the metadata and the buffers go
  when the device completes.
- **The count is what keeps the buffers.** The block layer takes no page
  references for such a request (§7). A send differs: each packet holds its
  own pages.
- **The device's interrupt gives nothing back.** The request is completed in
  the task, as `io_uring` completes any read or write. Buffers and metadata
  are given back there, to the task pair of the CPU (specification §2.9).
- **A read in flight holds an unpublished head.** Cancelling a request that
  the device already has is not a promise.
- **"Written" means the device completed the request.** Durability is the
  device's write cache and a following `FSYNC`, as for any direct write.

### 2.7 Memory: the pool of owned buffers

Every object made by a read lives in buffers that the store owns. The
specification has their pool (§2.9): made and charged at registration,
handed out by the magazine allocator's pairs on every CPU, taken only by
tasks, with a cooling list for a buffer that a packet still holds. A read
takes from it as `CREATE` and capture's copies do. Block I/O adds two things
to it, both proposed:

- **Its size.** The specification leaves the pool's size and its place in
  the limit open (§9, "Where copied bytes go"). A store that reads from a
  device holds its objects there, so the configuration gives the size.
- **Buffers larger than a page** where objects are large, one size per
  store. They mean fewer segments per object, fewer entries per block
  request, and fewer fragments per packet: with the splice series a 64 KiB
  packet carries 2 fragments in place of 16 (CLAIMS N1).

The pool is zeroed when it is made. An exhausted pool fails the request at
once, and nothing waits.

### 2.8 Errors

| Error | Meaning |
|---|---|
| `-EINVAL` | The descriptor is not open with `O_DIRECT`; a write position is not a multiple of the logical block size; the device does not accept the object's pieces (§2.4); an unknown flag. |
| `-ESTALE` | The handle is stale or was removed. |
| `-ERANGE` | A write's range lies outside the object. |
| `-EMSGSIZE` | A read is longer than the store's `max_object_size`. |
| `-ENOMEM` | No free head, segment or owned buffer. The request fails at once. |
| `-ENODATA` | The device or file ends before the range of a read does. |
| `-EIO` and the device's other errors | The device failed the request. A failed read publishes nothing. After a failed write the range on the device is undefined, as after any failed direct write. |
| `-ECANCELED` | Cancelled before the device had the request. |

### 2.9 Security

- **The descriptor is the authority.** Both operations go through the entry
  points of an ordinary direct read and write, with their permission and
  security checks. A store adds none and removes none.
- **Nothing from outside the store reaches a device.** The pool is zeroed
  when it is made, and a write zeroes its own padding.
- **The device's other bytes stay out of reach.** What a read brought in
  beside its range cannot be read or sent through the handle.
- **A shared store shares what was read into it,** as it shares everything
  else (specification §2.2).
- **Mapped mode.** In a store bound to a MAIO area, a read makes its object
  outside the area, as `CREATE` does (specification §3.2), and that object
  is not mapped. A mapped object is as captured, so the rule of §2.4 applies
  to it.

### 2.10 How it reaches the block layer

- **Through ordinary direct I/O.** The operations hand the file's read and
  write entry points a list of pieces in kernel memory, which is what
  `READ_FIXED` and `WRITE_FIXED` hand them for a registered buffer.
- **No change outside `io_uring`:** none to the block layer, to a driver or
  to a file system.
- **No dependence on a kernel version or on a device feature.** A dense
  object meets every device's rules.
- **One list of pieces per request,** from the request's own cache, filled
  by one walk of the object's chain. The block request points at it (§7).
  Nothing is allocated per I/O, so the evaluation plan's allocation gate
  holds for these requests too.
- **Operations of their own, and not the buffer table.** `io_uring` can
  already place kernel memory in a ring's buffer table for `WRITE_FIXED` to
  use (§7). That path costs a registration, a removal and an allocated list
  per object, which are the two extra commands per I/O that ublk later
  removed, and a read into a new object has no such form.

### 2.11 What does not change

Capture, sends, the handle interface, the store's limit and its arrays, and
the mapped mode. The paper's title and its network claims.

## 3. Why for this submission

### 3.1 What a user gains

**The gain is the network gain that the record already has, reaching data
that lives on a device.**

**Serving from a device.** What the sending host saves per GB on the send
half, at full speed, by what the service runs today:

| The service today | With objects | CLAIMS row, and its status there |
|---|---|---|
| Page cache and `sendfile()` | 28–38% less CPU, 64 KiB to 1 MiB | S12, pinned |
| Direct read and `send()` | 40–57% less from 16 KiB | S6, pinned, current qualification; **unmatched**, a matched campaign pending |
| Direct read and `MSG_ZEROCOPY` | 12–48% less | S11, pinned |
| `SEND_ZC` pinning per send | 15–27% less from 4 KiB | S1, pinned, current qualification |
| `READ_FIXED` and registered `SEND_ZC` | a tie from 16 KiB | S3, pinned |

- **How to read the statuses.** CLAIMS holds a row's CPU figures to be
  historical estimates unless the row says otherwise. S6 is unmatched in
  batching: the object sender ran eight sends in flight against one blocking
  `send()` per buffer. Its matched pair, against the `io_uring` copy sender,
  is pending.
- **These rows are measured with the object already in memory.** A service
  whose data is on a device cannot have them today. It either sends without
  objects, or fills an object with `CREATE`, whose copy gives back what the
  send saves on anything sent once.
- **The block read is the missing piece.** It fills the object with no copy.
- **The read half is not measured.** It costs both sides the same, so the
  share saved end to end is smaller than the rows above.

**The read and the write themselves.**

- Ordinary direct I/O pins every page of the application's buffer per
  request, marks it dirty on a read, and unpins it at completion (§7). An
  object's memory is the kernel's, so none of that happens. It is the pin of
  `MSG_ZEROCOPY` and of unregistered `SEND_ZC`.
- The record's number for that pin is on TCP sends: 47–107 ns per page from
  16 KiB to 1 MiB, which is 11 to 26 CPU-ms per GB in its four cells, and
  0.69 µs per send at 4 KiB (CLAIMS S26, pinned, current qualification).
  That it costs the same on the block path is expected and not measured.

**A store with a flash tier.**

- A GET served from flash is the serving case above.
- An object read back from flash is dense. It does not carry the slack that
  makes the named backend hold about a fifth less payload from 64 KiB, and
  half at 4 KiB, than the copy backend (CLAIMS K1). That follows from the
  design and is not measured.

**Ingest.**

- With `DENSE` capture and a write, received payload reaches the device with
  one copy, as `recv()` and a direct write do. Against a registered buffer
  that is level. Against ordinary direct I/O it saves the pin.
- A copy is removed only by the second step (§5).

### 3.2 What it does not give

- **Nothing over registered buffers on the block request itself.** A
  registered buffer is pinned once, so `READ_FIXED` and `WRITE_FIXED` pay no
  pin either.
- **Nothing a device-bound workload can see.** The saving is CPU on the host
  that sends.
- **No copy-free ingest.** That is §5, and it is not built or tried.

### 3.3 What it costs

**To build:**

- two operations in `io_uring`, on the read and write path that fixed
  buffers already use;
- the size of the pool of owned buffers, and buffers larger than a page; the
  pool itself is the specification's (§2.9);
- the `DENSE` flag, on the copy that capture already has;
- the head's count widened from queuing sends to requests in flight.

**In the paper:** a paragraph in Applications for the store's flash tier or
a server that serves from flash, and one figure in the evaluation. The page
budget is the owner's to settle.

## 4. The evaluation it needs

A recommendation, in the form of the plan in
[`EVAL.md`](../eval/2026-11-11-fixed-objects/EVAL.md). Nothing was run.

| Tag | Experiment | What only it shows | Ours | Against, mechanism isolated | Against, each interface as intended |
|---|---|---|---|---|---|
| `dev` | Serving from a device | what it costs to bring data from a device to a socket | a block read, then one object per send with `SEND_LAST` | `READ_FIXED` with registered `SEND_ZC`; an `io_uring` direct read with the `io_uring` copy sender | the page cache with `sendfile()`; `sendfile()` on an `O_DIRECT` descriptor; a blocking direct read with `send()` |

- **Two panels, never blended,** as the matched matrix of
  [`FINDINGS-SMALL-UNITS.md`](../eval/2026-11-11-fixed-objects/FINDINGS-SMALL-UNITS.md)
  §5 has them. In the first, the ranges per request, the requests in flight,
  the unit and the event loop are the same on both sides. The second uses
  each interface as intended and names the differences.
- **Cells:** 4, 16, 64, 256 KiB and 1 MiB, the bytes of one read and one
  send; full speed; one core and four; the sending host under test.
- **Marks:** CPU-s per GB of the host under test and the rate, as `tx` has
  them.
- **The device:** a memory-backed block device, so that the device does not
  set the rate and the mark is the software path's CPU.
- **Rules:** those of the plan's §4.
- **Before it:** the two operations and the pool's size on the build, and a
  serving program with the six data paths.
- **What comes back:** new rows in CLAIMS, one for serving from a device by
  size, one for the pin on the block path.

One experiment is enough for the claim of §3.1. The store with a flash tier
against memcached with its own (extstore; from memory, `TODO(verify)`) is
the application-level version of it and comes second.

## 5. A second step: writing received payload by reference

The copy that §3 leaves is the one between the network and the device.
Without a header-splitting NIC, nothing writes received payload to a device
without copying it. A proposal, derived from the rules of §7 and not tried:

- **Write the object at the alignment it has in memory.** Each received
  piece is referenced from its first 4-byte-aligned byte to its last. The
  bytes at each boundary, 4 at most, are copied into a small piece.
- **It holds while every piece ends at the address modulo 4 at which the
  next begins.** Full-size TCP segments keep that, since their length is a
  multiple of 4 when the MTU is. A short segment inside an object breaks
  it, and what follows is copied.
- **The image on the device starts with a lead-in of 0 to 3 bytes,** the
  first byte's address modulo 4. The application keeps it with the object's
  place, and the block read takes it back as its byte position.
- **It needs NVMe with SGLs and a kernel from v6.19.** It does not apply to
  512-byte alignment, which is what virtio-blk has.

What it would give: on ingest the receive half becomes capture and not
`recv()`. The record has that at 42% less receiving-host CPU in the fast
regime and 23% in the slow one (CLAIMS F24, dev6, 64 KiB, full speed). That
row's runs are historical, and it is marked unmatched, pending a matched
campaign: capture's units were not matched to a blocking `recv()`'s, and
those of dev6's runs are not audited.

Its gate needs no object code: an `O_DIRECT` `pwritev` of 1448-byte vectors
at 4-byte-aligned addresses with 4-byte vectors between them, against one
contiguous buffer, on an NVMe that reports SGLs. It shows whether the device
takes such requests, and at what speed.

## 6. Decisions for the owner

1. Adopt it for this submission: the read first, then the write.
2. The pool of owned buffers: the configuration field for its size, and the
   size of a buffer.
3. A write of an object that the device does not accept: `-EINVAL`, as
   proposed, or a copy made by the kernel.
4. Raw devices only, or `O_DIRECT` files too. Proposed: both, since the path
   is the same, with the evaluation on a raw device.
5. The experiment `dev`, and whether the store with a flash tier follows it.
6. The second step: whether its gate is run.
7. Where it goes in the paper, and what gives way for it.

## 7. The kernel's rules, as read

From the source at master unless a tag is named. The fuller list, with what
was not traced, is in [`FUTURE.md`](../FUTURE.md) §2.

- **Direct I/O checks at entry** only that the position and the total length
  are multiples of the logical block size (`blkdev_dio_invalid()`).
- **Each piece is checked when the request is split to the device's
  limits.** A piece whose offset in its page breaks the queue's
  `dma_alignment` fails the request with `-EINVAL` (`bio_split_io_at()`).
  `dma_alignment` is 3 for NVMe, so 4 bytes, and 511 for a driver that sets
  none, which is the case of virtio-blk.
- **A virtual boundary** makes every piece begin and end on it, or the
  request is split there, at a point rounded down to the logical block
  size. NVMe had a 4 KiB boundary on every controller up to v6.18. From
  v6.19 a PCI controller with SGLs has none on its I/O queues.
- **A request made from kernel pieces** points at the caller's list and
  takes no page references (`bio_iov_iter_set()`).
- **A request made from user memory** pins every page, marks it dirty on a
  read, and unpins it at completion (`bio_iov_iter_get_pages()`,
  `bio_set_pages_dirty()`, `__bio_release_pages()`).
- **A registered buffer** is pinned once, at registration
  (`io_pin_pages()`). It is still mapped and unmapped for DMA on every
  request (`nvme_map_data()`); a registered dma-buf skips both
  (`nvme_rq_setup_dmabuf()`).
- **Kernel memory in the buffer table:** `io_buffer_register_bvec()`
  installs a list of pieces, copied into an allocation made per
  registration. ublk's zero copy uses the request form of the call, and
  added automatic registration to avoid the two extra commands per I/O.
- **No operation goes from a file to a socket** except the pipe's `SPLICE`
  and `TEE` (`enum io_uring_op`).
- **`sendfile()` from an `O_DIRECT` descriptor** reads into freshly
  allocated pages and passes them to the socket (`copy_splice_read()`):
  synchronous, pages allocated per call, nothing kept.
