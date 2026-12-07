# Glossary

| Term | Meaning in this work |
|---|---|
| DIOMND / SYS / kpass / OPAQUE | Current manuscript name, older paper placeholder, historical project name, and implementation-family name. They do not identify one identical revision. |
| TCP stream | Ordered bytes on a connection. Packets and receive completions do not establish application object boundaries. |
| skb | Linux socket buffer: packet metadata, a linear head, page fragments, and possibly a fragment list. |
| Page / folio | A base memory page / an allocation containing one or more pages. Holding a slice can retain the entire underlying allocation. |
| Page pool | Kernel receive-memory allocator/recycler associated with a driver queue. Pool references and ordinary page references are distinct. |
| netmem / memory provider | The networking memory representation / provider interface used by a page pool. A readable MAIO page is not the same representation as hardware zcrx's unreadable netmem. |
| bvec | A page, offset, length descriptor. One logical segment can span base pages where its representation permits it. |
| io_uring SQE / CQE | Submitted operation descriptor / completion event. A completion's exact meaning depends on the operation. |
| Deferred task work | Work progressed on the ring's owning task through io_uring entry. Reading CQ memory alone need not run it. |
| Store | Shared namespace for objects and streams, with the two arrays of metadata that are its limit. A store ID is local to each importing ring. |
| Stream token | Store-relative identifier for a collector's sequence, starting at the socket's first unread byte at attachment. |
| Collector | Long-lived exclusive TCP receiver that retains/decides bytes and reports attachment, out of memory, and termination. |
| INSPECT / AVAILABLE | Nonconsuming selected-byte copy / contiguous-byte count. Capacity is not WAITALL. |
| Decision | Application declaration that a stream range becomes an object or is discarded. |
| Object / handle | Complete logical value / its opaque 64-bit name. An object's contents never change through the named interface. The mapper of a MAIO area can write the bytes of any object that holds that area's pages. |
| Head / segment / chain | The fixed-size entry that is an object / the fixed-size entry for one piece of payload (page, offset, length, next) / an object's segments in order. Both entries come from arrays made when the store is registered; nothing is allocated for an object afterwards. |
| Magazine / depot | A small fixed array of free entries / the shared stock of full and empty magazines under one lock. A CPU keeps its magazines in pairs, a loaded one and a previous one: a task pair and a softirq pair for heads, segments and the store's own buffers, and one pair for a mapped area's buffers. A pair takes and gives back without a lock, and the task pair masks neither interrupts nor bottom halves. The depot is touched only when both magazines of a pair run empty or full. A give-back in hardirq context is deferred to the softirq pair, never lost. |
| Out of memory | A take that neither the CPU's pair nor the depot can serve: the depot is depleted. The request fails at once with `-ENOMEM`; no byte is lost and nothing waits. Each of the store's pools has extra entries for the most its pairs can hold, so this happens only when at least the configured count is in use. |
| Pending list | Where a buffer that the store owns waits when it comes back while still held outside the store, for example by an unacknowledged packet. Any context adds to it without a lock; a task's take moves it to a cooling list and reuses a buffer only after its outside holders let go. |
| Admission | Issue-time resolution of the handles a send names, counted in each object's head, and entry into the destination's send order. Preparing an SQE is not admission. |
| LAST / CONSUMED | Request to retire a name at admission / completion indication that admission consumed it, independent of bytes queued. |
| Send completion | Bytes accepted into TCP, not wire delivery, ACK, peer-application consumption, or permission to mutate mapped bytes. |
| Reuse notification | SEND_ZC/MSG_ZEROCOPY indication that the application may reuse the relevant buffer. Distinct from ordinary send acceptance. |
| Slack | Memory held beyond the payload: a held piece keeps its whole receive buffer. |
| Compaction | A dense copy of an object that stays, to give its slack back. Deferred: the design lists it as an option and does not include it. |
| MAIO area / slot | Kernel allocation mapped under capability-gated registration/import or delegated ring-FD authority / page-sized receive-provider unit. There is no repeated capability check on every mmap call. |
| Quiet page | A page of a MAIO area that nobody outside the area still holds: its count is back to the area's own reference and the mapping's. Only a quiet page is given to the NIC again. |
| GC zone / lazy collection | Where the head and segments of a freed mapped object that was sent wait while TCP may still hold its pages / the pool's scan of that zone, after 1,000 frees or 100 ms, that returns buffers once their pages are quiet. |
| Private headers | Kernel-parsed protocol/driver metadata kept outside user-writable area pages. Software private-header copying is not NIC header/data split. |
| Mapped object | Captured object whose bytes are addressable through a MAIO-area extent view. Not a per-handle mmap operation. |
| Extent | One `(area offset, length)` entry of the view that `OBJECT_EXTENTS` reports for an object in a bound store. A view, not a reference. |
| FUSE | Filesystem in Userspace: kernel filesystem requests served by a userspace daemon. |
| ceph-fuse / libcephfs | Userspace CephFS mount daemon / client library. Distinct from the in-kernel CephFS client. |
| FUSE destination slot | Kernel-registered request pages in one FUSE queue ring, with a direction and byte length. Not an opaque store handle. |
| FILL / FIXED_COPY / receive CRC | Extension contracts in the historical FUSE design, not established features of the current named submission. |
| Objecter / ObjectCacher / msgr2 | Ceph operation routing/retry layer / client data cache / messenger protocol. The FUSE design preserves their policy roles. |
| Measured / argued / pending | Evidence status in CLAIMS: campaign-supported observation / design reasoning without a measured number / not yet citable. |
| CPU-s/GB | Host CPU time per delivered byte volume in the stated campaign. Not just process runtime or peak throughput. |

These are the terms of the current [design](design_spec.md), which has the
precise completion, failure, and ownership rules. Results recorded on
earlier kernels use a few terms that are not in it (version, backing, budget,
pressure, limbo, handoff accounting): they are explained in
[status and lineage](status-and-lineage.md), which is also the page to read
before using a term as a claim about a particular kernel.
