# apps: the data-path library, the store and the benchmark tool

Design of 2026-10-13 for implementation by worker agents the same night.
The owner prepares one agent per work package of §8. Code lives under
`apps/` in this private repository, so the double-blind venue sees
nothing. Everything builds against the v9 UAPI vendored in `apps/uapi/`
from `../ceph-client` at `875cf36709ca` (`uapi/PIN`; `make headers`
refreshes it). The ABI document on that commit,
`Documentation/userspace-api/io_uring-opaque.rst`, is the authority on
kernel behavior; the raw selftest
`tools/testing/selftests/io_uring/opaque_obj.c` (lines 31-282) has the
ring and command helpers the library starts from.

**What exists now (2026-10-15):** the work packages W1-W4 of §8 are
implemented, functionally tested and merged into `main` (merge
`7297fde`): the library with the copy and opaque backends (`libdp/`),
the store (`okvs/`), the benchmark tool (`obench/`), the ordinary-BPF
sockmap baselines (`bpf/`, added outside the original packages) and the
test harnesses under each `tests/` directory and `../scripts/`. The exact
coverage, the frozen static binaries and every caveat are in
[`../HANDOFF.md`](../HANDOFF.md), [`../STATUS.md`](../STATUS.md) and
[`../RESEARCH_MANAGER_HANDOFF.md`](../RESEARCH_MANAGER_HANDOFF.md). All
opaque evidence comes from User-Mode Linux guests on loopback; no
performance number exists. W5 produced the native K2 kernel package
outside the repository (`/mnt/workspace/opaque-vm/evaluation-kernel/`),
compile-only and never booted; the W6 run scripts do not exist yet.
Deferred in the code: `okvs --workers` is parsed and rejected (`--small`
was too, until it was implemented: §4.5); SEND_ZC, sendfile, tee and NODEV backends
are not implemented or enumerated in `dp.h`. The headers changed since 2026-10-13 only by
accepted additions: `dp_create`, `dp_compact`, `dp_limits`,
`dp_capture_need`, `dp_reap_interruptible`, the split copy counters and
`kv_index_set_drop`; the vendored UAPI carries the CREATE control
(`uapi/ADDONS.md`). A change to a header is still a change to the
contract and goes to the owner first. The W1 copy backend's admission
rule that the repair cycles settled is recorded in §3.3.

## 1. Today, overnight, tomorrow

| When | What | Where it runs | Done when |
| --- | --- | --- | --- |
| today | W1 `libdp` ring layer, the copy backend; W2 `okvs` with the memcached text protocol; W4 `obench` STREAM and RR | DEV, stock kernel: the copy backend needs no patch | `dp_echo` and `mc_test.py` pass against the copy backend; `mc_test.py` passes against real memcached if installed |
| overnight | W3 the opaque backend and the guest runner | a UML guest with the v9 kernel (the builds exist under `/mnt/workspace/opaque-vm/`); KVM once QEMU is installed | `dp_echo` and `mc_test.py` pass in the guest with `--backend opaque`; `stats` reports `copied_bytes` and `backing_bytes` |
| tomorrow | W6 run scripts: `memtier_benchmark` against both backends and memcached; `obench` STREAM, RR, FWD | the IBM VSIs (`../experiments/evaluation.md` §6) | the first pilot CSVs, labeled pilot |

Rules for every package: C11, `-O2 -g -Wall -Wextra -Werror`, no
dependency beyond libc and `apps/uapi/`; `make SAN=1` builds with ASan and
UBSan and must be clean; every counter an experiment needs is a field in
`struct dp_counters` or the store's stats, never only a log line; the
ledger of a package is `/mnt/workspace/current/apps-<wp>.md`, outside the
repository (`../../ceph-client/DIRMAP.md`); commits go to `main` under
`apps/` only, one package per commit series, subject `apps/<dir>: ...`.

## 2. Layout and build

```
apps/
  Makefile                 make [SAN=1]; make check-headers; make test; make headers
  uapi/                    vendored v9 UAPI (linux/io_uring.h, linux/io_uring/{opaque,zcrx}.h), PIN
  libdp/
    ring.h ring.c          W1: raw io_uring: setup, SQ/CQ mmap, stage, submit, reap; CQE32 events
    dp.h                   the stream and send contract (§3)
    dp.c                   W1: common: request records, values, the event FIFO, counters, dp_reap
    dp_copy.c              W1: copy backend
    dp_opaque.c            W3: opaque backend
    tests/hdr_check.c      the contract compiles
    tests/dp_echo.c        W1: echo server and client over the stream interface
  okvs/
    okvs.c                 W2: options, listener, event loop, connection state machine
    proto_mc.h proto_mc.c  W2: memcached text protocol
    index.h index.c        W2: hash index, LRU, leases, expiry
    tests/mc_test.py       W2: correctness client
    tests/run_guest.sh     W3: run okvs and the tests inside a guest with the v9 kernel
  obench/
    obench.c               W4: client, server and relay roles; tests by flag
    README.md              W4: wire format, flags, CSV columns
  build/                   ignored: hdr_check, guest images
```

```
cd apps && make check-headers          # the contract
make                                   # libdp.a, okvs/okvs, obench/obench (once the .c files exist)
make SAN=1 && make test                # dp_echo and mc_test.py on the copy backend
./okvs/okvs --backend copy --port 11211 --mem $((1<<30))
python3 okvs/tests/mc_test.py 127.0.0.1 11211
```

## 3. `libdp`: the contract

`libdp/dp.h` is normative; this section explains it. The opaque ABI is
the model and the copy backend emulates it, so the parser code in `okvs`
and `obench` is written once.

### 3.1 The event loop and tags

One ring per thread, `SINGLE_ISSUER | DEFER_TASKRUN | CQE32` (the opaque
ABI requires them), SQ 4096 and CQ 16384 by default. With `DEFER_TASKRUN`
completions are produced only when the thread enters the ring, so
`dp_reap()` always submits first. The application loop is:

```c
for (;;) {
	n = dp_reap(dp, ev, 64, true);		/* submits, then waits for >= 1 */
	for (i = 0; i < n; i++)
		dispatch(ev[i].tag, &ev[i]);	/* the application's tag -> its record */
}
```

A completion is task work of the thread that enters the ring, so a loop that waits for completions waits in
`io_uring_enter`, as `dp_reap(wait)` and `dp_reap_interruptible(wait)` do, and not in `poll()` on `dp_fd()`: the descriptor is not
made readable by a completion. A RECV that completed at 100 ms woke `io_uring_enter` at 100 ms, and `poll()` returned at its own
timeout, 1,001 ms (probed by the reviewer of `okvs-perreq` and kept as a test on a real ring, `okvs/tests/nb_wait.c`, until okvs
stopped waiting on a timer; the test is in the branch's history, and a second probe gave 300 ms for `poll()` against 20 ms for
`io_uring_enter`). A wait in `poll()` would leave every event of every connection to the next timeout.

Tags are the application's. Convention: a tag is the address of an
8-byte-aligned record; bit 0 set marks a connection record, clear marks a
request record, so `dispatch` knows which struct it has without a lookup.
The library never reads tags.

Inside the library every SQE's `user_data` is the address of a
`struct dp_req` (kind, connection, the application's tag, per-kind data:
the frame and its copied prefix and suffix, the inspect buffer, the value).
`dp_reap()` translates ring events into `dp_event`s: `tag` is the
application's, `flags` are `DP_EV_*`, `extra[0]` carries the value pointer
for takes. Records come from a freelist; one is recycled per completion.
Synthesized events (the copy backend, and completions stashed while
`dp_stat()` waited) sit in a per-dp FIFO that `dp_reap()` drains first.

Ordinary request admission stops at half the actual CQ; past that, calls return `-EBUSY` and the caller reaps and retries.
This provides headroom for pressure CQEs, but is **not a guarantee** that the CQ cannot fill: a multishot operation can post
several CQEs for one request, as `accept_cq_full.c` demonstrates. A full CQ during an OPAQUE pressure CQE ends collection on
that stream (erratum E08); the caller must close the stream and account for the loss of undecided bytes. For a kernel without a
smaller legacy request limit, the admission bound is 8,192 at the default CQ of 16,384 entries, or 32,768 at the kernel's
largest (`dp_cfg.cq_entries`).

### 3.2 Semantics shared by both backends

- `dp_inspect(off, cap)` completes with the bytes available at `off`, at
  most `cap`, copied into the caller's buffer; `res` is the count and 0 is
  EOF. If nothing is available at `off` it waits for the first byte. It
  never waits for `cap` bytes: to wait for more, inspect again at
  `off + res`. A second inspect at the same offset, while the connection
  holds undecided bytes, returns only what is already received. It is
  nonconsuming: the bytes still need a take or a skip.
- `dp_take(off, len)` completes only when the whole range has arrived,
  with a `dp_value` holding one reference for the caller. On failure the
  bytes stay in the stream.
- `dp_skip(off, len)` may name future bytes.
- Ranges never overlap each other or a pending inspect's first byte. The
  application advances `off` only after a decision covers the bytes.
- While a connection has bytes that no decision covers, no more bytes
  are taken from its socket, so TCP flow control applies (v9 capture
  hold). Two things reopen collection: an inspect waiting past the
  received bytes, and a decision further ahead in the stream.
- `dp_send` admits frames in call order per connection; the kernel
  (opaque) or the library (copy) keeps that order; one completion per
  frame with the bytes queued. A generated-only frame (`value == NULL`)
  goes through the same queue. The prefix and suffix are copied at the
  call. `last` transfers the caller's reference and consumes the value.
  `dp_sendv` is `dp_send` for n ranges (1 to `DP_SENDV_MAX`, 1024) of held
  values in one send with one completion and one frame around the whole
  vector: opaque one `OBJ_SEND` with `IORING_OPAQUE_SEND_VECTOR`, copy one
  `SENDMSG`. `last` transfers one reference per range; a userspace-backed
  value cannot be a range on the opaque backend. `dp_vsend_prepare()` does
  the staging of a `dp_sendv` once and keeps it (opaque backend only), and
  `dp_vsend_submit()` is then the rest of the call, for a sender that sends
  the same ranges again and again; the prepared vector holds a reference to
  each value it names, so a value the caller has put is freed with the
  vector, not before.
- A `dp_value` is immutable, reference counted, and independent of the
  connection it came from. `dp_read` copies a range of it. A value made by
  `dp_value_from_buf` is a userspace buffer that the opaque backend sends
  as a generated-only frame (so it must stay below `DP_FRAME_MAX` with
  its framing).
- Connection events (§3.1 of `dp.h`): ready, pressure, EOF, terminal. The
  application calls `dp_conn_close()` in every case, even after EOF
  (opaque: STREAM_CLOSE releases the stream token), and `dp_conn_free()`
  after the terminal event.

### 3.3 The copy backend (W1)

Per connection: a receive buffer of `rx_buf` bytes (default 256 KiB),
`rx_base` (the absolute offset of its first byte), `rx_len`, `decided`
(every byte below it is covered by a decision), at most one pending
inspect, one pending take and one pending skip.

- Receive: one `IORING_OP_RECV` in flight, re-armed on completion. Where
  it lands decides the copy count. When a take is pending and the buffer
  holds nothing beyond the take's fill point, the RECV targets the value's
  buffer directly (`value->buf + filled`, `len - filled`): one copy, the
  conventional server's path. Otherwise it targets the buffer's tail. A
  take that starts inside the buffer first copies what is there.
- Hold: when the buffer is full of undecided bytes and no take is
  pending, RECV is not re-armed; a decision frees space and re-arms it.
  An inspect that waits beyond a full buffer fails with `-ENOBUFS` (the
  parser's own line cap triggers first).
- Take admission (the budget): a take whose range would push
  `bytes_held` past the capture allowance is parked as metadata only:
  no value exists and nothing is charged. Admission is retried on every
  value release, in admission (FIFO) order, with no new notification:
  when `bytes_held + len` fits, the value is allocated exactly once.
  An admission allocation failure fails the take with `-ENOMEM` and its
  bytes stay in the stream.
- Buffer reclaim: when every byte in the buffer is decided and no request
  references it, `rx_base += rx_len; rx_len = 0`. A partially decided
  buffer is compacted with a `memmove` only when the free tail is below
  one eighth of the buffer.
- Inspect: completes immediately from the buffer when bytes exist at
  `off` (a synthesized event), otherwise parks and completes from the
  receive path.
- Skip: consumes present bytes immediately; a future range parks and
  completes as bytes arrive (they are received into the buffer and
  dropped).
- Send: one `IORING_OP_SENDMSG` in flight per connection with the iovec
  [prefix, value range, suffix], `MSG_WAITALL | MSG_NOSIGNAL`, so
  io_uring retries short sends and one completion carries the whole
  frame; frames wait in a per-connection FIFO. Two sends on one fd are not
  ordered by io_uring, hence the FIFO. A failed frame fails the rest of the
  FIFO with `-ECANCELED`.
- `last`: the value is released after the completion.
- `dp_stat`: `bytes_held` is the sum of live value lengths,
  `copied_bytes` counts every byte copied into a value or an inspect
  buffer, `backing_bytes = bytes_held`.
- Later, before any figure: multishot RECV with a provided-buffer ring,
  and `dp_sendzc.c`; these are the paper's "optimized conventional" rows.

### 3.4 The opaque backend (W3)

| Call | SQE | Completion |
| --- | --- | --- |
| `dp_open` | ring; `IORING_REGISTER_OPAQUE_STORE` with `io_uring_opaque_register{size, fd=-1, config, config_size}` and the config of §3.5; `IORING_REGISTER_FILES2` (sparse) for the table of registered files unless `cfg->no_fixed_file` | `store_id`; a table the kernel refuses is no failure: connections then name their descriptors |
| `dp_conn_open` | `IORING_REGISTER_FILES_UPDATE` puts the socket in a free slot of the table, then `IORING_OP_OPAQUE_COLLECT`: `fd` (the slot, with `IOSQE_FIXED_FILE`, or the descriptor if it could not be registered), `opaque_store_id`, `ioprio 0`, `len 0` | first CQE `res 0`, `F_MORE`, token in `extra[0]` → ready event. Later collector CQEs: `res -ENOBUFS` with `F_MORE` → pressure event, `extra[1]` = first unread offset, coalesced per offset; a CQE without `F_MORE` → EOF event (`res 0`) or an error event (`res -errno`), both with `DP_EV_MORE` still set because the token lives until close |
| `dp_inspect` | `OPAQUE_OBJ`, `ioprio INSPECT`, `addr` token, `off`, `len` cap, `addr3` buf | `res` copied, 0 at EOF, `-ENODATA` consumed offset |
| `dp_take` | `ioprio RECV_OBJECT`, `addr` token, `off`, `len` | `res` len, handle in `extra[0]`, `IORING_OPAQUE_OBJECT_F_FORWARD_ONLY` in `extra[1]` → `DP_EV_FORWARD_ONLY`; on failure the prefix is restored by the kernel |
| `dp_skip` | `ioprio DISCARD` | `res` discarded |
| `dp_read` | `ioprio READ_OBJECT`, `addr` handle, `off`, `len`, `addr3` buf | `res` copied |
| `dp_send` | `IORING_OP_OPAQUE_OBJ_SEND`: `fd`, `opaque_store_id`, `addr` handle (0 for generated-only), `off`, `len`, `addr3` → `struct io_uring_opaque_frame{size, prefix, suffix, lengths}` kept in the request record with copies of prefix and suffix, `ioprio IORING_OPAQUE_SEND_LAST` when `last`, `msg_flags MSG_MORE` when `more`, else 0 | `res` bytes queued; `IORING_CQE_F_OPAQUE_CONSUMED` → `DP_EV_CONSUMED`. With `last` and no consumed flag, the library stages FREE itself |
| `dp_sendv` | `IORING_OP_OPAQUE_OBJ_SEND` with `ioprio IORING_OPAQUE_SEND_VECTOR` (`\| IORING_OPAQUE_SEND_LAST` only when every distinct value is referenced by nothing but the vector): `addr` the n `struct io_uring_opaque_send_entry{handle, off, len}` kept in the request record's block next to the frame, `len` n, `off` 0, `addr3` the one frame around the whole vector, `msg_flags MSG_MORE` when `more` | `res` bytes queued for the whole vector, one event; `IORING_CQE_F_OPAQUE_CONSUMED` → `DP_EV_CONSUMED`; the request record pins each distinct value once (a last vector still transfers one reference per range); up to 8 ranges live in the record itself, more in one heap block. One walk over the ranges checks them (a value, at least a byte, inside the value, a kernel object) and builds the entries; the kernel checks them again, and the errors `dp_sendv` returns, in their order, are the same for the same input |
| `dp_vsend_prepare`, `dp_vsend_submit`, `dp_vsend_free` | no SQE at prepare: one allocation holds the prepared vector, the n `struct io_uring_opaque_send_entry`, the runs and the copies of the prefix and the suffix, and takes one reference to each distinct value. Each submit is one `IORING_OP_OPAQUE_OBJ_SEND` with `IORING_OPAQUE_SEND_VECTOR` (never `LAST`) whose `addr` and `addr3` name the vector's entries and frame, the same for every send; the record holds the vector (`DP_REQ_PREPARED`), never a value | as `dp_sendv`: `res` bytes queued, one event. The vector is released with its last send (or `dp_vsend_free`, whichever is later), and its references to the values with it; the copy backend answers `-EOPNOTSUPP` |
| last `dp_value_put` | `ioprio FREE`, `addr` handle; deferred to a list when the SQ is full and flushed by `dp_submit` | ignored result |
| `dp_stat` | `ioprio STAT`, `addr3` → `struct io_uring_opaque_stat{.size = sizeof}`, `len` its size | the structure |
| `dp_conn_close` | `ioprio STREAM_CLOSE`, `addr` token; pending inspects and takes complete `-ECANCELED` | when the close CQE and every request of the connection have completed: the slot is emptied (`IORING_REGISTER_FILES_UPDATE` with -1), `close(fd)`, terminal event |

Registered files. Unless `cfg->no_fixed_file`, `dp_open` makes the ring's table of registered files, sparse, with a slot
for each connection that can be live (the process's descriptor limit, since a connection is a descriptor, at most `DP_FIXED_MAX`,
65,536; a connection beyond the table names its descriptor, slower for each request and never refused), and `dp_conn_open` puts
the connection's socket in a free slot before the backend's first SQE.
From then on the requests that take a file name it by slot with `IOSQE_FIXED_FILE`: `OPAQUE_COLLECT` and `OPAQUE_OBJ_SEND` on
the opaque backend, `RECV` and `SENDMSG` on the copy backend. The `OPAQUE_OBJ` controls (`fd` -1, and the kernel's prep refuses
`IOSQE_FIXED_FILE` on them), `ASYNC_CANCEL` (a `user_data`) and the listening socket's `ACCEPT` do not. The kernel then looks the
file up and lets it go without the `fget` and `fput` a descriptor costs on every request. Three consequences the library
handles: the table holds a reference to the socket, so the slot is emptied before the descriptor is closed at the terminal event
(a closed descriptor alone leaves the peer without a FIN); a request reads the slot when it is submitted, so a slot is emptied only
when no request of its connection is left (the library aborts rather than let one reach the next user of the slot), which is also
what makes a descriptor number that the kernel reuses harmless; and every failure to register (no table, a table refused, a
slot refused, a descriptor the kernel does not know, more connections than slots) leaves the connection on its descriptor, as
before, with `dp_conn_fixed()` saying which. `fb_uring` refuses to measure a run that was to register and did not.

Rules the agent must not relax: tokens and handles are opaque 64-bit
values; the frame structure and the framing copies stay in the request
record until the completion ("retain it through completion"), or, for a
prepared vector, in the vector until the last send of it has completed; a
staged send does not pin a value (E05), so the caller's reference is what
keeps it alive (a `dp_sendv` record pins what it names until its CQE, and a
prepared vector until it is freed and its sends are done); `dp_close` closes every connection, drains the ring and closes
the ring fd, which releases the store (there is no unregister). The copy
fallback and the 256 KiB collection batch are kernel behavior the
library only observes through `copied_bytes`.

### 3.5 Store configuration (opaque)

| Field | Value | Rule from the ABI |
| --- | --- | --- |
| `hard_limit` | `cfg->mem` rounded up to a page | includes headroom and the reply reserve |
| `compact_headroom` | 1/16 of `mem`, at least 4 MiB, page aligned | ordinary capture cannot use it |
| `reply_reserve` | 4 MiB | page aligned, below `hard_limit - compact_headroom`; a floor for framing |
| `high_watermark` | 90% of `hard_limit - headroom - reserve`, page aligned | needs a lower `low_watermark` and a nonzero reserve |
| `low_watermark` | 80% of the same | |
| `max_object_size` | 64 MiB | a default, not a cap: any size up to `INT_MAX`, the kernel's bound (an object's length is an int), is passed on |
| legacy ABI `max_requests` | half the actual CQ | the ring's bound (E08), see 3.1; some older kernels require at most 4,096 |
| automatic compaction | off unless `cfg->auto_compact`; then SET_POLICY | zero rates select `mem` bytes/s, `mem` burst bytes, and `compact_headroom` temporary bytes; nonzero overrides remain explicit |

A store has no count of objects, streams or extents to configure: it is bounded by `hard_limit` (`cfg->mem`) and by its cgroup.
`dp_cfg` has no field for them (it had `max_objects`, `max_streams` and `max_extents`, and `dp_limits` reported `max_objects`); the
kernel's three are passed as 0 (the dev branch ignores them; the next interface drops them). A kernel from before that work
requires them (`opaque.c`: 1 to 16,384, 1 to 1,024, 4 to 65,536) and answers `-EINVAL`: `dp_open` then registers the store once
more with the largest of each, and says so on stderr, for an A/B against an older kernel. If that still fails and the ring allows
more than 4,096 requests, it tries the older ABI's 4,096-request limit, and reports that effective limit on success. No such
limit applies to a kernel that accepts the full CQ capacity. A connection is refused for want of a descriptor and for nothing else.
`dp_stat` carries the store's `extents` (the records it holds: a value is one or more). The reserve of FREE records that `dp_open` makes is
`max_requests` of them, the most the ring has in flight: the FREEs after it take the library's records, which recycle.

A nonzero field in `dp_cfg` overrides the default; `dp_open` returns
`-EINVAL` with a message on stderr when the ABI's alignment and ordering
rules are violated, so misconfiguration fails at startup.

## 4. `okvs`, the store (W2)

### 4.1 Process model

One thread, one ring, multishot accept (`dp_accept`), one `dp_conn` per
connection, IPv4 and IPv6 listeners with `SO_REUSEADDR`. `--workers N`
later: N processes, one ring each, sharing one exported store (ledger
A21) behind `SO_REUSEPORT`.

The accept is armed again on every final event, whatever it carries. `dp.h` says the final event of a multishot
accept carries `-errno`, and it can carry a socket: the kernel ends the request with the socket it has just taken when
the CQ has no room for one more event with `MORE` (`io_accept` in `net.c`). Re-arming only after an error left the
listener dead: the kernel went on accepting into the backlog, okvs never did, and a client that connected got no answer.
That the accept ends this way is **measured** (`okvs/tests/accept_cq_full.c`, a real ring on kc1: a CQ of 64 entries and 200
connections waiting, the accept ended at the 65th with a socket, and the handler that re-armed after an error only left
135 connections unaccepted). That it is the cause of the `stats` query that timed out at 16 MiB in E0 step 3's rerun is
**argued, not measured**: it fits what the run showed (okvs asleep, the connection never seen), but no run has shown a
listener with a Recv-Q, or an accept that ended with a socket, on the testbed; the snapshot below, and the dd4b585f rerun
with it, would. If the ring has no room for the new accept (`-EBUSY`) the loop tries again each turn. `stats` says how often the accept ended and was armed again
(`accepts_ended`, `accept_rearms`) and whether a listener is unarmed now (`accept_unarmed`).

`SIGUSR1` makes okvs print its state to stderr at the next turn (one `okvs-state:` line each for the process, the
listeners, the ring's counters, the store, the recovery and every connection up to 64), and ends a wait in the ring so
that a loop that sleeps wakes for it. `okvs/stall_snapshot.sh PID PORT` records what the kernel says: each thread's wait
channel and stack, the CPU used over a second, the listener's queues, the listen overflow counters, the port's
connections with their timers, and the ring's `fdinfo`; and then, last, it asks for okvs's own state. It is for the run
that stops answering: a harness that times out on okvs runs it at that moment, as root, and keeps the output with the
run. It changes nothing but that one signal. The signal goes last, because it wakes okvs, whose turn reaps CQEs, and the
state to explain is the one before it; and it goes only to a process whose `comm` is `okvs` and whose `SigCgt` has
SIGUSR1, because SIGUSR1's default action ends a process (an okvs built before the state dump, or a PID that something
else has reused). The counters are read with `nstat -asz`: `-az` rewrites the user's history file. The script has a test
(`okvs/tests/stall_snapshot_test.py`, in `run_units.sh`).

### 4.2 Protocol: memcached text first

`memtier_benchmark --protocol=memcache_text` uses `get` and `set`; real
clients use the rest. Lines end in `\r\n`; a bare `\n` is accepted.

| Command | Handling |
| --- | --- |
| `get k1 [k2 ...]`, `gets` | one framed send per hit: prefix `VALUE <key> <flags> <bytes>[ <cas>]\r\n`, body the value, suffix `\r\n`; the last hit's suffix is `\r\nEND\r\n`; with no hit a generated-only `END\r\n` |
| `set key flags exptime bytes [noreply]` | take the value range (or, with `--small`, copy it from the window), check the `\r\n` trailer, publish, `STORED` |
| `add`, `replace` | as set; `kv_publish` with the mode decides `STORED` or `NOT_STORED` |
| `cas key flags exptime bytes cas [noreply]` | as set with `kv_cas`: `STORED`, `EXISTS`, `NOT_FOUND` |
| `delete key [noreply]` | `DELETED` or `NOT_FOUND` |
| `touch key exptime [noreply]` | `TOUCHED` or `NOT_FOUND` |
| `flush_all [delay] [noreply]` | `OK`; a delay is ignored and noted |
| `version`, `verbosity`, `quit` | `VERSION okvs-0.1`, `OK`, close |
| `stats` | `STAT name value\r\n` lines then `END\r\n` (§4.6) |
| `append`, `prepend`, `incr`, `decr` | the data block is skipped, then `SERVER_ERROR unsupported`: a held value cannot be edited or gathered in v9 |
| a value larger than `--max-item` | `dp_skip` of `bytes + 2`, then `SERVER_ERROR object too large for cache` |
| unknown command | `ERROR` |
| malformed line, bad key | `CLIENT_ERROR bad command line format`; the line is consumed |

`noreply` suppresses the success and `NOT_*` replies, not the errors.

### 4.3 Connection state machine

Per connection: `dc` (the `dp_conn`), `off` (absolute offset of the next
unparsed byte), `dec_off` (every byte below it is decided: skipped or taken),
the window (`win`, `win_off`, `win_len`, `win_pos`), the parsed command, the
data offset, the pending value, the queue of replies, outstanding request
count, `closing`.

The window is what the parser sees of the stream: one `dp_inspect` copies what
has arrived, at most `MC_WIN_DEFAULT` (16 KiB) bytes, to `win`, and a *pass*
parses every complete command line in it, not one. The bytes of the lines a
pass has run are consumed together, by one `dp_skip` at the end of the pass.
A connection that sends one command at a time still costs one inspect and one
skip per command; a client that pipelines costs one of each per window.

```
LINE:    the unparsed bytes are win[win_pos, win_len); the next stream byte is at off = win_off + win_pos
         no '\n' in the first 2 KiB:  fewer than 2 KiB unparsed -> dp_inspect(win_off + win_len, win + win_len, room)
                                       (the window is moved down first; it waits for the first new byte, never for the rest)
                                       2 KiB and no '\n' -> queue CLIENT_ERROR, CLOSE
                                       res == 0 (EOF) -> CLOSE
         '\n' at i:                    parse win[win_pos, win_pos + i) (minus a '\r'); line_end = off + i + 1
            get/gets, delete, touch, flush_all, version, verbosity, stats, incr/decr, an unknown or malformed line:
                       run it, queue its reply (§4.4), move past the line, parse the next line of the window
            quit:      move past the line and stop; the replies before it are sent, then CLOSE
            storage:   dp_skip(dec_off, line_end - dec_off) for everything parsed so far and this line; dp_take(line_end, bytes) -> DATA
            skip-data: dp_skip(dec_off, line_end + bytes + 2 - dec_off), the commands before it too; reply after completion -> LINE
         the pass stops at a storage or skip-data command (a later command must see the store after it), when
         the window has no complete line, at MC_PASS_REPS (256) queued replies, and on CLOSE.
         at the end of a pass, dp_skip(dec_off, off - dec_off) consumes the lines it ran; then the replies are staged
DATA:    take admitted and staged (§4.5). The window moves to the end of the block (the bytes it holds of the block are dropped,
         what it holds past it stays). If it holds under 2 bytes there, dp_inspect(win_off + win_len, ...) is staged at once, with
         the take in flight, unless the block could be refused after the take was staged (above the capture allowance or the
         object bound: -EMSGSIZE; above the high watermark: -E2BIG when the take is retried): either is answered by skipping the
         block, which no backend allows over a pending inspect's first byte
         take completed: v (one reference) -> TRAILER
         take failed -ENOBUFS: the store's quota (§4.5): the recovery evicts and the take is retried; refused 64 times in a row, each after
         a step that made no progress, the set is failed (SKIPDATA below); -EMSGSIZE (the library refuses the block's size): skip the block and its trailer, SERVER_ERROR object
         too large for cache, the connection goes on (SKIPDATA); -ENODATA (EOF inside the block): CLOSE, no reply; -ECANCELED:
         the connection is closing; any other failure -> reply SERVER_ERROR out of memory, CLOSE
TRAILER: the window is at the end of the block. One byte that is not the next of "\r\n" -> reply CLIENT_ERROR bad data chunk;
         CLOSE (the stream position is ambiguous). Under 2 bytes -> dp_inspect again, appended to the window (it waits for
         the first new byte). "\r\n": publish v (§4.5), queue the reply, win_pos += 2, off = line_end + bytes + 2 -> LINE
         (the trailer is skipped with the next pass's bytes)
SKIPDATA: a block that is given up on (too large, unsupported, or a set that could not be stored, §4.5): dp_skip of the block
         (alone, for it may name bytes that have not arrived). Too large and unsupported: the skip covers the trailer too, and the
         error reply is queued when it completes -> LINE. A set that could not be stored: the skip covers the block only, the
         state becomes TRAILER, and the trailer is checked as for any set; SERVER_ERROR out of memory storing object is queued
         in place of STORED, and the commands behind it go on -> LINE
CLOSE:   closing = 1; dp_conn_close(dc); on the terminal event: drop references, dp_conn_free, free
```

The window is nonconsuming and its bytes are undecided until the pass's skip.
Undecided bytes hold collection, so the parser never leaves a decision
pending while it waits on something else: every path above ends in a take, a
skip or a new inspect, and the new inspect waits past the bytes already held,
which is what lets collection go on.

A connection does nothing while a skip is in flight or queued, and the skip's completion goes on: the replies of the
pass are sent at once (they do not wait for it), and the next inspect, and a take, are staged from the completion. The
skips of a connection still stack: a pass issues one for each run of bytes it consumed, up to eight in flight, in order;
they name bytes the window holds, so they complete at once on every backend. The skip of a data block that is not kept
may name bytes that have not arrived, and libdp's copy backend takes no other decision while one is pending, so it is
issued alone and the skips behind it queue (queued skips that follow one another are one entry), and the error reply
it holds back is released by that skip's completion and no other's. A failed set's block (DESIGN 4.5) and a discard
that failed `-ENOBUFS` and is issued again use the same queue.

Staging the next inspect, and a take, together with the skip (402d3c43, the *overlap*) saved a round trip through the
ring per command on the named backend (a DISCARD SQE, its CQE, a pass through the loop, then the INSPECT SQE), where the
copy backend has none, and it cost the copy backend 9% on loopback GET at depth 1 (a receive armed in the turn the reply is
sent finds no request waiting and takes the poll path; kc1: 203.3k ops/s serial, 186.0k overlap). It was a switch
(`--skip-order`) until both backends were measured on the testbed at depth 1 (one server core, 64 connections, GET:SET
10:1, three repetitions per cell, 36 runs, no extent pressure; `skiporder-20261104`). Serial minus overlap, ops with its
95% interval: copy +1.0% ± 27% (64 B), +1.5% ± 27% (4 KiB), −2.7% ± 13% (64 KiB); opaque +2.9% ± 13%, +3.6% ± 7.5%,
−0.5% ± 9%; the server CPU per op differed by less than its interval in every cell. Neither order won by more than the
spread, so the overlap and the switch are deleted: the copy backend is the baseline of the paper and must not carry the
cost, and one order is simpler.

Two rules hold, for the copy backend's sake: no skip is issued while an inspect waits (the receive behind it was given
the tail of the buffer, and a skip of bytes that are all here frees the whole buffer at once, which moves the tail under
the receive: the next bytes would be read from the wrong place), and a skip that could not be issued (the ring is full)
goes before the next inspect or take, which wait for it. The first holds because nothing is staged while a skip is in
flight: the inspect of a pass is staged from the completion of the pass's skips.

A window is at most `MC_WIN_DEFAULT` bytes, but a storage command's block is
never copied into it on purpose: after a command whose block is larger than a
line, the next inspect asks for no more than `MC_LINE_MAX` bytes (the same
bytes as before the window existed), so a stream of large values does not pay
a 16 KiB copy per value. `stats` counts the bytes the inspects copied
(`inspect_bytes`).

The trailer is not inspected on its own. It is the first two bytes of the
window at the end of the block, and the inspect that fetches them also fetches
the commands behind it; it is staged with the take, so it is in hand when the
take completes. The trailer's skip is part of the next pass's. A storage
command used to cost two inspects, two skips and a take; it now costs a take
and, in a pipeline, a share of one skip (one inspect only when the window runs
dry). A blind skip of the two bytes would trust the client and save nothing
more; the check stays, and `stats` counts the inspects.

### 4.4 Replies and leases

Every reply goes through `dp_send` on the connection, in protocol order,
including generated-only ones. A command's replies are queued as it runs: the
generated bytes go to a per-connection arena (a hit's `VALUE` header, a text
reply) and a queue entry names them and, for a hit, the value. The queue is
staged, in order, when the pass is over, and all of it but the last reply is
staged with `more` (`MSG_MORE`): the bytes wait in TCP for the send that ends
the batch, which pushes them all, instead of leaving as a segment each. A
batch is the replies a pass queued. The reply to a storage command, which
comes when its take completes, is a batch of its own, and so is a single
command's reply, so no send waits for one that is not coming. If staging
stops on a full ring, the retry ends the batch, and closing the connection
pushes what is held.

For `get`, each hit stages one frame whose request record holds a reference
taken with `dp_value_get(e->v)`; the completion drops it. The index owns
one reference per entry. `delete`, replacement, expiry and eviction
remove the entry and drop the index's reference; the value is freed when
the last send completes. No send ever sees a freed handle (E05), and a
`set` of a key whose old value is still being sent is safe.

### 4.5 Index, eviction, small values

`okvs/index.h` is normative. Open addressing or chaining is the agent's
choice; load factor below 0.75; FNV-1a; the table grows by itself. The
LRU list is intrusive. Expiry is lazy on lookup; `mc_exptime_abs` applies
memcached's rule (0 never, up to 30 days relative, else absolute,
negative expired).

okvs also keeps one record per live value version (the value and how many owners
it has: the index, a trailer in wait, queued hits and sends in flight), found by
the value's address on every get hit and every send's completion, because the
logical bytes and `held_*_bytes` (§4.6) are sums over versions.
The table is open addressing with linear probing and a multiplicative hash,
load under 70%, no tombstones; it starts at the size `--mem` implies
(one version per 4 KiB of it, up to 1,048,576 slots, 16 MiB: a store holds as many versions as its memory allows) and doubles when it fills, in one step (8 ms at
183,500 versions, 16 ms at 367,000, 62 ms at 1.5 million: an `index.c` growth does the
same). It used to be 4,096 chains, too few for the millions of small values `--small` keeps.

**Eviction is by bytes, as memcached does it, on both backends.** A store is bounded by its memory (`--mem`) and by nothing it
counts: okvs has no limit on objects, connections or extents, passes the library none, and the kernel has none to enforce (the
store-limits design of 2026-11-04). What a value costs against `--mem` is what the store holds for it:

- a value in userspace memory (a `--small` value, an empty one, any value of the copy backend) costs its length and
  `MC_COPY_OVERHEAD` besides (below);
- a value the kernel holds costs what the kernel's store charges for it, a page and a record for each page it spans and its slot:
  `pages * (4096 + 89) + 56`, with `pages = len / 4096 + 1` (a part page at the ends; E0 measured 1.00 pages of backing for a value
  of 64 bytes and 2.00 for one of 4 KiB). A value of 64 bytes costs 4,241, 66 times its length. The kernel charges the records and
  the slot to the store (K1, K2 of the design), so `backing_bytes` counts them.

The number of pages is the model's: the NIC decides how the bytes of a value arrive (E0 measured 19.8 to 20.1 pages of backing for a
value of 64 KiB, where the model says 17), and a store that compacts holds less than its pages. So the model is scaled by what
the store says of itself: `charge_scale` is `backing_bytes` less the framing in flight against the model's charge for the values the
kernel holds, in per mille, between 1 and 64,000. **The charge errs high** (less capacity, never a stall):

- *Before a reading* the scale is 1250, above every factor E0 measured on virtio-net (1.18 for values of 64 KiB, 1.09 for 1 MiB, 1.05
  for 16 MiB, 0.98 for 64 bytes). A first fill of any size is evicted at okvs's watermark with the kernel's backing under its limit;
  at a scale of 1000 it went past the limit before okvs evicted.
- *Where it is read* is okvs's own: at every recovery step, and on a schedule, after a sixteenth of the high watermark in
  kernel-held values has been published since the last STAT it asked for. A client's `stats` reads nothing and moves nothing: the
  harness's `stats` at the start of a measure phase used to change the charge, and the next publish evicted.
- *What it reads* leaves the takes in flight out of the model: the kernel's count has the pages they have captured, and counting them
  in full made the reading low by the pages they had not captured yet, so that the store admitted what the kernel could not hold.
  Left out, the reading is high by the captured pages (a few takes among many values), and by the prefix a failed take keeps until it
  is staged again: the side the charge errs on.
- *When it is refused*: with FREEs pending (the backing holds the values okvs has dropped), and with the backing above the capture
  limit, which capture never reaches: what is above it is a drain's copies (K1 charges a split, an inspect's copies and a take's vector
  with no check), and they are not the values'. The scale stays what it was until the next reading.
- *The least a value costs* stays its bytes and its slot: a page-backed value cannot cost the kernel less. With the start scale and
  the readings above, no value of any size sits on that floor (a value of 16 MiB costs 1.25 or 1.05 times what the model says,
  17.2 MB, and its bytes are 16.8 MB) until a reading says the store compacts.
- *The test of a block that cannot be refused later* (the inspect that goes beside its take, N1) is made at the worst scale okvs may
  hold before a reading, 1250 or the scale if it is higher, so that a scale that rises does not refuse a block it let go ahead.

**The copy backend takes the whole of `--mem`, with no watermark band.** It holds its values in userspace memory, as memcached does (`-m`)
and redis (`maxmemory`), and has no kernel store to keep a band for. It evicts when the charged bytes (a value's length and the
`MC_COPY_OVERHEAD` of 320 that a value in userspace memory costs) would exceed `--mem`: a set that would take the charge over it evicts
the least recently used entries it needs, and no more, and nothing is evicted before that. A store filled to `--mem` holds within one
value of it in charged bytes before it evicts (`copy_capacity.py` checks it on a real library: 812 values of 10,000 bytes in 8 MiB, and
8,768 bytes short of `--mem` when the first eviction came). okvs's high and low watermarks (`high_watermark` and `low_watermark` in
`stats`) are both `--mem`, and a take reserves the charge the value will have, the overhead included, so that the charge does not rise
when it completes. So that the library does not decide first, its own limits are put out of the way (`okvs_dp_cfg`): a headroom for
compaction and a reserve for replies of a page each, which makes its allowance `--mem` less two pages (a take is parked, and a value
made forwarding-only, only past it), and its watermarks at the top of the allowance. With the library's defaults the allowance was 50% of
`--mem` at 16 MiB, 87.5% at 64 MiB and 93.4% at 1 GiB (a headroom of mem/16, at least 4 MiB, and a reserve of 4 MiB), and a store of
8 MiB or less was refused. `--reply-reserve` and `--watermarks` are the named store's and are not passed to the copy backend (okvs says so on
stderr). This is a change against the campaigns before it: the copy backend evicted at 90% of `--mem` down to 80% on every tree before
91cb28df (and would have evicted at 79.7% down to 70.3% from 91cb28df until this change, never run), so `okvs:copy` holds more at the
same `--mem`: between 1.1 and 1.25 times what it held. The paper compares `okvs:copy` with `okvs:opaque` and with memcached; against
memcached the rule is the same (`-m`), against `okvs:opaque` it now is, up to what a value really costs on each (the named backend evicts against the capture limit, the
next paragraph, and charges the model of the store).

**The named backend evicts against the store's capture limit, with no band.** It is the counterpart of the copy backend's rule: a set
that would take the charge over the capture limit evicts the least recently used entries it needs, and no more; nothing is evicted
before. The capture limit is what the library calls its allowance: `--mem` less the compaction headroom and the reply reserve, the two
reservations that keep part of the store from capture. What a value of the two backends costs differs by what it really costs and
nothing else: the pages it does not fill, its records and its slot on the named backend (§4.5 above), the 320 bytes of its entry
on the copy backend. okvs used to leave a fifth to a quarter of the store unused: the library's defaults keep mem/16 (at least 4 MiB)
and 4 MiB, the kernel's forwarding watermarks were at 90% and 80% of what was left, and okvs worked half a band under them (79.7% of
`--mem` at 16 GiB, 79.4% at 1 GiB, 74.4% at 64 MiB). Those limits were for a store of values forwarded once and not kept, and of records
that the store drained within the limit; neither is okvs's.

- *The watermarks* are the kernel's forwarding watermarks: from the high one a take starts forwarding-only, and its values are not
  compacted. okvs keeps its values and serves each many times, so they do not apply, and are put at the top of the capture limit, a
  page apart (the highest the kernel takes: it refuses a high watermark above the capture limit). Nothing is marked forward-only, and
  no mode of the kernel's is entered, before the store is full; the kernel's pressure event remains the backstop for a store that is.
  `--watermarks HI,LO` asks for others, for an experiment on the mode: the kernel's, and okvs's own thresholds then (it evicts down to
  LO once the charge passes HI). The forwarding-only entries that such a mode leaves are evicted first, the oldest first, from a list
  of their own, O(1) for each victim.
- *The reply reserve* is the room of the framing of the replies in flight. A reply's frame (its header and suffix, and a value that
  okvs keeps in its own memory, a `--small` one, which libdp copies into it) is allocated by the kernel when the send is staged,
  charged by the allocator's size class against the capture limit while there is room there and else against the reserve, and given
  back when the send completes. A send that fits in neither fails `-ENOBUFS`, its reply is lost and the ones behind it may have gone,
  and the connection can only be closed. So okvs stages no reply whose frame does not fit (review 5, S1): it counts the classes of the
  frames it has in flight (an upper bound of what the kernel charged, whichever of the two it took; the next power of two, which is
  the allocator's class or at most a third more), stops a flush when the next frame would take the count over the reserve, as it does
  at `-EBUSY`, and goes on when a send completes; a frame alone is always staged. The reserve is for what the library can have in
  flight: 8,192 requests (half the CQ of 16,384, erratum E08; `dp_limits().max_requests` says it) of 512 bytes, the frame of a hit
  of a kernel-held value (the header with the longest key, 314 bytes, and its suffix of 7, in the 512-byte class): 4 MiB, which is
  also the library's default, so no such hit ever waits. A `--small` value travels in its frame, and has fewer in flight (512 of
  8 KiB at `--small 4096`, 64 of 64 KiB at the most, the others wait); a `stats` reply is one frame of 16 KiB. The reserve is 6.25%
  of a store of 64 MiB, 0.4% of 1 GiB and 0.02% of 16 GiB. `--reply-reserve` sets another, not less than the largest frame okvs
  sends (okvs refuses it: 16 KiB, or 64 KiB with `--small` above 16 KiB). `frame_waits` and `frame_bytes_inflight` in `stats` count
  the flushes that stopped, and say what is in flight. A client that does not read holds the frames of its sends in flight, and with
  `--small` frames a few such clients can hold all of the reserve: the replies of the others then wait for room, as they would for
  any, and are not closed.
- *The compaction headroom* is the room, above the capture limit, of a compaction's copy. The kernel charges the records that drain
  the store (a split, an inspect's copies, a take's vector) without a limit (K1, ddb917564), so they do not need it: it is for the copy
  alone. Automatic compaction copies one object at a time (one dispatcher, one slot compacting), and charges for the pass all
  together before it copies: the object's pages, a block of one chunk (128 bytes) for each destination unit, and the units' vector
  (16 bytes each, and 8 for each 16 units, in an allocation of the allocator's size). In units of 64 KiB, which the host gives when it
  can, that is 144 bytes in 64 KiB, 0.22% of the object. A unit is allocated without retrying, and a fragmented host gives smaller ones,
  down to single pages; the reservation covers the units it expected, each unit beyond them pays its own block out of the store's
  room, and the copy fails `-ENOBUFS` if that is not there, after it has copied part of the object (review 5, S4). Into single pages
  the blocks are 1/32 of the pages and the vector 1/256, which the allocator's size class may double: 1/32 + 1/128 = 1/25.6. The
  charge must fit between the store and the hard limit less the reserve, or the copy is refused and tried again a second later. So the
  headroom is the pass over the largest object that compaction takes, at the worst the host can make of it: its pages, 1/25 of
  records and a page, and the policy's ceiling (`compact_max_temporary`) is that object's pages, so that nothing larger is chosen.
  The largest object is the largest value okvs holds (`--max-item`, 16 MiB) and not more than a sixty-fourth of the store, since the
  store pays the headroom whether a copy is running or not: 1 MiB at 64 MiB, 16 MiB from 1 GiB. `--compact-max` sets the object.
  Without compaction no pass runs, and the headroom is a page, the least the library takes.
- *What is left of `--mem` for capture* (the capture limit; `capture_limit` in `stats`, and `libdp/tests/okvs_limits_table.h` has the
  bytes, which `named_limits.c` checks against okvs and the library, and `config.c` against `dp_fill_cfg`):

  | `--mem` | 64 MiB | 128 MiB | 256 MiB | 1 GiB | 4 GiB | 16 GiB |
  | --- | --- | --- | --- | --- | --- | --- |
  | without compaction | 93.74% | 96.87% | 98.44% | 99.61% | 99.90% | 99.98% |
  | with `--compact auto` | 92.11% | 95.25% | 96.81% | 97.98% | 99.50% | 99.87% |
  | the library's defaults (the capture limit, before) | 87.5% | 90.6% | 92.2% | 93.4% | 93.7% | 93.7% |
  | where okvs evicted (half a band under them, before) | 74.4% | 77.0% | 78.4% | 79.4% | 79.6% | 79.7% |

  The usable capacity of a backend is what it holds of that: `apps/okvs/tests/capacity_table.py` prints it from the `stats` of the
  runs of a campaign (items x size, `backing_bytes`, `logical_bytes` against `--mem`).
- *A block larger than okvs's high watermark* is admitted alone while it fits the capture limit, which is now the high watermark: a
  block that does not fit it is refused.

Not counted: okvs's own memory for a kernel-held value (its entry, its handle and its slot in the table of versions, about 250
bytes), which is not in the kernel's store; and for a store of mixed sizes the scale is one for all of them. **The scale has not
been read from a kernel with K1 and K2: the fake's STAT is what tests it.**

The occupancy is that charge summed over the values stored, leased by a send or awaiting a trailer, plus the reservations of the
takes in flight (a reservation is made once, when the take is staged, with the charge the value will have when it completes, and
becomes the value's charge then). Admission, immediately before a take is staged; a block here is its charge (1 MiB less 100 bytes
is 257 pages on the named backend, more than a store of 1 MiB, and its bytes and 320 on the copy backend):

- the block fits under the high watermark with the occupancy (`--mem` on the copy backend): the take is staged;
- it does not: okvs evicts least recently used values, what the need requires and at most one `--evict-batch` of their charge (bytes, not a
  number of values: a store of 64-byte values frees a mebibyte in a thousand victims) in a turn, and a block not larger
  than the high watermark waits (nothing staged, nothing reserved); a release re-admits it, and the loop evicts again. It does not
  wait for ever (O4, `quiet_probe.py` on the named backend: 239 values of 1 MiB pinned by two clients that never read, the set
  unanswered for 5 s, with nothing staged, the kernel not stalled and the recovery never started): when 250 ms have passed since
  the bytes the block is short of room by last went down (a send that completes, an entry evicted whose value no send holds; each new
  low starts the count again, and a churn of small sets beside it that takes every release does not: its shortfall stays), the wait
  is over, the set is failed as the recovery fails its sets (the block skipped, `SERVER_ERROR out of memory storing object`, the
  connection kept: `admission_giveups`, and `pressure_sets_failed`); memcached would have answered at once.
  The loop's blocking wait has a deadline while a block waits (the timed wait of §4.5, 2 ms), so that a quiet server takes the turn
  that looks at the clock;
- a block larger than the high watermark does not wait: it is admitted when the occupancy and the block fit the capture limit after that
  pass of eviction (what the kernel can hold; the library's allowance, `--mem` less two pages, on the copy backend), so at most one such
  block at a time, and refused `-E2BIG` when they do not. A block larger than `--mem` is always refused;
- a refused block is skipped whole and answered `SERVER_ERROR object too large for cache`, as is a block the library refuses
  (`-EMSGSIZE`). Those are the store's only refusals, and they are for size.

After a publish okvs evicts ahead of the next set when the stored charge is over the high watermark, down to the low one (on the copy
backend the charge is never over it: a set evicts what it needs before it is staged). A value
whose entry is evicted while a send holds a reference is freed when that send completes, so eviction may not free memory
immediately: the loop evicts again when the occupancy says so.

**The kernel's pressure event is the backstop.** The charge is okvs's own count of what the store holds; the kernel's
`backing_bytes` (`dp_stat`, against `dp_limits.capture`) is the fact. When the store is nearly full all the same, a take fails
`-ENOBUFS` or the collector reports a stall with a pressure event, and the connection is *stalled*: okvs evicts least recently
used values, one `--evict-batch` in a turn of its loop (while the kernel's store is what is short, on the named backend the least
recently used the *kernel* holds: a copy in okvs's memory frees none of the store, and goes only while okvs's own charge is over the
low watermark; when only the charge is short, any entry, in the order of the LRU), until the stat's backing plus what the connection needs
(`dp_capture_need`: on the named backend a page and the 4 KiB block that goes with it when the stream has none, as the kernel's collector waits for
both; on the copy backend the parked block) and a margin fits in `capture`, and collection resumes by
itself. The event does not repeat (the kernel coalesces it per offset, and libdp drops a repeat), so okvs keeps recovering by
itself, one bounded step a turn, until the stalled connection moves; with no entry it may evict, the loop waits for an event and
does not go round. The step is made against the stat's backing (framing
included), not the index's bytes: leases can hold the occupancy above the low watermark while the index is empty, and tiny values
retain whole pages.

The margin (named backend; 64 KiB, or a thousandth of `capture` when that is more) is there because a compound page widens the
collector's wait to its own size, which the library does not know, and because the backing moves between the stat and the collector's
own check: a step that ends a stall always leaves the waiting collector room to be let in, where a stall judged over by the page alone
left a collector waiting for a block that did not fit (it had reported that offset once and never again, so nothing woke it). The
backing can be above `hard_limit` while a drain is in flight (the kernel charges a split, an inspect's copies and a take's vector with
no check against the limit): that is a store that is behind, not one over a budget, and okvs computes no amount as
`hard_limit - backing`.

**What counts as no progress, and what is waited for.** A recovery step makes progress when it evicts, or when the backing is lower
than it has been since the recovery began. It waits when FREEs are pending (the backing still holds the values okvs has dropped, and a
step now would evict for bytes that are on their way back) and, with nothing to evict, when a send, a stream closing or a set being
given up is on its way to releasing something. Every bound below is in steps that made no progress, 64 in a row, and never in loop
turns: a request that is staged again at once fails again in the same turn.

- *FREEs pending.* The step waits until they are done, as long as one more completes in each of the 64 steps (the loop wakes when a
  FREE completes). A FREE that does not (a client that does not acknowledge a zero-copy send holds it) does not stop the recovery for
  ever: after 64 steps in a row that saw none complete, the step goes on without it, on the stat as it is.
- *The last resort,* when nothing is left to evict and nothing is on its way to releasing something, and one connection at a time (what
  a failure frees may be what the others wait for). A stalled set whose take is not in flight (it was refused and is held, or waits for
  admission) is given up, the largest block first: its block is discarded (the prefix the kernel kept goes with it), its trailer is
  checked, and the client gets `SERVER_ERROR out of memory storing object`; the connection goes on (`pressure_sets_failed`). A stalled
  connection with a take in flight is closed (`pressure_conns_closed`): libdp cannot cancel a take, and closing the stream is the one
  way to free what it holds. A send that completes, or a value that is freed, makes room and ends the stall without either.
- *A refused take is held while the recovery waits* (review 5, S3). A take that fails `-ENOBUFS` was staged again at once; with the
  recovery waiting, the kernel's collector deferred it, with no event, and it was in flight: when the wait ended with nothing made, the
  only thing left was to close the connection, where the set could have been failed. Now the take is held, not staged, and so failable.
  A recovery step stages it when it finds the room for it (the stat's backing and the stall's need and margin fit the capture limit),
  and not on the events of the other connections, which would stage it into the same wait; and the last resort fails the set when the
  wait ends and the room has not come.
- *What it waits for* is the work that releases something: a send in flight (its value is put when it completes), a closing stream, a
  set being given up (its prefix goes with its discard). A take in flight that is not stalled, or a value that awaits its trailer,
  releases nothing, and is not waited for: a client that sent a `set` line and no data held the last resort back for every stalled
  set. A send that a client does not read is waited for 64 steps that saw the backing no lower, and then the stalled set is given up.
- *A quiet server* (review 5, S2). The steps are turns of the loop, and a turn comes with an event: with one set stalled at the top, one
  client that has stopped reading a large get and nothing else, the loop blocked in the ring for as long as that client did not read,
  possibly for hours, and the 64 steps were never taken. While the recovery waits on a count (its last step answered `REC_WAIT`: FREEs
  pending, work on its way, a STAT that failed) the loop's blocking wait ends at a deadline, 2 ms after it began, and the turn after
  it takes a step: 64 of them, 128 ms, end a wait that a busy server's turns end in microseconds. An event ends the wait at once. The
  deadline is a one-shot timer signal (`CLOCK_MONOTONIC`, this thread) around `dp_reap_interruptible(wait)` (`recovery_reap`): the wait
  stays in `io_uring_enter`, where completions wake it (`poll()` on a DEFER_TASKRUN ring is not woken by a completion, and `tests/tick_wait.c`
  measures that again), the signal handled before the wait began is seen as its flag and cannot be lost, and the timer is armed for
  that wait only and disarmed after it, so a server whose recovery is not waiting has the loop it had. Without a timer (`timer_create`
  failed: okvs says so) the wait is a look at the ring and a sleep of 0.5 ms. `dp_reap_until`, which `REAP_UNTIL.md` keeps out of
  experiments, is not used.
- *A take refused again and again* gives its set up (`pressure_take_giveups`, and `pressure_sets_failed`) after 64 refusals in a row,
  each after a step that made no progress; a refusal after which the step evicted starts the count again, and one while FREEs are
  pending does not count, and never gives the set up.
- *An inspect or a discard that fails `-ENOBUFS`* on the named backend is not an error of the connection: it needed a record of the
  store's (an inspect's snapshot of the extents its range spans, a discard's split of the one where its range ends), and the store was
  above `hard_limit - reply_reserve`, which capture never reaches. A recovery step runs, a discard that failed goes back to the front
  of the skip queue, and the request is staged again, but not while the step waited or FREEs are pending: when something has
  happened (a completion, a FREE done), and not before. After 64 refusals in a row, each after a step that made no progress (nothing
  to evict, no FREE pending, nothing on its way), the request waits for an event the same way, and is staged again at each one
  (`pressure_retry_waits` counts the times). **The connection is not closed**: a live client is not closed because the store has
  nothing to give, and it used to be at the 65th refusal (and, with FREEs pending, after 64 loop turns: a GET client whose window
  inspect met a full headroom, compaction's copies, vectors, split records, framing). `pressure_inspect_retries` and
  `pressure_discard_retries` count the requests staged again. *Whether it can happen:* the kernel of the store-limits work charges
  an inspect's copies and a discard's split without the limit (K1, ddb917564, "charge what draining and publishing need without the
  limit"), and neither is refused `-ENOBUFS` for room; only the kernels before it are, and for them this is the answer. A failed
  discard that finds two skips already queued is still closed (the queue has no room to put it back), and so is the copy backend's
  `-ENOBUFS` on an inspect, which is a full buffer: a line longer than `rx_buf` that does not end.

*Why the kernel does not stall for good* (argued from the kernel's code, not measured on the new kernel): capture stops only at the
receive limit; every uncharge wakes the waiters; okvs's eviction uncharges; and a retried take waits in the kernel's queue and is
woken like the first. A take that nothing wakes needs a store full of what no FREE of okvs's can drain, because the sets in flight
hold it; with bytes, admission reserves the in-flight sets' bytes under the high watermark, so what is in flight fits and what is
stored can be evicted.

`--small T` (default 0, which is every value taken, as before): a value of at
most `T` bytes is kept by copy in okvs's own memory, on either backend. The
window that parsed the line already holds the block (it is copied by the same
inspect), so the command is run from the window: `malloc`, `memcpy`, and
`dp_value_from_buf` wraps the buffer; no take, no read, no FREE, no kernel
object, no extent. The line, the block and the trailer are consumed by the
pass's one skip, and the sets that follow in the window run in the same pass,
so a pipeline of small sets costs no request of its own and its replies leave
as one batch (§4.4). If the window does not hold all of the command yet the
connection asks for more bytes and parses the line again (the window's room is
`MC_LINE_MAX + T + 2` at least); a wrong first trailer byte is an error without
waiting for the second. A zero-length value is a copy as it always was. Its
replies are generated-only frames (the backend copies the bytes into the frame
on the named backend), so `T` is at most 32 KiB (the frame limit, 64 KiB, with
the largest header and suffix). `--rx-buf`, if given, must hold a line and `T`.
The first cut of this section read the value with `dp_read` after a take; that
costs a take, a read and a FREE and a kernel object that lives for the moment.

What the threshold buys: a value below it costs no request, no kernel object and no
page (E0 measured 1.00 page of backing for a taken value of 64 bytes), so a store of many
small keys holds more of them per byte of `--mem`; and the small value's request
is the cheapest the server has.

`--mem` counts what a copy costs, not only its payload: a value in userspace memory (a `--small` value, an empty one,
any value of the copy backend) is charged `MC_COPY_OVERHEAD` (320 bytes) beyond its length. It also costs a `dp_value`
(80 bytes, 96 with the allocator's header), a `kv_entry` with its key (about 130), the buffer's header and rounding
(16 to 32), a slot in the table of versions and one in the index's buckets. Measured on kc1 as the growth of okvs's
resident set per value (300,000 values, copy backend, `--small 32768`): 314, 363 and 811 bytes for values of 8, 64 and
512 bytes, 300 to 306 beyond the payload; before this, 64-byte values were counted as 64 and a store held five times
its `--mem`. The overhead is in `logical_bytes` and in the watermarks (`kv_charge`); `bytes` stays the payload. What it costs: the bytes are copied twice by
the library (once into the window, once into the value buffer) and again into
the frame on every get on the named backend. `T` is the crossover the paper
reports; it is chosen from the request-response test (E1) and then frozen.
`stats` says where the live bytes are: `held_ref_bytes` (taken) and
`held_copy_bytes` (small and empty values) add up to `logical_bytes`' live part,
and `small_sets` and `small_bytes` count the copies made.

### 4.6 Statistics and options

`stats` returns `STAT name value` lines and `END`. Every value is a decimal integer except `backend`. A *counter* only
grows; a *level* is the state now. Differences of two `stats` are what an experiment reports.

| Stat | Kind | Meaning |
| --- | --- | --- |
| `pid`, `uptime` | level | the process id; seconds since start |
| `curr_connections`, `total_connections` | level, counter | open connections; connections accepted |
| `cmd_get`, `cmd_set`, `cmd_delete` | counter | commands received: get/gets (one per command line, not per key); set/add/replace/cas/append/prepend; delete |
| `get_hits`, `get_misses` | counter | keys found and not found by get/gets |
| `bytes_read`, `bytes_written` | counter | stream bytes okvs consumed (skipped or taken); bytes the completed sends queued to TCP |
| `frames_more` | counter | sends staged with `more` (`MSG_MORE`): replies whose bytes TCP held for the next one. `frames - frames_more` is the number of pushes |
| `small_threshold` | level | `--small T` as given (0: off) |
| `small_sets`, `small_bytes` | counter | stores of a value kept by copy (`--small`), and their bytes |
| `held_ref_bytes`, `held_copy_bytes`, `held_overhead_bytes` | level | the live value bytes by where they are: taken (by reference on the named backend, in the library's buffers on copy) and copied into okvs's own memory (`--small` and empty values); and what the values in userspace memory cost beyond their bytes (`copy_overhead` each). Their sum is the live part of `logical_bytes` |
| `copy_overhead` | level | the bytes charged to a value in userspace memory beyond its length (320) |
| `inspect_bytes` | counter | bytes the window inspects copied to userspace. Against `bytes_read`, what parsing costs in copies; large values are taken, not inspected, so it stays near the command lines |
| `curr_items`, `total_items`, `bytes` | level, counter, level | entries in the index; stores that succeeded; the sum of their value lengths |
| `logical_bytes`, `logical_versions` | level | okvs's own accounting: the charge (§4.5: the bytes with the overhead of the values in userspace memory, the model's charge for the values the kernel holds) and number of distinct value versions that are indexed, leased by a send or awaiting a trailer, plus the reservations of takes in flight |
| `charge_scale`, `charge_reads`, `charge_kernel_bytes` | level, counter, level | the scale of the model of what the kernel's store charges for a value it holds, per mille, as the last reading of the STAT set it (1250 until the first; 1000 is the model as it is), and the readings made; and the charge of the kernel-held values by the scale (§4.5) |
| `mem_budget`, `capture_limit`, `compact_headroom`, `reply_reserve` | level | `--mem`; the library's capture limit for it, which is `--mem` less the other two: the compaction headroom and the reply reserve (§4.5; the copy backend's are a page each) |
| `store_high_watermark`, `store_low_watermark`, `high_watermark`, `low_watermark` | level | the watermarks of the store (the library's: the kernel's, at the top of the capture limit, on the named backend) and okvs's own: the capture limit on the named backend, `--mem` on copy (§4.5) |
| `forward_only_sets`, `forward_only_items` | counter, level | takes that completed forwarding-only (the kernel was in LOWMEM when they started), and the entries that are now |
| `version_slots`, `version_grows` | level, counter | okvs's table of live value versions (§4.5): its slots and the times it doubled |
| `evictions` | counter | entries the LRU removed for room |
| `pressure_sets_failed` | counter | sets answered `SERVER_ERROR out of memory storing object`: given up when nothing could make room, and after their take was refused 64 times with no progress between (§4.5) |
| `pressure_conns_closed` | counter | connections closed by the last resort alone: a take in flight that nothing could complete (§4.5) |
| `pressure_inspect_retries`, `pressure_discard_retries` | counter | inspects and discards that failed `-ENOBUFS` and were staged again |
| `pressure_retry_waits`, `pressure_take_giveups` | counter | refused inspects and discards that waited for an event, and sets failed, after 64 refusals in a row each after a recovery step that made no progress |
| `pressure_wait_steps` | counter | recovery steps that waited for FREEs or for work on its way to release something (§4.5) |
| `admission_giveups` | counter | sets failed because their wait for room had 250 ms with no progress (§4.5): also in `pressure_sets_failed` |
| `frame_waits`, `frame_bytes_inflight` | counter, level | flushes that stopped because the next reply's frame would not fit the reply reserve with the frames in flight, and the classes of those frames now (§4.5; opaque backend) |
| `accepts_ended`, `accept_rearms`, `accept_unarmed` | counter, counter, level | multishot accepts that ended (every final event, §4.1); the times an accept was staged (**the first arm of each listener included**: in a run where no accept ended, `accept_rearms` is the number of listeners, 1 or 2, not 0); listeners that are unarmed now (the ring had no room: tried again each turn) |
| `stat_errors` | counter | `dp_stat` calls that failed (in `stats` itself, whose store lines then say 0, in the recovery and in the schedule that reads the scale) |
| `inspects`, `takes`, `skips`, `reads`, `frames`, `frames_generated`, `pressure_events` | counter | libdp's `dp_counters`: requests staged of each kind; sends staged (all, and with no value); pressure events seen |
| `backing_bytes`, `copied_bytes`, `compacted_bytes`, `framing_bytes`, `objects`, `extents`, `memory_mode` | level, counter, counter, level, level, level, level | libdp's `dp_stat`. opaque: the store's charge (framing included), the bytes capture copied (a byte held by reference is not in it), the bytes compaction moved, the framing snapshots in flight, objects, the records the store holds (a value is one or more: the records per value are this over the objects), 0 normal or 1 lowmem. copy: the bytes held, the bytes copied into values and inspect buffers, 0, the prefix and suffix bytes of the sends in flight, values alive, 0 (no records), 0. `copied_bytes / bytes_read` is the copied fraction the experiments report |
| `bytes_held` | level | libdp's sum of the lengths of the live values (a `dp_take` result, a `dp_value_from_buf` value): what okvs holds, by reference on opaque, in buffers on copy. Against `copied_bytes`, the share kept without a copy |
| `values_created`, `values_released` | counter | `dp_value` records made and freed; their difference is the number alive (handles on opaque) |
| `sqes`, `cqes`, `enters`, `submits` | counter | the ring's own: SQEs staged, CQEs reaped, `io_uring_enter` calls, and library submissions that sent at least one SQE. Everything libdp does counts, accept and FREE included. Divide by the commands for the per-request cost |
| `backend` | level | `opaque` or `copy` |

```
okvs --backend copy|opaque --port 11211 [--bind ADDR] --mem BYTES [--small T]
     [--reply-reserve BYTES] [--watermarks HI,LO] [--compact off|auto] [--compact-max BYTES]
     [--evict-batch BYTES] [--rx-buf BYTES] [--max-item BYTES] [--workers N]
```

`--mem` is the budget. On the copy backend it is the whole of it, in charged bytes (§4.5): nothing is evicted before a set would take the
charge over it. On the named backend it is the size of the store, of which okvs uses the capture limit: `--mem` less the reply reserve
(`--reply-reserve`, 4 MiB) and the compaction headroom (a page, or the pass over `--compact-max` with `--compact auto`), §4.5.
`--compact-max` is the largest value that compaction copies (default: `--max-item`, and not more than a sixty-fourth of the store).
`--watermarks HI,LO` are the kernel's forwarding watermarks and then okvs's own thresholds, for an experiment on the mode. The copy
backend ignores all of them and says so on stderr.

## 5. `obench`, the benchmark tool (W4)

Same library, one binary, roles `client`, `server`, `relay`; test by
flag. Messages carry an 8-byte little-endian length prefix; `--fixed N`
reads fixed ranges instead (the TCP-split shape, no framing).

| Test | Client | Server or relay loop in `dp` calls |
| --- | --- | --- |
| `stream` (T1) | sends messages of size S on F flows for D seconds | inspect the prefix, take the body, then put it (`--mode object`), skip it (`--mode discard`), or `dp_read` it in 64 KiB pieces (`--mode consume`) |
| `maerts` (T2) | receives | one value per size taken once at warm-up, sent repeatedly with `dp_send`; `--compact` runs COMPACT on it first |
| `rr` (T3) | 16-byte request {8, size}; waits for the reply; depth P | inspect the request, `dp_send` a frame with the held value of that size |
| `fwd` (T4) | as stream | take, then `dp_send` with `last` to the backend connection (`--backend-addr`) |
| `hold` (T5) | as stream | take; keep a share `h` (`--hold-share`) in a FIFO up to `--hold-budget`; put the oldest |
| `fanout` (T6) | one source plus N receivers (`--receivers N`) | take once from the source; `dp_send` to every receiver; `--slow K` makes receiver K read slowly |

Warm-up: the client's first message on each connection carries the
value the server holds for `maerts` and `rr`. Output at the end, one CSV
line per role: `test,backend,mode,size,flows,depth,secs,bytes,msgs,
inspects,takes,skips,reads,frames,sqes,cqes,enters,copied_bytes,
backing_bytes`; the client adds throughput and, for `rr`, latency p50,
p99 and p99.9 in microseconds with open-loop pacing (`--rate`). CPU, the
user/kernel/softirq split and cycles per byte come from `perf stat`
around the server, run by the W6 scripts.

## 6. Tests

`libdp/tests/dp_echo.c` (W1, run by W3 in the guest): an echo server on
the stream interface (inspect the 8-byte header, take the body, send one
frame with the header as prefix, the body, `last`) and a client in a
forked process using plain sockets. Cases, each a flag: `--pipelined`
(100 messages in one write), `--split` (headers and bodies written in
random pieces with pauses), `--large` (1 MiB to 32 MiB), `--eof-mid`
(the client closes inside a body: the take fails, then EOF, then close),
`--order` (ten frames admitted before any completes; the client checks
order), `--many` (512 connections), `--pressure` (a store of 8 MiB fed
faster than the server releases; expect pressure events and resumption).

`okvs/tests/mc_test.py` (W2), plain sockets, `--start CMD` launches the
server:

1. set then get, byte-exact, for 1, 2, 1023, 1024, 1025, 4095, 4096,
   4097, 65535, 65536, 65537, 262143, 262144, 262145 (the collection
   batch), 1 MiB, 8 MiB and `--max-item` bytes; random contents.
2. Multi-get with hits and misses in one command; `END` placement.
3. Pipelining: 100 `set` then 100 `get` written in one `send`; replies in
   order.
4. Split headers: commands written in pieces with pauses, including a
   split inside the `\r\n`; a value whose last two bytes arrive late.
5. `noreply` on set and delete; `add`, `replace`, `cas`, `touch`, expiry.
6. Replace while a large get is in flight to another client (lease).
7. `delete`, `flush_all`, `version`, `quit`; malformed lines; an unknown
   command; a bad trailer (expect `CLIENT_ERROR` and the close); an
   oversized value (expect the skip and `SERVER_ERROR`).
8. 512 connections each doing one set and one get; one slow reader that
   never reads its reply while the others continue.
9. Memory: fill past `--mem`, check evictions in `stats`, hits after
   eviction, and that `backing_bytes` stays within the budget.
10. Differential: the same script against real memcached (`--port` of a
    running memcached; skips the `stats` names memcached lacks).

`okvs/tests/run_guest.sh` (W3) boots a guest with the v9 kernel (UML
now; the KVM path once QEMU exists), copies the static binaries and the
test in, runs `dp_echo --backend opaque` and `mc_test.py` against
`okvs --backend opaque` over the guest's loopback, and reports pass or
fail with the logs. A functional environment, not a measurement.

## 7. Risks and questions for the implementation side

- **The store's caps** (16,384 objects, 1,024 streams, 65,536 extents on the kernels before the store-limits work) are gone from
  okvs and libdp, which pass the kernel none and count none: a store is bounded by `--mem`. They are gone from the kernel on the
  dev branch only when its K1 and K2 (extent records charged to the store; segmented tables) are merged. libdp registers a
  store with 0 for the three; a kernel from before that refuses (`-EINVAL`) and libdp registers it again with the old maxima, once,
  saying so. Not measured on the new kernel yet.
- **EOF and error results** of the collector's terminal CQE: the library
  maps `res 0` to EOF and negative to error; confirm.
- **Trailer check** cost per storage command (§4.3).
- **Frame limits**: prefix plus suffix at most 64 KiB; a multi-get with
  thousands of keys is many frames, which is fine; small values are
  bounded by it.
- **CQ sizing** against the pressure CQE (E08): ordinary request admission
  stops at half the CQ; this headroom does not prevent a multishot operation
  from filling the CQ.
- **Copy-backend parity**: plain RECV and SENDMSG first; the optimized
  rows (multishot, provided buffers, SEND_ZC) before any figure.
- **The guest**: how the v9 selftest was run under UML is in
  `/mnt/workspace/current/opaque_review.md` and the `aux:` commits on
  `osdi/opaque-obj`; W3 reuses that, not QEMU.

## 8. Work packages

Each package is a brief for one agent. "Read first" is the whole
reading list; "Owns" is the only place the agent writes; "Done when" is
the acceptance test; "Report" is the ledger and the commit.

### W1: the ring layer and the copy backend

- **Goal.** `libdp` with the copy backend, so that `okvs` and `obench`
  run on the stock kernel today.
- **Read first.** This file §1-§3 and §6; `libdp/ring.h`, `libdp/dp.h`;
  the selftest's ring helpers (`../ceph-client` at `875cf36709ca`,
  `tools/testing/selftests/io_uring/opaque_obj.c` lines 31-135) for the
  SQ/CQ mapping and CQE32 handling.
- **Owns.** `libdp/ring.c`, `libdp/dp.c`, `libdp/dp_copy.c`,
  `libdp/tests/dp_echo.c`, the `libdp` rules of `Makefile`.
- **Depends on.** Nothing. W3 adds `dp_opaque.c` beside it, so keep the
  backend boundary in `dp.c`: a `struct dp_ops` with one entry per
  backend-specific call, and the shared code (records, values, FIFO,
  counters, accept, reap) in `dp.c`.
- **Steps.** `ring.c` with `ring_init` (setup flags, mmap SQ, CQ, SQEs,
  CQE32), `ring_sqe`, `ring_submit`, `ring_peek`, `ring_register`;
  `dp.c`; `dp_copy.c` per §3.3 including the direct receive into a
  pending value; `dp_echo`; `make SAN=1 test`.
- **Tests.** `dp_echo` with every flag of §6, clean under ASan and UBSan.
- **Done when.** `make SAN=1 && ./libdp/tests/dp_echo --backend copy --all`
  passes; `dp_counters` and `dp_stat` are filled; a 32 MiB message costs
  one copy into the value (check `copied_bytes == bytes`).
- **Report.** `/mnt/workspace/current/apps-w1.md`; commit series
  `apps/libdp: ...`.
- **Do not.** Change `dp.h` without the owner; add liburing; use threads.

### W2: the store

- **Goal.** `okvs` speaking the memcached text protocol on `libdp`,
  correct against the test client and against real memcached.
- **Read first.** This file §1, §3.1-§3.2, §4, §6; `libdp/dp.h`,
  `okvs/proto_mc.h`, `okvs/index.h`; the memcached protocol text
  (`doc/protocol.txt` in memcached's repository) for the exact reply
  strings.
- **Owns.** `okvs/okvs.c`, `okvs/proto_mc.c`, `okvs/index.c`,
  `okvs/tests/mc_test.py`, the `okvs` rules of `Makefile`.
- **Depends on.** W1 at run time. Develop `proto_mc.c` and `index.c` with
  their own unit tests first (a `okvs/tests/unit.c` is welcome), then the
  event loop against W1's `libdp.a` as soon as it links.
- **Steps.** The parser and reply strings; the index with LRU and the
  reference rules of §4.4; the connection state machine of §4.3 with
  request records; `stats`; options; `mc_test.py`.
- **Tests.** `mc_test.py` cases 1-9 against `okvs --backend copy`; case
  10 against memcached if the owner installs it.
- **Done when.** `make SAN=1 test` passes; `stats` shows the counters of
  §4.6; `memtier_benchmark --protocol=memcache_text` runs against it
  without errors (the owner provides memtier).
- **Report.** `/mnt/workspace/current/apps-w2.md`; commits `apps/okvs: ...`.
- **Do not.** Touch `libdp/`; implement RESP, workers or `--small > 0`
  tonight; add a dependency.

### W3: the opaque backend and the guest runner

- **Goal.** `okvs --backend opaque` and `dp_echo --backend opaque`
  passing inside a guest with the v9 kernel.
- **Read first.** This file §1, §3, §6, §7; `libdp/dp.h`; the ABI
  document at `875cf36709ca`; the selftest helpers (lines 136-282) and
  its `test_framed_sends`, `test_send_last`, `test_budget_notifications`,
  `test_capture_gate`, `test_reinspect_same_offset`, `test_socket_lifetime`
  for the exact CQE patterns; `/mnt/workspace/current/opaque_review.md`
  and the `aux:` commits on `osdi/opaque-obj` for how the selftest ran
  under UML.
- **Owns.** `libdp/dp_opaque.c`, `okvs/tests/run_guest.sh`,
  `build/guest/` (ignored).
- **Depends on.** W1's `dp.c` and `ring.c` (the `dp_ops` boundary). Until
  they land, write `dp_opaque.c` against `dp.h` and the planned
  `dp_ops`; coordinate the `dp_ops` names with W1 through the owner.
- **Steps.** Store registration with the config of §3.5 and its
  validation; the collector lifecycle; the control operations of §3.4;
  framed sends with the request-record frame copies; `last` and the
  consumed flag; deferred FREE; `dp_stat`; STREAM_CLOSE and the terminal
  event; the guest runner.
- **Tests.** `dp_echo --backend opaque --all` and `mc_test.py` in the
  guest; `--pressure` must show pressure events and resumption; the
  32 MiB echo must show `copied_bytes` near zero over loopback.
- **Done when.** `okvs/tests/run_guest.sh` reports both passing and
  prints the `stats` of a run with nonzero `backing_bytes` and the copied
  fraction.
- **Report.** `/mnt/workspace/current/apps-w3.md`; commits
  `apps/libdp: opaque ...`.
- **Do not.** Decode tokens or handles; keep framing memory outside the
  request record; call any blocking wait inside the library except in
  `dp_stat`; boot a kernel on the host.

### W4: the benchmark tool

- **Goal.** `obench` with `stream`, `maerts`, `rr`, `fwd`, `fanout` and
  `hold` on `libdp`, with CSV output the scripts can parse.
- **Read first.** This file §1, §3.1-§3.2, §5; `libdp/dp.h`;
  `../experiments/microbench.md` T1-T6 for what each test must measure.
- **Owns.** `obench/obench.c`, `obench/README.md`, the `obench` rules of
  `Makefile`.
- **Depends on.** W1 at run time; develops against `dp.h`.
- **Steps.** The wire format and roles; `stream` and `rr` first (today),
  then `fwd`, `fanout`, `hold`, `maerts`; open-loop pacing and latency
  percentiles in the client; the CSV.
- **Tests.** Client and server on the copy backend over the host's
  loopback for every test at 1 KiB and 1 MiB, with byte verification on
  the client (`--verify`).
- **Done when.** Each test runs on the copy backend and prints its CSV;
  `stream` with `--mode consume` reports `copied_bytes == bytes`.
- **Report.** `/mnt/workspace/current/apps-w4.md`; commits `apps/obench: ...`.
- **Do not.** Add a sockets-only backend (netperf is the calibration
  row); print results anywhere but the CSV and stderr.

### W5: kernel packages and guest images (implementation side)

- **Goal.** The four kernel builds of `../experiments/evaluation.md` §6.2
  as installable packages for the IBM VSIs, and a UML image with the v9
  kernel that `run_guest.sh` can boot today.
- **Owns.** Outside `apps/`: the build directories under
  `/mnt/workspace/opaque-vm/` and the package recipe in the `aux:`
  commits of `osdi/opaque-obj`.
- **Done when.** `K2` boots on a VSI with `CONFIG_IO_URING_OPAQUE_OBJ`,
  `CONFIG_IO_URING_ZCRX` and sockmap enabled and the selftest passes
  there; W3 has a UML kernel and root image with the test binaries.

### W6: run scripts (tomorrow)

- **Goal.** One script per experiment that starts the server with
  `perf stat`, runs the client (`memtier_benchmark` or `obench`), reads
  `stats` before and after, and appends one CSV line to
  `../experiments/results/`.
- **Owns.** `../experiments/scripts/`.
- **Depends on.** W2 and W4 running on the VSIs.
