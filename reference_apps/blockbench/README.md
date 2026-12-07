# blockbench: fixed native READ slice and U1a fake-I/O core

## Native fixed READ/SEND_ZC slice (experimental; not device-qualified)

`make -C apps/blockbench BUILD=/absolute/outside/U native-binaries native-unit-binaries`
builds a separate `blockbench` native executable and a production-state-machine
mock test. The implemented native forms are deliberately bounded:

```text
blockbench peer --direction=read --port PORT --offset N --length N --chunk N --seed N
blockbench serve --backend=fixed --device PATH --host HOST --port PORT \
  --offset N --length N --chunk N --depth N --seed N
```

Start the peer first. It binds one TCP listener, accepts one connection, and
uses a versioned fixed-size handshake to bind the session to the explicitly
configured offset, length, and seed. The peer verifies the complete deterministic
byte pattern, exact byte count, and EOF, then returns a status result bound to
the same tuple. The sender reports `FUNCTIONAL_ONLY_VERIFIED` only after that
positive result and terminal EOF; protocol mismatch, truncation, extra bytes,
reset, or negative result fails the command. Seed and offset are required at
both endpoints. Both `--key=value` and `--key value` are accepted; unknown,
duplicate, wrong-role, signed, whitespace, and overflowing numeric options are
rejected before native dispatch.

`serve` opens the requested device read-only with `O_DIRECT`, confirms block
device type/capacity/sector geometry and the bounded window, registers an owned
aligned pool, and runs standard-ABI `READ_FIXED` operations concurrently up to
depth 16. Reads may complete out of order, but only complete logical chunks are
sent in window order. A short/failed read stops admission and never sends that
chunk. `SEND_ZC` attempts have unique tags; positive short results retry only
the unsent suffix, and a promised `MORE` notification keeps the source slot
retained until its matching notification retires. Fatal data errors stop new
work but drain every known original read/data/notification before normal
unregister/free. If submission or CQ waiting becomes ambiguous/unrecoverable,
the program emits an undrained error and exits without unregistering, unmapping,
or freeing possibly referenced storage. This deliberately does not claim that
ring close or process teardown proves notification retirement on every kernel.
The baseline submits no cancellation SQEs: fatal-stop drains original operations
and creates no separate cancel-control completion obligation. Configured depth
is limited to 1 through 16; larger values are rejected.

This native command is a **functional correctness slice only**. It reports
verified useful bytes, logical chunks, and SEND data-completion attempts, but
no elapsed time, CPU, physical I/O, durability, or qualification metrics; it is
not ready for a performance pilot. Full-byte verification is in the transfer
backpressure path in this correctness-only implementation. The matched
timed/unverified phase is not included.
Do not run it on a development host; device/network evaluation remains an
operator-authorized action. `native_fixed_test` exercises the same production
state engine, argument parser, and peer framing through mocks; the guard is
installed before test bodies, and tests do not call the native dispatcher.

## Native fixed WRITE (RECV -> WRITE_FIXED) slice and readback verifier

Conventional baseline WRITE, built into the same `blockbench` (and
`blockbench-opaque`) executable. Every valid READ invocation above parses,
dispatches and behaves as before (same stdout, stderr and exit codes). The
usage text, which is printed only for invalid invocations, now also lists the
WRITE, verify and connection forms; invalid invocations still exit 2.

```text
blockbench peer --direction=write --port PORT --offset N --length N --chunk N --seed N
blockbench serve-write --backend=fixed --device PATH --host HOST --port PORT \
  --offset N --length N --chunk N --depth N --seed N
blockbench verify --device PATH --offset N --length N --chunk N --seed N
```

The peer listens, as for READ. Handshake and result use the same 32-byte
versioned frame, with WRITE magics so a READ/WRITE role mismatch fails in the
handshake: peer `BBPG`, server `BBWQ` (offset, length, seed), peer `BBWA`. The
peer then sends exactly `length` bytes of `nf_pattern_byte(seed, device offset)`
and shuts down its write side. The server requires EOF after the last byte, then
returns `BBWS` status 0 (every write completed) or 1 (ordinary failure, after
drain); the peer requires status 0 and EOF.

`serve-write` opens the device `O_WRONLY|O_DIRECT`, checks block-device type,
capacity and logical block size, and rejects an offset, length or chunk that is
unaligned or exceeds capacity, or a chunk that is not a page multiple, before
connecting. It registers `depth` page-aligned chunk buffers. One ordinary
`IORING_OP_RECV` is outstanding at a time, in stream order; short receives
continue into the same chunk until it is complete. Only a complete chunk is
written, with one full-length `WRITE_FIXED` at its device offset. A short or
failed write, a failed receive, or early EOF is fatal and never retried: admission
stops, and every issued RECV and WRITE drains before the result frame. Depth 1
alternates RECV and WRITE; depth 16 keeps up to 16 chunks in flight. A stray or
duplicate tag, an unexpected MORE/NOTIF flag, or an ambiguous submit or wait exits
125 with no result frame and without freeing, unregistering or unmapping. The
success line reports `WRITE_COMPLETED_UNVERIFIED` with `"durability":"none"`:
these are completed O_DIRECT writes. There is no fsync and no durability claim.

`verify` is the readback verifier. It is never part of a timed run. It
`O_DIRECT`-reads the extent in `chunk` pieces, checks every byte against the
pattern, and prints one JSON line: `READBACK_VERIFIED` (exit 0), or
`READBACK_MISMATCH` with the mismatch count and first mismatching device offset
(exit 1). A short or failed read is an error and prints no JSON line.

`native_write_test` (`native-write-unit-binaries`) drives the production engine,
run loop and session through a fake kernel under the same guard. It covers short
receives, chunk assembly (buffers are copied at write completion, so an early
slot reuse corrupts data), alignment and capacity refusal, short and failed
writes, depth 1 and 16 admission and ordering, drain before the result frame,
result framing, peer pattern generation and the verifier's mismatch detection.
The native glue (`nf_serve_write`, `nf_peer_write`, `nf_verify_device`) is not
covered by any mock and needs the native gate.

## Connection direction (`--listen` / `--connect`)

By default the server connects (`--host HOST --port P`) and the peer listens on
0.0.0.0:P. Either side can be reversed, for networks that drop connections in
one direction:

```text
serve | serve --backend=opaque | serve-write ... --listen ADDR [--accept-timeout S] --port P
peer --direction=read|write ... --connect HOST [--connect-timeout S] [--source ADDR] [--bind-dev IFNAME] --port P
```

- **Server:** give exactly one of `--host` and `--listen`. `--listen` binds
  ADDR:P with backlog 1 and accepts exactly one connection within S seconds
  (default 30, range 1..600). It closes the listening socket as soon as accept
  returns, whether or not it succeeded. No connection in time gives ETIMEDOUT
  (exit 1). An accept that finds the connection already aborted (ECONNABORTED or
  EAGAIN) keeps waiting until the deadline; any other accept error is fatal.
- **Peer:** `--connect HOST` connects to HOST:P instead of listening. Only
  ECONNREFUSED is retried: 100 ms after each refused attempt, until S seconds
  (default 30, range 1..600) have passed, then ETIMEDOUT (exit 1). Every connect
  attempt is non-blocking and bounded by the same deadline, so a dropped SYN
  also ends in ETIMEDOUT at the deadline. Any other error is fatal at once. With
  several resolved addresses, an attempt counts as refused only if every address
  refused.
- **Peer source address:** `--source ADDR` pins the peer's traffic to one local
  address, for a dual-homed host (one /24 on two NICs) whose established flows
  stall when the other interface renews DHCP or its routes or ARP change.
  - ADDR must be a literal IPv4 or IPv6 address; names are refused.
  - Before each connect attempt the socket is bound to ADDR with port 0, and HOST
    is resolved only in ADDR's address family.
  - A failed bind (for example EADDRNOTAVAIL) is fatal at once, with the usual
    error and exit 1; it is never retried.
  - The connect loop, its retry rule and its deadline are unchanged.
  - The pure `nf_bind_connect` seam, tested in `native_fixed_test`, shows the bind
    comes before connect; the real bind is native-only.
- **Peer egress interface:** `--bind-dev IFNAME` pins the egress interface.
  `--source` alone does not, because the routing table may still choose the other
  NIC for that source address.
  - On each connect attempt's fresh socket, `SO_BINDTODEVICE` IFNAME is set
    before the optional `--source` bind and before connect.
  - IFNAME must be non-empty, shorter than 16 bytes (IFNAMSIZ), and contain no
    `/` and no whitespace.
  - A failure (EPERM, ENODEV, …) is fatal at once, with exit 1, and never retried.
  - Linux ≥ 5.7 allows this without privilege on a socket that is not yet bound.
  - The `nf_bind_connect_dev` seam, tested in `native_fixed_test`, shows the order
    device bind → source bind → connect on one fd.
- `--accept-timeout` is valid only with `--listen`. `--connect-timeout`,
  `--source` and `--bind-dev` are valid only with `--connect`, so only on the
  peer. `verify` takes none of them.

Once the TCP connection exists, the protocol, framing, handshake roles (the
server still sends the request and the peer still verifies or sources the
pattern), outputs and exit codes do not change. The deadline and retry loops
(`nf_accept_loop`, `nf_connect_loop`) are tested in `native_fixed_test` with a
fake clock. The socket code that drives them (`accept_one`, `connect_attempt`)
is not mock-covered and needs the native gate.

## Timed mode (performance-pilot support; not qualified)

```text
serve | serve-write ... [--mode=functional|timed] [--ring=plain|matched]   (--ring: fixed backend only)
peer --direction=read  ... [--mode=verify|sink]
peer --direction=write ... [--mode=stream|prefill]
```

The defaults are `functional`, `plain`, `verify` and `stream`. Without these
flags every valid invocation behaves and prints exactly as before.

- **`--ring=matched`** gives the fixed backend the candidate's ring profile:
  `CQSIZE|SINGLE_ISSUER|DEFER_TASKRUN` with 16-byte CQEs, and io-wq caps of 2
  bounded and 4 unbounded workers. `plain` is `CQSIZE` only. The opaque backends
  always use their own ring and reject `--ring`.
- **`--mode=timed` on a server:**
  - The device, ring, buffers or endpoint are set up first. Only then does the
    server connect or accept and run the handshake.
  - S0 is taken immediately before the first SQE.
  - S1 is taken when the run loop has drained.
  - For READ, S2 is taken after the peer's result frame has been read (bytes
    delivered to the peer application).
  - Each snapshot holds `CLOCK_MONOTONIC`, `getrusage(RUSAGE_SELF)` (io-wq
    threads included), the per-CPU lines of `/proc/stat` and the device's
    `/sys/dev/block/M:m/stat`.
  - The success line keeps the functional fields and adds `timed`, `mode_status`,
    `backend`, `direction`, `ring`, `ring_flags`, `iowq_max`, `kernel`, `offset`,
    `length`, `chunk`, `depth`, `seed`, `setup_ns`, `wall_drained_ns`,
    `wall_delivered_ns` (null for WRITE), `teardown_ns`, `utime_us`, `stime_us`,
    `nvcsw`, `nivcsw`, `threads_at_s1`, `blk_sectors_read`, `blk_sectors_written`,
    `blk_ios`, the `max_outstanding_*` counters (null where a backend has none) and
    `cpu_ticks`. A key the functional line already has is not repeated.
  - Rusage, block and tick deltas run from S0 to S2 for READ and to S1 for WRITE.
    Teardown is outside the window and is reported as `teardown_ns`.
- **Timed READ is count-only.**
  - The timed server sends BBRQ with status 1, which the verifying peer refuses.
  - `peer --mode=sink` accepts only status 1. It counts exactly `length` bytes
    into a fixed 1 MiB buffer, requires EOF, and answers BBRS status 2.
  - The timed server accepts only status 2; a functional server accepts only 0.
  - The success line's `status` and `mode_status` are `TIMED_COUNT_ONLY`. Byte
    content is proven only by separate verified functional runs.
- **Timed WRITE** keeps `WRITE_COMPLETED_UNVERIFIED` and `"durability":"none"`.
  Content is proven by a `verify` run after the server exits.
- **`peer --mode=prefill`** generates the whole extent in memory before
  connecting, so its address-space limit must exceed the length. It sends the
  extent in 1 MiB writes.
- **Peer JSON.** In `sink` and `prefill` modes only, the peer prints one line:
  `{"peer","bytes","eof","data_ns","utime_us","stime_us","cpu","cpu_ticks"}`.
  The ticks cover the peer's CPU when it is pinned to exactly one; otherwise they
  are null.
- **Tests.** `native_fixed_test` covers the parser matrix, the status binding,
  the sink stream, the ring profiles, and the snapshot parsers and JSON
  formatters. `native_write_test` covers the timed session order (S1 after drain,
  before EOF and BBWS) and the prefill sender.
- **Not covered by mocks.** The snapshot syscalls, the reordered setup in the four
  serve functions, and the opaque backends' reordered handshake have no mock
  coverage and need the native gate.

## Pilot analyzer (`tools/perf_analyze.py`)

```text
python3 -I -B tools/perf_analyze.py RUN_DIR --out OUT_DIR
```

This is a stdlib-only analyzer for a timed pilot artifact's raw run directory.
`RUN_DIR` holds `runs/<id>/` (`run.json`, `after.json`, `server.json`,
`peer.json`, `verify.json`, `ssh.stdout`), `pins.json` and `pilot-meta.json`.
`OUT_DIR` must not exist and must lie outside `RUN_DIR`; nothing is written into
`RUN_DIR`. The analyzer writes three files, all labelled PILOT:
- `runs.csv`: one row per timed run.
- `summary.csv`: per direction, chunk, depth and metric, the values A1..A3
  (fixed) and B1..B3 (opaque), the per-pair ratios r1..r3 = B/A, `median_A`,
  `median_B`, `median_ratio` and `n_valid`.
- `RESULTS.md`: names the resolved `RUN_DIR` and states the limitations.

Raw data stays with the campaign and is never committed. The results go to an
eval RESULTS file labelled pilot, not to `CLAIMS.md`. The rules it applies:
- **Validity.** A run is valid only if:
  - its own and its partner's verdicts are PASS;
  - its pinned peer CPU is below 90% busy;
  - `steal_s < 0.02 × window_cpu_s`, where `steal_s` is the summed steal ticks /
    USER_HZ and `window_cpu_s = wall_s × (number of cpu_ticks rows)`;
  - for WRITE, its readback is `READBACK_VERIFIED`.
- **Medians and ratios** use only complete valid pairs, the same pairs that
  `n_valid` counts. A one-sided valid value still appears in A1..B3.
- **Wall times.**
  - READ: S0→S2, up to the peer's result frame.
  - Fixed WRITE: S0→S1, ending at the `nw_run` return, before the EOF check and
    BBWS.
  - Opaque WRITE: S0→S1, ending at the `nwo_run` return, which includes the FREE,
    DISCARD and STREAM_CLOSE completions.
- **Host CPU** is precise-floor-v1: a labelled diagnostic, never an accounting
  result.
- **READ -ENOBUFS retries.** `read_enobufs_retries` and `read_enobufs_backoff_ns`
  are the last two runs.csv columns. They are filled for opaque READ runs and
  empty for fixed runs, for WRITE runs, and for older binaries. RESULTS.md totals
  them per point; they do not enter medians or ratios.
- **Point sizing.** RESULTS.md reads `plan/<point>.json` and, from pilot 2,
  `plan/<point>.probe2.json`. Per point it shows the status, L and Lw, and per
  backend the probe-1 rate r1, the probe-2 length Ls and the probe-2 rate r2
  (older data: r1 only). It also shows the too-slow bound, or a candidate fault's
  bytes and exec time, labelled "candidate fault, not a rate".
- **Candidate faults.** Every `CANDIDATE_FAULT_ENOMEM` record (after.json
  `candidate_fault`, or a plan decision) is listed by run id under "Candidate
  faults". A timed run carrying one stays a runs.csv row, invalid, with
  invalid_reason starting `candidate fault CANDIDATE_FAULT_ENOMEM`, so it never
  enters a median or ratio. Probes are never rows.
- **NIC counters.** When the run records carry ens3 counters (`nic_kc_block`
  pre/post, `nic_kc1_pre`/`nic_kc1_post`), runs.csv ends with
  `kc_block_ens3_rx_bytes`, `kc_block_ens3_tx_bytes`, `kc1_ens3_rx_bytes` and
  `kc1_ens3_tx_bytes` (post − pre; empty when a counter is missing). Older data
  gets no extra columns.
- **`setup_s`** is always empty, because `setup_ns` includes the link wait and
  handshake.
- **Backend C (sendfile).** When the data has sendfile runs or plan rates:
  - runs.csv appends the sendfile fields (`sendfile_calls` … `read_ahead_kb`), then `own_valid`;
  - summary.csv appends C1–C3, C/A and B/C per pair (`rCA*`, `rBC*`), `median_C`,
    `median_ratio_CA`, `n_valid_CA`, `median_ratio_BC` and `n_valid_BC`;
  - RESULTS.md gains those medians and r1/Ls/r2 sendfile sizing columns.

  A pair is the runs with the same p-index (the harness's Latin square). Pairing is per ratio:
  - **B/A** uses runs.csv `valid` exactly as with two backends: A and B check each other.
  - **C/A and B/C** each use only the pairs in which both of their backends passed their own
    checks. That is runs.csv `own_valid`, appended with C: verdict PASS, not peer-bound, not
    steal-excluded.

  C has no partner check, so its `valid` is its own status. A failed third backend never removes
  a pair: a failed A leaves B/C intact, a failed B leaves C/A intact, and a failed C leaves B/A
  unchanged. Two-backend data gives byte-identical output.
- **Fixed text (review K1).** The NIC column names (`kc_block_ens3_*`, `kc1_ens3_*`) and the
  RESULTS.md header's "(kept on kc1, never committed)" are fixed text: the `nic_*` records do not
  name the interface.
- **Campaign facts come from the records.** The kernel named in RESULTS.md's
  Limitations is pilot-meta.json's `kernel`, otherwise the `KERNEL_VERIFIED`
  gate lines, otherwise "kernel not recorded". runs.csv `server_cpus` is
  pilot-meta.json's `server_cpus`, and empty when it is absent.

Tests: `tests/perf_analyze_test.py` (stdlib unittest, synthetic run directories).
Run it from a scratch copy so no `__pycache__` is written into the tree:
`env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC TMPDIR=<scratch> python3 -I -B -m unittest discover -s <copy>/tests -p perf_analyze_test.py`.

## sendfile(2) READ baseline (`serve --backend=sendfile`, not qualified)

Backend C, built into both `blockbench` and `blockbench-opaque`:

```text
serve --backend=sendfile --device PATH LINK --port PORT --offset N --length N --chunk N --depth N --seed N
```

The peer, handshake, result frames and exit codes are those of the fixed READ server. `--ring` is
refused, and there is no WRITE form (`serve-write --backend=sendfile` is refused). Depth is
required, recorded and ignored: the line says `"effective_depth":1`.
- **Open.** The device is opened buffered (`O_RDONLY|O_CLOEXEC`, no O_DIRECT), so splice reads the
  page cache. The S_ISBLK, capacity and alignment checks are the fixed server's (`nf_validate`).
  `read_ahead_kb` is recorded from ioctl BLKRAGET (512-byte sectors); nothing is written.
- **Cold range, before S0.** cachestat(2) measures `[off, off+L)`, posix_fadvise(DONTNEED) drops
  it, and cachestat re-checks it, with up to 5 more drops 20 ms apart. The run fails closed (op
  COLD_CHECK, EBUSY) unless 0 pages are cached at S0. cachestat is the only residency method:
  ENOSYS or any other cachestat error is an ordinary failure, with no fallback.
  - cachestat needs FMODE_WRITE, ownership or CAP_FOWNER, or MAY_WRITE on the fd. A read-only
    unit without CAP_FOWNER fails closed with `op=CACHESTAT … res=-1 (Operation not permitted)`.
  - The offset must be page-aligned: otherwise the run fails at once (`op=VALIDATE`, EINVAL),
    before any cachestat.
- **Data.** One sendfile per chunk, with no data framing. A short return resubmits the rest of
  the chunk (`short_sends`), and EINTR retries. 0, a return larger than asked, or an offset that
  did not advance by the return gives EIO. So `sendfile_calls == logical_chunks + short_sends`.
- **Timeline.**
  - S1 when every byte is queued in the socket;
  - then `shutdown(SHUT_WR)` and the peer's result frame (S2);
  - after S2, cachestat, DONTNEED and cachestat again, all recorded.

  Compare C on `wall_delivered` (S0→S2); its S1 is not comparable to A's or B's.
- **Success line:**
  `{"mode":"sendfile-read","status":"FUNCTIONAL_ONLY_VERIFIED","bytes":N,"logical_chunks":N,"sendfile_calls":N,"short_sends":N,"errors":0,"drained":true,"effective_depth":1,"residency_method":"cachestat","cached_pages_before_drop":N,"cached_pages_at_s0":0,"cached_pages_at_end":N,"cached_pages_after_final_drop":N,"read_ahead_kb":N}`.
  The timed line appends the standard keys, with `"ring":"none"`, `"ring_flags":"0x0"`,
  `"iowq_max":null` and null `max_outstanding_*`.
- **Failure diagnostic.** Every failure prints one stderr line before `blockbench: <strerror>`,
  in the opaque backends' format. Examples:
  - `blockbench: first failed operation: op=SENDFILE chunk=12 offset=8590032896 res=-32 (Broken pipe)`;
  - op CACHESTAT, FADVISE, COLD_CHECK, OPEN, IOCTL, LINK, HANDSHAKE, RESULT, …;
  - `chunk=none` for whole-range operations.
- **Tests.** `native_sendfile_test` (`sendfile-unit-binaries`) injects sendfile, cachestat,
  fadvise and sleep. `nfs_serve` itself (the real device and socket) is not mock-covered.

## Candidate opaque READ backend (`blockbench-opaque`, not qualified)

`make ... opaque-binaries opaque-unit-binaries` builds `blockbench-opaque` and
`opaque_read_test` against the vendored candidate UAPI in `uapi-candidate/`
(see its `PIN`). Only the opaque translation units see that header.
`serve --backend=opaque` takes the same options as the fixed READ server and
uses the same peer. Ownership rules for the opaque READ handles:
- Each handle ends in exactly one way: SEND_LAST consumed, FREE (after stop
  only), or ownership-unknown.
- Ownership-unknown exits 125 and issues no further SQEs.
- A READ completion with a fresh handle but wrong res, length or object flags
  FREEs that handle first and then exits 125.
- A duplicate live handle exits 125 at once, with no FREE.
- A read-ready slot whose handle state broke is never sent. The engine attempt
  is retired, and the run ends ownership-unknown (125).

**-ENOBUFS back-pressure.** A READ completion with `-ENOBUFS` and no handle
words is retried, not failed. The store has no free inventory while transmits
still hold its pages, and the kernel leaves no handle or partial state.
- The slot's read is re-issued for the same chunk with a new tag (from
  `NFO_RETRY_TAG_BASE`), so the chunk keeps its place in send order.
- The retry is issued after the next completion of any other kind; another
  `-ENOBUFS` does not release it, so the retries cannot spin.
- When nothing else is outstanding, the server waits on GETEVENTS with a timeout
  instead: 1 ms, doubling to 64 ms, reset by each successful READ.
- If no READ succeeds for 10 s while a retry is pending, the run fails with
  ETIMEDOUT as an ordinary drained failure (exit 1).
- `-ENOMEM` stays an ordinary failure. `-ENOBUFS` with handle words, or a
  completion on a retried read's old tag, is ownership-unknown (125). After a
  stop, a pending retry is retired as that read's failure.
- The success line and the timed line end with `"read_enobufs_retries"` and
  `"read_enobufs_backoff_ns"` (integers). The fixed backend does not report them.

**Failure diagnostic (both opaque backends).** Every failure exit (1 or 125)
first prints one stderr line naming the first failed operation, before
`blockbench: <strerror>` or the undrained line:
`blockbench: first failed operation: op=READ chunk=12 offset=8589983744 res=-12 (Cannot allocate memory)`.
`op` is READ, SEND_LAST, FREE or CQE (an unmatched tag) for READ, and COLLECT,
RECV_OBJECT, COMPACT, WRITE, FREE, DISCARD, STREAM_CLOSE or CQE for WRITE. `chunk`
is the logical chunk index and `offset` the device offset; both are `none` for
stream-level operations. A failure without a completion (setup, a failed submit
or wait) prints `none recorded (no operation result)`.

The baseline `blockbench` returns EOPNOTSUPP for `--backend=opaque`.
`opaque_serve.c` (ring, UNBIND/QUERY drain, serve loop) is not mock-covered.

## Candidate opaque WRITE backend (`serve-write --backend=opaque`, not qualified)

`blockbench-opaque` also serves WRITE:

```text
serve-write --backend=opaque --device PATH LINK --port PORT --offset N --length N --chunk N --depth N --seed N
```

The peer (`peer --direction=write`), `verify`, the handshake, the result frame and
the exit codes are the same as for the fixed baseline. The success line reports
`WRITE_COMPLETED_UNVERIFIED` with `"durability":"none"`. The baseline
`blockbench` parses this form but returns EOPNOTSUPP (exit 1).

**Setup.** The server opens the device with `O_RDWR` as the authorization file. It
checks the same geometry as the baseline, then binds the endpoint with rights
READ|WRITE. The kernel's RW claim requires that file to be the device's only other
opener and writer, so nothing else (including `verify`) may open the device while
the endpoint is bound. QUERY must report the window, the capacity, the logical
block size, the rights and FEAT_READ|FEAT_WRITE.

**Data path.** The data path runs these steps in order:
1. One `OPAQUE_COLLECT` attaches the socket and returns the stream token.
2. Each chunk is received with one complete-only `RECV_OBJECT` for its stream
   range, then explicitly `COMPACT`ed. The kernel assembles short TCP segments,
   so a chunk completes only with exactly its length.
3. A non-consuming `OPAQUE_BLOCK_WRITE` writes the chunk to the same
   window-relative offset, and the object is FREEd after the write completes.
4. Up to `depth` chunks are in this pipeline at once.
5. After the last range, a 1-byte `DISCARD` at the extent's end checks for EOF:
   `-ENODATA` means clean EOF, and one byte means an extra byte, which fails the
   run.
6. `STREAM_CLOSE` releases the stream. The socket must then be at EOF.
7. UNBIND and QUERY prove the endpoint drained, then `BBWS` is sent.

**Errors.**
- **Ordinary failure:** any failed RECV_OBJECT, COMPACT, WRITE (including a short
  or oversized result) or COLLECT, `-EOVERFLOW`, or tag exhaustion. The run stops
  admission, FREEs every live handle, closes the stream, drains, sends BBWS 1 and
  exits 1. A failed WRITE may leave the destination partially written.
- **Ownership unknown:** these exit 125 at once, with no frame:
  - a stray or duplicate tag;
  - handle words or MORE/NOTIF flags where none belong;
  - handle 0 or a duplicate live handle;
  - COMPACT or WRITE `-ESTALE` on a handle the adapter holds;
  - a nonzero FREE or STREAM_CLOSE result;
  - a malformed COLLECT CQE;
  - an ambiguous submit, a failed wait, or a failed endpoint drain.
- **Violation:** a RECV_OBJECT with a fresh handle but the wrong length or object
  flags is FREEd first, then the run exits 125. FORWARD_ONLY objects are accepted
  and counted.

**Tests.** `opaque_write_test` (`opaque-write-unit-binaries`) runs under the same
guard. It drives the production run loop (`nwo_run`) and endpoint-drain loop
(`nwo_endpoint_drain`) through a fake kernel that validates every SQE against the
vendored header and keeps the object table, the stream and the endpoint depth.
`opaque_wserve.c` (the ring and the native setup and teardown) is not
mock-covered.

## Existing fake-only core and receipt

The following `BB_SERVE` and receipt contracts describe the legacy fake-I/O
core only. They do not describe or qualify the separate native executable.

This is an ABI-independent fake-I/O core. It has no CLI or native adapter and
never opens devices, sockets, or rings. `BB_SERVE` is the only implemented mode;
other valid modes return `-EOPNOTSUPP`. Its contract is full-or-error synthetic
READ completion followed by in-order SEND data completions for each connection.
Positive short SEND results retry the same frame. A logical completion releases
delivery credit, but a buffer remains retained until every per-attempt MORE
notification arrives. A no-MORE CQE creates no notification obligation. Failed
connections cannot let later frames appear successful. Read failure sends no
payload. Logical connection failure does not erase already-issued READ, SEND or
NOTIF completion obligations. Each generation accepts at most one cancel request
(a duplicate returns `-EALREADY`); the slot generation cannot retire until both
the cancel CQE and original READ completion arrive, as well as any send NOTIFs.
Cancellation CQEs resolve only the cancel-control obligation (whether the result
is success, `-ENOENT`, or another error); the original READ still determines the
data outcome and must complete before drain. This fake core does not qualify
native cancellation error policy. READ lengths above `INT_MAX` are rejected before
admission because this fake's all-or-error completion is `int`-valued.

The tests link only `bb_core.c`, `bb_data.c`, and `tests/test_guard.c`. After
closing inherited descriptors other than controller stdout/stderr, the guard
installs a fail-closed seccomp allowlist. Its default is EPERM; only `write`,
`exit`, and `exit_group` are allowed. Unsupported architectures or guard setup
failure prevent test execution. Separate invocations probe denied openat, ioctl,
network socket, and io_uring setup. This is a test-process boundary, not device
authorization or a substitute for VM isolation.

Build and run offline tests using an absolute, out-of-tree BUILD directory. The
Makefile canonicalizes the whole source worktree and BUILD (including existing
symlink components), refusing the worktree root and every descendant before
creating output or invoking the compiler:

```sh
make -C apps/blockbench -j1 BUILD=/absolute/scratch/build offline-binaries
prlimit --nofile=512:512 make -C apps/blockbench -j1 BUILD=/absolute/scratch/build guard-test
```

`bb_data.c` provides deterministic bytes and checked half-open range arithmetic.

## U1a.2 fake-only receipt contract

`receipt.c` emits bounded, canonical `blockbench-fake-v1` JSON from a stable,
initialized, single-owner `BB_SERVE` engine snapshot. The caller must prevent
mutation for the entire emission call; it is not an atomic/concurrent snapshot.
Caller-provided run/source/epoch/fixture/worker values are labels, not measured
provenance. The receipt identifies
`mode=FAKE`, `status=FAKE_UNQUALIFIED`, the COPY/FIXED_ZC policy, run/epoch,
worker/role, source identity, and synthetic fixture. It reports admitted,
completed, failed and outstanding logical operation/byte conservation; valid
diagnostic READ event bytes (positive short and late results count; zero and
negative results add zero; oversized positive results latch invalid statistics
and make emission fail); requested/completed SEND event bytes; promised,
completed and currently outstanding notifications; outstanding READ/data/cancel
obligations and queued slots; and separate drained/success flags. Invalid identity,
counter overflow, or insufficient output buffer refuses to emit a record without
modifying caller output. `bb_successful()` is false when statistics are invalid,
while `bb_drained()` independently reports obligation retirement.

These are fake logical/event-ledger values only. The validator checks operation/
byte conservation; per-class `count <= bytes <= count * INT_MAX`; useful completion
against SEND/READ event work; retry-request, notification, FIFO and live-obligation
bounds derived from public transitions. These aggregate checks reject impossible
fake-v1 witnesses but do not prove full-history realizability or authenticate
caller labels. The supported C fake-v1 build requires 32-bit `int` results.
`COPY` cannot carry notification counters; reconciliation requires an explicit
homogeneous expected policy (`COPY` or `FIXED_ZC`) and never infers one from
records.

`physical_bytes` is always null: the synthetic all-or-error READ does not
demonstrate device bytes. Failed or late SEND bytes count only as observed event
work, not useful completed payload. SEND requested bytes recount each accepted
retry range. Logical outstanding work and live READ/data/NOTIF/cancel obligations
are distinct stocks; neither implies the other's retirement.
There are no CPU, performance, wire, peer-verification, phase, manifest trust,
native-operation, durability, or device-qualification claims. The Python
`reconcile()` accepts only an explicit expected same-run/epoch/source/fixture
identity and exact one-or-more serving-worker roster, and requires each worker
to be successful and drained with matching aggregate expected counts/bytes. This
is not a peer/client verifier or the full multi-role/window acceptance gate.
Native qualification must reject `FAKE_UNQUALIFIED` explicitly.

`tests/receipt_test.c` produces fixture lines from public engine events under
the unchanged C guard. **Python receipt/parser execution remains blocked pending
independent review of the bounded optional accounting-corpus loader.** The
accepted guard's prior F1/G1/G2 review does not itself accept this loader or the
F2–F6 schema changes; do not run `fake-test`, `receipt-test`, or the new Python
corpus path before that review.

`accounting-binaries` builds a separate C-only accounting regression binary with
the private `BB_TEST_STATS` seam. `accounting-corpus` writes the unchanged five
default receipt scenarios to `receipts.jsonl` and C-generated transition
snapshots to a separate `accounting-corpus.jsonl`; it does not invoke Python.
The optional Python corpus CLI is
`python_guarded.py RECEIPTS_JSONL --extra-corpus CORPUS_JSONL`. The original
five-line fixture is still exactly five lines; the separate extra input is an
owned, no-follow regular file limited to 4096 records, 8 MiB total, and
`MAX_LINE` raw bytes per LF-terminated line, including the LF. The original
five-line input is limited to `5 * MAX_LINE` raw bytes. Framing is LF-only;
CRLF is rejected before guard setup (both bytes would count toward the line cap).
The loader checks the raw newline count before creating per-line objects, reads
to EOF, and closes each owned input before unchanged guard setup. Receipt parsing
and test methods run only after that real guard succeeds. Invalid framing or
loader I/O returns 2 without the test-body marker; guard setup failure returns 77
without the marker; valid framing with malformed JSON or non-ASCII content is a
post-guard semantic failure, not a setup failure.

The separate `guard-test` target is guard-only and does not build/invoke receipt
tests. Its standalone runner validates the Linux platform, native architecture,
and pointer ABI before any raw architecture-dependent syscall, then uses that
validated syscall mapping for full-range closure and seccomp selection. Unsupported
platform/architecture/pointer-width selections reject before the close callback.
The runner checks exactly one task through `/proc/self/task`, tolerates fd0
already being closed, then requires Linux `close_range(3, UINT_MAX, 0)` to
succeed; it does not infer descriptor closure from RLIMIT_NOFILE or use a
bounded descriptor loop. The actual guard is per-thread `prctl` seccomp, so the
single-thread premise is checked immediately before installation and this
synchronous standalone path starts no sibling task. It rejects x32/non-native
pointer ABI before filter installation. It sets `NO_NEW_PRIVS`, checks the audit
architecture, allows only the documented memory/runtime,
clock, write and exit syscalls, and defaults every other syscall to EPERM. This
denies file opens, ioctl, process/thread creation, networking and io_uring; x32
syscall numbers do not match the native allowlist. Only these benign calls are
allowed after lockdown: write, exit/exit_group, brk, mmap/munmap/mprotect,
madvise, rt_sigaction/rt_sigprocmask/rt_sigreturn, clock_gettime and getpid.
Setup/closure failures stop
with `Python guard setup failed; no test body entered: ...` and rc77; there is no
fallback. `guard-test` and `fake-test` use the same
`python-guard-failure-check` Make target: it uses five inert lines, requires rc77
and the exact diagnostic prefix, and rejects either guard-only or receipt-body
markers. This is a reversible test contract, not a receipt/parser execution.
The task-owned harmless high-fd
probe inherits a regular file at fd>=256, lowers the child's soft limit to64,
then verifies the actual runner closed it and that empty write/mmap attempts fail
with EBADF without changing the file. The target's dynamic denial probes and
forced setup-failure modes are isolation tests only, not receipt acceptance.

If the monotonically increasing send-tag space is exhausted, the affected
connection is terminally failed (`-EOVERFLOW`); no tag aliases or retry is
allowed. Drain succeeds only after already-issued adapter obligations finish;
terminal failure is not a successful workload. Attempt-table exhaustion is
different: it returns `-ENOSPC` without failing the request, and progress can
resume after an existing promised notification frees an attempt record.

Still deferred in U1a: direct-I/O alignment/partial disk retry, manifest/device
authorization, receive/ingest, flush/durability ACK ordering, real network/ring/
device code, peer/client verification, phase/window orchestration,
multiworker/gateway qualification, opaque integration, native failure/teardown
qualification, and all CPU/performance claims. The fake model does not
demonstrate DMA, real notification liveness, device safety, or persistence.
