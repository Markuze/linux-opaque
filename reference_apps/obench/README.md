# obench: the benchmark tool (W4 + the netperf baseline)

One `netperf`-shaped binary over `libdp`: a client, a server and a relay
role, the tests T1-T6 of `../../experiments/microbench.md` section 2, one
CSV line per role on stdout; diagnostics go to stderr and opt-in receipt-v1
also writes a sidecar. The flags and
the CSV below are the contract the run scripts parse; a change here is a
change to them.

Build (the `apps` Makefile owns the rules; `libdp.a` comes from W1):

```
cd apps && make obench/obench        # copy + opaque backends
```

`tests/run_tests.sh` builds the same `obench.c` against `tests/dp_mock.c`,
a contract test double, and exercises every role and test on the host
loopback. The double is **not** a backend and no number it produces is a
result. `tests/run_integration.sh` runs the real-libdp matrix on the host
(copy backend), including `tests/run_netperf.sh`, the multicore matrix;
`tests/run_umlst_guest.sh` runs the opaque backend in a confined UML guest
on the pinned kernel.

## Roles and tests

| Test | Who runs what | Measured host |
| --- | --- | --- |
| `stream` (T1) | client sends messages of `--size` on `--flows` connections for `--secs`; the server decides each body: `--mode object` (take, then put), `--mode discard` (skip, no backing), `--mode consume` (take, then `dp_read` every byte) | the server |
| `maerts` (T2) | every flow obtains one replay value before the window: `--tx-setup receive_once` (default, v9-compatible) receives the client's warm-up; `--tx-setup create` makes the server generate the payload in userspace and `dp_create()` it once per flow (needs the CREATE kernel control; on v9 the run fails clearly, never falls back). `--depth` frames in flight; `--compact` runs `dp_compact` on each flow's value first | the server |
| `rr` (T3) | `--rr-mode cached` (default, the W4 shape): after the warm-up the client sends 16-byte requests `{8, size}` and the server answers each with one framed send of that flow's held value; `--depth` requests outstanding per flow (closed loop) or `--rate` departures per second (open loop). `--rr-mode echo`: no seed at all - the client sends full `--size` request messages and the server takes each request's whole body and returns it with one framed `dp_send(..., last = true)`, so the reply payload is byte-exact the request body and the send consumes the object | the server; latency at the client |
| `fwd` (T4) | the client streams to the relay; the relay takes each body and forwards it with one `dp_send(..., last = true)` to the sink (`--backend-addr`); the sink is `--role server --test fwd`, with `--mode discard|consume`, or opt-in receipt-v1 `sample-verify` | the relay |
| `hold` (T5) | the server takes every body and keeps a share: message *i* is kept when `i mod k = 0`, `k = round(1/--hold-share)`; kept values wait in a FIFO bounded by `--hold-budget`, the oldest is released first; a value larger than the whole budget is released | the server |
| `fanout` (T6) | the client opens one source plus `--receivers` receiver connections; the server takes each source body once and sends it to every receiver with one reusable `dp_send` per receiver (its own value reference each); `--slow K` delays receiver K's decisions by `--slow-ms` per message | the server |

The relay holds `2 * --flows` streams, a fanout endpoint `--receivers + 1`.
The kernel counts every attached connection against a store's 1024-stream
cap - outgoing connections too - so `--flows` stops at 512 for the relay
and `--receivers` at 1023 for fanout. `obench` rejects more at startup.

The three stream modes stay separate: `discard` never takes (the tests
assert `takes == 0`), `object` takes the body and puts it on the ready
completion (the FREE decision), `consume` takes it and reads every byte.
`--verify` adds one read pass over a taken value in `object` and `consume`
mode; it never turns a skip into a take, and the CSV keeps the configured
mode label.

## Buffered, compacted forwarding

The relay can regroup the **unchanged TCP byte stream** into compacted objects:

```sh
obench --role relay --test fwd --backend opaque \
  --addr RELAY_IP:PORT --backend-addr SINK_IP:PORT \
  --fwd-object-size 65536 --fwd-flush-us 1000
```

`--fwd-object-size` accepts **32768, 65536 or 131072 bytes**. The flush delay
defaults to **1000 microseconds**; `--fwd-flush-us` accepts 1 through 1000000
and requires the object-size option. Both options are relay/fwd-only. Keep the
usual explicit IP/device bindings for experiments. Without these options the
existing message-oriented relay remains selected.

Each direction uses `dp_available()` to discover contiguous received ranges
without reading payload, takes one object when its range reaches the target,
awaits successful `dp_compact()`, and then sends it. No failed compaction is
sent uncompacted. OPAQUE compaction packs backing into dense pages (including
an already-dense success); it need not produce one physically contiguous
allocation. COPY compaction is its documented no-op. OPAQUE requires the new
AVAILABLE kernel suboperation described in `../uapi/ADDONS.md`.

The deadline starts when the first pending byte is **observed by the event
loop** and does not slide on subsequent arrivals. A nonempty partial object
is taken when the deadline expires or EOF arrives. Scheduling, compaction and
downstream backpressure can extend delivery beyond the configured buffering
interval. Empty streams produce no objects. The existing nonblocking completion
pump services deadlines; no native timed-wait opt-in is used.

Original length prefixes, payload and terminal/control bytes are preserved
exactly, even across object boundaries; no new framing is generated. `--fixed`
therefore does not change relay bytes in this mode. Reverse bytes are forwarded
through the same pipeline, supporting acknowledgements. Each input EOF is
propagated as an output half-close after its objects finish; both directions
drain before the pair closes. Receipt-v1 endpoint sidecars remain independent.

There is at most one pending accumulator and TAKE/COMPACT/unstaged-SEND chain
per direction. SENDs obey `--depth` per destination plus an aggregate credit
limit from effective request/object limits. Startup reserves query/work/FREE
credits and checks capture and compaction headroom for all directions. Memory
pressure or compaction failure can still fail a run; they do not authorize an
uncompacted fallback. The caller retains a value reference until SEND completion
so busy admissions can be retried safely. Shutdown settles connection-independent
COMPACT requests as well as connection terminals.

Buffered-mode CSV adds `fwd_object_size`, `fwd_flush_us`, `buffer_objects`,
`buffer_wire_bytes`, `buffer_compact_bytes`, full/timer/EOF flush counts,
`buffer_hold_max_ns`, and `buffer_errors`. Buffer totals include both directions;
the ordinary `bytes` field counts front-to-back **wire bytes**, including framing,
and `msgs` stays zero because the relay does not parse message boundaries.
`buffer_hold_max_ns` measures first observation to TAKE admission, including any
admission backpressure, rather than end-to-end latency. Endpoint verification
supplies logical message and body-goodput accounting.

Focused contract-double tests and kernel KUnit are correctness evidence only;
CPU savings and matched-load latency require subsequent native measurements.

## Wire format

Little-endian throughout.

* A **message** is an 8-byte length prefix `L`, then `L` body bytes.
* The first 8 body bytes are a **nonce**. With `--seed`,
  `key = mix64(seed ^ mix64(nonce ^ 0xda3e39cb94b95bdb))` and body byte
  `j >= 8` is byte `j mod 8` of `mix64(key + (j div 8) * 0x9e37...915)`.
  Any holder of the value can verify it: read the nonce, regenerate,
  compare. `--verify` does exactly that (`dp_read` in 64 KiB pieces).
* `--fixed` drops every length prefix: each message is exactly
  `--size` body bytes, decided as fixed ranges (the TCP-split shape, T4's
  transmit-granularity ablation). In fixed cached `rr` the request is the
  bare 16 bytes `{8, size}` and the reply a bare `--size` range; in fixed
  `rr --rr-mode echo` request and reply are both bare `--size` ranges; in
  fixed `stream --mode discard` the server stages pure `dp_skip` ranges
  and inspects nothing at all.
* **fanout hello**: every fanout connection (both roles) first carries one
  framed message with a 16-byte body `{role, param}`, `role` 1 = source
  (with `param = size`) and 2 = receiver. The server learns which accepted
  connection is which without relying on accept order. It holds source payload
  until every configured receiver's hello has completed; staging hellos on the
  client does not order server completions across sockets. A later missing
  recipient fails delivery explicitly. `--fixed` is rejected for fanout because
  the hello needs the framing.
* Fanout shutdown is ordered, not timer-based. The client drains its source
  sends before closing that connection. The server waits for source EOF and
  for each receiver's admitted sends to complete, then closes each receiver;
  per-connection `dp_send` ordering puts its final frame before FIN. The
  client consumes each receiver through EOF and requires its message count to
  equal the source's successfully completed count. An incomplete receiver or
  terminal timeout (bounded by `--idle-timeout`) fails the run; partial
  counts are never reported as success.
* Fanout-client request scheduling is bounded by the effective
  `dp_limits().max_requests`, not just `--depth`: with `R` receivers and
  `C = R + 1` client connections, the aggregate HELLO/data SEND limit is
  `min(--depth, M - C - R)`, and startup rejects `M < 2R + 2` before
  workload setup. Each receiver has one serialized receive/verification
  chain; header SKIP completion precedes body TAKE, and the next header waits
  until verification finishes. This can reduce concurrency or throughput
  (including at the configured default depth); `--depth` remains unchanged
  as an upper bound. No throughput or CPU-cost claim is implied.
* **EOF drains through the parser, never through an estimate.** When a
  peer closes, every byte it sent before FIN still belongs to the stream:
  framed connections keep inspecting until the inspect at the parse
  offset returns 0 (true EOF), fixed ones stage the next decision and
  close on its `-ENODATA`. The cached `dp_conn_undecided()` value is not
  trusted for draining (dp.h calls it an estimate; the opaque backend
  does not populate it exactly), so no tail message is dropped or lost.
* **Warm-up** (maerts receive_once and cached rr): a kernel-held opaque
  object cannot be fabricated in userspace from a received buffer - a
  userspace-backed value travels as a generated-only frame bounded by
  `DP_FRAME_MAX` - so every value a sender replays was received from the
  peer first ("receive_once"): in cached `rr` the first message on
  *every* connection (one value per connection), in `maerts` the one
  message each flow sends. Echo `rr` needs no seed: the reply *is* the
  taken request. Warm-up and hello messages are not counted in `msgs`
  or `bytes`.
* **`--tx-setup create`** (maerts): the server builds each flow's
  payload with the deterministic generator (the per-flow nonce
  `mix64(seed ^ mix64(flow ^ K))`, known to the client with no wire
  change or hello), `dp_create()`s it once per flow before any measured
  send, and frees the userspace buffer at the CREATE completion. The
  measurement window still starts at the first staged send, so the
  creation cost is excluded from `secs` and visible separately in the
  `creates` and `create_bytes` columns (and, on the opaque backend, in
  `copied_bytes`, which then contains the one-time creation copies -
  report the setup/runtime split from these columns). `dp_create` is
  libdp's CREATE API over the kernel control; the v9 kernel does not
  support it and the run fails with a clear nonzero exit and no CSV -
  there is no silent fallback to receive_once. `dp_value_from_buf`
  remains the explicit generated-frame wrapper and is not used here.
* Large client payloads leave as generated-only frames: a message of
  `8 + size` wire bytes is chunked into `ceil((8 + size) / 65536)` frames,
  each a `dp_send` with `value = NULL` and at most `DP_FRAME_MAX` prefix
  bytes (the first frame carries the length prefix and the nonce). The
  client is a load generator; only the measured host's data path carries
  values.
* Message sizes: 1 B, 64 B, 1 KiB, 64 KiB, 1 MiB and 32 MiB all run.
  `--size` above the opaque ABI's 64 MiB object cap is rejected at
  startup, and any mode that takes bodies rejects a size that cannot fit
  the store allowance `libdp` computes for `--mem` (its headroom and
  reply reserve subtracted) instead of stalling mid-run.

`--verify` checks what the role receives: the `stream`/`fwd`/`hold`
servers and the `fwd` sink verify each body through the nonce (this reads
every byte, so it implies the consume path whatever the mode); the cached
`rr` and `maerts` servers verify the warm-up once; the `rr`, `maerts` and
`fanout` clients verify replies against the nonce they sent (echo `rr`
knows each request's nonce, so it verifies at any size). A sending-only
client has nothing to check and the flag is dropped with a note. The relay
and the fanout server forward by reference and cannot verify; the flag is
rejected for them - put it on the sink or the receivers. `--verify` needs
`--size >= 16` and mode `object` or `consume` (discarded bytes cannot be
checked); `rr --rr-mode echo` is the exception and verifies from size 1.

## CLI

```
obench --role client|server|relay --test stream|maerts|rr|fwd|hold|fanout
        [--backend copy|opaque] [--addr HOST:PORT] [--backend-addr HOST:PORT]
        [--bind-ip IP] [--bind-dev IFACE]
        [--backend-bind-ip IP] [--backend-bind-dev IFACE]
       [--size N] [--flows N] [--depth N] [--secs S]
       [--mode object|discard|consume|sample-verify] [--fixed]
       [--rr-mode echo|cached]
       [--tx-setup create|receive_once]
       [--hold-share F] [--hold-budget N]
       [--receivers N] [--slow K] [--slow-ms M]
       [--compact] [--rate R] [--verify]
       [--mem N] [--rx-buf N] [--seed N]
       [--idle-timeout S] [--idle-close S] [--header] [--verbose]
       [--controlled] [--control-safety-seconds N]
       [--fwd-latency receipt-v1 --fwd-latency-epoch HEX32
        --fwd-latency-path N --fwd-latency-output PATH
        --fwd-sample-log2 K --fwd-sample-seed N [--fwd-base-payload-seed N]
        [--fwd-latency-cap 65536] [--fwd-ack-drain-ms 30000]
        [--fwd-rate N]
        --fwd-ack-bind-dev IFACE [--fwd-run-id ID] [--fwd-case-id ID]
        (--fwd-ack-connect IP:PORT --fwd-ack-bind-ip IP |
         --fwd-ack-listen IP:PORT --fwd-ack-peer-ip IP)]
```

Defaults: `--backend copy`, `--addr 127.0.0.1:17777`, `--size 1024`,
`--flows 1`, `--depth 16` (`rr`: 1), `--secs 10`, `--mode object`,
`--rr-mode cached`, `--hold-share 0.5`, `--hold-budget 64 MiB`,
`--receivers 4`, `--slow -1` (none), `--slow-ms 100`, `--mem 1 GiB`,
`--seed 1`, `--idle-timeout 60`. `--addr` is the connect target for the
client and the listen address for the server and relay. Exit codes: 0
success, 2 usage or validation, 1 run failure; receipt-mode ambiguous reap or
unsettled ownership aborts immediately with 70. Failures before final output
print no CSV; a later stdout/control failure can follow a written CSV, so a
CSV alone is not proof of success. In ordinary uncontrolled runs SIGINT/SIGTERM stop staging, drain
and still print the CSV; controlled/receipt runs treat signals as failure.

Every reply, generated or framed, goes through `dp_send` on the target
connection - there is no other send path in the tool.

### Controlled framed-T4 receipt-v1

Receipt-v1 is an opt-in source and sink mode for controlled, framed,
single-flow COPY T4, sizes 16 B through 1 MiB. It creates no relay/DUT
sidechannel. Set `--fwd-latency receipt-v1`, a shared lowercase 32-hex epoch,
path 0..11, sampling seed/log2, output path and ACK device on both endpoints.
The source supplies `--fwd-ack-connect` and `--fwd-ack-bind-ip`; the sink
supplies `--mode sample-verify`, `--fwd-ack-listen` and `--fwd-ack-peer-ip`.
ACK addresses and receipt DATA addresses are numeric; ACK ports are decimal.
Device/IP binding
failures never fall back to ordinary routing. Pass the same existing `--seed`
on source and sink, equal to `mix64(base_payload_seed ^ path)`; the optional
base seed defaults to 1. This makes bodies path-distinct and can detect sampled
miswiring. The relay receives no new flags. `--rate` remains RR-only.

The receipt source may additionally specify decimal `--fwd-rate N` messages/s
(`0` by default, maximum `1000000000`). A nonzero value gates message starts,
not individual chunks, at fixed source-local GO-epoch slots. Busy, expired or
first-frame-rejected slots are missed, not queued for catch-up or paced by
ACKs; a partial frame finishes even after STOP. The source sidecar records
all-slot counters and sampled scheduled timestamps. Its configured common
lag ceiling is exactly `floor(1e9 / N)` ns; there is no backend-specific
threshold. The unpaced sidecar/CSV contracts remain unchanged.

For each selected message the source records its monotonic timestamp before
first-frame generation/staging. The sink skips unsampled bodies, but takes and
independently reads/verifies the complete selected body before returning an
ACK over the direct bound sidechannel. The source measures **source staging ->
verified sink + direct ACK return latency** on its own clock; it is not DUT-only
or one-way network latency. Raw samples and diagnostic ping records are in
endpoint JSONL sidecars, not legacy CSV latency fields. T4 `lat_samples`
remains zero; RR fields keep their original meaning.
For paced samples, also report **scheduled start -> verified sink + direct ACK
return** and schedule lag, all using that source clock. Select both duration
populations using actual source `stage_ns` in the collector's `[start,end)`
window, retaining post-window ACKs. A matched-load claim requires zero missed
slots over the whole active lifetime and the declared lag ceiling, not just
the sampled or measurement-window slots. No ping subtraction or cross-host
clock subtraction is valid.

The fixed limits are 65536 samples, 4096 queued sidechannel records, 16
verifiers, 8192 pings, 32 MiB sidecar, 50 us empty-input poll gating, 5 Hz
ping and one 30 s source STOP/drain deadline. A control safety duration that
would exceed the ping capacity is rejected. Overflow, corrupt or short
selected bodies, malformed/duplicate/stale receipts, partial-frame EOF,
unexpected data errors, missing drain, and output errors fail rather than
produce a partial success. DATA is closed after SEND drain without waiting for
ACKs; the sink waits for clean EOF and independent READs before SINK_END.
The single 10 s ACK/DATA setup deadline is serviced during nonblocking source
DATA connect. Already observed post-terminal bytes fail, but no EOF wait or
proof about bytes arriving after the final nonblocking observation is implied.
Receipt workers abandon private state with `_exit` rather than call `dp_close`,
including after successful output. Fatal/ambiguous reaps and unproved ownership
at settle expiry immediately abort nonzero without cleanup. This is not proof
of bounded kernel teardown; native qualification remains mandatory.

[`FWD_LATENCY_CONTRACT.md`](FWD_LATENCY_CONTRACT.md) specifies every wire and
JSONL field, publication/exit requirements, clock identity, and P2 validation
rules. The implementation and fixtures require independent review and native
qualification; mock results are not measurements, and no CPU or latency win
is established by this instrumentation.

### Explicit socket binding

For multiple NICs on the same subnet, set both the local IP and device:

* Client: `--bind-ip IP --bind-dev IFACE` applies `SO_BINDTODEVICE` and
  `bind(IP, 0)` before every connect (including fanout receivers).
* Server/relay listener: `--addr IP:PORT --bind-dev IFACE`. Accepted
  connections inherit the listener's device binding, including the return path.
* Relay egress: `--backend-bind-ip IP --backend-bind-dev IFACE` selects
  the source and device independently of the front listener.

Source IPs are numeric IPv4 or IPv6 addresses, without a port. Bind failures
fail the run; there is no retry without the requested binding. Omitted flags
retain ordinary routing. A source-IP bind alone does not select the device.
Device binding may require `CAP_NET_RAW` on older kernels; these evaluation
kernels permit the initial binding of an unbound socket without privilege.
No route or sysctl is changed. Record the flags and verify the path with packet
captures or NIC counters. See [`../../infra/TRIANGLE.md`](../../infra/TRIANGLE.md)
for the kc1/kc2/kc3 map and commands.

`--idle-close S` is an explicit quiet-period shutdown: after S seconds
without progress the endpoint closes its connections and finishes
normally. It exists for peers that never half-close, and as the
documented workaround for a current opaque-backend limitation: a server
that sent value frames does not always observe the peer's FIN (the armed
INSPECT at EOF never completes; kernel-side follow-up pending, see the
task ledger). The counts stay exactly what was measured and protocol
errors still fail the run; nothing is fabricated. `--idle-timeout`
remains the hard failure backstop.

## The event loop and DEFER_TASKRUN

libdp's rings are created `IORING_SETUP_SINGLE_ISSUER |
IORING_SETUP_DEFER_TASKRUN` (the opaque ABI requires it). With
DEFER_TASKRUN the CQ tail only advances inside `io_uring_enter()`, so a
`poll(2)` on the ring descriptor sleeps straight through arrivals -
measured as exactly one reply per poll slice. `bench_pump` therefore
waits with a bounded micro-poll: an adaptive `usleep` (50 us inside the
last 2 ms before a deadline, 200 us while the window is open, else 1 ms)
around repeated enters, which submit pending SQEs and run the deferred
completions. The `enters` column shows the cost; nothing is hidden.

In `--controlled` runs, control commands and pending acknowledgements are
serviced at a 1 ms monotonic interval. Empty control-socket reads are therefore
independent of completion and pressure-retry rates. The safety deadline is
checked on every control tick; command timestamps record actual processing,
and STOP acknowledgement still follows the completed drain.

## CSV

One line per process, on success, on stdout only. `--header` prints the
header line first. Empty fields mean "not applicable".

| # | column | meaning |
| --- | --- | --- |
| 1 | `test` | `stream maerts rr fwd hold fanout` |
| 2 | `backend` | `copy` or `opaque` |
| 3 | `mode` | the `--mode` for `stream` and the `fwd` sink, `-` otherwise |
| 4 | `size` | `--size` |
| 5 | `flows` | connections this endpoint manages (`fanout`: receivers + 1) |
| 6 | `depth` | the outstanding cap |
| 7 | `secs` | the measurement window; see below |
| 8 | `bytes` | message **body** bytes counted (prefixes and hellos excluded) |
| 9 | `msgs` | messages counted |
| 10-13 | `inspects takes skips reads` | from `dp_counters` |
| 14 | `frames` | `dp_send` calls (`frames_generated`, column 28, counts `value = NULL`) |
| 15-17 | `sqes cqes enters` | ring counters from `dp_counters` |
| 18 | `copied_bytes` | `dp_stat`: receive/capture copies; see below |
| 19 | `backing_bytes` | `dp_stat` at the end of the run |
| 20 | `rate` | the configured offered rate; `0` = closed loop |
| 21 | `ebusy` | staging calls retried after `-EBUSY` |
| 22 | `enospc` | takes and sends restaged after `-ENOBUFS` |
| 23 | `pacer_stalls` | open-loop departures dropped because the depth cap was full |
| 24 | `verify_errors` | nonce or payload mismatches |
| 25 | `read_bytes` | obench's sum of `dp_read` results (explicit READ copies) |
| 26 | `inspect_bytes` | obench's sum of `dp_inspect` results (header copies) |
| 27 | `held_peak_bytes` | peak bytes held by obench bookkeeping (warm-up values, the hold FIFO) |
| 28 | `frames_generated` | generated-only frames |
| 29 | `pressure_events` | from `dp_counters` |
| 30 | `role` | `client server relay` |
| 31 | `throughput_bps` | `bytes / secs` |
| 32-35 | `lat_p50_us lat_p99_us lat_p999_us lat_max_us` | rr client only |
| 36 | `lat_samples` | latency samples offered; at most 2 M are retained via reservoir sampling |
| 37 | `rr_mode` | `echo` or `cached` for `rr`, `-` otherwise |
| 38 | `tx_setup` | how this endpoint's sender obtained its payload: `receive_once` (received from the peer), `create` (generated in userspace and `dp_create()`d - needs the CREATE kernel control), `echo_request` (the rr echo server answers with the request body itself), `generated` (load-generator frames), `-` (pure receiver) |
| 39 | `pacer_lag_max_us` | open loop only: the worst actual-minus-scheduled departure; 0 when `rate 0` |
| 40 | `creates` | `--tx-setup create`: CREATE requests completed (one per flow; setup, excluded from the window) |
| 41 | `create_bytes` | `--tx-setup create`: payload bytes created once per flow (the setup copy; on opaque also inside `copied_bytes`) |

### Windows, throughput and what "msgs" means

Fixed RR echo verification binds each reply to the FIFO request when its body
completes. The expected nonce is retained in the reply's read-chain record, so
a receive staged before its request and later request-record reuse cannot
change verification. Slow fanout receivers are serviced inside staging retries
as well as the outer loop. Their artificial delay applies while generating;
after the window closes they drain all queued records without further delay.

* Sender roles (the client in `stream`/`fwd`/`hold`/`fanout`-source and
  `rr`, the server in `maerts`) stage for `--secs` from the first staged
  frame and count a message only when its last frame completes inside the
  window; `secs` is the configured window. The drain of frames still in
  flight at the window end is bounded by `depth` per flow and is not
  counted.
* Receiver roles (servers, sinks, the relay, the `maerts`/`rr`/`fanout`
  clients) count every message they complete and report the measured span
  first-counted to last-counted as `secs`.
* The relay counts at the take (forwarding admission). It stops admitting
  another header/body when its paired backend has `depth` pending sends,
  then resumes after send completions, including while draining buffered EOF.
  This bounds the relay's send queue as well as the source's submissions.
  Earlier versions capped only source submissions; relay admission continued
  until library request or memory limits applied instead of the depth cap.
  The `fanout` client counts what its receivers
  receive, so successful completion requires `client msgs = N * server
  msgs`; the fanout server's `frames` column shows the N sends per message.
* `rr` latency runs from the request's `dp_send` admission to the
  completion of the reply's body decision, in microseconds.
  Percentiles use the retained sample (at most 2 M); `lat_max_us` is the
  exact maximum across all offered samples.

### Closed loop and open loop

`--rate 0` (the default) is a **closed loop**: exactly `depth` requests
outstanding per flow, as fast as the system answers. Latency percentiles
then measure in-flight service time under saturation, not queueing delay
at an offered rate, and the CSV says `rate 0`. `--rate R` is open loop: R
departures per second, spread round-robin over the flows; a departure due
while the flow is at the depth cap is **dropped and counted** in
`pacer_stalls`, so the offered rate degrades visibly instead of silently
queueing. Do not read closed-loop percentiles as response time at load.
The pacer is not a fixed 50 ms tick: the loop wakes at the next scheduled
departure (bounded for liveness), latency runs from the request's actual
admission timestamp, and `pacer_lag_max_us` (column 39) reports the worst
departure delay so pacing quality is visible.

### copied_bytes, read_bytes, inspect_bytes

Three different copy categories, reported separately; the tool claims no
equality among them:

* `copied_bytes` (column 18) is whatever `dp_stat` reports: opaque counts
  capture copies the kernel made (the copy fallback); the copy backend
  counts bytes copied into values and inspect buffers.
* `read_bytes` (column 25) is obench's own sum of `dp_read` completion
  results: explicit READ_OBJECT copies, the price of `--mode consume` and
  `--verify`.
* `inspect_bytes` (column 26) is the sum of `dp_inspect` results: header
  copies, 8 bytes per framed message (16 for `rr` requests).

So in `stream --mode consume` over the copy backend `read_bytes == bytes`
holds exactly (every body byte read once), while `copied_bytes` also
contains the header inspection copies and the take copies and is expected
to exceed `bytes`. In fixed `discard` nothing is inspected, taken or read.
Report the measured values; compute fractions in the scripts.

### Asynchrony

Staging calls that return `-EBUSY` are retried after a reap (column 21).
A take or a non-last send that completes `-ENOBUFS` is restaged once quota
allows (column 22); the hold server additionally evicts down to half its
budget on pressure, as `DESIGN.md` section 4.5 asks. A relay forward is a
`last` send: if it fails admission the library has already released the
reference (dp.h), so it cannot be restaged and the run fails loudly
instead of corrupting the stream.

## dp_compact

`--compact` calls `int dp_compact(struct dp_value *, uint64_t tag)`,
libdp's asynchronous compaction request; `dp.h` now declares it and
obench's earlier temporary local declaration is gone (`run_integration.sh`
still fails if both ever exist again).

## Multicore: run_multicore.py

`run_multicore.py` drives W independent obench **processes** per side -
one ring and one store each; a shared store would need a new dp API that
does not exist, and nothing here claims one event loop is multicore.
Worker i listens on `bind:base_port+i` and client worker i connects its
`--flows-per-worker` connections to exactly that port; readiness comes
from the server's stderr listen line, never a probe connection (a probe
would consume one of the exactly-expected flows and the server would
reject a real one). Each process is pinned with `os.sched_setaffinity`
from `--server-cpus`/`--client-cpus`. `--mem-total` is split evenly
(`mem_total // workers`, the same rule for copy and opaque; both numbers
land in the aggregate CSV).

Outputs: `per-worker.csv` (bytes, msgs, window per worker plus the CSV
path) and `aggregate.csv` (one row per side). The aggregate divides the
summed bytes by the **common** measurement window, never the sum of
per-worker throughputs over unequal windows: the staging side's worker
windows must match `--duration` within `--window-tolerance`, receiver
spans must cover the window plus at most `--recv-slack` (they count the
drain tail by design), and any violation or any nonzero worker exit
fails the run with **no aggregate written** - there is no partial
success.

## Tests

* `tests/unit.c` - the wire helpers, the deterministic payload (including
  corrupted-byte detection and short-nonce echo verification), the
  percentiles, the hold rule, the chunk planner against the direct math,
  the framing-boundary chunk counts, and the store-allowance estimate.
* `tests/dp_mock.c` - the contract test double described above.
* `tests/socket_binding.c` / `tests/run_tests.sh network` - real IPv4/IPv6
  sockets check source selection, listener-device inheritance, bidirectional
  bytes, rejection of invalid bindings without unbound fallback, and flag scope.
* `tests/fwd_latency.c` - offline wire, ledger, output-queue, verifier lifetime,
  STOP/drain and failure fixtures, plus actual C source/relay/sink and independent
  fault-injecting peers over `dp_mock` and loopback. These exercise the protocol,
  not native libdp or benchmark performance.
* `tests/fwd_pacer.c` and `tests/fwd_pacer_session.c` - rational fake-clock,
  full 1 MiB depth-4 sender/STOP/body-tail checks and source/relay/sink paced
  `dp_mock` sessions at fixed 3 messages/s, with independent raw-stream and
  JSON accounting oracles. Session artifacts include control traces and child
  exits. These are local correctness fixtures, not native qualification or
  performance results.
* `tests/run_tests.sh [unit|receipt|receipt-independent|pacer|network|e2e|smoke|fanout|fanout-progress|all]`, `SAN=1` for ASan and
  UBSan - builds against the double and runs the matrix: every stream
  mode at 1 KiB and 1 MiB with verification, `maerts` at flows 1, 2 and 4
  (with `--compact`), `rr` cached and echo at depth 1 and 16 plus open
  loop, echo at 1 B and in fixed mode, `fwd` through the relay into a
  verified sink, `hold` at shares 0, 0.5 and 1 with a 4 KiB budget
  check, `fanout` with a slow receiver, and the CLI rejections.
* `tests/run_integration.sh` - the real-`libdp.a` matrix on the host
  (copy backend): RX both modes at 1 B..32 MiB, maerts multi-flow, rr
  cached/echo/rate, the fwd chain, plus `tests/run_netperf.sh`; `SAN=1`
  builds and runs the same under ASan/UBSan with leak detection.
* `tests/run_netperf.sh` - the multicore matrix through
  `run_multicore.py` (2 workers, flows 1 and 4, sizes 1K/1M, RX both,
  TX, RR echo and cached, small sizes, an open-loop case, and a negative
  case that must not produce a CSV).
* `tests/run_umlst_guest.sh` - the opaque backend on the pinned UML
  kernel (hash-verified) in a confined root copy: RX discard/object at
  64 B..32 MiB, maerts flows 2, rr echo (64 B, 1K, 1M) and cached, a
  copy-backend control case, and a 2-worker multicore run inside the
  guest.

* `tests/create_test.c` - the `dp_create` public-API regression, both
  backends (`copy` on the host, `opaque` in the guest): positive
  create/read/send-repeat/free, source overwrite after the completion,
  staging errors with no event, kernel `EFAULT` with no handle leak
  (opaque), a >64 KiB source as a true kernel object, and the staging
  cap (`-EBUSY`) with retained sources all completing.
* `tests/run_umlst_create.sh` - two confined UML boots: the CREATE
  kernel (hash-verified) runs `create_test` opaque plus the maerts
  `--tx-setup create` matrix (1K/1M, flows 1/4, `--compact`, a
  2-worker multicore create run) with receive_once/echo/copy controls
  and KUnit 31 enforced; the pinned v9 kernel must keep receive_once
  working and reject `--tx-setup create` cleanly (nonzero, no CSV).
  The vendored UAPI add-on is documented in `../../uapi/ADDONS.md`.
## Known limits

* One receive decision per connection at a time (the okvs first-cut parser
  shape); parallelism comes from flows, not from per-connection lookahead.
* The client's send path is generated-only frames by construction; on the
  opaque backend the client pays one copy per 64 KiB frame. Only the
  server side carries values.
* Cached `rr` keeps one value per connection and `maerts` one per flow:
  `flows * size` bytes stay held for the whole run. `obench` warns when
  that approaches `--mem`.
* The event loop micro-polls (see "The event loop and DEFER_TASKRUN");
  the `enters` column carries the wakeup cost and must be reported.
* T4's added relay latency is not implemented yet; the relay reports
  throughput and counters only. The run scripts measure added latency
  around the relay separately.
* Receipt-v1 covers controlled framed COPY endpoints only. It needs an
  independently validated source-local collector window and paired sidecar/
  process evidence; the local contract-double fixtures do not qualify native
  behavior or establish a latency/CPU performance claim.
* No `perf stat` integration; CPU counters come from the run scripts.
* The copy backend's receive buffer retains undecided bytes; a skip
  longer than `--rx-buf` relies on the skip-progress reclaim fixed in
  this tree, and very long single-message skips still deserve a larger
  `--rx-buf` for headroom.
