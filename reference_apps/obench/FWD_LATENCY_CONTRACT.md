# Framed-T4 receipt-v1: C/P2 handoff

**Status: implemented for controlled COPY endpoints and local mock fixtures;
not independently reviewed or natively qualified.** This describes the exact
current C producer, not a claim that P2 integration or performance measurement
is ready. P2 must independently validate both endpoint artifacts and the normal
process/control exits; a sidecar alone is not a PASS.

The metric is **source staging -> verified sink + direct ACK return latency**:
`receipt_ns - stage_ns`, in the source's `CLOCK_MONOTONIC`. It includes source
generation/admission, the data path, sink scheduling and full-body verification,
the direct ACK return and source observation. It is not DUT-only or one-way
latency. No sink clock is subtracted from a source clock. Legacy CSV remains
41 columns (48 controlled), its latency fields remain RR-only, and T4
`lat_samples` remains zero.

## Policy, identity and lifecycle

Enabled endpoints are controlled, framed, single-flow COPY T4 client/source and
server/sink; the relay is unchanged. Body size is 16..1048576 bytes. The sink
requires `--mode sample-verify`; `--fixed`, `--verify`, `--idle-close`, and
receipt instrumentation on the relay are rejected. `--rate` remains RR-only;
the optional separate source-only `--fwd-rate` is specified below. The store
allowance must be at least `16 * body_size`.
Both endpoints require a lower-case 32-hex-digit epoch, path `0..11`, sample
seed and log2 `0..63`, output path and explicit ACK device. The source also
requires numeric `--fwd-ack-connect IP:PORT` and `--fwd-ack-bind-ip IP`; the
sink requires numeric `--fwd-ack-listen IP:PORT` and `--fwd-ack-peer-ip IP`.
ACK addresses must match families, ports are decimal `1..65535`, and wildcard
ACK addresses are rejected. Receipt DATA `--addr` must also be numeric; a
source destination cannot be wildcard. Both ends check actual socket names and device binding;
there is no unbound fallback or reconnect. IPv6 socket addresses use brackets.

`--fwd-base-payload-seed` defaults to 1 and the existing `--seed` must equal
`mix64(base_payload_seed ^ path)`. `--fwd-run-id` and `--fwd-case-id` default
to `unspecified`; each and the device must be a nonempty token of at most 96
ASCII letters, digits, `_`, `-`, or `.` (device also shorter than `IFNAMSIZ`).
The source and sink must be given the same policy and path-derived seed. The
body nonce starts at 0 and increases for every started message. `mix64` uses
unsigned 64-bit wraparound:

```
z += 0x9e3779b97f4a7c15
z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
z = (z ^ (z >> 27)) * 0x94d049bb133111eb
return z ^ (z >> 31)
```

A nonce is selected iff
`mix64(nonce ^ sample_seed ^ mix64(path)) & ((1ULL << sample_log2) - 1)`
is zero. Selected sample IDs are dense and 1-based in message order. The
source registers its timestamp before building/staging the first frame, and
accepts valid ACKs out of order by ID. The sink skips unsampled bodies; for a
selected body it takes the value and verifies every byte against its own
expected nonce and path seed before queuing an ACK. Queue, sample, verifier,
ping, malformed, duplicate, stale, unknown, corruption and data errors fail
the session; samples are never thinned or ACK-credit-paced.

HELLO/HELLO_ACK and DATA readiness precede READY; sink decisions and source
generation begin only after their respective GO. WARMUP_DONE does not clear
samples. On source STOP, no new messages or pings begin, the current framed
message is finished and SENDs drain. SOURCE_END is queued and DATA is closed
without waiting for receipts, so FIN can propagate independently of the
sidechannel. SOURCE_END can arrive before the data tail. The sink waits for
clean frame-boundary EOF, conservation and all independent READ completions;
it sends SINK_END after all selected ACKs. The source waits for all ACKs and
SINK_END, queues END_OK, and flushes it before successful completion. The sink
must actually receive END_OK and remain alive until its controller STOP.
After SINK_END at the source or END_OK at the sink, any observed byte is an
error, including a partial header or bytes already buffered at a service-budget
boundary. Completion requires no buffered/partial parser input and a final
nonblocking socket observation, not peer EOF. This cannot prove that a peer
will not send bytes after that observation; both peer outcomes remain required.
Each successful sidecar is published before that endpoint's STOPPED reply.

The source uses one absolute 30000 ms deadline from processing STOP for the
partial-message finish, data close and receipt/END drain; it is not renewed per
step. One absolute 10-second setup deadline starts after ACK socket setup and
covers HELLO/output flush **and DATA connection readiness**. Receipt DATA
addresses are numeric-only; source DATA connect is nonblocking and services
ACK and control while pending, with SO_ERROR checked before accepting writable
readiness. A blocked connect cannot publish READY or accept GO. This is not a
hard bound on arbitrary kernel syscalls, pre-deadline allocation/file setup,
process exit or resource retirement.

Receipt workers use process-only ownership abandonment, including on normal
completion: they never call `dp_close` or application teardown. This is
necessary because the public API does not expose a complete accept/internal
work retirement ledger and `dp_close` can conceal a fatal reap. Success output
is flushed first, then `_exit(0)`; failure output is best effort, then a nonzero
`_exit`. Any negative application `dp_reap` (including EINTR and EBUSY, whose
provenance is not assumed) immediately calls `_exit(70)` without logging,
statistics, cleanup, destructors or atexit. Expiry of bounded failure settling
with connection/READ ownership still outstanding uses the same immediate abort.
No retry is counted as an empty/settled ledger. Process abandonment is not
proof of bounded kernel teardown or resource retirement; native lifecycle
qualification in an approved isolated fixture remains mandatory.

## Sidechannel wire format

Integers are unsigned little endian. Each record has a 48-byte header:

| Offset | Type | Field |
|---:|---|---|
| 0 | 4 bytes | ASCII `OFL1` |
| 4 | u16 | version `1` |
| 6 | u16 | record type |
| 8 | u32 | exact total record length |
| 12 | u32 | flags |
| 16 | 16 bytes | epoch |
| 32 | u32 | path `0..11` |
| 36 | u32 | connection index `0` |
| 40 | u64 | record ID |

| Type | Value | Bytes | Header ID | Payload, in order |
|---|---:|---:|---|---|
| HELLO | 1 | 112 | 0 | HELLO below, sender role 1 |
| HELLO_ACK | 2 | 112 | 0 | HELLO below, sender role 2 |
| ACK_VERIFIED | 3 | 72 | 1-based sample ID | u64 nonce, body length, verified bytes |
| PING | 4 | 48 | 1-based, increasing ping ID | none |
| PONG | 5 | 48 | echoed ping ID | none |
| SOURCE_END | 6 | 96 | 0 | END below |
| SINK_END | 7 | 96 | 0 | END below |
| END_OK | 8 | 96 | 0 | exact SINK_END echo |
| ERROR | 9 | 64 | 0 | u64 reason, u64 offending record ID |

HELLO is four u64 values (body size, payload seed, initial nonce, sample seed)
followed by eight u32 values (sample log2, sender role, sample cap, output
queue cap, verifier slots, empty-receipt poll microseconds, drain milliseconds,
ping Hz). Fixed values are initial nonce 0, cap 65536, queue 4096, slots 16,
poll 50, drain 30000 and ping rate 5. Peer configurations must match.

END is six u64 values: messages, body bytes, selected, verified, ACK records,
final nonce. SOURCE_END reserves verified and ACK counts as zero; SINK_END
and END_OK require both to equal selected and set flags `1` (clean DATA EOF).
All other flags are zero. Final nonce is `UINT64_MAX` for zero messages,
otherwise messages minus one. C's best-effort ERROR currently uses payload
reason `1` and offending ID `0`; it can be absent if the queue or socket fails.
PING/PONG have their own identity space and do not complete samples.

## JSONL format and publication

One UTF-8 JSON object per line, in this order: exactly one `header`, zero or
more `sample` records, zero or more `ping` records, exactly one `summary`.
The summary must be the final line. Numeric values are JSON integers (64-bit
unsigned except signed clock offsets and `pid`); consumers must not round them
through floating point. Booleans are JSON booleans, absent observations are
JSON `null` where specified. The base fields below are always emitted;
the optional pacer fields below occur only on a nonzero-rate source. No
collector-window fields are emitted. Lines include their terminating newline.
Header/summary are bounded at 8192 bytes each, sample/ping lines at 384 bytes,
and the entire file at 32 MiB, with at most 65536 samples and 8192 pings.

Before READY, C opens `<output>.tmp.<pid>` with `O_EXCL` and mode 0600. After
drain/failure it writes the complete file, checks write/flush/fsync/close, and
uses `renameat2(..., RENAME_NOREPLACE)` to publish without overwriting an
existing output. It does not fsync the parent directory. Failed publication
is fatal and may leave a temporary file; a failure sidecar is best effort, not
guaranteed if setup/allocation or output itself failed. Never accept an
incomplete file, missing footer, `status:"fail"`, or a success sidecar with a
failed process, CSV or STOPPED exchange. In particular publication precedes
CSV/control output, so a later output/control failure can leave an `ok` file.

### Header

| Fields | Type and meaning |
|---|---|
| `record`, `schema`, `metric`, `unit` | strings: `header`, `obench-fwd-receipt-v1`, `source_staging_to_verified_sink_ack`, `ns` |
| `run_id`, `case_id` | configured tokens |
| `role` | `source` or `sink` |
| `path`, `epoch`, `connection` | integer path, lower-case 32-digit hex string, integer `0` |
| `pid`, `hostname` | process ID and local hostname token |
| `body_size`, `base_payload_seed`, `payload_seed`, `sample_seed`, `sample_log2`, `initial_nonce` | configured/derived unsigned integers; nonce origin `0` |
| `sample_cap`, `queue_cap`, `verifier_slots`, `poll_us`, `drain_ms`, `ping_hz`, `ping_cap`, `progress_records`, `progress_bytes` | fixed integers `65536`, `4096`, `16`, `50`, `30000`, `5`, `8192`, `64`, `8192` |
| `ack_device`, `ack_local_ip`, `ack_local_port`, `ack_peer_ip`, `ack_peer_port` | actual bound ACK device and numeric socket tuple |
| `data_local_ip`, `data_local_port`, `data_peer_ip`, `data_peer_port` | actual numeric DATA socket tuple |
| `clock_before` | clock object described below |

In a failure sidecar, setup may have stopped before the socket or hostname
was captured, leaving the corresponding string empty and port zero. Such
placeholders are diagnostics, never valid endpoint identity evidence.

### Sample and ping records

Source sample: `record:"sample"`, `id`, `nonce`, `stage_ns`, `receipt_ns`,
`status`. `status` is `acked` with an integer `receipt_ns`, or `pending` with
`receipt_ns:null`. Times are source monotonic ns; valid receipt is no earlier
than stage. Sink sample: `record:"sample"`, `id`, `nonce`, `observed_nonce`
(integer or null), `verified_bytes`, `verify_start_ns`, `verify_end_ns`,
`ack_queue_ns`, `status` (`verified`, `failed`, or `pending`). Sink timestamps
are sink-local monotonic ns; `ack_queue_ns` is the queue attempt, not remote
observation. For failed/pending records unobserved timestamp fields can be
zero, and `verified_bytes` is bytes read before failure, not proof of success.

Both roles emit `record:"ping"`, `id`, `send_ns`, `receive_ns`. At the source
these are PING queue time and PONG observation time (`null` if missing). At
the sink they are PONG queue time and PING observation time, respectively;
the send timestamp can therefore be later than receive. Pings measure the
whole direct round trip plus scheduling, not ACK-return alone. Do not subtract
them to infer one-way data latency.

### Clock object

`clock_before` and `clock_after` each contain `valid` (boolean), `boot_id`
(string), `time_ns_dev`, `time_ns_ino`, `monotonic_offset_sec`,
`monotonic_offset_nsec`, `boottime_offset_sec`, `boottime_offset_nsec`,
`resolution_ns`, `captured_ns` (integers). The namespace device/inode and
offsets are read from the local process; resolution and capture use
`CLOCK_MONOTONIC`. Success requires valid before/after IDs, equal boot ID,
namespace device/inode and offsets. A failed capture has `valid:false` and
may contain zero or partially captured fields. P2 must additionally compare
the source's identity to its own host collector/window identity; equality of
hostnames or across-host monotonic timestamps is not sufficient.

### Summary

| Fields | Meaning |
|---|---|
| `record`, `schema`, `status`, `reason`, `clock_after` | `summary`, schema as above, `ok`/`fail`, first failure reason or empty string, final clock object |
| `messages_started`, `messages_staged`, `messages_send_completed` | source message counts; zero on sink |
| `messages_received`, `bytes_received` | sink completed message/body byte counts; zero on source |
| `selected`, `verified`, `acknowledged`, `pending` | selected records; sink local verified and ACK queued, or source verified from received SINK_END (zero before it) and ACKs observed; `pending = selected - acknowledged` |
| `verifier_active`, `verifier_high_water`, `verifier_overflows` | current/high-water slots and overflow events |
| `queue_high_water`, `queue_overflows` | ACK output queue high-water and overflow events |
| `bad_receipts`, `duplicate_receipts`, `unknown_receipts`, `stale_receipts`, `mismatched_receipts`, `out_of_phase_receipts` | source parsed invalid-ACK counts and categories; structurally malformed records may fail before being classified as receipts |
| `after_failure_receipts` | always `null`: the producer stops observing receipts after failure |
| `sample_overflows`, `ping_overflows`, `cancelled_reads`, `cleanup_unobserved_verifiers` | overflow events, observed `-ECANCELED` READs, and the retained compatibility field `cleanup_unobserved_verifiers` (zero in emitted files; an expired settle with active verifiers aborts before publication) |
| `ping_count`, `pong_count` | source PINGs queued/PONGs observed, or sink PINGs observed/PONGs queued |
| `input_bytes`, `input_calls`, `input_eagain`, `output_bytes`, `output_calls`, `output_eagain` | ACK socket bytes, recv/send calls and EAGAIN events |
| `max_service_gap_ns`, `errors` | maximum observed time between progress calls, and failure calls; no hard latency bound is implied |
| `source_end`, `sink_end` | END object below or `null` if not sent/observed |
| `clean_data_eof`, `end_ok_sent`, `end_ok_received`, `output_queue_empty`, `data_terminal`, `stop_in_message` | booleans; `end_ok_sent` means queued (successful source additionally requires empty queue), `clean_data_eof` is sink-local, `stop_in_message` is source-local |
| `samples_written`, `pings_written` | number of preceding records of each kind |

An END object contains integer `messages`, `bytes`, `selected`, `verified`,
`ack_records`, `final_nonce`; `final_nonce` may be `18446744073709551615`.
Successful paired artifacts require source started = staged = send completed
= sink messages received = both END message counts; byte counts must match
`messages * body_size`; sample IDs/nonces must match across endpoints; every
selected sample must be verified and ACKed, no pending sample, all PONGs
observed, and the matching END/END_OK and terminal conditions must hold.
Check the relay's independent CSV counts and all endpoint/relay exits too.

For a measurement, P2 must choose starts in the source-local window
`[start,end)` and include ACKs received after the window, while rejecting any
session failure or censored start. Pool the raw per-path samples rather than
averaging worker percentiles. An empty eligible set is unavailable, not zero
latency. This producer does not perform that selection or validate the
collector clock, and it supplies no matched-load or CPU comparison.

## Source-only fixed-slot pacer: provisional P2 handoff

These additions are **not stable/qualified** until combined P1v3/P2/pacer
independent review. `--fwd-rate` is a decimal integer in `0..1000000000`;
explicit use is receipt-v1 client/source only. At `0` the sidecar and legacy
CSV have exactly the unpaced P1 fields. Sink and relay receive no pacer flag;
P2 must carry the frozen nonzero rate in the case identity and pass it only to
the source. Existing RR `--rate` and CSV `rate` remain unchanged; CSV zero is
not evidence that an opt-in T4 source was unpaced. Existing fixed per-path
payload/sample seeds are unchanged. There is no phase option: each independent
source's phase is explicitly zero. A paced source preallocates and touches one
additional 16-byte slot/schedule record per sample capacity (1 MiB at 65536);
the unpaced sample allocation is unchanged.

On processing GO, the source takes `epoch_ns` from its own `CLOCK_MONOTONIC`.
It is not reset at WARMUP_DONE or START_MEASURE and is not the collector
window. Slot `i >= 0` has boundary `epoch_ns + floor(i*1e9/rate)`; checked
128-bit arithmetic rejects unrepresentable counts/deadlines. A boundary is
eligible at `now >= boundary`; at an exact next boundary the previous slot
has expired. The producer classifies all older unprocessed slots as missed,
then attempts at most the current slot if idle and frame depth permits. If a
partial message or depth cap blocks it, the current slot is missed at that
observation; it is not retried. A first `dp_send` rejected for `EBUSY` or
`ENOBUFS`, or a first-frame build/preemption crossing the next boundary, also
misses the attempt without consuming a nonce. Any subsequent chunks of an
admitted frame proceed under depth and P1's progress/drain rules, independently
of ACKs. On processing STOP no further start is allowed. All unclassified
boundaries `<= stop_ns` are counted missed; this inclusive STOP convention
also handles a boundary exactly equal to STOP without ambiguity. Nothing
accrues after STOP; a partially staged message is completed once, including
the final 8-byte tail, before source END. This does not change the source
collector's independent half-open `[start,end)` selection.

For a paced source, the header has a `pacer` object with exact keys:
`policy` string `fixed-slot-v1`, unsigned `rate`, unsigned `epoch_ns` (or
`null` if GO was never processed), unsigned `phase_ns` always 0, unsigned
`lag_ceiling_ns = floor(1e9/rate)`, and string `stop_boundary = inclusive`.
Every source sample additionally has unsigned `slot`, `scheduled_ns`, and
`lag_ns = stage_ns - scheduled_ns`. These and the existing `stage_ns` and
`receipt_ns` are source-local monotonic times. The regular `metric` remains
staging-to-verified-ACK; scheduled-to-verified-ACK is computed separately as
`receipt_ns - scheduled_ns`, without subtraction of ping or another host's
clock. Require stage/receipt ordering and exact slot mapping.

The paced source summary has a `pacer` object with unsigned `offered`,
`attempted`, `admitted`, `missed`, `blocked`, `attempt_failed`, `late`,
`lag_max_ns`, `partial_at_stop`, `drained_after_stop`,
`sends_completed_after_stop`, and `stop_ns` (unsigned or `null` if STOP was
not processed). These counts cover **all** slots and
starts, including unsampled messages. `blocked` is the subset missed when the
current slot was observed busy/depth-blocked; skipped overdue slots are also
in `missed`. `attempt_failed` counts first-frame rejection/expiry and is also
in `missed`; `attempted = admitted + attempt_failed` and
`offered = admitted + missed`. `late` counts admitted starts whose stage lag
is strictly greater than the common ceiling; `lag_max_ns` is over all admitted
starts, not just samples. `partial_at_stop` is 0 or 1; `drained_after_stop`
counts completion of that same started message after STOP and must equal it
for a successful drain. `sends_completed_after_stop` counts last-frame SEND
completions observed after STOP (including an already fully staged message),
not verified receipts. Successful artifacts require a non-null epoch/STOP,
exact offered count for boundaries in `[epoch_ns,stop_ns]` and all conservation
equalities. Receipt `status:"ok"` denotes the protocol result; it does **not**
automatically fail when slots are missed or late. P2's matched-load gate must
independently reject any nonzero `missed` or `late` over the whole lifetime.
A failed session's partial counters are diagnostics, not a qualification.

Known pacing limitation: while a source is mid-message or depth-blocked, the
driver can still wake at each scheduled boundary to classify missed slots. At
the highest allowed rates this may approach continuous CPU use. This version
does not add an eligibility-aware wake optimization or make an extreme-rate
performance claim; use a separately qualified modest rate for matched-load
work.

P2 must check the source clock identity against the source collector; retain
sampled messages with `start <= stage_ns < end`, including ACKs after `end`.
For the identical selected population pool raw source-local staging-to-ACK
and scheduled-to-ACK durations separately, and report p50/p95/p99 and observed
sample maximum with counts and per-path/direction distributions. Derive planned
offered slots in a collector window from the same absolute schedule and its
half-open boundaries; sparse records cannot establish whole-window admitted or
delivered goodput. The matched-load recipe freezes a common rate at 75% of the
lower independently qualified capacity, requires at least five interleaved
60-second pairs, and preserves every failure. No local mock result establishes
that qualification or any native performance claim.
