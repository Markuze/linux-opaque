# Forwarding: upstream integration handoff

**Snapshot: 2026-10-27.** This is an additive handoff of completed evidence,
not a new native qualification. For reproduction conditions, actual test
exits, failure history, measurement limits, and small original artifacts, read
the [detailed handoff](eval/2026-10-27-forwarding-upstream-handoff/README.md).

## What to integrate or investigate

| Status | Finding and upstream action |
|---|---|
| **PUBLISHED FIX** | Kernel OPAQUE pressure retry/restore repair: [`dd3a6015b03d35003cbf08a4149a1baae7faeb5d`](https://github.com/Markuze/ceph-client/commit/dd3a6015b03d35003cbf08a4149a1baae7faeb5d), based on `60a2fdcd67e92a86a42ff9e475986010e98a3d5f`; [public branch](https://github.com/Markuze/ceph-client/tree/fix/opaque-pressure-backoff-2026-10-27). Preserve first partial-failure recovery, capacity/wakeup checks, prefix order and FIN handling. Final KUnit 50/50 and native syscall 102 PASS / 0 FAIL / 6 SKIP are correctness evidence, not a CPU result. |
| **PUBLISHED FIX** | Bounded relay receive admission behind a blocked send: [`bf3dd5d5ba997ccf4b9feea89c38ec30b2364f3b`](https://github.com/Markuze/zc_proxy/commit/bf3dd5d5ba997ccf4b9feea89c38ec30b2364f3b). |
| **PUBLISHED FIX** | Independently, bound control-socket polling to 1 ms while checking safety deadlines every tick: [`f7dbb4da10fa47d4870e5eabbf338f3d03c3a653`](https://github.com/Markuze/zc_proxy/commit/f7dbb4da10fa47d4870e5eabbf338f3d03c3a653). The application fixes are already ancestors of main; their combined source snapshot is `6a4206e7e9cd538e56f3d7475e220e12858da380`. Do not reimplement or cherry-pick them into a tree that already contains them. |
| **REPORT V4 PATCH INTEGRATED** | [Approved report-v4 patch integration](eval/2026-10-27-report-wait-integration/README.md), source [`b8f04342da4db54f7f9d44a7c09f205a8e6653fb`](https://github.com/Markuze/zc_proxy/commit/b8f04342da4db54f7f9d44a7c09f205a8e6653fb), includes the supplied-rate-minus-`None` and CPU fallback corrections. Later author commit `77c6715c887b654507ca4e6ec684b65531d23538` has identical three-file diff/blobs; do not cherry-pick it again. Preserve prior diagnostic strings, order and multiplicity without adding duplicates. RR `lat_seen` offered-versus-retained remains separate. |
| **PUBLISHED SCOPED BPF FIX** | [Backend poll-error repair](eval/2026-10-27-bpf-backend-poll-error-repair/README.md), source commit [`668c61fbe8e84f5a474eccbe4d9eceb1e4296466`](https://github.com/Markuze/zc_proxy/commit/668c61fbe8e84f5a474eccbe4d9eceb1e4296466), is the independently approved five-file cherry-pick of `a5d78654084d5215b5478348129209838509af52`. It handles fresh matching backend ERR/NVAL before ordinary ACK/listener progress in the same snapshot and detaches matching invalid descriptors before cleanup. This is not native TCP_BPF qualification, missing-byte recovery, proof of the historical errno, or the separate kernel walker repair. |
| **CONFIRMED SOURCE BEHAVIOR; IMPACT UNMEASURED** | In `apps/obench/obench.c:bench_pump`, the T4 relay does not set `b->t0`, so an empty reap ordinarily selects a 1 ms sleep even while loaded, contrary to the 200 µs measurement-window comment. This is separate from control polling. Frequency and native CPU/latency impact are unknown; the application does not call the new completion-wait primitive. |
| **NATIVE FAILURES; CAUSE UNKNOWN** | Historical ordinary BPF ECHO preflight failed and its three measurements remain BLOCKED; FWD r02 failed during STOP and r03 remains BLOCKED. The older source-FIN fix [`a20115acc58415ac37d1aaf6267e79a6eff2a40b`](https://github.com/Markuze/zc_proxy/commit/a20115acc58415ac37d1aaf6267e79a6eff2a40b) does not establish a fix for these failures. The historical 65-second READY stall is also unresolved; never automatically replay uncertain delivery. |
| **CONFIRMED MECHANISMS; HISTORICAL TRIGGERS UNPROVED** | The [BPF forwarding diagnosis](eval/2026-10-27-bpf-forwarding-diagnosis/README.md) documents an early FWD b0 poll/recv spin, an offline-modelled backend error-hiding path, and an offline-modelled nested skb traversal omission numerically compatible with ECHO's short body. The actual FWD backend errno and ECHO skb tree were not recorded. The bounded loader repair is now published above; separate real-skb regression/repair work is not an approved kernel fix. |
| **PUBLISHED SCOPED FIX** | Observer service-stop timeout repair [`5093b7777d259d3119ec12df874aeaa4e73cd7f7`](https://github.com/Markuze/zc_proxy/commit/5093b7777d259d3119ec12df874aeaa4e73cd7f7) fixes a stop-command mismatch, not the unknown READY-stall cause. |
| **WAIT P1 PATCH INTEGRATED; NATIVE UNQUALIFIED** | [Completion-wait P1](eval/2026-10-27-report-wait-integration/README.md), source [`2ce5d2c6ff9a652c6b6bbbc3773a36730ba981e2`](https://github.com/Markuze/zc_proxy/commit/2ce5d2c6ff9a652c6b6bbbc3773a36730ba981e2), is the independently approved libdp-only patch integration; later author commit `284a6ef88ce8e4d782f8b27bf11d4b69ebe31e86` has the same approved file sections. Do not cherry-pick it again. No app caller, native qualification or bounded `dp_close()` is established. The [residual-pressure review](eval/2026-10-27-original-candidate-forwarding/reviews/residual-pressure/README.md) remains separately relevant. |
| **FATAL CLEANUP BUG; NO FIX OR NATIVE UAF CLAIM** | [Source and fake-counterexample evidence](eval/2026-10-27-current-closure-fatal-cleanup/fatal/README.md) shows `dp_close()` may break on fatal error and free COPY receive storage/direct-value pins before target and cancel retirement. Both inspected kernels queue asynchronous ring exit work; close/unmap, timeout, cancel ACK and SQ-head advance are not retirement barriers. For a first opt-in the design recommends whole-process nonzero `_exit` without cleanup, `auto_compact` off and no synchronous OPAQUE STAT, subject to separate implementation/review and native qualification. Process exit/VM containment is not a cleanup PASS. |
| **REVIEWED FANOUT FIX** | [Fanout request-credit/progress evidence](eval/2026-10-27-fanout-progress/README.md): integrated source commit [`4ff19405cc377df8260824eb4e9aae187cc3a7df`](https://github.com/Markuze/zc_proxy/commit/4ff19405cc377df8260824eb4e9aae187cc3a7df) is the reviewed fanout-only cherry-pick of author commit `a66a3a7fe78916ae135f480a39e7d1aac56516e7` (parent `6da3f7c2bda7a419b0970a9606b85af648ea2533`). It bounds aggregate SEND credits from effective `dp_limits()`, serializes RX/header/READ progress, and preserves source-tail/READ ownership. Review: **ACCEPT WITH CAVEATS** for this patch only. Saved mock/AF_UNIX O2, UBSan and policy checks passed; native COPY/OPAQUE was compile/link-only and neither executable was run. No P1 pacer integration or combined-release approval; the 30% CPU and matched-latency target remains unproven. The [matched O1 diagnosis](eval/2026-10-27-study-preflight-fanout-diagnosis/fanout/README.md) remains a historical mock observation, not a native reproduction. |
| **PUBLISHED SCOPED SEND FIX** | [Constant-time OPAQUE SEND unlink](eval/2026-10-27-opaque-send-unlink/README.md), source [`6d712434bf4fef2391bb792fcba2eaf02c7f0a04`](https://github.com/Markuze/zc_proxy/commit/6d712434bf4fef2391bb792fcba2eaf02c7f0a04), includes independently approved dumpability-safe tests. Combined wait/unlink deterministic checks pass plain and sanitized; old-loop sample ceilings are 0.0393 / 1.1060 / 1.4135 pp, not measured savings. Native ownership/cancellation/COPY remains unqualified. |
| **REVIEWED RELEASE PROTOTYPE PUBLISHED; NOT DEPLOYED** | [Release-batching evidence](eval/2026-10-27-opaque-release-batch/README.md) and public kernel commit [`de0a421c4b530a7b205712be02ea9b172ae6aa4f`](https://github.com/Markuze/ceph-client/commit/de0a421c4b530a7b205712be02ea9b172ae6aa4f). Only final-data retired extent-count credits and wakeups are batched at 32; bytes, watermarks, memcg, page/backing refs and frees remain immediate. Author v1 had 67/67 twice, independent Astra 67/67, and author v2 69/69 reconciled by main, not a new main run. Four independent objects and the changed v2 test object had blanket `-Werror`; the full image did not. UP/root-memcg UML is not native SMP, nonroot-memcg, KASAN or import/teardown qualification. The 0.7485 / 0.5540 / 0.6544 pp regions are opportunity ceilings, not predicted savings; no CPU/latency benefit or joint target is established. |
| **PUBLISHED SCOPED SOURCE FIX** | Single-attempt deployment and trusted root boundaries: [evidence](eval/2026-10-27-relay-single-attempt-deployment/README.md), source commit [`29d8a8f1798bea9cadc77972997be554248f1855`](https://github.com/Markuze/zc_proxy/commit/29d8a8f1798bea9cadc77972997be554248f1855), integrated by cherry-pick from reviewed author commit `7e7c6eb` (parent `6da3f7c2`); exactly four `infra/relay_profile` files, no `apps/libdp` change. Three-attempt rsync under uncertain lost delivery was the defect; one attempt now covers every outcome, unknown claim/partial root is retained with no automatic cleanup, and a trusted-owner + ACL/no-symlink all-ancestor boundary precedes local staging and the remote exclusive claim — fixing both v1 substitution findings. Same-primary-GID is not trusted; sticky needs ancestor+child trusted owner; root/euid/capability principals are the trusted threat model; collection-failure latch; early SIGINT/TERM handler scoped and restored. Saved tests: author 60 current + 55 frozen, reviewer 60/55 and 9/9 per variant — no new publisher tests. Real-host parent ACL/boot/fresh-root qualification, the 79-file byte comparison and the new control snapshot remain pending; study-17 and ordinary-BPF13 stay NOT_DISPATCHED. No deployment or performance claim. |
| **PUBLISHED CONTROL BACKPORTS; NOT DEPLOYED** | [Scoped evidence](eval/2026-10-27-relay-control-backports/README.md): exact reviewed commits `2b9c2a31d3cbc79e1d8d60176cd7e43ee0a9badc` on [`control/study-ee4921d-single-attempt`](https://github.com/Markuze/zc_proxy/tree/control/study-ee4921d-single-attempt) and `a4385be0d29e71be3aeea9e54c9e2e42b1f820fd` on [`control/ordinary-bpf-6a4206e-single-attempt`](https://github.com/Markuze/zc_proxy/tree/control/ordinary-bpf-6a4206e-single-attempt). Original parents and author provenance are preserved; each changes only the runner, with identical reviewed blob. Author and independent focused suites are 9/9 per branch; prior 60/55 suites were not rerun. The 79 Study / 80 BPF application files match their immutable freezes. BPF freeze is 207 paths, not the full 6649-file tree; a truthful sparse source view awaits preparer review. Study-full17/BPF13 remain NOT_DISPATCHED, actual host-parent HOLD and sticky remediation offline; canonical 6 PASS / 18 FAIL / 1 BLOCKED, native 23 PASS / 1 FAIL / 1 BLOCKED, storage latch retained. Source-only; no native performance-target claim. |
| **MATCHING DECODER ACCEPTED; NO NEW CPU RESULT** | [Matching perf provenance](eval/2026-10-27-opaque-release-batch/PERF-PROVENANCE.md) records one qualified read-only transfer and main's offline acceptance. Only metadata and small receipts are published, not the executable or wire body. Recovery-v1 retains `MISSING_MATCHING_PERF`, 17 failures and zero CPU recovered at its last completed receipt; no result is claimed for the separate active recovery-v2. |
| **ACK V3 CONSUMED HOLD; REQUEST CHANGES BEFORE REUSE** | [Consumed ACK v3 attempt and Main audit](eval/2026-10-28-ack-qualification-v3-hold/README.md): one attempt stopped during local tool collection, controller exit 1, HOLD, 0/12 TCP exchanges. The four local commands (three Git queries and `/usr/bin/ssh -V`) all have observed terminal raw wait status 0. The operator's initial statement that SSH-version stderr was missing was incorrect: 60 bytes are retained in transcript record 20. Main reproduced two offline source defects: `allow_stderr=True` is defeated by the unconditional empty-stderr check, and a fully mocked complete transport frame hits a duplicate `event` argument `TypeError` (not reached by the consumed attempt). Main's final audit requests changes before reuse; v4 repair is active. The earlier source review's reviewer harness exited 1 and its overwritten intermediate failure output remains an evidence gap. No retry, endpoint/readiness or performance qualification is claimed. |
| **REVIEWED COMBINED SOURCE PUBLISHED; NATIVE UNQUALIFIED** | [Combined forwarding C/P2 integration](eval/2026-10-28-forwarding-combined-integration/README.md): new current-integrator commit [`c2d9ec4fa3bf8fa76e80cf4e4c0cc55c42b1830d`](https://github.com/Markuze/zc_proxy/commit/c2d9ec4fa3bf8fa76e80cf4e4c0cc55c42b1830d), sole parent `56c04d8aba1fe344211a5dd48274a3870c1e4143`, exact Main-accepted tree `49f846a734c20ab29d7c94e62950adefd14c89cd` (**ACCEPT WITH CAVEATS**). Historical GLM/Luna attribution remains unresolved. The author v1 timing-test result is distinct from the independent v2 oracle. No native qualification or `>=30%` CPU/matched-load latency result is claimed; future storage headroom 3.0 must be explicit while the generic default remains 1.5. |

## Performance and status boundaries

The explicit target is **OPAQUE at least 30% lower known-nonidle CPU than COPY
and better latency at the same load**. The completed [original-application
candidate campaign](eval/2026-10-27-original-candidate-forwarding/README.md) is
25/25 PASS, with 18 loaded 60-second captures. Its three-capture means show
OPAQUE known CPU only 12.32% lower for 1 MiB framed, 2.98% lower for 64 KiB
fixed, and 12.88% higher for 64 KiB framed than COPY. Saturation is not a
matched-offered-load test; T4 has no measured forwarding latency. The joint
target is not established for any shape. Old/new-kernel ENOBUFS reduction is a
separate descriptive result, not proof of the COPY-relative target. The two
bounded-application kernel controls each have one capture per backend and zero
ENOBUFS; they do not test the repaired pressure path. The earlier one-case
counter snapshot remains separate from this completed full campaign.

CPU 100% means all 12 assigned DUT CPUs; report known nonidle, idle and unknown
separately. Rates sum independent source-local interval rates, not bytes divided
by a CPU window. Three-capture additive means are not marginal medians. Preserve
12 paths (six each direction), one worker and two DUT sockets per path, MTU
1500, explicit IP/device bindings, real Python agents and all ACK phases, and
60-second loaded captures; exclude MAIO, DPDK and RECV_ZC.

Original base-full native status remains **FAIL / NOT_QUALIFIED: 379 PASS,
2 FAIL, 4 BLOCKED**; its canonical reconstructed report remains **376 PASS,
5 FAIL, 4 BLOCKED**. [T1 libc attribution recovery](eval/2026-10-27-t1-libc-attribution-recovery/README.md)
is a supplemental coverage finding, not a T4 improvement or status rewrite.
Do not infer a new producer approval/hash gate from this handoff.

The [matched-load measurement recipe](eval/2026-10-27-copy-opaque-cost-diagnosis/matched-load/README.md)
is an offline future predeclaration, not a native qualification or a change to
the existing frozen campaign. It requires a common pacer/build/pump, five
60-second pairs and verified source receipts.

The [reproducible target assessor and offline review bundle](eval/2026-10-27-forwarding-qualification-tools/README.md)
rechecks the 78 numeric fields and preserves ten malformed-input tests, the v1
expected-red result, and the native TCP_BPF fixture design (not a native run).

The separate [bounded campaign failure diagnosis](eval/2026-10-27-bounded-campaign-failure/README.md)
preserves native **23 PASS / 1 FAIL / 1 BLOCKED**, canonical **6 PASS / 18 FAIL /
1 BLOCKED**, runner and inventory exit 1, and correctly latched storage. Seventeen
native-PASS cases were demoted for missing required profiles. Earliest kc1 DONE
timeout cause is unknown. The saved recovery-v1 verdict remains **HOLD**: kc2
85/85 and kc3 43/43 saved matches, kc1 39/43 despite original 43/43 write-time
restoration readbacks before irqbalance restart; four later IRQ drifts have
unknown ownership and were not written. Two SSH preconnection timeouts
delivered no remote command; egress was uncertain. The earlier independent
closure review's **REQUEST_EVIDENCE** remains historical. A later independent
[current-closure decision](eval/2026-10-27-current-closure-fatal-cleanup/closure/README.md)
is **CLEAN_FOR_NEW_PREFLIGHT**: saved actual input covers 26 ports including
24000, with zero selected endpoints and no bound-inactive rows in the three
workers' recorded network namespaces. It does not change the original FAIL,
storage latch, recovery-v1 HOLD or the socket operator's preliminary-limit HOLD.

Study-full17 is **NOT_DISPATCHED_BLOCKED_LOCAL_PREFLIGHT**: the operator stopped
before any SSH, receiver, launcher or workload. The separate
[preflight block](eval/2026-10-27-study-preflight-fanout-diagnosis/study/README.md)
records the frozen `ee4921d` runner's uncertain-rsync retry path and unverified
remote new-root ownership; no uncertain delivery occurred and no rollback was
needed. The scoped current-closure decision is unchanged. Ordinary BPF13 remains
undispatched and, if a compliant study is later run, must await its verified
cleanup. The reviewed single-attempt deployment fix is now published
([evidence](eval/2026-10-27-relay-single-attempt-deployment/README.md), source
commit `29d8a8f1`); fresh ownership/parent-ACL preflight is still required
before any later authorized launch, and the separate native parent preflight is
independently active and was not read here. The two independently approved
control-only backport refs are now published as source-only branches; this does
not qualify the actual parent or authorize dispatch. Phase-watcher v2 is unusable; conservative
v3 using first-observed age is
under implementation and has not been used. No dispatch or cleanup conclusion
follows from those active efforts.

The matching decoder is now available for the separately authorized offline
recovery of 16 frozen loaded captures and idle; no active recovery output was
inspected or result claimed. The coordinator reports **three P1v3 blockers**
under repair; the P2 planner and exact bounded 2 MiB ledger policy are being
completed, with message-start pacing assigned separately. These are not native
or latency qualifications. Astra's fanout complete-policy work is active, with
no query API authorized; Sol's BPF observer and Terra's user/worker ledger and
supervisor work are active. No active work or review was inspected here, and no
new deployment, replay or producer approval/hash gate is implied. Nested-skb and
page-pool work remain separate without terminal results here.

For historical context, an earlier P1 C mock session reported 13 verified 1 MiB
samples, partial STOP and a 30.002 s missing-END failure. Two legacy controlled-C
slow-fanout STOP failures versus one base pass used mismatched optimization levels;
the later matched diagnosis is linked above. The full SAN runner build and analyzer
attempts each exited 124. The reported source-ACK metric includes full sink
verification plus direct return, not DUT one-way latency; the legacy T4 CSV
placeholder remained zero and no DUT receipt sockets were added. Those results
are not native qualification. An earlier v3 control-snapshot plan to preserve
all 79 frozen application files without timing changes was not a verified snapshot.
