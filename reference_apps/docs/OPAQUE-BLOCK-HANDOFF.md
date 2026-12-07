# Opaque-block — stopped development and publication handoff

**2026-11-28. STOP: handoff-only candidate; not a release, integrated result,
or authorization to run.** The owner stopped development, tests, builds,
diagnostics, measurements, native experiments and runtime audit. No code fix,
new test, paper number or `CLAIMS.md` change is proposed here. The combined
READ/WRITE task is **not ready or verified**: the READ target is not met or
sufficiently established; WRITE observations are conditional, not new
accepted claims. Do not pool campaigns, placements, kernels or pins.

At inspection this document is staged for **independent publication review**.
This assignment does not commit, push, merge U, apply any draft, fill a
profile, launch a test, or clean a worktree. The owner has already authorized
final main publication; after independent review the coordinator may issue a
separate publication assignment, with no new human permission needed for the
normal reviewed commit/push. Publication neither authorizes execution nor
certifies code integration. Historical U runtime/result commits remain published
on their own branch, not accepted in the current main integration tree; missing
combined-tree validation does not justify weakening those gates.

## Git state and candidate

* At first observation `/home/ubuntu/zc_proxy` was on `main` at
  `a98de85bfda4708a11d36c54ffe577b7d0d0675a`, with five unstaged tracked
  changes, numerous unrelated untracked paths and no staged changes reported.
  The final census instead lists that **same existing worktree** on
  `wip/vecrx-handoff-20261128` at the same HEAD; a read-only reflog reports a
  checkout at 13:43:41Z, and later status shows ten unrelated staged paths in
  addition to unstaged and untracked work. This worker did not do that checkout
  or staging. Its owner/users are UNKNOWN: leave the worktree and its entire
  index/worktree state untouched and report the change. No broad owner/process
  investigation is required merely to publish this isolated document after
  review. `refs/heads/main` itself remains
  at the same commit. Both retained status files were captured after the
  checkout; the earlier on-main status was observed on the console. All are
  point-in-time observations, not guarantees about the present index.
* Trusted origin was inspected as the redacted SSH URL
  `[REDACTED]@github.com:Markuze/zc_proxy.git`. A bounded `ls-remote` observed
  main `32b359572b5403743d34c3cef9d8911815d61ee2`; a normal non-forced fetch
  advanced the shared `refs/remotes/origin/main` from `a98de85b` to that commit.
  Local main was not advanced: it is 35 commits behind this observed remote
  main. The fetch used no tag fetch or FETCH_HEAD write. Remote main can advance
  again; recheck it under a separate authorized publication assignment.
* U `/home/ubuntu/eval/campaign/opaque-block-u1a-20261119`, branch
  `work/opaque-block-u1a-20261119`, and the observed remote U branch are at
  `7f09f4d162cdd1000a749e6be3c82b085a94d864`. U has untracked harness and
  sequencer test paths; they are **not** in its committed history and were not
  staged, copied into main, tested, or accepted here. U and current origin main
  diverge 24 versus 96 commits, merge base
  `d27b00a44ce7d67c150f077ea87c4eca61b637eb`.
* This worker created the sole publication worktree
  `/home/ubuntu/eval/campaign/opaque-block-finalize-main-20261128-PDxdo96Y`,
  branch `work/opaque-block-finalize-main-20261128-PDxdo96Y`, based directly on
  published `32b359572b5403743d34c3cef9d8911815d61ee2`. It is a **single-parent
  handoff-only candidate**: U history has not been merged. Do not clean it up
  while publication review is pending. Owner is finalization session
  `ses_ddd9f765effePpxE0leAUtvwBZ`; current user is this worker alone. A
  future independent reviewer is assigned only after this worker returns.
* Exact U-side committed paths, stat and 24 commits, local/U statuses, and the
  35 remote-advance commits and paths are under
  `/home/ubuntu/eval/campaign/tool-tmp/opaque-block-finalize-main-20261128-PDxdo96Y/`
  as `U-COMMITTED-PATHS.txt`, `U-COMMITTED-STAT.txt`, `U-COMMITS.txt`,
  `MAIN-STATUS.txt`, `U-STATUS.txt`, `REMOTE-ADVANCE-COMMITS.txt`, and
  `REMOTE-ADVANCE-PATHS.txt`. The merge-base-side U diff has 116 paths: 28
  `apps/blockbench` source/test/UAPI paths and 88 compact historical evaluation
  paths. This document-only candidate adds none of those 116 paths to main;
  not all task code is in main. This is not a tested merge result or approval
  of those changes on main.
* Common Git hooks directory `/home/ubuntu/zc_proxy/.git/hooks` contained only
  executable `*.sample` files, not active hook names; no `core.hooksPath`,
  configured filter, merge driver or fsmonitor setting was observed. One
  intended `git ls-tree` attribute query failed because that command does not
  support the supplied glob pathspec; it did not list attributes. A subsequent
  attempted `rg` metadata search could not run because `rg` was absent from
  the native PATH; neither failure was a successful test. No hook or detector
  was disabled, and no global/provider/model configuration was changed.

## Existing accepted history versus experimental drafts

* Historical accepted userspace runtime pin U is
  `473889787e328f81d87627c4de11b3041d6a1c30`; round-11 published runtime and
  results are at `592026496dc76b6a5131a45a2999cf01734fd930`. The published
  round 1–11 session-by-session disclosure is `7f09f4d1...`. Source and data
  are read as committed history, not new results. Round-11 READ evidence is
  `5920264:eval/2026-11-24-opaque-block-round11-read3/RESULTS.md`, naming raw
  `/home/ubuntu/eval-archive/opaque-block-round11-20261124-0ntcLqee/pilotB11-artifact`.
  Raw data and manifests are never eligible for a repository/eval commit.
* The kernel source is separately preserved in assembly repository
  `/home/ubuntu/eval/campaign/fixed-objects-20261111-build/named-rfc-regen2-validation/assembly-final.git`,
  W `1ec735511b4b8479f953620187cf65dbb7eaa990`, worktree
  `/home/ubuntu/eval/campaign/opaque-block-integrated-read-20261120`. The
  reported installed kc-block release `7.3.0-opaqueblk13` was not contacted,
  modified, installed, rebooted, or verified here.
* Round 12 is owner-reported archived/reproduced history, not a new result in
  this handoff. Its exact raw archive path and reproduction evidence were not
  supplied or independently located in this bounded assignment; obtain them
  from the coordinator rather than guessing. The **separate READ profile draft**
  in `opaque-block-profile-read-artifact-20261125-EPAqryrO` explicitly says
  NOT READY TO FILL OR RUN. Its round-12 stack source pin is U `47388978`, W
  `1ec73551`, reported binary hashes
  `42a8bcb88265cffcf77dc934a509a0f0cb5edbc6449748b0e57920af9727b3ab`
  and `f98b3e8abc26d771aed3d4c75f767d4db21960b870d9a72651d237a2fe620546`;
  these are historical/planned artifact pins, not a fresh binary check.
* A prior independent review accepted a limited seven-file READ prose/map
  component as source-level evidence only; it did not accept the whole
  artifact, safety ordering, classifier, label policy, target or results. See
  `opaque-block-read-final-evidence-review-20261126-ZtX0qprk/ACTUALREPORT.md`.
  The later priority candidate in `opaque-block-read-priority-repair-20261126-tL9w5qN3`
  has independent **SOURCE ACCEPT WITH CAVEATS** for its minimal,
  predicate-preserving reorder, not whole-artifact acceptance. Its fixture
  domain received REQUEST CHANGES: inputs are classifier-only projections,
  not wrapper-valid records. Mechanical AST comparison and all candidate
  tests remain UNRUN; the closed driver/admission is UNPREPARED. The old-pin
  prose/map acceptance does not transfer: combined-pin refresh remains open.
  See `opaque-block-read-priority-review-20261126-1dzU4mxu/ACTUALREPORT.md`,
  supplied SHA `00466ade6d5dc12946b0db955a5ce1382f62e6e622324fc104c46859945d9047`.
* The prior custody registry reports 137 records checks accepted as a limited
  component, with the full suite pending; the underlying run/log/config were
  not independently reconstructed here. The separately relayed 177/178 count
  and sleep-warning attribution were not backed by a located primary record in
  this assignment; do not upgrade them to a suite pass. Historical mock,
  helper and synthetic results establish no real target/runtime result.
* Historical Nov-26 work must not be erased: the inventory-repair handoff
  reports 16 selected synthetic unit methods passed and Python compilation
  within that old unit process, not its full suite or source acceptance; its
  exact source, config and logs are in
  `opaque-block-band-inventory-repair2-20261126-v1wwfLUe/ACTUALHANDOFF.md`.
  The READ evidence review also records an earlier independent data-only checker.
  These are prior bounded activities, **not** tests by this finalizer and not
  evidence that newly proposed Nov-26–28 compile/helper/CLI/audit/numerical
  campaigns have run. All such new proposed campaigns remain UNRUN.

## Highest blockers and exact draft locators

All root names in this section are under the exact prefix
`/home/ubuntu/eval/campaign/tool-tmp/`. They are standalone exports, not
accepted live source. Inspect handoffs and pins as data; never apply or execute
them merely because they exist.

1. **Sequence and safety:** `opaque-block-read-priority-repair-20261126-tL9w5qN3/ACTUALHANDOFF.md`
   describes the source-reviewed, unrun timeout-versus-safety-priority proposal;
   missing-output observability, fixture-domain correction, closed driver/
   admission, full READ regression and combined-artifact review remain open.
   No absent diagnostic proves no failure. Label
   preparation `opaque-block-label-bounds-final-20261128-3j38eVnI/ACTUALHANDOFF.md`
   pins diagnostic SHA `fc780f99ae4603d1f236486ce76ca53f97156d8710a954774c8e3e833d30c97b`;
   the separate command-only `opaque-block-label-command-fix-20261128-NWJfBoW0/HANDOFF.md`
   is INCOMPLETE/NOT LAUNCHABLE: A/C lifecycle-specific writer checks and
   independent rereview are missing. Its `RUN-PLAN.md`, `BUDGET-PROOF.md`,
   `HANDOFF.md` pins are respectively
   `f089a348be1c7862e7e0aa8af342e51f285c7fdd12491a9faaa32eb13d4169b6`,
   `e802ef5416a47e092cb94491a0dd39d0da46d675453542c413dd7e7d6e8a5cb7`,
   `2a7050783204a69a69d5472b3e8ba7f7307eeb3917981964f2d6759f0066b25e`.
2. **Detector/band:** owner relays detector worker finished/released without a
   root or edits; F1–F3 callback, collision and tracker repairs remain
   UNIMPLEMENTED and F4 launch BLOCKED. The unchanged
   `opaque-block-band-startup-repair-20261128-YnWqZxgK` runner/checker/handoff
   pins reported by the coordinator are
   `2174223fc2b3e44ee084036394a291c96edcedf61554ad0a0cffafd7f979e864`,
   `ab74bbd6552ba9ddc9a28865ee23a1dc060071777af0718f4b260aada9a95160`,
   `451e332c99f027ea8037325fff03fdc8d6fce69f679af54a371367df96bedffc`.
   The inventory v05 draft remains incomplete and unaccepted; its handoff lists
   unresolved chronology, rollback rendered-hash map and inherited-oracle
   conflicts. Numerical runs, real-data analysis and audit are not authorized.
3. **Summary / integrity:** The `pilot-run.py` candidate in
   `opaque-block-summary-fd-repair-20261128-eKuc1Jva` (SHA
   `91fd98893a02cbdc6bac73b8d586a8a33f495cb721768f0fed38690c4e92696e`)
   was independently **REREVIEWED and REJECTED**, per coordinator-relayed
   message-only review, superseding its earlier source-only handoff. The old
   B1 spoof and B2 ambient-rethrow mechanisms are corrected when bookkeeping
   succeeds; new snapshot/classification/restoration failures can mask an
   already-known primary or retain a buffer. Expected-primary formatting outside
   the handled context can break the original message/format-bomb chaining.
   B3 and the full executor/fixture/admission are absent. A fresh diagnosis was
   provisional and then stopped on a managed webfetch spill; the native-
   descriptor boundary decision is UNACCEPTED. No retry, contract relaxation
   or new summary repair is authorized or claimed.

   For `opaque-block-integrity-runtime-repair-20261128-uUedZ8wm`, independent
   R1–R4 runtime and document rereview is **ACCEPT WITH CAVEATS, SOURCE ONLY /
   UNRUN**, not a test or integration acceptance. The corresponding tests got
   REQUEST CHANGES: hostile assertion repr/tuple-equality observers and missing
   capture/restore, same-primary, iterator-body and output-path coverage. This
   later verdict is coordinator-relayed message-only from
   `ses_dddddd65cffeV1TH6IB8HoC5k8`; no report SHA was supplied. The older
   `ACTUALHANDOFF.md` predates it. Runtime `integrity.py` SHA is
   `d5894f302f6203b397d80fbb047815946dd3b2df38248356b9ab7eebbd80d856`;
   T1–T4, full F4, supervisor/FD/lease and compatible guest proof remain open.
   The separately released observer overlay
   `opaque-block-integrity-observer-repair-20261128-YUf5P92N` is UNREVIEWED,
   UNTESTED and not a runnable package; no `ACTUALHANDOFF.md` was written.
   Coordinator says it changes hostile-test assertion/historical A2 wording
   only, with base eight source pins unchanged; it does not close all missing
   coverage. Its `OVERLAY-PINS.sha256` is
   `d6cc8450af71cf2c961c74553cb1d235b2ba28538f55a997366760c94c53767d`;
   its five reported entries are test
   `ab205681870635654c77a672802c4dc5bab143433ac096a2fd3d19d6f7e3a3d5`,
   `SOURCE-CONTRACT.md` `5cbd2a1354dc3e7101509a614311dd98ac5250fbb0a8012f564602d5d0d6c41c`,
   `COVERAGE-PLAN.md` `d83113673e3671df4bf7da29a230622a015cd1eed455fee7930ae3c84246068b`,
   `observer.patch` `b4210e5a80594e30b650288e4035ae3ebd0802e4295b4438461feeeb8243bd70`,
   `contract.patch` `bd6528d310cc92d7983d5fefccf707eaf816bb5cacda586d383ac82cc20f1c3f`.
   Full F4/T1–T4, A2 and I1 remain open. The earlier f05 walker is rejected;
   unaccepted A2 dependencies do not gain acceptance merely by being copied.
4. **Parser and runtime audit:**
   `opaque-block-json-core-repair1-20261126-mLTa1x7F/CORE-HANDOFF.md` keeps
   source-stage admission closed: the old reference failure is undiagnosed,
   semantic projection/recipe closure and accelerator identity are unresolved.
   `opaque-block-runtime-audit-collector-20261126-f7TBjBB3/ACTUALHANDOFF.md`
   describes a fake-only collector whose real entrypoint refuses; the actual
   collector, live mapping/FD adapter, exact source freeze and reservation are
   absent. The separate real-I/O primitive in
   `opaque-block-audit-io-20261126-z7uHvyM6` received independent **whole-
   source REQUEST CHANGES**, per coordinator-relayed message-only review:
   synchronous FD ownership/bookkeeping allocation can lose an acquired FD or
   skip known closes, and private staging/admission/fakes/mutants are incomplete.
   It is untested, not a ready integration; its earlier `ACTUALHANDOFF.md`
   predates that review. The previously approved real audit remains unused.
5. **Containment and recovery:** `opaque-block-depth-launcher-20261126-EVw9doeo`
   remains partial/unreviewed. The separate oracle source in
   `opaque-block-prep-depth-oracle-20261126-fsncPIh6` has independent
   **SOURCE ACCEPT WITH CAVEATS** for self/mock scope only, per coordinator
   relay; its planned 210 checks are UNRUN and it is not admitted execution.
   The older
   `opaque-block-write-prep-safety-repair-20261125-It1Va8V8/ACTUALHANDOFF.md`
   records exit 70. A later coordinator-relayed diagnosis identifies an ordinary
   `AssertionError` at `json_deep`, from an invalid coupled recursion oracle;
   the inner `ValueError` args/cause were not logged. This does not demonstrate
   a P1/P2 fatal defect or unplanned host effect; nor does it establish a pass,
   absence of outside effects, or a W1 claim. Do not replay. The earlier
   handoff said stage unknown because it stopped before post-incident inspection.
   The READ review's `ACTUALREPORT.md` and
   `CUSTODY.md` describe an unintended read-only path attempt and empty
   unplanned redirection; exact full command/writer were not authenticated.
   Four coordinator-reported managed spill files under `/home/ubuntu/.local`
   are fenced: do not access, copy or delete them.

## Preservation gap and authorized export inventory

No recovery capsule was created. At preflight the archive filesystem
`/home/ubuntu/eval-archive` had 8,356,515,840 available bytes, **below this
finalization assignment's 8-GiB floor** (8,589,934,592 bytes); it shares
`/dev/vda1` with `/`, whose separate 6-GiB assignment floor was met. Campaign
`/dev/vdb` had 17,948,454,912 bytes available. Fencing the archive remains
mandatory for this assignment; no deletion, alternate-location copy, floor
waiver or new archive attempt is authorized. No archive manifest, SHA256SUMS,
second-method comparison, or archive restore command exists for this attempted
capsule. Original exports were left untouched, but their continuing existence
or immutability is not newly certified; they are not all claimed durably
archived. No capacity change, deletion or new location is needed to publish
this truthful handoff after review. Future preservation needs a separately
scoped capacity/custody decision and the specified no-follow inventory,
`cp -a`, type/mode/link and SHA-256 manifests, independent comparison and
restore instructions. Review/handoff roots outside the list are references
only, not preserved by this attempt. No managed spill or other worktree is to
be copied.

The complete explicitly authorized completed-export basenames, each prefixed
by `/home/ubuntu/eval/campaign/tool-tmp/`, are:

```text
opaque-block-labels-recovery-20261126-terra-label-prep
opaque-block-label-output-bound-20261126-terra-prep
opaque-block-label-bounds-final-20261128-3j38eVnI
opaque-block-band-startup-storage-20261126-rUcg0hUF
opaque-block-band-startup-repair-20261128-YnWqZxgK
opaque-block-summary-fd-source-20261126-43NFZmLR
opaque-block-summary-fd-repair-20261128-eKuc1Jva
opaque-block-integrity-payload-repair-20261126-PeEM0aay
opaque-block-integrity-runtime-repair-20261128-uUedZ8wm
opaque-block-json-core-20261126-e7Ngwx6i
opaque-block-json-core-repair1-20261126-mLTa1x7F
opaque-block-audit-io-20261126-z7uHvyM6
opaque-block-runtime-audit-collector-20261126-f7TBjBB3
opaque-block-band-inventory-repair2-20261126-v1wwfLUe
opaque-block-read-final-evidence-review-20261126-ZtX0qprk
opaque-block-profile-read-artifact-20261125-EPAqryrO
opaque-block-read-priority-repair-20261126-tL9w5qN3
opaque-block-depth-launcher-20261126-EVw9doeo
opaque-block-prep-depth-oracle-20261126-fsncPIh6
opaque-block-write-prep-safety-repair-20261125-It1Va8V8
opaque-block-band-runner-r8-20261126-gLEkT4h8
opaque-block-band-runner-r6-20261125-terra-1532Z
opaque-block-band-runner-r5-20261125-terra-1433Z
opaque-block-band-numeric-runner-scope-20261125-4pL7SLS1
opaque-block-band-runner-evidence-r2-20261125-OFb9RGC4
opaque-block-band-runner-evidence-r3-20261125-j7TgBV8w
opaque-block-late-spill-custody-20261126-GAUUpxJO
opaque-block-resume-custody-20261128-4S7RDkCq
opaque-block-label-command-fix-20261128-NWJfBoW0
opaque-block-integrity-observer-repair-20261128-YUf5P92N
```

To recover later, read the specific handoff and source pin manifest at the
original exact root; after safe archival, verify copied bytes/types/link targets
against independently collected source inventory and the recorded pins before
using a copy as evidence. This is recovery of drafts, **not** source admission,
an instruction to run, or permission to insert snapshots into Git. Missing,
unsafe, oversized, still-owned or otherwise unverifiable roots must be fenced
and reported; do not search globally. This coordinator's finalization
assignment specified archive limits of 2 GiB, 100,000 paths and the stated
disk floors, plus a 4-MiB/128-file evidence-root limit; these are not asserted
to be owner-imposed or standing repository policy. Exact prior incident/custody
reports remain in the listed roots.

## Actors, constraints and next gates

The owner ordered all actors to finish/stop; coordinator reports all
development agents released and no campaign in flight, not a host-wide
liveness proof. Command worker
`ses_ddda9e87cffeRlVb3R1j2cld8B` and detector worker
`ses_ddda7a2ddffeeeUhum5T7ywL9r` have finished and released; the latter made
no edits/root. Observer `ses_ddda45842ffe04vKZPe0GTNu00` is also reported
stopped/released with no command in flight; its exact overlay is listed above.
No worker was polled or contacted. These reports do not prove no unrelated
host actor exists. Prior R7 release is coordinator-reported in the resume
custody record.

All four read-only Git worktree lists matched the historical registry before
creation of this publication tree. In the final census, assembly/fullboot/mvp
matched; the zc difference contains both the registered tree and the separate
existing-worktree branch change described above. The observer's first final
zc comparison returned 1 and its other three were not run; this final census
supplies the scoped missing comparison but does not claim an unchanged zc
baseline. Lists are not process, lease, private-ref or index proofs; keep all
old main/unknown/W/copybench worktrees. The finalizer registry and evidence live in
`/home/ubuntu/eval/campaign/tool-tmp/opaque-block-finalize-main-20261128-PDxdo96Y`.

Any future resumed work needs a separate owner decision, an assigned scoped
implementer, independent review of every actual code/config/script edit, fixed
unattended test/campaign parameters and guard review, resource/output/time
limits, target identity and trust, quiet lease/custody, failure propagation and
bounded cleanup. Test guard pin cited in several proposals is commit
`a5b611daba299079703a657eef09a9fd09fa5c22`, SHA-256
`a7ef61afb8ddd1ada6bf64ce8aca48df85f983fabc7f7e8aa4d7eaa4326d7fea`;
that citation is not a fresh provenance or runtime verification. Privileged
fixture/guest/device needs go through the orchestrator to an authorized
eval-operator; no self-delegation, sudo, module load, production access,
installation, reboot or target SSH is permitted here. No new measurement driver
or wrapper is authorized. Future proposed commands and budgets in source
handoffs are not launch authority.

This finalizer ran **no compilation, static-analysis program, unit test,
runtime test, helper/CLI, audit, numerical/performance campaign or privileged
test**. Administrative Git, file reads and metadata checks are not tests.
Independent publication review must inspect the entire candidate handoff,
actual tree/parent and changed paths, exclude raw data, accurately disclose the
archive gap, and verify fresh remote ancestry, hooks and attributes before a
later normal commit/push under the coordinator's post-review publication
assignment. The local main branch may be considered later only for a normal
fast-forward if it is not checked out elsewhere, without touching the WIP tree
or index; no update-ref, force or reset bypass. The archive gap and unknown WIP
owner do not themselves require capacity changes or broad process/owner
investigation before publishing this isolated truthful document. Separate
owner decision remains necessary to resume development.
