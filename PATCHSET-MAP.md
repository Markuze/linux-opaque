# Linux Opaque patchset map

**Uncommitted source-map draft, not a tested or published patchset.** The target
is the standalone [Markuze/linux-opaque](https://github.com/Markuze/linux-opaque)
repository, on `dev`, based on official net-next
`f89726ffabef1b08c52e6163b7ab94b0d5f15503`
([upstream](https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net-next.git/commit/?id=f89726ffabef1b08c52e6163b7ab94b0d5f15503)).

This is the mechanics-reviewed map draft from SHA256
`fd8b3177e91edec593fb0f3bd814c88d5ffca3438730fc960eef5b7320cb91ae`,
refreshed only to distinguish current uncommitted source from PENDING destination
commits. No feature promise is added or removed. M1b source was frozen at tree
`3e661ae00eadf4baf7c5484c42805781052e69f2`; M2a reconciles its canonical scalar
interface in the live worktree. M2b adds the scoped ownership repairs; M3a now
includes the exact approved NET source, BRD-only raw-claim prerequisites and
D5/default-off copy-cause source. NET is committed locally at
`ff3092c0ca0961bb65cec7f7611c52a63079a7c9`, with the official base as its sole
parent. M3b adds the actual scalar BIO endpoint/READ/WRITE engine, its R3
queue-deadline candidate, DENSE/HOLD and production FREE r1 reconciliation.
M3c adds named/mapped IPv4 UDP, the existing compact UDP tests and the identified
splice-independent provider coalesce/condense and managed SEND_ZC source.
Core, Named/mapped, block prerequisites, engine and this map remain uncommitted.
Tree objects/source states are not destination commits.
**Other destination feature commits, combined build/runtime results and final
tested-SHA refresh remain PENDING.** R3 is provisional source, not independent
acceptance or execution approval. Independent review of M1b and M2a is not a
qualification result. Donor objects need not be publicly reachable from `dev`.
Relative links indicate ownership; pending feature paths may not exist yet.

Unresolved work is documented in [future_work.md](future_work.md).

## Groups and dependencies

| Group | Intended scope and input | Depends on | Current source / destination commits |
|---|---|---|---|
| NET | Iterator, folio and BVEC fixes: [inputs](#net-inputs) | BASE; independent | Local destination ff3092c0ca0961bb65cec7f7611c52a63079a7c9; integrated build/runtime PENDING |
| Opaque | TCP claim, collection, inspection, send and release: [O/N](#opaque-and-named-inputs) | BASE | M1b present; M2a scalar interface reconciliation; commits PENDING |
| Named | Retention, reuse, sharing and lifetime: [O/N](#opaque-and-named-inputs) | Opaque | M1b present; review/commits PENDING |
| RX | Named vector receive: [RX/MAIO](#rx-and-maio-inputs) | Opaque, Named | D5/default-off copy-cause source present; integrated review/build/runtime PENDING |
| MAIO | Provider, mapped backing and mapped RX: [RX/MAIO](#rx-and-maio-inputs) | Named; RX for vector mode | M1b present; review/commits PENDING |
| Block | Restricted READ/WRITE and dense receive: [BIO index](#bio-source-index) | Named; reconcile MAIO/RX | Actual endpoint/READ/WRITE, provisional R3, DENSE/HOLD and BRD-only prerequisites present; default-off, uncommitted, unqualified |
| UDP | Named and mapped datagrams: [inputs](#udp-inputs) | Opaque, Named; MAIO for mapped | Actual named/mapped UDP and existing compact tests present, uncommitted; combined build/runtime PENDING |
| Corrections | FREE, mapped and diagnostic candidates: [inputs](#experimental-corrections) | Owning groups | Production FREE r1, D5 and default-off copy-cause source present; combined review/commits PENDING |

Intended posting boundaries remain Opaque, then Named, then Block. NET is
independent; RX, MAIO and UDP are groups on the same `dev`, not extra branches.
An unapplied diff or archive ref is not an integrated feature. Present source
does not establish compile, runtime, performance or publication readiness.

## NET inputs

| Input commit | Scope |
|---|---|
| `2cd78270b678d4f125ed60032c6005401f944ae6` | Iterator progress |
| `9012074ade9f186e8a432b144d189de46259b408` | Folio/fragment handling |
| `948fd004f7f09a340cf104bc5c0b219327fc37df` | Direct BVEC walk |

`9cf4220f7e7ccb6e798303b831bb3079aa136167` is the full-test tip on those
parents, not an extra production feature; the minimal-test final tree is
`078116cabaea9ff7b258fbedcfbd86a2bfe9be29`. Relevant path:
[`net/core/skbuff.c`](net/core/skbuff.c). Target comparison and reduced source
transfer are recorded in the NET freeze. M3a replaces the old four-file slice
with the exact approved final source, combined-from-BASE SHA256
`97a15744b4d7344fc19ac276acf6df0bdcba7908b841f77475a30d1ab04e6ab4`.
It includes the reviewed accounting/cleanup regressions, not the negative control.
Local destination: `ff3092c0ca0961bb65cec7f7611c52a63079a7c9`.
No integrated kernel execution or push is implied by that commit.

## Opaque and Named inputs

Evaluated Opaque/Named code and accepted named vector RX are represented by
`a7b87a003f7972837a9b6be58675e9d3933de6e9` (A7), with behavioral provenance
back to `af32da41b0327b9c6a37856ba82b6760d6c8d10e`. M1b extracts production
behavior through M6 instead of merging donor history.

Older named sources span `6964ff21c5d8b75649211a52dbfd92753e605649` through
`ca0e7189704641fe0103e5348e89ad455166350c`, then fixed-storage follow-up
through `0f7a3763bf8c4c68bcb204aa6d3110dfea491ac6`. They overlap A7; keep one
store. M1b adapts socket-claim fixups
`d09f99132de2336f7deafc90050c53c2913846e1` and callback/poll behavior for
wakeup, errors, consumer exclusion and lifetime in scalar/vector designs.
Independent semantic validation and destination commits remain PENDING.

Shared metadata-pool invariants appear in
`16259a5f2f5f3a733cb833437f3420a7ece94d74`. The per-registration return design
was superseded in evaluated production by per-CPU magazines in
`7256b12631b175fe26f8f6111e24ccbf19eaaa5c`. M1b uses the production magazine
path; verify importer progress, cross-CPU return and lifetime without adding a
duplicate pool. Compare older MVP `3c0a2d050811e30cde1ac91bdc4c8a493f7ead61`
for admission, compaction, TX identity, credits and settlement; matching
subjects alone do not establish equivalence.

## RX and MAIO inputs

A7 already includes named vector RX and scalar mapped support. Do not import
scalar support twice. Later mapped inputs are WIP:

| Input commit | Scope | Current source / destination |
|---|---|---|
| `983468525d9fa5f061785a936dd4aaf676f20c5a` | Slot/unmap and provider lifetime | M1b source; review/commits PENDING |
| `68ff6920d1595a347d7b3adf09cc39e308dff7b0` | Mapped vector RX | M1b source; review/commits PENDING |
| `6a0d27669b0f1952ea1cab9a3aecd67a8c5c02c5` | Observability; mapped tip (M6) | M1b source; review/commits PENDING |

M6 includes A7; later changes do not inherit A7 validation. Preserve typed root
returns, result/ACK mappings and extent semantics. Payload mappings remain
writable: references preserve lifetime, not immutable content. M3c includes the
existing provider-aware coalesce/condense hunks and SKBFL_DONT_ORPHAN_RX for
Opaque managed ubufs and the fixed-buffer-only SEND_ZC option. These do not change the reviewed splice
implementation. They preserve fragments/lifetime, not immutable mapped bytes;
there is no inherited runtime or performance qualification for this merge.

## UDP inputs

| Input commit | Scope | Destination |
|---|---|---|
| `2476d73b393ee82e70190c030007bfbeb090f713` | Named UDP | Source reconciled in M3c; commit/build/runtime PENDING |
| `e09d22804fc9bb0e9d1f7033434e6362e7502098` | Mapped UDP | Source reconciled in M3c; commit/build/runtime PENDING |
| `27392e09b28a464a44aa1b1f7b3ede3f8a05edec` | Cross-mode exclusion | Source reconciled in M3c; commit/build/runtime PENDING |

The source merge base is `efb8bdef60396391edb285ab0c7ced7d4e2a5d86`.
Also compare `3d4936eb119fd3de4eed85a991ec0a01ddf0d308` for linked SEND_ZC
timeout/completion, `0f4546752f032cfc063642623409f74307f2a048` for deferred-SKB
purge, `cec095bbbfb323bf3d95771a3856701ea4c22ac6` for retained-head accounting,
and `e0350b90a2c295e821adc02b3bdb80cce0f15f16` for readable-area page return.
M3c reconciles the M2a-relative final production patch SHA256
`b921fda92a9baaa91b364f6f261eecc9c3704dc8fbc687bf121c43770bbf142c`,
linked-fail callback patch
`997061fb3c2531b2541e8421304be1720ccc97bb0240407264fe7b4363b45bb7`,
and existing focused-test patch
`6f26d568da64a943ca8ecc11f8b8ddc6dbce00ee2a02665b05f2760f83c6fdd2`.
It retains M3b's BIO/DENSE/HOLD/FREE, receive authorization, STAT448 and plain
config112/register48 rather than replacing shared files with M2a postimages.
The linked-fail callback is separate from the block-specific R3 timeout path.

The public ZCRX statistics structure is now 104 bytes, with unchanged 16/48-byte
ordinary/MAIO defaults and an explicit admitted writable capacity. UDP tail
writers remain capacity-checked and diagnostic-only. Existing ordinary receive
copy helpers retain the target's fallback-CQE count/event semantics; the donor's
common-path change to fragment-call cadence is intentionally not ported. The
new UDP descriptor path retains its own positive-copy-call accounting.
The compact UDP KUnit option defaults off; the standard policy selftest is
included as existing source, not executed here. No private client/apps are
copied into this kernel tree. Combined native qualification remains PENDING.

## Experimental corrections

These identify source snapshots, not destination commits or validation results.

* **FREE and lifetime:** the combined source includes a distinct candidate fast
  release path using atomic prepared-pin state and serialized accounting,
  GC/handoffs. Review reuse, physical return and handoff ordering against M6.
  Source HEAD: `66999bf3910a13f0ee5618864b615e327cf45a9b`; staged diff SHA256
  `3a760e402f91769a2581ef4b9937b70ed7092fa10ba4d72b0da8a46f05d667fd`;
  unstaged diff SHA256
  `91b05a1cc6304b7123d0d70970633d232f29eea5ac3468a0ae5e54365f392008`.
  M3b reconciles the replacement production-only FREE r1 patch SHA256
  `88f43976b91b6620c175ad2c8df8d67578c96b3c8a8e6ddf711b319ff574f424`
  against current source. Its old ABI-test hunk and removed historical test
  hooks are not imported. DENSE's content-stability member is retained beside
  the atomic release state. Combined review/build/runtime remain PENDING.
* **Mapped D5**, based on M6: SHA256
  `403325faf74ad1b8788df7cc8d92fa8e8e47b6cd979ecb996a0e7110a4491ff1`.
  Preflight, packing, park witness and statistics are now integrated from the
  accepted RX r2 combined source, SHA256
  `df06b82282811d48e31460d660c86896d2e14d62e35bc595615c18c178db806a`.
  The one current vector STAT is 448 bytes; no old-size fallback is accepted.
  Integrated diff review, compilation and runtime qualification remain PENDING.
* **Copy-cause repair1**, based on A7: SHA256
  `4d88693d427d08b50034a1a82e0190166b23b38835680aa2b7c2181fa48d0b6f`.
  Reconciliation matched 35 inventoried files including untracked RX files to
  its frozen input. Review, compilation/runtime and destination disposition
  are PENDING. Diagnostics stay default-off. D5 and repair1 overlap with
  different bases and purposes; neither is silently stacked on M6 here.
* **UDP pool alternative:** uncommitted delta SHA256
  `955c68f9336949cf53265330713a0d3439e062a596d51d260809eebbcf79c0f2`.
  It uses store-locked metadata pairs rather than private caches for sharing
  rings. Compare with magazines; do not add a second pool or assume identical
  behavior. Destination disposition is PENDING.

## Shared files and merged interface

* Split [`io_uring/opaque.c`](io_uring/opaque.c),
  [`opaque_internal.h`](io_uring/opaque_internal.h) and
  [`opaque_compact.c`](io_uring/opaque_compact.c) by Opaque, Named, Block and
  correction invariants, not whole-file replacement. The UDP pool alternative
  also changes these shared paths.
* [`opaque_rx.c`](io_uring/opaque_rx.c) and [`memmap.c`](io_uring/memmap.c)
  span RX/MAIO; socket ownership crosses [`tcp.c`](net/ipv4/tcp.c). Provider
  dependencies include [`zcrx_maio.c`](io_uring/zcrx_maio.c),
  [`page_pool.c`](net/core/page_pool.c) and
  [`virtio_net.c`](drivers/net/virtio_net.c).
* M2a expresses **one unversioned interface**, with distinct mapped and dense
  fields, plain flags=0 creation, complete config/register shapes and zero
  reserves in [`opaque.h`](include/uapi/linux/io_uring/opaque.h). Config is 112
  bytes, registration 48, scalar STAT 88, OBJECT_STAT 32, STREAM_STAT 56 and
  current vector STAT 448. No protocol tag or content-based layout selection
  exists. Counts/reserves must be zero. DENSE controls are either both zero or
  both nonzero, with bounded folio geometry and charged private inventory;
  mapped stores reject nonzero dense controls. Internal lifetime versions/generations
  are unaffected. STORE 38, BLOCK 39 and RX 40 are the canonical namespace;
  actual block handlers require CONFIG_IO_URING_OPAQUE_BLOCK, default n.
  Preserve upstream registered buffers,
  mapped additions and original ZCRX copy_count semantics.
* Block READ must publish only a complete object. WRITE must pin its object
  generation and consume only on success. RX-store Block operations require
  explicit rejection unless implemented. Before any child BIO reject sources
  unless every backing is proven safe from external writes and for block DMA
  throughout the operation; a mapped flag or page reference is insufficient.
  M3b integrates the Stage-2 engine and DENSE's per-root stable-content proof
  without replacing the current mapped/vector source. Mapped/uncertain roots
  do not acquire WRITE authority merely by being pinned or copied. The R3
  queue-deadline source remains provisional; external-pin/queue issues are not
  resolved or qualified by assembling this candidate. No device test is authorized.

## BIO source index

M3a includes the five-path qualified raw-claim prerequisite patch, SHA256
`14d9ffeb6008027d8bd07be027f1adac3e019059b9de5a9b350c08c4c9cd50cb`,
derived from donor `1ec735511b4b8479f953620187cf65dbb7eaa990` and reconciled
against BASE. BRD is the sole positive raw_scan_eligible driver; virtio-blk and
other backends remain unqualified. Initial add-disk scan-attempt completion
and no registered/open partitions do not prove that disk bytes lack a partition
table. Native qualification remains mandatory. M3b now contains actual
[`opaque_block.c`](io_uring/opaque_block.c) and
[`opaque_block.h`](io_uring/opaque_block.h), BIND/QUERY/UNBIND registration 39,
READ/WRITE opcodes 68/69, private-root builders and issue/completion/cleanup
paths. Unqualified disks still fail the claim helpers; virtio-blk has no opt-in.

The canonical engine input SHA256 is
`8c7db39fa992a2fe08dc05bcd72a8bfa21b2b344f637780544cdd0d44980c65f`.
Shared adapters are included once; the overlapping DENSE R1 prerequisite is
not stacked again. The reconciled R3 combined source SHA256 is
`baf8d27c4ee4d94a545b560721a1473eaf193bf0113838279256d8e939e5415f`,
and DENSE/HOLD combined R2 input SHA256 is
`c96fda9cffb47a25f1820670475e79475535464c372edd5f70abb66331ae9dc1`.
R3 includes queue waiting in its linked-deadline path, child admission and
delayed timeout handoff; it is not independently accepted or runtime-approved.
Actual source presence is not a native qualification claim. FUSE is omitted.

The 16 inputs follow `c6378952035e1da0e60dcce363c40ea961b1ec70` through B16.
The older named parent is not another import. Input SHAs below are source
backlinks, **not destination SHAs**. All destination commits are PENDING;
sources may split across commits or fold together.

| Group | Input commit | Behavior |
|---|---|---|
| B01 | `00f55de1419027d55e160a475ce120c519187b2b` | Endpoint authority, READ publication, WRITE and teardown |
| B02 | `9791fcbc377408d54cf795b443c30a9b462f6e17` | Cooling-list reclamation on inventory miss |
| B03 | `c33b026ec4ec05839732dcadcbe8013b9d5ba0b8` | Multi-page BIOs |
| B04 | `7d40d5236d7fb7da855de23179b05901180dbfcc` | Inline nonblocking issue |
| B05 | `7132bf5a9ae8d35cf1cb859f934278cb6c92a6ba` | Dense receive and consume-on-success WRITE |
| B06 | `24b9b47bbe2001ba5a808da1869776c811cbb730` | Block plugging and write flags |
| B07 | `d0ddf8b3958613fb09f4e611ab139901bc0da3a4` | Page-sized dense copy and endpoint workspaces |
| B08 | `8b5883827639b03cce14fbd9a65587c38a921505` | Demand-driven collection and dense head reservation |
| B09 | `40ebdc0eed4154c3dbcb94bc09098102cb7fe54d` | Machine-check-aware copy |
| B10 | `63b1d6e8aaf845a7973e0f0caf259efd792944be` | Batched remote returns |
| B11 | `2bcdf9e935be62e5c022f3425a946a97c989cfd4` | Dense folios |
| B12 | `a28c12adf14e5661101f4e4d3951ed46096189ec` | Folio fallback budget/error semantics |
| B13 | `c9bc2c3eed4fd8b52649b1c17c334e471b7acb72` | Inline collector when receive opens the gate |
| B14 | `d9fbcfd55ee54057fedf1d84ae7419a71af92562` | Folio-sized BIO runs |
| B15 | `65f636befd52556989f303484d1861d2d8ede923` | Dense segment count without a walk |
| B16 | `1ec735511b4b8479f953620187cf65dbb7eaa990` | Skip pool scan when stream owns no extents |

Owning paths include [`opaque_block.c`](io_uring/opaque_block.c),
[`opaque_register.c`](io_uring/opaque_register.c), [`block/bdev.c`](block/bdev.c),
[`blkdev.h`](include/linux/blkdev.h), shared files and completion, poll, timeout
and registration paths. Missing pending links are not implementation evidence.

## Validation and remaining work

No combined kernel build/runtime or tested destination commit is claimed.
M2a's bounded header/parser checks are not kernel qualification. Record actual
destination commits, effective configuration, independent reviews and outcomes
after code gates. Gates include layout/reserves, Named/socket lifetime, RX
result/ACK and mappings/recycling, UDP coexistence, and Block readback,
failed-WRITE ownership, consume and unsafe-backing rejection. Block runtime
requires an explicitly disposable device and an authorized fixture.
KASAN/lockdep, KCSAN and hardware qualification remain separate gates.

Before publication refresh every source's ported, folded, already-upstream,
superseded or missing disposition; verify base/branch and actual destination
SHAs. Replace PENDING review/build status only with corresponding evidence.
