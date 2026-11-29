# Linux Opaque patchset map

This map describes the kernel source at
`c3c481c1c4d07d5d312d44e924607917592425b5`, tree
`de85c54f09d19a6b5295bced4a4cc316837f768c`. The source is on the intended
`dev` line of the standalone `Markuze/linux-opaque` repository, based on
official net-next `f89726ffabef1b08c52e6163b7ab94b0d5f15503`
([upstream commit](https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net-next.git/commit/?id=f89726ffabef1b08c52e6163b7ab94b0d5f15503)).

These are committed source dispositions, not a combined-kernel build, runtime
pass or device qualification. Header builds and host mocks do not establish
those results. See [future_work.md](future_work.md) for open questions.
Input IDs below identify donor commits or source snapshots; they are not
destination commits and need not be reachable from the destination history.

## Destination commits

| ID | Destination commit | Scope |
|---|---|---|
| D1 | `ff3092c0ca0961bb65cec7f7611c52a63079a7c9` | Independent NET splice and accounting fixes |
| D2 | `71d3ea48ff406e9f2858edcf88909b9ad7de3c5b` | Opaque, Named, MAIO, vector RX and D5 |
| D3 | `ed6bfac0be61cac938d094d8ae7c78807d2af49f` | BRD admission, scalar BIO, DENSE/HOLD and FREE |
| D4 | `c3c481c1c4d07d5d312d44e924607917592425b5` | UDP, remaining NET and managed no-RX-copy paths |

D1 descends directly from the base; D2, D3 and D4 follow in that order.
Opaque, Named and Block are the intended posting boundaries; NET is independent.
RX, MAIO and UDP are groups on the same development line, not separate branches.

## NET

[D1 and D4](#destination-commits) carry the relevant NET work, including
iterator progress, folio/fragment accounting, direct BVEC walking and the
later provider-aware coalesce/condense and managed SEND_ZC changes. The
splice implementation is shared rather than imported twice. Relevant path:
[`net/core/skbuff.c`](net/core/skbuff.c).

| Input commit | Source behavior |
|---|---|
| `2cd78270b678d4f125ed60032c6005401f944ae6` | Iterator progress |
| `9012074ade9f186e8a432b144d189de46259b408` | Folio/fragment handling |
| `948fd004f7f09a340cf104bc5c0b219327fc37df` | Direct BVEC walk |

`9cf4220f7e7ccb6e798303b831bb3079aa136167` is the full-test source tip on
those parents, not another production feature. The minimal-test final tree is
`078116cabaea9ff7b258fbedcfbd86a2bfe9be29`. The integrated NET source snapshot
has SHA-256 `97a15744b4d7344fc19ac276acf6df0bdcba7908b841f77475a30d1ab04e6ab4`.
The target's ordinary fallback-CQE copy-count/event meaning is retained; the
donor's different common receive fragment-call cadence is not ported.

## Opaque and Named

[D2](#destination-commits), with shared-file updates in D3 and D4, carries
Opaque TCP claim, collection, inspection, send and release, plus Named object
retention, reuse, sharing and lifetime. Primary paths include
[`io_uring/opaque.c`](io_uring/opaque.c),
[`io_uring/opaque_internal.h`](io_uring/opaque_internal.h) and
[`io_uring/opaque_compact.c`](io_uring/opaque_compact.c).

Evaluated source `a7b87a003f7972837a9b6be58675e9d3933de6e9` (A7) has
behavioral provenance back to `af32da41b0327b9c6a37856ba82b6760d6c8d10e`.
The port extracts relevant behavior, not the entire donor history. Older Named
sources run from `6964ff21c5d8b75649211a52dbfd92753e605649` through
`ca0e7189704641fe0103e5348e89ad455166350c`, with fixed-storage follow-up to
`0f7a3763bf8c4c68bcb204aa6d3110dfea491ac6`. They overlap A7 and are folded
into one store, not imported as a second Named implementation. Socket-claim
fixups from `d09f99132de2336f7deafc90050c53c2913846e1` are adapted to the
shared scalar/vector design; socket ownership also crosses
[`net/ipv4/tcp.c`](net/ipv4/tcp.c).

`16259a5f2f5f3a733cb833437f3420a7ece94d74` illustrates a shared metadata-pool
invariant. The earlier per-registration return design was superseded in the
evaluated source by per-CPU magazines at
`7256b12631b175fe26f8f6111e24ccbf19eaaa5c`. The port uses the magazine path,
not a second metadata pool. Older MVP source
`3c0a2d050811e30cde1ac91bdc4c8a493f7ead61` supplies admission, compaction,
TX identity, credit and settlement provenance; matching subjects alone do not
prove every older implementation equivalent.

## RX and MAIO

[D2](#destination-commits) carries named vector RX, scalar mapped support,
the mapped provider and D5; D4 updates shared networking and UDP paths. A7
already included named vector RX and scalar mapped support, so those are not
imported a second time. Later mapped inputs are:

| Input commit | Source behavior | Disposition |
|---|---|---|
| `983468525d9fa5f061785a936dd4aaf676f20c5a` | Slot/unmap and provider lifetime | Reconciled into D2 |
| `68ff6920d1595a347d7b3adf09cc39e308dff7b0` | Mapped vector RX | Reconciled into D2 |
| `6a0d27669b0f1952ea1cab9a3aecd67a8c5c02c5` | Observability; mapped tip (M6) | Reconciled into D2 |

D5 source SHA-256 is
`403325faf74ad1b8788df7cc8d92fa8e8e47b6cd979ecb996a0e7110a4491ff1`; the
combined RX source snapshot is
`df06b82282811d48e31460d660c86896d2e14d62e35bc595615c18c178db806a`.
Copy-cause repair source SHA-256 is
`4d88693d427d08b50034a1a82e0190166b23b38835680aa2b7c2181fa48d0b6f`;
its diagnostic and D5 inputs have different bases and purposes. Diagnostic
instrumentation is default-off. Relevant paths include
[`io_uring/opaque_rx.c`](io_uring/opaque_rx.c),
[`io_uring/memmap.c`](io_uring/memmap.c),
[`io_uring/zcrx_maio.c`](io_uring/zcrx_maio.c) and
[`net/core/page_pool.c`](net/core/page_pool.c). Root-kind-specific returns,
result/ACK mappings and extents preserve lifetime; writable payload mappings
are not made immutable by holding references.

## Block and FREE

[D3](#destination-commits) carries the restricted scalar block endpoint,
READ/WRITE, DENSE/HOLD, BRD raw-claim prerequisites and the production FREE
reconciliation. The ordinary Opaque registration, configuration and STAT
interface is shared with mapped features; definitions are in
[`include/uapi/linux/io_uring/opaque.h`](include/uapi/linux/io_uring/opaque.h).
Block paths include [`io_uring/opaque_block.c`](io_uring/opaque_block.c),
[`io_uring/opaque_register.c`](io_uring/opaque_register.c),
[`block/bdev.c`](block/bdev.c) and [`drivers/block/brd.c`](drivers/block/brd.c).

READ publishes only a complete object. WRITE pins its object generation and
consumes only on success. Mapped or otherwise uncertain backing is not made
safe for block WRITE merely by a reference or a copy. BRD is the only positive
raw-scan admission in this source; neither BRD native operation nor
virtio-blk is qualified here. A scan attempt and absence of open partitions
do not prove that disk bytes lack a partition table. External-pin and queue
behavior remain qualification work, not resolved by the commit.

Source snapshots, identified by SHA-256, are the BRD prerequisite
`14d9ffeb6008027d8bd07be027f1adac3e019059b9de5a9b350c08c4c9cd50cb`,
block engine `8c7db39fa992a2fe08dc05bcd72a8bfa21b2b344f637780544cdd0d44980c65f`,
queue-deadline reconciliation
`baf8d27c4ee4d94a545b560721a1473eaf193bf0113838279256d8e939e5415f`, and
DENSE/HOLD `c96fda9cffb47a25f1820670475e79475535464c372edd5f70abb66331ae9dc1`.
Their overlapping shared adapters are folded once. FREE source
`88f43976b91b6620c175ad2c8df8d67578c96b3c8a8e6ddf711b319ff574f424` is
the production reconciliation; obsolete ABI-test hunks and historical test
hooks are not imported. It replaces the earlier combined-source candidate based
on `66999bf3910a13f0ee5618864b615e327cf45a9b`, whose source-delta SHA-256
values were `3a760e402f91769a2581ef4b9937b70ed7092fa10ba4d72b0da8a46f05d667fd`
and `91b05a1cc6304b7123d0d70970633d232f29eea5ac3468a0ae5e54365f392008`.
None of these source hashes is a destination SHA or a runtime result.

## UDP

[D4](#destination-commits) carries named and mapped IPv4 UDP, cross-mode
exclusion and related network changes. It preserves the existing Block and
shared Opaque implementations rather than replacing their files.

| Input commit | Source behavior | Disposition |
|---|---|---|
| `2476d73b393ee82e70190c030007bfbeb090f713` | Named UDP | Reconciled into D4 |
| `e09d22804fc9bb0e9d1f7033434e6362e7502098` | Mapped UDP | Reconciled into D4 |
| `27392e09b28a464a44aa1b1f7b3ede3f8a05edec` | Cross-mode exclusion | Reconciled into D4 |

The source merge base is `efb8bdef60396391edb285ab0c7ced7d4e2a5d86`.
Related inputs are `3d4936eb119fd3de4eed85a991ec0a01ddf0d308` for linked
SEND_ZC timeout/completion, `0f4546752f032cfc063642623409f74307f2a048` for
deferred-SKB purge, `cec095bbbfb323bf3d95771a3856701ea4c22ac6` for
retained-head accounting, and `e0350b90a2c295e821adc02b3bdb80cce0f15f16`
for readable-area page return. The UDP production, linked-failure and focused
test source snapshots have SHA-256 values
`b921fda92a9baaa91b364f6f261eecc9c3704dc8fbc687bf121c43770bbf142c`,
`997061fb3c2531b2541e8421304be1720ccc97bb0240407264fe7b4363b45bb7` and
`6f26d568da64a943ca8ecc11f8b8ddc6dbce00ee2a02665b05f2760f83c6fdd2`.

The alternative store-locked metadata-pool source has SHA-256
`955c68f9336949cf53265330713a0d3439e062a596d51d260809eebbcf79c0f2`.
It is not added as a second pool: the shared production store uses magazines.
The UDP descriptor has separate copy accounting, while ordinary receive keeps
the target semantics described under NET. Public capability and comment
questions are tracked in [future_work.md](future_work.md).

## BIO source index

The 16 source commits follow `c6378952035e1da0e60dcce363c40ea961b1ec70`
through B16. Their behavior is provenance for [D3](#destination-commits);
shared code is ported, folded or superseded as described above. This index
does not assert a one-to-one cherry-pick or that every donor hunk survives.
The older Named parent is not a second store.

| Group | Source commit | Behavior |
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

## Validation status

No combined kernel build, runtime pass, external-pin qualification or native
device qualification is claimed by this map. Necessary follow-up includes
Named/socket lifetime, RX result/ACK and page recycling, UDP coexistence,
and Block readback, failed-WRITE ownership and unsafe-backing rejection.
Block runtime tests require an explicitly disposable device and authorized
fixture. KASAN/lockdep, KCSAN and hardware qualification are separate gates.
