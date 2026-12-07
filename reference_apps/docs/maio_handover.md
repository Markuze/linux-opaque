# MAIO design and source handover

Date: 2026-11-05.

This file says where the MAIO source is. It also records the design that source implements, the stop point, and what a later agent must not treat as current proof.

MAIO is a mode of io_uring zero-copy receive. The historical design names it "MAIO mode". The code uses the same name.

This handover pushes no kernel branch. It adds no patch, snapshot, manifest, or archive to this Git tree. `AGENTS.md` in this repository forbids those artifacts.

This handover did not rebuild, boot, or retest a kernel. Historical counts below are citations of existing logs. They are not proof of the current trees.

## 1. Where the source is

Three source lines exist. Do not treat them as one series.

1. The published development series is one 45-commit branch. It is on the kernel remote named below. A clean local checkout has the same commit.
2. The posting split A, B, C, and D is local only. It stopped incomplete. C is the live posting checkout. C intentionally cuts the mapped-object scope. D is C plus five virtio-net commits.
3. The evaluated tip is a later local ref. It interleaves MAIO fixes with OPAQUE history. It is not an apply-ready MAIO series. The 2026-11-05 remote query asked for five named heads. It did not name this eval object. That query does not prove that the eval tip is absent from the kernel remote or from every other ref. Local absence from `/mnt/workspace/ceph-client` is a different fact. Section 4 states it.

A local data collection holds verbatim patches and unordered snapshots. It is not in this Git tree. It cannot rebuild the evaluated tip.

### 1.1 Published development series

Remote: `git@github.com:Markuze/ceph-client.git`

Branch: `work/maio-mode-series-20261031`

Commit: `fcb96d1b5cdd728841a84545b9a3a161a5f53612`

That commit is 45 commits above base `a76266bff051bfa94907a1b6e3f1d41e573c3df8`.

On 2026-11-05, `git ls-remote --heads` against that origin advertised this branch at this full SHA. The check is recorded in the local file `/mnt/workspace/current/maio-handover-investigation-20261105/REMOTE-CHECK.md`. This handover did not fetch. This handover did not push.

The same commit is the clean local checkout `/mnt/workspace/ceph-client-maio-p5`. Its branch is `work/maio-mode-series-20261031`. This handover read `git status --porcelain` there. The output was empty. HEAD was `fcb96d1b5cdd728841a84545b9a3a161a5f53612`.

That checkout is the local copy of the published series. It is not the posting split. It includes the mapped opaque-object integration and the virtio-net private-header change. Split C does not.

A future reader can retrieve only that published branch into a new directory. Do not run this against an existing kernel worktree. This handover did not run it. A later advertisement can move.

```bash
# Future reader only. Use a new directory. Do not clone into an existing worktree.
# The 2026-11-05 advertisement was fcb96d1b5cdd728841a84545b9a3a161a5f53612.
# This handover did not fetch and did not push.
git clone --branch work/maio-mode-series-20261031 --single-branch \
  git@github.com:Markuze/ceph-client.git "$HOME/maio-series-new-checkout"
git -C "$HOME/maio-series-new-checkout" rev-parse HEAD
```

That clone does not yield posting A, B, C, or D. Those tips are not the series tip. The 2026-11-05 remote check recorded that fetching only this branch does not yield the posting tips.

That clone still has base `a76266bff051bfa94907a1b6e3f1d41e573c3df8` as an ancestor. Section 1.2 names that commit. Do not place it in an upstream posting.

Read-only checks of the local series checkout:

```bash
GIT_OPTIONAL_LOCKS=0 git -C /mnt/workspace/ceph-client-maio-p5 rev-parse HEAD
GIT_OPTIONAL_LOCKS=0 git -C /mnt/workspace/ceph-client-maio-p5 status --porcelain=v1 -uall
```

### 1.2 Base and local posting split

Common Git directory of the `ceph-client-maio*` worktrees: `/mnt/workspace/ceph-client/.git`.

Do not edit `/mnt/workspace/ceph-client`. That checkout is branch `osdi/opaque-obj` at the base commit. It has dirty OPAQUE files that belong to another person.

Base of the series and of A, B, and C:

`a76266bff051bfa94907a1b6e3f1d41e573c3df8`

This handover confirmed that base is an ancestor of A, B, C, and D. The commit subject is `aux: configure bounded evaluation operators`. It is an aux commit. It is an ancestor. It is not contained in the patch files that start above it. Do not put that commit on an `upstream/` branch. Do not place that aux commit in an upstream posting. A clone of `work/maio-mode-series-20261031` still has it as an ancestor.

The four posting refs are local. On 2026-11-05 the same `ls-remote` advertised none of them. Exit 0 with no matching line means the remote did not advertise that head. This task pushes no kernel branch. Do not push these refs from this handover.

The query asked only for five heads. It does not prove that the four posting objects are absent from every other remote ref. No second `ls-remote` was run for this file.

| Split | Local ref | Full tip | Count | Live checkout |
| --- | --- | --- | --- | --- |
| A | `upstream/zcrx-fixes-v1` | `a7a74fb70fb6779ae9102eb0b8d3cbc063a83fde` | 3 above base | none on that branch |
| B | `upstream/virtio-net-queue-api-v1` | `ec901ae4834947ee40dc28e9a48170607f1de017` | 4 above base | none on that branch |
| C | `upstream/maio-mode-v1` | `8a40e5f7dc2bf98acd4112ff6a4efe78c3be6f8e` | 15 above base | `/mnt/workspace/ceph-client-maio-p6` |
| D | `upstream/virtio-net-maio-v1` | `50381057863c8cce1517b1d971288e55e12b2f19` | 5 above C | ref only |

A, B, and C are siblings. The merge-base of each pair is the base. None of A, B, or C is an ancestor of another. This handover checked that with `git merge-base --is-ancestor`. Each non-ancestor check exited 1.

D is C plus 5. C is an ancestor of D. `git rev-list --count` from C to D returned 5.

B is not an ancestor of D. That check exited 1. The merge-base of B and D is the base, not B.

D's first four commits above C repeat B's four subjects. Their SHAs differ from B. They are B rebased onto C. They are not B's commits. D's fifth commit is not in B. It is `50381057863c8cce1517b1d971288e55e12b2f19`, subject `virtio_net: copy headers into a private skb head for provider queues`.

`drivers/net/virtio_net.c` at C equals the base blob `daab43ac92ce4276b0f8f88684991e3993022ce6`. The same file at D equals the series tip blob `545a4cae1f64ced46a86b10ac37e3e4f76e3a491`. C does not contain the virtio-net MAIO change. D does.

No posting tip has an upstream in the records used here. Nothing in those records shows a public list posting. No sign-off is present on the C tip message, as recorded by the 2026-11-05 investigation. This handover did not re-read that message body.

Older phase worktrees exist. They are not the posting series and not the published tip. Use the investigation brief for their SHAs. This handover did not re-parse those phase refs.

### 1.3 Uncommitted files on the C worktree

`/mnt/workspace/ceph-client-maio-p6` is the active posting checkout. HEAD equals `8a40e5f7dc2bf98acd4112ff6a4efe78c3be6f8e`. The index was clean when this handover read status. The worktree was not clean.

Two paths were unstaged:

- `tools/testing/selftests/drivers/net/iou-zcrx-maio.c`
- `tools/testing/selftests/drivers/net/iou-zcrx-maio.py`

Those edits are not in commit `8a40e5f7dc2bf98acd4112ff6a4efe78c3be6f8e`. Do not describe them as committed source. Do not checkout, reset, stash, or clean that worktree. Preserve the edits.

A read-only status command:

```bash
GIT_OPTIONAL_LOCKS=0 git -C /mnt/workspace/ceph-client-maio-p6 status --porcelain=v1 -uall
```

### 1.4 Historical design is local only

The historical design file on this machine is `/mnt/workspace/zc_proxy/maio/maio-mode/design.md`.

Its Git blob is `e3da752285d5d96a16e1beeafe45b17a9ceac2ef`. That blob is in the local `zc_proxy` object store. `git cat-file -e 498310fb2ce5915a204c74f0fdbf425f6f137d19:maio/maio-mode/design.md` failed. The path is absent from fetched `origin/main` at `498310fb2ce5915a204c74f0fdbf425f6f137d19`. It is not a remotely clickable path. It is not a path in this publication tree.

Treat that document as historical. It is dated 2026-10-30, with a status section dated 2026-10-31. That file says the code wins where the 2026-10-30 text and the 2026-10-31 status differ. Section 11.1 of that file records the differences known on 2026-10-31. Later evaluation commits are not in that status section. Where this handover checked a pin and section 11.1 overstates that pin, the pin check in this file wins. Do not treat every section 11.1 sentence as a current code fact.

This handover did not import that file. A reader of GitHub `zc_proxy` main cannot open it there.

### 1.5 Local collection, not publication

The collection is `/mnt/workspace/current/maio-handover-source-20261105/`.

It is a local directory. It is not a Git repository. It is not a commit in `zc_proxy`. It is not on the remote. An agent on another machine cannot read this path. That agent needs an owner-approved manual transfer. Do not commit the collection, its manifest, or any patch archive into this repository.

Contents, as classes. Do not apply them as one series.

- `verbatim-patches/` has 78 regular `.patch` files. They are byte copies of the existing P5 series patches and the A, B, C, and D posting patches, including covers. This handover did not put their text in this file. Apply D's five `branch-range` patches only. Do not apply D's top-level single variant as an extra commit. That variant has the same diff body as `branch-range/0005` and a changed series Subject, `[PATCH 1/1]` instead of `[PATCH 5/5]`. The two files are not byte-identical. The collection README records the same apply limit.
- `later-snapshots/` has 19 unordered `git show` files. They are the 14 later MAIO commits and five later test commits.
- `later-mapped-snapshots/` has 5 later mapped-object snapshots. They are not posting MAIO commits.
- `merge-resolution/` has one partial parent-1 diff for merge `af3112778fc1c6fc01e532492c64d8fca1639441`, plus a label. It is not a complete merge and not apply-ready.
- `DRAFT-p6-selftest-uncommitted.diff` is the two dirty C selftest files only. Its label is `DRAFT, NOT A COMMIT`. Its exact base is posting C `8a40e5f7dc2bf98acd4112ff6a4efe78c3be6f8e`.
- `historical-design-not-on-origin-main/maio/maio-mode/design.md` is a copy of the local historical design. It is not a kernel patch.

The full-index draft SHA-256 is `d094c3d7d63dabd13644e4a9fed28aa04aad4efeab928c76db1af1c1b9f6bcdc`. This handover recomputed that hash. It matched. No pass of that draft is claimed.

Check the collection from its own directory:

```bash
cd /mnt/workspace/current/maio-handover-source-20261105
sha256sum -c MANIFEST.sha256
```

This handover ran that command. It exited 0. It reported 108 OK and 0 failures. The manifest does not list itself. That check is a checksum. It is not a kernel test.

The 24 later snapshots cannot rebuild the evaluated tip. Their parents interleave. Filename order is not apply order. The partial merge diff is not the whole merge.

## 2. Design

This section restates the historical design and the recorded code differences. It maps those claims to paths that exist at the named commits. It is not a new line-by-line audit of every historical disagreement. The historical design file is absent from commit `498310fb2ce5915a204c74f0fdbf425f6f137d19`. A published reader cannot open section 11.1 there. Where this section states a pin fact, the sentence names the pin. A design requirement is not a demonstrated invariant. It is not a verified security result.

Four differences are restated here because that file is absent. This handover checked them at series tip `fcb96d1b5cdd728841a84545b9a3a161a5f53612`.

- DMA mapping is not part of registration install. `io_zcrx_kmem_map()` in `io_uring/zcrx_maio.c` maps the area for the device of the first pool that has `pp->dma_map`. The caller is `io_pp_maio_init()`. A later pool must use the same device, or the map returns `-EOPNOTSUPP`. This is not "map every device at install."
- The import mmap offset depends on the importing ring's zcrx id. `import_zcrx()` writes `zcrx_area_mmap_offset(id)`. Its comment says the offset depends on the zcrx id of that ring. It is not one shared offset.
- `IORING_OPAQUE_OBJECT_EXTENTS` returns `-EOPNOTSUPP` at prep when `store->maio` is absent. A buffer shorter than the needed vector returns `-EOVERFLOW`. The completion stores that needed size in the first extra CQE word, `big_cqe.extra1`. The series UAPI comment says `len` 0 with `addr3` 0 is the size query. Prep allows that pair. This handover did not treat a zero-extent object as a separate case.
- A comment in `io_uring/opaque.c` says the store memory cgroup does not pay for an area page. The comment says the area was allocated and accounted at instance registration. When the extent is not a copy and the hold is not `IO_OPAQUE_HOLD_PAGE`, the code sets `IO_OPAQUE_EXT_NO_MEMCG`. `io_opaque_extent_new()` skips `io_opaque_memcg_charge()` for that flag. Store creation still calls `io_account_mem()` for `hard_limit`. This handover did not re-read every charge site. Historical section 11.1 item 10 is not a complete accounting proof.

### 2.1 Definitions

io_uring zero-copy receive, called zcrx, completes `IORING_OP_RECV_ZC` with a reference into a receive buffer. Hardware zcrx needs header split, a flow steering rule, the queue API, and a driver that can use unreadable netmem. A packet that misses the steered queue is not a normal copy case for that mode.

MAIO mode keeps the zcrx completion and refill ABI. It changes who allocates the pages and who decides placement. A `CAP_NET_ADMIN` process registers one MAIO area. Registration of this mode sets `ZCRX_REG_MAIO` (value 4) and requires `IORING_ZCRX_AREA_KERNEL` (value 2). `if_rxq` must be 0. The series tip returns `-EINVAL` when `ZCRX_REG_MAIO` is set and `if_rxq` is non-zero. Posting C has the same flag values and the same `if_rxq` test at `io_uring/zcrx.c:1185`. The kernel allocates that area. The process maps it read-write. The area is a page-pool memory provider of readable pages. Registration installs that provider on every receive queue of one NIC. The historical design says the kernel then decides per packet, after the driver has put headers in a private skb head, whether a MAIO consumer gets a reference or a copy. That sentence is a design requirement. Section 2.5 states the series-tip reference test. It is not a proof that every driver meets the header contract.

The historical design states three consumers of the area:

1. `RECV_ZC` on a socket of the registering ring can complete with an area reference.
2. An opaque object store bound to the area can keep area pages by reference, so a privileged process can read and write object bytes through the mapping.
3. The historical design says every other socket copies out of the same pages, because the pages are ordinary readable kernel pages. Do not read that sentence as a code fact. `io_zcrx_maio_page_slot()` does not give a non-MAIO consumer a MAIO reference. That does not mean every other socket copies. Splice, `MSG_ZEROCOPY` receive, and a pipe can hold a page. Section 2.3 cites the historical blocker for that case. This handover did not re-audit it.

Consumer 2 is in the 45-commit development series and in the later evaluation history. It is not a change in split C. Split C does not modify the opaque-object files relative to the base. See section 2.8.

### 2.2 Goals and non-goals

The historical design sets these goals. This handover did not measure them.

- G1. `RECV_ZC` semantics for a `CAP_NET_ADMIN` process on a page-pool NIC, with placement decided in flight.
- G2. Opaque objects that a privileged process can read and write in place, through the same store and the same object handles.
- G3. Coexistence. Hardware zcrx, `NODEV` zcrx, unprivileged opaque stores, and ordinary sockets keep working on the same kernel.

Non-goals of the first implementation, as written in the historical design: guests, hugepage mappings, more than one area per MAIO instance, compaction of mapped objects, and drivers other than virtio-net as work items. The design expected gve with hardware header split to work through the same provider. That sentence is a test row. It is not a completed hardware claim.

Do not claim that every page-pool driver works. A page pool is not enough. The driver must also implement the queue API and the header contract in section 2.4. Do not claim that every packet avoids copying. Section 2.7 states the copy cases.

### 2.3 Trust boundary

Registration requires `CAP_NET_ADMIN`. Hardware zcrx uses the same gate. The historical design quotes the existing zcrx warning: the process can observe data destined for sockets of other tasks.

The process that maps the area can read and write the mapped pool pages. That mapping is the MAIO view. It includes payload of every flow on that NIC, and header bytes the NIC wrote into the page before the driver copied them out. Opening an `AF_PACKET` socket at series tip `fcb96d1b5cdd728841a84545b9a3a161a5f53612` requires `ns_capable(net->user_ns, CAP_NET_RAW)` in `packet_create()`. Do not say `CAP_NET_ADMIN` grants that socket. `capable(CAP_NET_ADMIN)` does not imply `CAP_NET_RAW`. The zcrx gate is a different call: `capable(CAP_NET_ADMIN)`.

The process can also change every pool page. A write changes the bytes that every holder of that page sees. Holders include other objects that share the page, sends in flight, and ordinary sockets whose segments share the page. The historical design calls this the integrity equivalent of packet injection.

Unprivileged isolation is a requirement. It is not a verified security result of this handover. An unprivileged process must not receive another flow's MAIO pages. That sentence is the requirement. The 2026-11-04 review says split C lacks `e70fa5db3587d3b34e057faaca052cf4252eabe2`. Without that commit, the review says an unprivileged `TCP_ZEROCOPY_RECEIVE` user can read other flows. This handover did not re-audit that claim. Do not claim that C contains the fix. Do not claim that C is safe on this point. `e70fa5db3587d3b34e057faaca052cf4252eabe2` remains a historical C blocker. It was not re-audited here.

Instance registration and instance import share one `capable(CAP_NET_ADMIN)` test at the start of `io_register_zcrx()`. At the series tip and at posting C, that test is at `io_uring/zcrx.c:1162`. The function returns `-EPERM` on the next line, before the call of `import_zcrx()`. A caller that lacks `CAP_NET_ADMIN` does not enter `import_zcrx()`. `import_zcrx()` has no `capable()` call. Do not say instance import has no capability check. Do not say `import_zcrx()` itself calls `capable()`. The historical open item is a second check inside `import_zcrx()`, not the absence of the entry check.

Opaque store import is a different function. `io_register_opaque()` in `io_uring/opaque_register.c` has no `capable()` call. Its import branch accepts an fd whose `f_op` is `io_opaque_box_fops`. `io_uring/register.c` case `IORING_REGISTER_OPAQUE_STORE` calls that function. That case has no `capable()` call. A search for `capable` in series-tip `io_uring/register.c` found only two `CAP_SYS_ADMIN` sites, at lines 217 and 253. Both use `ns_capable_noaudit`. Those two functions were not read. Whether a wrapper above the switch requires a capability is unknown. Series-tip `io_uring/opaque.c` has no `capable` match. Do not claim that an imported bound store is unreachable without `CAP_NET_ADMIN`. Do not claim a new hole. The byte path was not traced. Leave that question open.

Unprivileged opaque stores stay unmapped. The historical design does not extend this mode across a guest boundary.

### 2.4 Private-header requirement and the driver limit

The historical design requires that the kernel must not parse a header from a pool page the user can write. That requirement is what the write permission adds. It is a design requirement. It is not a demonstrated invariant of every tree named here.

A driver that meets the contract does four things:

1. It fills each receive ring from that queue's page pool.
2. It does not leave a header the stack parses inside a pool page. It copies headers into a private skb head and attaches the payload as a fragment. It does not `build_skb()` over a pool page.
3. It sets `PP_FLAG_PRIVATE_HEADERS` on pools that obey rule 2, or it sets `PP_FLAG_ALLOW_UNREADABLE_NETMEM` because hardware header split already keeps headers elsewhere.
4. It implements `struct netdev_queue_mgmt_ops` so the core can restart a queue with a provider bound.

`pskb_may_pull` is not a substitute for rule 2 when the driver builds the skb over the pool page. In that case `skb->data` points at memory the process can write while the stack reads it.

The first target driver is virtio-net. The historical design names virtio-net on the evaluation guests, and names IBM Cloud as the intended first deployment class. This handover adds no new hardware validation. virtio-net at the series tip and at D copies headers into a private skb head. virtio-net at C is unchanged from the base.

Historical section 11.1 records a code difference. virtio-net at the series tip and at D caps the private head at 128 bytes. `GOOD_COPY_LEN` is 128. `virtnet_priv_head_len()` sets the length to `min(len, GOOD_COPY_LEN)` when the dissector finds nothing past the Ethernet header, or when the dissector length is outside that limit. The copy is up to 128 bytes. It is not always 128 bytes. Longer headers then reach the stack through `pskb_may_pull()`. The virtio comment says the stack parses that copy, not the page. Do not turn this cap into a new invariant break. The code differs from the design sentence that asked for an exact header length on every packet. Posting C's `virtio_net.c` is the base blob. It does not have this function.

Hardware header-split drivers are not automatically in scope just because they have a page pool. They still need the queue API and a header placement that keeps parsed headers out of user-writable pool pages. The historical design expected bnxt, mlx5, gve, fbnic, and bnge to bind through the existing unreadable-netmem flag when header split is on. That expectation was not re-tested for this file. Do not write it as a result.

### 2.5 Packet path

The path in the historical design is:

NIC, then a pool page, then the driver builds an skb with a private head and a page fragment, then the stack parses the head, then the socket demux runs.

After demux:

- A MAIO consumer can receive a reference when the bytes lie in one page, a pool of the instance owns the page, the page is a slot, and `skb->pp_recycle` is set. That limit is the series-tip comment of `io_zcrx_maio_page_slot()` at `io_uring/zcrx.c`. Historical section 11.1 item 1 records the same limit. It replaces the broader design sentence.
- If that function returns false, its comment says the caller must copy the bytes. That caller is the MAIO receive path. A socket that is not a MAIO consumer is not given a MAIO reference by that function. Do not say that socket always copies. Splice, `MSG_ZEROCOPY` receive, and a pipe can hold a page.
- An unmarked skb holds a plain page reference. The pool can release that page. The function does not trust that page for a reference pass. Do not extend that sentence to every other socket.

There is no new steering component. The kernel's socket demultiplexing replaces the NIC flow rule. RPS and RFS stay available. They are not required.

Not every packet avoids copying. Copies on the MAIO receive path include non-area bytes, fallback pages, unmarked skbs, shared or cloned skbs, and bytes that span more than one owned slot. A socket that is not a MAIO consumer is a separate case. Section 2.3 and the bullet above state that case. Do not list it as a proved copy.

`copy_count` and `copy_bytes` are cumulative counters in `struct zcrx_stats`. `ZCRX_EVENT_COPY` is a notification type in `enum zcrx_event_type`. It is not a counter. After one copy, the series tip adds 1 to `copy_count` and the copied length to `copy_bytes` when `notif_stats` is present, then calls `zcrx_send_notif()` with `ZCRX_EVENT_COPY`. This handover does not describe the notification delivery rules. It does not treat those counters as a measured copy fraction.

### 2.6 Area, mapping, refill, and install

The area is kernel memory allocated at registration. It is not a user-imported umem. The first implementation has one area per MAIO instance. The historical UAPI summary says `ZCRX_CTRL_ADD_AREA` returns `-EOPNOTSUPP` on a MAIO instance. This handover did not re-read that return.

The process maps the area read-write. The historical design specifies `vm_insert_pages`, `MAP_SHARED`, and `PROT_READ | PROT_WRITE`. The mapping is the mechanism that lets the privileged process see and change the pages. It is also why the private-header requirement and the unprivileged isolation rule exist. Those rules are design requirements. They are not demonstrated invariants.

Slots are pages. The refill ring and the completion offset use the slot index. The slot's netmem is a page netmem, not a `net_iov`. Split A and the development series contain a 64-bit CQE offset fix for areas at or above 4 GiB. That fix is not a claim that C includes A's commits. A is a sibling of C, not an ancestor. C still has 64-bit `io_zcrx_slot_off()` at `io_uring/zcrx.c:108`. The slot index shifts in 64 bits because an area can hold more than 4 GiB. The sibling warning does not mean that C lacks that offset math.

The provider is a second `memory_provider_ops` table beside the hardware zcrx provider. It hands out readable pages. Allocation order in the historical design is refill ring, then freelist, then limbo, then fallback pages from the page allocator. Area pages take pool ownership through page helpers. A fallback page is not mapped and is not an area page.

The provider is installed on every receive queue at registration and removed at unregistration. One interface queue, one area, and one pool per receive queue. `zcrx_open_maio_queues()` calls `netif_mp_open_rxq()` once per queue below `real_num_rx_queues`. `__netif_mp_open_rxq()` calls `netdev_rx_queue_reconfig()`. That symbol is a callee of the open path. It is not a direct call from `zcrx.c`. A failed registration is supposed to restore the device. This handover did not re-read that failure path.

MAIO DMA mapping is not part of registration install. `io_zcrx_kmem_map()` maps the area for the device of the first pool that has `pp->dma_map`. The caller is `io_pp_maio_init()`. A later pool must use the same device, or the map returns `-EOPNOTSUPP`. Do not restore the draft sentence that maps the area at install.

While a readable provider is bound, a channel-count change can be refused. That is not a refusal of every request. `ethtool_check_max_channel()` in `net/ethtool/common.c` returns `-EINVAL` for the readable-provider case only when `max_mp_in_use` is non-zero, `dev_has_readable_mp(dev)` is true, and `channels.combined_count + channels.rx_count` is not `dev->real_num_rx_queues`. The series file and the C file have the same +12 line change in `net/ethtool/common.c`. A diff of that path between `fcb96d1b5cdd728841a84545b9a3a161a5f53612` and `8a40e5f7dc2bf98acd4112ff6a4efe78c3be6f8e` produced no hunks. That diff exited 0.

Ioctl `ethtool_set_channels()` returns 0 before that check when the rx, tx, combined, and other counts are unchanged. Netlink `ethnl_set_channels()` returns 0 when `!mod`, before the same check. A same-count `ethtool -L` is not a failure.

Historical section 11.1 item 2 says every `ethtool -L` request fails with `-EINVAL`, including a request that keeps the current count. That item overstates both the series tip and posting C. Do not treat it as the winning code fact. The owner question about channel policy remains open. Section 6 states that limit.

C commit `df8654f0eb146caa5f7e15ad0b72469b78fb3f99` has the subject `net: ethtool: refuse a channel count change with a readable provider`. That commit is an ancestor of C. It is not an ancestor of the series tip. The series has the same file change under `ce67b9a8c2b07c25ed457c9ae6e58a7dbd50f630`.

`ethnl_set_rings()` in `net/ethtool/rings.c` is the netlink setter only. It returns `-EINVAL` with the text "can't disable tcp-data-split while device has memory provider enabled" when `dev_get_min_mp_channel_count(dev)` is non-zero and tcp-data-split is not enabled. That split-disabled path returns first. The `hds_thresh` `-EINVAL` is the `else if` inside that provider block. It runs only when a provider exists and tcp-data-split is enabled. It is not an independent refusal of every non-zero `hds_thresh`. `rings.c` is unchanged from the base at the series tip and at C. A netlink request that changes nothing returns 0 before that block.

Ioctl `ethtool_set_ringparam()` does not call that counter. It calls `set_ringparam`. That is true at the series tip and at C. At the series tip, `virtnet_set_ringparam()` does not test for a provider. It returns `-EINVAL` when `rx_mini_pending` or `rx_jumbo_pending` is non-zero, or when a pending size is above the queue `num_max`. Those refusals are not a provider check. It returns 0 when the rx and tx pending sizes are unchanged. A changed size within that maximum calls `virtnet_tx_resize()` when tx changes and `virtnet_rx_resize()` when rx changes. Those calls are not guaranteed to succeed. Do not say every ring-size change returns 0. C's `drivers/net/virtio_net.c` is the base blob. This handover did not re-read C's `virtnet_set_ringparam()` body.

Do not cite historical section 11.1 item 9 as the winning code fact. That item says virtio-net cannot change its ring size while an instance exists. The series code does not implement that absolute refusal. The ring-parameter policy question remains open. Do not close it from this file.

The 2026-11-01 guest line `ethtool -G ens3 rx 128: rc=0` in `eval/2026-11-01-pinned/maio/diag/run2/summary.txt` is consistent with the ioctl path. It is not a contradiction to explain away. The guest kernel is a different integrated build. Its release string in `diag/run1/summary.txt` is `7.3.0-rc6-opaque-eval-maio+`. That file has no commit SHA. Do not assume the guest ran series tip `fcb96d1b5cdd728841a84545b9a3a161a5f53612` or posting C. The series code still does not implement the absolute refusal. Section 5 records the guest resize. It is not a new test.

### 2.7 Fallback, page life cycle, and reuse

If the refill ring, the freelist, and the reclaimable part of limbo are empty, the provider asks for an ordinary fallback page. `io_pp_maio_alloc_netmems()` calls `io_zcrx_maio_fallback()` when the area supplied no page. That function returns `net_mp_alloc_fallback()`. A fallback page is not mapped and is not an area slot. If that allocation returns 0, the function returns 0. Do not say the page allocator cannot fail. Do not say the host keeps receiving in that case. The comment says the host must keep receiving. That comment states the intended mechanism. It is not a proof that allocation succeeds.

A fallback page is not a slot. `io_zcrx_maio_page_slot()` does not pass those bytes by reference. That does not prove that every other socket copies. Splice, `MSG_ZEROCOPY` receive, and a pipe can hold a page.

Hardware zcrx instead returns no page and can stall its dedicated queue. MAIO must not do that on every queue of the NIC. The historical design still reports an exhaustion event, once per episode, while the event is armed. The code shares one episode between pool refill and copy pages. `exhaust_count` counts episodes. That is code-difference item 8 in historical section 11.1.

The historical state names are FREE, POOL, HELD, and LIMBO. The code keeps FREE, OWNED, and LIMBO per slot and derives HELD from extra references. Section 11.1 item 5 records that difference.

A page the pool returns while a stranger still holds a plain reference goes to limbo in the intended mechanism. The enum comment says `IO_ZCRX_KSLOT_LIMBO` is the limbo list because an outsider holds a reference. Holders inside the design use pool references. Strangers include splice, `MSG_ZEROCOPY` receive, and a pipe that still holds the page. LIMBO is not a proven safety guarantee.

The 2026-11-04 review says `f895442d3a8b7b5954d376c66477167da3578022` keeps a returned slot out of the pool while an outsider holds it. Without that commit, the review says the device can overwrite a page a pipe still holds. That commit is not in split C. `e70fa5db3587d3b34e057faaca052cf4252eabe2` is the other historical C blocker named in section 4.2. This handover did not re-audit either commit. Do not claim that C has either fix. Do not treat the LIMBO comment as a proof that the cited blocker is closed.

Fallback pages never enter the area states. The area holds a reference so an area page's count does not reach zero while the area exists. The user mapping holds one more reference per PTE. A PTE of another process on an area page counts as a mapping. That limit is recorded in the historical status and was not re-checked here.

### 2.8 Opaque mapped integration is not in split C

The development series binds an opaque store to a MAIO instance. The historical design adds `zcrx_id` and `IORING_OPAQUE_CFG_MAIO` to the opaque config. Capture of an owned area page uses a pool reference. Bytes that are not in an area page are copied into area pages so the object stays visible. `IORING_OPAQUE_OBJECT_EXTENTS` returns area offsets. `IORING_OPAQUE_OBJECT_F_MAPPED` reports that the object is in the area. Compaction of those objects is rejected in the first implementation. Writes through the mapping are visible to every holder of the page.

Those names come from the historical design. This handover read `ZCRX_REG_MAIO`, `IORING_ZCRX_AREA_KERNEL`, and the `IORING_OPAQUE_OBJECT_EXTENTS` comment at the series tip. It did not re-read every opaque UAPI field. Do not invent numeric values that this file does not state.

The series tip changes these opaque paths relative to the base: `io_uring/opaque.c`, `io_uring/opaque_compact.c`, `io_uring/opaque_internal.h`, `io_uring/opaque_test.c`, `include/uapi/linux/io_uring/opaque.h`, `Documentation/userspace-api/io_uring-opaque.rst`, and `tools/testing/selftests/io_uring/opaque_obj.c`. It also adds `io_uring/zcrx_test.c` and `tools/testing/selftests/io_uring/zcrx_maio.c`.

Split C does not change those opaque paths. Its diff against the base does not list them. C also does not add `io_uring/zcrx_test.c` or `tools/testing/selftests/io_uring/zcrx_maio.c`. That cut is intentional. C is the MAIO receive posting, not the mapped-object posting.

Later evaluation commits add more mapped-object changes. `51f18ac3dd7fdc4df2b2c26c220c7ef5ca059e54` also edits `io_uring/zcrx_maio.c`. Those commits are not in C. Section 4 lists them.

`CREATE` of an originating object from area pages is not in the series tree. That is open question 8 in historical section 11.1, not code-difference item 8. Do not implement it from this file.

### 2.9 Path map and version pins

Paths below were listed with `git diff --name-status` or `git ls-tree` during this handover. Presence is not a line audit.

| Component | Path | Series tip `fcb96d1b5cdd` | Split C `8a40e5f7dc2b` | Split D `50381057863c` |
| --- | --- | --- | --- | --- |
| MAIO area and receive | `io_uring/zcrx.c`, `io_uring/zcrx.h`, `io_uring/zcrx_maio.c` | changed; `zcrx_maio.c` added | changed; `zcrx_maio.c` added | same C zcrx tree plus no separate zcrx name in the D-versus-C diff |
| Area mmap helpers | `io_uring/memmap.c`, `io_uring/memmap.h` | changed | changed | not in the D-versus-C name diff |
| zcrx UAPI | `include/uapi/linux/io_uring/zcrx.h` | changed | changed | not in the D-versus-C name diff |
| Page-pool provider | `include/net/page_pool/types.h`, `helpers.h`, `memory_provider.h`, `net/core/page_pool.c` | changed | changed | not in the D-versus-C name diff |
| Per-RX-queue install | `net/core/netdev_rx_queue.c` | changed | changed | not in the D-versus-C name diff |
| Channel refusal | `net/ethtool/common.c` | changed, same +12 hunk as C | changed, same +12 hunk as the series tip | not re-listed |
| netdevsim aid | `drivers/net/netdevsim/netdev.c` | changed | changed | not in the D-versus-C name diff |
| virtio-net private head and queue API | `drivers/net/virtio_net.c` | changed, blob `545a4cae1f64` | unchanged from base, blob `daab43ac92ce` | changed, blob `545a4cae1f64` |
| MAIO KUnit | `io_uring/zcrx_test.c` | added | absent | absent |
| P5 io_uring selftest | `tools/testing/selftests/io_uring/zcrx_maio.c` | added | absent | absent |
| Committed P6 drv-net selftest | `tools/testing/selftests/drivers/net/iou-zcrx-maio.c`, `iou-zcrx-maio.py` | absent | added | present through C |
| Opaque mapped integration | `io_uring/opaque.c`, `opaque_compact.c`, `opaque_internal.h`, `opaque_test.c`, `include/uapi/linux/io_uring/opaque.h` | changed | not changed versus base | not in the D-versus-C name diff |
| Docs | `Documentation/networking/iou-zcrx.rst` | changed | changed | not in the D-versus-C name diff |

The D-versus-C name diff for the key paths listed only `drivers/net/virtio_net.c`. That is consistent with D being C plus virtio-net commits. It is not a full-tree audit of every file.

Later evaluation files also include `net/ipv4/tcp.c` and `net/core/skbuff.c` for the cited no-map and coalesce fixes. Those paths are not the posting C change set. Do not apply those later diffs onto C as if they were the next numbered patches. Section 4 says why.

## 3. Stop status

The P6 posting pipeline stopped after the UML runs at 14:01 UTC on 2026-10-31. Later MAIO evaluation did occur. Section 4 records the later evaluation commits. Section 5 records the later guest runs. Those later runs are not a finished P6 posting. They are not a rerun of the stopped pipeline. The P6 ledger `/mnt/workspace/current/maio-p6.md` still says the pipeline is running. That ledger is stale. The stop record is `pipeline.log` under `/mnt/workspace/opaque-vm/maio-p6/`. Its last line is the UML-runs-done line at 14:01. This handover did not re-open that log. The evidence audit did.

Steps after that line did not finish. `post-a.txt` contains only a post-build A start line at 14:01. No post-build completion file for A, B, C, or D is recorded. No `summarize.py` output and no final P6 report are recorded. Cover letters still contain unsubstituted tokens, including `@A_WARN@`, `@B_WARN@`, `@C_SELFTEST@`, `@C_FAILRUN@`, `@D_WARN@`, and the W=1, i386, and UML tokens. `covers/values.txt` has a few warning counts. Those names were not substituted. Do not fill `@C_SELFTEST@` with a pass.

### 3.1 Committed C selftest

The pipeline result is bound to commit `8a40e5f7dc2bf98acd4112ff6a4efe78c3be6f8e` and to the kernel image built Sat Oct 31 13:57:56 UTC 2026. The log is `logs/run-py-ctip-final.log`. This handover did not re-run it.

The recorded TAP result is:

- `ok 1` `test_stream.multishot`
- `ok 2` `test_stream.oneshot`
- `not ok 3` `test_exhaust`, sender `TimeoutExpired` after 20 seconds
- `not ok 4` `test_channels`, same 20-second timeout class
- totals pass 2, fail 2
- `SELFTEST_STATUS=1`
- UML exit rc 0

UML exit 0 does not make this a pass. `SELFTEST_STATUS=1` is the selftest result.

The no-aid run on the same kernel timestamp selected only multishot and oneshot. It recorded pass 1, fail 1, `SELFTEST_STATUS=1`, and UML exit 0. Multishot did not detect the missing aid. Oneshot failed its check. Exhaust and channels were not selected. Do not call that run an overall negative-test pass.

Earlier the same day, a different kernel image and a one-case plan recorded an exhaust pass. Later `root-exp` experiments also mixed passes and failures. Those runs do not convert the committed `root-c` result into a pass. Do not bind them to commit `8a40e5f7dc2b` as a success.

### 3.2 2026-11-03 draft experiment

`logs/run-exp-exh10.log` is dated 2026-11-03 11:51. It used the same Oct 31 kernel image timestamp and `root-exp`, not a clean commit of the dirty selftest. The evidence audit records 3 exhaust passes, then 1 timeout, then `BUG: sleeping function called from invalid context at kernel/locking/mutex.c:623`, an invalid wait context, and `WARNING: kernel/rcu/tree_plugin.h:332`. The process named in the investigation brief is `ip`. The path named there includes `free_irq` and `um_free_irq`.

Do not assign a MAIO root cause. The log was not fully traced. It has no `SELFTEST_STATUS` and no UML exit in the audit's reading. A clean-tree rerun has not reproduced it for this handover.

### 3.3 P5 historical results are not P6 and were not run now

These numbers come from P5 logs and from historical design section 11.1. The evidence audit compared them with those logs on 2026-11-05. This handover did not re-run them. Do not import them into split C, into D, or into the evaluated tip.

- Per-commit UML builds of the final 45 hashes: 45 of 45, rc 0, 0 warnings. The first matrix also built three superseded docs commits. Do not cite the superseded rows as the tip.
- KUnit at the series tip: `io_uring-zcrx-maio` 19 of 19, `io_uring-opaque` 37 of 37.
- Selftests at the series tip: `zcrx_maio` 18 of 18, `opaque_obj` 109 of 109.
- The DMA run recorded KUnit `io_uring-zcrx-maio` 20 of 20, opaque 37 of 37, and `zcrx_maio` 18 of 18. It also recorded `WARNING: arch/um/drivers/virtio_pcidev.c:622`. The P5 cover calls that warning unrelated. This handover does not re-judge that call.
- The first no-ZCRX attempt hit KASAN KUnit BUG lines, including `BUG: KASAN: slab-out-of-bounds in kmalloc_oob_right`. The P5 ledger says that kernel had `KUNIT_ALL_TESTS=y`. Do not report those BUG lines as MAIO failures. The rerun recorded `io_uring-opaque` 28 of 28, then 11 skips with the text `MAIO mode is unavailable`, totals pass 98, skip 11, fail 0, status 0.
- The first boundary harness run recorded `opaque_obj` compile rc 1 and `opaque_obj_STATUS=127` at patch 19 and patch 27. Status 127 was a missing binary, not a failed assertion. The rerun recorded `opaque_obj` 97 of 97 and status 0 at both points. Mention both the 127 and the rerun. Do not cite only the rerun.

P5 checkpatch recorded 45 `ERROR: Missing Signed-off-by` and 3 `WARNING` lines about MAINTAINERS. No other error or warning type was present in that file, per the evidence audit. The owner adds sign-offs. Do not imply that the series is ready to post.

P6 static logs do not replace that statement for the current C tip. `logs/static-maio-mode-v1.txt` names tip `dab0f58de746`, not `8a40e5f7dc2b`. No static log for D was found by the audit. No saved apply-matrix log was found. Do not treat a ledger sentence as that log.

P5 did not run a real NIC, a virtio-net guest, or a hardware driver that sets `PP_FLAG_ALLOW_UNREADABLE_NETMEM`. No P5 performance number is a result in this file.

## 4. Later evaluation source

The evaluated tip is a local ref. Its absence from the kernel remote was not established. The 2026-11-05 `ls-remote` asked for five named heads. It advertised the series branch. It did not advertise the four named posting heads. It did not name `refs/eval/opaque-tip-20261104` or `1fcc27754278ed136fda547268c630b89dd711f1`. That query does not prove that the eval tip is absent from that remote or from every other ref. No second `ls-remote` was run for this file.

Repository: `/mnt/workspace/upstream/linux`

Ref: `refs/eval/opaque-tip-20261104`

Commit: `1fcc27754278ed136fda547268c630b89dd711f1`

This handover confirmed the ref and the object type `commit`. The same object is absent from `/mnt/workspace/ceph-client`. The subject is an OPAQUE commit: `io_uring/opaque: wait for the skbs of a wire case to go before counting what they held`. The tip is not a MAIO commit. No worktree is checked out at this ref.

The series enters that history at merge `b01e8b8232418d23d19ca4db609f87a31b2fee4a`. Its parents are the earlier eval tip `532788178d7afc4d04c3d7dd3b24370597169a20` and the series tip `fcb96d1b5cdd728841a84545b9a3a161a5f53612`. The subject is `Merge the MAIO mode series into the OPAQUE evaluation kernel`. The first-parent walk from the eval tip follows the OPAQUE line. It does not follow the MAIO series.

The latest MAIO-related skb fix on that ref, by the lineage report, is `d776f3e3c66a51fb702f2e29e9fae5d9003e18fe` dated 2026-11-03 22:01. Subject: `net: skb_try_coalesce() must not copy the pages of a memory provider`.

The most recent commit that touches `io_uring/zcrx_maio.c` on that ref is `51f18ac3dd7fdc4df2b2c26c220c7ef5ca059e54` dated 2026-11-03 22:00. Subject: `io_uring/opaque: mark the managed fragments of a store with MAIO pages`. It is not the eval tip.

### 4.1 Fourteen later MAIO fixes, not a chain

These 14 commits are ancestors of the eval tip. They are not ancestors of the series tip. They are not in the posting refs. They are not one parent chain. Two of them, `f895442d3a8b` and `de91a24d46c6`, are siblings. Both parents are the series tip. Both change `io_uring/zcrx_maio.c`. Other parents are OPAQUE commits, later merges, or each other.

This handover confirmed each object exists in `/mnt/workspace/upstream/linux`. It did not repeat `git cat-file` for every one inside `ceph-client`. The lineage report records that `ceph-client` does not find them. Do not claim they are fixed in C.

| Full SHA | Subject |
| --- | --- |
| `f895442d3a8b7b5954d376c66477167da3578022` | keep a returned slot out of the pool while an outsider holds it |
| `de91a24d46c678942feebb516a2241a9dbcbe599` | clear the pool fields of new area pages without the check |
| `82470f54444b3454791d33681d8efa352bc68136` | virtio_net: return each receive page to the pool it came from |
| `414c4e7733c114fc4d61c26f1c62ecc1158cd158` | virtio_net: keep headers out of every page of a provider pool |
| `e4468c2480f1b9d5301ae0662cff5053ab688aea` | keep a MAIO area mapped until its last page pool is gone |
| `81563f2f3b9cc840fc646ec2165e8bb3ece1ac74` | virtio_net: replace the page pool of a queue without resetting the virtqueue |
| `7729fe48f1f2157e8fcceb2b7bcf263fb949a951` | describe the pool replacement of virtio_net |
| `e70fa5db3587d3b34e057faaca052cf4252eabe2` | keep readable-provider pages out of `TCP_ZEROCOPY_RECEIVE` |
| `9bebaaf676f11375ea1570cd07f826f4791cdcdf` | virtio_net: read the virtio-net header of a provider page once |
| `8581a542c227060bb09008db2e767c2417f0688e` | let a zerocopy provider waive the receive-path copy |
| `49bacd24d08305539e67d0b0b6184261ffbd00d7` | release a MAIO area and its charge with the last user |
| `8c2475b765933e99b2e298cf6567a3a46003e4ae` | `skb_condense()` must not pull memory-provider pages |
| `51f18ac3dd7fdc4df2b2c26c220c7ef5ca059e54` | mark managed fragments of a store with MAIO pages |
| `d776f3e3c66a51fb702f2e29e9fae5d9003e18fe` | `skb_try_coalesce()` must not copy memory-provider pages |

Do not read `414c4e7733c114fc4d61c26f1c62ecc1158cd158` as a removal of the 128-byte private-head cap. Its message says `No functional change: today the pool of every page is the pool of the queue.` This handover read that message. It did not re-read the diff.

Five more test commits are also later evaluation MAIO source. They are not posting-branch commits. Posting C deletes `io_uring/zcrx_test.c` and uses a different selftest path, so the series-path test commits do not apply onto C as written.

- `9ec4823794515516b9ac8659597d04a77f950cee`
- `9bfa787d74075658ae86c40dfc6b8f820dd9935f`
- `0f8045276b3a4327c30da282897757d6d06fb63b`
- `2ffd7dd01c64bfce1d596e07e449f9c329ff457b`
- `b66188d61a76624d789b948fd26fd97feeb777b4`

Five later mapped-object commits are separate from the posting MAIO set. `51f18ac3dd7f` is already in the 14 because it edits `zcrx_maio.c`. Do not count it twice.

- `51fbf9b64513e081eff61dff7e3afa244a4e4837`
- `27624d6335f59148246ecb6ecf6275c59549e9b2`
- `7697f0a1b49e3851ac89fd310f4ec04bba4a3611`
- `66ed10510ef11164857818adf54d4109ad486684`
- `405f6dbbcf8a84a86337e44063587d098113577a`

The collected snapshots cannot reconstruct `1fcc27754278ed136fda547268c630b89dd711f1`. The missing pieces include OPAQUE commits that are not in the base, the unique merge resolution in `af3112778fc1c6fc01e532492c64d8fca1639441`, the other commits and merges between that resolution and the tip, and the tip commit itself. `git format-patch` does not emit the merge. The four-path parent-1 diff in the collection is not that whole merge.

`8c2475b76593` and `d776f3e3c66a` sit on OPAQUE `skbuff.c` context. Applying them needs `8581a542c227` and two splice commits that the collection omits on purpose.

Full SHAs, parents, and drift notes are in the local lineage report `/mnt/workspace/current/maio-source-lineage-20261105/REPORT.md`. That path is local only.

Read-only commands on the local evaluation repository. Do not reset, checkout, rebase, or push.

```bash
git -C /mnt/workspace/upstream/linux rev-parse refs/eval/opaque-tip-20261104
git -C /mnt/workspace/upstream/linux show --stat --format=fuller f895442d3a8b7b5954d376c66477167da3578022
git -C /mnt/workspace/upstream/linux show --stat --format=fuller e70fa5db3587d3b34e057faaca052cf4252eabe2
git -C /mnt/workspace/upstream/linux show --stat --format=fuller 51f18ac3dd7fdc4df2b2c26c220c7ef5ca059e54
git -C /mnt/workspace/upstream/linux show --stat --format=fuller d776f3e3c66a51fb702f2e29e9fae5d9003e18fe
git -C /mnt/workspace/upstream/linux show --stat --format=fuller --no-patch b01e8b8232418d23d19ca4db609f87a31b2fee4a
```

### 4.2 Cited posting blockers, not re-audited

The 2026-11-04 review is the local file `/mnt/workspace/current/opaque-iouring-upstream-v1-20261029/review-20261104/mapped-maio-netcore.md`.

That review labels two commits as blockers for posting C as it stands:

- `f895442d3a8b7b5954d376c66477167da3578022`: page reuse while a pipe still holds the page.
- `e70fa5db3587d3b34e057faaca052cf4252eabe2`: an unprivileged `TCP_ZEROCOPY_RECEIVE` user can read other flows.

This handover cites that review. It does not re-audit it. It does not claim that either fix is present in C. Both objects exist in the local evaluation repository. They are not posting C commits.

The same review says the planned posting order is C, then B, then D, and that A conflicts with parts of C. It also says many non-merge commits in the evaluated history have an AI author or a `Co-Authored-By` trailer. This handover did not recount those trailers. Re-author only under the owner's rule, before any fold-in. Do not post from this file.

## 5. Guest evidence in this tree

These paths are in this `zc_proxy` tree at `498310fb2ce5915a204c74f0fdbf425f6f137d19`. They are the public retrieval paths. They are not P6 results.

- [eval/2026-11-01-pinned/maio/RESULTS.md](eval/2026-11-01-pinned/maio/RESULTS.md)
- [eval/2026-11-01-pinned/maio/selftest/selftest-summary.txt](eval/2026-11-01-pinned/maio/selftest/selftest-summary.txt)
- [eval/2026-11-01-pinned/maio/diag/run1/summary.txt](eval/2026-11-01-pinned/maio/diag/run1/summary.txt)
- [eval/2026-11-01-pinned/maio/diag/run2/summary.txt](eval/2026-11-01-pinned/maio/diag/run2/summary.txt)

The selftest summary path is `eval/2026-11-01-pinned/maio/selftest/selftest-summary.txt`. It is not a file named `selftest-summary.txt` directly under `maio/`.

The first pinned guest run used the 45-commit series on kc3 virtio-net on 2026-10-31. It failed. The functional summaries record no sink data. They are [area64M](eval/2026-11-01-pinned/maio/func/area64M/summary.md) and [area1M](eval/2026-11-01-pinned/maio/func/area1M/summary.md). The only tracked selftest summary bailed after 11 and 77 successes:

```text
zcrx_maio rc=1 ok=11 not_ok=0 skip=0
opaque_obj rc=1 ok=77 not_ok=0 skip=0
```

`rc=1` with `not_ok=0` is a bail. It is not 11 failed cases and not 77 failed cases. Errno 19, errno 11, a registration WARNING in `net_mp_page_clear_page_pool`, and UML KUnit 55 of 57 are prose in `RESULTS.md` only. This handover did not re-verify that prose. Do not promote it to a measured log line.

Later the same day, a different integrated kernel received verified MAIO traffic. The release string in `diag/run1/summary.txt` is `7.3.0-rc6-opaque-eval-maio+`. That file has no commit SHA. `verify_bad` is 0 on the completed plain and `zcsink` steps. Copy counts are non-zero. The file does not use the token PASS. That run is not a pass of the original series binary. It is not a P6 pass. It is not a selftest rerun.

`diag/run2/summary.txt` then records an RX ring resize. The file line is `ethtool -G ens3 rx 128: rc=0`. The next plain receive had client rc 124 and no bytes. A later resize to 256 resumed receive. That is one resize pair. It does not by itself show every other reset. It is not a selftest pass. That `rc=0` is consistent with the ioctl path in section 2.6. It is not a contradiction to explain away. The guest kernel is a different integrated build. Do not assume it ran the series tip or posting C.

Later campaign files under `eval/2026-11-01-pinned/maio/` are performance runs on other builds. They do not replace the 11/77 selftest file. This handover makes no new benchmark claim and no new hardware validation claim.

[FINDINGS-LEDGER.md](FINDINGS-LEDGER.md) ledger 47 claims a later selftest pass on kernel `7.3.0-rc6-opaque-eval-dev2+`. The cited evidence path `/home/ubuntu/dev2smoke-20261103` is not in this commit. It was not opened. Do not treat that pass claim as verified. Ledger 42 is a different suite size. Do not merge it with the 11/77 bail.

## 6. What the next agent does

Do these steps in order. Do not skip the preserve step. Do not treat section 3.3 as proof of the trees you are about to touch.

1. Inspect the local collection. Run `sha256sum -c MANIFEST.sha256` from `/mnt/workspace/current/maio-handover-source-20261105`. Read `README.md` there. Do not apply the three classes as one series. Do not number the later snapshots as a sequence. Apply D's five `branch-range` patches only. Do not apply the top-level single variant as an extra commit.
2. Preserve work in progress. Never checkout, reset, stash, clean, rebase, or commit on the source worktrees. The dirty files are on `/mnt/workspace/ceph-client-maio-p6`. Do not touch `/mnt/workspace/ceph-client`.
3. Verify lineage with read-only Git commands on `/mnt/workspace/upstream/linux`. Use the commands in section 4. Read `/mnt/workspace/current/maio-source-lineage-20261105/REPORT.md` for parents. Do not create a bundle unless the owner accepts the unrelated OPAQUE history.
4. Diagnose on an isolated fresh tree. Use a properly assigned nonproduction VM. Do not set up kcluster on the real development host. Do not reboot this host. Do not install a kernel on this host as a blanket step.
5. Repair only under the correct authorization. Add regression tests for the cited reuse and `TCP_ZEROCOPY_RECEIVE` cases before you claim they are fixed. Those cases are review findings. They are not a new audit, and they are not fixed in C by this document. A security review is required before posting.
6. Finish the P6 requirements that the pipeline did not finish: static checks on the current C and D tips, a saved apply check, W=1, i386, and the debug builds the pipeline script still had after 14:01. Rerun the committed C selftest on a clean tree. Record `SELFTEST_STATUS` separately from the UML exit code.
7. Fill cover letters only from those new outcomes. Leave a placeholder empty if the run did not produce the value. Do not copy a P5 pass count into a P6 cover.
8. The owner adds `Signed-off-by`. Verify sign-off, posting order, and maintainer expectations before any send. The prior checkpatch result was 45 missing sign-offs and 3 MAINTAINERS warnings. That result does not make the series ready to post. Do not send mail from this handover.

Open owner questions remain in the local historical design, section 11.1 items 1 to 8. They are not in this Git tree. They include whether to keep the series head-copy accounting patch, whether instance import must add a second `CAP_NET_ADMIN` check inside `import_zcrx()`, whether an imported bound opaque store must check `CAP_NET_ADMIN`, channel policy, empty-area wait behavior, virtio-net probe-window guards, the ring-parameter policy, a segment limit in `io_import_umem`, and the absent `CREATE` add-on. Do not close them in silence.

Instance registration and instance import already share one `capable(CAP_NET_ADMIN)` test at the start of `io_register_zcrx()`. The open item is a second check inside `import_zcrx()`, not the absence of that entry check. Opaque store import is a different function. Section 2.3 states what this handover checked. The byte path was not traced. Do not claim that an imported bound store is unreachable without `CAP_NET_ADMIN`. Do not claim a new hole.

Channel policy remains an owner question. Section 2.6 states the code condition. A same-count `ethtool -L` is not a failure. The ring-parameter policy question also remains open. The code fact is the netlink `ethnl_set_rings()` gate and the ioctl `ethtool_set_ringparam()` / `virtnet_set_ringparam()` bypass. Do not close either policy question from this file.

## 7. Evidence, retrieval, and what was not rerun

Public paths are relative to this `zc_proxy` tree. Section 5 lists them. A reader of this commit can open those files without the local kernel checkouts.

Local-only paths, not in this Git tree:

- Collection: `/mnt/workspace/current/maio-handover-source-20261105/`
- Lineage report: `/mnt/workspace/current/maio-source-lineage-20261105/REPORT.md`
- Evidence audit: `/mnt/workspace/current/maio-evidence-audit-20261105/REPORT.md`
- Guest evidence report: `/mnt/workspace/current/maio-guest-evidence-20261105/REPORT.md`
- Source capture report: `/mnt/workspace/current/maio-source-capture-20261105/REPORT.md`
- Investigation brief: `/mnt/workspace/current/maio-handover-investigation-20261105/BRIEF.md`
- Remote advertisement check: `/mnt/workspace/current/maio-handover-investigation-20261105/REMOTE-CHECK.md`
- 2026-11-04 review: `/mnt/workspace/current/opaque-iouring-upstream-v1-20261029/review-20261104/mapped-maio-netcore.md`
- Historical design: `/mnt/workspace/zc_proxy/maio/maio-mode/design.md`
- P5 and P6 logs: `/mnt/workspace/opaque-vm/maio-p5/` and `/mnt/workspace/opaque-vm/maio-p6/`

The collection tests below are patch-identity checks from 2026-11-05. They are not kernel builds, boots, or selftests. This handover did not repeat the scratch applies. It cites the capture report.

- All 78 verbatim patch files matched their sources by byte compare and by SHA-256.
- Numbered P5, A, B, and C patches applied to scratch indexes from the base. The resulting trees matched the expected trees.
- D's five `branch-range` patches applied after that C index. The resulting tree matched D. Apply only those five. Do not apply the top-level single variant as an extra commit. It has the same diff body as `branch-range/0005` and a changed series Subject.
- The draft diff applied onto a fresh C index. The two index blobs matched the live uncommitted file hashes. The path list was only the two selftest files.
- The A/B/C/D wrapper exited 12 after those checks. It examined P6 status while `GIT_INDEX_FILE` still pointed at the scratch index. That made the porcelain line look staged. It did not write the real P6 index. A later check with `GIT_INDEX_FILE` unset exited 0 and showed the real index still unstaged. Exit 12 is a measurement defect, not a tree mismatch.

This handover's own checks were read-only. They were Git identity, path existence, the collection checksum, and Markdown checks of this file. Later pin checks of the channel setters, the ring ioctl path, the capability gates, the copy counters, and the UAPI names named above were also read-only. No kernel build, boot, UML run, or selftest was rerun for this handover. Do not treat a pin read as a rerun of a historical kernel test.

Do not commit the local collection with this file. Do not push a kernel ref from this file.
