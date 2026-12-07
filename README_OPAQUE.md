# Linux Opaque (`io_uring` Opaque Objects + MAIO + Raw Block Endpoint)

This repository is a Linux kernel tree (based on `net-next` `f89726ffabef`) implementing **`io_uring` opaque objects**, **MAIO zero-copy receive**, and a **restricted raw-block READ/WRITE endpoint** that allows applications to move data between **network I/O and block I/O** via kernel-resident opaque object handles without routing payload bytes through userspace buffers.

Alongside the kernel implementation, [`reference_apps/`](reference_apps/README.md) provides curated, build-ready C reference applications (including end-to-end Block→Network and Network→Block engines, a zero-copy Memcached KVS, TCP/UDP forwarders, and loopback smoke tests) plus consolidated technical design specifications in [`reference_apps/docs/`](reference_apps/docs/INDEX.md).

---

## 1. What Is in This Tree

### Kernel Implementation Map

| Area | Files | Purpose |
| --- | --- | --- |
| **UAPI Headers** | [`include/uapi/linux/io_uring.h`](include/uapi/linux/io_uring.h), [`include/uapi/linux/io_uring/opaque.h`](include/uapi/linux/io_uring/opaque.h), [`include/uapi/linux/io_uring/zcrx.h`](include/uapi/linux/io_uring/zcrx.h) | Authoritative opcodes, register ops, flags, and wire structs. |
| **Opaque Core** | [`io_uring/opaque.c`](io_uring/opaque.c), [`io_uring/opaque.h`](io_uring/opaque.h), [`io_uring/opaque_internal.h`](io_uring/opaque_internal.h), [`io_uring/opaque_register.c`](io_uring/opaque_register.c) | Named & MAIO-bound object stores, TCP/UDP capture (`COLLECT`, `INSPECT`, `AVAILABLE`, `RECV_OBJECT`, `RECV_DATAGRAM`, `DISCARD`, `DISCARD_MULTISHOT`, `CREATE`, `READ_OBJECT`, `FREE`), framed/vectored/reusable/consuming `OPAQUE_OBJ_SEND`, store export/import. |
| **Opaque Block Engine** | [`io_uring/opaque_block.c`](io_uring/opaque_block.c), [`io_uring/opaque_block.h`](io_uring/opaque_block.h), [`block/bdev.c`](block/bdev.c), [`block/genhd.c`](block/genhd.c), [`drivers/block/brd.c`](drivers/block/brd.c), [`drivers/block/virtio_blk.c`](drivers/block/virtio_blk.c) | Restricted whole-block-device endpoint (`IORING_REGISTER_OPAQUE_BLOCK`: `BIND`/`QUERY`/`UNBIND`), `IORING_OP_OPAQUE_BLOCK_READ` (device → private opaque object), `IORING_OP_OPAQUE_BLOCK_WRITE` (private opaque object → device), raw exclusive bdev claims (`BLK_OPEN_RAW_RO`/`RW`), `raw_scan_eligible` opt-in on `brd` and `virtio_blk`. |
| **Compaction, GC & Allocator** | [`io_uring/opaque_compact.c`](io_uring/opaque_compact.c), [`io_uring/opaque_gc.c`](io_uring/opaque_gc.c), [`io_uring/opaque_mag.c`](io_uring/opaque_mag.c), [`lib/magazine.c`](lib/magazine.c), [`include/linux/magazine.h`](include/linux/magazine.h) | Dense packing/compaction (`IORING_OPAQUE_COMPACT`), lazy reclamation, lockless per-CPU magazine allocator. |
| **Exclusive Vector RX** | [`io_uring/opaque_rx.c`](io_uring/opaque_rx.c), [`io_uring/opaque_rx.h`](io_uring/opaque_rx.h) | Single-ring owner-local vector receive domains (`IORING_REGISTER_OPAQUE_RX`, `RECV_VECTOR`, `FREE_VECTOR`, scalar `OPAQUE_OBJ_SEND` on exclusive RX handles). |
| **MAIO & ZCRX** | [`io_uring/zcrx.c`](io_uring/zcrx.c), [`io_uring/zcrx.h`](io_uring/zcrx.h), [`io_uring/zcrx_maio.c`](io_uring/zcrx_maio.c), [`io_uring/zcrx_diag.c`](io_uring/zcrx_diag.c), [`io_uring/rsrc.c`](io_uring/rsrc.c), [`drivers/net/virtio_net.c`](drivers/net/virtio_net.c) | Kernel-allocated mapped receive areas (`ZCRX_REG_MAIO` + `IORING_ZCRX_AREA_KERNEL`), per-importer refill rings, MAIO-backed fixed buffers (`IO_REGBUF_TYPE_MAIO` for zero-GUP `SEND_ZC`), one-shot MAIO UDP (`IORING_ZCRX_RECV_DGRAM`). |
| **Network Core Glue** | [`net/core/page_pool.c`](net/core/page_pool.c), [`net/core/skbuff.c`](net/core/skbuff.c), [`net/ipv4/tcp.c`](net/ipv4/tcp.c), [`net/ipv4/udp.c`](net/ipv4/udp.c), [`net/Kconfig`](net/Kconfig) | `CONFIG_SOCK_RX_OWNER` exclusive receive claim, `SKBFL_MANAGED_FRAG_REFS`, zero-copy UDP GSO/GRO slicing, page_pool MAIO recycling. |
| **In-Tree Docs & KUnit** | [`Documentation/userspace-api/io_uring-opaque.rst`](Documentation/userspace-api/io_uring-opaque.rst), [`Documentation/networking/iou-zcrx.rst`](Documentation/networking/iou-zcrx.rst), [`PATCHSET-MAP.md`](PATCHSET-MAP.md), [`io_uring/opaque_abi_test.c`](io_uring/opaque_abi_test.c), [`io_uring/opaque_rx_d5_test.c`](io_uring/opaque_rx_d5_test.c), [`io_uring/opaque_udp_test.c`](io_uring/opaque_udp_test.c), [`io_uring/zcrx_udp_test.c`](io_uring/zcrx_udp_test.c) | Kernel-maintained ABI guide, patchset provenance map, and KUnit suites. |

### Reference Applications & Technical Docs

- [`reference_apps/`](reference_apps/README.md) — self-contained C reference apps (`blockbench`, `libdp`, `okvs`, `obench`, `fwdbase`) built automatically against UAPI headers exported from this tree.
- [`reference_apps/docs/INDEX.md`](reference_apps/docs/INDEX.md) — curated design specifications (`overview.md`, `glossary.md`, `design_spec.md`, `bio_design_spec.md`, `OPAQUE-BLOCK-HANDOFF.md`, `APPS_DESIGN.md`, `maio_handover.md`, `OBJECTS.md`, `FORWARDING_UPSTREAM_HANDOFF.md`).

---

## 2. Building & Booting the Kernel

### Required `Kconfig` Symbols

Verified directly from [`io_uring/Kconfig`](io_uring/Kconfig) and [`net/Kconfig`](net/Kconfig):

| Feature | Required Kconfig Options | Notes |
| --- | --- | --- |
| **Opaque Objects (TCP & UDP)** | `CONFIG_IO_URING=y`, `CONFIG_INET=y`, `CONFIG_IO_URING_OPAQUE_OBJ=y` | Automatically selects `CONFIG_SOCK_RX_OWNER` and `CONFIG_IRQ_WORK`. |
| **Opaque Block READ / WRITE** | `CONFIG_BLOCK=y`, `CONFIG_IO_URING_OPAQUE_BLOCK=y` | Depends on `IO_URING_OPAQUE_OBJ && BLOCK`. |
| **Eligible Block Devices** | `CONFIG_BLK_DEV_RAM=y` (or `m`, `brd`) and/or `CONFIG_VIRTIO_BLK=y` | See [Device Admission](#block-device-admission-and-alignment) below: only `brd` and non-zoned `virtio_blk` currently set `disk->raw_scan_eligible = true`. |
| **MAIO & Zero-Copy RX** | `CONFIG_PAGE_POOL=y`, `CONFIG_NET_RX_BUSY_POLL=y`, `CONFIG_IO_URING_ZCRX=y` | `IO_URING_ZCRX` is `def_bool y` when `IO_URING && PAGE_POOL && INET && NET_RX_BUSY_POLL`. Enable `CONFIG_VIRTIO_NET=y` for virtio-net MAIO NIC attachment. |
| **Optional KUnit Suites** | `CONFIG_KUNIT=y`, `CONFIG_IO_URING_OPAQUE_ABI_KUNIT_TEST=y`, `CONFIG_IO_URING_OPAQUE_RX_KUNIT_TEST=y`, `CONFIG_IO_URING_OPAQUE_UDP_KUNIT_TEST=y` | Pure in-kernel ABI and unit checks; no hardware required. |

### Performance vs. Debug Builds

- **Performance / benchmarking image:** disable `CONFIG_KASAN`, `CONFIG_PROVE_LOCKING`, `CONFIG_LOCKDEP`, `CONFIG_DEBUG_LOCK_ALLOC`, `CONFIG_IO_URING_OPAQUE_STREAM_DEBUG`, `CONFIG_IO_URING_OPAQUE_RX_COPY_DIAG`, and `CONFIG_IO_URING_ZCRX_MAIO_DIAG`. The three opaque/MAIO diagnostic options add measurable hot-path overhead (e.g., full extent-chain walks or IRQ-disabled counters).
- **Bring-up / development image:** enable `CONFIG_KASAN=y`, `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_KERNEL=y`, `CONFIG_PROC_FS=y`, `CONFIG_IO_URING_OPAQUE_STREAM_DEBUG=y` (runtime-toggleable via `io_uring.opaque_stream_debug=0|1`), and optionally `CONFIG_DEBUG_FS=y` + `CONFIG_IO_URING_ZCRX_MAIO_DIAG=y`.

### Example Build Commands

```sh
# Start from your host or VM base config
make O=/tmp/build-opaque olddefconfig

# Enable opaque objects, opaque block engine, MAIO/ZCRX, and brd/virtio-blk
scripts/config --file /tmp/build-opaque/.config \
    --enable IO_URING \
    --enable INET \
    --enable BLOCK \
    --enable PAGE_POOL \
    --enable NET_RX_BUSY_POLL \
    --enable IO_URING_OPAQUE_OBJ \
    --enable IO_URING_OPAQUE_BLOCK \
    --enable BLK_DEV_RAM \
    --enable VIRTIO_BLK \
    --enable VIRTIO_NET

# For a performance build, ensure heavy debug/diagnostic toggles are off:
scripts/config --file /tmp/build-opaque/.config \
    --disable KASAN \
    --disable PROVE_LOCKING \
    --disable IO_URING_OPAQUE_STREAM_DEBUG \
    --disable IO_URING_OPAQUE_RX_COPY_DIAG \
    --disable IO_URING_ZCRX_MAIO_DIAG

make O=/tmp/build-opaque olddefconfig
make O=/tmp/build-opaque -j"$(nproc)"
```

---

## 3. Building All Reference Applications

`reference_apps/Makefile` automatically runs `make headers_install` against this kernel tree (`..`) into `reference_apps/.uapi-headers` (gitignored), so every reference binary compiles against **this tree's exact UAPI headers** rather than `/usr/include/linux/io_uring.h`.

```sh
# Export UAPI headers from this tree and build all reference apps
make -C reference_apps

# Run offline C unit tests (blockbench native + opaque mocks, libdp loopback copy tests)
make -C reference_apps check

# Clean all build artifacts and exported UAPI headers
make -C reference_apps clean
```

See [`reference_apps/README.md`](reference_apps/README.md) for the complete list of built binaries and per-app build targets.

---

## 4. Developer Guide: Connecting Network I/O ↔ Block I/O with Opaque Objects

### 4.1 Choosing the Right Store Mode

This kernel provides **three** opaque store registration modes. Understanding which mode supports which subsystems is essential before writing application code:

| Store Mode | Registration Syscall | Network TCP/UDP | Userspace `mmap` | Block READ / WRITE | Key Properties |
| --- | --- | --- | --- | --- | --- |
| **1. Named Store** *(use this for Network ↔ Block)* | `IORING_REGISTER_OPAQUE_STORE` (`flags=0`, `cfg.flags=0`) | Yes (`COLLECT`, `RECV_OBJECT`, `RECV_DATAGRAM`, `OPAQUE_OBJ_SEND`) | No (use `INSPECT` / `READ_OBJECT`) | **Yes** (`IORING_OP_OPAQUE_BLOCK_READ` & `WRITE`) | Shared across rings via `EXPORT`/`IMPORT`; supports `IORING_OPAQUE_RECV_F_DENSE` and higher-order dense folios (`dense_order`/`dense_bytes`). |
| **2. Mapped (MAIO) Store** | `IORING_REGISTER_ZCRX_IFQ` (`ZCRX_REG_MAIO` + `IORING_ZCRX_AREA_KERNEL`), then `IORING_REGISTER_OPAQUE_STORE` (`IORING_OPAQUE_CFG_MAIO`, `cfg.zcrx_id`) | Yes (+ `IORING_OPAQUE_OBJECT_EXTENTS`, `IO_REGBUF_TYPE_MAIO` for `SEND_ZC`, `IORING_ZCRX_RECV_DGRAM`) | **Yes** (read-write `mmap` of kernel area) | **No** (`BLOCK_WRITE` rejects `root->area` with `-EOPNOTSUPP`; `RECV_F_DENSE` and `dense_order` unsupported) | Requires `CAP_NET_ADMIN` (or `ZCRX_REG_NODEV` software test mode). Writable userspace mapping violates block DMA immutability guarantees. |
| **3. Exclusive Vector RX Store** | `IORING_REGISTER_OPAQUE_RX` (`IORING_OPAQUE_RX_EXCLUSIVE`, optional `\| IORING_OPAQUE_RX_MAPPED`) | TCP RX (`RECV_VECTOR`, `FREE_VECTOR`) + scalar TCP `OPAQUE_OBJ_SEND` | Optional (`IORING_OPAQUE_RX_MAPPED`) | **No** (`BLOCK_READ`/`WRITE` reject `store->rx` with `-EOPNOTSUPP`) | Strictly owner-local (`SINGLE_ISSUER \| DEFER_TASKRUN \| CQE32`), no `EXPORT`/`IMPORT`, no `io-wq` fallback (`REQ_F_FORCE_ASYNC` rejected), single stream (`max_arms=1`). |

> **Takeaway for Network ↔ Block applications:** Always use a **Named Store** (`IORING_REGISTER_OPAQUE_STORE`, `cfg.flags = 0`) on a ring created with `IORING_SETUP_CQE32 | IORING_SETUP_DEFER_TASKRUN` (plus `IORING_SETUP_SINGLE_ISSUER` when single-threaded).

---

### 4.2 Pipeline A: Block Read → Opaque Object → Network TX

**Reference implementation:** [`reference_apps/blockbench/opaque_serve.c`](reference_apps/blockbench/opaque_serve.c) (`serve_read`, `ring_open`, `endpoint_drain`) and [`reference_apps/blockbench/opaque_read.c`](reference_apps/blockbench/opaque_read.c) (`nfo_store_cfg`, `nfo_ctl_bind`, `nfo_next_sqe`, `nfo_on_cqe`). For reusable/cached multi-send object serving with framing headers, also see [`reference_apps/okvs/okvs.c`](reference_apps/okvs/okvs.c) and [`reference_apps/libdp/dp_opaque.c`](reference_apps/libdp/dp_opaque.c).

```text
Raw block device (/dev/ram0 or /dev/vdX)
  │  IORING_OP_OPAQUE_BLOCK_READ (fd=endpoint, off, len, opaque_store_id)
  ▼
Kernel-resident private scalar opaque object (64-bit handle in CQE32 big_cqe[0])
  │  IORING_OP_OPAQUE_OBJ_SEND (fd=sock, addr=handle, off=0, len,
  │      ioprio=IORING_OPAQUE_SEND_LAST [or 0 for reuse], addr3=optional frame)
  ▼
TCP socket TX (zero userspace payload copy; TCP holds page refs until ACK)
```

1. **Setup ring, store, and block endpoint** (`opaque_serve.c:268-346`):
   - Open raw block device non-exclusively: `auth = open(device, O_RDONLY | O_CLOEXEC)`.
   - Setup `io_uring` with `IORING_SETUP_CQE32 | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SINGLE_ISSUER` (CQE32 is mandatory for `BLOCK_READ` to return the 64-bit handle in `big_cqe[0]`).
   - Register named store via `IORING_REGISTER_OPAQUE_STORE` (`nr_args = 1`, `struct io_uring_opaque_register` pointing to `struct io_uring_opaque_config`):
     - Set `cfg.hard_limit`, `cfg.max_object_size >= chunk`.
     - **Leave `cfg.max_objects`, `cfg.max_streams`, `cfg.max_extents`, `cfg.max_requests` all `0`** (enforced by `io_uring/opaque_register.c`).
   - Bind raw block window via `IORING_REGISTER_OPAQUE_BLOCK` (`nr_args = 1`, `struct io_uring_opaque_block_control`):
     - `size = sizeof(ctl)`, `command = IORING_OPAQUE_BLOCK_BIND`, `fd = auth`, `rights = IORING_OPAQUE_BLOCK_RIGHT_READ`, `window_start`, `window_length`, `max_bytes` (`<= 1 MiB`), `depth` (`1..64`).
     - Returns a new `O_CLOEXEC` anonymous endpoint FD (`endpoint`). Optionally verify geometry with `IORING_OPAQUE_BLOCK_QUERY`.
2. **Issue `IORING_OP_OPAQUE_BLOCK_READ` (opcode 68)**:
   - SQE: `opcode = IORING_OP_OPAQUE_BLOCK_READ`, `fd = endpoint` (regular or fixed file), `off = window_relative_byte_offset`, `len = chunk`, `opaque_store_id = store_id`, `addr = 0`, `addr3 = 0`, `rw_flags = 0`, `ioprio = 0` (or valid Linux I/O priority).
   - Completion (CQE32): on success, `cqe->res == len`, `cqe->big_cqe[0]` is the 64-bit object `handle` (complete, immutable, `block_private`, backed by store inventory pages), `cqe->big_cqe[1]` holds object flags. On `-ENOBUFS`, earlier TX pages are still cooling in TCP/NIC — back off briefly and retry (`opaque_serve.c:390-398`).
3. **Send on socket via `IORING_OP_OPAQUE_OBJ_SEND` (opcode 66)**:
   - SQE: `opcode = IORING_OP_OPAQUE_OBJ_SEND`, `fd = sock`, `addr = handle`, `off = 0` (or sub-range offset), `len = bytes_to_send`, `opaque_store_id = store_id`, `msg_flags = 0` (or `MSG_MORE`/`MSG_DONTWAIT`).
   - **Single-use handoff (streaming serve):** set `sqe->ioprio = IORING_OPAQUE_SEND_LAST`. Check `cqe->flags & IORING_CQE_F_OPAQUE_CONSUMED`:
     - If set, the kernel took ownership of the handle and will release it automatically once TCP finishes with the pages (valid even on short/failed sends!).
     - If **not** set (e.g., request failed before admission), you still own the handle and must submit `IORING_OP_OPAQUE_OBJ` with `ioprio = IORING_OPAQUE_FREE` (`addr = handle`).
   - **Cached / repeated / fan-out serving (like `okvs`):** set `sqe->ioprio = 0` (no `SEND_LAST`). The handle stays live in your index and can be sent concurrently to multiple sockets; attach optional protocol headers/trailers (up to `IORING_OPAQUE_FRAME_MAX` = 64 KiB combined) via `sqe->addr3 = (uintptr_t)&frame` (`struct io_uring_opaque_frame`), or send scatter-gather object lists via `IORING_OPAQUE_SEND_VECTOR` (up to 1024 `struct io_uring_opaque_send_entry` elements). Release explicitly with `IORING_OPAQUE_FREE` when evicted.
4. **Drain and unbind endpoint** (`opaque_serve.c:220-241`):
   - Call `IORING_REGISTER_OPAQUE_BLOCK` with `command = IORING_OPAQUE_BLOCK_UNBIND`, `fd = endpoint`.
   - Poll `IORING_OPAQUE_BLOCK_QUERY` (running `io_uring_enter(..., IORING_ENTER_GETEVENTS)` between polls to execute deferred task work) until `(state & (SHUTDOWN | DRAINED)) == (SHUTDOWN | DRAINED)` and `inflight == 0`.
   - Close `endpoint`, ring FD, `sock`, and `auth`.

---

### 4.3 Pipeline B: Network RX → Opaque Object → Block Write

**Reference implementation:** [`reference_apps/blockbench/opaque_wserve.c`](reference_apps/blockbench/opaque_wserve.c) (`serve_write`, `probe_ops`) and [`reference_apps/blockbench/opaque_write.c`](reference_apps/blockbench/opaque_write.c) (`nwo_ctl_bind`, `nwo_sqe_collect`, `nwo_sqe_recv_object`, `nwo_sqe_compact`, `nwo_sqe_write`, `nwo_next_sqe`).

```text
TCP socket RX
  │  1. IORING_OP_OPAQUE_COLLECT (fd=sock, opaque_store_id, optional COLLECT_F_HOLD)
  │       └─► first CQE (F_MORE): big_cqe[0] = stream_token
  │  2. [optional] IORING_OPAQUE_INSPECT / IORING_OPAQUE_DISCARD for protocol headers
  │  3. IORING_OPAQUE_RECV_OBJECT (addr=stream_token, off, len)
  │       ├─► Path A (blockbench): plain capture ──► IORING_OPAQUE_COMPACT ──┐
  │       └─► Path B (single-step): rw_flags = IORING_OPAQUE_RECV_F_DENSE ───┼──► private dense object
  ▼                                                                          │
IORING_OP_OPAQUE_BLOCK_WRITE (fd=endpoint, addr=handle, off, len,            │
    rw_flags = 0 [then FREE] or IORING_OPAQUE_BLOCK_WRITE_F_CONSUME) ◄───────┘
  ▼
Raw block device (/dev/ram0 or /dev/vdX)
```

1. **Bind endpoint with READ | WRITE rights** (`opaque_wserve.c:238-303`):
   - Open raw block device non-exclusively with `O_RDWR | O_CLOEXEC`.
   - Call `IORING_REGISTER_OPAQUE_BLOCK` with `IORING_OPAQUE_BLOCK_BIND` and `rights = IORING_OPAQUE_BLOCK_RIGHT_READ | IORING_OPAQUE_BLOCK_RIGHT_WRITE` (`WRITE` alone returns `-EOPNOTSUPP`).
   - The kernel takes an exclusive raw RW claim (`bdev_file_claim_rw_from_file`), verifies no other writers/partitions exist, and flushes/invalidates the bdev page cache.
2. **Attach TCP stream collector** (`opaque_write.c:35-42`):
   - Submit `IORING_OP_OPAQUE_COLLECT` (`fd = sock`, `opaque_store_id = store_id`, `ioprio = 0` or `IORING_OPAQUE_COLLECT_F_HOLD` for demand-driven collection where FIN waits for requested payload).
   - First multishot CQE (`cqe->flags & IORING_CQE_F_MORE`, `cqe->res == 0`) yields `stream_token = cqe->big_cqe[0]`. Subsequent `F_MORE` CQEs with `cqe->res == -ENOBUFS` signal store budget backpressure (collector resumes automatically once objects are freed).
3. **Capture payload into a `block_private` opaque object**:
   - **Why `block_private` matters:** `io_opaque_block_source_check()` ([`io_uring/opaque.c:6964`](io_uring/opaque.c#L6964)) verifies before submitting any BIO that **every extent** of the object has `block_private == true`, `!area` (not MAIO-mapped), and `ref == IO_OPAQUE_REF_UNIT` (store-owned inventory pages). Arbitrary captured skb pages or MAIO-mapped pages are rejected with `-EOPNOTSUPP`.
   - **Path A — Capture then `COMPACT` (used in `blockbench/opaque_write.c`):**
     1. Submit `IORING_OP_OPAQUE_OBJ` / `IORING_OPAQUE_RECV_OBJECT` (`addr = stream_token`, `off = stream_off`, `len = chunk`, `rw_flags = 0`).
     2. Submit `IORING_OP_OPAQUE_OBJ` / `IORING_OPAQUE_COMPACT` (`addr = handle`, `off = 0`, `len = 0`). For content-stable non-MAIO objects, compaction packs payload into dense `block_private` store inventory pages in place under the same handle.
   - **Path B — Single-step dense capture (supported by this kernel):**
     1. Optionally reserve higher-order dense folios (up to 64 KiB, `PAGE_SIZE << dense_order`) at store creation via `cfg.dense_order` and `cfg.dense_bytes` in `struct io_uring_opaque_config` (reduces BIO segment counts and enables folio-sized BIO runs).
     2. Submit `IORING_OP_OPAQUE_OBJ` / `IORING_OPAQUE_RECV_OBJECT` with `sqe->rw_flags = IORING_OPAQUE_RECV_F_DENSE` (and optionally `IORING_OPAQUE_COLLECT_F_HOLD` on `COLLECT`). Stable incoming TCP bytes are packed directly into dense `block_private` store pages without a separate `COMPACT` round-trip.
4. **Issue `IORING_OP_OPAQUE_BLOCK_WRITE` (opcode 69)**:
   - SQE: `opcode = IORING_OP_OPAQUE_BLOCK_WRITE`, `fd = endpoint`, `addr = handle`, `off = window_relative_byte_offset`, `len = chunk`, `opaque_store_id = store_id`, `rw_flags = 0` or `IORING_OPAQUE_BLOCK_WRITE_F_CONSUME`.
   - `off` and `len` must be aligned to `logical_block_size`, and `len` must equal the **entire** object length (`op->data->length == op->length`).
   - With `IORING_OPAQUE_BLOCK_WRITE_F_CONSUME`: a successful CQE (`cqe->res == len`) automatically consumes and detaches `handle` (saving a separate `FREE` SQE); on **error** (`cqe->res < 0`), the handle is **not** consumed so you can retry or explicitly `FREE` it.
   - Without `CONSUME` (as in `blockbench/opaque_write.c`): submit `IORING_OP_OPAQUE_OBJ` / `IORING_OPAQUE_FREE` once the write completes.
5. **Stream & endpoint shutdown** (`opaque_write.c:292-300`, `opaque_wserve.c:331-356`):
   - Close the opaque stream with `IORING_OPAQUE_STREAM_CLOSE` (`addr = stream_token`), wait for the terminal collector CQE (no `IORING_CQE_F_MORE`), free any remaining live handles, then `UNBIND` and drain `endpoint` via `QUERY` before closing FDs.

---

### 4.4 Authoritative UAPI Quick Reference

All constants and sizes below are verified against [`include/uapi/linux/io_uring.h`](include/uapi/linux/io_uring.h), [`include/uapi/linux/io_uring/opaque.h`](include/uapi/linux/io_uring/opaque.h), [`include/uapi/linux/io_uring/zcrx.h`](include/uapi/linux/io_uring/zcrx.h), and [`io_uring/opaque_abi_test.c`](io_uring/opaque_abi_test.c):

#### `io_uring_register(2)` Opcodes

| Constant | Value | Argument Struct (Size) | Purpose |
| --- | --- | --- | --- |
| `IORING_REGISTER_OPAQUE_STORE` | `38` | `struct io_uring_opaque_register` (48 B) + `struct io_uring_opaque_config` (112 B) | Create, export (`IORING_OPAQUE_REG_EXPORT`), or import (`IORING_OPAQUE_REG_IMPORT`) a named or MAIO-bound store. |
| `IORING_REGISTER_OPAQUE_BLOCK` | `39` | `struct io_uring_opaque_block_control` (96 B) | `IORING_OPAQUE_BLOCK_BIND` (returns endpoint FD), `QUERY`, `UNBIND`. |
| `IORING_REGISTER_OPAQUE_RX` | `40` | `struct io_uring_opaque_rx_register` (128 B) / `struct io_uring_opaque_rx_stream` (48 B) | Create/kick/unregister exclusive vector RX domain; `STREAM_ATTACH`. |
| `IORING_REGISTER_ZCRX_IFQ` | *(upstream)* | `struct io_uring_zcrx_ifq_reg` + `struct io_uring_zcrx_area_reg` | Register MAIO receive area (`ZCRX_REG_MAIO` + `IORING_ZCRX_AREA_KERNEL`, optional `ZCRX_REG_NODEV`). |

#### SQE Opcodes (`enum io_uring_op`)

| Constant | Value | Key SQE Fields |
| --- | --- | --- |
| `IORING_OP_OPAQUE_OBJ` | `65` | `fd = -1`, `ioprio = enum io_uring_opaque_op` (0..17), `opaque_store_id`, `addr`, `off`, `len`, `addr3`, `rw_flags` |
| `IORING_OP_OPAQUE_OBJ_SEND` | `66` | `fd = sock`, `addr = handle` (or vector ptr), `off`, `len`, `ioprio = SEND_LAST \| SEND_VECTOR \| SEND_DATAGRAM`, `addr3 = frame/sockaddr_in`, `opaque_store_id` |
| `IORING_OP_OPAQUE_COLLECT` | `67` | `fd = sock` (TCP or UDP), `ioprio = 0 \| IORING_RECVSEND_POLL_FIRST \| IORING_OPAQUE_COLLECT_F_HOLD`, `opaque_store_id` |
| `IORING_OP_OPAQUE_BLOCK_READ` | `68` | `fd = endpoint`, `off = window_off`, `len`, `ioprio = io_prio`, `opaque_store_id` (requires `CQE32`; handle in `big_cqe[0]`) |
| `IORING_OP_OPAQUE_BLOCK_WRITE` | `69` | `fd = endpoint`, `addr = handle`, `off = window_off`, `len == obj.len`, `rw_flags = 0 \| IORING_OPAQUE_BLOCK_WRITE_F_CONSUME`, `opaque_store_id` |

#### `IORING_OP_OPAQUE_OBJ` Sub-Operations (`sqe->ioprio`)

`0` `INSPECT` · `1` `RECV_OBJECT` (`rw_flags`: `IORING_OPAQUE_RECV_F_DENSE`) · `2` `DISCARD` · `3` `READ_OBJECT` · `4` `FREE` · `5` `STAT` (`io_uring_opaque_stat` = 88 B, or `io_uring_opaque_rx_stat` = 448 B on RX domains) · `6` `OBJECT_STAT` (32 B) · `7` `STREAM_STAT` (56 B) · `8` `STREAM_CLOSE` · `9` `COMPACT` · `10` `SET_POLICY` · `11` `CREATE` · `12` `AVAILABLE` · `13` `OBJECT_EXTENTS` (16 B pairs) · `14` `RECV_DATAGRAM` (`io_uring_opaque_datagram` = 32 B) · `15` `DISCARD_MULTISHOT` · `16` `RECV_VECTOR` · `17` `FREE_VECTOR`.

> **Note on stale header comments:** Two brief comments inside `include/uapi/linux/io_uring/opaque.h` (above `io_uring_opaque_block_command` and `IORING_OPAQUE_RECV_DATAGRAM`) date from an earlier split and state "unsupported in this source". Both features **are** implemented and active in this tree (`io_uring/opaque_block.c` when `CONFIG_IO_URING_OPAQUE_BLOCK=y`, and UDP datagram capture/send in `io_uring/opaque.c`).

---

### 4.5 Critical Constraints & Gotchas

1. **Zeroed legacy cap fields in `struct io_uring_opaque_config`:**
   `max_objects`, `max_streams`, `max_extents`, and `max_requests` **must all be `0`**, and `config_size` must be at least `sizeof(struct io_uring_opaque_config)` (`112` bytes). Passing non-zero caps returns `-EINVAL`.
2. **Block device admission and alignment:**
   - `IORING_OPAQUE_BLOCK_BIND` requires an unpartitioned, unmounted, non-removable, non-zoned **whole block device** whose driver sets `disk->raw_scan_eligible = true`.
   - In this tree, **`brd`** ([`drivers/block/brd.c:340`](drivers/block/brd.c#L340)) and non-zoned **`virtio_blk`** ([`drivers/block/virtio_blk.c:1612`](drivers/block/virtio_blk.c#L1612)) opt in. `/dev/loopN`, SCSI, and NVMe currently return `-EOPNOTSUPP` from `bdev_raw_precheck()` ([`block/bdev.c:985`](block/bdev.c#L985)) until those drivers are opted in and qualified.
   - `window_start`, `window_length`, and `BLOCK_WRITE` `off`/`len` must be aligned to `logical_block_size` (512..4096 B). Using **4 KiB (page-aligned) offsets and chunk sizes** (e.g., 4 KiB – 1 MiB) avoids read-side clipping overhead and matches `blockbench` conventions.
   - `IO_OPAQUE_BLOCK_MAX_BYTES` is **1 MiB** per op; `IO_OPAQUE_BLOCK_DEPTH_MAX` is **64** per endpoint; `IO_OPAQUE_BLOCK_WRITE_MAX_SEGS` is **4096** page-bounded segments.
   - `BLOCK_WRITE` submits `REQ_OP_WRITE | REQ_SYNC | REQ_IDLE` (no `REQ_FUA` / cache flush). Issue an explicit flush/fsync barrier outside `BLOCK_WRITE` if power-loss durability is required.
3. **Handle ownership & leak prevention:**
   - Never assume `SEND_LAST` freed a handle without checking `cqe->flags & IORING_CQE_F_OPAQUE_CONSUMED`.
   - Never assume `BLOCK_WRITE_F_CONSUME` freed a handle on error (`cqe->res < 0`); free it explicitly with `IORING_OPAQUE_FREE`.
   - On exclusive RX domains, advancing the ACK ring `head` only recycles metadata slots — **it does NOT free object handles**; you must still issue `FREE` or `FREE_VECTOR`.
4. **Memory limits (`RLIMIT_MEMLOCK` & `hard_limit`):**
   - Store physical inventory (`hard_limit`, `dense_bytes`, metadata pools) and MAIO areas are pinned and charged against `RLIMIT_MEMLOCK` and memcg. If registration fails with `-ENOMEM`, raise `ulimit -l` / `LimitMEMLOCK` (e.g., `prlimit --memlock=unlimited`).
   - On `BLOCK_READ` or `RECV_OBJECT`, `-ENOBUFS` is transient backpressure when store inventory pages are still cooling in TCP/NIC TX queues — wait/drain completions and retry.
5. **Exclusive RX store restrictions (`IORING_REGISTER_OPAQUE_RX`):**
   - Strictly single-ring owner-local (`SINGLE_ISSUER | DEFER_TASKRUN | CQE32`, no `CQE_MIXED`/`SQPOLL`/`IOPOLL`), **no `io-wq` fallback** (`REQ_F_FORCE_ASYNC` rejected), single stream (`max_arms = 1`), and incompatible with `BLOCK_READ`/`BLOCK_WRITE`.
6. **Clean endpoint teardown:**
   - After `IORING_OPAQUE_BLOCK_BIND`, always run `UNBIND` and poll `QUERY` (with `IORING_ENTER_GETEVENTS` to drive deferred task work) until `SHUTDOWN | DRAINED` and `inflight == 0` before closing the endpoint FD or ring; otherwise the exclusive device claim lingers until ring teardown finishes.

---

## 5. Quick Local Smoke Tests

### A. Works on Any Linux Host (Before Booting the Opaque Kernel)

Verify UAPI export, compilation of every reference app, blockbench opaque/native mock state machines, and `libdp` copy-backend loopback:

```sh
make -C reference_apps clean && make -C reference_apps && make -C reference_apps check
```

### B. On a Host / VM Booted with This Kernel (`CONFIG_IO_URING_OPAQUE_OBJ=y`, `CONFIG_IO_URING_OPAQUE_BLOCK=y`)

1. **Named opaque object loopback smoke test** (no privileges required):
   ```sh
   ./reference_apps/libdp/tests/opaque_smoke
   ```

2. **MAIO software (`ZCRX_REG_NODEV`) loopback smoke test** (requires `CAP_NET_ADMIN` + elevated memlock):
   ```sh
   sudo prlimit --memlock=unlimited ./reference_apps/libdp/tests/maio_smoke
   ```

3. **Zero-copy Memcached KVS (`okvs`) loopback protocol suite** (9 test suites over `--backend opaque`):
   ```sh
   python3 reference_apps/okvs/tests/mc_test.py \
       --start "./reference_apps/okvs/okvs --backend opaque --port 11311 --mem $((128<<20))" \
       127.0.0.1 11311
   ```

4. **End-to-end Network ↔ Block smoke test (`blockbench-opaque` + `brd` `/dev/ram0`):**

   Create a disposable 128 MiB RAM block device (zero partitions, unmounted):
   ```sh
   sudo modprobe brd rd_nr=1 rd_size=131072
   ```

   **Test 1 — Network RX → Opaque Object → Block Write + Readback Verification:**
   ```sh
   # Terminal 1 (opaque block write server):
   sudo prlimit --memlock=unlimited ./reference_apps/blockbench/blockbench-opaque \
       serve-write --backend=opaque --device /dev/ram0 \
       --listen 127.0.0.1 --port 19101 \
       --offset 0 --length 16777216 --chunk 65536 --depth 16 --seed 42

   # Terminal 2 (deterministic data sender):
   ./reference_apps/blockbench/blockbench-opaque \
       peer --direction=write --connect 127.0.0.1 --port 19101 \
       --offset 0 --length 16777216 --chunk 65536 --seed 42

   # Verify every written byte directly against /dev/ram0:
   sudo ./reference_apps/blockbench/blockbench-opaque \
       verify --device /dev/ram0 --offset 0 --length 16777216 --chunk 65536 --seed 42
   ```

   **Test 2 — Block Read → Opaque Object → Network TX + Wire Verification:**
   ```sh
   # Terminal 1 (opaque block read server):
   sudo prlimit --memlock=unlimited ./reference_apps/blockbench/blockbench-opaque \
       serve --backend=opaque --device /dev/ram0 \
       --listen 127.0.0.1 --port 19102 \
       --offset 0 --length 16777216 --chunk 65536 --depth 16 --seed 42

   # Terminal 2 (deterministic wire verifier):
   ./reference_apps/blockbench/blockbench-opaque \
       peer --direction=read --connect 127.0.0.1 --port 19102 \
       --offset 0 --length 16777216 --chunk 65536 --seed 42
   ```

   > The same `blockbench-opaque` commands work identically on any unpartitioned, unmounted `virtio-blk` device (e.g., `/dev/vdb` in a QEMU/KVM guest). Clean up `brd` when done with `sudo modprobe -r brd`.
