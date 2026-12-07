# Reference Technical Documentation Index

> **Authoritative source of truth:** The documents in this directory are curated
> design specifications and technical handoff notes from development. Some were
> written against earlier kernel revisions or intermediate design proposals.
> Whenever there is any discrepancy in opcode numbers, struct sizes, flags, or
> runtime behavior, **the authoritative source of truth is this kernel tree**:
>
> - [`include/uapi/linux/io_uring.h`](../../include/uapi/linux/io_uring.h)
> - [`include/uapi/linux/io_uring/opaque.h`](../../include/uapi/linux/io_uring/opaque.h)
> - [`include/uapi/linux/io_uring/zcrx.h`](../../include/uapi/linux/io_uring/zcrx.h)
> - [`Documentation/userspace-api/io_uring-opaque.rst`](../../Documentation/userspace-api/io_uring-opaque.rst)
> - [`Documentation/networking/iou-zcrx.rst`](../../Documentation/networking/iou-zcrx.rst)
> - [`PATCHSET-MAP.md`](../../PATCHSET-MAP.md)
> - Kernel implementation: [`io_uring/opaque.c`](../../io_uring/opaque.c),
>   [`io_uring/opaque_register.c`](../../io_uring/opaque_register.c),
>   [`io_uring/opaque_block.c`](../../io_uring/opaque_block.c),
>   [`io_uring/opaque_rx.c`](../../io_uring/opaque_rx.c),
>   [`io_uring/opaque_compact.c`](../../io_uring/opaque_compact.c),
>   [`io_uring/opaque_gc.c`](../../io_uring/opaque_gc.c),
>   [`io_uring/zcrx.c`](../../io_uring/zcrx.c),
>   [`io_uring/zcrx_maio.c`](../../io_uring/zcrx_maio.c).

## Document Guide

| Document | Scope & Recommended Use | Key Notes vs Current Kernel Tree |
| --- | --- | --- |
| [`overview.md`](overview.md) | **Start here.** Short conceptual introduction to named opaque objects, raw MAIO receive, mapped objects, the magazine allocator, and target workloads. | Matches the high-level model in this tree. |
| [`glossary.md`](glossary.md) | Precise definitions of terms (store, stream token, collector, handle, extent, bvec, deferred task work, head/segment/chain). | Matches current terminology. |
| [`design_spec.md`](design_spec.md) | Full technical design specification covering named objects (§1–§2), MAIO & mapped objects (§3), networking/`net/core` (§4), and tradeoffs (§6–§9). | Check `include/uapi/linux/io_uring/opaque.h` for exact current structs (`io_uring_opaque_config` is 112 bytes with `dense_order`/`dense_bytes`; `max_objects`/`max_streams`/`max_extents`/`max_requests` must be 0). |
| [`bio_design_spec.md`](bio_design_spec.md) | Block I/O design rationale, dense vs captured object forms, alignment/padding constraints, and comparison against `O_DIRECT`/`READ_FIXED`/`sendfile`. | **Important delta:** The early proposal sketched `O_DIRECT` file FDs and `IORING_OP_OPAQUE_OBJ_READ`/`WRITE`. This kernel implements a restricted raw-block endpoint via `IORING_REGISTER_OPAQUE_BLOCK` (`BIND`/`QUERY`/`UNBIND`) and opcodes `IORING_OP_OPAQUE_BLOCK_READ` (68) / `IORING_OP_OPAQUE_BLOCK_WRITE` (69) in `io_uring/opaque_block.c`. See [`README_OPAQUE.md`](../../README_OPAQUE.md) for the exact implemented ABI. |
| [`OPAQUE-BLOCK-HANDOFF.md`](OPAQUE-BLOCK-HANDOFF.md) | Technical handoff for the opaque block READ/WRITE work, device claim admission gates (`raw_scan_eligible`), `block_private` source proof, and validation boundaries. | Reflects the implemented `io_uring/opaque_block.c` architecture; note that `virtio_blk` (`drivers/block/virtio_blk.c`) was subsequently opted into `raw_scan_eligible` alongside `brd` (`drivers/block/brd.c`). |
| [`APPS_DESIGN.md`](APPS_DESIGN.md) | Architecture and API design of the reference applications: `libdp` (copy + opaque backends), `okvs` (Memcached-protocol KVS), and `obench` (microbenchmark). | Copied from `apps/DESIGN.md`. Note that `reference_apps/` builds directly against UAPI headers exported from `..` rather than a static vendored snapshot. |
| [`maio_handover.md`](maio_handover.md) | Detailed design and lifecycle notes for MAIO (`ZCRX_REG_MAIO`), kernel-allocated receive areas, page-pool memory providers, limbo pages, and fallback behavior. | Also see the in-tree [`Documentation/networking/iou-zcrx.rst`](../../Documentation/networking/iou-zcrx.rst) (MAIO mode section). |
| [`OBJECTS.md`](OBJECTS.md) | Historical interface rationale and evolution of the opaque object UAPI across iterations. | Background reference only; use `include/uapi/linux/io_uring/opaque.h` for exact current ABI. |
| [`FORWARDING_UPSTREAM_HANDOFF.md`](FORWARDING_UPSTREAM_HANDOFF.md) | Concise summary of network forwarding integration points, splice/bvec optimizations, and upstreaming boundaries. | Complements [`PATCHSET-MAP.md`](../../PATCHSET-MAP.md). |

## Suggested Reading Order for Network ↔ Block Developers

1. Top-level [`README_OPAQUE.md`](../../README_OPAQUE.md) — exact UAPI, Kconfig, build instructions, and concrete Network ↔ Block walkthroughs.
2. [`overview.md`](overview.md) and [`glossary.md`](glossary.md) — mental model and vocabulary.
3. [`bio_design_spec.md`](bio_design_spec.md) + [`OPAQUE-BLOCK-HANDOFF.md`](OPAQUE-BLOCK-HANDOFF.md) — block I/O semantics, dense objects, and `block_private` rules.
4. [`reference_apps/blockbench/opaque_serve.c`](../blockbench/opaque_serve.c), [`opaque_read.c`](../blockbench/opaque_read.c), [`opaque_wserve.c`](../blockbench/opaque_wserve.c), and [`opaque_write.c`](../blockbench/opaque_write.c) — working end-to-end C implementations of Block→Net and Net→Block pipelines.
5. [`APPS_DESIGN.md`](APPS_DESIGN.md) + [`reference_apps/libdp/dp.h`](../libdp/dp.h) — building event-driven network services over `libdp` (`okvs`, `obench`, `fb_opaque`).
6. [`design_spec.md`](design_spec.md) and [`Documentation/userspace-api/io_uring-opaque.rst`](../../Documentation/userspace-api/io_uring-opaque.rst) — deep dive into memory accounting, compaction, MAIO, and exclusive vector RX.
