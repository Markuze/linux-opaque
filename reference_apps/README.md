# Reference Applications for `io_uring` Opaque Objects

Curated, self-contained C reference applications and technical specifications for building **network I/O and block I/O** applications on top of this kernel's `io_uring` opaque object and MAIO interfaces.

For the full kernel map, Kconfig requirements, UAPI reference, and Network ↔ Block developer walkthrough, see the top-level [`README_OPAQUE.md`](../README_OPAQUE.md).

## Quick Build & Test

`Makefile` automatically exports sanitized UAPI headers from the parent kernel tree (`..`) into `.uapi-headers/` via `make headers_install`, so builds never pick up stale `/usr/include/linux/io_uring.h` headers.

```sh
make              # export UAPI headers and build every reference app
make check        # run offline C unit tests (blockbench + libdp copy loopback)
make clean        # remove all build artifacts and exported UAPI headers
```

Optional build flags:
- `SAN=1`: build `libdp`, `okvs`, and `obench` with AddressSanitizer + UBSan.
- `OPAQUE_RECV_STREAM=1`: opt into `IORING_OPAQUE_DISCARD_MULTISHOT` support in `libdp`.

## Directory Layout & Built Binaries

| Directory | Built Binaries | Role |
| --- | --- | --- |
| [`blockbench/`](blockbench/README.md) | `blockbench/blockbench`, `blockbench/blockbench-opaque` | **Primary Network ↔ Block reference.** Implements Block→Net (`opaque_serve.c`, `opaque_read.c`) and Net→Block (`opaque_wserve.c`, `opaque_write.c`) using `IORING_REGISTER_OPAQUE_BLOCK`, `IORING_OP_OPAQUE_BLOCK_READ`, `IORING_OP_OPAQUE_BLOCK_WRITE`, `IORING_OP_OPAQUE_COLLECT`, `IORING_OPAQUE_RECV_OBJECT`, `IORING_OPAQUE_COMPACT`, and `IORING_OP_OPAQUE_OBJ_SEND`, alongside conventional `READ_FIXED`/`WRITE_FIXED`/`SEND_ZC`/`sendfile` baselines. |
| [`libdp/`](libdp/dp.h) | `libdp.a`, `libdp/tests/dp_echo`, `libdp/tests/opaque_smoke`, `libdp/tests/maio_smoke` | Shared event-driven C data-plane library abstracting `copy` and `opaque` (named & MAIO-bound) TCP backends (`dp.c`, `dp_copy.c`, `dp_opaque.c`, `maio.h`, `ring.c`), plus minimal loopback smoke tests. |
| [`okvs/`](okvs/okvs.c) | `okvs/okvs` | Multi-worker Memcached-text key-value store built on `libdp` demonstrating zero-copy value retention, framed reusable sends (`struct io_uring_opaque_frame`), reference counting across concurrent GETs/replacements, and store memory/eviction accounting (`--backend copy\|opaque\|mapped`). Includes loopback protocol suite [`okvs/tests/mc_test.py`](okvs/tests/mc_test.py). |
| [`obench/`](obench/README.md) | `obench/obench` | Netperf-shaped TCP benchmark over `libdp` covering streaming (`stream`/`maerts`), request-response (`rr`), forwarding (`fwd`, including buffered compacted relay), retention (`hold`), and 1-to-N `fanout`. |
| [`fwdbase/`](fwdbase/README.md) | `fwdbase/fb_opaque`, `fwdbase/fb_uring`, `fwdbase/fb_udp`, `fwdbase/fb`, `fwdbase/fb_sockmap`, `fwdbase/zcrx_probe` | Standalone TCP/UDP forwarding tools (named opaque TCP/UDP, raw `io_uring` `SEND_ZC`/`RECV_ZC`/MAIO, conventional baselines) and a `zcrx_probe` NIC capability checker. |
| [`docs/`](docs/INDEX.md) | *(markdown)* | Consolidated technical design specifications and handoff guides. See [`docs/INDEX.md`](docs/INDEX.md) for the reading guide and notes on where this kernel tree's UAPI is authoritative. |

## Notes on UAPI Alignment with This Kernel Tree

When curating these applications from earlier development snapshots, the following UAPI adjustments were applied so every binary matches this tree's [`include/uapi/linux/io_uring/opaque.h`](../include/uapi/linux/io_uring/opaque.h) and [`include/uapi/linux/io_uring/zcrx.h`](../include/uapi/linux/io_uring/zcrx.h):

1. **`struct io_uring_opaque_config` (112 bytes):** `blockbench/opaque_read.c`, `blockbench/tests/opaque_read_test.c`, and `libdp/dp_opaque.c` were updated to expect the 112-byte config layout (with `dense_order`/`dense_bytes`) and pass `0` for `max_objects`, `max_streams`, `max_extents`, and `max_requests` on registration (required by `io_uring/opaque_register.c`).
2. **`struct io_uring_zcrx_dgram` (1328 bytes) & `io_uring_opaque_datagram`:** `fwdbase/fb_udp.h` and `fwdbase/fb_udp.c` were updated for `IORING_ZCRX_DGRAM_MAX_RANGES == 64`, the `reserved0`/`gso_size`/`__reserved1` union, and `IORING_ZCRX_DGRAM_GSO`.
3. **Warning-clean build on modern GCC (`-Werror`):** `libdp/tests/maio_smoke.c` checks the return value of `write()` in its signal handler under `_FORTIFY_SOURCE`.
