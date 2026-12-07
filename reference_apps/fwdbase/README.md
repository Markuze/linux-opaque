# fwdbase: Standalone Network Forwarding & ZCRX Reference Tools

Curated C reference binaries for TCP and UDP forwarding, zero-copy receive
probing, and raw `io_uring` opaque/MAIO data paths. All paper-evaluation
campaign and plotting scripts have been omitted.

## Binaries Built by `make`

| Binary | Source(s) | Purpose |
| --- | --- | --- |
| `fb_opaque` | `fb_opaque.c` | TCP forwarder built on `libdp` supporting named opaque objects (`--backend opaque`) and MAIO-bound mapped stores (`--maio IF [--area N]`), optional compaction (`--compact`). |
| `fb_uring` | `fb_uring.c` | Direct `io_uring` data-path Swiss-army tool: TCP senders/sinks/relays across plain `SEND`/`SEND_ZC`/`RECV_ZC` (`usend`, `uzc`, `uzcf`, `usink`, `zcsink`, `zcrelay`) and opaque named/mapped modes (`osend`, `mosend`, `osink`, `otake`, `motake`). |
| `fb_udp` | `fb_udp.c`, `fb_udp_copy.c`, `fb_udp_named.c`, `fb_udp_relay.c` | IPv4 UDP datagram relay supporting `--backend copy` and `--backend named` (`IORING_OPAQUE_RECV_DATAGRAM` + `IORING_OPAQUE_SEND_DATAGRAM`). |
| `fb` | `fb.c` | Conventional socket/splice/sendfile TCP forwarding baseline. |
| `fb_sockmap` | `fb_sockmap.c` | Minimal sockmap TCP forwarding helper. |
| `zcrx_probe` | `zcrx_probe.c` | Standalone diagnostic probe (`sudo ./zcrx_probe IFNAME [RXQ]`) that checks whether the kernel and NIC driver support `IORING_REGISTER_ZCRX_IFQ`. |

## Building

From `reference_apps/` (exports UAPI headers from the kernel tree and builds `libdp.a` automatically):

```sh
make -C reference_apps fwdbase
```

Or from this directory (after UAPI headers and `libdp.a` are built):

```sh
make
```
