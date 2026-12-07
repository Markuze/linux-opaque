/* SPDX-License-Identifier: MIT */
/*
 * fb_uring: io_uring endpoints for the send-side showdown and the OPAQUE
 * endpoint baseline (README.md). Senders keep --depth requests in flight,
 * all sending the same buffer; every mode waits in
 * io_uring_enter(min_complete=1) on libdp's DEFER_TASKRUN ring setup, so
 * the thread sleeps until a completion is posted and never spins. Legacy
 * --ordered link waits for the sends left in its chain; explicit TX policies
 * select rounds/rolling and actual one/batch waits as described below.
 *
 *   fb_uring usend|uzc|uzcf|osend --connect IP:PORT [--bind IP] [--dev IF]
 *            [--buf N] [--depth D] [--ordered link|one] [--no-fixed-file]
 *            [--more | --vec N [--vec-layout same|adjacent|distinct] [--no-prepare]]
 *            [--submit-policy rounds|rolling] [--wait-policy one|batch]
 *            [--no-rx-copy] [--eor-bytes B] [--sq-entries N] [--cq-entries N] --secs S [--rate B/s]
 *   fb_uring mosend --connect IP:PORT (--dev IF | --maio IF) [--area N] [--mem N] [osend options]
 *   fb_uring osink --listen IP:PORT [--dev IF] [--chunk N] [--depth D] [--no-fixed-file]
 *            [--sq-entries N] [--cq-entries N]
 *   fb_uring otake --listen IP:PORT [--dev IF] [--chunk N] [--depth D] [--mem N] [--verify] [--no-fixed-file]
 *   fb_uring usink --listen IP:PORT [--dev IF] [--chunk N] [--verify] [--no-fixed-file]
 *            [--rx-api single|multishot] [--unit-policy cap|exact] [--depth D]
 *            [--sq-entries N] [--cq-entries N]
 *   fb_uring motake --listen IP:PORT --dev IF [--area BYTES] [--rq-entries N] [--chunk N] [--depth D] [--mem N] [--verify]
 *            [--no-fixed-file]
 *   fb_uring zcsink --listen IP:PORT --dev IF [--area BYTES] [--rq-entries N] [--verify] [--chunk N] [--cq-entries N]
 *   fb_uring zcrelay --listen IP:PORT --dev IF --connect IP:PORT [--bind IP] [--bind-dev IF] [--area BYTES]
 *            [--rq-entries N] [--chunk N] [--window N] [--depth 1] [--eor-bytes B]
 *
 * usend: IORING_OP_SEND, copies the buffer into the kernel on every send.
 * usink: multishot IORING_OP_RECV copying into provided buffers. --chunk is
 *        each buffer's capacity; bytes are actual completions and ops count
 *        positive CQEs, including short ones. No zero-copy counter applies.
 *        The optional single-shot R2 control uses ordered single receives;
 *        cap counts positive results, exact counts only whole chunks and
 *        separately reports the incomplete EOF tail. No provided ring is used.
 * uzc:   IORING_OP_SEND_ZC, pins the same user pages on every send and posts
 *        a notification CQE once the kernel has released them.
 * uzcf:  as uzc with the buffer registered once (IORING_RECVSEND_FIXED_BUF).
 *        uzc and uzcf ask for IORING_SEND_ZC_REPORT_USAGE and count the
 *        notifications whose data the kernel copied instead (zc_copied).
 *        --no-rx-copy (uzcf only) adds IORING_SEND_ZC_NO_RX_COPY to every send: the receive
 *        path, a packet socket such as dhclient's for one, may hold the skbs instead of copying
 *        their data, as it holds the pages OPAQUE's managed fragments reference. The fairness
 *        counterpart of osend under a tap: the registered buffer is never rewritten, so the
 *        promise the flag asks for is kept, and the notification waits for the tap, however
 *        long. What a tap copies is counted by the kprobe on skb_copy_ubufs (kc2_real_copies),
 *        not by zc_copied: the usage report flags notifications that were linked to another's
 *        skb as copied whatever happened (FINDINGS-LEDGER.md, entry 19).
 * mosend: osend's sends of a bound object's mapped area; seeded by a local
 *        TCP capture and extent-checked before connecting to the timed sink.
 * osend: OPAQUE: CREATE copies the buffer into a kernel object once; every
 *        send is then OBJ_SEND of that object, with no copy, pin or
 *        notification.
 * osink: OPAQUE: DISCARD of consecutive future ranges; received bytes are
 *        dropped in the kernel without a copy to userspace. A range cut
 *        short by EOF completes with ENODATA and is not counted.
 * otake: OPAQUE capture without a MAIO binding, the receive reference of the MAIO comparison: per chunk
 *        AVAILABLE (how many bytes have arrived, at most --chunk, 1 MiB by default), TAKE of exactly that
 *        range, and the value is freed again (FREE) at once: the bytes are held by the kernel as a
 *        capturing application would hold them, and dropped. --depth chunks are in flight (TAKEs staged
 *        together with the next AVAILABLE), --mem bytes the store's budget (64 MiB). --verify reads every
 *        value back (dp_read, 64 KiB at a time) and checks it against the stream offset: a correctness
 *        run, not a CPU measurement. See "otake and motake" below.
 * motake: otake with the store bound to a MAIO instance registered on --dev (otake --maio IF is the same): every byte
 *        the store captures is in the area, which the sink maps. --verify then reads each value in place
 *        through dp_value_extents(), without a copy. Needs CAP_NET_ADMIN.
 * zcsink: IORING_OP_RECV_ZC in MAIO mode (kernel of the MAIO series, Documentation/networking/
 *        iou-zcrx.rst): zero-copy receive on a NIC with no header/data split and no flow steering,
 *        here virtio-net. A sink that registers a MAIO instance on --dev, reads each CQE's bytes
 *        out of the kernel-allocated receive area (--verify checks them) and returns the slot
 *        through the refill ring. Needs CAP_NET_ADMIN (run.sh: systemd-run -p AmbientCapabilities=CAP_NET_ADMIN);
 *        see "zcsink" below.
 * zcrelay: the io_uring baseline of the OPAQUE relay in the area of a MAIO instance (fb_opaque --maio): RECV_ZC in,
 *        SEND_ZC out, the application tracks every slot's lifetime itself. See "zcrelay" below.
 * urelay: the io_uring copy forwarder, the event-model control for
 *        fb_opaque: per direction, RECV into one of two buffers and SEND it
 *        on (MSG_WAITALL), one RECV and one SEND outstanding, in order.
 *
 *   fb_uring urelay --listen IP:PORT [--dev IF] --connect IP:PORT [--bind IP]
 *            [--bind-dev IF] [--buf N]
 *
 * Registered files. The raw senders (usend, uzc, uzcf) register their socket with the ring once (IORING_REGISTER_FILES, slot 0)
 * and name it in every SQE by slot with IOSQE_FIXED_FILE, and libdp registers the connection's socket of osend, osink, otake and
 * motake the same way (dp_cfg.no_fixed_file clear, the default). The kernel then looks the file up and lets it go without the
 * fget and fput that a descriptor costs on every send, for every sender alike: REQUEST-ANNOTATION.md puts each at about 21 ns
 * per send, and SEND-GAP-DESIGN.md (section 5, U5) takes that as the saving, an estimate until a run measures it.
 * --no-fixed-file (those modes and no others: zcsink, zcrelay and urelay register nothing) names the descriptor instead, as
 * every run did before this option, so one build measures both. The done lines of the senders and of osink, otake and motake
 * end with fixed=1 or fixed=0 (what dp_conn_fixed() answered for the connection; analyze.py's fixed and sink_fixed columns).
 * A run that is to register and cannot (IORING_REGISTER_FILES fails, or libdp fell back to the descriptor) ends with status 1
 * and says so instead of running unregistered: registration is a variable the comparison depends on, and --no-fixed-file is the
 * way to ask for the other side.
 *
 * --ordered MODE (usend, uzc, uzcf only). By default --depth sends are in flight
 * on the one socket, and io_uring retries a partial MSG_WAITALL send on its own,
 * so concurrent sends interleave under backpressure: the receiver gets fragments
 * of buffers, not the stream (FINDINGS-LEDGER.md, entry 20). The ordered modes
 * send a stream a real application could send:
 *   link: chains of --depth sends joined with IOSQE_IO_LINK. A linked send starts
 *         after the one before it has completed, and a short MSG_WAITALL send is
 *         not complete until it is whole, so the bytes stay in order. Chains do
 *         not order against each other (the next chain may start while the last
 *         send of the previous one is still being retried): one chain is
 *         outstanding at a time, and the next is staged after every CQE of the
 *         last. The thread waits for the whole chain in one io_uring_enter
 *         (min_complete = the sends left in it). Counts "chains". A chain breaks
 *         at a send that fails or comes up short and the rest completes
 *         -ECANCELED; with MSG_WAITALL on TCP that means the connection failed,
 *         and it is fatal.
 *   one:  one send in flight (--depth is forced to 1).
 *
 * Explicit --submit-policy rounds stages at most D sends per round and does
 * not start another until every data completion of that round has arrived.
 * Raw D>1 uses the ordered linked chain; named/mapped can also select rolling
 * as a separately labelled optimized control. Raw rolling is refused because
 * unlinked sends can interleave. --wait-policy one issues GETEVENTS with
 * min_complete=1 and drains available completions; batch asks for the current
 * number of data completions outstanding. Legacy scheduling is unchanged when
 * the options are absent. Done records report observed wait minima and reap
 * distributions; a configured policy without an actual enter is unobserved.
 *
 * --more (osend, and usend, uzc, uzcf with --ordered link; --depth above 1). Sends in
 * batches and tells TCP where a batch ends: every send of a batch but the last carries
 * MSG_MORE, so a partly filled segment is held for the next send and TCP pushes once per
 * batch, not once per send. Nothing else changes: the bytes and their order are the same.
 *   link: a chain is a batch; every send in it but the last has MSG_MORE as well as
 *         MSG_WAITALL.
 *   osend: the sends one refill pass stages are a batch (dp_frame.more); the one that
 *         fills the --depth window ends it. Without --more every send pushes.
 * --more is an error for the other modes, for unordered senders (their sends interleave,
 * none follows another), for --ordered one (no next send) and for --depth 1.
 *
 * --vec N (usend, uzc, uzcf with --ordered link or one; osend; N from 2 to 64). Each send is one
 * SQE with IORING_SEND_VECTORIZED: sqe->addr is an array of N iovecs, sqe->len is N, and
 * all N point at the one buffer. One SQE hands the socket N * --buf bytes in a single
 * sendmsg, under one socket lock and with one push: the reference for what sending a
 * batch in one call buys. MSG_WAITALL, IORING_SEND_ZC_REPORT_USAGE and the ordering are
 * as for single sends. uzcf keeps IORING_RECVSEND_FIXED_BUF, the iovecs inside the
 * registered buffer: SEND_ZC takes FIXED_BUF with VECTORIZED, plain SEND answers -EINVAL
 * to the pair at prep (probed on 7.3.0-rc6-opaque-eval-sendfix+), so usend is never
 * registered. A completion counts N * --buf bytes and ops counts SQEs, so bytes per op is
 * N * --buf; with --ordered one the one SQE in flight is N * --buf, what an osend of
 * --depth N keeps in flight. N * --buf must stay below 2 GiB, the kernel's cap per send.
 *   osend: each send is one OBJ_SEND with IORING_OPAQUE_SEND_VECTOR of N ranges and one
 *         sock_sendmsg; bytes count N * --buf, ops the sends. It needs no --ordered
 *         (the kernel's per-socket queue orders it) and takes any --depth: --depth 1 is the
 *         like-for-like with uzcf --ordered one --vec N (one N * --buf call in flight, both
 *         senders sleep per call), --depth D keeps D vectors in flight, as uzcf --ordered
 *         link --vec N --depth D does. The ranges never change, so the vector is staged once,
 *         as uzcf builds its iovecs once: dp_vsend_prepare() before the loop, dp_vsend_submit()
 *         per send. --no-prepare stages it again for every send, with dp_sendv (the harness
 *         before the prepared API), for measuring the two from one build. The done line says
 *         which: prepared=1 or prepared=0.
 * --vec-layout same|adjacent|distinct (with --vec, default same) says what the N ranges or
 * iovecs cover.
 *   same:     all N are the one --buf-byte buffer (osend: the one object made from it), as N
 *             sends of it: nothing for either side to merge.
 *   adjacent: one buffer (osend: one object, uzcf: one registered buffer) of N * --buf bytes
 *             and N consecutive --buf-byte ranges or iovecs of it: OPAQUE's splice merges
 *             ranges that continue in one page into one fragment, SEND_ZC's managed
 *             fragments never merge (what a real stream has, not a like-for-like). The buffer
 *             is N * --buf bytes, so that may not exceed 64 MiB, the cap on --buf.
 *   distinct: N --buf-byte pieces that share no page, the other end from same (where all N hit
 *             one page): nothing for either side to merge, every piece on pages of its own.
 *             Every piece holds the pattern buffer's bytes, so with --buf a multiple of 256 the
 *             N pieces continue the pattern and the stream still verifies.
 *             osend: N separate objects, each made by its own dp_create from the one --buf-byte
 *             pattern buffer, and one range [0, --buf) of each.
 *             usend, uzc, uzcf: N slices of one buffer, slice i at offset i * stride, stride being
 *             --buf rounded up to a page (4096 up to --buf 4096), so no two slices share a page;
 *             uzcf registers the whole buffer and the iovecs point inside it. The buffer is
 *             N * stride bytes, so that may not exceed 64 MiB; osend has no such cap, each of
 *             its objects is --buf bytes.
 * --vec is an error for unordered raw senders and for the other modes, and together with
 * --more: a vectored send already batches inside one call.
 *
 * --eor-bytes B (uzc, uzcf, zcrelay; 0, the default, is off). Bounds the chains SEND_ZC stacks its notifications
 * in. io_link_skb links the notification of a send that appends to the unsent tail skb into the chain of the
 * notification that skb already carries, and a chain posts only when its last member is released. Under
 * pacing (--rate) the write queue never drains, so at --buf 1024 the notifications of a whole run form one
 * chain: most runs deliver none in the window, and a run whose queue does drain gets over a hundred thousand
 * at once and overflows the CQ (FINDINGS-LEDGER.md, entry 33). With B, a send carries MSG_EOR once at least B
 * bytes have been sent since the last one that did: TCP never appends to an skb that ends in EOR, so the
 * next send starts a fresh skb and a new chain, and a chain holds about B / (bytes per send) notifications
 * (B = 1 MiB, --buf 1024 --vec 8: 128) for about 1% more skbs. The bytes are counted per staged send (--buf,
 * or --vec of them) from the start of the run.
 *   link: only a chain's last send, the one without IOSQE_IO_LINK, can carry it, so a chain is never split:
 *         the first chain that ends with at least B bytes staged since the last EOR does.
 *   one, unordered: the send that brings the bytes since the last EOR to B or more.
 *   zcrelay: the same rule as one, counted separately for each direction, including in request/response runs.
 * A send that would carry both MSG_MORE and MSG_EOR carries EOR only (with --more none does: MSG_MORE is on
 * the sends of a chain but the last). Counts "eors", the sends that carried it; for uzc/uzcf analyze.py puts it per GB
 * (src_eors), and flags a run whose notifications fall outside 0.95..1.05 per send (notif_lag). An error for the
 * other modes: usend copies, osend has no notification.
 *
 * The CQ overflows (uzc, uzcf). A chain of notifications posts all its CQEs when its last member is released, and the CQEs that
 * find the CQ ring full are allocated one by one on the kernel's overflow list: IORING_SQ_CQ_OVERFLOW is set in the SQ ring's flags
 * while the list is not empty, and the io_uring_enter()s that follow move its CQEs back into the ring as there is room. That path
 * costs CPU of its own, and a chain of more notifications than the ring holds takes it even when every notification arrives (at
 * --buf 1024 without --vec a chain is up to --eor-bytes / 1024 of them: FINDINGS-LEDGER.md, entries 33 and 34). After every
 * reap the sender reads the flag and the CQ ring's overflow counter, and counts (in the tick and the done line of every uzc and uzcf):
 *   cqovf_seen:      the passes of its loop that found the flag set;
 *   cqovf_runs:      the times the flag went from clear to set, the overflow episodes the sender saw;
 *   cq_dropped:      the kernel's count of CQEs it dropped for lack of memory for an overflow entry (cumulative, stays 0);
 *   notif_burst_max: the most notification CQEs one reap took, a level (the maximum so far in a tick line, the run's in the done
 *                    line). DEFER_TASKRUN posts completions only inside io_uring_enter(), so a reap never takes more than the ring holds.
 * analyze.py puts the first three per GB (src_cqovf_seen, src_cqovf_runs, src_cq_dropped), the last as it is, and flags a run that
 * saw the flag set or a dropped CQE in the window (notif_lag).
 *
 * --sq-entries N and --cq-entries N apply to all five TX senders and to the
 * osink/usink controls. Nonzero
 * sizes are powers of two, SQ 256..32768 and CQ 256..65536, with CQ >= SQ.
 * An unset SQ uses the legacy default: raw TX 256, usink 64, named libdp
 * 4096. An unset CQ uses 4*SQ for raw and 16384 for named. Multishot usink
 * rejects explicit zero. Done reports actual sizes;
 * a larger CQ can reduce notification overflow, but is a common pair knob.
 * zcsink accepts only --cq-entries: power of two 8..65536, or 0 for its
 * legacy 4096-entry request. The done line reports actual ring sizes. Its
 * zcrx line counts data CQEs, published refill entries and peak held CQE
 * references; these observations do not by themselves prove no CQE was lost.
 *
 * zcsink (MAIO mode). The kernel of the MAIO series (work/maio-mode-series-20261031) lets a process with
 * CAP_NET_ADMIN use RECV_ZC where the NIC cannot split headers or steer flows.
 *   1. Registers the instance before it listens: ZCRX_REG_MAIO on --dev with if_rxq 0, so every receive
 *      queue restarts on pages of one kernel-allocated area (IORING_ZCRX_AREA_KERNEL, --area bytes, 64 MiB
 *      by default, counted against the memlock limit). Maps the area read-write and the refill ring region
 *      (--rq-entries entries, 4096 by default, rounded up to a power of two; behind them the kernel keeps
 *      struct zcrx_stats). A kernel without MAIO mode answers EINVAL: the sink says so and exits with
 *      status 1, and run.sh shows the message with SERVER_NOT_READY. Other errnos get a line on what they mean.
 *   2. Accepts one connection, sends READY, posts one multishot RECV_ZC request (--chunk N: one of N bytes
 *      at a time). The tick lines count CQEs as operations.
 *   3. Each data CQE names res bytes at area + (off & ((1ULL << IORING_ZCRX_AREA_SHIFT) - 1)): the payload
 *      page itself (by reference) or a copy the kernel made into a free slot. The sink cannot tell which
 *      and need not. --verify checks the bytes (verify_bad and verify_first, as fb sink --verify). The slot
 *      goes back with one refill entry per CQE, the tail published once per reap. The kernel takes
 *      entries as a page pool refills, so a full ring is flushed (ZCRX_CTRL_FLUSH_RQ) instead of waited for.
 *   4. A request that finds the area empty ends with -ENOMEM after the bytes it got: the sink returns its
 *      slots, flushes the ring and posts a new request (rearms; a 1 ms pause if the last one got no
 *      bytes, so a full area never spins it). -ENOSPC (CQ full) is handled alike. EOF ends the run, SIGTERM
 *      cancels the request and ends it the same way, any other error ends it with a message and status 1.
 *   5. Before the done line, one line from the kernel's counters and the sink's:
 *        zcrx dev= area= slots= rq_entries= cqes= bytes= ref_bytes= copy_bytes= copy_count=
 *             fallback_pages= exhaust_count= limbo_enter= limbo_leave= rearms= flushes=
 *      bytes and cqes are what the sink got, ref_bytes is bytes minus copy_bytes (what went by
 *      reference), copy_bytes to limbo_leave are struct zcrx_stats, rearms and flushes are the sink's.
 */
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "dp.h"
#include "dp_tx_wait_internal.h"
#include "ring.h"
#include "maio.h"
#include "fb_common.h"
#include "fb_obj_frag.h"
#include "fb_zcrx.h"
#include "fb_maio_multi.h"

static struct fm_options fm_opts = { .workers = 1 };
static int fm_import_fd;

enum { T_CONN = 1, T_CREATE, T_SEND, T_SKIP, T_ZCRECV, T_ZCANCEL, T_AVAIL, T_TAKE, T_READ, T_EXT, T_URECV, T_UCANCEL, T_OT_TAIL, T_OS_STAT };
enum { X_ENTERS, X_SQES, X_CQES, X_NOTIFS, X_COPIED, X_CHAINS, X_VBAD, X_VFIRST };
enum { X_CQOVF_SEEN = X_VFIRST + 1, X_CQOVF_RUNS, X_CQ_DROPPED, X_BURST_MAX };	/* uzc, uzcf: CQ overflow; zcrelay also uses SEEN */
/* the slots a mode that has no use for notifs, zc_copied and chains names otherwise (fb_xnames, set per mode) */
enum { X_TAKES = X_NOTIFS, X_MAPPED = X_COPIED, X_PRESSURE = X_CHAINS };	/* otake, motake */
enum { X_OT_SIZE = 8, X_OT_TAIL, X_OT_TAIL_ERRORS, X_OT_EOF_RANGES };
enum { X_SENDS = X_CHAINS };							/* zcrelay: notifs and zc_copied as in uzc, and sends */
enum { X_EORS = X_VBAD };							/* uzc, uzcf, zcrelay --eor-bytes: sends with MSG_EOR */
enum { ORD_NONE, ORD_LINK, ORD_ONE };
enum { LAY_SAME, LAY_ADJACENT, LAY_DISTINCT };
enum { US_RX_MULTISHOT, US_RX_SINGLE };
enum { US_UNIT_CAP, US_UNIT_EXACT };
enum { TX_SUB_LEGACY, TX_SUB_ROUNDS, TX_SUB_ROLLING };
enum { TX_WAIT_LEGACY, TX_WAIT_ONE, TX_WAIT_BATCH };

static struct {
	const char *mode, *listen, *connect, *bind, *dev, *bind_dev;
	size_t buf, chunk, obj;
	unsigned int depth;
	double secs;
	uint64_t rate;
	int ordered;		/* ORD_*: usend, uzc, uzcf */
	int tx_submit_policy, tx_wait_policy;
	bool more;		/* MSG_MORE on all but the last send of a batch */
	bool norx;		/* uzcf: --no-rx-copy, IORING_SEND_ZC_NO_RX_COPY on every send */
	uint64_t eor;		/* uzc, uzcf, zcrelay: --eor-bytes, MSG_EOR once this many bytes were sent since the last one (0: never) */
	unsigned int sq_entries, cq_entries; /* explicit ring requests; 0 retains each mechanism's legacy default */
	bool sq_given, cq_given;
	unsigned int vec;	/* iovecs per SQE (usend, uzc, uzcf), ranges per dp_sendv (osend), 0: one buffer per send */
	int layout;		/* LAY_*, --vec-layout: what the vec ranges or iovecs cover (LAY_SAME without --vec) */
	bool layout_given;	/* --vec-layout was on the command line */
	bool no_prepare;	/* osend --vec: --no-prepare, dp_sendv for every send instead of one prepared vector */
	bool no_fixed;		/* --no-fixed-file: the sockets are named by descriptor, not registered with the ring */
	uint64_t area;		/* zcsink, zcrelay, motake: --area, bytes of the receive area */
	unsigned int rq_entries; /* zcsink, zcrelay, motake: --rq-entries, refill ring entries */
	bool verify;		/* zcsink, otake, motake: --verify */
	int us_rx_api, us_unit_policy;
	bool us_rx_given, us_unit_given;
	bool chunk_given;	/* --chunk was on the command line (zcsink, zcrelay: bound each request) */
	bool area_given, rq_given, depth_given, mem_given;
	const char *maio;	/* otake: --maio IF, register a MAIO instance on IF and bind the store to it (motake: --dev) */
	uint64_t mem;		/* otake, motake: --mem, the store's budget */
	uint32_t object_ms; /* batch32 admission duration, in ms */
	enum { OBJECT_UNSPECIFIED, OBJECT_RECEIVER, OBJECT_BATCH32 } object_policy;
	bool object_size_given, object_policy_given, object_ms_given, secs_given;
	unsigned int compare_ms; /* explicit receive-only comparison, campaign=30000 */
	uint64_t window;	/* zcrelay: --window, bytes received and not yet queued to TCP, per direction */
	bool window_given;
} o = { .buf = 65536, .chunk = 262144, .depth = 8, .area = 64u << 20, .rq_entries = 4096, .mem = 64u << 20,
	.window = 4u << 20 };

static struct fb_counters ct;
static volatile sig_atomic_t stop;
static volatile sig_atomic_t signal_count;
static volatile sig_atomic_t accepting;	/* zcsink: blocked in fb_accept_one() */

struct tx_wait_stats {
	uint64_t waits[4], reaps[5]; /* waits: 1, 2-4, 5-8, 9+; reaps: 0, 1, 2-4, 5-8, 9+ */
	unsigned int low, high;
	uint64_t calls, entered, skipped;
	bool overflow, trace_overflow, round_staging_blocked;
	unsigned int nbin, nrun;
	struct { unsigned int minimum; uint64_t entered, skipped; } bin[64];
	struct { unsigned int minimum; bool entered; uint64_t count; } run[256];
};

/* Per application-visible reap, separately histogram the total batch and
 * each event kind. Named counts libdp events (including setup/cleanup), raw
 * counts kernel CQEs. libdp's internal dp_close drain uses its own 16-event
 * buffer and is not an application-visible 64-event reap. */
enum { TX_REAP_BINS = 7 };
enum { TX_REAP_BATCH, TX_REAP_DATA, TX_REAP_NOTIF, TX_REAP_OTHER, TX_REAP_KINDS };
struct tx_reap_stats {
	uint64_t calls, events, data, notifications, other;
	uint64_t hist[TX_REAP_KINDS][TX_REAP_BINS];
	bool named_cap_ever, overflow;
};

static void tx_reap_add(uint64_t *p, uint64_t n, struct tx_reap_stats *s)
{
	if (UINT64_MAX - *p < n) s->overflow = true;
	else *p += n;
}

static unsigned int tx_reap_bin(uint64_t n)
{
	return !n ? 0 : n == 1 ? 1 : n <= 4 ? 2 : n <= 8 ? 3 : n < 64 ? 4 : n == 64 ? 5 : 6;
}

static void tx_reap_observe(struct tx_reap_stats *s, uint64_t data, uint64_t notif, uint64_t other, bool named)
{
	uint64_t total;

	if (UINT64_MAX - data < notif || UINT64_MAX - data - notif < other) {
		s->overflow = true;
		return;
	}
	total = data + notif + other;
	if (named && total >= 64) s->named_cap_ever = true;
	tx_reap_add(&s->calls, 1, s);
	tx_reap_add(&s->events, total, s);
	tx_reap_add(&s->data, data, s);
	tx_reap_add(&s->notifications, notif, s);
	tx_reap_add(&s->other, other, s);
	tx_reap_add(&s->hist[TX_REAP_BATCH][tx_reap_bin(total)], 1, s);
	tx_reap_add(&s->hist[TX_REAP_DATA][tx_reap_bin(data)], 1, s);
	tx_reap_add(&s->hist[TX_REAP_NOTIF][tx_reap_bin(notif)], 1, s);
	tx_reap_add(&s->hist[TX_REAP_OTHER][tx_reap_bin(other)], 1, s);
}

static void tx_reap_report(const struct tx_reap_stats *s, bool named)
{
	static const char *names[] = { "batch_hist", "data_hist", "notification_hist", "other_hist" };

	printf("tx_reap_summary version=1 mode=%s scope=application-reaps basis=%s policy=%s cap_ever=",
	       o.mode, named ? "libdp-events" : "kernel-cqes", named ? "cap-64" : "drain-to-empty");
	if (named) printf("%d", s->named_cap_ever);
	else printf("na:raw-drain");
	printf(" overflow=%d calls=%llu events=%llu data=%llu notifications=%llu other=%llu",
	       s->overflow, (unsigned long long)s->calls, (unsigned long long)s->events,
	       (unsigned long long)s->data, (unsigned long long)s->notifications, (unsigned long long)s->other);
	for (unsigned int k = 0; k < TX_REAP_KINDS; k++) {
		printf(" %s=", names[k]);
		for (unsigned int i = 0; i < TX_REAP_BINS; i++)
			printf("%s%llu", i ? "," : "", (unsigned long long)s->hist[k][i]);
	}
	putchar('\n');
	fflush(stdout);
}

static void tx_observe_wait(struct tx_wait_stats *s, unsigned int n, bool entered)
{
	unsigned int i;

	s->calls++;
	if (entered) {
		s->entered++;
		s->waits[n == 1 ? 0 : n <= 4 ? 1 : n <= 8 ? 2 : 3]++;
		if (!s->low || n < s->low) s->low = n;
		if (n > s->high) s->high = n;
	} else s->skipped++;
	if (!s->trace_overflow) {
		if (s->nrun && s->run[s->nrun - 1].minimum == n && s->run[s->nrun - 1].entered == entered)
			s->run[s->nrun - 1].count++;
		else if (s->nrun == sizeof(s->run) / sizeof(s->run[0]))
			s->trace_overflow = true;
		else {
			s->run[s->nrun].minimum = n;
			s->run[s->nrun].entered = entered;
			s->run[s->nrun++].count = 1;
		}
	}
	for (i = 0; i < s->nbin && s->bin[i].minimum != n; i++)
		;
	if (i == s->nbin) {
		if (i == sizeof(s->bin) / sizeof(s->bin[0])) { s->overflow = true; return; }
		s->bin[i].minimum = n;
		s->nbin++;
	}
	if (entered) s->bin[i].entered++;
	else s->bin[i].skipped++;
}

static void tx_observe_reap(struct tx_wait_stats *s, unsigned int n)
{
	s->reaps[!n ? 0 : n == 1 ? 1 : n <= 4 ? 2 : n <= 8 ? 3 : 4]++;
}

static void tx_policy_extra(char *extra, size_t size, const struct tx_wait_stats *s)
{
	char minimum[32];
	size_t used = strlen(extra);
	const char *submit = o.tx_submit_policy == TX_SUB_ROUNDS ? "rounds" :
		o.tx_submit_policy == TX_SUB_ROLLING ? "rolling" : "legacy";
	const char *wait = o.tx_wait_policy == TX_WAIT_ONE ? "one" :
		o.tx_wait_policy == TX_WAIT_BATCH ? "batch" : "legacy";

	if (o.tx_submit_policy == TX_SUB_LEGACY && o.tx_wait_policy == TX_WAIT_LEGACY)
		return;
	if (used >= size)
		return;
	if (!s->low) snprintf(minimum, sizeof(minimum), "unobserved");
	else if (s->low == s->high) snprintf(minimum, sizeof(minimum), "%u", s->low);
	else snprintf(minimum, sizeof(minimum), "variable");
	snprintf(extra + used, size - used,
		 " submit_policy=%s wait_policy=%s wait_min_complete=%s wait_min_low=%u wait_min_high=%u"
		 " wait_execution_policy=%s wait_calls=%llu wait_entered=%llu wait_skipped=%llu wait_hist_overflow=%d wait_trace_overflow=%d round_staging_blocked=%d"
		 " wait_req_1=%llu wait_req_2_4=%llu wait_req_5_8=%llu wait_req_9plus=%llu"
		 " data_reap_0=%llu data_reap_1=%llu data_reap_2_4=%llu data_reap_5_8=%llu data_reap_9plus=%llu",
		 submit, wait, minimum, s->low, s->high,
		 s->calls && s->entered == s->calls && !s->skipped && !s->overflow && !s->trace_overflow ? "enter-getevents-drain" : "unqualified",
		 (unsigned long long)s->calls, (unsigned long long)s->entered, (unsigned long long)s->skipped, s->overflow, s->trace_overflow,
		 s->round_staging_blocked,
		 (unsigned long long)s->waits[0], (unsigned long long)s->waits[1],
		 (unsigned long long)s->waits[2], (unsigned long long)s->waits[3],
		 (unsigned long long)s->reaps[0], (unsigned long long)s->reaps[1],
		 (unsigned long long)s->reaps[2], (unsigned long long)s->reaps[3], (unsigned long long)s->reaps[4]);
}

/* Exact requested minima and chronological run-length encoding of every wait
 * call; no printing in the measurement loop. Overflow cannot qualify a pair. */
static void tx_wait_report(const struct tx_wait_stats *s)
{
	if (o.tx_wait_policy == TX_WAIT_LEGACY)
		return;
	printf("tx_wait_summary version=2 mode=%s calls=%llu entered=%llu skipped=%llu overflow=%d trace_overflow=%d round_staging_blocked=%d\n",
	       o.mode, (unsigned long long)s->calls, (unsigned long long)s->entered,
	       (unsigned long long)s->skipped, s->overflow, s->trace_overflow, s->round_staging_blocked);
	for (unsigned int i = 0; i < s->nbin; i++)
		printf("tx_wait_min minimum=%u entered=%llu skipped=%llu\n", s->bin[i].minimum,
		       (unsigned long long)s->bin[i].entered, (unsigned long long)s->bin[i].skipped);
	for (unsigned int i = 0; i < s->nrun; i++)
		printf("tx_wait_run index=%u minimum=%u entered=%d count=%llu\n", i, s->run[i].minimum,
		       s->run[i].entered, (unsigned long long)s->run[i].count);
	fflush(stdout);
}

/* Configuration used by the sender loop, after queue and socket setup. The
 * observed wait minimum is reported separately by tx_policy_extra at done. */
static void tx_effective(unsigned int sq, unsigned int cq, bool fixed_file,
			 bool registered_payload, bool prepared)
{
	const char *layout = o.layout == LAY_ADJACENT ? "adjacent" : o.layout == LAY_DISTINCT ? "distinct" : "same";
	const char *submit = o.tx_submit_policy == TX_SUB_ROUNDS ? "rounds" :
			     o.tx_submit_policy == TX_SUB_ROLLING ? "rolling" : "legacy";
	const char *wait = o.tx_wait_policy == TX_WAIT_ONE ? "one" :
			   o.tx_wait_policy == TX_WAIT_BATCH ? "batch" : "legacy";
	const char *api = !strcmp(o.mode, "usend") ? "send" :
			  (!strcmp(o.mode, "uzc") || !strcmp(o.mode, "uzcf")) ? "send-zc" : "opaque-send";
	unsigned int ranges = o.vec ? o.vec : 1;
	size_t bytes = (size_t)ranges * o.buf;

	printf("tx_effective version=2 mode=%s api=%s unit_bytes=%zu ranges=%u request_bytes=%zu"
	       " depth=%u outstanding_limit=%u completion_credits=%u max_pending_bytes=%llu layout=%s prepared=%d"
	       " submit_policy=%s wait_policy=%s more=%d eor_bytes=%llu no_rx_copy=%d"
	       " fixed_file=%d registered_payload=%d sq_entries_actual=%u cq_entries_actual=%u\n",
	       o.mode, api, o.buf, ranges, bytes, o.depth, o.depth, o.depth,
	       (unsigned long long)bytes * o.depth, layout, prepared, submit, wait, o.more,
	       (unsigned long long)o.eor, o.norx, fixed_file, registered_payload, sq, cq);
	fflush(stdout);
}

/* The handler may run on different threads, or be interrupted by the other signal. It must never wrap back to zero. */
_Static_assert(__atomic_always_lock_free(sizeof(signal_count), 0), "signal counter must be lock-free");

static void on_signal(int sig)
{
	sig_atomic_t n = __atomic_load_n(&signal_count, __ATOMIC_RELAXED);

	while (n < SIG_ATOMIC_MAX && !__atomic_compare_exchange_n(&signal_count, &n, n + 1, true,
							  __ATOMIC_RELAXED, __ATOMIC_RELAXED))
		;
	/*
	 * fb_accept_one() restarts accept() after a signal, so a sink that no
	 * client reached would ignore SIGTERM, and its MAIO instance would stay
	 * installed until the process dies. Nothing is half done before the
	 * accept: exit, and the kernel releases the ring and the instance.
	 */
	if (accepting)
		_exit(128 + sig);
	stop = 1;
}

static void die(const char *what, int err)
{
	fprintf(stderr, "fb_uring %s: %s: %s (%d)\n", o.mode, what, strerror(err < 0 ? -err : err), err);
	exit(1);
}

static void usage(void)
{
	fprintf(stderr, "usage: fb_uring usend|uzc|uzcf|osend|mosend|osink|otake|motake|usink|zcsink|zcrelay [options]; see fb_uring.c\n");
	fprintf(stderr, "  fixed geometry: --object-size N (--obj is a deprecated exact alias); otake/motake require --object-policy receiver|batch32\n");
	fprintf(stderr, "  batch32: 1024|4096|16384|65536 [--object-ms 1..30000] [--depth 32..256], consume-only (default 30000 ms, 64 total credits)\n");
	fprintf(stderr, "  receive comparison: --compare-ms 30000 on usink/osink with --chunk N, or exact otake/motake; requires FB_RUN_NONCE and comparison source (RECEIVE-COMPARE.md)\n");
	exit(2);
}

static int parse_ordered(const char *v)
{
	if (!strcmp(v, "link"))
		return ORD_LINK;
	if (!strcmp(v, "one"))
		return ORD_ONE;
	fprintf(stderr, "fb_uring: --ordered wants link or one, got '%s'\n", v);
	exit(2);
}

enum { VEC_MAX = 64 };

static unsigned int parse_vec(const char *v)
{
	char *end;
	unsigned long n = strtoul(v, &end, 0);

	if (*v && !*end && n >= 2 && n <= VEC_MAX)
		return (unsigned int)n;
	fprintf(stderr, "fb_uring: --vec wants a number from 2 to %d, got '%s'\n", VEC_MAX, v);
	exit(2);
}

/* A byte or entry count: all digits (0x and 0 prefixes allowed), no sign, no suffix. */
static uint64_t parse_count(const char *opt, const char *v)
{
	unsigned long long n;
	char *end;

	errno = 0;
	n = strtoull(v, &end, 0);
	if (!*v || *end || errno || *v == '-') {
		fprintf(stderr, "fb_uring: %s wants a number, got '%s'\n", opt, v);
		exit(2);
	}
	return n;
}

/* Legacy raw SQ and the kernel's SQ/CQ bounds for explicit sender sizes. */
enum { RAW_SQ = 256, SQ_MAX = 32768, CQ_MAX = 65536 };

static unsigned int parse_sq_entries(const char *opt, const char *v)
{
	uint64_t n = parse_count(opt, v);

	if (n && (n < RAW_SQ || n > SQ_MAX || (n & (n - 1)))) {
		fprintf(stderr, "fb_uring: %s wants a power of two from %d to %d, or 0 for the legacy default, got '%s'\n",
			opt, RAW_SQ, SQ_MAX, v);
		exit(2);
	}
	return (unsigned int)n;
}

static unsigned int parse_cq_entries(const char *opt, const char *v)
{
	uint64_t n = parse_count(opt, v);
	unsigned int minimum = !strcmp(o.mode, "zcsink") ? 8 : RAW_SQ;

	if (n && (n < minimum || n > CQ_MAX || (n & (n - 1)))) {
		fprintf(stderr, "fb_uring: %s wants a power of two from %u to %d, or 0 for the legacy default, got '%s'\n",
			opt, minimum, CQ_MAX, v);
		exit(2);
	}
	return (unsigned int)n;
}

static int parse_layout(const char *v)
{
	if (!strcmp(v, "same"))
		return LAY_SAME;
	if (!strcmp(v, "adjacent"))
		return LAY_ADJACENT;
	if (!strcmp(v, "distinct"))
		return LAY_DISTINCT;
	fprintf(stderr, "fb_uring: --vec-layout wants same, adjacent or distinct, got '%s'\n", v);
	exit(2);
}

/* Bytes one send completes with: --buf, or --vec iovecs of it. */
static size_t send_bytes(void)
{
	return o.vec ? (size_t)o.vec * o.buf : o.buf;
}

/* distinct: how far apart the slices of the raw senders' buffer start, --buf up to a page, so no two share one. */
static size_t stride(void)
{
	return (o.buf + 4095) & ~(size_t)4095;
}

/* Bytes of one buffer (osend: one object) the sends read: --buf, or --vec of them when adjacent. */
static size_t obj_bytes(void)
{
	return o.layout == LAY_ADJACENT ? (size_t)o.vec * o.buf : o.buf;
}

/* osend: how many objects it creates from the pattern buffer: the one, or --vec of them (each --buf bytes) when distinct. */
static unsigned int obj_count(void)
{
	return o.layout == LAY_DISTINCT ? o.vec : 1;
}

/* Bytes of the buffer usend, uzc and uzcf send from, and uzcf registers: obj_bytes(), or --vec strides when distinct. */
static size_t raw_bytes(void)
{
	return o.layout == LAY_DISTINCT ? (size_t)o.vec * stride() : obj_bytes();
}

/* Connect, wait for the server's READY byte, apply pacing. */
static int sender_socket(void)
{
	int fd = fb_connect(o.connect, o.bind, o.dev);
	char r;

	if (fd < 0)
		exit(1);
	if (fb_read_full(fd, &r, 1)) {
		fprintf(stderr, "fb_uring: no READY byte\n");
		exit(1);
	}
	if (o.rate) {
		unsigned int rate = o.rate > 0xffffffffu ? 0xffffffffu : (unsigned int)o.rate;

		if (setsockopt(fd, SOL_SOCKET, SO_MAX_PACING_RATE, &rate, sizeof(rate)))
			perror("fb_uring: SO_MAX_PACING_RATE");
	}
	return fd;
}

static char *pattern_buf(size_t len)
{
	char *b = aligned_alloc(4096, (len + 4095) & ~(size_t)4095);

	if (!b)
		die("alloc", -ENOMEM);
	for (size_t i = 0; i < len; i++)
		b[i] = (char)i;
	return b;
}

/* After our FIN, the far end closes once everything has arrived. */
static int drain_to_eof(int fd)
{
	char b[4096];
	ssize_t n;

	if (shutdown(fd, SHUT_WR)) return -errno;
	do {
		n = recv(fd, b, sizeof(b), 0);
	} while (n > 0 || (n < 0 && errno == EINTR && !stop));
	return n == 0 && !stop ? 0 : n < 0 ? -errno : -EINTR;
}

/* ---- usend, uzc, uzcf: raw io_uring sends of one buffer ---- */

/*
 * A chain (--ordered link) breaks at its first send that fails or comes up short
 * and the rest complete -ECANCELED. With MSG_WAITALL on a TCP socket io_uring
 * retries a partial send until the buffer is out, so a break means the
 * connection failed: fatal, as any send error is. A send that fails while the
 * chain is built (-ENOMEM past the locked-memory limit) completes after the
 * -ECANCELED ones, so run_raw reads the whole chain for the send that says why.
 */
static void chain_broken(int32_t res)
{
	if (res >= 0)
		fprintf(stderr, "fb_uring %s: send completion: %d of %zu bytes: short send, the chain is broken (the rest completes -ECANCELED) and the stream lost bytes\n",
			o.mode, res, send_bytes());
	else if (res == -ECANCELED)
		fprintf(stderr, "fb_uring %s: send completion: -ECANCELED: the chain was cancelled and none of its sends says why\n",
			o.mode);
	else
		die("send completion", res);
	exit(1);
}

/*
 * uzc/uzcf after a reap; zcsink also samples before enter and before drain. The kernel sets IORING_SQ_CQ_OVERFLOW while CQEs wait on
 * its overflow list: seen counts passes that observe it, runs the times it went from clear to set (*overflowing is the last reading).
 * dropped is the kernel's own count of CQEs it had no memory to list. burst is the notification CQEs this pass reaped; the largest
 * any pass has taken is kept, a level (fb_xlevel).
 */
static void cq_watch(const struct ring *r, struct fb_counters *c, bool *overflowing, uint64_t burst, bool seen_before)
{
	bool now = ring_cq_overflowing(r);

	if (seen_before || now) {
		fb_add(&c->x[X_CQOVF_SEEN], 1);
		if (!*overflowing)
			fb_add(&c->x[X_CQOVF_RUNS], 1);
	}
	*overflowing = now;
	fb_set(&c->x[X_CQ_DROPPED], ring_cq_dropped(r));
	if (burst > fb_get(&c->x[X_BURST_MAX]))
		fb_set(&c->x[X_BURST_MAX], burst);
}

static bool raw_ffile;	/* the raw senders' socket is slot 0 of the ring's file table (not with --no-fixed-file) */

/* Name the raw senders' socket in an SQE: slot 0 with IOSQE_FIXED_FILE, or the descriptor. */
static void raw_name_socket(struct io_uring_sqe *s, int fd)
{
	if (raw_ffile) {
		s->fd = 0;
		s->flags |= IOSQE_FIXED_FILE;
	} else {
		s->fd = fd;
	}
}

static int run_raw(bool zc, bool fixed)
{
	int fd = sender_socket(), rc;
	char extra[2048];
	char *buf = pattern_buf(raw_bytes());
	unsigned int inflight = 0, notifs_due = 0;
	struct tx_wait_stats waits = {0};
	struct tx_reap_stats reaps = {0};
	bool track_reaps = o.tx_submit_policy != TX_SUB_LEGACY || o.tx_wait_policy != TX_WAIT_LEGACY;
	bool linked = o.ordered == ORD_LINK, cancelled = false, overflowing = false;	/* overflowing: cq_watch's last reading */
	struct iovec vecs[VEC_MAX];	/* --vec: o.vec iovecs of the buffer, shared by every SQE (copied at submit) */
	struct ring r;
	struct fb_snap done_snap;
	uint64_t end, since_eor = 0;	/* --eor-bytes: the bytes staged since the last send that carried MSG_EOR */
	uint64_t object_off = 0;
	uint32_t object_send_len = 0;

	rc = ring_init(&r, o.sq_entries ? o.sq_entries : RAW_SQ, o.cq_entries, 0);
	if (rc)
		die("ring_init", rc);
	if (linked && o.depth > r.sq_entries)
		die("--depth exceeds the SQ ring: a chain is staged whole", -EINVAL);
	raw_ffile = !o.no_fixed;
	if (raw_ffile) {	/* the socket is the ring's slot 0 for good: no fget and fput on any send */
		rc = ring_register(&r, IORING_REGISTER_FILES, &fd, 1);
		if (rc < 0)
			die("register the socket with the ring (IORING_REGISTER_FILES; --no-fixed-file runs without)", rc);
	}
	/* same: all N the one buffer; adjacent: N consecutive pieces of it; distinct: N slices a stride apart */
	for (unsigned int i = 0; i < o.vec; i++) {
		size_t off = o.layout == LAY_ADJACENT ? i * o.buf : o.layout == LAY_DISTINCT ? i * stride() : 0;

		vecs[i] = (struct iovec){ .iov_base = buf + off, .iov_len = o.buf };
	}
	if (fixed) {
		struct iovec iov = { .iov_base = buf, .iov_len = raw_bytes() };

		rc = ring_register(&r, IORING_REGISTER_BUFFERS, &iov, 1);
		if (rc < 0)
			die("register buffers", rc);
	}
	fb_xnames[X_ENTERS] = "enters";
	fb_xnames[X_SQES] = "sqes";
	fb_xnames[X_CQES] = "cqes";
	if (o.obj) {
		fb_xnames[X_OT_SIZE] = "finish_object_bytes";
		fb_xlevel |= 1u << X_OT_SIZE;
		fb_set(&ct.x[X_OT_SIZE], o.obj);
	}
	if (zc) {
		fb_xnames[X_NOTIFS] = "notifs";
		fb_xnames[X_COPIED] = "zc_copied";
		if (o.eor)
			fb_xnames[X_EORS] = "eors";
		fb_xnames[X_CQOVF_SEEN] = "cqovf_seen";
		fb_xnames[X_CQOVF_RUNS] = "cqovf_runs";
		fb_xnames[X_CQ_DROPPED] = "cq_dropped";
		fb_xnames[X_BURST_MAX] = "notif_burst_max";
		fb_xlevel |= 1u << X_BURST_MAX;
	}
	if (linked)
		fb_xnames[X_CHAINS] = "chains";
	tx_effective(r.sq_entries, r.cq_entries, raw_ffile, fixed, o.vec != 0);
	if (o.obj) fb_object_contract("source", o.mode, o.obj, o.depth, "inflight-sends", "finish-current-object");
	fb_identity(o.mode, "start");
	fb_reporter_start(o.mode, &ct);
	end = fb_mono_ns() + (uint64_t)(o.secs * 1e9);
	for (;;) {
		bool timed = !stop && fb_mono_ns() < end;
		bool sending = timed || (!stop && o.obj && object_off);
		bool stage = (linked || o.tx_submit_policy == TX_SUB_ROUNDS) ? !inflight : true;
		struct ring_event ev;
		uint64_t burst = 0;	/* the notification CQEs this pass reaps */
		unsigned int wait_nr, data_batch = 0;

		while (sending && stage && inflight < o.depth) {
			struct io_uring_sqe *s = ring_sqe(&r);

			if (!s) {
				/* A wait after a partial requested round is not evidence of
				 * the canonical full-round staging schedule. */
				if (o.tx_submit_policy == TX_SUB_ROUNDS) waits.round_staging_blocked = true;
				break;
			}
			s->opcode = zc ? IORING_OP_SEND_ZC : IORING_OP_SEND;
			raw_name_socket(s, fd);
			s->addr = (uintptr_t)buf;
			s->len = (uint32_t)o.buf;
			if (o.obj) {
				if (!timed && s->len > o.obj - object_off)
					s->len = (uint32_t)(o.obj - object_off);
				object_send_len = s->len;
			}
			s->msg_flags = MSG_WAITALL;
			if (zc)
				s->ioprio = IORING_SEND_ZC_REPORT_USAGE;
			if (fixed) {
				s->ioprio |= IORING_RECVSEND_FIXED_BUF;
				if (o.norx)
					s->ioprio |= IORING_SEND_ZC_NO_RX_COPY;
				s->buf_index = 0;
			}
			if (o.vec) {	/* addr: the iovec array, len: its length */
				s->addr = (uintptr_t)vecs;
				s->len = o.vec;
				s->ioprio |= IORING_SEND_VECTORIZED;
			}
			s->user_data = T_SEND;
			if (linked) {
				if (!inflight)
					fb_add(&ct.x[X_CHAINS], 1);
				if (inflight + 1 < o.depth) {
					s->flags |= IOSQE_IO_LINK;	/* the next send waits for this one */
					if (o.more)
						s->msg_flags |= MSG_MORE;	/* and TCP holds the bytes for it */
				}
			}
			if (o.eor) {	/* the send that ends a chain (unlinked: any send) closes its skb once B bytes are staged */
				since_eor += send_bytes();
				if (!(s->flags & IOSQE_IO_LINK) && since_eor >= o.eor) {
					s->msg_flags = (s->msg_flags & ~(uint32_t)MSG_MORE) | MSG_EOR;	/* EOR wins over MORE */
					since_eor = 0;
					fb_add(&ct.x[X_EORS], 1);
				}
			}
			inflight++;
		}
		if (!sending && !inflight && !notifs_due)
			break;
		wait_nr = linked && inflight ? inflight : 1;
		if (o.tx_wait_policy == TX_WAIT_ONE) wait_nr = 1;
		else if (o.tx_wait_policy == TX_WAIT_BATCH && inflight) wait_nr = inflight;
		rc = ring_submit(&r, wait_nr);
		if (o.tx_wait_policy != TX_WAIT_LEGACY) tx_observe_wait(&waits, wait_nr, true);
		if (o.tx_wait_policy != TX_WAIT_LEGACY && rc < 0)
			die("matched io_uring_enter", rc);
		if (rc < 0 && rc != -EINTR && rc != -EBUSY && rc != -EAGAIN)
			die("io_uring_enter", rc);
		if ((linked || o.tx_wait_policy != TX_WAIT_LEGACY) && rc >= 0 && ring_sq_pending(&r)) {
			fprintf(stderr, "fb_uring %s: io_uring_enter took only part of the staged round; continuing could reorder sends\n",
				o.mode);
			exit(1);
		}
		while (ring_peek(&r, &ev)) {
			if (ev.flags & IORING_CQE_F_NOTIF) {
				notifs_due--;
				burst++;
				fb_add(&ct.x[X_NOTIFS], 1);
				if ((uint32_t)ev.res & IORING_NOTIF_USAGE_ZC_COPIED)
					fb_add(&ct.x[X_COPIED], 1);
				continue;
			}
			data_batch++;
			if (linked && ev.res != (int32_t)send_bytes()) {
				if (ev.res != -ECANCELED)
					chain_broken(ev.res);
				cancelled = true;	/* read on: the send that broke the chain says why */
				inflight--;
				continue;
			}
			if (ev.res < 0)
				die("send completion", ev.res);
			/* MSG_WAITALL can still finish short. Other requests may already
			 * be on the stream, so retrying here could reorder their bytes.
			 * Never count an incomplete request as a full-send operation. */
			if ((size_t)ev.res != (o.obj ? object_send_len : send_bytes())) {
				fprintf(stderr, "fb_uring %s: send completion: %d of %zu bytes: %s; refusing the run\n",
					o.mode, ev.res, o.obj ? (size_t)object_send_len : send_bytes(),
					(size_t)ev.res < (o.obj ? object_send_len : send_bytes()) ?
					"short send" : "invalid oversized result");
				exit(1);
			}
			if (o.obj)
				object_off = (object_off + (uint32_t)ev.res) % o.obj;
			if (ev.flags & IORING_CQE_F_MORE)
				notifs_due++;	/* the notification follows */
			inflight--;
			fb_add(&ct.bytes[0], (uint64_t)ev.res);
			fb_add(&ct.ops[0], 1);
		}
		if (track_reaps) tx_reap_observe(&reaps, data_batch, burst, 0, false);
		if (o.tx_wait_policy != TX_WAIT_LEGACY) tx_observe_reap(&waits, data_batch);
		if (zc)
			cq_watch(&r, &ct, &overflowing, burst, false);
		if (cancelled && !inflight)
			chain_broken(-ECANCELED);
		fb_set(&ct.x[X_ENTERS], r.n_enters);
		fb_set(&ct.x[X_SQES], r.n_sqes);
		fb_set(&ct.x[X_CQES], r.n_cqes);
	}
	rc = drain_to_eof(fd);
	fb_reporter_stop();
	if (rc) {
		fprintf(stderr, "fb_uring %s: EOF drain failed (%d); refusing the run\n", o.mode, rc);
		return 1;
	}
	snprintf(extra, sizeof(extra), " fixed=%d sq_entries_actual=%u cq_entries_actual=%u",
		 raw_ffile, r.sq_entries, r.cq_entries);
	tx_policy_extra(extra, sizeof(extra), &waits);
	tx_wait_report(&waits);
	done_snap = fb_snap_now(&ct);
	ring_exit(&r);
	rc = r.exit_error;
	if (close(fd) && !rc) rc = -errno;
	if (rc) {
		fprintf(stderr, "fb_uring %s: checked close failed (%d); refusing the run\n", o.mode, rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=close\n", o.mode, rc);
		return 1;
	}
	free(buf);
	fb_identity(o.mode, "end");
	fb_done_snapshot(o.mode, &done_snap, extra);
	if (track_reaps) tx_reap_report(&reaps, false);
	return 0;
}

/* ---- osend and osink: libdp OPAQUE ---- */

static struct dp *dp;
static bool conn_ready, conn_eof, conn_terminal;
static uint64_t pressure_events;	/* connection events that said the store is full (otake counts them) */
static struct dp_value *created[VEC_MAX];	/* the objects osend sends: obj_count() of them, n_created have arrived */
static unsigned int n_created;
static bool ms_timing;
static struct dp_counters ms_start_counters;

static int ms_counter_delta(struct dp_counters *c, const struct dp_counters *start)
{
	if (c->enters < start->enters || c->sqes < start->sqes || c->cqes < start->cqes)
		return -ERANGE;
	c->enters -= start->enters;
	c->sqes -= start->sqes;
	c->cqes -= start->cqes;
	return 0;
}

static void publish(void)
{
	struct dp_counters c;

	dp_counters(dp, &c);
	if (ms_timing && ms_counter_delta(&c, &ms_start_counters))
		die("timed libdp counters reset", -ERANGE);
	fb_set(&ct.x[X_ENTERS], c.enters);
	fb_set(&ct.x[X_SQES], c.sqes);
	fb_set(&ct.x[X_CQES], c.cqes);
}

static void dp_sender_open(bool mapped)
{
	struct dp_cfg cfg = { .backend = DP_BACKEND_OPAQUE, .mem = 64u << 20, .no_fixed_file = o.no_fixed,
			      .sq_entries = o.sq_entries, .cq_entries = o.cq_entries };
	int rc;

	/* room for 4 times the bytes the sender's objects occupy: obj_count() of obj_bytes() each */
	if (mapped && o.mem_given)
		cfg.mem = o.mem;
	else
		while (cfg.mem < 4 * obj_count() * obj_bytes())
			cfg.mem *= 2;
	if (mapped) {
		if (fm_import_fd) cfg.maio.import_fd = fm_import_fd;
		else {
			cfg.maio.dev = o.maio;
			cfg.maio.area_bytes = o.area;
			cfg.maio.rq_entries = o.rq_entries;
		}
	}
	rc = dp_open(&cfg, &dp);
	if (rc)
		die(mapped ? "dp_open bound store (MAIO kernel, CAP_NET_ADMIN, memlock?)" : "dp_open (memlock?)", rc);
	fb_xnames[X_ENTERS] = "enters";
	fb_xnames[X_SQES] = "sqes";
	fb_xnames[X_CQES] = "cqes";
}

static void dp_sender_conn(int fd, struct dp_conn **c)
{
	int rc;

	rc = dp_conn_open(dp, fd, T_CONN, c);
	if (rc)
		die("dp_conn_open", rc);
	/* libdp falls back to the descriptor when it cannot register the socket; a run that was asked to register says so instead */
	if (!o.no_fixed && !dp_conn_fixed(*c))
		die("the connection's socket is not registered with the ring (--no-fixed-file runs without)", -EOPNOTSUPP);
}

static void dp_start(int fd, struct dp_conn **c)
{
	dp_sender_open(false);
	dp_sender_conn(fd, c);
}

static bool tx_wait_active;
static unsigned int tx_wait_request;
static struct tx_wait_stats tx_named_waits;
static bool tx_named_reap_active;
static struct tx_reap_stats tx_named_reaps;

/* Reap one batch; during explicit close, ignore stop so terminal/value
 * callbacks cannot be stranded by a signal. The supplied drain callback is
 * responsible for retiring any successful value-producing completions. */
static void reap_phase(void (*fn)(const struct dp_event *), bool draining)
{
	struct dp_event ev[64];
	bool entered = false;
	unsigned int data_batch = 0;
	const volatile sig_atomic_t *stop_arg = draining ? NULL : &stop;
	int n = tx_wait_active ? dp_reap_enter_first(dp, ev, 64, tx_wait_request, stop_arg, &entered) :
		dp_reap_interruptible(dp, ev, 64, true, stop_arg);

	if (tx_wait_active)
		tx_observe_wait(&tx_named_waits, tx_wait_request, entered);
	if (tx_wait_active && n < 0)
		die("matched io_uring_enter", n);
	if (n == -EINTR) {
		return;
	}
	if (n < 0)
		die("reap", n);
	for (int i = 0; i < n; i++) {
		if (ev[i].tag != T_CONN) {
			if (ev[i].tag == T_SEND) data_batch++;
			fn(&ev[i]);
			continue;
		}
		if (ev[i].flags & DP_EV_PRESSURE)
			pressure_events++;
		if (!(ev[i].flags & DP_EV_MORE))
			conn_terminal = true;
		else if (ev[i].flags & DP_EV_EOF)
			conn_eof = true;
		else if (ev[i].res < 0 && !(ev[i].flags & DP_EV_PRESSURE) &&
			 !(draining && ev[i].res == -ECANCELED))
			die("stream", ev[i].res);
		else if (!ev[i].res)
			conn_ready = true;
	}
	if (tx_named_reap_active) tx_reap_observe(&tx_named_reaps, data_batch, 0, (unsigned int)n - data_batch, true);
	if (tx_wait_active) tx_observe_reap(&tx_named_waits, data_batch);
	publish();
}

static void reap(void (*fn)(const struct dp_event *))
{
	reap_phase(fn, false);
}

static unsigned int inflight;
static uint64_t tx_object_off;
static uint32_t tx_object_len;

static void on_osend(const struct dp_event *ev)
{
	if (ev->tag == T_CREATE) {	/* one event per dp_create, in any order: the objects are interchangeable copies */
		if (ev->res != (int32_t)obj_bytes() || !ev->extra[0] || n_created >= obj_count())
			die(!strcmp(o.mode, "mosend") ? "seed capture" : "create", ev->res < 0 ? ev->res : -EPROTO);
		if (!strcmp(o.mode, "mosend") && !(ev->flags & DP_EV_MAPPED))
			die("seed capture is not mapped", -EPROTO);
		created[n_created++] = (struct dp_value *)(uintptr_t)ev->extra[0];
		return;
	}
	if (ev->tag != T_SEND || ev->res != (int32_t)(o.obj ? tx_object_len : send_bytes()))
		die("send completion", ev->res < 0 ? ev->res : -EPROTO);
	if (o.obj)
		tx_object_off = (tx_object_off + (uint32_t)ev->res) % o.obj;
	inflight--;
	fb_add(&ct.bytes[0], (uint64_t)ev->res);
	fb_add(&ct.ops[0], 1);
}

/* c3e446fa CREATE uses ordinary pages even in a bound store. Seed via a
 * separate local TCP stream instead: capture into the bound store copies
 * ordinary loopback data into its MAIO area. This is setup, not timed TX. */
struct ms_writer { int fd; const char *buf; size_t len; unsigned int count; int result; };
struct ms_watch {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	pthread_t owner;
	bool done, timed_out;
};

#ifndef MS_THREAD_CREATE
#define MS_THREAD_CREATE pthread_create
#endif
#ifndef MS_THREAD_JOIN
#define MS_THREAD_JOIN pthread_join
#endif
#ifndef MS_WATCH_NSEC
#define MS_WATCH_NSEC 60000000000ULL
#endif
#ifndef MS_HARD_NSEC
#define MS_HARD_NSEC 5000000000ULL
#endif
#ifndef MS_WRITE_FULL
#define MS_WRITE_FULL fb_write_full
#endif
#ifndef MS_EXT_MALLOC
#define MS_EXT_MALLOC malloc
#define MS_EXT_REALLOC realloc
#define MS_EXT_FREE free
#endif
#ifndef MS_CLOSE
#define MS_CLOSE close
#endif
#ifndef MS_SOCKET
#define MS_SOCKET socket
#endif
#ifndef MS_ACCEPT
#define MS_ACCEPT accept
#endif
#ifndef MS_SUCCESS_ARBITRATE_HOOK
#define MS_SUCCESS_ARBITRATE_HOOK(w) ((void)(w))
#endif
#ifndef MS_SEED_RUN
#define MS_SEED_RUN(buf) ms_seed(buf)
#endif

struct ms_seed_ctx {
	int listener, accepted;
	struct dp_conn *conn;
	struct ms_writer writer;
	struct ms_watch watch;
	pthread_t writer_thread, watch_thread;
	bool writer_started, watch_started, conn_ready, conn_terminal, conn_closing;
	bool ext_pending, ext_done, take_pending;
	struct dp_event ext_event;
	struct dp_extent *ext;
	unsigned int ext_cap;
	int error;
};

static int ms_watch_init(struct ms_watch *w)
{
	pthread_condattr_t attr;
	int rc = pthread_condattr_init(&attr);
	if (rc) return rc;
	rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
	if (!rc) rc = pthread_cond_init(&w->cond, &attr);
	pthread_condattr_destroy(&attr);
	return rc;
}

/* Area exhaustion can make the kernel retry allocation indefinitely. Bound
 * setup separately from the measured run, and interrupt its ring wait. */
static void *ms_watchdog(void *arg)
{
	struct ms_watch *w = arg;
	struct timespec until;
	int rc = 0;

	if (clock_gettime(CLOCK_MONOTONIC, &until)) _exit(125);
	until.tv_sec += MS_WATCH_NSEC / 1000000000ULL;
	until.tv_nsec += MS_WATCH_NSEC % 1000000000ULL;
	if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }
	pthread_mutex_lock(&w->lock);
	while (!w->done && !rc)
		rc = pthread_cond_timedwait(&w->cond, &w->lock, &until);
	if (!w->done) {
		w->timed_out = true;
		pthread_kill(w->owner, SIGTERM);
		if (clock_gettime(CLOCK_MONOTONIC, &until)) _exit(125);
		until.tv_sec += MS_HARD_NSEC / 1000000000ULL;
		until.tv_nsec += MS_HARD_NSEC % 1000000000ULL;
		if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }
		rc = 0;
		while (!w->done && !rc)
			rc = pthread_cond_timedwait(&w->cond, &w->lock, &until);
		if (!w->done) {
			static const char msg[] = "fb_uring mosend: seed cleanup hard deadline; exiting without freeing in-flight memory\n";
			ssize_t written = write(STDERR_FILENO, msg, sizeof(msg) - 1);
			(void)written;
			_exit(124);
		}
	}
	pthread_mutex_unlock(&w->lock);
	return NULL;
}

static void *ms_write(void *arg)
{
	struct ms_writer *w = arg;
	for (unsigned int i = 0; i < w->count; i++)
		if (MS_WRITE_FULL(w->fd, w->buf, w->len)) { w->result = -1; break; }
	shutdown(w->fd, SHUT_WR);
	return NULL;
}

/* The library normally checks these too; checking here makes the benchmark's
 * measured-source condition explicit, including sum and content. */
static int ms_check_extents(const struct dp_extent *e, unsigned int n, const void *area,
			    size_t area_len, const char *pattern, size_t len)
{
	uintptr_t base = (uintptr_t)area;
	size_t at = 0;

	if (!area || !n || area_len > UINTPTR_MAX - base)
		return -EPROTO;
	for (unsigned int i = 0; i < n; i++) {
		uintptr_t p = (uintptr_t)e[i].ptr;

		if (!e[i].ptr || e[i].area_off == UINT64_MAX || !e[i].len ||
		    p < base || p - base > area_len || e[i].len > area_len - (p - base) ||
		    e[i].area_off != p - base || e[i].len > len - at ||
		    memcmp(e[i].ptr, pattern + at, e[i].len))
			return -EPROTO;
		at += e[i].len;
	}
	return at == len ? 0 : -EPROTO;
}

/* Drain a whole batch even after an error: a later TAKE completion can hand
 * us a value which must remain owned until dp_close() drains all requests. */
static void ms_events(struct ms_seed_ctx *s, struct dp_event *ev, int n)
{
	if (tx_named_reap_active) tx_reap_observe(&tx_named_reaps, 0, 0, (unsigned int)n, true);
	for (int i = 0; i < n; i++) {
		struct dp_event *e = &ev[i];
		int err = 0;

		if (e->tag == T_CONN) {
			if (!(e->flags & DP_EV_MORE)) {
				s->conn_terminal = true;
				if (e->res < 0) err = e->res;
			} else if (e->flags & DP_EV_PRESSURE) {
				pressure_events++;
			} else if (e->flags & DP_EV_EOF) {
				/* A pending TAKE still reports whether its full range arrived. */
			} else if (e->res < 0) {
				err = e->res;
			} else if (!e->res) {
				s->conn_ready = true;
			} else err = -EPROTO;
		} else if (e->tag == T_CREATE) {
			if (e->extra[0] && n_created < VEC_MAX)
				created[n_created++] = (struct dp_value *)(uintptr_t)e->extra[0];
			else if (e->extra[0]) err = -EOVERFLOW;
			if (!s->take_pending || e->res != (int32_t)obj_bytes() || !e->extra[0] ||
			    !(e->flags & DP_EV_MAPPED) || n_created > obj_count())
				err = e->res < 0 ? e->res : -EPROTO;
			s->take_pending = false;
		} else if (e->tag == T_EXT) {
			if (!s->ext_pending) err = -EPROTO;
			s->ext_pending = false;
			s->ext_done = true;
			s->ext_event = *e;
		} else err = -EPROTO;
		if (err && !s->error) s->error = err;
	}
}

static int ms_reap(struct ms_seed_ctx *s)
{
	struct dp_event ev[64];
	int n;

	if (stop) return -EINTR;
	n = dp_reap_interruptible(dp, ev, 64, true, &stop);
	if (n < 0) return n;
	ms_events(s, ev, n);
	if (s->error) return s->error;
	return stop ? -EINTR : 0;
}

/* Cancellation may race a successful TAKE: consume all returned events,
 * retaining its value, and wait for the extent output's terminal event. */
static int ms_drain(struct ms_seed_ctx *s)
{
	struct dp_event ev[64];
	int n;

	if (s->conn && !s->conn_closing) {
		n = dp_conn_close(s->conn);
		if (n) return n;
		s->conn_closing = true;
	}
	while ((s->conn && !s->conn_terminal) || s->take_pending || s->ext_pending) {
		n = dp_reap(dp, ev, 64, true);
		if (n == -EINTR) continue;
		if (n < 0) return n;
		ms_events(s, ev, n);
	}
	return 0;
}

static uint64_t ms_extents;
struct ms_snapshot {
	struct dp_stat store;
	struct dp_maio_stat maio;
	int store_rc, maio_rc;
};

static void ms_snapshot(struct ms_snapshot *s)
{
	s->store_rc = dp_stat(dp, &s->store);
	s->maio_rc = dp_maio_stat(dp, &s->maio);
}

static void ms_delta(const char *key, uint64_t start, uint64_t end)
{
	if (end < start) {
		char status[80];
		snprintf(status, sizeof(status), "%s_status", key);
		fb_zl_s(status, "reset");
	} else {
		fb_zl_u(key, end - start);
	}
}

static const char *ms_status(int rc)
{
	return rc == 0 ? "ok" : rc == -ENODATA ? "unavailable" : "error";
}

static void ms_report(const struct ms_snapshot *start, const struct ms_snapshot *end)
{
	fb_zl_begin(o.mode);
	fb_zl_s("dev", o.maio);
	fb_zl_u("seed_bytes", (uint64_t)obj_count() * obj_bytes());
	fb_zl_u("seed_extents", ms_extents);
	fb_zl_u("values", n_created);
	fb_zl_u("mapped", n_created);
	fb_zl_u("setup_enters", ms_start_counters.enters);
	fb_zl_u("setup_sqes", ms_start_counters.sqes);
	fb_zl_u("setup_cqes", ms_start_counters.cqes);
	fb_zl_s("setup_store_status", ms_status(start->store_rc));
	fb_zl_s("end_store_status", ms_status(end->store_rc));
	if (start->store_rc) fb_zl_i("setup_store_rc", start->store_rc);
	if (end->store_rc) fb_zl_i("end_store_rc", end->store_rc);
	if (!start->store_rc) fb_zl_u("setup_store_copied", start->store.copied_bytes);
	if (!end->store_rc) {
		fb_zl_u("end_store_copied", end->store.copied_bytes);
		fb_zl_u("end_store_backing", end->store.backing_bytes);
		fb_zl_u("end_store_objects", end->store.objects);
	}
	if (!start->store_rc && !end->store_rc)
		ms_delta("timed_store_copied", start->store.copied_bytes, end->store.copied_bytes);
	fb_zl_s("setup_maio_status", ms_status(start->maio_rc));
	fb_zl_s("end_maio_status", ms_status(end->maio_rc));
	if (start->maio_rc) fb_zl_i("setup_maio_rc", start->maio_rc);
	if (end->maio_rc) fb_zl_i("end_maio_rc", end->maio_rc);
	if (!start->maio_rc) {
		fb_zl_u("area", start->maio.area_len);
		fb_zl_u("slots", start->maio.area_len / (uint64_t)sysconf(_SC_PAGESIZE));
		fb_zl_u("rq_entries", start->maio.rq_entries);
		fb_zl_u("setup_copy_bytes", start->maio.copy_bytes);
		fb_zl_u("setup_copy_count", start->maio.copy_count);
		fb_zl_u("setup_fallback_pages", start->maio.fallback_pages);
		fb_zl_u("setup_exhaust_count", start->maio.exhaust_count);
		fb_zl_u("setup_limbo_enter", start->maio.limbo_enter);
		fb_zl_u("setup_limbo_leave", start->maio.limbo_leave);
	}
	if (!end->maio_rc) {
		fb_zl_u("end_copy_bytes", end->maio.copy_bytes);
		fb_zl_u("end_copy_count", end->maio.copy_count);
		fb_zl_u("end_fallback_pages", end->maio.fallback_pages);
		fb_zl_u("end_exhaust_count", end->maio.exhaust_count);
		fb_zl_u("end_limbo_enter", end->maio.limbo_enter);
		fb_zl_u("end_limbo_leave", end->maio.limbo_leave);
	}
	if (!start->maio_rc && !end->maio_rc) {
		ms_delta("timed_copy_bytes", start->maio.copy_bytes, end->maio.copy_bytes);
		ms_delta("timed_copy_count", start->maio.copy_count, end->maio.copy_count);
		ms_delta("timed_fallback_pages", start->maio.fallback_pages, end->maio.fallback_pages);
		ms_delta("timed_exhaust_count", start->maio.exhaust_count, end->maio.exhaust_count);
		ms_delta("timed_limbo_enter", start->maio.limbo_enter, end->maio.limbo_enter);
		ms_delta("timed_limbo_leave", start->maio.limbo_leave, end->maio.limbo_leave);
	}
	fb_zl_end();
}
static int ms_check_value(struct ms_seed_ctx *s, struct dp_value *value, const char *pattern)
{
	size_t area_len;
	const void *area = dp_maio_area(dp, &area_len);
	int rc;

	s->ext_cap = 128;
	s->ext = MS_EXT_MALLOC(s->ext_cap * sizeof(*s->ext));
	if (!s->ext) return -ENOMEM;
	for (;;) {
		s->ext_done = false;
		rc = dp_value_extents(value, s->ext, s->ext_cap, T_EXT);
		if (rc) return rc;
		s->ext_pending = true;
		while (!s->ext_done) {
			rc = ms_reap(s);
			if (rc) return rc;
		}
		if (s->ext_event.res != -EOVERFLOW) break;
		if (s->ext_event.extra[0] <= s->ext_cap || s->ext_event.extra[0] > DP_EXTENTS_MAX)
			return -EPROTO;
		s->ext_cap = (unsigned int)s->ext_event.extra[0];
		struct dp_extent *more = MS_EXT_REALLOC(s->ext, (size_t)s->ext_cap * sizeof(*s->ext));
		if (!more) return -ENOMEM;
		s->ext = more;
	}
	if (s->ext_event.res < 0) return s->ext_event.res;
	if ((unsigned int)s->ext_event.res > s->ext_cap) return -EPROTO;
	rc = ms_check_extents(s->ext, (unsigned int)s->ext_event.res, area, area_len, pattern, obj_bytes());
	if (rc) return rc;
	ms_extents += (unsigned int)s->ext_event.res;
	MS_EXT_FREE(s->ext);
	s->ext = NULL;
	return 0;
}

static int ms_seed(const char *buf)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t alen = sizeof(a);
	struct ms_seed_ctx s = { .listener = -1, .accepted = -1,
		.writer = { .fd = -1, .buf = buf, .len = obj_bytes(), .count = obj_count() },
		.watch = { .lock = PTHREAD_MUTEX_INITIALIZER } };
	int rc = 0, err;
	bool writer_shutdown = false;

	s.watch.owner = pthread_self();
	if (ms_watch_init(&s.watch)) {
		static const char msg[] = "fb_uring mosend: cannot initialize monotonic watchdog; exiting\n";
		ssize_t written = write(STDERR_FILENO, msg, sizeof(msg) - 1);
		(void)written;
		_exit(125);
	}
	err = MS_THREAD_CREATE(&s.watch_thread, NULL, ms_watchdog, &s.watch);
	if (err) {
		static const char msg[] = "fb_uring mosend: cannot start cleanup watchdog; exiting\n";
		ssize_t written = write(STDERR_FILENO, msg, sizeof(msg) - 1);
		(void)written;
		_exit(125); /* no safe bounded libdp teardown without a watchdog */
	}
	s.watch_started = true;
	s.listener = MS_SOCKET(AF_INET, SOCK_STREAM, 0);
	if (s.listener < 0 || bind(s.listener, (struct sockaddr *)&a, sizeof(a)) ||
	    listen(s.listener, 1) || getsockname(s.listener, (struct sockaddr *)&a, &alen)) {
		rc = -errno; goto cleanup;
	}
	s.writer.fd = MS_SOCKET(AF_INET, SOCK_STREAM, 0);
	if (s.writer.fd < 0 || connect(s.writer.fd, (struct sockaddr *)&a, sizeof(a))) { rc = -errno; goto cleanup; }
	s.accepted = MS_ACCEPT(s.listener, NULL, NULL);
	if (s.accepted < 0) { rc = -errno; goto cleanup; }
	MS_CLOSE(s.listener); s.listener = -1;
	rc = dp_conn_open(dp, s.accepted, T_CONN, &s.conn);
	if (rc) goto cleanup;
	s.accepted = -1; /* libdp owns it after successful dp_conn_open */
	if (!o.no_fixed && !dp_conn_fixed(s.conn)) { rc = -EOPNOTSUPP; goto cleanup; }
	while (!s.conn_ready) {
		rc = ms_reap(&s);
		if (rc) goto cleanup;
		if (s.conn_terminal) { rc = -ENOTCONN; goto cleanup; }
	}
	err = MS_THREAD_CREATE(&s.writer_thread, NULL, ms_write, &s.writer);
	if (err) { rc = -err; goto cleanup; }
	s.writer_started = true;
	for (unsigned int i = 0; i < obj_count(); i++) {
		rc = dp_take(s.conn, (uint64_t)i * obj_bytes(), (uint32_t)obj_bytes(), T_CREATE);
		if (rc) goto cleanup;
		s.take_pending = true;
		while (s.take_pending) {
			rc = ms_reap(&s);
			if (rc) goto cleanup;
			if (s.conn_terminal) { rc = -ENOTCONN; goto cleanup; }
		}
		rc = ms_check_value(&s, created[i], buf);
		if (rc) goto cleanup;
	}
	rc = dp_conn_close(s.conn);
	if (rc) goto cleanup;
	s.conn_closing = true;
	while (!s.conn_terminal) {
		rc = ms_reap(&s);
		if (rc) goto cleanup;
	}
	dp_conn_free(s.conn); s.conn = NULL;

cleanup:
	/* The watchdog remains live through every join, drain and dp_close. */
	if (rc && s.writer.fd >= 0) { shutdown(s.writer.fd, SHUT_RDWR); writer_shutdown = true; }
	if ((rc || stop) && !writer_shutdown && s.writer.fd >= 0) shutdown(s.writer.fd, SHUT_RDWR);
	if (s.writer_started) {
		err = MS_THREAD_JOIN(s.writer_thread, NULL);
		if (err) _exit(125); /* writer may still access this stack and buffer */
		if (s.writer.result && !rc) rc = -EIO;
	}
	if (s.listener >= 0) MS_CLOSE(s.listener);
	if (s.accepted >= 0) MS_CLOSE(s.accepted);
	if (s.writer.fd >= 0) MS_CLOSE(s.writer.fd);
	/* Commit success under the same lock that gives the watchdog its timeout
	 * win. Only a committed success disarms it before the cleanup decision;
	 * every failure keeps the hard deadline active through dp_close(). */
	if (!rc) MS_SUCCESS_ARBITRATE_HOOK(&s.watch);
	pthread_mutex_lock(&s.watch.lock);
	if (!rc && s.watch.timed_out) rc = -ETIMEDOUT;
	if (!rc && stop) rc = -EINTR;
	if (!rc) {
		s.watch.done = true;
		pthread_cond_signal(&s.watch.cond);
	}
	pthread_mutex_unlock(&s.watch.lock);
	if (rc) {
		err = ms_drain(&s);
		if (err) {
			fprintf(stderr, "fb_uring mosend: seed drain failed (%d); exiting without freeing in-flight memory\n", err);
			_exit(126);
		}
		for (unsigned int i = 0; i < n_created; i++) {
			dp_value_put(created[i]);
			created[i] = NULL;
		}
		n_created = 0;
		/* Extent storage stays live until checked close finishes. */
		if (dp_close_checked(dp)) {
			fprintf(stderr, "fb_uring mosend: seed close failed; exiting without reusing in-flight memory\n");
			_exit(126);
		}
		dp = NULL;
	}
	if (s.ext) MS_EXT_FREE(s.ext);
	if (s.watch_started) {
		pthread_mutex_lock(&s.watch.lock);
		s.watch.done = true;
		pthread_cond_signal(&s.watch.cond);
		pthread_mutex_unlock(&s.watch.lock);
		err = MS_THREAD_JOIN(s.watch_thread, NULL);
		if (err) _exit(125); /* cannot let its stack context disappear */
		if (s.watch.timed_out) rc = -ETIMEDOUT;
	}
	pthread_cond_destroy(&s.watch.cond);
	pthread_mutex_destroy(&s.watch.lock);
	conn_ready = conn_eof = conn_terminal = false;
	return rc;
}

static int run_osend(void)
{
	bool mapped = !strcmp(o.mode, "mosend");
	bool matched_timing = o.tx_submit_policy != TX_SUB_LEGACY || o.tx_wait_policy != TX_WAIT_LEGACY;
	int fd, rc;
	char *buf = pattern_buf(obj_bytes());
	struct dp_range ranges[VEC_MAX];	/* --vec: what every send names (the library copies them) */
	struct dp_vframe vf = { .ranges = ranges, .n = o.vec };	/* every send of --vec: no frame, one vector */
	struct dp_vsend *prep = NULL;	/* --vec: the vector, staged once (not with --no-prepare) */
	struct dp_conn *c;
	struct ms_snapshot ms_before, ms_after;
	struct dp_counters timed_end;
	struct fb_snap done_snap;
	uint64_t end;
	unsigned int sq_actual, cq_actual;
	unsigned int round_staged = 0;
	char extra[2048] = "";

	tx_object_off = tx_object_len = 0;
	memset(&tx_named_reaps, 0, sizeof(tx_named_reaps));
	if (o.obj) {
		fb_xnames[X_OT_SIZE] = "finish_object_bytes";
		fb_xlevel |= 1u << X_OT_SIZE;
		fb_set(&ct.x[X_OT_SIZE], o.obj);
	}
	tx_named_reap_active = matched_timing;
	if (mapped) {
		dp_sender_open(true);
		rc = MS_SEED_RUN(buf);
		if (rc) {
			fprintf(stderr, "fb_uring mosend: seed setup: %s (%d)\n", strerror(-rc), rc);
			free(buf);
			return 1;
		}
		fd = sender_socket();
		dp_sender_conn(fd, &c);
	} else {
		fd = sender_socket();
		dp_start(fd, &c);
	}
	while (!conn_ready && !stop)
		reap(on_osend);
	/*
	 * The one copy: the buffer becomes a kernel object. distinct: --vec times, each object its
	 * own copy of the same buffer with a completion of its own. At most 64 creates, far below
	 * the library's 4096 requests and SQ entries, so -EBUSY would be a failure here too.
	 */
	if (!mapped) {
		for (unsigned int i = 0; i < obj_count(); i++) {
			rc = dp_create(dp, buf, (uint32_t)obj_bytes(), T_CREATE);
			if (rc)
				die("dp_create", rc);
		}
		while (n_created < obj_count() && !stop)
			reap(on_osend);
	}
	if (stop) die("sender setup interrupted", -EINTR);
	/* Every CREATE has completed, or ms_seed has joined its writer. Neither
	 * the send loop nor its fatal error paths need the source pattern now. */
	free(buf);
	/* same: all N the whole object; adjacent: N consecutive pieces of it; distinct: all of object i */
	for (unsigned int i = 0; i < o.vec; i++)
		ranges[i] = (struct dp_range){ .value = created[o.layout == LAY_DISTINCT ? i : 0],
					       .off = o.layout == LAY_ADJACENT ? (uint64_t)i * o.buf : 0,
					       .len = (uint32_t)o.buf };
	/*
	 * The ranges are the same for every send and the objects live until the loop is over, so the vector is staged once,
	 * before the first send: dp_vsend_prepare() checks the ranges, copies the frame and builds what the kernel is given for
	 * them, and every send is then dp_vsend_submit(). It holds a reference to each object, which the puts below do not
	 * disturb. --no-prepare is the old way, dp_sendv with its staging on every call.
	 */
	if (o.vec && !o.no_prepare) {
		rc = dp_vsend_prepare(c, &vf, &prep);
		if (rc)
			die("dp_vsend_prepare", rc);
	}
	rc = dp_ring_sizes(dp, &sq_actual, &cq_actual);
	if (rc)
		die("read effective ring sizes", rc);
	if (o.vec)
		snprintf(extra, sizeof(extra), " prepared=%d fixed=%d sq_entries_actual=%u cq_entries_actual=%u",
			 prep != NULL, dp_conn_fixed(c), sq_actual, cq_actual);
	else
		snprintf(extra, sizeof(extra), " fixed=%d sq_entries_actual=%u cq_entries_actual=%u",
			 dp_conn_fixed(c), sq_actual, cq_actual);
	if (mapped)
		ms_snapshot(&ms_before);
	if (mapped || matched_timing) {
		dp_counters(dp, &ms_start_counters);
		ms_timing = true;
		fb_set(&ct.x[X_ENTERS], 0);
		fb_set(&ct.x[X_SQES], 0);
		fb_set(&ct.x[X_CQES], 0);
	}
	memset(&tx_named_waits, 0, sizeof(tx_named_waits));
	tx_wait_active = o.tx_wait_policy != TX_WAIT_LEGACY;
	tx_effective(sq_actual, cq_actual, dp_conn_fixed(c), false, prep != NULL);
	if (o.obj) fb_object_contract("source", o.mode, o.obj, o.depth, "inflight-sends", "finish-current-object");
	fb_identity(o.mode, "start");
	fb_reporter_start(o.mode, &ct);
	end = fb_mono_ns() + (uint64_t)(o.secs * 1e9);
	for (;;) {
		bool timed = !stop && fb_mono_ns() < end;
		bool sending = timed || (!stop && o.obj && tx_object_off);

		/* A rounds/rolling-only run still uses the legacy interruptible
		 * reap; after stop it cannot wait for stalled sends to complete. */
		if (stop && inflight)
			die("sender interrupted with outstanding sends", -EINTR);
		if (o.tx_submit_policy == TX_SUB_ROUNDS && round_staged == o.depth && !inflight)
			round_staged = 0;
		while (sending && inflight < o.depth &&
		       (o.tx_submit_policy != TX_SUB_ROUNDS || round_staged < o.depth)) {
			struct dp_frame f = { .value = created[0], .len = (uint32_t)o.buf };

			if (o.obj) {
				if (!timed && f.len > o.obj - tx_object_off)
					f.len = (uint32_t)(o.obj - tx_object_off);
				tx_object_len = f.len;
			}

			/*
			 * --more: this pass is a batch. Every send but the one that fills
			 * the window holds its partial segment for the next (MSG_MORE), so
			 * a pass that completes ends on a push. dp_send can fail -EBUSY
			 * after a held send (request records or SQ full, at a --depth in
			 * the thousands); the pass then ends on that send and its tail
			 * stays held. That is safe: a send completes when its bytes are
			 * queued, not pushed, so reap() below still returns, and TCP holds
			 * back at most a sub-MSS tail and keeps sending full segments. The
			 * next pass that completes ends on a send without MSG_MORE, which
			 * pushes the tail; once sending is over shutdown(SHUT_WR) below
			 * does.
			 */
			f.more = o.more && (o.tx_submit_policy == TX_SUB_ROUNDS ? round_staged + 1 < o.depth : inflight + 1 < o.depth);
			/* --vec: the same send for N ranges, one OBJ_SEND (--more is an error with it) */
			rc = !o.vec ? dp_send(c, &f, T_SEND) : prep ? dp_vsend_submit(prep, T_SEND) : dp_sendv(c, &vf, T_SEND);
			if (rc == -EBUSY) {
				if (o.tx_submit_policy == TX_SUB_ROUNDS) tx_named_waits.round_staging_blocked = true;
				break;
			}
			if (rc)
				die(!o.vec ? "dp_send" : prep ? "dp_vsend_submit" : "dp_sendv", rc);
			inflight++;
			if (o.tx_submit_policy == TX_SUB_ROUNDS) round_staged++;
		}
		if (!sending && !inflight)
			break;
		tx_wait_request = o.tx_wait_policy == TX_WAIT_BATCH && inflight ? inflight : 1;
		reap(on_osend);
	}
	tx_wait_active = false;
	if (matched_timing) {
		dp_counters(dp, &timed_end);
		if (ms_counter_delta(&timed_end, &ms_start_counters))
			die("timed libdp counters reset", -ERANGE);
	}
	if (shutdown(dp_conn_fd(c), SHUT_WR)) {
		fprintf(stderr, "fb_uring %s: shutdown failed; refusing the run\n", o.mode);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=unknown failure_reason=shutdown\n", o.mode);
		return 1;
	}
	while (!conn_eof && !stop)
		reap(on_osend);
	if (o.obj && stop) {
		fprintf(stderr, "fb_uring %s: interrupted before EOF; refusing the run\n", o.mode);
		printf("object_failure mode=%s close_checked_rc=unknown failure_reason=interrupted\n", o.mode);
		return 1;
	}
	fb_reporter_stop();
	if (mapped) {
		publish();
		ms_timing = false;
		ms_snapshot(&ms_after);
		ms_report(&ms_before, &ms_after);
	}
	if (matched_timing) {
		ms_timing = false;
		fb_set(&ct.x[X_ENTERS], timed_end.enters);
		fb_set(&ct.x[X_SQES], timed_end.sqes);
		fb_set(&ct.x[X_CQES], timed_end.cqes);
	}
	tx_policy_extra(extra, sizeof(extra), &tx_named_waits);
	tx_wait_report(&tx_named_waits);
	done_snap = fb_snap_now(&ct);
	dp_vsend_free(prep);		/* before dp_close(): the library frees what is left, and says so */
	for (unsigned int i = 0; i < n_created; i++)
		dp_value_put(created[i]);
	rc = dp_conn_close(c);
	if (rc) {
		(void)dp_close_checked(dp);
		fprintf(stderr, "fb_uring %s: connection close failed (%d); refusing the run\n", o.mode, rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=close\n", o.mode, rc);
		return 1;
	}
	while (!conn_terminal)
		reap_phase(on_osend, true);
	rc = dp_close_checked(dp);
	tx_named_reap_active = false;
	if (rc || (o.obj && stop)) {
		fprintf(stderr, "fb_uring %s: close failed or was interrupted (%d); refusing the run\n", o.mode, rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=%s\n",
				  o.mode, rc, rc ? "close" : "interrupted");
		return 1;
	}
	fb_identity(o.mode, "end");
	fb_done_snapshot(o.mode, &done_snap, extra);
	if (matched_timing) tx_reap_report(&tx_named_reaps, true);
	return 0;
}

static unsigned int pending;
static bool skip_eof;

enum { OS_RING = 256 };
static struct {
	struct { uint64_t seq; bool live; } slot[OS_RING];
	uint64_t next_seq, first_eof, max_success_end, rx_next, tail;
	bool eof_seen, stat_pending, stat_done, stat_valid;
	int stat_error;
} os;

static void on_osink_obj(const struct dp_event *ev)
{
	uint64_t seq, off, end;
	unsigned int slot;

	if (ev->tag == T_OS_STAT) {
		if (!os.stat_pending) die("unexpected stream stat", -EPROTO);
		os.stat_pending = false;
		os.stat_done = true;
		if (ev->res || !(ev->flags & DP_EV_EOF)) {
			os.stat_error = ev->res ? ev->res : -ENODATA;
			return;
		}
		os.rx_next = ev->extra[0];
		if (os.rx_next < os.first_eof || os.rx_next - os.first_eof >= o.obj) {
			os.stat_error = -EPROTO;
			return;
		}
		os.tail = os.rx_next - os.first_eof;
		os.stat_valid = true;
		if (os.tail) {
			fb_add(&ct.x[X_OT_TAIL], os.tail);
			fb_add(&ct.x[X_OT_TAIL_ERRORS], 1);
			fb_add(&ct.bytes[0], os.tail);
		}
		return;
	}
	if ((ev->tag & 0xff) != T_SKIP || !pending)
		die("unexpected fixed discard completion", -EPROTO);
	seq = ev->tag >> 8;
	slot = (unsigned int)(seq % o.depth);
	if (!os.slot[slot].live || os.slot[slot].seq != seq || seq > UINT64_MAX / o.obj)
		die("duplicate fixed discard completion", -EPROTO);
	off = seq * o.obj;
	end = off + o.obj; /* checked before submission */
	os.slot[slot].live = false;
	pending--;
	if (ev->res == -ENODATA) {
		if (os.max_success_end > off) die("discard succeeded past EOF range", -EPROTO);
		if (!os.eof_seen || off < os.first_eof) os.first_eof = off;
		os.eof_seen = skip_eof = true;
		fb_add(&ct.x[X_OT_EOF_RANGES], 1);
		return;
	}
	if (ev->res != (int32_t)o.obj)
		die("fixed discard completion", ev->res < 0 ? ev->res : -EPROTO);
	if (os.eof_seen && end > os.first_eof) die("discard succeeded past EOF range", -EPROTO);
	if (end > os.max_success_end) os.max_success_end = end;
	fb_add(&ct.bytes[0], o.obj);
	fb_add(&ct.ops[0], 1);
}

static void on_osink(const struct dp_event *ev)
{
	if (o.obj) {
		on_osink_obj(ev);
		return;
	}
	if (ev->tag != T_SKIP)
		die("unexpected completion", -EPROTO);
	pending--;
	if (ev->res == -ENODATA) {	/* the range ran past EOF */
		skip_eof = true;
		return;
	}
	if (ev->res < 0)
		die("discard completion", ev->res);
	/* A single-shot discard covers one exact range. Never turn a zero,
	 * short or oversized completion into a successfully discarded unit. */
	if ((uint64_t)ev->res != o.chunk) {
		fprintf(stderr, "fb_uring osink: discard completion: %d of %zu bytes; refusing the run\n", ev->res, o.chunk);
		exit(1);
	}
	fb_add(&ct.bytes[0], (uint64_t)o.chunk);
	fb_add(&ct.ops[0], 1);
}

/* Neither discard nor cursor-status events transfer a value. Once the
 * measurement has stopped, only drain them; never count teardown as work. */
static void on_osink_drain(const struct dp_event *ev)
{
	unsigned int kind = (unsigned int)(ev->tag & 0xff);

	if (kind != T_SKIP && kind != T_OS_STAT)
		die("unexpected discard drain completion", -EPROTO);
}

static int run_osink(void)
{
	int fd = fb_accept_one(o.listen, o.dev), rc;
	struct dp_conn *c;
	uint64_t off = 0;
	uint64_t tcp_received = 0;
	unsigned int sq_actual, cq_actual;
	char extra[512];
	struct fb_snap done_snap;
	bool interrupted, valid, tail;
	int fixed, tcp_rc = 0;

	if (fd < 0 || fb_write_full(fd, "R", 1))
		return 1;
	dp_start(fd, &c);
	rc = dp_ring_sizes(dp, &sq_actual, &cq_actual);
	if (rc)
		die("read effective ring sizes", rc);
	while (!conn_ready && !stop)
		reap(on_osink);
	if (o.obj) fb_object_contract("sink", o.mode, o.obj, o.depth, "outstanding-ranges", "unknown");
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "start");
	if (o.obj) {
		fb_xnames[X_OT_SIZE] = "object_bytes";
		fb_xnames[X_OT_TAIL] = "tail_bytes";
		fb_xnames[X_OT_TAIL_ERRORS] = "tail_errors";
		fb_xnames[X_OT_EOF_RANGES] = "eof_ranges";
		fb_xlevel |= 1u << X_OT_SIZE;
		fb_set(&ct.x[X_OT_SIZE], o.obj);
	}
	fb_reporter_start(o.mode, &ct);
	for (;;) {
		while (!skip_eof && (o.obj || !conn_eof) && pending < o.depth) {
			uint64_t tag = T_SKIP;
			unsigned int slot = 0;
			size_t len = o.obj ? o.obj : o.chunk;

			if (o.obj) {
				if (os.next_seq > (UINT64_MAX >> 8) || off > UINT64_MAX - o.obj)
					die("fixed discard offset", -EOVERFLOW);
				slot = (unsigned int)(os.next_seq % o.depth);
				if (os.slot[slot].live) break;
				tag |= os.next_seq << 8;
			}
			rc = dp_skip(c, off, (uint32_t)len, tag);
			if (rc == -EBUSY)
				break;
			if (rc)
				die("dp_skip", rc);
			if (o.obj) {
				os.slot[slot].live = true;
				os.slot[slot].seq = os.next_seq++;
			}
			off += len;
			pending++;
		}
		if ((skip_eof || (!o.obj && conn_eof)) && !pending)
			break;
		if (stop)
			break;
		reap(on_osink);
	}
	if (o.obj && !stop && os.eof_seen && !pending) {
		if (fb_get(&ct.ops[0]) > UINT64_MAX / o.obj || fb_get(&ct.ops[0]) * o.obj != os.first_eof)
			die("fixed discard range gap", -EPROTO);
		while (!stop && !os.stat_done) {
			if (!os.stat_pending) {
				rc = dp_stream_stat(c, T_OS_STAT);
				if (rc && rc != -EBUSY) {
					os.stat_error = rc;
					os.stat_done = true;
					break;
				}
				if (!rc) os.stat_pending = true;
			}
			reap(on_osink);
		}
	}
	fb_reporter_stop();
	fixed = dp_conn_fixed(c);
	interrupted = stop != 0;
	valid = os.stat_valid;
	tail = os.tail != 0;
	if (o.obj) {
		struct tcp_info info = {0};
		socklen_t len = sizeof(info);

		/* This is the kernel TCP counter, not the OPAQUE stream cursor.
		 * Capture and print while the connection descriptor still exists. */
		if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len))
			tcp_rc = -errno;
		else if (len < offsetof(struct tcp_info, tcpi_bytes_received) + sizeof(info.tcpi_bytes_received))
			tcp_rc = -EPROTO;
		else
			tcp_received = info.tcpi_bytes_received;
		if (tcp_rc)
			printf("tcp_receipt mode=osink tcpi_bytes_received=unknown tcp_info_rc=%d\n", tcp_rc);
		else
			printf("tcp_receipt mode=osink tcpi_bytes_received=%llu tcp_info_rc=0\n",
			       (unsigned long long)tcp_received);
		if (fflush(stdout) && !tcp_rc)
			tcp_rc = -EIO;
	}
	if (o.obj)
		snprintf(extra, sizeof(extra), " fixed=%d sq_entries_actual=%u cq_entries_actual=%u terminal_kind=%s"
			 " rx_api=single unit_policy=exact unit_bytes=%zu depth=%u depth_class=%s pending_ranges=%u"
			 " tail_status=%s tail_source=receiver-stream-stat stat_rc=%d first_eof=%llu rx_next=%llu"
			 " tcpi_bytes_received=%llu close_checked_rc=0 failure_reason=%s",
			 fixed, sq_actual, cq_actual, interrupted ? "signal" : os.eof_seen && !pending ? "eof" : "unknown",
			 o.obj, o.depth, o.depth == 1 ? "single" : "pipelined", pending,
			 interrupted || !valid ? "unknown" : tail ? "error" : "none", os.stat_error,
			 (unsigned long long)os.first_eof, (unsigned long long)os.rx_next, (unsigned long long)tcp_received,
			 interrupted ? "interrupted" : !valid ? "unknown" : tail ? "tail" : "none");
	else
		snprintf(extra, sizeof(extra), " fixed=%d sq_entries_actual=%u cq_entries_actual=%u terminal_kind=%s"
			 " rx_api=single unit_policy=exact unit_bytes=%zu depth=%u pending_ranges=%u",
			 fixed, sq_actual, cq_actual, interrupted ? "signal" : (skip_eof || conn_eof) && !pending ? "eof" : "unknown",
			 o.chunk, o.depth, pending);
	done_snap = fb_snap_now(&ct);
	rc = dp_conn_close(c);
	if (rc) {
		(void)dp_close_checked(dp);
		fprintf(stderr, "fb_uring %s: connection close failed (%d); refusing the run\n", o.mode, rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=close\n", o.mode, rc);
		return 1;
	}
	while (!conn_terminal)
		reap_phase(on_osink_drain, true);
	rc = dp_close_checked(dp);
	if (rc || (o.obj && stop && !interrupted)) {
		fprintf(stderr, "fb_uring %s: close failed or was interrupted (%d); refusing the run\n", o.mode, rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=%s\n",
				  o.mode, rc, rc ? "close" : "interrupted");
		return 1;
	}
	if (o.obj && (tcp_rc || (valid && tcp_received != os.rx_next))) {
		fprintf(stderr, "fb_uring osink: TCP_INFO receipt unavailable or disagrees with stream cursor; refusing the run\n");
		printf("object_failure mode=osink close_checked_rc=0 failure_reason=%s\n",
		       tcp_rc ? "tcp_info" : "tcp_mismatch");
		return 1;
	}
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "end");
	fb_done_snapshot(o.mode, &done_snap, extra);
	return o.obj && (interrupted || !valid || tail) ? 1 : 0;
}

/* ---- urelay: io_uring RECV/SEND copy forwarder ---- */

#define UB 2
enum { B_FREE, B_RECV, B_FULL, B_SEND };

struct udir {
	int in, out, id;
	char *buf[UB];
	uint32_t len[UB];
	int st[UB];
	unsigned int rq, sq;		/* next buffer to receive into / send */
	bool recving, sending, eof, shut;
};

static void udir_pump(struct ring *r, struct udir *x)
{
	if (!x->recving && !x->eof && x->st[x->rq] == B_FREE) {
		struct io_uring_sqe *s = ring_sqe(r);

		if (s) {
			s->opcode = IORING_OP_RECV;
			s->fd = x->in;
			s->addr = (uintptr_t)x->buf[x->rq];
			s->len = (uint32_t)o.buf;
			s->user_data = (uint64_t)x->id << 8 | x->rq << 4 | 1;
			x->st[x->rq] = B_RECV;
			x->recving = true;
		}
	}
	if (!x->sending && x->st[x->sq] == B_FULL) {
		struct io_uring_sqe *s = ring_sqe(r);

		if (s) {
			s->opcode = IORING_OP_SEND;
			s->fd = x->out;
			s->addr = (uintptr_t)x->buf[x->sq];
			s->len = x->len[x->sq];
			s->msg_flags = MSG_WAITALL;
			s->user_data = (uint64_t)x->id << 8 | x->sq << 4 | 2;
			x->st[x->sq] = B_SEND;
			x->sending = true;
		}
	}
	if (x->eof && !x->shut && !x->sending && x->st[x->sq] != B_FULL) {
		shutdown(x->out, SHUT_WR);
		x->shut = true;
	}
}

static void urelay_done(const struct fb_snap *snapshot)
{
	char extra[64];

	/* This is also the length submitted in each RECV SQE, not --chunk. */
	snprintf(extra, sizeof(extra), " relay_buf_cap_actual=%zu", o.buf);
	fb_done_snapshot(o.mode, snapshot, extra);
}

/* Fixed-object relay: one assembly buffer and at most one I/O per direction.
 * A short send resumes the same buffer before another receive is posted. */
enum { UO_RECV = 1, UO_SEND = 2 };
enum { X_UO_TAIL0 = 3, X_UO_TAIL1, X_UO_TAILERR0, X_UO_TAILERR1, X_UO_SIZE };
struct uobj_dir {
	int in, out, id;
	char *buf;
	uint32_t used, sent, request;
	int active;
	bool eof, shut;
};

static uint32_t uobj_recv_cap(void)
{
	return (uint32_t)o.obj;
}

static int uobj_pump(struct ring *r, struct uobj_dir *x)
{
	struct io_uring_sqe *s;

	if (x->active || x->shut)
		return 0;
	if (x->eof && !x->used) {
		if (shutdown(x->out, SHUT_WR))
			return -errno;
		x->shut = true;
		return 0;
	}
	s = ring_sqe(r);
	if (!s)
		return 0; /* submit and retry after existing work completes */
	if (x->used == o.obj || x->eof) {
		x->active = UO_SEND;
		x->request = x->used - x->sent;
		s->opcode = IORING_OP_SEND;
		s->fd = x->out;
		s->addr = (uintptr_t)(x->buf + x->sent);
		s->msg_flags = MSG_WAITALL | MSG_NOSIGNAL;
	} else {
		x->active = UO_RECV;
		x->request = (uint32_t)o.obj - x->used;
		if (x->request > uobj_recv_cap()) x->request = uobj_recv_cap();
		s->opcode = IORING_OP_RECV;
		s->fd = x->in;
		s->addr = (uintptr_t)(x->buf + x->used);
	}
	s->len = x->request;
	s->user_data = (uint64_t)x->id << 8 | (unsigned int)x->active;
	return 0;
}

static int uobj_cqe(struct uobj_dir *x, const struct ring_event *ev)
{
	int kind = (int)(ev->tag & 0xff);

	if (ev->tag != ((uint64_t)x->id << 8 | (unsigned int)kind) ||
	    kind != x->active || !x->active || ev->flags)
		return -EPROTO;
	x->active = 0;
	if (ev->res < 0)
		return ev->res;
	if ((uint32_t)ev->res > x->request)
		return -EPROTO;
	if (kind == UO_RECV) {
		if (!ev->res) {
			x->eof = true;
			if (x->used) {
				fb_add(&ct.x[X_UO_TAIL0 + x->id], x->used);
				fb_add(&ct.x[X_UO_TAILERR0 + x->id], 1);
			}
		} else {
			x->used += (uint32_t)ev->res;
		}
		return 0;
	}
	if (kind != UO_SEND || !ev->res)
		return -EPROTO;
	x->sent += (uint32_t)ev->res;
	fb_add(&ct.bytes[x->id], (uint32_t)ev->res);
	if (x->sent == x->used) {
		if (!x->eof)
			fb_add(&ct.ops[x->id], 1);
		x->used = x->sent = 0;
	}
	return 0;
}

static int run_urelay_obj(void)
{
	int front = fb_accept_one(o.listen, o.dev), back, rc, close_rc;
	struct uobj_dir d[2];
	struct ring r;
	struct fb_snap done_snap;
	char ready, extra[160];
	bool interrupted;

	if (front < 0)
		return 1;
	back = fb_connect(o.connect, o.bind, o.bind_dev);
	if (back < 0 || fb_read_full(back, &ready, 1)) {
		fprintf(stderr, "fb_uring urelay: no READY byte from the server\n");
		return 1;
	}
	rc = ring_init(&r, 64, 0, 0);
	if (rc) die("ring_init", rc);
	d[0] = (struct uobj_dir){ .in = front, .out = back, .id = 0 };
	d[1] = (struct uobj_dir){ .in = back, .out = front, .id = 1 };
	for (int i = 0; i < 2; i++) {
		d[i].buf = malloc(o.obj);
		if (!d[i].buf) die("object buffer allocation", -ENOMEM);
	}
	fb_xnames[X_ENTERS] = "enters"; fb_xnames[X_SQES] = "sqes"; fb_xnames[X_CQES] = "cqes";
	fb_xnames[X_UO_TAIL0] = "tail_bytes0"; fb_xnames[X_UO_TAIL1] = "tail_bytes1";
	fb_xnames[X_UO_TAILERR0] = "tail_errors0"; fb_xnames[X_UO_TAILERR1] = "tail_errors1";
	fb_xnames[X_UO_SIZE] = "object_bytes";
	fb_xlevel |= 1u << X_UO_SIZE;
	fb_set(&ct.x[X_UO_SIZE], o.obj);
	fb_object_contract("middle", o.mode, o.obj, 1, "single-object-per-direction", "unknown");
	fb_reporter_start(o.mode, &ct);
	if (fb_write_full(front, "R", 1))
		return 1;
	while (!stop && !(d[0].shut && d[1].shut)) {
		struct ring_event ev;

		for (int i = 0; i < 2; i++) {
			rc = uobj_pump(&r, &d[i]);
			if (rc) die("object relay pump", rc);
		}
		if (d[0].shut && d[1].shut)
			break;
		rc = ring_submit(&r, 1);
		if (rc < 0 && rc != -EINTR && rc != -EBUSY && rc != -EAGAIN)
			die("io_uring_enter", rc);
		while (ring_peek(&r, &ev)) {
			unsigned int di = (unsigned int)(ev.tag >> 8);

			if (di > 1) die("object relay tag", -EPROTO);
			rc = uobj_cqe(&d[di], &ev);
			if (rc) die("object relay completion", rc);
		}
		fb_set(&ct.x[X_ENTERS], r.n_enters);
		fb_set(&ct.x[X_SQES], r.n_sqes);
		fb_set(&ct.x[X_CQES], r.n_cqes);
	}
	interrupted = stop || !d[0].shut || !d[1].shut;
	fb_reporter_stop();
	if (interrupted) {
		fprintf(stderr, "fb_uring urelay: interrupted with unretired work; resources retained until exit\n");
		printf("object_failure mode=urelay close_checked_rc=unknown failure_reason=interrupted\n");
		return 1;
	}
	snprintf(extra, sizeof(extra), " relay_buf_cap_actual=%zu object_policy=exact depth=1 window=%zu tail_status=%s",
		 (size_t)uobj_recv_cap(), o.obj, interrupted ? "unknown" :
		 fb_get(&ct.x[X_UO_TAILERR0]) || fb_get(&ct.x[X_UO_TAILERR1]) ? "error" : "none");
	done_snap = fb_snap_now(&ct);
	ring_exit(&r);
	close_rc = r.exit_error;
	if (close(front) && !close_rc) close_rc = -errno;
	if (close(back) && !close_rc) close_rc = -errno;
	if (close_rc) {
		fprintf(stderr, "fb_uring urelay: checked close failed (%d); refusing the run\n", close_rc);
		printf("object_failure mode=urelay close_checked_rc=%d failure_reason=close\n", close_rc);
		return 1;
	}
	free(d[0].buf); free(d[1].buf);
	fb_done_snapshot(o.mode, &done_snap, extra);
	return fb_get(&ct.x[X_UO_TAILERR0]) || fb_get(&ct.x[X_UO_TAILERR1]) ? 1 : 0;
}

static int run_urelay(void)
{
	int front, back, rc, close_rc;
	struct udir d[2];
	struct ring r;
	struct fb_snap done_snap;
	char ready;

	if (o.obj)
		return run_urelay_obj();
	front = fb_accept_one(o.listen, o.dev);
	if (front < 0)
		return 1;
	back = fb_connect(o.connect, o.bind, o.bind_dev);
	if (back < 0 || fb_read_full(back, &ready, 1)) {
		fprintf(stderr, "fb_uring urelay: no READY byte from the server\n");
		return 1;
	}
	rc = ring_init(&r, 64, 0, 0);
	if (rc)
		die("ring_init", rc);
	d[0] = (struct udir){ .in = front, .out = back, .id = 0 };
	d[1] = (struct udir){ .in = back, .out = front, .id = 1 };
	for (int i = 0; i < 2; i++)
		for (int j = 0; j < UB; j++)
			d[i].buf[j] = pattern_buf(o.buf);
	fb_xnames[X_ENTERS] = "enters";
	fb_xnames[X_SQES] = "sqes";
	fb_xnames[X_CQES] = "cqes";
	fb_reporter_start(o.mode, &ct);
	if (fb_write_full(front, "R", 1))
		return 1;
	while (!stop && !(d[0].shut && d[1].shut)) {
		struct ring_event ev;

		udir_pump(&r, &d[0]);
		udir_pump(&r, &d[1]);
		/* The final EOF can make both pumps shut down without staging an
		 * SQE. Waiting for a completion now would block forever on an
		 * otherwise drained relay, and no done record would be emitted. */
		if (d[0].shut && d[1].shut)
			break;
		rc = ring_submit(&r, 1);
		if (rc < 0 && rc != -EINTR && rc != -EBUSY && rc != -EAGAIN)
			die("io_uring_enter", rc);
		while (ring_peek(&r, &ev)) {
			struct udir *x = &d[(ev.tag >> 8) & 1];
			unsigned int b = (ev.tag >> 4) & 0xf;

			if ((ev.tag & 0xf) == 1) {
				x->recving = false;
				if (ev.res < 0)
					die("recv completion", ev.res);
				if (!ev.res) {
					x->eof = true;
					x->st[b] = B_FREE;
					continue;
				}
				x->len[b] = (uint32_t)ev.res;
				x->st[b] = B_FULL;
				x->rq = (x->rq + 1) % UB;
			} else {
				x->sending = false;
				if (ev.res != (int32_t)x->len[b])
					die("send completion", ev.res < 0 ? ev.res : -EPROTO);
				x->st[b] = B_FREE;
				x->sq = (x->sq + 1) % UB;
				fb_add(&ct.bytes[x->id], (uint64_t)ev.res);
				fb_add(&ct.ops[x->id], 1);
			}
		}
		fb_set(&ct.x[X_ENTERS], r.n_enters);
		fb_set(&ct.x[X_SQES], r.n_sqes);
		fb_set(&ct.x[X_CQES], r.n_cqes);
	}
	fb_reporter_stop();
	if (stop || !d[0].shut || !d[1].shut) {
		fprintf(stderr, "fb_uring urelay: interrupted with unretired work; resources retained until exit\n");
		return 1;
	}
	done_snap = fb_snap_now(&ct);
	ring_exit(&r);
	close_rc = r.exit_error;
	if (close(front) && !close_rc) close_rc = -errno;
	if (close(back) && !close_rc) close_rc = -errno;
	if (close_rc) {
		fprintf(stderr, "fb_uring urelay: checked close failed (%d); refusing the run\n", close_rc);
		return 1;
	}
	for (int i = 0; i < 2; i++) for (int j = 0; j < UB; j++) free(d[i].buf[j]);
	urelay_done(&done_snap);
	return 0;
}

/* ---- zcsink: IORING_OP_RECV_ZC in MAIO mode ---- */

enum {
	ZC_SQ = 8,		/* SQ entries: the request and its cancel */
	ZC_CQ = 4096,		/* CQ entries: a call posts one CQE per fragment, and a full CQ ends the request with -ENOSPC */
	ZC_NO_PROGRESS_MAX = 8,	/* fail instead of endlessly rearming an exhausted area or CQ */
};

/* The instance (libdp/maio.h: the registration and the two mappings) and the one request a zcsink keeps on it. */
static struct {
	struct ring r;
	struct maio m;				/* the receive area, the refill ring and the kernel's counters */
	struct dp_maio_stat window_base;
	bool window_base_valid;
	unsigned int rq_next, rq_pub, rq_head_seen;	/* the tail to publish, the tail published, the head as last read */
	bool live;				/* a RECV_ZC request is posted and has not ended */
	bool cancelling, cancel_pending, eof;	/* cancel posted/retired; EOF came */
	bool progress;				/* data came since the last request was posted */
	int last_res;				/* how the last request ended */
	uint64_t req_bytes;			/* bytes of the request in flight (--chunk) */
	uint32_t req_limit;			/* this request's exact byte limit, 0 for unlimited */
	unsigned int no_progress;		/* consecutive pressure completions without data */
	uint64_t no_progress_events;		/* cumulative: the consecutive count may reset */
	uint64_t voff;				/* bytes of the stream so far (--verify) */
	uint64_t bytes, cqes, rearms, flushes;
	uint64_t refills_posted, peak_held_refs;
	uint64_t enospc_finals, enomem_finals;
	struct fb_counters cq_watch_counters;	/* separate from the overlapping OBJ counter slots */
	bool cq_overflowing, cq_lost;
	struct fb_obj_frag frag;
} zc;
static void (*zc_extra)(void);			/* keys a program adds to its zcrx line, before it ends (zcrelay) */

/*
 * Sink verification (--verify), the check of fb sink --verify (fb.c, "Sink verification"): every
 * source fills its buffer with b[i] = (char)i and every buffer is a multiple of 256 bytes, so byte
 * k of the stream is (uint8_t)k. vtab[j] is (uint8_t)j, so the bytes expected at stream offset off
 * are vtab + (off & 255). A chunk is compared with memcmp() in segments of up to VSEG bytes, and
 * only a segment that differs is looked at byte by byte. verify_bad counts the mismatching bytes,
 * verify_first, a level, is the stream offset of the first one, -1 until there is one.
 */
#define VSEG	4096

static unsigned char vtab[VSEG + 256] __attribute__((aligned(64)));

static void verify_init(void)
{
	for (size_t j = 0; j < sizeof(vtab); j++)
		vtab[j] = (unsigned char)j;
	fb_xnames[X_VBAD] = "verify_bad";
	fb_xnames[X_VFIRST] = "verify_first";
	fb_xlevel |= 1u << X_VFIRST;
	fb_set(&ct.x[X_VFIRST], (uint64_t)-1);
}

/* Check the n bytes of p that begin at stream offset off. */
static void verify(const unsigned char *p, size_t n, uint64_t off)
{
	while (n) {
		size_t seg = n < VSEG ? n : VSEG, j;
		const unsigned char *want = vtab + (off & 255);

		if (memcmp(p, want, seg)) {
			uint64_t bad = 0;

			if (fb_get(&ct.x[X_VFIRST]) == (uint64_t)-1) {
				for (j = 0; p[j] == want[j]; j++)
					;
				fb_set(&ct.x[X_VFIRST], off + j);
				fprintf(stderr, "fb_uring %s: verify: stream byte %llu is 0x%02x, expected 0x%02x\n",
					o.mode, (unsigned long long)(off + j), (unsigned)p[j], (unsigned)want[j]);
			}
			for (j = 0; j < seg; j++)
				bad += p[j] != want[j];
			fb_add(&ct.x[X_VBAD], bad);
		}
		p += seg;
		off += seg;
		n -= seg;
	}
}

struct oe_watch { struct ms_watch w; uint64_t deadline; };
static void *oe_watchdog(void *arg)
{
	struct oe_watch *g = arg;
	struct timespec until = { .tv_sec = g->deadline / 1000000000ULL,
		.tv_nsec = g->deadline % 1000000000ULL };
	int rc = 0;
	pthread_mutex_lock(&g->w.lock);
	while (!g->w.done && !rc) rc = pthread_cond_timedwait(&g->w.cond, &g->w.lock, &until);
	if (!g->w.done) {
		static const char msg[] = "fb_uring receive: hard deadline; retaining potentially live memory, no successful result\n";
		ssize_t n = write(STDERR_FILENO, msg, sizeof(msg) - 1);
		(void)n;
		_exit(124);
	}
	pthread_mutex_unlock(&g->w.lock);
	return NULL;
}

/* Copying multishot receive. Non-incremental provided buffers are returned
 * exactly once per CQE, after verification. The ring and payload storage live
 * until the receive and any cancellation have both terminated. */
enum { US_GROUP = 1, US_MAX_BUFS = 64, US_MAX_MEM = 64 << 20 };
struct usink {
	struct ring r;
	struct io_uring_buf_ring *br;
	unsigned char *data;
	unsigned int nbuf;
	uint16_t tail;
	uint64_t off;
	int error;
	bool live, cancel_pending, cancelling, eof, failed;
	struct fb_rx_window *window;
};

static void us_put(struct usink *u, unsigned int id)
{
	struct io_uring_buf *b = &u->br->bufs[u->tail & (u->nbuf - 1)];

	b->addr = (uintptr_t)(u->data + id * o.chunk);
	b->len = (uint32_t)o.chunk;
	b->bid = id;
	/* resv of entry zero overlaps the published tail. */
	__atomic_store_n(&u->br->tail, ++u->tail, __ATOMIC_RELEASE);
}

static int us_arm(struct usink *u, int fd)
{
	struct io_uring_sqe *s = ring_sqe(&u->r);

	if (!s)
		return -EBUSY;
	s->opcode = IORING_OP_RECV;
	s->fd = o.no_fixed ? fd : 0;
	s->flags = IOSQE_BUFFER_SELECT | (o.no_fixed ? 0 : IOSQE_FIXED_FILE);
	s->ioprio = IORING_RECV_MULTISHOT;
	s->buf_group = US_GROUP;
	s->user_data = T_URECV;
	u->live = true;
	return 0;
}

static int us_cancel(struct usink *u)
{
	struct io_uring_sqe *s = ring_sqe(&u->r);

	if (!s)
		return -EBUSY;
	s->opcode = IORING_OP_ASYNC_CANCEL;
	s->fd = -1;
	s->addr = T_URECV;
	s->user_data = T_UCANCEL;
	u->cancelling = u->cancel_pending = true;
	return 0;
}

/* Handle positive final CQEs as well as intermediate ones. A buffer may
 * accompany EOF or an error too: return it even when no bytes were read. */
static void us_cqe(struct usink *u, const struct ring_event *ev)
{
	unsigned int id = ev->flags >> IORING_CQE_BUFFER_SHIFT;
	bool buffer = ev->flags & IORING_CQE_F_BUFFER;
	bool more = ev->flags & IORING_CQE_F_MORE;

	if (ev->tag == T_UCANCEL) {
		if (!u->cancel_pending || (ev->res != 0 && ev->res != -ENOENT && ev->res != -EALREADY))
			u->failed = true;
		u->cancel_pending = false;
		return;
	}
	if (ev->tag != T_URECV || !u->live) {
		u->failed = true;
		return;
	}
	if ((buffer && id >= u->nbuf) || (ev->res > 0 && (!buffer || (size_t)ev->res > o.chunk)) ||
	    (ev->flags & IORING_CQE_F_BUF_MORE)) {
		u->failed = true;
	} else if (buffer) {
		if (ev->res > 0) {
			if (u->window && u->off > UINT64_MAX - (unsigned int)ev->res) {
				u->failed = true; u->error = -EOVERFLOW;
			} else {
				if (o.verify) verify(u->data + id * o.chunk, (size_t)ev->res, u->off);
				u->off += (unsigned int)ev->res;
				if (u->window) fb_rx_count(u->window, (unsigned int)ev->res, 1);
				fb_add(&ct.bytes[0], (unsigned int)ev->res);
				fb_add(&ct.ops[0], 1);
			}
		}
		us_put(u, id);
	}
	if (!more) {
		u->live = false;
		if (!ev->res)
			u->eof = true;
		else if (ev->res < 0 && ev->res != -ENOBUFS &&
			 !(ev->res == -ECANCELED && u->cancelling) &&
			 !(ev->res == -EINTR && stop)) {
			u->error = ev->res;
			u->failed = true;
		}
	} else if (ev->res <= 0) {
		u->failed = true;
	}
	if (u->eof && u->window && fb_mono_ns() < u->window->cutoff) {
		u->error = -ENODATA; u->failed = true;
	}
}

/* Relative timeout closes the signal-before-enter race without requiring the
 * newer ABS_TIMER ABI. It also drives DEFER_TASKRUN. */
static int us_wait(struct ring *r)
{
	struct __kernel_timespec ts = { .tv_nsec = 100000000 };
	struct io_uring_getevents_arg arg = { .ts = (uintptr_t)&ts };
	long rc = syscall(__NR_io_uring_enter, r->fd, ring_sq_pending(r), 1,
			  IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
	r->n_enters++;
	return rc < 0 ? -errno : (int)rc;
}

/* The same atomic mask/stop protocol as libdp's legacy interruptible wait.
 * The owner-directed monotonic timer cannot be lost before enter. */
static int rx_ring_wait(struct ring *r)
{
	sigset_t all, original;
	sigfillset(&all);
	if (sigprocmask(SIG_BLOCK, &all, &original)) return -errno;
	int rc = -EINTR;
	if (!fb_rx_wake && !stop) {
		long n = syscall(__NR_io_uring_enter, r->fd, ring_sq_pending(r), 1,
			IORING_ENTER_GETEVENTS, &original, _NSIG / 8);
		rc = n < 0 ? -errno : (int)n;
		r->n_enters++;
	}
	if (sigprocmask(SIG_SETMASK, &original, NULL)) return -errno;
	return rc;
}

static int rx_ready(int fd)
{
	struct timeval timeout = { .tv_sec = 5 };
	if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) return -errno;
	/* Receive is ALREADY armed: never put an A/control byte in its incoming
	 * stream or race an ordinary recv against the collector/multishot arm.
	 * Source waits for both reverse-direction R and G before payload. */
	if (fb_write_full(fd, "R", 1)) return -EPROTO;
	return 0;
}

static int run_usink(void)
{
	struct usink u = { .r.fd = -1 };
	struct fb_snap done_snap;
	struct fb_rx_window window = { .unit = (uint32_t)o.chunk };
	struct oe_watch guard = { .w.lock = PTHREAD_MUTEX_INITIALIZER,
		.deadline = fb_mono_ns() + (uint64_t)o.compare_ms * 1000000 + 30000000000ULL };
	pthread_t watchdog;
	bool watch_started = false;
	struct io_uring_buf_reg reg = { .bgid = US_GROUP };
	struct ring_event ev;
	int fd = -1, rc, result = 1;
	unsigned int sq_actual = 0, cq_actual = 0, setup_flags = 0;
	bool registered = false, reporting = false, unsafe = false;
	uint64_t cancel_deadline = 0;
	char extra[256];
	if (o.compare_ms) {
		if (ms_watch_init(&guard.w) || pthread_create(&watchdog, NULL, oe_watchdog, &guard)) return 1;
		watch_started = true;
	}

	u.nbuf = US_MAX_BUFS;
	while (u.nbuf > 1 && o.chunk > US_MAX_MEM / u.nbuf)
		u.nbuf /= 2;
	u.data = malloc(o.chunk * u.nbuf);
	if (!u.data || posix_memalign((void **)&u.br, (size_t)sysconf(_SC_PAGESIZE),
				       (size_t)sysconf(_SC_PAGESIZE))) {
		fprintf(stderr, "fb_uring usink: buffer allocation failed\n");
		goto out;
	}
	memset(u.br, 0, (size_t)sysconf(_SC_PAGESIZE));
	rc = ring_init(&u.r, o.sq_entries ? o.sq_entries : 64, o.cq_entries, 0);
	if (rc < 0) { fprintf(stderr, "fb_uring usink: ring_init: %s\n", strerror(-rc)); goto out; }
	if (!u.r.cq_overflow) {
		fprintf(stderr, "fb_uring usink: CQ dropped counter unavailable\n");
		goto out;
	}
	sq_actual = u.r.sq_entries;
	cq_actual = u.r.cq_entries;
	setup_flags = u.r.p.flags;
	reg.ring_addr = (uintptr_t)u.br;
	reg.ring_entries = u.nbuf;
	rc = ring_register(&u.r, IORING_REGISTER_PBUF_RING, &reg, 1);
	if (rc < 0) { fprintf(stderr, "fb_uring usink: register provided buffers: %s\n", strerror(-rc)); goto out; }
	registered = true;
	for (unsigned int i = 0; i < u.nbuf; i++)
		us_put(&u, i);
	accepting = 1;
	if (stop) goto out;
	fd = fb_accept_one(o.listen, o.dev);
	accepting = 0;
	if (fd < 0) goto out;
	if (!o.no_fixed) {
		rc = ring_register(&u.r, IORING_REGISTER_FILES, &fd, 1);
		if (rc < 0) { fprintf(stderr, "fb_uring usink: register socket: %s\n", strerror(-rc)); goto out; }
	}
	if (!o.compare_ms && fb_write_full(fd, "R", 1)) goto out;
	if (o.verify) verify_init();
	fb_xnames[X_ENTERS] = "enters"; fb_xnames[X_SQES] = "sqes"; fb_xnames[X_CQES] = "cqes";
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "start");
	fb_reporter_start(o.mode, &ct);
	reporting = true;
	if (us_arm(&u, fd)) { u.failed = true; goto finished; }
	if (o.compare_ms) {
		u.window = &window;
		rc = ring_submit(&u.r, 0); /* arm before READY; source waits for G */
		if (rc < 0 || ring_sq_pending(&u.r) || ring_cq_dropped(&u.r) ||
		    (rc = rx_ready(fd)) || (rc = fb_rx_begin(&window, o.compare_ms)) || fb_write_full(fd, "G", 1)) {
			u.error = rc < 0 ? rc : -EIO; u.failed = true;
		}
		printf("receive_config mode=usink sq=%u cq=%u cqe_bytes=%u fixed=%u provided_buffers=%u setup_flags=%u\n",
		       sq_actual, cq_actual, setup_flags & IORING_SETUP_CQE32 ? 32u : 16u, !o.no_fixed, u.nbuf, setup_flags);
	}
	for (;;) {
		bool incomplete_submit;
		if (o.compare_ms && window.start) {
			if (fb_rx_boundary(&window)) { u.failed = true; u.error = window.error; }
			if (fb_mono_ns() >= window.cutoff + 5000000000ULL) { u.failed = true; u.error = -ETIMEDOUT; }
		}

		if (ring_cq_dropped(&u.r)) goto cq_lost;
		if ((stop || u.failed) && u.live && !u.cancelling) {
			if (us_cancel(&u)) { u.failed = unsafe = true; break; }
			cancel_deadline = fb_mono_ns() + 5000000000ULL;
			if (o.compare_ms && window.timer_live && fb_rx_alarm(&window, cancel_deadline)) { unsafe = true; break; }
		}
		if (cancel_deadline && (u.live || u.cancel_pending) && fb_mono_ns() >= cancel_deadline) {
			fprintf(stderr, "fb_uring usink: cancellation did not drain\n");
			u.failed = unsafe = true; break;
		}
		if (!u.live && !u.cancel_pending) {
			if (stop || u.failed || u.eof) break;
			if (us_arm(&u, fd)) { u.failed = true; break; }
		}
		rc = o.compare_ms && window.timer_live ? rx_ring_wait(&u.r) : us_wait(&u.r);
		/* A positive submission count can mask an EBADR wait result. */
		if (rc == -EBADR || ring_cq_dropped(&u.r)) goto cq_lost;
		if (rc < 0 && rc != -ETIME && rc != -EINTR && rc != -EAGAIN && rc != -EBUSY) {
			fprintf(stderr, "fb_uring usink: io_uring_enter: %s\n", strerror(-rc));
			u.failed = unsafe = true; break;
		}
		/* Observe the SQ before CQ dispatch can stage the next round. */
		incomplete_submit = ring_sq_pending(&u.r) != 0;
		while (ring_peek(&u.r, &ev)) {
			if (ring_cq_dropped(&u.r)) goto cq_lost;
			us_cqe(&u, &ev);
		}
		if (ring_cq_dropped(&u.r)) goto cq_lost;
		if (incomplete_submit) {
			fprintf(stderr, "fb_uring usink: partial submission; refusing the run\n");
			u.error = -EIO;
			u.failed = unsafe = true; break;
		}
		fb_set(&ct.x[X_ENTERS], u.r.n_enters); fb_set(&ct.x[X_SQES], u.r.n_sqes); fb_set(&ct.x[X_CQES], u.r.n_cqes);
	}
	if (ring_cq_dropped(&u.r)) goto cq_lost;
	goto finished;

cq_lost:
	/* A dropped receive or cancel CQE makes both counts and buffer ownership
	 * unknowable. Do not recycle, unregister or free potentially live memory. */
	fprintf(stderr, "fb_uring usink: CQE lost; byte accounting invalid (-EBADR)\n");
	u.error = -EBADR;
	u.failed = unsafe = true;
finished:
	if (u.failed) {
		if (u.error)
			fprintf(stderr, "fb_uring usink: receive completion: %s (%d)\n", strerror(-u.error), u.error);
		else
			fprintf(stderr, "fb_uring usink: invalid or failed receive/cancel completion\n");
	}
	result = u.failed || unsafe ? 1 : 0;
	if (!result) {
		fb_reporter_stop(); reporting = false;
	}
out:
	accepting = 0;
	if (reporting) { fb_reporter_stop(); reporting = false; }
	if (!result) done_snap = fb_snap_now(&ct);
	if (registered && !unsafe && ring_cq_dropped(&u.r)) goto cq_lost;
	if (registered && !unsafe) {
		reg.ring_addr = 0;
		reg.ring_entries = 0;
		rc = ring_register(&u.r, IORING_UNREGISTER_PBUF_RING, &reg, 1);
		if (rc < 0) { fprintf(stderr, "fb_uring usink: unregister provided buffers: %s\n", strerror(-rc)); result = 1; unsafe = true; }
	}
	if (!unsafe && u.r.fd >= 0 && u.r.cq_overflow && ring_cq_dropped(&u.r)) goto cq_lost;
	if (u.r.fd >= 0) { ring_exit(&u.r); if (u.r.exit_error) { result = 1; unsafe = true; } }
	if (fd >= 0 && close(fd)) result = 1;
	if (o.compare_ms) {
		if (window.start && fb_rx_end(&window)) { result = 1; if (!u.error) u.error = window.error; }
		fb_rx_abort(&window);
		if (!result && getenv("FB_RUN_NONCE")) fb_identity(o.mode, "end");
		fb_rx_report("usink", &window, result ? (u.error ? u.error : -EIO) : 0,
			     u.eof && !unsafe, u.off, 0);
	} else if (!result) {
		if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "end");
		snprintf(extra, sizeof(extra), " fixed=%d rx_api=multishot unit_policy=cap unit_bytes=%zu"
			 " sq_entries_actual=%u cq_entries_actual=%u ring_setup_flags=%u cqe_bytes=%u"
			 " provided_buffer_ring=1 provided_buffers=%u terminal_kind=%s",
			 !o.no_fixed, o.chunk, sq_actual, cq_actual, setup_flags,
			 setup_flags & IORING_SETUP_CQE32 ? 32u : 16u, u.nbuf, u.eof ? "eof" : stop ? "signal" : "unknown");
		fb_done_snapshot(o.mode, &done_snap, extra);
	}
	/* On an enter failure the kernel may still own the request. Do not reuse
	 * its memory; process exit tears down the address space. */
	if (!unsafe) { free(u.br); free(u.data); }
	if (watch_started) {
		pthread_mutex_lock(&guard.w.lock); guard.w.done = true; pthread_cond_signal(&guard.w.cond); pthread_mutex_unlock(&guard.w.lock);
		pthread_join(watchdog, NULL); pthread_cond_destroy(&guard.w.cond); pthread_mutex_destroy(&guard.w.lock);
	}
	return result;
}

/* R2: a finite round of ordered single-shot RECVs, not a multishot or pbuf
 * ring. HARDLINK keeps later receives ordered even after a cap-sized short
 * positive result; completion accounting does not assume every result is U. */
enum { US_SINGLE_MAX = 32, US_SINGLE_RECV = 0x10000, US_SINGLE_CANCEL = 0x20000 };
struct usingle_slot { bool live, cancel_sent, cancel_pending; };
struct usingle {
	struct ring r;
	unsigned char *data;
	struct usingle_slot slot[US_SINGLE_MAX];
	unsigned int live, cancels, next;
	uint64_t bytes, partial, data_cqes, terminal_cqes, shorts, rounds;
	int error;
	bool eof, failed, cancelling;
};

static int usingle_arm(struct usingle *u, int fd)
{
	if (u->live || u->cancels || ring_sq_pending(&u->r) || o.depth > u->r.sq_entries)
		return -EBUSY;
	u->next = 0;
	for (unsigned int i = 0; i < o.depth; i++) {
		struct io_uring_sqe *s = ring_sqe(&u->r);

		if (!s)
			return -EBUSY; /* caller must not submit a partially built chain */
		s->opcode = IORING_OP_RECV;
		s->fd = o.no_fixed ? fd : 0;
		s->flags = (o.no_fixed ? 0 : IOSQE_FIXED_FILE) | (i + 1 < o.depth ? IOSQE_IO_HARDLINK : 0);
		s->addr = (uintptr_t)(u->data + (size_t)i * o.chunk);
		s->len = (uint32_t)o.chunk;
		s->msg_flags = o.us_unit_policy == US_UNIT_EXACT ? MSG_WAITALL : 0;
		s->user_data = US_SINGLE_RECV + i;
		u->slot[i] = (struct usingle_slot){ .live = true };
		u->live++;
	}
	u->rounds++;
	return 0;
}

/* Submit cancellations by unique receive tag; a slot is never rearmed until
 * the whole round and all cancel CQEs have drained. */
static void usingle_cancel(struct usingle *u)
{
	u->cancelling = true;
	for (unsigned int i = 0; i < o.depth; i++) {
		struct io_uring_sqe *s;

		if (!u->slot[i].live)
			continue;
		/* A later HARDLINK request may not be cancelable until its
		 * predecessor completes. Cancel and drain the earliest live slot
		 * first, then advance through the chain. */
		if (u->slot[i].cancel_sent)
			return;
		s = ring_sqe(&u->r);
		if (!s)
			return;
		s->opcode = IORING_OP_ASYNC_CANCEL;
		s->fd = -1;
		s->addr = US_SINGLE_RECV + i;
		s->user_data = US_SINGLE_CANCEL + i;
		u->slot[i].cancel_sent = u->slot[i].cancel_pending = true;
		u->cancels++;
		return;
	}
}

static void usingle_cqe(struct usingle *u, const struct ring_event *ev)
{
	unsigned int id;

	if (ev->tag >= US_SINGLE_CANCEL && ev->tag < US_SINGLE_CANCEL + o.depth) {
		id = (unsigned int)(ev->tag - US_SINGLE_CANCEL);
		if (!u->slot[id].cancel_pending || ev->flags ||
		    (ev->res != 0 && ev->res != -ENOENT && ev->res != -EALREADY))
			u->failed = true;
		else {
			u->slot[id].cancel_pending = false;
			u->cancels--;
			/* The link may not have started yet, or its CQE may be in
			 * flight. Retry until either the receive CQE or a cancel wins. */
			if (ev->res == -ENOENT || ev->res == -EALREADY)
				u->slot[id].cancel_sent = false;
		}
		return;
	}
	if (ev->tag < US_SINGLE_RECV || ev->tag >= US_SINGLE_RECV + o.depth) {
		u->failed = true;
		return;
	}
	id = (unsigned int)(ev->tag - US_SINGLE_RECV);
	if (!u->slot[id].live) {
		u->failed = true;
		return;
	}
	u->slot[id].live = false;
	u->live--;
	/* A normal single RECV can report SOCK_NONEMPTY without becoming
	 * multishot or selecting a buffer. */
	if ((ev->flags & ~IORING_CQE_F_SOCK_NONEMPTY) || id != u->next || ev->res > (int32_t)o.chunk) {
		fprintf(stderr, "fb_uring usink: invalid single completion slot=%u expected=%u res=%d flags=%#x\n",
			id, u->next, ev->res, ev->flags);
		u->failed = true;
		return;
	}
	u->next++;
	if (ev->res > 0) {
		uint64_t n = (unsigned int)ev->res;

		if (u->eof || UINT64_MAX - u->bytes < n) {
			u->failed = true;
			return;
		}
		if (o.verify)
			verify(u->data + (size_t)id * o.chunk, n, u->bytes);
		u->bytes += n;
		u->data_cqes++;
		if (n < o.chunk) u->shorts++;
		if (o.us_unit_policy == US_UNIT_CAP) {
			fb_add(&ct.bytes[0], n);
			fb_add(&ct.ops[0], 1);
		} else {
			uint64_t complete;

			/* Preserve a positive-short prefix across subsequent CQEs.
			 * Only whole units are reported as completed work. */
			u->partial += n;
			complete = u->partial / o.chunk;
			u->partial %= o.chunk;
			fb_add(&ct.bytes[0], complete * o.chunk);
			fb_add(&ct.ops[0], complete);
		}
		return;
	}
	u->terminal_cqes++;
	if (!ev->res)
		u->eof = true;
	else if (!(ev->res == -ECANCELED && u->cancelling) && !(ev->res == -EINTR && stop)) {
		u->error = ev->res;
		u->failed = true;
	}
}

static int run_usink_single(void)
{
	struct usingle u = { .r.fd = -1 };
	struct fb_snap done_snap;
	struct ring_event ev;
	int fd = -1, rc, result = 1;
	bool reporting = false, unsafe = false;
	uint64_t cancel_deadline = 0;
	char extra[512];

	u.data = malloc(o.chunk * o.depth);
	if (!u.data) { fprintf(stderr, "fb_uring usink: buffer allocation failed\n"); goto out; }
	rc = ring_init(&u.r, o.sq_entries ? o.sq_entries : 64, o.cq_entries, 0);
	if (rc < 0) { fprintf(stderr, "fb_uring usink: ring_init: %s\n", strerror(-rc)); goto out; }
	if (!u.r.cq_overflow) {
		fprintf(stderr, "fb_uring usink: CQ dropped counter unavailable\n");
		goto out;
	}
	accepting = 1;
	if (stop) goto out;
	fd = fb_accept_one(o.listen, o.dev);
	accepting = 0;
	if (fd < 0) goto out;
	if (!o.no_fixed) {
		rc = ring_register(&u.r, IORING_REGISTER_FILES, &fd, 1);
		if (rc < 0) { fprintf(stderr, "fb_uring usink: register socket: %s\n", strerror(-rc)); goto out; }
	}
	if (fb_write_full(fd, "R", 1)) goto out;
	if (o.verify) verify_init();
	fb_xnames[X_ENTERS] = "enters"; fb_xnames[X_SQES] = "sqes"; fb_xnames[X_CQES] = "cqes";
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "start");
	fb_reporter_start(o.mode, &ct);
	reporting = true;
	for (;;) {
		if (ring_cq_dropped(&u.r)) goto cq_lost;
		if ((stop || u.failed) && (u.live || u.cancels)) {
			if (!cancel_deadline) cancel_deadline = fb_mono_ns() + 5000000000ULL;
			usingle_cancel(&u);
		}
		if (cancel_deadline && (u.live || u.cancels) && fb_mono_ns() >= cancel_deadline) {
			fprintf(stderr, "fb_uring usink: single-shot cancellation did not drain live=%u cancels=%u\n", u.live, u.cancels);
			u.failed = unsafe = true;
			break;
		}
		if (!u.live && !u.cancels) {
			if (stop || u.failed || u.eof) break;
			if (usingle_arm(&u, fd)) { u.failed = unsafe = true; break; }
		}
		rc = us_wait(&u.r);
		/* A positive submission count can mask an EBADR wait result. */
		if (rc == -EBADR || ring_cq_dropped(&u.r)) goto cq_lost;
		if (rc < 0 && rc != -ETIME && rc != -EINTR && rc != -EAGAIN && rc != -EBUSY) {
			fprintf(stderr, "fb_uring usink: io_uring_enter: %s\n", strerror(-rc));
			u.failed = unsafe = true;
			break;
		}
		while (ring_peek(&u.r, &ev)) {
			if (ring_cq_dropped(&u.r)) goto cq_lost;
			usingle_cqe(&u, &ev);
		}
		if (ring_cq_dropped(&u.r)) goto cq_lost;
		fb_set(&ct.x[X_ENTERS], u.r.n_enters); fb_set(&ct.x[X_SQES], u.r.n_sqes); fb_set(&ct.x[X_CQES], u.r.n_cqes);
	}
	if (ring_cq_dropped(&u.r)) goto cq_lost;
	goto finished;

cq_lost:
	/* Lost receive/cancel CQEs invalidate accounting and request ownership. */
	fprintf(stderr, "fb_uring usink: CQE lost; byte accounting invalid (-EBADR)\n");
	u.error = -EBADR;
	u.failed = unsafe = true;
finished:
	if (u.failed)
		fprintf(stderr, "fb_uring usink: single-shot receive/cancel failure (%d)\n", u.error);
	result = u.failed || unsafe ? 1 : 0;
out:
	accepting = 0;
	if (reporting) { fb_reporter_stop(); reporting = false; }
	if (!unsafe && u.r.fd >= 0 && u.r.cq_overflow && ring_cq_dropped(&u.r)) goto cq_lost;
	if (!result) {
		snprintf(extra, sizeof(extra), " fixed=%d rx_api=single unit_policy=%s unit_bytes=%zu depth=%u"
			 " recv_bytes=%llu tail_bytes=%llu tail_disposition=%s terminal_kind=%s"
			 " data_cqes=%llu terminal_cqes=%llu shorts=%llu rounds=%llu"
			 " sq_entries_actual=%u cq_entries_actual=%u provided_buffer_ring=0 multishot=0"
			 " wait_min_complete=1 pending_receives=%u pending_cancels=%u",
			 !o.no_fixed, o.us_unit_policy == US_UNIT_EXACT ? "exact" : "cap", o.chunk, o.depth,
			 (unsigned long long)u.bytes, (unsigned long long)u.partial,
			 o.us_unit_policy == US_UNIT_EXACT ? "consumed-uncommitted" : "na:cap",
			 u.eof ? "eof" : stop ? "signal" : "unknown",
			 (unsigned long long)u.data_cqes, (unsigned long long)u.terminal_cqes,
			 (unsigned long long)u.shorts, (unsigned long long)u.rounds, u.r.sq_entries, u.r.cq_entries,
			 u.live, u.cancels);
		done_snap = fb_snap_now(&ct);
	}
	if (u.r.fd >= 0) { ring_exit(&u.r); if (u.r.exit_error) { result = 1; unsafe = true; } }
	if (fd >= 0 && close(fd)) result = 1;
	if (!result) {
		if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "end");
		fb_done_snapshot(o.mode, &done_snap, extra);
	}
	if (!unsafe) free(u.data);
	return result;
}

/* The verify keys of a "zcrx" line: the mismatching bytes, and the stream offset of the first (-1: none). */
static void zl_verify(void)
{
	if (!o.verify)
		return;
	fb_zl_u("verify_bad", fb_get(&ct.x[X_VBAD]));
	fb_zl_i("verify_first", (int64_t)fb_get(&ct.x[X_VFIRST]));
}

/*
 * The "zcrx" line of a program that posts RECV_ZC on its own ring (fb_zcrx.h): the instance's own counters, and what
 * the program saw. ref_bytes is bytes minus the bytes the kernel copied for RECV_ZC.
 */
static void zc_print(void)
{
	struct dp_maio_stat ms;

	maio_snapshot(&zc.m, &ms);
	fb_zl_begin(o.mode);
	if (!fm_shared) fb_zl_instance(o.dev, &ms);
	else fb_zl_s("instance_status", "unavailable");
	fb_zl_u("cqes", zc.cqes);
	if (!strcmp(o.mode, "zcsink")) {
		fb_zl_u("data_cqes", zc.cqes);
		fb_zl_u("refills_posted", zc.refills_posted);
		fb_zl_u("peak_held_refs", zc.peak_held_refs);
		fb_zl_u("cqovf_seen", fb_get(&zc.cq_watch_counters.x[X_CQOVF_SEEN]));
		fb_zl_u("cq_dropped", fb_get(&zc.cq_watch_counters.x[X_CQ_DROPPED]));
		fb_zl_u("enospc_finals", zc.enospc_finals);
		fb_zl_u("enomem_finals", zc.enomem_finals);
		fb_zl_u("no_progress_events", zc.no_progress_events);
	}
	fb_zl_u("bytes", zc.bytes);
	if (!fm_shared) {
		uint64_t copied = ms.copy_bytes;

		if (!strcmp(o.mode, "zcsink") && zc.window_base_valid && ms.copy_bytes >= zc.window_base.copy_bytes)
			copied -= zc.window_base.copy_bytes;
		fb_zl_u("ref_bytes", zc.bytes > copied ? zc.bytes - copied : 0);
		fb_zl_kernel(&ms);
		if (!strcmp(o.mode, "zcsink"))
			fb_zl_window(&zc.window_base, &ms, zc.window_base_valid && zc.m.stats != NULL);
	}
	fb_zl_u("rearms", zc.rearms);
	fb_zl_u("flushes", zc.flushes);
	if (zc_extra)
		zc_extra();
	zl_verify();
	fb_zl_end();
}

/* A failure after the registration: stop the ticks, give the counters, say why, exit 1. */
static void __attribute__((noreturn)) zc_die(const char *what, int err)
{
	fb_reporter_stop();
	if (zc.m.stats)
		zc_print();
	fprintf(stderr, "fb_uring %s: %s: %s (%d)\n", o.mode, what, strerror(err < 0 ? -err : err), err);
	exit(1);
}

/*
 * Set up the ring and register the instance (libdp/maio.h), before the program listens: the registration restarts
 * every receive queue of the device, and a failure belongs in front of the listener. A kernel without MAIO mode
 * answers EINVAL: maio_report() says so and the program exits with status 1, and run.sh shows the message with
 * SERVER_NOT_READY (a sink) or MIDDLE_NOT_READY (zcrelay). The region of the refill ring carries struct zcrx_stats
 * behind the entries: the counters of the "zcrx" line.
 */
static void zc_open(unsigned int sq, unsigned int cq)
{
	struct dp_maio_cfg mc = { .dev = o.dev, .area_bytes = o.area, .rq_entries = o.rq_entries };
	char who[64];
	int rc;

	if (!fm_import_fd && !if_nametoindex(o.dev)) {
		fprintf(stderr, "fb_uring %s: no interface named %s in this network namespace\n", o.mode, o.dev);
		exit(1);
	}
	rc = ring_init(&zc.r, sq, cq, 0);
	if (rc)
		die("ring_init", rc);
	if (fm_import_fd) mc = (struct dp_maio_cfg){ .import_fd = fm_import_fd };
	rc = maio_open(&zc.r, &mc, &zc.m);
	if (rc < 0) {
		snprintf(who, sizeof(who), "fb_uring %s", o.mode);
		maio_report(who, o.dev, -rc);
		exit(1);
	}
	if (fm_shared) {
		if (zc.m.area_len != fm_shared->owner.area_len || !fm_shared->owner.slot)
			zc_die("imported area differs from owner", -EPROTO);
		zc.m.slot = fm_shared->owner.slot;
	}
	if (!fm_shared && zc.m.stats) {
		maio_snapshot(&zc.m, &zc.window_base);
		zc.window_base_valid = true;
	}
	if (fm_shared)
		fprintf(stderr, "fb_uring %s: imported MAIO instance %u on %s: area %zu bytes, shared owner refill ring\n",
			o.mode, zc.m.id, o.dev, zc.m.area_len);
	else
		fprintf(stderr, "fb_uring %s: MAIO instance %u on %s: area %zu bytes (%zu slots of %zu), refill ring %u entries\n",
			o.mode, zc.m.id, o.dev, zc.m.area_len, zc.m.area_len / zc.m.slot, zc.m.slot, zc.m.rq_entries);
}

/* A blocking socket can be reissued by io-wq after a poll-arm failure. The
 * RECV_ZC harness requires nonblocking descriptors before arming so that
 * auxiliary CQEs cannot be produced by that fallback. See RECEIVE-COMPARE.md. */
#ifndef ZC_FCNTL
#define ZC_FCNTL fcntl
#endif
static int zc_nonblock(int fd)
{
	int flags = ZC_FCNTL(fd, F_GETFL, 0);

	if (flags < 0) return -errno;
	if (!(flags & O_NONBLOCK) && ZC_FCNTL(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -errno;
	flags = ZC_FCNTL(fd, F_GETFL, 0);
	if (flags < 0) return -errno;
	return flags & O_NONBLOCK ? 0 : -EIO;
}

/* zcsink owns a raw ring, not a struct dp. Check every component of its
 * teardown rather than calling the libdp-only dp_close_checked(). */
static int zc_close_checked(void)
{
	int rc = maio_close_checked(&zc.m);

	ring_exit(&zc.r);
	return rc ? rc : zc.r.exit_error;
}

/* Make the kernel take the refill entries now, not when a page pool next refills. */
static void zc_flush(void)
{
	struct zcrx_ctrl ctrl = { .zcrx_id = zc.m.id, .op = ZCRX_CTRL_FLUSH_RQ };
	int rc = ring_register(&zc.r, IORING_REGISTER_ZCRX_CTRL, &ctrl, 0);

	if (rc < 0)
		zc_die("ZCRX_CTRL_FLUSH_RQ", rc);
	zc.flushes++;
}

static void zc_publish_rq(void)
{
	unsigned int posted;

	if (fm_shared) return; /* shared producer publishes each entry while locked */
	if (!strcmp(o.mode, "zcsink") && ring_cq_dropped(&zc.r)) {
		zc.cq_lost = true;
		return;
	}
	if (zc.rq_next == zc.rq_pub)
		return;		/* the kernel reads this line: do not touch it for nothing */
	posted = zc.rq_next - zc.rq_pub;
	__atomic_store_n(zc.m.rq_tail, zc.rq_next, __ATOMIC_RELEASE);
	zc.rq_pub = zc.rq_next;
	zc.refills_posted += posted;
}

static int zc_shared_flush(void *unused)
{
	struct zcrx_ctrl ctrl = { .zcrx_id = zc.m.id, .op = ZCRX_CTRL_FLUSH_RQ };
	int rc;
	(void)unused;
	if (!strcmp(o.mode, "zcsink") && ring_cq_dropped(&zc.r)) {
		zc.cq_lost = true;
		return -EBADR;
	}
	rc = ring_register(&zc.r, IORING_REGISTER_ZCRX_CTRL, &ctrl, 0);
	if (!strcmp(o.mode, "zcsink") && ring_cq_dropped(&zc.r)) {
		zc.cq_lost = true;
		return -EBADR;
	}
	if (rc >= 0) zc.flushes++;
	return rc;
}

/* The shared producer checks after taking its lock and after a full-RQ
 * flush, immediately before it publishes this worker's reference. */
static bool zc_shared_valid(void *unused)
{
	(void)unused;
	if (zc.cq_lost || ring_cq_dropped(&zc.r)) {
		zc.cq_lost = true;
		return false;
	}
	return true;
}

/*
 * Return the slot of a data CQE: one refill entry per CQE, the entry names the offset of the CQE
 * (the kernel reads the slot out of it). The tail is published once per reap, by zc_publish_rq().
 * The kernel takes entries while a page pool refills, and that needs traffic to arrive. If the ring
 * is full the sink publishes the tail and flushes the ring (ZCRX_CTRL_FLUSH_RQ) instead of waiting
 * for the kernel, so a stalled connection cannot wedge it.
 */
static void zc_refill(uint64_t cqe_off, uint32_t len)
{
	struct io_uring_zcrx_rqe *rqe;
	if (!strcmp(o.mode, "zcsink") && (zc.cq_lost || ring_cq_dropped(&zc.r))) {
		zc.cq_lost = true;
		return;
	}
	if (fm_shared) {
		struct { uint64_t off; uint32_t len; } entry = { cqe_off, len };
		int rc = !strcmp(o.mode, "zcsink") ?
			fm_refill_many_checked(fm_shared, &entry, sizeof(entry), 1, zc_shared_flush, NULL,
					       zc_shared_valid, NULL) :
			fm_refill_many(fm_shared, &entry, sizeof(entry), 1, zc_shared_flush, NULL);
		if (rc < 0) {
			if (zc.cq_lost) return;
			zc_die("shared refill", rc);
		}
		zc.refills_posted++;
		return;
	}

	if (zc.rq_next - zc.rq_head_seen >= zc.m.rq_entries) {
		zc.rq_head_seen = __atomic_load_n(zc.m.rq_head, __ATOMIC_ACQUIRE);
		if (zc.rq_next - zc.rq_head_seen >= zc.m.rq_entries) {
			zc_publish_rq();
			if (zc.cq_lost) return;
			zc_flush();
			if (!strcmp(o.mode, "zcsink") && ring_cq_dropped(&zc.r)) { zc.cq_lost = true; return; }
			zc.rq_head_seen = __atomic_load_n(zc.m.rq_head, __ATOMIC_ACQUIRE);
			if (zc.rq_next - zc.rq_head_seen >= zc.m.rq_entries)
				zc_die("the refill ring is full after a flush", -ENOSPC);
		}
	}
	rqe = &zc.m.rqes[zc.rq_next & (zc.m.rq_entries - 1)];
	rqe->off = (cqe_off & ~IORING_ZCRX_AREA_MASK) | zc.m.rq_area_token;
	rqe->len = len;
	rqe->__pad = 0;
	zc.rq_next++;
}

static void zc_obj_release(uint64_t off, uint32_t len, void *unused)
{
	(void)unused;
	zc_refill(off, len);
}

/* OBJ uses the unbounded multishot stream: userspace frames the CQEs. */
static void zc_arm(int fd)
{
	struct io_uring_sqe *s = ring_sqe(&zc.r);

	if (!s)
		zc_die("SQ full", -EBUSY);	/* eight entries, at most two in use */
	s->opcode = IORING_OP_RECV_ZC;
	s->fd = fd;
	s->len = o.obj ? 0 : o.chunk_given ? (uint32_t)o.chunk : 0;
	s->ioprio = IORING_RECV_MULTISHOT;
	s->zcrx_ifq_idx = zc.m.id;
	s->user_data = T_ZCRECV;
	zc.live = true;
	zc.progress = false;
	zc.req_bytes = 0;
	zc.req_limit = s->len;
}

static void zc_cancel(void)
{
	struct io_uring_sqe *s = ring_sqe(&zc.r);

	if (!s)
		zc_die("SQ full", -EBUSY);
	s->opcode = IORING_OP_ASYNC_CANCEL;
	s->fd = -1;
	s->addr = T_ZCRECV;	/* the request's user_data */
	s->user_data = T_ZCANCEL;
	zc.cancelling = true;
	zc.cancel_pending = true;
}

/* One data CQE: res bytes in one slot of the area, by reference or copied there. */
static void zc_data(const struct ring_event *ev, uint64_t *bytes, uint64_t *objects)
{
	uint64_t off = ev->extra[0] & MAIO_OFF_MASK;
	uint32_t len = (uint32_t)ev->res;

	if (ev->res <= 0 || off + len > zc.m.area_len || (off & (zc.m.slot - 1)) + len > zc.m.slot) {
		fprintf(stderr, "fb_uring zcsink: bad data completion: res %d at area offset %llu (area %zu bytes, slots of %zu)\n",
			ev->res, (unsigned long long)off, zc.m.area_len, zc.m.slot);
		zc_die("data completion", -EPROTO);
	}
	if (o.verify)
		verify(zc.m.area + off, len, zc.voff);
	zc.voff += len;
	zc.req_bytes += len;
	zc.bytes += len;
	zc.cqes++;
	/* Before feed(), a new data CQE adds exactly one reference. It may
	 * complete an object and be returned inside feed(), so observe the peak
	 * before that callback rather than only after feed returns. */
	if (zc.peak_held_refs < (o.obj ? zc.frag.nref + 1 : 1))
		zc.peak_held_refs = o.obj ? zc.frag.nref + 1 : 1;
	if (o.obj) {
		int rc = fb_obj_frag_feed(&zc.frag, ev->extra[0], len, objects, zc_obj_release, NULL);

		if (rc)
			zc_die("fixed object fragment", rc);
	} else {
		zc_refill(ev->extra[0], len);
	}
	*bytes += len;
}

/*
 * The request ended. res 0 is EOF, or with --chunk the request is satisfied (it ends when it has
 * its N bytes, so it ends short only at EOF). -ENOMEM: the area had no free slot for a copy; the
 * bytes the request got were posted before this CQE, the rest wait in the socket. -ENOSPC: the CQ
 * ring was full. -EINTR: a signal. These three, and a satisfied --chunk, post a new request. An
 * error of the connection is fatal, and so is -ECANCELED that this sink did not ask for.
 */
static void zc_final(int32_t res)
{
	static bool warned;

	zc.live = false;
	zc.last_res = res;
	if (res == 0) {
		if (!(zc.req_limit && zc.req_bytes == zc.req_limit))
			zc.eof = true;
		return;
	}
	if ((res == -ECANCELED && zc.cancelling) || (res == -EINTR && stop))
		return;		/* this sink is stopping: SIGTERM, SIGINT */
	if (res == -ENOMEM || res == -ENOSPC || res == -EINTR) {
		if (res == -ENOMEM) zc.enomem_finals++;
		if (res == -ENOSPC) zc.enospc_finals++;
		if (!warned) {
			warned = true;
			fprintf(stderr, "fb_uring zcsink: RECV_ZC ended with %s (%s); the sink returns releasable slots and posts "
				"a new request (counted as rearms; once per run)\n", strerror(-res),
				res == -ENOMEM ? "the receive area has no free slot: a larger --area avoids it" :
				res == -ENOSPC ? "the CQ ring was full" : "interrupted");
		}
		return;
	}
	zc_die("recv_zc completion", res);
}

static void zc_cqe(const struct ring_event *ev, uint64_t *bytes, uint64_t *cqes, uint64_t *objects)
{
	if (ev->tag == T_ZCANCEL) {
		if (!zc.cancel_pending || ev->flags || (ev->res != 0 && ev->res != -ENOENT && ev->res != -EALREADY))
			zc_die("cancel completion", -EPROTO);
		zc.cancel_pending = false;
		return;
	}
	if (ev->tag != T_ZCRECV)
		zc_die("unexpected completion", -EPROTO);
	if (ev->flags & IORING_CQE_F_MORE) {
		zc_data(ev, bytes, objects);
		(*cqes)++;
		zc.progress = true;
	} else if (ev->res > 0) {
		zc_die("a final completion carries bytes", -EPROTO);
	} else {
		zc_final(ev->res);
	}
}

/* Post the next request. After -ENOMEM or -ENOSPC the slots go back first, and a request that got nothing waits a moment. */
static void zc_rearm(int fd)
{
	if (zc.last_res == -ENOMEM || zc.last_res == -ENOSPC) {
		zc_flush();
		if (!zc.progress)
			usleep(1000);
	}
	zc.rearms++;
	zc_arm(fd);
}

/* Relative timeout prevents a stop arriving just before enter from being
 * lost. A hard watchdog also bounds cancellation if enter itself stalls. */
#ifndef ZC_WAIT
#define ZC_WAIT us_wait
#endif

static void zc_watch_stop(struct oe_watch *guard, pthread_t watchdog)
{
	pthread_mutex_lock(&guard->w.lock);
	guard->w.done = true;
	pthread_cond_signal(&guard->w.cond);
	pthread_mutex_unlock(&guard->w.lock);
	pthread_join(watchdog, NULL);
	pthread_cond_destroy(&guard->w.cond);
	pthread_mutex_destroy(&guard->w.lock);
}

static int run_zcsink(void)
{
	int fd, rc, close_rc;
	uint32_t unfinished = 0;
	bool pressure_failed = false, reporting = false, watch_started = false, interrupted;
	struct oe_watch guard = { .w.lock = PTHREAD_MUTEX_INITIALIZER };
	pthread_t watchdog;
	struct fb_snap done_snap;
	const char *unsafe_reason = NULL;
	char extra[384] = "", sq_actual[24], cq_actual[24];

	zc_open(ZC_SQ, o.cq_entries ? o.cq_entries : ZC_CQ);
	/* This must be a fresh private ring. An unavailable or already nonzero
	 * counter cannot establish that no receive/slot completion was lost. */
	if (!zc.r.cq_overflow || !zc.r.sq_flags || ring_cq_dropped(&zc.r)) {
		unsafe_reason = "cq_loss";
		goto unsafe;
	}
	/* Review r4's overflow observation relies on one private issuer, with
	 * no SQPOLL, IOPOLL or other asynchronous ring setup mode. */
	if (zc.r.p.flags != (IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN |
			     IORING_SETUP_CQE32 | IORING_SETUP_CQSIZE)) {
		unsafe_reason = "ring_setup";
		goto unsafe;
	}
	if (o.obj) {
		zc.frag = (struct fb_obj_frag){ .obj = (uint32_t)o.obj, .cap = o.obj };
		zc.frag.refs = calloc(zc.frag.cap, sizeof(*zc.frag.refs));
		if (!zc.frag.refs)
			zc_die("fixed object reference allocation", -ENOMEM);
	}
	accepting = 1;
	if (stop)
		_exit(1);
	fd = fb_accept_one(o.listen, o.dev);
	accepting = 0;
	if (fd < 0 || fb_write_full(fd, "R", 1))
		return 1;
	rc = zc_nonblock(fd);
	if (rc) {
		fprintf(stderr, "fb_uring zcsink: cannot set nonblocking socket: %s\n", strerror(-rc));
		(void)close(fd);
		(void)zc_close_checked();
		free(zc.frag.refs);
		return 1;
	}
	if (o.verify)
		verify_init();
	fb_xnames[X_ENTERS] = "enters";
	fb_xnames[X_SQES] = "sqes";
	fb_xnames[X_CQES] = "cqes";
	if (o.obj) {
		fb_xnames[X_OT_SIZE] = "object_bytes";
		fb_xnames[X_OT_TAIL] = "tail_bytes";
		fb_xnames[X_OT_TAIL_ERRORS] = "tail_errors";
		fb_xnames[X_OT_EOF_RANGES] = "unfinished_bytes";
		fb_xlevel |= 1u << X_OT_SIZE;
		fb_set(&ct.x[X_OT_SIZE], o.obj);
	}
	if (o.obj) fb_object_contract("sink", o.mode, o.obj, 1, "multishot-fragment-references", "unknown");
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "start");
	fb_reporter_start(o.mode, &ct);
	reporting = true;
	zc_arm(fd);
	for (;;) {
		uint64_t bytes = 0, cqes = 0, objects = 0;
		struct ring_event ev;
		bool overflow_seen;
		unsigned int staged;

		if (stop && zc.live && !zc.cancelling) {
			struct timespec now;
			if (clock_gettime(CLOCK_MONOTONIC, &now)) { unsafe_reason = "cancel_clock"; goto unsafe; }
			guard.deadline = (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec + 5000000000ULL;
			if (ms_watch_init(&guard.w)) { unsafe_reason = "cancel_watchdog"; goto unsafe; }
			if (pthread_create(&watchdog, NULL, oe_watchdog, &guard)) {
				pthread_cond_destroy(&guard.w.cond);
				unsafe_reason = "cancel_watchdog"; goto unsafe;
			}
			watch_started = true;
			zc_cancel();
		}
		overflow_seen = ring_cq_overflowing(&zc.r);
		staged = ring_sq_pending(&zc.r);

		if (ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
		rc = ZC_WAIT(&zc.r);
		if (rc == -EBADR || ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
		if ((rc >= 0 && (unsigned int)rc < staged) ||
		    (rc < 0 && ring_sq_pending(&zc.r) != staged)) {
			unsafe_reason = "partial_submit";
			goto unsafe;
		}
		if (rc < 0 && rc != -EINTR && rc != -ETIME && rc != -EBUSY && rc != -EAGAIN)
			zc_die("io_uring_enter", rc);
		/* An enter or a concurrent producer can change the flag during a
		 * pass. Preserve observations made before either enter or drain. */
		overflow_seen |= ring_cq_overflowing(&zc.r);
		while (ring_peek(&zc.r, &ev)) {
			if (ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
			zc_cqe(&ev, &bytes, &cqes, &objects);
			if (zc.cq_lost) { unsafe_reason = "cq_loss"; goto unsafe; }
		}
		if (ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
		/* The overflow indices overlap OBJ's slots in ct. Watch the same
		 * ring flags as the senders, but retain independent counters. */
		cq_watch(&zc.r, &zc.cq_watch_counters, &zc.cq_overflowing, 0, overflow_seen);
		zc_publish_rq();
		if (zc.cq_lost) { unsafe_reason = "cq_loss"; goto unsafe; }
		if (cqes) {	/* the tick counters are atomics: once per reap, not per CQE */
			fb_add(&ct.bytes[0], bytes);
			fb_add(&ct.ops[0], o.obj ? objects : cqes);
		}
		fb_set(&ct.x[X_ENTERS], zc.r.n_enters);
		fb_set(&ct.x[X_SQES], zc.r.n_sqes);
		fb_set(&ct.x[X_CQES], zc.r.n_cqes);
		if (!zc.live) {
			/* The receive terminal can precede the cancel CQE. The latter
			 * still owns a ring request, so wait before normal teardown. */
			if (zc.cancel_pending)
				continue;
			if (zc.eof || stop)
				break;
			if (zc.last_res == -ENOMEM || zc.last_res == -ENOSPC) {
				if (!zc.progress) zc.no_progress_events++;
				zc.no_progress = zc.progress ? 0 : zc.no_progress + 1;
				if (zc.no_progress >= ZC_NO_PROGRESS_MAX) {
					fprintf(stderr, "fb_uring zcsink: pressure failure after %u consecutive no-progress completions; rearms=%llu\n",
						zc.no_progress, (unsigned long long)zc.rearms);
					pressure_failed = true;
					break;
				}
			} else {
				zc.no_progress = 0;
			}
			zc_rearm(fd);
		}
	}
	if (ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
	if (o.obj) {
		unfinished = fb_obj_frag_finish(&zc.frag, zc_obj_release, NULL);
		if (zc.cq_lost || ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
		zc_publish_rq();
		if (zc.cq_lost || ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
		if (zc.eof && unfinished) {
			fb_add(&ct.x[X_OT_TAIL], unfinished);
			fb_add(&ct.x[X_OT_TAIL_ERRORS], 1);
		} else if (unfinished) {
			fb_add(&ct.x[X_OT_EOF_RANGES], unfinished);
		}
	}
	fb_reporter_stop();
	reporting = false;
	/* Last sample, after terminal/cancel drain and final refill. The fresh
	 * ring's checked zero start makes cq_dropped the start/end delta. */
	if (ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
	cq_watch(&zc.r, &zc.cq_watch_counters, &zc.cq_overflowing, 0, false);
	if (ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
	zc_print();
	interrupted = stop != 0;
	if (o.obj)
		snprintf(extra, sizeof(extra), " object_policy=exact depth=1 rx_api=multishot-unbounded retention=object-complete"
			 " tail_status=%s pressure_failure=%d no_progress=%u",
			 pressure_failed || stop || !zc.eof ? "unknown" : unfinished ? "error" : "none",
			 pressure_failed, zc.no_progress);
	else if (pressure_failed || stop)
		snprintf(extra, sizeof(extra), " tail_status=unknown pressure_failure=%d no_progress=%u", pressure_failed, zc.no_progress);
	if (zc.r.sq_entries) snprintf(sq_actual, sizeof(sq_actual), "%u", zc.r.sq_entries);
	else snprintf(sq_actual, sizeof(sq_actual), "unknown");
	if (zc.r.cq_entries) snprintf(cq_actual, sizeof(cq_actual), "%u", zc.r.cq_entries);
	else snprintf(cq_actual, sizeof(cq_actual), "unknown");
	snprintf(extra + strlen(extra), sizeof(extra) - strlen(extra), " sq_entries_actual=%s cq_entries_actual=%s", sq_actual, cq_actual);
	if (ring_cq_dropped(&zc.r)) { unsafe_reason = "cq_loss"; goto unsafe; }
	done_snap = fb_snap_now(&ct);
	close_rc = close(fd) ? -errno : 0;
	rc = zc_close_checked();
	if (!close_rc) close_rc = rc;
	if (watch_started) { zc_watch_stop(&guard, watchdog); watch_started = false; }
	if (close_rc || (stop && !interrupted)) {
		fprintf(stderr, "fb_uring zcsink: close failed or was interrupted (%d); refusing the run\n", close_rc);
		if (o.obj) printf("object_failure mode=zcsink close_checked_rc=%d failure_reason=%s\n",
				  close_rc, close_rc ? "close" : "interrupted");
		return 1;
	}
	free(zc.frag.refs);
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "end");
	fb_done_snapshot(o.mode, &done_snap, extra);
	return pressure_failed || interrupted || (o.obj && unfinished) ? 1 : 0;

unsafe:
	/* A missing data/cancel CQE or partially admitted SQE leaves both
	 * request and slot ownership uncertain. Do not publish more refills,
	 * unmap the area, close the ring or free references in this worker. */
	if (reporting) fb_reporter_stop();
	if (watch_started) zc_watch_stop(&guard, watchdog);
	fprintf(stderr, "fb_uring zcsink: %s; resources retained until worker exit\n", unsafe_reason);
	if (o.obj) printf("object_failure mode=zcsink close_checked_rc=unknown failure_reason=%s\n", unsafe_reason);
	return 1;
}

/* ---- otake and motake: the OPAQUE capture sink, store unbound or bound to a MAIO instance ---- */

/*
 * otake and motake (SINK=otake and SINK=motake in run.sh): the OPAQUE side of the receive comparison with RECV_ZC.
 * One connection; per chunk
 *   AVAILABLE(off, cap) -> TAKE(off, n) -> FREE
 * AVAILABLE says how many bytes have arrived (at most --chunk, 1 MiB by default) without copying them, TAKE keeps
 * exactly that range as a value, and the value is released (dp_value_put, a FREE) as soon as the TAKE has completed:
 * the sink holds the bytes the way a capturing application holds them, for as long as it takes to count them, and
 * drops them. The next AVAILABLE is staged together with the TAKE, --depth chunks are in flight. Throughput is the
 * bytes of completed TAKEs. Waiting is dp_reap_interruptible(wait): the thread sleeps until a completion is posted.
 *
 * otake: the store is unbound. The kernel allocates extents, charges the memory cgroup and takes a page reference per
 * fragment, and frees the pages through the page pool and the page allocator later: what OPAQUE capture costs.
 * motake: the store is bound to a MAIO instance registered on --dev (otake --maio IF is the same): the bytes are in
 * the area that the sink maps, and the kernel's cost is the area's, a slot lookup and return in place of the charge
 * and the allocator. Like zcsink, the sink registers the instance before it listens.
 *
 * --verify checks every value against its stream offset (a correctness run, not a CPU measurement): otake reads it
 * back with dp_read, 64 KiB at a time; motake reads it where it is, through dp_value_extents(), and an extent outside
 * the area counts as bad bytes. --mem is the store's budget, 64 MiB by default.
 * At the end the "zcrx" line (fb_zcrx.h): bytes, ref_bytes (the bytes the store did not copy), the store's
 * copied/backing/objects, the values taken and those with DP_EV_MAPPED, and for motake the instance's counters; and the
 * done line: the tick counters as totals (takes, mapped, pressure, and verify_bad and verify_first when verifying), then
 * copied=, backing=, objects= and stat_rc=.
 */
enum {
	OT_RING = 256,		/* chunks in flight at most: --depth is checked against it */
	OT_READ = 65536,	/* dp_read's limit: DP_INSPECT_MAX */
	OT_EXT0 = 512,		/* extents a verified chunk's buffer holds to begin with; grows to what the kernel needs */
};

enum { OC_FREE, OC_NEED_TAKE, OC_TAKING, OC_NEED_CHECK, OC_CHECKING };

struct ochunk {
	int st;
	uint32_t len;
	uint32_t pieces, staged, left;	/* otake --verify: reads the chunk takes, staged so far, still to complete */
	uint64_t off;			/* stream offset of its first byte */
	struct dp_value *v;
	unsigned char *buf;		/* otake --verify: the chunk read back */
	struct dp_extent *ext;		/* motake --verify: its extents */
	unsigned int ext_cap;
};

static struct {
	struct ochunk c[OT_RING];
	uint32_t head, tail, need;	/* head: oldest chunk; tail: next free; need: chunks waiting for TAKE or a check */
	uint64_t off;			/* next stream offset to ask AVAILABLE about */
	uint32_t cap;			/* AVAILABLE's capacity: --chunk */
	bool avail_pending, eof;
	uint64_t first_eof, max_success_end, tail_off, tail_bytes;
	bool tail_started, tail_pending, tail_done;
	unsigned char *tail_buf;
	uint64_t values, mapped, bytes, forward_only;	/* successful TAKE flags are not inferred from mapped */
	struct dp_conn *conn;
} ot;

#include "fb_otake_exact.h"
#include "fb_discard.h"

/* Deliberately bounded nonblocking progress, not the legacy blocking wait or
 * the separately unqualified timed-wait probe. Idle passes sleep 1 ms. This
 * policy needs separate campaign qualification; it is not a CPU result. */
static int run_otake_exact(void)
{
	uint64_t start = fb_mono_ns(), now = start, closed_at = 0;
	struct oe_state s = { .dp = dp, .conn = ot.conn, .size = (uint32_t)o.obj, .depth = o.depth,
		.ready = conn_ready, .mapped_required = o.maio != NULL, .first_failed = UINT64_MAX,
		.cutoff = start + (uint64_t)(o.object_ms ? o.object_ms : 30000) * 1000000 };
	uint64_t drain_until = s.cutoff + 5000000000ULL;
	struct dp_stat st = { 0 };
	struct dp_maio_stat ms = { 0 };
	int rc = 0, stat_rc = -ENODATA, maio_rc = -ENODATA;
	bool exhausted = false;
	struct oe_watch guard = { .w.lock = PTHREAD_MUTEX_INITIALIZER,
		.deadline = s.cutoff + 15000000000ULL };
	pthread_t watchdog;
	if (ms_watch_init(&guard.w) || pthread_create(&watchdog, NULL, oe_watchdog, &guard)) return 1;
	if (!o.no_fixed && !dp_conn_fixed(s.conn)) oe_fail(&s, -EOPNOTSUPP);
	for (;;) {
		struct dp_event ev[64];
		uint64_t serial = s.serial;
		now = fb_mono_ns();
		if (stop) { oe_fail(&s, -EINTR); }
		for (unsigned int i = 0; i < s.depth; i++) {
			uint64_t before = s.serial;
			oe_pump(&s, fb_mono_ns());
			if (before == s.serial) break;
		}
		if (!s.closing && (s.error || s.reconciled || now >= drain_until)) {
			s.stopped = s.closing = true;
			closed_at = now;
			rc = dp_conn_close(s.conn);
			if (rc) { oe_fail(&s, rc); exhausted = true; break; }
		}
		/* NULL stop is intentional: signals stop admission, never suppress
		 * legitimate TAKE/connection events during the drain. */
		int n = dp_reap_interruptible(dp, ev, 64, false, NULL);
		if (n < 0 && n != -EINTR && n != -EBUSY) { oe_fail(&s, n); exhausted = true; break; }
		for (int i = 0; i < n; i++) oe_event(&s, &ev[i], fb_mono_ns());
		if (s.stopped && !s.pending) oe_release(&s);
		if (s.terminal && !s.pending && !s.held && !s.auditing && !dp_cleanup_pending(dp)) break;
		if (closed_at && now - closed_at >= 5000000000ULL) { exhausted = true; break; }
		if (n <= 0 && serial == s.serial) {
			const struct timespec pause = { .tv_nsec = 1000000 };
			nanosleep(&pause, NULL);
		}
	}
	now = fb_mono_ns();
	/* STAT is synchronous and can block; never issue it against an incomplete
	 * drain. The last healthy snapshot preserves real copied/backing counters. */
	if (!exhausted && !s.error) {
		stat_rc = dp_stat(dp, &st);
		if (o.maio) maio_rc = dp_maio_stat(dp, &ms);
	}
	/* One final nonblocking reap surfaces deferred FREE errors/CQ loss before
	 * checked close. Dispatch events rather than treating them as drain noise. */
	if (!exhausted) {
		struct dp_event ev[64];
		int n = dp_reap_interruptible(dp, ev, 64, false, NULL);
		if (n < 0) oe_fail(&s, n);
		else for (int i = 0; i < n; i++) oe_event(&s, &ev[i], fb_mono_ns());
	}
	unsigned int pending = dp_cleanup_pending(dp);
	rc = exhausted ? (s.error ? s.error : -ETIMEDOUT) : oe_finish(&s);
	if (!rc && (stat_rc || (o.maio && maio_rc))) rc = stat_rc ? stat_rc : maio_rc;
	now = fb_mono_ns();
	char stream_bytes[32];
	if (s.reconciled) snprintf(stream_bytes, sizeof(stream_bytes), "%llu", (unsigned long long)s.audit_off);
	else snprintf(stream_bytes, sizeof(stream_bytes), "unknown");
	fb_zl_begin(o.mode);
	if (o.maio && !maio_rc) { fb_zl_instance(o.maio, &ms); fb_zl_kernel(&ms); }
	if (!stat_rc) fb_zl_store(&st, s.objects[0] + s.objects[1], s.mapped);
	else fb_zl_s("store_status", "unavailable");
	fb_zl_u("stat_error", stat_rc != 0);
	fb_zl_end();
	printf("object_result status=%s error=%d object_size=%u object_size_v=1 object_policy=batch32 "
	       "retention_policy=batch32 credit_definition=pending-held-cleanup run_class=standalone "
	       "source_cutoff_policy=unknown admission_cutoff=deadline-unread accounting_schema=batch32-v1 batch=32 credit=%u wait=nonblocking-idle-1ms "
	       "measured_bytes=%llu measured_objects=%llu drain_bytes=%llu drain_objects=%llu "
	       "measured_ns=%llu drain_ns=%llu release_requested=%llu release_batches=%llu residual_batches=%llu "
	       "cleanup_pending=%u cleanup_aggregate_complete=%u close_checked=%u close_checked_rc=%d "
	       "reconciliation=%s unread_close_discard_bytes=%llu stream_bytes=%s mapped=%llu checksum=not-computed\n",
	       rc ? "failed" : "ok", rc, s.size, s.depth,
	       (unsigned long long)s.bytes[0], (unsigned long long)s.objects[0],
	       (unsigned long long)s.bytes[1], (unsigned long long)s.objects[1],
	       (unsigned long long)((now < s.cutoff ? now : s.cutoff) - start),
	       (unsigned long long)(now > s.cutoff ? now - s.cutoff : 0),
	       (unsigned long long)s.puts, (unsigned long long)s.batches, (unsigned long long)s.residual,
	       pending, s.close_called && !s.close_status && !pending && !s.error,
	       s.close_called, s.close_called ? s.close_status : -EINPROGRESS,
	       s.reconciled ? "eof-audited" : "unknown",
	       (unsigned long long)s.unread,
	       stream_bytes, (unsigned long long)s.mapped);
	pthread_mutex_lock(&guard.w.lock);
	guard.w.done = true;
	pthread_cond_signal(&guard.w.cond);
	pthread_mutex_unlock(&guard.w.lock);
	pthread_join(watchdog, NULL);
	pthread_cond_destroy(&guard.w.cond);
	pthread_mutex_destroy(&guard.w.lock);
	/* Never emit a successful DONE on unknown accounting, close or cleanup.
	 * No group teardown follows this path: retained resources die with worker. */
	return rc ? 1 : 0;
}

/* The comparison uses the accepted exact-object engine unchanged, but a new
 * READY/arm/window lifecycle and completion-driven minimum-one waits. */
static int run_named_compare(bool objects)
{
	struct dp_cfg cfg = { .backend = DP_BACKEND_OPAQUE, .mem = o.mem, .no_fixed_file = o.no_fixed,
		.sq_entries = o.sq_entries, .cq_entries = o.cq_entries };
	struct fb_rx_window w = { .unit = objects ? (uint32_t)o.obj : (uint32_t)o.chunk };
	struct oe_state s = { .size = (uint32_t)o.obj, .depth = o.depth, .first_failed = UINT64_MAX,
		.cutoff = UINT64_MAX, .mapped_required = o.maio != NULL };
	struct fb_discard d = { .cap = (uint32_t)o.chunk };
	struct dp_conn *conn = NULL;
	struct dp_stat st = { 0 };
	struct dp_maio_stat ms = { 0 };
	struct dp_counters before = { 0 }, after = { 0 };
	struct oe_watch guard = { .w.lock = PTHREAD_MUTEX_INITIALIZER,
		.deadline = fb_mono_ns() + (uint64_t)o.compare_ms * 1000000 + 30000000000ULL };
	pthread_t watchdog;
	int error = 0, close_rc = -EINPROGRESS, stat_rc = -ENODATA, maio_rc = -ENODATA;
	bool opened = false, closing = false, started = false, unsafe = false;
	uint64_t close_deadline = 0;
	unsigned int sq = 0, cq = 0, cleanup = UINT_MAX;
	if (ms_watch_init(&guard.w) || pthread_create(&watchdog, NULL, oe_watchdog, &guard)) return 1;
	if (o.maio) {
		cfg.maio.dev = o.maio; cfg.maio.area_bytes = o.area; cfg.maio.rq_entries = o.rq_entries;
	}
	error = dp_open(&cfg, &dp);
	if (error) goto done;
	opened = true;
	accepting = 1;
	int fd = fb_accept_one(o.listen, o.dev);
	accepting = 0;
	if (fd < 0) { error = -EIO; unsafe = true; goto done; }
	error = dp_conn_open(dp, fd, T_CONN, &conn);
	if (error) { close(fd); unsafe = true; goto done; }
	s.dp = dp; s.conn = conn; d.conn = conn;
	if ((!o.no_fixed && !dp_conn_fixed(conn)) || dp_ring_sizes(dp, &sq, &cq)) { error = -EOPNOTSUPP; unsafe = true; goto done; }
	error = fb_rx_timer(&w, fb_mono_ns() + 5000000000ULL);
	if (error) { unsafe = true; goto done; }
	printf("receive_config mode=%s sq=%u cq=%u cqe_bytes=32 fixed=%u backend=opaque persistent=%u batch=%u\n",
	       o.mode, sq, cq, dp_conn_fixed(conn), !objects, objects ? 32 : 0);
	if (objects)
		printf("object_config version=1 object_policy=batch32 object_size=%zu retention_policy=batch32 "
		       "credit_definition=pending-held-cleanup credit=%u source_cutoff_policy=unknown expected_source_policy=compare-window "
		       "run_class=receive-compare accounting_schema=batch32-v1\n", o.obj, o.depth);
	for (;;) {
		struct dp_event events[64];
		uint64_t now = fb_mono_ns();
		if (stop && !error) error = -EINTR;
		if (started) {
			if (fb_rx_boundary(&w) && !error) error = w.error;
			if (now >= w.cutoff + 5000000000ULL && !error) error = -ETIMEDOUT;
		} else if (fb_rx_wake && !error) error = -ETIMEDOUT;
		if (objects) {
			if (error) oe_fail(&s, error);
			for (unsigned int i = 0; i < s.depth; i++) {
				uint64_t serial = s.serial;
				oe_pump(&s, fb_mono_ns());
				if (serial == s.serial) break;
			}
			if (s.error && !error) error = s.error;
		} else {
			if (error) d.error = error;
			rd_pump(&d);
			if (d.error && !error) error = d.error;
		}
		bool ready = objects ? s.ready && s.pending : d.ready && d.live;
		if (!started && !error && ready) {
			/* Submit the initial future TAKEs/persistent arm before READY.
			 * No peer payload is admitted before the comparison G handshake. */
			int n = dp_reap_interruptible(dp, events, 64, false, NULL);
			if (n < 0) error = n;
			else for (int i = 0; i < n; i++) {
				if (objects) oe_event(&s, &events[i], fb_mono_ns());
				else rd_event(&d, &events[i]);
			}
			if (!error) error = objects ? s.error : d.error;
			if (!error) error = rx_ready(fd);
			if (!error) error = fb_rx_begin(&w, o.compare_ms);
			if (!error) {
				s.cutoff = w.cutoff; d.window = &w;
				dp_counters(dp, &before);
				started = true;
				if (fb_write_full(fd, "G", 1)) error = -EIO;
			}
		}
		bool complete = objects ? s.reconciled : d.eof;
		if (!closing && (error || complete)) {
			closing = s.closing = d.closing = true;
			s.stopped = true;
			if (!objects && d.live) {
				int rc = dp_recv_stream_cancel(conn);
				if (rc && rc != -ENOENT && rc != -EBUSY && !error) error = rc;
				d.cancel_sent = true; /* connection close also cancels the arm */
			}
			close_deadline = fb_mono_ns() + 5000000000ULL;
			int rc = fb_rx_alarm(&w, close_deadline);
			if (!rc) rc = dp_conn_close(conn);
			if (rc) { if (!error) error = rc; unsafe = true; break; }
		}
		cleanup = dp_cleanup_pending(dp);
		if (cleanup == UINT_MAX) { if (!error) error = -EIO; unsafe = true; break; }
		bool terminal = objects ? s.terminal : d.terminal;
		bool live = objects ? s.pending || s.held || s.auditing : d.live;
		if (terminal && !live && !cleanup) break;
		if (close_deadline && fb_mono_ns() >= close_deadline) { if (!error) error = -ETIMEDOUT; unsafe = true; break; }
		/* Timer flag + atomic signal mask prevents both signal-before-enter
		 * and signal-during-enter lost wakeups. Never enable reap_until here. */
		int n = dp_reap_interruptible(dp, events, 64, true, &fb_rx_wake);
		if (n < 0 && n != -EINTR && n != -EBUSY) { error = n; unsafe = true; break; }
		for (int i = 0; i < n; i++) {
			if (started) fb_rx_boundary(&w);
			if (started && fb_mono_ns() < w.cutoff &&
			    ((events[i].tag == T_CONN && (events[i].flags & DP_EV_EOF)) ||
			     (!objects && events[i].tag == RX_STREAM_TAG && !events[i].res && !(events[i].flags & DP_EV_MORE))))
				if (!error) error = -ENODATA;
			if (objects) oe_event(&s, &events[i], fb_mono_ns());
			else rd_event(&d, &events[i]);
		}
		if (objects) {
			if (s.stopped && !s.pending) oe_release(&s);
			for (int i = 0; i < 2; i++) { w.bytes[i] = s.bytes[i]; w.objects[i] = s.objects[i]; }
		}
	}
	if (!unsafe) {
		dp_counters(dp, &after);
		if (!error) {
			stat_rc = dp_stat(dp, &st);
			if (o.maio) maio_rc = dp_maio_stat(dp, &ms);
			if (stat_rc || (o.maio && maio_rc)) error = stat_rc ? stat_rc : maio_rc;
		}
		/* Final nonblocking reap surfaces a deferred FREE error/CQ loss. */
		struct dp_event events[64];
		int n = dp_reap_interruptible(dp, events, 64, false, NULL);
		if (n < 0) { error = n; unsafe = true; }
		else for (int i = 0; i < n; i++) {
			if (objects) oe_event(&s, &events[i], fb_mono_ns()); else rd_event(&d, &events[i]);
		}
		cleanup = dp_cleanup_pending(dp);
		if (!unsafe && !cleanup) {
			if (objects) {
				int rc = oe_finish(&s);
				close_rc = s.close_called ? s.close_status : -EINPROGRESS;
				if (rc && !error) error = rc;
			} else {
				close_rc = d.terminal && !d.live ? dp_close_checked(dp) : -EINPROGRESS;
				if (close_rc && !error) error = close_rc;
			}
		}
	}
done:
	accepting = 0;
	if (w.start) { int rc = fb_rx_end(&w); if (rc && !error) error = rc; }
	else { fb_rx_abort(&w); if (!error) error = -EPROTO; }
	if (!error && (unsafe || close_rc || cleanup)) error = -EINPROGRESS;
	if (opened) {
		fb_zl_begin(o.mode);
		if (!stat_rc) fb_zl_store(&st, objects ? s.objects[0] + s.objects[1] : 0, s.mapped);
		else fb_zl_s("store_status", "unknown");
		if (o.maio && !maio_rc) { fb_zl_instance(o.maio, &ms); fb_zl_kernel(&ms); }
		else if (o.maio) fb_zl_s("instance_status", "unknown");
		fb_zl_end();
	}
	printf("receive_cleanup error=%d close_rc=%d pending=%u puts_requested=%llu batches=%llu residual=%llu "
	       "enters_before=%llu enters_after=%llu sqes_before=%llu sqes_after=%llu cqes_before=%llu cqes_after=%llu\n",
	       error, close_rc, cleanup, (unsigned long long)s.puts, (unsigned long long)s.batches, (unsigned long long)s.residual,
	       (unsigned long long)before.enters, (unsigned long long)after.enters,
	       (unsigned long long)before.sqes, (unsigned long long)after.sqes,
	       (unsigned long long)before.cqes, (unsigned long long)after.cqes);
	fb_rx_report(o.mode, &w, error, objects ? s.reconciled && !unsafe : d.eof && !unsafe,
		     objects ? s.audit_off : d.off, s.unread);
	pthread_mutex_lock(&guard.w.lock); guard.w.done = true; pthread_cond_signal(&guard.w.cond); pthread_mutex_unlock(&guard.w.lock);
	pthread_join(watchdog, NULL); pthread_cond_destroy(&guard.w.cond); pthread_mutex_destroy(&guard.w.lock);
	return error ? 1 : 0; /* raw receiver evidence still requires source/perf pairing */
}

#define OT_TAG(kind, idx, piece)	((uint64_t)(kind) | (uint64_t)(idx) << 8 | (uint64_t)(piece) << 32)

/* Retire a chunk only after its last operation has completed. */
static void ot_retire(struct ochunk *e)
{
	e->st = OC_FREE;
	while (ot.head != ot.tail && ot.c[ot.head % OT_RING].st == OC_FREE)
		ot.head++;
}

/* Let go of a chunk's value; the ring's head moves over the chunks that are done. */
static void ot_done(struct ochunk *e)
{
	dp_value_put(e->v);
	e->v = NULL;
	ot_retire(e);
}

/* Bytes that should be in the area and are not: all of them differ. */
static void verify_missing(uint64_t off, size_t n)
{
	if (fb_get(&ct.x[X_VFIRST]) == (uint64_t)-1) {
		fb_set(&ct.x[X_VFIRST], off);
		fprintf(stderr, "fb_uring %s: verify: stream byte %llu is in an extent outside the area\n", o.mode,
			(unsigned long long)off);
	}
	fb_add(&ct.x[X_VBAD], n);
}

/* Stage what checks a taken chunk: its extents (motake), or reads of it (otake). -EBUSY leaves it for the next pass. */
static void ot_stage_check(struct ochunk *e, unsigned int idx)
{
	int rc;

	if (o.maio) {
		rc = dp_value_extents(e->v, e->ext, e->ext_cap, OT_TAG(T_EXT, idx, 0));
		if (rc == -EBUSY)
			return;
		if (rc)
			die("dp_value_extents", rc);
		e->st = OC_CHECKING;
		return;
	}
	while (e->staged < e->pieces) {
		uint32_t at = e->staged * OT_READ, n = e->len - at < OT_READ ? e->len - at : OT_READ;

		rc = dp_read(e->v, at, e->buf + at, n, OT_TAG(T_READ, idx, e->staged));
		if (rc == -EBUSY)
			return;
		if (rc)
			die("dp_read", rc);
		e->staged++;
	}
	e->st = OC_CHECKING;
}

/* Stage whatever can be done now; idempotent, retries -EBUSY. */
static void ot_pump(void)
{
	int rc;

	for (uint32_t i = ot.head; ot.need && i != ot.tail; i++) {
		struct ochunk *e = &ot.c[i % OT_RING];

		if (e->st == OC_NEED_TAKE) {
			rc = dp_take(ot.conn, e->off, e->len, OT_TAG(T_TAKE, i % OT_RING, 0));
			if (rc == -EBUSY)
				return;
			if (rc)
				die("dp_take", rc);
			e->st = OC_TAKING;
			ot.need--;
		} else if (e->st == OC_NEED_CHECK) {
			ot_stage_check(e, i % OT_RING);
			if (e->st == OC_NEED_CHECK)
				return;
			ot.need--;
		}
	}
	if (o.obj) {
		/* Reserve exact, nonoverlapping future ranges directly, never asking
		 * AVAILABLE for their length. Only a submitted request owns a slot. */
		while (!ot.eof && ot.tail - ot.head < o.depth) {
			struct ochunk *e = &ot.c[ot.tail % OT_RING];

			if (e->st != OC_FREE || ot.off > UINT64_MAX - o.obj)
				die("fixed object range", -EOVERFLOW);
			rc = dp_take(ot.conn, ot.off, (uint32_t)o.obj, OT_TAG(T_TAKE, ot.tail % OT_RING, 0));
			if (rc == -EBUSY)
				return;
			if (rc)
				die("dp_take", rc);
			e->st = OC_TAKING;
			e->off = ot.off;
			e->len = (uint32_t)o.obj;
			e->staged = e->left = 0;
			ot.off += o.obj;
			ot.tail++;
		}
		/* A failed exact TAKE restores its prefix. Once every preposted
		 * range and verification has retired, query only the remaining EOF
		 * tail. No query is used to size an ordinary object. */
		if (ot.eof && ot.head == ot.tail && !ot.tail_pending && !ot.tail_done) {
			uint32_t n = o.obj < OT_READ ? (uint32_t)o.obj : OT_READ;

			if (ot.bytes != ot.first_eof)
				die("fixed object range gap", -EPROTO);
			if (!ot.tail_started) {
				ot.tail_off = ot.first_eof;
				ot.tail_started = true;
			}
			if (o.verify) {
				if (!ot.tail_buf) {
					ot.tail_buf = malloc(n);
					if (!ot.tail_buf)
						die("tail buffer allocation", -ENOMEM);
				}
				rc = dp_inspect(ot.conn, ot.tail_off, ot.tail_buf, n, OT_TAG(T_OT_TAIL, 0, 0));
			} else {
				rc = dp_available(ot.conn, ot.tail_off, n, OT_TAG(T_OT_TAIL, 0, 0));
			}
			if (rc && rc != -EBUSY)
				die("tail query", rc);
			if (!rc)
				ot.tail_pending = true;
		}
		return;
	}
	if (!ot.avail_pending && !ot.eof && ot.tail - ot.head < o.depth) {
		rc = dp_available(ot.conn, ot.off, ot.cap, OT_TAG(T_AVAIL, 0, 0));
		if (rc && rc != -EBUSY)
			die("dp_available", rc);
		if (!rc)
			ot.avail_pending = true;
	}
}

static void on_otake(const struct dp_event *ev)
{
	unsigned int kind = (unsigned int)(ev->tag & 0xff), idx = (unsigned int)((ev->tag >> 8) & 0xffff);
	unsigned int piece = (unsigned int)(ev->tag >> 32);
	struct ochunk *e = &ot.c[idx % OT_RING];

	switch (kind) {
	case T_AVAIL:
		ot.avail_pending = false;
		if (ev->res < 0)
			die("available completion", ev->res);
		if (!ev->res) {
			ot.eof = true;
			return;
		}
		if (ot.tail - ot.head == OT_RING)
			die("chunk ring", -EOVERFLOW);
		e = &ot.c[ot.tail % OT_RING];
		e->st = OC_NEED_TAKE;
		e->len = (uint32_t)ev->res;
		e->off = ot.off;
		e->staged = e->left = 0;
		ot.off += (uint32_t)ev->res;
		ot.tail++;
		ot.need++;
		return;
	case T_TAKE:
		if (o.obj && e->st != OC_TAKING)
			die("unexpected fixed take completion", -EPROTO);
		if (o.obj && ev->res == -ENODATA) {
			if (ot.max_success_end > e->off)
				die("fixed object past EOF range", -EPROTO);
			if (!ot.eof || e->off < ot.first_eof)
				ot.first_eof = e->off;
			ot.eof = true;
			fb_add(&ct.x[X_OT_EOF_RANGES], 1);
			ot_retire(e);
			return;
		}
		if (ev->res != (int32_t)e->len || !ev->extra[0])
			die("take completion", ev->res < 0 ? ev->res : -EPROTO);
		if (o.obj) {
			uint64_t end = e->off + e->len;

			if (ot.eof && end > ot.first_eof)
				die("fixed object past EOF range", -EPROTO);
			if (end > ot.max_success_end)
				ot.max_success_end = end;
		}
		e->v = (struct dp_value *)(uintptr_t)ev->extra[0];
		ot.values++;
		ot.forward_only += !!(ev->flags & DP_EV_FORWARD_ONLY);
		ot.bytes += e->len;
		fb_add(&ct.x[X_TAKES], 1);
		if (ev->flags & DP_EV_MAPPED) {
			ot.mapped++;
			fb_add(&ct.x[X_MAPPED], 1);
		}
		fb_add(&ct.bytes[0], e->len);
		fb_add(&ct.ops[0], 1);
		if (!o.verify) {
			ot_done(e);
			return;
		}
		if (o.maio) {
			if (!e->ext) {
				e->ext = malloc(OT_EXT0 * sizeof(*e->ext));
				if (!e->ext)
					die("alloc", -ENOMEM);
				e->ext_cap = OT_EXT0;
			}
		} else {
			if (!e->buf) {
				e->buf = malloc(ot.cap);
				if (!e->buf)
					die("alloc", -ENOMEM);
			}
			e->pieces = e->left = (e->len + OT_READ - 1) / OT_READ;
		}
		e->st = OC_NEED_CHECK;
		ot.need++;
		return;
	case T_OT_TAIL:
		if (!o.obj || !ot.tail_pending)
			die("unexpected tail query completion", -EPROTO);
		ot.tail_pending = false;
		if (ev->res < 0)
			die("tail query completion", ev->res);
		if (!ev->res) {
			ot.tail_done = true;
			return;
		}
		if ((uint64_t)ev->res > (o.obj < OT_READ ? o.obj : OT_READ) ||
		    (uint64_t)ev->res >= o.obj - ot.tail_bytes)
			die("invalid fixed object tail", -EPROTO);
		if (o.verify)
			verify(ot.tail_buf, (size_t)ev->res, ot.tail_off);
		if (!ot.tail_bytes)
			fb_add(&ct.x[X_OT_TAIL_ERRORS], 1);
		ot.tail_bytes += (uint32_t)ev->res;
		ot.tail_off += (uint32_t)ev->res;
		fb_add(&ct.x[X_OT_TAIL], (uint32_t)ev->res);
		fb_add(&ct.bytes[0], (uint32_t)ev->res);
		return;
	case T_READ: {
		uint32_t at = piece * OT_READ, n = e->len - at < OT_READ ? e->len - at : OT_READ;

		if (ev->res != (int32_t)n)
			die("read completion", ev->res < 0 ? ev->res : -EPROTO);
		if (--e->left)
			return;
		verify(e->buf, e->len, e->off);
		ot_done(e);
		return;
	}
	case T_EXT: {
		uint64_t at = e->off;

		if (ev->res == -EOVERFLOW) {	/* more extents than the buffer holds: grow it to what the kernel says, ask again */
			struct dp_extent *bigger = realloc(e->ext, ev->extra[0] * sizeof(*bigger));

			if (!bigger)
				die("alloc", -ENOMEM);
			e->ext = bigger;
			e->ext_cap = (unsigned int)ev->extra[0];
			e->st = OC_NEED_CHECK;
			ot.need++;
			return;
		}
		if (ev->res < 0)
			die("extents completion", ev->res);
		for (int i = 0; i < ev->res; i++) {
			if (e->ext[i].ptr)
				verify(e->ext[i].ptr, e->ext[i].len, at);
			else
				verify_missing(at, e->ext[i].len);
			at += e->ext[i].len;
		}
		ot_done(e);
		return;
	}
	}
	die("unknown completion tag", -EPROTO);
}

/* Closing after a signal may still deliver successful TAKEs. Those caller
 * references do not belong to the saved slots yet and must not be discarded
 * by dp_close's internal drain. READ/EXT/TAIL buffers stay allocated until
 * worker exit, even when checked close quarantines outstanding requests. */
static void on_otake_drain(const struct dp_event *ev)
{
	unsigned int kind = (unsigned int)(ev->tag & 0xff);

	if (kind == T_TAKE) {
		if (ev->res > 0 && ev->extra[0])
			dp_value_put((struct dp_value *)(uintptr_t)ev->extra[0]);
		else if (ev->res >= 0 || ev->extra[0])
			die("invalid take drain completion", -EPROTO);
		return;
	}
	if (kind != T_AVAIL && kind != T_OT_TAIL && kind != T_READ && kind != T_EXT)
		die("unexpected take drain completion", -EPROTO);
}

static int run_otake(void)
{
	struct dp_cfg cfg = { .backend = DP_BACKEND_OPAQUE, .mem = o.mem, .no_fixed_file = o.no_fixed };
	struct dp_maio_stat ms = { 0 };
	struct dp_maio_stat window_base = { 0 };
	struct dp_stat st = { 0 };
	int fd, rc, stat_rc, base_rc = -EOPNOTSUPP;
	struct fb_snap done_snap;
	char extra[512];
	bool interrupted, tail_done, tail;

	if (o.maio) {
		if (fm_import_fd) cfg.maio.import_fd = fm_import_fd;
		else {
			cfg.maio.dev = o.maio;
			cfg.maio.area_bytes = o.area;
			cfg.maio.rq_entries = o.rq_entries;
		}
	}
	/* before the listener: the registration restarts the NIC's queues, and a failure belongs in front of it */
	rc = dp_open(&cfg, &dp);
	if (rc)
		die(o.maio ? "dp_open with the MAIO binding (CAP_NET_ADMIN? MAIO kernel? memlock?)" :
			     "dp_open (memlock? OPAQUE kernel?)", rc);
	if (o.maio && !fm_shared) base_rc = dp_maio_stat(dp, &window_base);
	if (o.maio && !dp_maio_stat(dp, &ms))
		fprintf(stderr, "fb_uring %s: MAIO instance %u on %s: area %zu bytes (%zu slots), refill ring %u entries\n",
			o.mode, ms.zcrx_id, o.maio, ms.area_len, ms.area_len / (size_t)sysconf(_SC_PAGESIZE), ms.rq_entries);
	accepting = 1;
	if (stop)
		_exit(1);
	fd = fb_accept_one(o.listen, o.dev);
	accepting = 0;
	if (fd < 0 || fb_write_full(fd, "R", 1))
		return 1;
	ot.cap = o.obj ? (uint32_t)o.obj : o.chunk_given ? (uint32_t)o.chunk : 1u << 20;
	fb_xnames[X_ENTERS] = "enters";
	fb_xnames[X_SQES] = "sqes";
	fb_xnames[X_CQES] = "cqes";
	fb_xnames[X_TAKES] = "takes";
	fb_xnames[X_MAPPED] = "mapped";
	fb_xnames[X_PRESSURE] = "pressure";
	if (o.obj) {
		fb_xnames[X_OT_SIZE] = "object_bytes";
		fb_xnames[X_OT_TAIL] = "tail_bytes";
		fb_xnames[X_OT_TAIL_ERRORS] = "tail_errors";
		fb_xnames[X_OT_EOF_RANGES] = "eof_ranges";
		fb_xlevel |= 1u << X_OT_SIZE;
		fb_set(&ct.x[X_OT_SIZE], o.obj);
	}
	if (o.verify)
		verify_init();
	rc = dp_conn_open(dp, fd, T_CONN, &ot.conn);
	if (rc)
		die("dp_conn_open", rc);
	if (o.object_policy == OBJECT_BATCH32)
		return run_otake_exact();
	while (!conn_ready && !stop)
		reap(on_otake);
	if (o.obj) fb_object_contract("sink", o.mode, o.obj, o.depth, "outstanding-ranges", "unknown");
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "start");
	fb_reporter_start(o.mode, &ct);
	while (!stop && !(o.obj ? ot.tail_done : (ot.eof && ot.head == ot.tail))) {
		ot_pump();
		if (o.obj ? ot.tail_done : (ot.eof && ot.head == ot.tail))
			break;
		reap(on_otake);
		fb_set(&ct.x[X_PRESSURE], pressure_events);
	}
	/* Include pressure seen while the connection was opening as well as the
	 * final reap, even when an empty stream skips the body of the loop. */
	fb_set(&ct.x[X_PRESSURE], pressure_events);
	fb_reporter_stop();
	stat_rc = dp_stat(dp, &st);
	if (stat_rc)
		memset(&st, 0, sizeof(st));
	int maio_rc = o.maio ? dp_maio_stat(dp, &ms) : -EOPNOTSUPP;
	fb_zl_begin(o.mode);
	if (o.maio && !maio_rc)
		fb_zl_instance(o.maio, &ms);
	else if (o.maio)
		fb_zl_s("instance_status", maio_rc == -ENODATA ? "unavailable" : "error");
	fb_zl_u("bytes", ot.bytes);
	fb_zl_u("ref_bytes", ot.bytes > st.copied_bytes ? ot.bytes - st.copied_bytes : 0);
	if (o.maio && !maio_rc) {
		fb_zl_kernel(&ms);
		fb_zl_window(&window_base, &ms, !base_rc && !fm_shared);
	}
	fb_zl_store(&st, ot.values, ot.mapped);
	zl_verify();
	fb_zl_end();
	snprintf(extra, sizeof(extra), " copied=%llu backing=%llu objects=%llu stat_rc=%d fixed=%d forward_only=%llu",
		 (unsigned long long)st.copied_bytes, (unsigned long long)st.backing_bytes,
		 (unsigned long long)st.objects, stat_rc, dp_conn_fixed(ot.conn), (unsigned long long)ot.forward_only);
	interrupted = stop != 0;
	tail_done = ot.tail_done;
	tail = ot.tail_bytes != 0;
	if (o.obj) {
		size_t used = strlen(extra);

		snprintf(extra + used, sizeof(extra) - used,
			 " object_policy=exact depth=%u depth_class=%s tail_status=%s close_checked_rc=0 failure_reason=%s",
			 o.depth, o.depth == 1 ? "single" : "pipelined", interrupted || !tail_done ? "unknown" : tail ? "error" : "none",
			 interrupted ? "interrupted" : !tail_done ? "unknown" : tail ? "tail" : "none");
	}
	done_snap = fb_snap_now(&ct);
	rc = dp_conn_close(ot.conn);
	if (rc) {
		(void)dp_close_checked(dp);
		fprintf(stderr, "fb_uring %s: connection close failed (%d); refusing the run\n", o.mode, rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=close\n", o.mode, rc);
		return 1;
	}
	while (!conn_terminal)
		reap_phase(on_otake_drain, true);
	for (uint32_t i = ot.head; i != ot.tail; i++)
		if (ot.c[i % OT_RING].v) {
			dp_value_put(ot.c[i % OT_RING].v);
			ot.c[i % OT_RING].v = NULL;
		}
	rc = dp_close_checked(dp);
	if (rc || (o.obj && stop && !interrupted)) {
		fprintf(stderr, "fb_uring %s: close failed or was interrupted (%d); refusing the run\n", o.mode, rc);
		if (o.obj) printf("object_failure mode=%s close_checked_rc=%d failure_reason=%s\n",
				  o.mode, rc, rc ? "close" : "interrupted");
		return 1;
	}
	if (getenv("FB_RUN_NONCE")) fb_identity(o.mode, "end");
	fb_done_snapshot(o.mode, &done_snap, extra);
	return o.obj && (interrupted || !tail_done || tail) ? 1 : 0;
}

static int run_zcrelay(void);
static int fm_uring_worker(unsigned int i, int fd, const char *listen, const char *connect)
{
	(void)i;
	fm_import_fd = fd;
	o.listen = listen;
	o.connect = connect;
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	if (!strcmp(o.mode, "mosend")) return run_osend();
	if (!strcmp(o.mode, "zcsink")) return run_zcsink();
	if (!strcmp(o.mode, "zcrelay")) return run_zcrelay();
	return run_otake();
}

/* ---- zcrelay: RECV_ZC in, SEND_ZC out ---- */

/*
 * zcrelay (CFG=zcrelay in run.sh): the forwarder that the io_uring interface itself offers for payload in the area of
 * a MAIO instance, without OPAQUE. It is the baseline of fb_opaque --maio (mopaque), which does the same job with
 * the object interface and leaves every lifetime to the kernel. Like fb_opaque it listens on --listen (bound to
 * --dev, the front NIC, where the instance is registered before it listens), connects to --connect from --bind on
 * --bind-dev, waits for the server's READY byte, passes its own to the client, and forwards both directions until
 * both have seen EOF and been shut down.
 *
 * Per direction: one multishot RECV_ZC request on the input socket (--chunk bytes at a time, 1 MiB by default, so a
 * request that has its bytes ends and is posted again) posts a CQE per fragment: a reference to the bytes in a slot
 * of the area, with one user reference the slot keeps until it is returned through the refill ring. After each
 * reap the CQEs of the direction become one send: a single IORING_OP_SEND_ZC with IORING_SEND_VECTORIZED, one iovec
 * per run of bytes in the mapped area (runs that follow each other in the area are one iovec), up to 1024. One send
 * is in flight per direction, so the bytes stay in order; the next one waits for the first CQE of the last, which
 * comes when TCP has the bytes queued, not when it has sent them. The input is read again while the bytes received
 * and not yet queued are below --window (4 MiB), so TCP's flow control slows the sender when this process cannot
 * keep up.
 *
 * What the application has to do that OPAQUE does for it: SEND_ZC pins the pages of every send (get_user_pages) and
 * takes a notification CQE when TCP is done with them, and a slot may go back through the refill ring only then:
 * a slot returned earlier would reach the page pool and the device while TCP still has its bytes. So every send
 * keeps the CQEs it carries, and the refill entries are written at its notification (one per CQE, the tail
 * published once per reap, the ring flushed when full). Each slot has two lifetimes, the CQE's and the send's
 * notification. IORING_SEND_ZC_REPORT_USAGE makes a notification say whether the kernel copied after all
 * (zc_copied); with the dhclient packet tap in the transmit path that is every send, so the passes take it out
 * (fwd_pass.sh, tapctl) and count skb_copy_ubufs. The bytes of the back direction (answers of request/response runs)
 * come in on the back NIC, which has no provider: RECV_ZC copies them into the area. -ENOMEM (no free slot for a
 * copy), -ENOSPC (CQ full) and -EINTR end a request: the slots go back, the ring is flushed and the request is
 * posted again (rearms; 1 ms later if it got nothing).
 * The "zcrx" line (fb_zcrx.h) adds sends, notifs and zc_copied; the tick and done lines count notifs, zc_copied,
 * sends and cqovf_seen (reaps that found IORING_SQ_CQ_OVERFLOW set, as for uzc/uzcf). The done line also reports
 * notif_due, the remaining promised send notifications across both directions, drain_tries after the final drain, and
 * sig, the number of SIGINT/SIGTERM deliveries handled by on_signal, sampled after the drain. Drain qualification
 * applies only to single-flow: main installs on_signal before any SEND_ZC submission, unconditionally replacing an
 * inherited SIG_IGN when signal() succeeds. In an exec-started single-flow process, before installation, a delivered
 * signal with the default disposition terminates; an inherited SIG_IGN ignores it. A multi-worker child can instead
 * inherit the supervisor's fm_signal before fm_uring_worker installs on_signal, so its sig=0 does not certify an
 * uninterrupted drain. The done line does not identify the worker count; single-flow must be established separately.
 */
enum {
	ZR_SQ = 64,		/* SQ entries: per direction a request and a send */
	ZR_CQ = 8192,		/* CQ entries: a call posts a CQE per fragment, a send two */
	ZR_IOV_MAX = 1024,	/* iovecs of one SEND_ZC: UIO_MAXIOV */
	ZR_TAG_MAX = 0x1000,	/* a user_data below this is the RECV_ZC request of a direction, above it a struct zsend * */
	ZR_CHUNK = 1 << 20,	/* bytes of one RECV_ZC request when --chunk is not given */
};

struct zfrag {
	uint64_t cqe_off;	/* the CQE's offset word (area id and offset): what the refill entry names */
	uint32_t len;
};

struct zsend {
	unsigned int dir, n;
	uint64_t bytes;
	struct zfrag f[];	/* the CQEs it carries: their slots go back at its notification */
};

struct zdir {
	int id, in, out;
	bool live, eof, shut, progress, recover;
	int last_res;
	uint64_t req_bytes;		/* bytes of the RECV_ZC request in flight */
	struct zfrag *pend;		/* received, not yet in a send: [head, head + n) */
	unsigned int head, n, cap;
	uint64_t pend_bytes;
	struct zsend *flight;		/* the send between its SQE and its first CQE */
	uint64_t flight_bytes;
	uint64_t since_eor;		/* staged bytes since this direction's last MSG_EOR */
	struct iovec iov[ZR_IOV_MAX];	/* the send's iovecs: read when the SQE is submitted, so not shared */
};

static struct zdir zd[2];
static uint64_t zr_chunk, zr_sends, zr_notifs, zr_zc_copied;
static unsigned int zr_due;		/* sends whose notification has not come */

static void zr_extra(void)
{
	fb_zl_u("sends", zr_sends);
	fb_zl_u("notifs", zr_notifs);
	fb_zl_u("zc_copied", zr_zc_copied);
}

static void zr_arm(struct zdir *x)
{
	struct io_uring_sqe *s = ring_sqe(&zc.r);

	if (!s)
		return;		/* the SQ is full: the next pass again */
	s->opcode = IORING_OP_RECV_ZC;
	s->fd = x->in;
	s->len = (uint32_t)zr_chunk;
	s->ioprio = IORING_RECV_MULTISHOT;
	s->zcrx_ifq_idx = zc.m.id;
	s->user_data = 0x100u | (unsigned int)x->id;
	x->live = true;
	x->progress = false;
	x->req_bytes = 0;
}

/* One data CQE: res bytes in one slot of the area, by reference or copied there. Queue it for the next send. */
static void zr_data(struct zdir *x, const struct ring_event *ev)
{
	uint64_t off = ev->extra[0] & MAIO_OFF_MASK;
	uint32_t len = (uint32_t)ev->res;

	if (ev->res <= 0 || off + len > zc.m.area_len || (off & (zc.m.slot - 1)) + len > zc.m.slot) {
		fprintf(stderr, "fb_uring zcrelay: bad data completion: res %d at area offset %llu (area %zu bytes, slots of %zu)\n",
			ev->res, (unsigned long long)off, zc.m.area_len, zc.m.slot);
		zc_die("data completion", -EPROTO);
	}
	if (x->head + x->n == x->cap) {
		if (x->head) {
			memmove(x->pend, x->pend + x->head, x->n * sizeof(*x->pend));
			x->head = 0;
		} else {
			struct zfrag *bigger = realloc(x->pend, (x->cap ? 2 * x->cap : 1024) * sizeof(*bigger));

			if (!bigger)
				zc_die("alloc", -ENOMEM);
			x->pend = bigger;
			x->cap = x->cap ? 2 * x->cap : 1024;
		}
	}
	x->pend[x->head + x->n++] = (struct zfrag){ .cqe_off = ev->extra[0], .len = len };
	x->pend_bytes += len;
	x->req_bytes += len;
	zc.bytes += len;
	zc.cqes++;
	x->progress = true;
}

/* The request ended. As zc_final(): 0 is EOF, or with --chunk a request that has its bytes; ENOMEM, ENOSPC and EINTR post it again. */
static void zr_final(struct zdir *x, int32_t res)
{
	static bool warned;

	x->live = false;
	x->last_res = res;
	if (res == 0) {
		if (x->req_bytes != zr_chunk)
			x->eof = true;
		return;
	}
	if (res == -EINTR && stop)
		return;
	if (res == -ENOMEM || res == -ENOSPC || res == -EINTR) {
		if (!warned) {
			warned = true;
			fprintf(stderr, "fb_uring zcrelay: RECV_ZC ended with %s (%s); the slots go back and a new request is "
				"posted (counted as rearms; once per run)\n", strerror(-res),
				res == -ENOMEM ? "the receive area has no free slot: a larger --area avoids it" :
				res == -ENOSPC ? "the CQ ring was full" : "interrupted");
		}
		x->recover = true;
		return;
	}
	zc_die("recv_zc completion", res);
}

/* As for an unlinked uzc send: count staged bytes per socket, and let EOR win over MORE. */
static void zr_eor(struct zdir *x, struct io_uring_sqe *s, uint64_t bytes)
{
	if (o.eor) {
		x->since_eor += bytes;
		if (x->since_eor >= o.eor) {
			s->msg_flags = (s->msg_flags & ~(uint32_t)MSG_MORE) | MSG_EOR;
			x->since_eor = 0;
			fb_add(&ct.x[X_EORS], 1);
		}
	}
}

/* Send the queued fragments of a direction: one SEND_ZC, the CQEs of the reap in order, runs in the area merged. */
static void zr_send(struct zdir *x)
{
	struct io_uring_sqe *s;
	struct zsend *zs;
	unsigned int n = 0, niov = 0;
	uint64_t bytes = 0;

	while (n < x->n) {
		const struct zfrag *f = &x->pend[x->head + n];
		unsigned char *p = zc.m.area + (f->cqe_off & MAIO_OFF_MASK);

		if (niov && (unsigned char *)x->iov[niov - 1].iov_base + x->iov[niov - 1].iov_len == p)
			x->iov[niov - 1].iov_len += f->len;
		else if (niov < ZR_IOV_MAX)
			x->iov[niov++] = (struct iovec){ .iov_base = p, .iov_len = f->len };
		else
			break;
		bytes += f->len;
		n++;
	}
	zs = malloc(sizeof(*zs) + n * sizeof(zs->f[0]));
	if (!zs)
		zc_die("alloc", -ENOMEM);
	s = ring_sqe(&zc.r);
	if (!s) {		/* the SQ is full: the next pass again */
		free(zs);
		return;
	}
	zs->dir = (unsigned int)x->id;
	zs->n = n;
	zs->bytes = bytes;
	memcpy(zs->f, x->pend + x->head, n * sizeof(zs->f[0]));
	s->opcode = IORING_OP_SEND_ZC;
	s->fd = x->out;
	s->addr = (uintptr_t)x->iov;
	s->len = niov;
	s->msg_flags = MSG_WAITALL;
	zr_eor(x, s, bytes);
	s->ioprio = IORING_SEND_ZC_REPORT_USAGE | IORING_SEND_VECTORIZED;
	s->user_data = (uintptr_t)zs;
	x->head += n;
	x->n -= n;
	if (!x->n)
		x->head = 0;
	x->pend_bytes -= bytes;
	x->flight = zs;
	x->flight_bytes = bytes;
}

/* A send's slots go back through the refill ring, one entry per CQE, and its record is gone. */
static void zr_release(struct zsend *zs)
{
	if (fm_shared) {
		int rc = fm_refill_many(fm_shared, zs->f, sizeof(zs->f[0]), zs->n, zc_shared_flush, NULL);
		if (rc < 0) zc_die("shared refill", rc);
	} else {
		for (unsigned int i = 0; i < zs->n; i++) zc_refill(zs->f[i].cqe_off, zs->f[i].len);
	}
	free(zs);
}

/* The first CQE of a send: the bytes are queued to TCP. The notification comes later, when TCP is done with the pages. */
static void zr_sent(struct zsend *zs, const struct ring_event *ev)
{
	struct zdir *x = &zd[zs->dir];

	if (ev->res != (int32_t)zs->bytes) {
		fprintf(stderr, "fb_uring zcrelay: a send of %llu bytes completed with %d\n", (unsigned long long)zs->bytes, ev->res);
		zc_die("send completion", ev->res < 0 ? ev->res : -EPROTO);
	}
	x->flight = NULL;
	x->flight_bytes = 0;
	fb_add(&ct.bytes[x->id], zs->bytes);
	fb_add(&ct.ops[x->id], 1);
	fb_add(&ct.x[X_SENDS], 1);
	zr_sends++;
	if (ev->flags & IORING_CQE_F_MORE)
		zr_due++;
	else
		zr_release(zs);		/* no notification will come: nothing is pinned */
}

static void zr_notif(struct zsend *zs, const struct ring_event *ev)
{
	zr_due--;
	zr_notifs++;
	fb_add(&ct.x[X_NOTIFS], 1);
	if ((uint32_t)ev->res & IORING_NOTIF_USAGE_ZC_COPIED) {
		zr_zc_copied++;
		fb_add(&ct.x[X_COPIED], 1);
	}
	zr_release(zs);
}

static void zr_cqe(const struct ring_event *ev)
{
	if (ev->tag < ZR_TAG_MAX) {
		struct zdir *x = &zd[ev->tag & 1];

		if (ev->flags & IORING_CQE_F_MORE)
			zr_data(x, ev);
		else if (ev->res > 0)
			zc_die("a final completion carries bytes", -EPROTO);
		else
			zr_final(x, ev->res);
		return;
	}
	if (ev->flags & IORING_CQE_F_NOTIF)
		zr_notif((struct zsend *)(uintptr_t)ev->tag, ev);
	else
		zr_sent((struct zsend *)(uintptr_t)ev->tag, ev);
}

/* Stage whatever the direction can do now: a send, the next request, and the EOF it forwards. */
static void zr_pump(struct zdir *x)
{
	if (!x->flight && x->n)
		zr_send(x);
	if (!x->live && !x->eof && x->pend_bytes + x->flight_bytes < o.window) {
		if (x->recover) {	/* after -ENOMEM and the like: the slots go back first, an empty request waits a moment */
			zc_flush();
			if (!x->progress)
				usleep(1000);
			zc.rearms++;
			x->recover = false;
		}
		zr_arm(x);
	}
	if (x->eof && !x->n && !x->flight && !x->shut) {
		if (shutdown(x->out, SHUT_WR))
			zc_die("shutdown", -errno);
		x->shut = true;
	}
}

/* As for uzc/uzcf, sample the CQ overflow flag after each reap, including the final drain. */
static void zr_watch_cq(void)
{
	if (ring_cq_overflowing(&zc.r))
		fb_add(&ct.x[X_CQOVF_SEEN], 1);
}

/* Wait for the notifications of the sends TCP still holds (they come as it gets the bytes acked), at most 5 s. */
static int zr_drain(void)
{
	int tries;

	for (tries = 0; zr_due && !stop && tries < 50; tries++) {
		struct __kernel_timespec ts = { .tv_nsec = 100000000 };
		struct io_uring_getevents_arg arg = { .ts = (uintptr_t)&ts };
		struct ring_event ev;

		syscall(__NR_io_uring_enter, zc.r.fd, 0, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
		while (ring_peek(&zc.r, &ev))
			zr_cqe(&ev);
		zr_watch_cq();
	}
	zc_publish_rq();
	return tries;
}

static int run_zcrelay(void)
{
	int front, back, rc, close_rc = 0, drain_tries;
	char ready, extra[96];
	struct fb_snap done_snap;

	zr_chunk = o.chunk_given ? o.chunk : ZR_CHUNK;
	zc_open(ZR_SQ, ZR_CQ);
	zc_extra = zr_extra;
	accepting = 1;
	if (stop)
		_exit(1);
	front = fb_accept_one(o.listen, o.dev);
	accepting = 0;
	if (front < 0)
		return 1;
	back = fb_connect(o.connect, o.bind, o.bind_dev);
	if (back < 0 || fb_read_full(back, &ready, 1)) {
		fprintf(stderr, "fb_uring zcrelay: no READY byte from the server\n");
		return 1;
	}
	zd[0].id = 0;
	zd[0].in = front;
	zd[0].out = back;
	zd[1].id = 1;
	zd[1].in = back;
	zd[1].out = front;
	fb_xnames[X_ENTERS] = "enters";
	fb_xnames[X_SQES] = "sqes";
	fb_xnames[X_CQES] = "cqes";
	fb_xnames[X_NOTIFS] = "notifs";
	fb_xnames[X_COPIED] = "zc_copied";
	fb_xnames[X_SENDS] = "sends";
	fb_xnames[X_CQOVF_SEEN] = "cqovf_seen";
	if (o.eor)
		fb_xnames[X_EORS] = "eors";
	fb_reporter_start(o.mode, &ct);
	if (fb_write_full(front, "R", 1))
		return 1;
	rc = zc_nonblock(front);
	if (!rc) rc = zc_nonblock(back);
	if (rc) zc_die("cannot set RECV_ZC socket nonblocking", rc);
	for (;;) {
		struct ring_event ev;

		zr_pump(&zd[0]);
		zr_pump(&zd[1]);
		if (stop || (zd[0].shut && zd[1].shut))
			break;
		rc = ring_submit(&zc.r, 1);
		if (rc < 0 && rc != -EINTR && rc != -EBUSY && rc != -EAGAIN)
			zc_die("io_uring_enter", rc);
		while (ring_peek(&zc.r, &ev))
			zr_cqe(&ev);
		zr_watch_cq();
		zc_publish_rq();
		fb_set(&ct.x[X_ENTERS], zc.r.n_enters);
		fb_set(&ct.x[X_SQES], zc.r.n_sqes);
		fb_set(&ct.x[X_CQES], zc.r.n_cqes);
	}
	if (close(front)) close_rc = -errno;
	if (close(back) && !close_rc) close_rc = -errno;
	drain_tries = zr_drain();
	fb_reporter_stop();
	zc_print();
	snprintf(extra, sizeof(extra), " notif_due=%u drain_tries=%d sig=%jd", zr_due, drain_tries,
		 (intmax_t)__atomic_load_n(&signal_count, __ATOMIC_RELAXED));
	if (stop || zr_due || zd[0].live || zd[1].live || zd[0].flight || zd[1].flight || zd[0].n || zd[1].n) {
		fprintf(stderr, "fb_uring zcrelay: unretired work; resources retained until exit\n");
		return 1;
	}
	done_snap = fb_snap_now(&ct);
	rc = zc_close_checked();
	if (!close_rc) close_rc = rc;
	if (close_rc) {
		fprintf(stderr, "fb_uring zcrelay: checked close failed (%d); refusing the run\n", close_rc);
		return 1;
	}
	fb_done_snapshot(o.mode, &done_snap, extra);
	return 0;
}

int main(int argc, char **argv)
{
	const char *usink_bad_option = NULL;

	if (argc < 2)
		usage();
	o.mode = argv[1];
	for (int i = 2; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		bool inline_value = false;

		/* These new options accept both --option=value and --option value. */
		if (!strncmp(a, "--obj=", 6)) { v = a + 6; a = "--obj"; inline_value = true; }
		else if (!strncmp(a, "--object-size=", 14)) { v = a + 14; a = "--object-size"; inline_value = true; }
		else if (!strncmp(a, "--object-policy=", 16)) { v = a + 16; a = "--object-policy"; inline_value = true; }
		else if (!strncmp(a, "--rx-api=", 9)) { v = a + 9; a = "--rx-api"; inline_value = true; }
		else if (!strncmp(a, "--unit-policy=", 14)) { v = a + 14; a = "--unit-policy"; inline_value = true; }
		else if (!strncmp(a, "--sq-entries=", 13)) { v = a + 13; a = "--sq-entries"; inline_value = true; }
		else if (!strncmp(a, "--cq-entries=", 13)) { v = a + 13; a = "--cq-entries"; inline_value = true; }
		else if (!strncmp(a, "--submit-policy=", 16)) { v = a + 16; a = "--submit-policy"; inline_value = true; }
		else if (!strncmp(a, "--wait-policy=", 14)) { v = a + 14; a = "--wait-policy"; inline_value = true; }

		/* Defaults shared with other modes do not imply these options were
		 * supplied. Record explicit unsupported options, including flags
		 * whose value would otherwise be indistinguishable from a default. */
		if (!strcmp(o.mode, "usink") && strcmp(a, "--listen") && strcmp(a, "--dev") &&
		    strcmp(a, "--chunk") && strcmp(a, "--verify") && strcmp(a, "--no-fixed-file") &&
		    strcmp(a, "--rx-api") && strcmp(a, "--unit-policy") && strcmp(a, "--depth") && strcmp(a, "--compare-ms") &&
		    strcmp(a, "--sq-entries") && strcmp(a, "--cq-entries") &&
		    !usink_bad_option)
			usink_bad_option = a;

		if (!strcmp(a, "--more")) {	/* the options without a value */
			o.more = true;
			continue;
		}
		if (!strcmp(a, "--no-rx-copy")) {
			o.norx = true;
			continue;
		}
		if (!strcmp(a, "--no-prepare")) {
			o.no_prepare = true;
			continue;
		}
		if (!strcmp(a, "--no-fixed-file")) {
			o.no_fixed = true;
			continue;
		}
		if (!strcmp(a, "--verify")) {
			o.verify = true;
			continue;
		}
		if (!v) {
			fprintf(stderr, "fb_uring: option %s needs a value\n", a);
			return 2;
		}
		if (!inline_value) i++;
		if (!strcmp(a, "--listen")) o.listen = v;
		else if (!strcmp(a, "--connect")) o.connect = v;
		else if (!strcmp(a, "--bind")) o.bind = v;
		else if (!strcmp(a, "--dev")) o.dev = v;
		else if (!strcmp(a, "--bind-dev")) o.bind_dev = v;
		else if (!strcmp(a, "--buf")) o.buf = strtoull(v, NULL, 0);
		else if (!strcmp(a, "--chunk")) { o.chunk = strtoull(v, NULL, 0); o.chunk_given = true; }
		else if (!strcmp(a, "--obj") || !strcmp(a, "--object-size")) {
			uint64_t n = parse_count(a, v);

			if (o.object_size_given || !n || n > (64u << 20)) {
				fprintf(stderr, "fb_uring: object size must be specified once, from 1 to 67108864 bytes\n");
				return 2;
			}
			o.obj = (size_t)n;
			o.object_size_given = true;
		}
		else if (!strcmp(a, "--object-policy")) {
			if (o.object_policy_given) return 2;
			if (!strcmp(v, "receiver")) o.object_policy = OBJECT_RECEIVER;
			else if (!strcmp(v, "batch32")) o.object_policy = OBJECT_BATCH32;
			else { fprintf(stderr, "fb_uring: --object-policy wants receiver or batch32\n"); return 2; }
			o.object_policy_given = true;
		}
		else if (!strcmp(a, "--area")) { o.area = parse_count(a, v); o.area_given = true; }
		else if (!strcmp(a, "--rq-entries")) {
			uint64_t n = parse_count(a, v);

			if (!n || n > MAIO_RQ_MAX) {
				fprintf(stderr, "fb_uring: --rq-entries wants 1 to %d, got '%s'\n", MAIO_RQ_MAX, v);
				return 2;
			}
			o.rq_entries = 1;	/* the kernel rounds up to a power of two: say it here, the layout depends on it */
			while (o.rq_entries < n)
				o.rq_entries <<= 1;
			o.rq_given = true;
		}
		else if (!strcmp(a, "--maio")) o.maio = v;
		else if (!strcmp(a, "--mem")) { o.mem = parse_count(a, v); o.mem_given = true; }
		else if (!strcmp(a, "--object-ms")) {
			uint64_t n = parse_count(a, v);
			if (o.object_ms_given || !n || n > 30000) return 2;
			o.object_ms = (uint32_t)n;
			o.object_ms_given = true;
		}
		else if (!strcmp(a, "--compare-ms")) {
			uint64_t n = parse_count(a, v);
			if (o.compare_ms || !n || n > 30000) return 2;
			o.compare_ms = (unsigned int)n;
		}
		else if (!strcmp(a, "--window")) { o.window = parse_count(a, v); o.window_given = true; }
		else if (!strcmp(a, "--depth")) {
			if (!strcmp(o.mode, "usink")) {
				uint64_t n = parse_count(a, v);

				if (!n || n > US_SINGLE_MAX) {
					fprintf(stderr, "fb_uring usink: --depth wants 1 to %d\n", US_SINGLE_MAX);
					return 2;
				}
				o.depth = (unsigned int)n;
			} else {
				char *end;
				const char *start = v;
				unsigned long n;

				while (isspace((unsigned char)*start)) start++;
				errno = 0;
				n = strtoul(v, &end, 0);
				if (*start == '-' || errno || end == v || *end || n > UINT_MAX) {
					fprintf(stderr, "fb_uring: invalid --depth '%s'\n", v);
					return 2;
				}
				o.depth = (unsigned int)n;
			}
			o.depth_given = true;
		}
		else if (!strcmp(a, "--rx-api")) {
			o.us_rx_given = true;
			if (!strcmp(v, "single")) o.us_rx_api = US_RX_SINGLE;
			else if (!strcmp(v, "multishot")) o.us_rx_api = US_RX_MULTISHOT;
			else { fprintf(stderr, "fb_uring: --rx-api wants single or multishot\n"); return 2; }
		}
		else if (!strcmp(a, "--unit-policy")) {
			o.us_unit_given = true;
			if (!strcmp(v, "cap")) o.us_unit_policy = US_UNIT_CAP;
			else if (!strcmp(v, "exact")) o.us_unit_policy = US_UNIT_EXACT;
			else { fprintf(stderr, "fb_uring: --unit-policy wants cap or exact\n"); return 2; }
		}
		else if (!strcmp(a, "--submit-policy")) {
			if (!strcmp(v, "rounds")) o.tx_submit_policy = TX_SUB_ROUNDS;
			else if (!strcmp(v, "rolling")) o.tx_submit_policy = TX_SUB_ROLLING;
			else { fprintf(stderr, "fb_uring: --submit-policy wants rounds or rolling\n"); return 2; }
		}
		else if (!strcmp(a, "--wait-policy")) {
			if (!strcmp(v, "one")) o.tx_wait_policy = TX_WAIT_ONE;
			else if (!strcmp(v, "batch")) o.tx_wait_policy = TX_WAIT_BATCH;
			else { fprintf(stderr, "fb_uring: --wait-policy wants one or batch\n"); return 2; }
		}
		else if (!strcmp(a, "--ordered")) o.ordered = parse_ordered(v);
		else if (!strcmp(a, "--vec")) o.vec = parse_vec(v);
		else if (!strcmp(a, "--vec-layout")) { o.layout = parse_layout(v); o.layout_given = true; }
		else if (!strcmp(a, "--eor-bytes")) o.eor = parse_count(a, v);
		else if (!strcmp(a, "--sq-entries")) { o.sq_entries = parse_sq_entries(a, v); o.sq_given = true; }
		else if (!strcmp(a, "--cq-entries")) { o.cq_entries = parse_cq_entries(a, v); o.cq_given = true; }
		else if (!strcmp(a, "--secs")) { o.secs = atof(v); o.secs_given = true; }
		else if (!strcmp(a, "--rate")) o.rate = strtoull(v, NULL, 0);
		else if (!strcmp(a, "--workers")) { uint64_t n = parse_count(a, v); if (!n || n > FM_MAX) return 2; fm_opts.workers = (unsigned int)n; }
		else if (!strcmp(a, "--worker-cpus")) fm_opts.cpus = v;
		else if (!strcmp(a, "--flow-log-prefix")) fm_opts.prefix = v;
		else usage();
	}
	if (usink_bad_option) {
		fprintf(stderr, "fb_uring usink: unsupported option %s\n", usink_bad_option);
		return 2;
	}
	if (o.object_policy_given && !o.obj) {
		fprintf(stderr, "fb_uring: --object-policy requires --object-size\n");
		return 2;
	}
	if (o.obj && (!strcmp(o.mode, "otake") || !strcmp(o.mode, "motake")) && !o.object_policy_given) {
		fprintf(stderr, "fb_uring: otake/motake object mode requires --object-policy receiver or batch32\n");
		return 2;
	}
	if (o.obj && o.object_policy == OBJECT_UNSPECIFIED) o.object_policy = OBJECT_RECEIVER;
	if (o.object_ms_given && o.object_policy != OBJECT_BATCH32) {
		fprintf(stderr, "fb_uring: --object-ms is batch32 only\n");
		return 2;
	}
	if (o.object_policy == OBJECT_BATCH32) {
		if (!o.obj || (strcmp(o.mode, "otake") && strcmp(o.mode, "motake")) ||
		    (o.obj != 1024 && o.obj != 4096 && o.obj != 16384 && o.obj != 65536) ||
		    o.verify || o.chunk_given || o.secs_given || o.rate || fm_opts.workers != 1 ||
		    fm_opts.cpus || fm_opts.prefix) {
			fprintf(stderr, "fb_uring: batch32 requires matrix geometry and consume-only otake/motake; no --chunk, --verify, --secs, pacing or workers\n");
			return 2;
		}
		if (!o.depth_given) o.depth = 64;
		if (o.depth < 32 || o.depth > OE_MAX) {
			fprintf(stderr, "fb_uring: batch32 requires --depth 32..256 total cleanup credits\n");
			return 2;
		}
	}
	if (o.obj && strcmp(o.mode, "osink") && strcmp(o.mode, "otake") && strcmp(o.mode, "motake") && strcmp(o.mode, "zcsink") && strcmp(o.mode, "urelay") &&
	    strcmp(o.mode, "usend") && strcmp(o.mode, "osend") && strcmp(o.mode, "mosend")) {
		fprintf(stderr, "fb_uring: --object-size is unsupported for this mode\n");
		return 2;
	}
	if (o.obj && o.chunk_given) {
		fprintf(stderr, "fb_uring: --object-size and --chunk select different receive modes\n");
		return 2;
	}
	if (o.obj && !strcmp(o.mode, "zcsink") && o.obj > (1u << 20)) {
		fprintf(stderr, "fb_uring zcsink: --obj is limited to 1048576 bytes for bounded fragment references\n");
		return 2;
	}
	if (o.obj && !strcmp(o.mode, "zcsink") && fm_opts.workers != 1) {
		fprintf(stderr, "fb_uring zcsink: fixed objects require a private ring and MAIO owner\n");
		return 2;
	}
	if (o.obj && !strcmp(o.mode, "urelay") && ((o.depth_given && o.depth != 1) || o.verify)) {
		fprintf(stderr, "fb_uring urelay: --obj uses depth 1; verify at the receiving sink\n");
		return 2;
	}
	if (o.obj && !strcmp(o.mode, "osink") && o.depth > OS_RING) {
		fprintf(stderr, "fb_uring osink: --obj supports depth 1 to %d\n", OS_RING);
		return 2;
	}
	if (strcmp(o.mode, "usink") && (o.us_rx_given || o.us_unit_given)) {
		fprintf(stderr, "fb_uring: --rx-api and --unit-policy currently apply only to usink\n");
		return 2;
	}
	if (o.compare_ms) {
		bool named = !strcmp(o.mode, "otake") || !strcmp(o.mode, "motake");
		if ((!named && strcmp(o.mode, "usink") && strcmp(o.mode, "osink")) || !o.listen ||
		    o.verify || o.secs_given || o.rate || o.object_ms || fm_opts.workers != 1 ||
		    !strcmp(fb_rx_id(), "unknown") || (named && o.object_policy != OBJECT_BATCH32) || (!named && o.obj) ||
		    (!named && o.chunk != 1024 && o.chunk != 4096 && o.chunk != 16384 && o.chunk != 65536) ||
		    (!strcmp(o.mode, "usink") && (o.us_rx_api != US_RX_MULTISHOT || o.us_unit_policy != US_UNIT_CAP))) {
			fprintf(stderr, "fb_uring: --compare-ms requires a receive matrix arm/N, FB_RUN_NONCE, multishot/cap or exact objects; no verification, pacing, TX timer or workers\n");
			return 2;
		}
		if (!o.sq_given) o.sq_entries = 256;
		if (!o.cq_given) o.cq_entries = 1024;
		if (!o.sq_entries || !o.cq_entries) return 2;
	}
	if (!strcmp(o.mode, "usink") && o.us_rx_api == US_RX_MULTISHOT) {
		if (o.depth_given) { fprintf(stderr, "fb_uring usink: unsupported option --depth\n"); return 2; }
		if ((o.sq_given && !o.sq_entries) || (o.cq_given && !o.cq_entries)) {
			fprintf(stderr, "fb_uring usink: unsupported option --%s with zero entries\n",
				o.sq_given && !o.sq_entries ? "sq-entries" : "cq-entries");
			return 2;
		}
		if (o.us_unit_policy != US_UNIT_CAP) {
			fprintf(stderr, "fb_uring usink: multishot supports only cap policy\n");
			return 2;
		}
	}
	if (!strcmp(o.mode, "urelay") && o.chunk_given) {
		fprintf(stderr, "fb_uring urelay: --chunk is unused; use --buf for the receive capacity\n");
		return 2;
	}
	if (!o.buf || o.buf > (64u << 20) || !o.chunk || !o.depth)
		usage();
	if (o.ordered && strcmp(o.mode, "usend") && strcmp(o.mode, "uzc") && strcmp(o.mode, "uzcf")) {
		fprintf(stderr, "fb_uring: --ordered applies to usend, uzc and uzcf\n");
		return 2;
	}
	if (o.norx && strcmp(o.mode, "uzcf")) {
		fprintf(stderr, "fb_uring %s: --no-rx-copy applies to uzcf only: IORING_SEND_ZC_NO_RX_COPY takes a registered buffer "
			"(uzc pins its pages on every send and usend copies; the other modes are not SEND_ZC)\n", o.mode);
		return 2;
	}
	if (o.eor && strcmp(o.mode, "uzc") && strcmp(o.mode, "uzcf") && strcmp(o.mode, "zcrelay")) {
		fprintf(stderr, "fb_uring %s: --eor-bytes applies to uzc, uzcf and zcrelay: MSG_EOR bounds the chains SEND_ZC stacks its notifications in "
			"(usend copies, osend has no notification)\n", o.mode);
		return 2;
	}
	if (o.no_prepare && ((strcmp(o.mode, "osend") && strcmp(o.mode, "mosend")) || !o.vec)) {
		fprintf(stderr, "fb_uring %s: --no-prepare applies to osend or mosend with --vec: it sends every vector with dp_sendv, staged again each time, "
			"instead of preparing it once (the other senders and the sends of one range have no vector to prepare)\n", o.mode);
		return 2;
	}
	if (o.no_fixed && strcmp(o.mode, "usend") && strcmp(o.mode, "uzc") && strcmp(o.mode, "uzcf") && strcmp(o.mode, "osend") && strcmp(o.mode, "mosend") &&
	    strcmp(o.mode, "osink") && strcmp(o.mode, "otake") && strcmp(o.mode, "motake") && strcmp(o.mode, "usink")) {
		fprintf(stderr, "fb_uring %s: --no-fixed-file applies to usink, usend, uzc and uzcf (they register their socket with the ring) and to osend, "
			"osink, otake and motake (libdp registers the connection's); %s registers no socket\n", o.mode, o.mode);
		return 2;
	}
	if ((o.sq_given || o.cq_given) && strcmp(o.mode, "usend") && strcmp(o.mode, "uzc") &&
	    strcmp(o.mode, "uzcf") && strcmp(o.mode, "osend") && strcmp(o.mode, "mosend") &&
	    strcmp(o.mode, "osink") && strcmp(o.mode, "usink") && strcmp(o.mode, "zcsink") &&
	    !(o.compare_ms && (!strcmp(o.mode, "otake") || !strcmp(o.mode, "motake")))) {
		fprintf(stderr, "fb_uring %s: --sq-entries and --cq-entries apply to TX and single-shot sink controls; zcsink accepts --cq-entries only\n", o.mode);
		return 2;
	}
	if (!strcmp(o.mode, "zcsink") && o.sq_given) {
		fprintf(stderr, "fb_uring zcsink: --sq-entries is not supported\n");
		return 2;
	}
	if ((o.tx_submit_policy || o.tx_wait_policy) && strcmp(o.mode, "usend") && strcmp(o.mode, "uzc") &&
	    strcmp(o.mode, "uzcf") && strcmp(o.mode, "osend") && strcmp(o.mode, "mosend")) {
		fprintf(stderr, "fb_uring %s: TX submit/wait policies apply to TX senders\n", o.mode);
		return 2;
	}
	if (o.tx_submit_policy && o.ordered == ORD_ONE && o.depth_given && o.depth != 1) {
		fprintf(stderr, "fb_uring: --ordered one cannot satisfy the requested matched depth\n");
		return 2;
	}
	if (o.ordered == ORD_ONE)
		o.depth = 1;
	if (o.obj && (!strcmp(o.mode, "usend") || !strcmp(o.mode, "osend") || !strcmp(o.mode, "mosend")) &&
	    (o.depth != 1 || o.vec || o.more || o.ordered == ORD_LINK)) {
		fprintf(stderr, "fb_uring: --obj sender requires depth 1, no vector, no MSG_MORE and no linked chain\n");
		return 2;
	}
	if ((!strcmp(o.mode, "usend") || !strcmp(o.mode, "uzc") || !strcmp(o.mode, "uzcf")) &&
	    o.tx_submit_policy == TX_SUB_ROLLING) {
		fprintf(stderr, "fb_uring: rolling is a named-only control; raw rolling sends can interleave\n");
		return 2;
	}
	if ((!strcmp(o.mode, "usend") || !strcmp(o.mode, "uzc") || !strcmp(o.mode, "uzcf")) &&
	    o.tx_submit_policy == TX_SUB_ROUNDS && o.depth > 1 && o.ordered != ORD_LINK) {
		fprintf(stderr, "fb_uring: raw rounds at depth above one require --ordered link\n");
		return 2;
	}
	if (o.sq_entries && o.cq_entries && o.cq_entries < o.sq_entries) {
		fprintf(stderr, "fb_uring: --cq-entries must be at least --sq-entries\n");
		return 2;
	}
	if (o.sq_entries && o.depth > o.sq_entries) {
		fprintf(stderr, "fb_uring: --depth exceeds requested --sq-entries\n");
		return 2;
	}
	if (o.layout_given && !o.vec) {
		fprintf(stderr, "fb_uring: --vec-layout needs --vec\n");
		return 2;
	}
	if (o.vec) {
		bool raw = !strcmp(o.mode, "usend") || !strcmp(o.mode, "uzc") || !strcmp(o.mode, "uzcf");

		if (!raw && strcmp(o.mode, "osend") && strcmp(o.mode, "mosend")) {
			fprintf(stderr, "fb_uring: --vec applies to usend, uzc, uzcf, osend and mosend\n");
			return 2;
		}
		if (o.more) {
			fprintf(stderr, "fb_uring %s: --vec and --more do not combine: a vectored send already batches inside one call\n",
				o.mode);
			return 2;
		}
		if (raw && !o.ordered) {	/* osend: the kernel's per-socket queue orders its sends */
			fprintf(stderr, "fb_uring %s: --vec needs --ordered link or one: unordered sends interleave on the socket\n",
				o.mode);
			return 2;
		}
		if (send_bytes() > 0x7ffff000) {	/* MAX_RW_COUNT: the kernel refuses a longer vectored send */
			fprintf(stderr, "fb_uring %s: --vec %u x --buf %zu is %zu bytes per send: the kernel takes at most 2 GiB\n",
				o.mode, o.vec, o.buf, send_bytes());
			return 2;
		}
		if (o.layout == LAY_ADJACENT && obj_bytes() > (64u << 20)) {	/* the one object or buffer is N * --buf: --buf's own cap */
			fprintf(stderr, "fb_uring %s: --vec-layout adjacent: --vec %u x --buf %zu is one buffer of %zu bytes: at most 64 MiB\n",
				o.mode, o.vec, o.buf, obj_bytes());
			return 2;
		}
		/* the raw senders' one buffer is N strides; osend's N objects are --buf each: no cap beyond --buf's */
		if (o.layout == LAY_DISTINCT && raw && raw_bytes() > (64u << 20)) {
			fprintf(stderr, "fb_uring %s: --vec-layout distinct: --vec %u slices a page-aligned %zu bytes apart "
				"(--buf %zu) are one buffer of %zu bytes: at most 64 MiB\n",
				o.mode, o.vec, stride(), o.buf, raw_bytes());
			return 2;
		}
	}
	if (o.more) {
		bool raw = !strcmp(o.mode, "usend") || !strcmp(o.mode, "uzc") || !strcmp(o.mode, "uzcf");

		if (!raw && strcmp(o.mode, "osend") && strcmp(o.mode, "mosend")) {
			fprintf(stderr, "fb_uring: --more applies to osend and mosend, and to usend, uzc and uzcf with --ordered link\n");
			return 2;
		}
		if (raw && o.ordered != ORD_LINK) {
			fprintf(stderr, "fb_uring %s: --more needs --ordered link: only a chain has a next send to hold the bytes for (unordered sends interleave on the socket, --ordered one has one in flight)\n",
				o.mode);
			return 2;
		}
		if (o.depth < 2) {
			fprintf(stderr, "fb_uring %s: --more needs --depth above 1: a batch of one send has no next send to hold the bytes for\n",
				o.mode);
			return 2;
		}
	}
	{
		bool zcsink = !strcmp(o.mode, "zcsink"), zcrelay = !strcmp(o.mode, "zcrelay");
		bool otake = !strcmp(o.mode, "otake"), motake = !strcmp(o.mode, "motake");
		bool mosend = !strcmp(o.mode, "mosend");
		uint64_t ps = (uint64_t)sysconf(_SC_PAGESIZE);

		if (mosend) {
			if (o.dev && o.maio && strcmp(o.dev, o.maio)) {
				fprintf(stderr, "fb_uring mosend: --dev and --maio must name the same interface\n");
				return 2;
			}
			if (!o.maio) o.maio = o.dev;
			if (!o.maio) {
				fprintf(stderr, "fb_uring mosend: --dev IF or --maio IF is required\n");
				return 2;
			}
		}
		if (motake && o.maio) {
			fprintf(stderr, "fb_uring motake: the instance is registered on --dev: --maio is for otake\n");
			return 2;
		}
		if (motake)
			o.maio = o.dev;		/* motake is otake with the store bound to the instance on --dev */
		if (o.maio && !otake && !motake && !mosend) {
			fprintf(stderr, "fb_uring: --maio applies to otake (motake is otake --maio with the interface of --dev)\n");
			return 2;
		}
		if (o.verify && !zcsink && !otake && !motake && strcmp(o.mode, "usink")) {
			fprintf(stderr, "fb_uring: --verify applies to usink, zcsink, otake and motake\n");
			return 2;
		}
		if ((o.area_given || o.rq_given) && !zcsink && !zcrelay && !o.maio) {
			fprintf(stderr, "fb_uring: --area and --rq-entries apply to the programs that register a MAIO instance: "
				"zcsink, motake (otake --maio) and zcrelay\n");
			return 2;
		}
		if (o.mem_given && !otake && !motake && !mosend) {
			fprintf(stderr, "fb_uring: --mem applies to otake, motake and mosend\n");
			return 2;
		}
		if (o.window_given && !zcrelay) {
			fprintf(stderr, "fb_uring: --window applies to zcrelay\n");
			return 2;
		}
		if (zcsink || zcrelay || motake) {
			if (!o.listen || !o.dev) {
				fprintf(stderr, "fb_uring %s: --listen IP:PORT and --dev IF are required: the instance is registered on the interface, and the listener binds to it\n",
					o.mode);
				return 2;
			}
		}
		if (zcsink || zcrelay || o.maio) {
			if (zcrelay && !o.area_given)
				o.area = 256u << 20;	/* the pages the front queues hold, the window, and the bytes in flight to the back NIC */
			if (!o.area || o.area % ps) {
				fprintf(stderr, "fb_uring %s: --area wants a non-zero multiple of the page size (%llu bytes), got %llu\n",
					o.mode, (unsigned long long)ps, (unsigned long long)o.area);
				return 2;
			}
		}
		if (mosend && (!o.mem || o.mem % ps)) {
			fprintf(stderr, "fb_uring mosend: --mem must be a nonzero page multiple\n");
			return 2;
		}
		if ((zcsink || zcrelay) && o.chunk_given && o.chunk > 0x7fffffff) {	/* the SQE's length is 32 bits, a CQE's result is signed */
			fprintf(stderr, "fb_uring %s: --chunk wants 1 to 2147483647 bytes per request, got %zu\n", o.mode, o.chunk);
			return 2;
		}
		if (otake || motake) {
			if (!o.listen) {
				fprintf(stderr, "fb_uring %s: --listen IP:PORT is required\n", o.mode);
				return 2;
			}
			if (o.depth > OT_RING) {
				fprintf(stderr, "fb_uring %s: --depth wants 1 to %d chunks in flight, got %u\n", o.mode, OT_RING, o.depth);
				return 2;
			}
			if (o.chunk_given && o.chunk > 0x7fffffff) {
				fprintf(stderr, "fb_uring %s: --chunk wants 1 to 2147483647 bytes, got %zu\n", o.mode, o.chunk);
				return 2;
			}
			if (!o.mem || o.mem % ps) {
				fprintf(stderr, "fb_uring %s: --mem wants a non-zero multiple of the page size, got %llu\n", o.mode,
					(unsigned long long)o.mem);
				return 2;
			}
		}
		if (zcrelay) {
			if (!o.listen || !o.connect) {
				fprintf(stderr, "fb_uring zcrelay: --listen IP:PORT, --dev IF and --connect IP:PORT are required\n");
				return 2;
			}
			if (o.depth_given && o.depth != 1) {
				fprintf(stderr, "fb_uring zcrelay: --depth is 1: one send in flight per direction keeps the bytes in order "
					"(unlinked sends in flight interleave under backpressure, ledger entry 20), got %u\n", o.depth);
				return 2;
			}
			if (!o.window) {
				fprintf(stderr, "fb_uring zcrelay: --window wants a non-zero number of bytes\n");
				return 2;
			}
		}
	}
	if (!strcmp(o.mode, "usink") && (!o.listen || o.chunk > US_MAX_MEM)) {
		fprintf(stderr, "fb_uring usink: --listen required; --chunk must be 1..%u bytes\n", US_MAX_MEM);
		return 2;
	}
	if (!strcmp(o.mode, "usink") && o.us_rx_api == US_RX_SINGLE && o.chunk > US_MAX_MEM / o.depth) {
		fprintf(stderr, "fb_uring usink: --chunk times --depth exceeds %u bytes\n", US_MAX_MEM);
		return 2;
	}
	if (fm_opts.workers > 1) {
		struct fm_plan plan;
		bool raw = !strcmp(o.mode, "zcsink") || !strcmp(o.mode, "zcrelay");
		if (strcmp(o.mode, "motake") && strcmp(o.mode, "mosend") && !raw) {
			fprintf(stderr, "fb_uring: multi-worker import supports motake, mosend, zcsink and zcrelay\n");
			return 2;
		}
		if (!strcmp(o.mode, "mosend") && (!o.connect || o.secs <= 0)) {
			fprintf(stderr, "fb_uring mosend: --connect and positive --secs are required\n");
			return 2;
		}
		if (fm_plan_make(&fm_opts, o.listen, o.connect, &plan)) {
			fprintf(stderr, "fb_uring: invalid multi-worker CPUs, ports or log prefix\n");
			return 2;
		}
		return fm_run(&plan, raw ? o.dev : o.maio, o.area, o.rq_entries, fm_uring_worker, raw);
	}
	if (fm_opts.cpus || fm_opts.prefix) {
		fprintf(stderr, "fb_uring: --worker-cpus and --flow-log-prefix require --workers above 1\n");
		return 2;
	}
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	if (o.compare_ms && strcmp(o.mode, "usink"))
		return run_named_compare(strcmp(o.mode, "osink") != 0);
	if (!strcmp(o.mode, "osink") && o.listen)
		return run_osink();
	if (!strcmp(o.mode, "otake") || !strcmp(o.mode, "motake"))
		return run_otake();
	if (!strcmp(o.mode, "zcsink"))
		return run_zcsink();
	if (!strcmp(o.mode, "usink"))
		return o.us_rx_api == US_RX_SINGLE ? run_usink_single() : run_usink();
	if (!strcmp(o.mode, "zcrelay"))
		return run_zcrelay();
	if (!strcmp(o.mode, "urelay") && o.listen && o.connect)
		return run_urelay();
	if (!o.connect || o.secs <= 0)
		usage();
	if (!strcmp(o.mode, "usend"))
		return run_raw(false, false);
	if (!strcmp(o.mode, "uzc"))
		return run_raw(true, false);
	if (!strcmp(o.mode, "uzcf"))
		return run_raw(true, true);
	if (!strcmp(o.mode, "osend") || !strcmp(o.mode, "mosend"))
		return run_osend();
	usage();
	return 2;
}
