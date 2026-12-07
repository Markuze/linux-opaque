#ifndef BLOCKBENCH_BB_TIMING_H
#define BLOCKBENCH_BB_TIMING_H
/* Timed-mode snapshots and JSON. The parsers and formatters are pure; only
 * bb_snap_take, bb_now_ns, bb_threads, bb_kernel and bb_pinned_cpu make
 * syscalls, and the guarded tests never call them. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define BB_CPU_FIELDS 8 /* user nice system idle iowait irq softirq steal */
#define BB_MAX_CPUS 256
struct bb_cpu { bool present; uint64_t t[BB_CPU_FIELDS]; };
struct bb_blk { bool present; uint64_t rd_ios, rd_sectors, wr_ios, wr_sectors; };
struct bb_snap {
    uint64_t ns, utime_us, stime_us, nvcsw, nivcsw;
    unsigned ncpu; /* highest present index + 1 */
    struct bb_cpu cpu[BB_MAX_CPUS];
    struct bb_blk blk;
};

/* Per-CPU "cpuN" lines of /proc/stat; the aggregate "cpu" line is skipped. */
int bb_parse_proc_stat(const char *text, struct bb_snap *snap);
/* The first seven fields of /sys/dev/block/M:m/stat. */
int bb_parse_blk_stat(const char *text, struct bb_blk *blk);

/* One timed run. s2 is NULL for WRITE (no delivered end). A negative max_*
 * is printed as null. */
struct bb_timed {
    const char *mode_status, *backend, *direction, *ring, *kernel;
    unsigned ring_flags;
    bool iowq; unsigned iowq_bounded, iowq_unbounded;
    uint64_t offset, length, chunk, depth, seed;
    uint64_t setup_start_ns, teardown_end_ns;
    const struct bb_snap *s0, *s1, *s2;
    long threads_at_s1;
    int64_t max_reads, max_writes, max_notifs;
};
/* Turn a functional success line (ending "}\n") into the timed line: replace
 * the "status" value when status is not NULL, then append every timed field
 * whose key the line does not already have. Returns the new length. */
int bb_timed_line(char *line, size_t size, const char *status, const struct bb_timed *);

/* The sink/prefill peer line. cpu < 0 prints null ticks. */
int bb_peer_json(char *buf, size_t size, const char *kind, uint64_t bytes,
                 const struct bb_snap *p0, const struct bb_snap *p1, int cpu);

uint64_t bb_now_ns(void);
/* stats_first: read the stat files, then rusage and the clock (a start
 * snapshot); otherwise clock, rusage, then the files (an end snapshot). dev
 * 0 skips the block stat. */
int bb_snap_take(struct bb_snap *, dev_t dev, bool stats_first);
long bb_threads(void);
int bb_kernel(char *buf, size_t size);
int bb_pinned_cpu(void);
#endif
