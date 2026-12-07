#define _GNU_SOURCE
#include "bb_timing.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

static const char *const cpu_fields =
    "[\"user\",\"nice\",\"system\",\"idle\",\"iowait\",\"irq\",\"softirq\",\"steal\"]";

static int parse_u64s(const char **p, uint64_t *out, unsigned n)
{
    for (unsigned i = 0; i < n; ++i) {
        const char *s = *p;
        while (*s == ' ' || *s == '\t')
            ++s;
        if (!isdigit((unsigned char)*s))
            return -EPROTO;
        char *end;
        errno = 0;
        unsigned long long v = strtoull(s, &end, 10);
        if (errno || end == s)
            return -EPROTO;
        out[i] = v;
        *p = end;
    }
    return 0;
}

int bb_parse_proc_stat(const char *text, struct bb_snap *snap)
{
    if (!text || !snap)
        return -EINVAL;
    memset(snap->cpu, 0, sizeof(snap->cpu));
    snap->ncpu = 0;
    int found = 0;
    for (const char *line = text; *line; ) {
        const char *next = strchr(line, '\n');
        if (!strncmp(line, "cpu", 3) && isdigit((unsigned char)line[3])) {
            const char *p = line + 3;
            uint64_t index, t[BB_CPU_FIELDS];
            if (parse_u64s(&p, &index, 1) || parse_u64s(&p, t, BB_CPU_FIELDS))
                return -EPROTO;
            if (index >= BB_MAX_CPUS)
                return -E2BIG;
            if (snap->cpu[index].present)
                return -EPROTO;
            snap->cpu[index].present = true;
            memcpy(snap->cpu[index].t, t, sizeof(t));
            if (index + 1 > snap->ncpu)
                snap->ncpu = (unsigned)index + 1;
            ++found;
        }
        if (!next)
            break;
        line = next + 1;
    }
    return found ? found : -EPROTO;
}

int bb_parse_blk_stat(const char *text, struct bb_blk *blk)
{
    if (!text || !blk)
        return -EINVAL;
    uint64_t f[7];
    const char *p = text;
    memset(blk, 0, sizeof(*blk));
    if (parse_u64s(&p, f, 7))
        return -EPROTO;
    blk->present = true;
    blk->rd_ios = f[0];
    blk->rd_sectors = f[2];
    blk->wr_ios = f[4];
    blk->wr_sectors = f[6];
    return 0;
}

struct out { char *buf; size_t size, len; int error; };

static void put(struct out *o, const char *fmt, ...)
{
    if (o->error)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(o->buf + o->len, o->size - o->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= o->size - o->len) {
        o->error = -ENOSPC;
        return;
    }
    o->len += (size_t)n;
}

/* JSON string body: printable ASCII only, quotes and backslashes escaped. */
static void put_str(struct out *o, const char *s)
{
    put(o, "\"");
    for (; s && *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
            put(o, "\\%c", c);
        else if (c < 0x20 || c > 0x7e)
            put(o, "?");
        else
            put(o, "%c", c);
    }
    put(o, "\"");
}

static bool has_key(const struct out *o, const char *key)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    o->buf[o->len] = '\0';
    return strstr(o->buf, pat) != NULL;
}

/* Append ,"key": unless the line has it; the caller then writes the value. */
static bool key(struct out *o, const char *k)
{
    if (o->error || has_key(o, k))
        return false;
    put(o, ",\"%s\":", k);
    return !o->error;
}

static int64_t d64(uint64_t a, uint64_t b)
{
    return (int64_t)(b - a);
}

static void put_ticks(struct out *o, const struct bb_snap *a, const struct bb_snap *b,
                      int only)
{
    put(o, "{\"fields\":%s,\"delta\":[", cpu_fields);
    unsigned n = a->ncpu > b->ncpu ? a->ncpu : b->ncpu;
    bool first = true;
    for (unsigned i = 0; i < n; ++i) {
        if (only >= 0 && i != (unsigned)only)
            continue;
        put(o, first ? "" : ",");
        first = false;
        if (!a->cpu[i].present || !b->cpu[i].present) {
            put(o, "null");
            continue;
        }
        put(o, "[");
        for (unsigned f = 0; f < BB_CPU_FIELDS; ++f)
            put(o, "%s%lld", f ? "," : "", (long long)d64(a->cpu[i].t[f], b->cpu[i].t[f]));
        put(o, "]");
    }
    put(o, "]}");
}

static void put_max(struct out *o, const char *k, int64_t v)
{
    if (!key(o, k))
        return;
    if (v < 0)
        put(o, "null");
    else
        put(o, "%lld", (long long)v);
}

static int replace_status(char *line, size_t size, const char *status)
{
    char *v = strstr(line, "\"status\":\"");
    if (!v)
        return -EINVAL;
    v += strlen("\"status\":\"");
    char *q = strchr(v, '"');
    if (!q)
        return -EINVAL;
    size_t old = (size_t)(q - v), add = strlen(status), len = strlen(line);
    if (len - old + add >= size)
        return -ENOSPC;
    memmove(v + add, q, len - (size_t)(q - line) + 1);
    memcpy(v, status, add);
    return 0;
}

int bb_timed_line(char *line, size_t size, const char *status, const struct bb_timed *t)
{
    if (!line || !size || !t || !t->s0 || !t->s1)
        return -EINVAL;
    size_t len = strnlen(line, size);
    if (len == size || len < 3 || strcmp(line + len - 2, "}\n"))
        return -EINVAL;
    if (status) {
        int rc = replace_status(line, size, status);
        if (rc)
            return rc;
        len = strlen(line);
    }
    struct out o = { line, size, len - 2, 0 };
    const struct bb_snap *s0 = t->s0, *s1 = t->s1, *end = t->s2 ? t->s2 : t->s1;
    if (key(&o, "timed")) put(&o, "true");
    if (key(&o, "mode_status")) put_str(&o, t->mode_status);
    if (key(&o, "backend")) put_str(&o, t->backend);
    if (key(&o, "direction")) put_str(&o, t->direction);
    if (key(&o, "ring")) put_str(&o, t->ring);
    if (key(&o, "ring_flags")) put(&o, "\"0x%x\"", t->ring_flags);
    if (key(&o, "iowq_max")) {
        if (t->iowq)
            put(&o, "[%u,%u]", t->iowq_bounded, t->iowq_unbounded);
        else
            put(&o, "null");
    }
    if (key(&o, "kernel")) put_str(&o, t->kernel);
    if (key(&o, "offset")) put(&o, "%llu", (unsigned long long)t->offset);
    if (key(&o, "length")) put(&o, "%llu", (unsigned long long)t->length);
    if (key(&o, "chunk")) put(&o, "%llu", (unsigned long long)t->chunk);
    if (key(&o, "depth")) put(&o, "%llu", (unsigned long long)t->depth);
    if (key(&o, "seed")) put(&o, "%llu", (unsigned long long)t->seed);
    if (key(&o, "setup_ns")) put(&o, "%lld", (long long)d64(t->setup_start_ns, s0->ns));
    if (key(&o, "wall_drained_ns")) put(&o, "%lld", (long long)d64(s0->ns, s1->ns));
    if (key(&o, "wall_delivered_ns")) {
        if (t->s2)
            put(&o, "%lld", (long long)d64(s0->ns, t->s2->ns));
        else
            put(&o, "null");
    }
    if (key(&o, "teardown_ns")) put(&o, "%lld", (long long)d64(end->ns, t->teardown_end_ns));
    if (key(&o, "utime_us")) put(&o, "%lld", (long long)d64(s0->utime_us, end->utime_us));
    if (key(&o, "stime_us")) put(&o, "%lld", (long long)d64(s0->stime_us, end->stime_us));
    if (key(&o, "nvcsw")) put(&o, "%lld", (long long)d64(s0->nvcsw, end->nvcsw));
    if (key(&o, "nivcsw")) put(&o, "%lld", (long long)d64(s0->nivcsw, end->nivcsw));
    if (key(&o, "threads_at_s1")) put(&o, "%ld", t->threads_at_s1);
    bool blk = s0->blk.present && end->blk.present;
    if (key(&o, "blk_sectors_read")) {
        if (blk) put(&o, "%lld", (long long)d64(s0->blk.rd_sectors, end->blk.rd_sectors));
        else put(&o, "null");
    }
    if (key(&o, "blk_sectors_written")) {
        if (blk) put(&o, "%lld", (long long)d64(s0->blk.wr_sectors, end->blk.wr_sectors));
        else put(&o, "null");
    }
    if (key(&o, "blk_ios")) {
        if (blk) put(&o, "%lld", (long long)(d64(s0->blk.rd_ios, end->blk.rd_ios) +
                                             d64(s0->blk.wr_ios, end->blk.wr_ios)));
        else put(&o, "null");
    }
    put_max(&o, "max_outstanding_reads", t->max_reads);
    put_max(&o, "max_outstanding_writes", t->max_writes);
    put_max(&o, "max_outstanding_notifs", t->max_notifs);
    if (key(&o, "cpu_ticks")) put_ticks(&o, s0, end, -1);
    put(&o, "}\n");
    if (o.error) {
        line[size - 1] = '\0';
        return o.error;
    }
    return (int)o.len;
}

int bb_peer_json(char *buf, size_t size, const char *kind, uint64_t bytes,
                 const struct bb_snap *p0, const struct bb_snap *p1, int cpu)
{
    if (!buf || size < 2 || !kind || !p0 || !p1)
        return -EINVAL;
    struct out o = { buf, size, 0, 0 };
    buf[0] = '\0';
    put(&o, "{\"peer\":");
    put_str(&o, kind);
    put(&o, ",\"bytes\":%llu,\"eof\":true,\"data_ns\":%lld,\"utime_us\":%lld,\"stime_us\":%lld",
        (unsigned long long)bytes, (long long)d64(p0->ns, p1->ns),
        (long long)d64(p0->utime_us, p1->utime_us), (long long)d64(p0->stime_us, p1->stime_us));
    if (cpu >= 0 && cpu < BB_MAX_CPUS) {
        put(&o, ",\"cpu\":%d,\"cpu_ticks\":", cpu);
        put_ticks(&o, p0, p1, cpu);
    } else {
        put(&o, ",\"cpu\":null,\"cpu_ticks\":null");
    }
    put(&o, "}\n");
    return o.error ? o.error : (int)o.len;
}

uint64_t bb_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int read_text(const char *path, char *buf, size_t size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    size_t got = 0;
    for (;;) {
        if (got == size - 1) {
            close(fd);
            return -E2BIG;
        }
        ssize_t n = read(fd, buf + got, size - 1 - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            int rc = -errno;
            close(fd);
            return rc;
        }
        if (!n)
            break;
        got += (size_t)n;
    }
    buf[got] = '\0';
    close(fd);
    return 0;
}

static int snap_files(struct bb_snap *s, dev_t dev)
{
    static char buf[65536];
    int rc = read_text("/proc/stat", buf, sizeof(buf));
    if (!rc)
        rc = bb_parse_proc_stat(buf, s) < 0 ? -EPROTO : 0;
    if (rc || !dev)
        return rc;
    char path[64];
    snprintf(path, sizeof(path), "/sys/dev/block/%u:%u/stat", major(dev), minor(dev));
    rc = read_text(path, buf, sizeof(buf));
    return rc ? rc : bb_parse_blk_stat(buf, &s->blk);
}

static int snap_usage(struct bb_snap *s)
{
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) < 0)
        return -errno;
    s->utime_us = (uint64_t)ru.ru_utime.tv_sec * 1000000 + (uint64_t)ru.ru_utime.tv_usec;
    s->stime_us = (uint64_t)ru.ru_stime.tv_sec * 1000000 + (uint64_t)ru.ru_stime.tv_usec;
    s->nvcsw = (uint64_t)ru.ru_nvcsw;
    s->nivcsw = (uint64_t)ru.ru_nivcsw;
    return 0;
}

int bb_snap_take(struct bb_snap *s, dev_t dev, bool stats_first)
{
    if (!s)
        return -EINVAL;
    s->blk.present = false;
    int rc = 0;
    if (stats_first)
        rc = snap_files(s, dev);
    if (!rc)
        rc = snap_usage(s);
    s->ns = bb_now_ns();
    if (!s->ns && !rc)
        rc = -EIO;
    if (!rc && !stats_first)
        rc = snap_files(s, dev);
    return rc;
}

long bb_threads(void)
{
    DIR *d = opendir("/proc/self/task");
    if (!d)
        return -errno;
    long n = 0;
    struct dirent *e;
    while ((e = readdir(d)))
        if (e->d_name[0] != '.')
            ++n;
    closedir(d);
    return n;
}

int bb_kernel(char *buf, size_t size)
{
    struct utsname u;
    if (uname(&u) < 0)
        return -errno;
    int n = snprintf(buf, size, "%s", u.release);
    return n < 0 || (size_t)n >= size ? -ENOSPC : 0;
}

int bb_pinned_cpu(void)
{
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) < 0 || CPU_COUNT(&set) != 1)
        return -1;
    for (int i = 0; i < CPU_SETSIZE && i < BB_MAX_CPUS; ++i)
        if (CPU_ISSET(i, &set))
            return i;
    return -1;
}
