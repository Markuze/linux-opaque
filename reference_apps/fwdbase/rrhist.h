/* SPDX-License-Identifier: MIT */
#ifndef FB_RRHIST_H
#define FB_RRHIST_H
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>

/* Exact 0..255 ns; thereafter 128 equal subdivisions per power of two.
 * bin b >= 256: e=b/128+6, lower=(128+b%128)<<(e-7).
 * The final bin includes UINT64_MAX. Counts are keyed by ending epoch second.
 * Output (after traffic, before done):
 * rrhist_meta schema=log128v1 unit=ns begin_ns=<n> end_ns=<n> total=<n>
 *             overflow=<0|1> clock_bad=<0|1> max_ns=18446744073709551615
 * rrhist tick=<t> total=<n> b<bin>=<count> ...
 * The meta record occupies one line. Coverage [begin_ns,end_ns) uses realtime;
 * total includes warmup completions. Each sparse rrhist line covers completion
 * times [(t-1)s,t s), including only populated bins, with their sum as total.
 * Bin upper bound is lower + (1 << (e-7)), except the final bound is 2^64;
 * bins 0..255 represent exactly their integer-nanosecond value. Consumers must
 * reject windows with partial coverage and either invalidity flag.
 * A >10 ms sampled realtime/monotonic delta discrepancy or either clock
 * stepping backwards marks clock_bad. Smaller or transient adjustments can
 * escape detection: this does not guarantee clock continuity. */
#ifndef RRH_CAP
#define RRH_CAP (1u << 20)
#endif
struct rrh_entry { uint64_t tick, count; unsigned bin; };
struct rrhist { struct rrh_entry *entries; uint64_t total; int overflow, clock_bad; };
struct rrh_clock { uint64_t real, mono; };
static void rrh_observe(struct rrhist *h, struct rrh_clock *clock,
			uint64_t real, uint64_t mono)
{
	if (real < clock->real || mono < clock->mono) {
		h->clock_bad = 1;
	} else {
		uint64_t rd = real - clock->real, md = mono - clock->mono;
		if ((rd > md ? rd - md : md - rd) > 10000000ull)
			h->clock_bad = 1;
	}
	clock->real = real;
	clock->mono = mono;
}
static unsigned rrh_bin(uint64_t ns)
{
	if (ns < 256) return (unsigned)ns;
	unsigned e = 63u - (unsigned)__builtin_clzll(ns);
	return (e - 6) * 128 + (unsigned)((ns >> (e - 7)) - 128);
}
static int rrh_init(struct rrhist *h)
{
	h->entries = calloc(RRH_CAP, sizeof(*h->entries));
	return h->entries ? 0 : -1;
}
static void rrh_add(struct rrhist *h, uint64_t real_ns, uint64_t duration)
{
	uint64_t tick = real_ns / 1000000000ull + 1;
	unsigned bin = rrh_bin(duration);
	uint64_t hash = (tick * 11400714819323198485ull + bin * 2654435761u) & (RRH_CAP - 1);
	if (h->total == UINT64_MAX) { h->overflow = 1; return; }
	h->total++;
	if (h->overflow) return;
	for (unsigned i = 0; i < RRH_CAP; i++) {
		struct rrh_entry *p = &h->entries[(hash + i) & (RRH_CAP - 1)];
		if (!p->count) { p->tick = tick; p->bin = bin; p->count = 1; return; }
		if (p->tick == tick && p->bin == bin) {
			if (p->count == UINT64_MAX) h->overflow = 1; else p->count++;
			return;
		}
	}
	h->overflow = 1;
}
static int rrh_cmp(const void *a, const void *b)
{
	const struct rrh_entry *x = a, *y = b;
	if (!x->count) return y->count != 0;
	if (!y->count) return -1;
	if (x->tick != y->tick) return x->tick < y->tick ? -1 : 1;
	return x->bin < y->bin ? -1 : x->bin > y->bin;
}
static void rrh_femit(FILE *out, struct rrhist *h, uint64_t begin, uint64_t end)
{
	fprintf(out, "rrhist_meta schema=log128v1 unit=ns begin_ns=%llu end_ns=%llu total=%llu overflow=%d clock_bad=%d max_ns=%llu\n",
	       (unsigned long long)begin, (unsigned long long)end,
	       (unsigned long long)h->total, h->overflow, h->clock_bad, (unsigned long long)UINT64_MAX);
	qsort(h->entries, RRH_CAP, sizeof(*h->entries), rrh_cmp);
	for (unsigned i = 0; i < RRH_CAP && h->entries[i].count;) {
		uint64_t tick = h->entries[i].tick, total = 0;
		unsigned j = i;
		while (j < RRH_CAP && h->entries[j].count && h->entries[j].tick == tick)
			total += h->entries[j++].count;
		fprintf(out, "rrhist tick=%llu total=%llu", (unsigned long long)tick, (unsigned long long)total);
		while (i < j) { fprintf(out, " b%u=%llu", h->entries[i].bin, (unsigned long long)h->entries[i].count); i++; }
		fputc('\n', out);
	}
}
static void rrh_emit(struct rrhist *h, uint64_t begin, uint64_t end)
{
	rrh_femit(stdout, h, begin, end);
}
#endif
