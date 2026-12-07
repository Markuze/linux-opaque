#ifndef BLOCKBENCH_OPAQUE_WSERVE_H
#define BLOCKBENCH_OPAQUE_WSERVE_H
/* Kept free of the candidate UAPI so blockbench.c builds with system headers. */
#include <stdint.h>

struct nf_link;
struct nf_opts;
int nwo_serve(const char *device, const struct nf_link *link,
              uint64_t offset, uint64_t length, uint32_t chunk,
              uint32_t depth, uint64_t seed, const struct nf_opts *opts);
#endif
