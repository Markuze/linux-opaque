#include "bb.h"
#include <errno.h>

static uint64_t mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
void bb_pattern(uint8_t *out,size_t n,uint64_t epoch,uint64_t object,uint32_t generation,uint64_t offset){
    for(size_t i=0;i<n;i++){uint64_t pos=offset+i;uint64_t w=mix(epoch^mix(object)^((uint64_t)generation<<32)^ (pos&~UINT64_C(7)));out[i]=(uint8_t)(w>>(8*(pos&7)));}
}
int bb_pattern_check(const uint8_t *p,size_t n,uint64_t e,uint64_t o,uint32_t g,uint64_t off){uint8_t b[256];while(n){size_t z=n<sizeof(b)?n:sizeof(b);bb_pattern(b,z,e,o,g,off);for(size_t i=0;i<z;i++)if(p[i]!=b[i])return -EBADMSG;p+=z;n-=z;off+=z;}return 0;}
int bb_range(uint64_t base,uint64_t length,uint64_t capacity,uint64_t *end){if(!length||base>UINT64_MAX-length)return -EINVAL;uint64_t e=base+length;if(e>capacity)return -ERANGE;if(end)*end=e;return 0;}
