#include "native_fixed.h"
#include "native_sendfile.h"
#include "native_write.h"
#ifdef BB_OPAQUE
#include "opaque_serve.h"
#include "opaque_wserve.h"
#endif
#include <errno.h>
#include <stdio.h>
#include <string.h>

static void usage(FILE*f){
 fprintf(f,"blockbench fixed READ and WRITE (functional correctness slice)\n"
           "  serve --backend=fixed --device PATH LINK --port PORT --offset N --length N --chunk N --depth N --seed N\n"
#ifdef BB_OPAQUE
           "  serve --backend=opaque --device PATH LINK --port PORT --offset N --length N --chunk N --depth N --seed N\n"
#endif
           "  serve --backend=sendfile --device PATH LINK --port PORT --offset N --length N --chunk N --depth N --seed N\n"
           "  peer --direction=read [--connect HOST [--connect-timeout S] [--source ADDR] [--bind-dev IFNAME]] --port PORT --offset N --length N --chunk N --seed N\n"
           "  serve-write --backend=fixed --device PATH LINK --port PORT --offset N --length N --chunk N --depth N --seed N\n"
#ifdef BB_OPAQUE
           "  serve-write --backend=opaque --device PATH LINK --port PORT --offset N --length N --chunk N --depth N --seed N\n"
#endif
           "  peer --direction=write [--connect HOST [--connect-timeout S] [--source ADDR] [--bind-dev IFNAME]] --port PORT --offset N --length N --chunk N --seed N\n"
           "  verify --device PATH --offset N --length N --chunk N --seed N\n"
           "  LINK is --host HOST (connect) or --listen ADDR [--accept-timeout S]; S is 1..600, default 30\n"
           "  servers: [--mode=functional|timed]; fixed servers: [--ring=plain|matched]; sendfile: READ only, depth ignored\n"
           "  peers: [--mode=verify|sink] for read, [--mode=stream|prefill] for write\n");
}
int main(int argc,char**argv){struct nf_config c;int rc=nf_parse_args(argc-1,argv+1,&c);if(rc){usage(stderr);fprintf(stderr,"invalid arguments (%d)\n",rc);return 2;}
 struct nf_link l;nf_link_from_config(&c,&l);struct nf_opts o={c.mode,c.ring};
 if(c.role==NF_ROLE_SERVE&&c.backend==NF_BACKEND_FIXED)rc=nf_serve(c.device,&l,c.offset,c.length,c.chunk,c.depth,c.seed,&o);
 else if(c.role==NF_ROLE_SERVE&&c.backend==NF_BACKEND_SENDFILE)rc=nfs_serve(c.device,&l,c.offset,c.length,c.chunk,c.depth,c.seed,&o);
#ifdef BB_OPAQUE
 else if(c.role==NF_ROLE_SERVE&&c.backend==NF_BACKEND_OPAQUE)rc=nfo_serve(c.device,&l,c.offset,c.length,c.chunk,c.depth,c.seed,&o);
#endif
 else if(c.role==NF_ROLE_PEER&&c.direction==NF_DIRECTION_READ)rc=nf_peer(&l,c.offset,c.length,c.chunk,c.seed,&o);
 else if(c.role==NF_ROLE_PEER&&c.direction==NF_DIRECTION_WRITE)rc=nf_peer_write(&l,c.offset,c.length,c.chunk,c.seed,&o);
 else if(c.role==NF_ROLE_SERVE_WRITE&&c.backend==NF_BACKEND_FIXED)rc=nf_serve_write(c.device,&l,c.offset,c.length,c.chunk,c.depth,c.seed,&o);
#ifdef BB_OPAQUE
 else if(c.role==NF_ROLE_SERVE_WRITE&&c.backend==NF_BACKEND_OPAQUE)rc=nwo_serve(c.device,&l,c.offset,c.length,c.chunk,c.depth,c.seed,&o);
#endif
 else if(c.role==NF_ROLE_VERIFY)rc=nf_verify_device(c.device,c.offset,c.length,c.chunk,c.seed);
 else rc=-EOPNOTSUPP;
 if(rc){fprintf(stderr,"blockbench: %s\n",strerror(-rc));return 1;}return 0;
}
