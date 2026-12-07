#include "../native_fixed.h"
#include "../bb_timing.h"
#include "test_guard.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static unsigned checks;
#define T(x) do { ++checks; if (!(x)) { fprintf(stderr,"native_fixed_test:%d\n",__LINE__); return 1; } } while (0)

struct mock_stream {
    const uint8_t *bytes;
    size_t length, position, fragment;
    bool extra, disconnect, interrupt_once;
};
struct mock_writer { uint8_t bytes[4 * NF_FRAME_SIZE]; size_t length, fragment; bool interrupt_once; int error; };
struct mock_duplex { struct mock_stream input; struct mock_writer output; };

static ssize_t mock_read(void *context, void *out, size_t requested)
{
    struct mock_stream *m = context;
    if (m->interrupt_once) {
        m->interrupt_once = false;
        return -EINTR;
    }
    if (m->position == m->length) {
        if (m->extra) {
            m->extra = false;
            *(uint8_t *)out = 0x5a;
            return 1;
        }
        return m->disconnect ? -ECONNRESET : 0;
    }
    if (requested > m->fragment)
        requested = m->fragment;
    if (requested > m->length - m->position)
        requested = m->length - m->position;
    memcpy(out, m->bytes + m->position, requested);
    m->position += requested;
    return (ssize_t)requested;
}
static ssize_t mock_write(void *context, const void *p, size_t n)
{
    struct mock_writer *m = context;
    if (m->interrupt_once) { m->interrupt_once = false; return -EINTR; }
    if (m->error) return -m->error;
    if (n > m->fragment) n = m->fragment;
    if (n > sizeof(m->bytes)-m->length) return -ENOSPC;
    memcpy(m->bytes+m->length,p,n);m->length+=n;return (ssize_t)n;
}
static ssize_t duplex_read(void *context, void *p, size_t n)
{ return mock_read(&((struct mock_duplex *)context)->input,p,n); }
static ssize_t duplex_write(void *context, const void *p, size_t n)
{ return mock_write(&((struct mock_duplex *)context)->output,p,n); }

static int test_peer_and_protocol(void)
{
    uint8_t bytes[96], scratch[19], frame[NF_FRAME_SIZE];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = nf_pattern_byte(91, 4096 + i);
    struct mock_stream m = { bytes, sizeof(bytes), 0, 3, false, false, true };
    T(nf_peer_stream(mock_read, &m, scratch, sizeof(scratch), 4096,
                     sizeof(bytes), 91) == 0);
    bytes[sizeof(bytes)-1] ^= 1;
    m = (struct mock_stream){ bytes, sizeof(bytes), 0, 7, false, false, false };
    T(nf_peer_stream(mock_read, &m, scratch, sizeof(scratch), 4096,
                     sizeof(bytes), 91) == -EBADMSG);
    bytes[sizeof(bytes)-1] ^= 1;
    m = (struct mock_stream){ bytes, sizeof(bytes)-1, 0, 11, false, false, false };
    T(nf_peer_stream(mock_read, &m, scratch, sizeof(scratch), 4096,
                     sizeof(bytes), 91) == -ECONNRESET);
    m = (struct mock_stream){ bytes, sizeof(bytes), 0, 13, true, false, false };
    T(nf_peer_stream(mock_read, &m, scratch, sizeof(scratch), 4096,
                     sizeof(bytes), 91) == -EPROTO);
    m = (struct mock_stream){ bytes, sizeof(bytes), 0, 13, false, true, false };
    T(nf_peer_stream(mock_read, &m, scratch, sizeof(scratch), 4096,
                     sizeof(bytes), 91) == -ECONNRESET);
    T(nf_peer_check(bytes, sizeof(bytes), 92, 4096) == -EBADMSG);
    T(nf_peer_check(bytes, sizeof(bytes), 91, 4097) == -EBADMSG);

    nf_frame_make(frame, "BBRQ", 0, 4096, 96, 91);
    T(nf_frame_check(frame, "BBRQ", 0, 4096, 96, 91) == 0);
    T(nf_frame_check(frame, "BBRQ", 0, 4096, 96, 92) == -EPROTO);
    T(nf_frame_check(frame, "BBRQ", 0, 4097, 96, 91) == -EPROTO);
    T(nf_frame_check(frame, "BBRQ", 0, 4096, 97, 91) == -EPROTO);
    frame[4] = 2;
    T(nf_frame_check(frame, "BBRQ", 0, 4096, 96, 91) == -EPROTO);
    nf_frame_make(frame, "BBRS", 0, 4096, 96, 91);
    T(nf_frame_check(frame, "BBRS", 0, 4096, 96, 91) == 0);
    struct mock_writer failed_write={.fragment=8,.error=EPIPE};
    T(nf_frame_write(mock_write,&failed_write,frame)==-EPIPE);
    m = (struct mock_stream){ frame, sizeof(frame), 0, 5, false, false, true };
    T(nf_frame_read(mock_read, &m, frame) == 0);
    m = (struct mock_stream){ frame, sizeof(frame)-1, 0, 7, false, false, false };
    T(nf_frame_read(mock_read, &m, frame) == -ECONNRESET);
    m = (struct mock_stream){ frame, sizeof(frame)-1, 0, 4, false, true, false };
    T(nf_frame_read(mock_read, &m, frame) == -ECONNRESET);
    uint8_t peer_frames[NF_FRAME_SIZE * 2];
    nf_frame_make(peer_frames,"BBPG",0,0,0,0);
    nf_frame_make(peer_frames+NF_FRAME_SIZE,"BBPA",0,4096,96,91);
    struct mock_duplex client={.input={peer_frames,sizeof(peer_frames),0,2,false,false,true},
                               .output={.fragment=3,.interrupt_once=true}};
    T(nf_client_handshake(duplex_read,duplex_write,&client,4096,96,91)==0);
    T(client.output.length==NF_FRAME_SIZE);
    T(nf_frame_check(client.output.bytes,"BBRQ",0,4096,96,91)==0);
    nf_frame_make(peer_frames,"BBRQ",0,4096,96,91);
    struct mock_duplex server={.input={peer_frames,NF_FRAME_SIZE,0,5,false,false,true},
                               .output={.fragment=4,.interrupt_once=true}};
    T(nf_server_handshake(duplex_read,duplex_write,&server,4096,96,91)==0);
    T(server.output.length==2*NF_FRAME_SIZE);
    T(nf_frame_check(server.output.bytes,"BBPG",0,0,0,0)==0);
    T(nf_frame_check(server.output.bytes+NF_FRAME_SIZE,"BBPA",0,4096,96,91)==0);
    nf_frame_make(peer_frames,"BBRQ",0,4097,96,91);
    server=(struct mock_duplex){.input={peer_frames,NF_FRAME_SIZE,0,7,false,false,false},
                                .output={.fragment=8}};
    T(nf_server_handshake(duplex_read,duplex_write,&server,4096,96,91)==-EPROTO);
    T(nf_frame_check(server.output.bytes+NF_FRAME_SIZE,"BBPA",1,4096,96,91)==0);
    struct mock_writer ack={.fragment=3,.interrupt_once=true};
    T(nf_server_result(mock_write,&ack,0,4096,96,91)==0);
    m=(struct mock_stream){ack.bytes,NF_FRAME_SIZE,0,3,false,false,true};
    T(nf_client_result(mock_read,&m,4096,96,91)==0);
    memset(&ack,0,sizeof(ack));ack.fragment=5;
    T(nf_server_result(mock_write,&ack,1,4096,96,91)==0);
    m=(struct mock_stream){ack.bytes,NF_FRAME_SIZE,0,5,false,false,false};
    T(nf_client_result(mock_read,&m,4096,96,91)==-EPROTO);
    memset(&ack,0,sizeof(ack));ack.fragment=8;
    T(nf_server_result(mock_write,&ack,0,4097,96,91)==0);
    m=(struct mock_stream){ack.bytes,NF_FRAME_SIZE,0,8,false,false,false};
    T(nf_client_result(mock_read,&m,4096,96,91)==-EPROTO);
    memset(&ack,0,sizeof(ack));ack.fragment=8;
    T(nf_server_result(mock_write,&ack,0,4096,96,91)==0);
    m=(struct mock_stream){.bytes=ack.bytes,.length=NF_FRAME_SIZE,.position=0,
                           .fragment=8,.extra=false,.disconnect=true,
                           .interrupt_once=false};
    T(nf_client_result(mock_read,&m,4096,96,91)==-ECONNRESET);
    m=(struct mock_stream){ack.bytes,NF_FRAME_SIZE,0,8,false,false,false};
    T(nf_client_result(mock_read,&m,4096,96,91)==0);
    m=(struct mock_stream){ack.bytes,NF_FRAME_SIZE,0,8,true,false,false};
    T(nf_client_result(mock_read,&m,4096,96,91)==-EPROTO);
    m=(struct mock_stream){ack.bytes,NF_FRAME_SIZE-1,0,8,false,false,false};
    T(nf_client_result(mock_read,&m,4096,96,91)==-ECONNRESET);
    m=(struct mock_stream){ack.bytes,0,0,8,false,true,false};
    T(nf_client_result(mock_read,&m,4096,96,91)==-ECONNRESET);
    nf_frame_make(peer_frames,"BBPG",0,0,0,0);
    struct mock_duplex interrupted={.input={peer_frames,NF_FRAME_SIZE,0,2,false,true,false},
                                    .output={.fragment=4}};
    T(nf_client_handshake(duplex_read,duplex_write,&interrupted,4096,96,91)==-ECONNRESET);
    return 0;
}

static int test_parser(void)
{
    char *serve[] = { "serve", "--backend=fixed", "--device", "/dev/mock",
        "--host=127.0.0.1", "--port", "9", "--offset=4096", "--length",
        "65536", "--chunk=4096", "--depth", "16", "--seed=7" };
    char *peer[] = { "peer", "--direction=read", "--port", "9", "--offset=4096",
        "--length=65536", "--chunk", "4096", "--seed", "7" };
    struct nf_config c;
    T(nf_parse_args((int)(sizeof(serve)/sizeof(serve[0])), serve, &c) == 0);
    T(c.role == NF_ROLE_SERVE && c.offset == 4096 && c.depth == 16 && c.seed == 7);
    T(nf_parse_args((int)(sizeof(peer)/sizeof(peer[0])), peer, &c) == 0);
    T(c.role == NF_ROLE_PEER && c.offset == 4096 && c.seed == 7);
    char *missing_offset[] = { "peer", "--direction=read", "--port=9", "--length=4", "--chunk=4", "--seed=0" };
    char *missing_seed[] = { "peer", "--direction=read", "--port=9", "--offset=0", "--length=4", "--chunk=4" };
    char *wrong_role[] = { "peer", "--direction=read", "--backend=fixed", "--port=9", "--offset=0", "--length=4", "--chunk=4", "--seed=0" };
    char *negative[] = { "peer", "--direction=read", "--port=9", "--offset=-18446744073709547520", "--length=4", "--chunk=4", "--seed=0" };
    char *whitespace[] = { "peer", "--direction=read", "--port=9", "--offset= 4", "--length=4", "--chunk=4", "--seed=0" };
    char *overflow[] = { "peer", "--direction=read", "--port=9", "--offset=18446744073709551616", "--length=4", "--chunk=4", "--seed=0" };
    char *duplicate[] = { "peer", "--direction=read", "--port=9", "--offset=0", "--offset=4", "--length=4", "--chunk=4", "--seed=0" };
    char *peer_depth[] = { "peer", "--direction=read", "--port=9", "--offset=0", "--length=4", "--chunk=4", "--seed=0", "--depth=1" };
    char *unknown[] = { "peer", "--direction=read", "--port=9", "--offset=0", "--length=4", "--chunk=4", "--seed=0", "--mystery=1" };
    char *serve_wrong_role[] = { "serve", "--backend=fixed", "--device=/dev/mock", "--host=localhost", "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0", "--direction=read" };
    T(nf_parse_args(6, missing_offset, &c) < 0);
    T(nf_parse_args(6, missing_seed, &c) < 0);
    T(nf_parse_args(8, wrong_role, &c) < 0);
    T(nf_parse_args(7, negative, &c) < 0);
    T(nf_parse_args(7, whitespace, &c) < 0);
    T(nf_parse_args(7, overflow, &c) < 0);
    T(nf_parse_args(8, duplicate, &c) == -EEXIST);
    T(nf_parse_args(8, peer_depth, &c) < 0);
    T(nf_parse_args(8, unknown, &c) < 0);
    T(nf_parse_args(11, serve_wrong_role, &c) < 0);
    return 0;
}

static unsigned test_round_pow2(unsigned n)
{
    unsigned value=1;
    while(value<n)value<<=1;
    return value;
}

static int test_ring_configuration(void)
{
    const uint32_t depths[]={1,NF_MAX_DEPTH};
    for(unsigned i=0;i<sizeof(depths)/sizeof(depths[0]);i++) {
        uint32_t depth=depths[i];
        struct io_uring_params params;
        unsigned entries=0;
        T(nf_ring_setup_config(depth,&params,&entries)==0);
        T(entries==depth*2);
        T(params.flags==IORING_SETUP_CQSIZE);
        T(params.cq_entries==test_round_pow2(depth+NF_MAX_ATTEMPTS+1));
        /* Returned SQ/CQ counts are kernel-rounded capacities, not requested counts. */
        unsigned returned_sq=test_round_pow2(entries);
        unsigned ordinary_default_cq=2*returned_sq;
        T(ordinary_default_cq== (depth==1 ? 4u : 64u));
        T(params.cq_entries>=depth+NF_MAX_ATTEMPTS+1);
        T(nf_ring_capacity_valid(depth,returned_sq,params.cq_entries)==0);
        T(nf_ring_capacity_valid(depth,returned_sq,depth+NF_MAX_ATTEMPTS)==-ENOSPC);
        T(nf_ring_capacity_valid(depth,depth-1,params.cq_entries)==-EINVAL);
    }
    T(nf_ring_capacity_valid(15,32,64)==0);
    struct io_uring_params invalid;
    unsigned entries;
    T(nf_ring_setup_config(0,&invalid,&entries)==-EINVAL);
    T(nf_ring_setup_config(NF_MAX_DEPTH+1,&invalid,&entries)==-EINVAL);
    return 0;
}

static int run_engine(uint32_t depth, unsigned repetitions)
{
    const uint32_t chunk = 4096;
    const uint64_t total = (uint64_t)depth * chunk * repetitions;
    struct nf_engine e;
    T(nf_engine_init(&e, 8192, total, chunk, depth) == 0);
    uint64_t expected_send_off = 8192;
    while (!nf_engine_complete(&e)) {
        struct nf_action reads[NF_MAX_DEPTH];
        unsigned nr = 0;
        struct nf_action a;
        uint64_t pending_notifs[NF_MAX_DEPTH];
        unsigned nn = 0;
        while (nr < depth && nf_engine_next_read(&e, &reads[nr]) > 0)
            ++nr;
        if (nr) {
            T(e.max_outstanding_reads > 1 || depth == 1);
            for (unsigned k = nr; k > 0; --k)
                T(nf_engine_cqe(&e, reads[k-1].tag, (int)reads[k-1].length,
                                false, false) == 0);
        }
        while (nf_engine_next_send(&e, &a) > 0) {
            T(a.offset == expected_send_off);
            size_t first = a.length > 1024 ? 1024 : a.length;
            if (first < a.length) {
                uint64_t first_tag = a.tag;
                T(nf_engine_cqe(&e, a.tag, (int)first, true, false) == 0);
                T(!nf_engine_can_release(&e));
                /* Retry may proceed while the first send's source NOTIF is due. */
                T(nf_engine_next_send(&e, &a) == 1);
                T(a.offset == expected_send_off + first);
                T(nf_engine_cqe(&e, a.tag, (int)a.length, false, false) == 0);
                pending_notifs[nn++] = first_tag;
            } else {
                T(nf_engine_cqe(&e, a.tag, (int)a.length, false, false) == 0);
            }
            expected_send_off += chunk;
        }
        T(nn==nr && e.outstanding_notifs==nn);
        for (unsigned i=nn;i>0;--i)
            T(nf_engine_cqe(&e,pending_notifs[i-1],0,false,true)==0);
        if (!nr && nf_engine_next_send(&e, &a) == 0 && !nf_engine_complete(&e))
            T(!e.stopped);
    }
    T(nf_engine_drained(&e));
    T(nf_engine_can_release(&e));
    T(e.useful_bytes == total);
    T(e.max_outstanding_reads == depth);
    T(e.max_outstanding_notifs == depth);
    return 0;
}

static int test_engine_errors_and_lifetime(void)
{
    struct nf_engine e;
    struct nf_action a,b;
    T(nf_engine_init(&e, 0, 8192, 4096, 2) == 0);
    T(nf_engine_next_read(&e,&a)==1 && nf_engine_next_read(&e,&b)==1);
    uint64_t first_read=a.tag,second_read=b.tag;
    T(e.outstanding_reads==2 && !nf_engine_can_release(&e));
    /* Ambiguous submit remains an outstanding ownership until original CQE. */
    nf_engine_fail(&e,-EIO); /* terminal stop; no cancel SQE is issued */
    T(nf_engine_next_read(&e,&a)==0);
    T(!nf_engine_can_release(&e));
    T(nf_engine_read_cqe(&e,first_read,4096)==0);
    T(!nf_engine_can_release(&e));
    T(nf_engine_read_cqe(&e,second_read,4096)==0);
    T(nf_engine_can_release(&e));
    T(e.first_error==-EIO && nf_engine_next_send(&e,&a)==0);

    T(nf_engine_init(&e,0,8192,4096,2)==0);
    T(nf_engine_next_read(&e,&a)==1 && nf_engine_next_read(&e,&b)==1);
    T(nf_engine_read_cqe(&e,a.tag,2048)==-EIO); /* positive short READ fails closed */
    T(nf_engine_next_send(&e,&a)==0 && !nf_engine_can_release(&e));
    T(nf_engine_read_cqe(&e,b.tag,4096)==0);
    T(nf_engine_can_release(&e));

    T(nf_engine_init(&e,0,4096,4096,1)==0);
    T(nf_engine_next_read(&e,&a)==1);
    T(nf_engine_read_cqe(&e,a.tag,-EIO)==-EIO);
    T(nf_engine_next_send(&e,&b)==0 && nf_engine_can_release(&e));

    T(nf_engine_init(&e,0,4096,4096,1)==0);
    T(nf_engine_next_read(&e,&a)==1);
    T(nf_engine_read_cqe(&e,a.tag,4096)==0);
    T(nf_engine_next_send(&e,&a)==1);
    T(nf_engine_send_cqe(&e,a.tag,-EPIPE,true,false)==-EPIPE);
    T(e.outstanding_notifs==1 && !nf_engine_can_release(&e));
    T(nf_engine_next_send(&e,&b)==0);
    nf_engine_drain_fail(&e,-EINTR);
    T(e.first_error==-EPIPE && e.drain_error==-EINTR && !nf_engine_can_release(&e));
    T(nf_engine_send_cqe(&e,a.tag,0,false,true)==-EPIPE);
    T(nf_engine_can_release(&e));

    T(nf_engine_init(&e,0,4096,4096,1)==0);
    T(nf_engine_next_read(&e,&a)==1 && nf_engine_read_cqe(&e,a.tag,4096)==0);
    T(nf_engine_next_send(&e,&a)==1);
    T(nf_engine_send_cqe(&e,a.tag,4096,false,false)==0);
    T(nf_engine_send_cqe(&e,a.tag,4096,false,false)==-ESTALE); /* duplicate CQE */
    T(e.ownership_unknown && !nf_engine_can_release(&e));

    T(nf_engine_init(&e,0,8192,4096,1)==0);
    T(nf_engine_next_read(&e,&a)==1);
    uint64_t stale_read=a.tag;
    uint32_t generation1=e.slots[a.slot].generation;
    T(nf_engine_read_cqe(&e,a.tag,4096)==0);
    T(nf_engine_next_send(&e,&a)==1);
    T(nf_engine_send_cqe(&e,a.tag,4096,false,false)==0);
    T(nf_engine_next_read(&e,&b)==1);
    T(e.slots[b.slot].generation==generation1+1 && b.tag!=stale_read);
    T(nf_engine_cqe(&e,stale_read,4096,false,false)==-ESTALE);
    T(e.ownership_unknown && !nf_engine_can_release(&e));

    /* A notification may precede its data CQE; retain the same tag until both. */
    T(nf_engine_init(&e,0,4096,4096,1)==0);
    T(nf_engine_next_read(&e,&a)==1 && nf_engine_read_cqe(&e,a.tag,4096)==0);
    T(nf_engine_next_send(&e,&a)==1);
    T(nf_engine_send_cqe(&e,a.tag,0,false,true)==0 && !nf_engine_can_release(&e));
    T(nf_engine_send_cqe(&e,a.tag,4096,true,false)==0 && nf_engine_can_release(&e));
    return 0;
}

static int test_depth_and_notification_overlap(void)
{
    struct nf_engine e;
    struct nf_action reads[NF_MAX_DEPTH], send;
    T(nf_engine_init(&e,0,(uint64_t)(NF_MAX_DEPTH+1)*4096,4096,NF_MAX_DEPTH)==0);
    for (unsigned i=0;i<NF_MAX_DEPTH;i++)
        T(nf_engine_next_read(&e,&reads[i])==1);
    T(e.outstanding_reads==NF_MAX_DEPTH && e.max_outstanding_reads==NF_MAX_DEPTH);
    T(nf_engine_read_cqe(&e,reads[0].tag,4096)==0);
    T(nf_engine_next_send(&e,&send)==1 && send.offset==0);
    uint64_t send_tag=send.tag;
    T(nf_engine_send_cqe(&e,send_tag,512,true,false)==0);
    T(e.outstanding_notifs==1 && e.outstanding_reads==NF_MAX_DEPTH-1);
    T(nf_engine_next_send(&e,&send)==1 && send.offset==512); /* retry before NOTIF */
    T(nf_engine_send_cqe(&e,send.tag,3584,false,false)==0);
    for (unsigned i=1;i<NF_MAX_DEPTH;i++)
        T(nf_engine_read_cqe(&e,reads[i].tag,4096)==0);
    T(e.outstanding_reads==0 && e.outstanding_notifs==1);
    T(nf_engine_next_send(&e,&send)==1 && send.offset==4096);
    uint64_t second_send_tag=send.tag;
    T(nf_engine_send_cqe(&e,second_send_tag,4096,true,false)==0);
    T(e.send_sequence==8192 && e.outstanding_notifs==2);
    T(e.max_outstanding_notifs==2);
    T(nf_engine_send_cqe(&e,send_tag,0,false,true)==0);
    T(e.outstanding_notifs==1);
    T(nf_engine_next_read(&e,&send)==1 && send.offset==(uint64_t)NF_MAX_DEPTH*4096);
    T(e.outstanding_reads==1 && e.outstanding_notifs==1);
    T(nf_engine_send_cqe(&e,second_send_tag,0,false,true)==0);
    T(e.outstanding_notifs==0);
    T(nf_engine_read_cqe(&e,send.tag,4096)==0);
    T(nf_engine_can_release(&e));
    return 0;
}

static int test_attempt_table_backpressure(void)
{
    struct nf_engine e;
    struct nf_action a;
    uint64_t tags[NF_MAX_ATTEMPTS];
    T(nf_engine_init(&e,0,4096,4096,1)==0);
    T(nf_engine_next_read(&e,&a)==1);
    T(nf_engine_read_cqe(&e,a.tag,4096)==0);
    for (unsigned i=0;i<NF_MAX_ATTEMPTS;i++) {
        T(nf_engine_next_send(&e,&a)==1);
        tags[i]=a.tag;
        T(a.offset==i && a.length==4096-i);
        T(nf_engine_send_cqe(&e,a.tag,1,true,false)==0);
    }
    T(e.outstanding_notifs==NF_MAX_ATTEMPTS);
    T(!nf_engine_can_release(&e));
    T(nf_engine_next_send(&e,&a)==0); /* no attempt-table slot: wait for NOTIF */
    T(nf_engine_send_cqe(&e,tags[0],0,false,true)==0);
    T(e.outstanding_notifs==NF_MAX_ATTEMPTS-1);
    T(nf_engine_next_send(&e,&a)==1 && a.offset==NF_MAX_ATTEMPTS);
    uint64_t last=a.tag;
    T(nf_engine_send_cqe(&e,a.tag,(int)a.length,true,false)==0);
    T(nf_engine_complete(&e)==false && e.outstanding_notifs==NF_MAX_ATTEMPTS);
    for (unsigned i=NF_MAX_ATTEMPTS;i>1;i--)
        T(nf_engine_send_cqe(&e,tags[i-1],0,false,true)==0);
    T(nf_engine_send_cqe(&e,last,0,false,true)==0);
    T(nf_engine_complete(&e) && nf_engine_can_release(&e));
    return 0;
}

#define NARGS(a) ((int)(sizeof(a) / sizeof((a)[0])))
#define S_BASE "--backend=fixed", "--device=/dev/mock", "--port=9", "--offset=0", \
    "--length=4096", "--chunk=4096", "--depth=1", "--seed=0"
#define P_BASE "--port=9", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0"

static int test_link_parser(void)
{
    struct nf_config c;
    struct nf_link l;
    /* Existing forms: no listen/connect fields set. */
    char *s_host[] = { "serve", S_BASE, "--host=h" };
    T(nf_parse_args(NARGS(s_host), s_host, &c) == 0 && !strcmp(c.host, "h") &&
      !c.listen && !c.connect && !c.accept_timeout && !c.connect_timeout);
    nf_link_from_config(&c, &l);
    T(l.host == c.host && !l.listen && !l.connect && l.port == c.port && !l.accept_timeout);
    char *p_listen[] = { "peer", "--direction=read", P_BASE };
    T(nf_parse_args(NARGS(p_listen), p_listen, &c) == 0 && !c.connect && !c.connect_timeout &&
      !c.host && !c.listen);
    /* New server listen forms. */
    char *s_listen[] = { "serve", S_BASE, "--listen", "0.0.0.0" };
    T(nf_parse_args(NARGS(s_listen), s_listen, &c) == 0 && !strcmp(c.listen, "0.0.0.0") &&
      !c.host && c.accept_timeout == NF_LINK_TIMEOUT_DEFAULT && c.accept_timeout == 30);
    nf_link_from_config(&c, &l);
    T(l.listen == c.listen && !l.host && l.accept_timeout == 30 && !strcmp(l.port, "9"));
    char *s_t600[] = { "serve", S_BASE, "--listen=10.0.0.2", "--accept-timeout", "600" };
    T(nf_parse_args(NARGS(s_t600), s_t600, &c) == 0 && c.accept_timeout == 600);
    char *s_t1_first[] = { "serve", "--accept-timeout=1", S_BASE, "--listen=::" };
    T(nf_parse_args(NARGS(s_t1_first), s_t1_first, &c) == 0 && c.accept_timeout == 1 &&
      !strcmp(c.listen, "::"));
    char *sw_listen[] = { "serve-write", S_BASE, "--listen=0.0.0.0", "--accept-timeout=45" };
    T(nf_parse_args(NARGS(sw_listen), sw_listen, &c) == 0 && c.role == NF_ROLE_SERVE_WRITE &&
      c.accept_timeout == 45 && !c.host);
    char *so_listen[] = { "serve", "--backend=opaque", "--device=/dev/mock", "--port=9",
        "--offset=0", "--length=4096", "--chunk=4096", "--depth=16", "--seed=0", "--listen=0.0.0.0" };
    T(nf_parse_args(NARGS(so_listen), so_listen, &c) == 0 && c.backend == NF_BACKEND_OPAQUE &&
      c.accept_timeout == 30);
    /* New peer connect forms. */
    char *pr_conn[] = { "peer", "--direction=read", P_BASE, "--connect", "kc-block" };
    T(nf_parse_args(NARGS(pr_conn), pr_conn, &c) == 0 && !strcmp(c.connect, "kc-block") &&
      c.connect_timeout == 30 && c.direction == NF_DIRECTION_READ);
    nf_link_from_config(&c, &l);
    T(l.connect == c.connect && l.connect_timeout == 30 && !l.host && !l.listen);
    char *pw_conn[] = { "peer", "--connect-timeout=600", "--direction=write", P_BASE, "--connect=h" };
    T(nf_parse_args(NARGS(pw_conn), pw_conn, &c) == 0 && c.connect_timeout == 600 &&
      c.direction == NF_DIRECTION_WRITE);
    char *pw_t1[] = { "peer", "--direction=write", P_BASE, "--connect=h", "--connect-timeout=1" };
    T(nf_parse_args(NARGS(pw_t1), pw_t1, &c) == 0 && c.connect_timeout == 1);

    /* Invalid combinations. */
    char *s_both[] = { "serve", S_BASE, "--host=h", "--listen=0.0.0.0" };
    char *s_none[] = { "serve", S_BASE };
    char *s_host_t[] = { "serve", S_BASE, "--host=h", "--accept-timeout=5" };
    char *s_t_only[] = { "serve", S_BASE, "--accept-timeout=5" };
    char *sw_both[] = { "serve-write", S_BASE, "--host=h", "--listen=0.0.0.0" };
    char *sw_none[] = { "serve-write", S_BASE };
    char *s_empty[] = { "serve", S_BASE, "--listen=" };
    char *s_conn[] = { "serve", S_BASE, "--host=h", "--connect=h" };
    char *s_ctime[] = { "serve", S_BASE, "--listen=a", "--connect-timeout=5" };
    char *p_list[] = { "peer", "--direction=read", P_BASE, "--listen=0.0.0.0" };
    char *p_atime[] = { "peer", "--direction=read", P_BASE, "--accept-timeout=5" };
    char *p_ct_only[] = { "peer", "--direction=read", P_BASE, "--connect-timeout=5" };
    char *p_cempty[] = { "peer", "--direction=read", P_BASE, "--connect=" };
    char *p_host[] = { "peer", "--direction=read", P_BASE, "--connect=h", "--host=h" };
    char *p_atime_conn[] = { "peer", "--direction=write", P_BASE, "--connect=h", "--accept-timeout=5" };
    char *v_list[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0", "--listen=a" };
    char *v_conn[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0", "--connect=a" };
    char *v_at[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0", "--accept-timeout=5" };
    char *v_ct[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0", "--connect-timeout=5" };
    char **bad[] = { s_both, s_none, s_host_t, s_t_only, sw_both, sw_none, s_empty, s_conn, s_ctime,
        p_list, p_atime, p_ct_only, p_cempty, p_host, p_atime_conn, v_list, v_conn, v_at, v_ct };
    const int badn[] = { NARGS(s_both), NARGS(s_none), NARGS(s_host_t), NARGS(s_t_only),
        NARGS(sw_both), NARGS(sw_none), NARGS(s_empty), NARGS(s_conn), NARGS(s_ctime),
        NARGS(p_list), NARGS(p_atime), NARGS(p_ct_only), NARGS(p_cempty), NARGS(p_host),
        NARGS(p_atime_conn), NARGS(v_list), NARGS(v_conn), NARGS(v_at), NARGS(v_ct) };
    for (unsigned k = 0; k < sizeof(badn) / sizeof(badn[0]); ++k)
        T(nf_parse_args(badn[k], bad[k], &c) == -EINVAL);
    /* Timeout values outside 1..600 or not plain decimal. */
    const char *vals[] = { "0", "601", "-1", " 5", "5s", "", "18446744073709551616", "4294967296" };
    for (unsigned k = 0; k < sizeof(vals) / sizeof(vals[0]); ++k) {
        char at[64], ct[64];
        snprintf(at, sizeof(at), "--accept-timeout=%s", vals[k]);
        snprintf(ct, sizeof(ct), "--connect-timeout=%s", vals[k]);
        char *s_bad[] = { "serve", S_BASE, "--listen=a", at };
        char *p_bad[] = { "peer", "--direction=read", P_BASE, "--connect=h", ct };
        T(nf_parse_args(NARGS(s_bad), s_bad, &c) == -EINVAL);
        T(nf_parse_args(NARGS(p_bad), p_bad, &c) == -EINVAL);
    }
    /* Duplicates. */
    char *d_listen[] = { "serve", S_BASE, "--listen=a", "--listen=b" };
    char *d_at[] = { "serve", S_BASE, "--listen=a", "--accept-timeout=5", "--accept-timeout=5" };
    char *d_conn[] = { "peer", "--direction=read", P_BASE, "--connect=a", "--connect=a" };
    char *d_ct[] = { "peer", "--direction=read", P_BASE, "--connect=a", "--connect-timeout=5", "--connect-timeout=6" };
    T(nf_parse_args(NARGS(d_listen), d_listen, &c) == -EEXIST);
    T(nf_parse_args(NARGS(d_at), d_at, &c) == -EEXIST);
    T(nf_parse_args(NARGS(d_conn), d_conn, &c) == -EEXIST);
    T(nf_parse_args(NARGS(d_ct), d_ct, &c) == -EEXIST);
    /* Link dispatch refuses ambiguous links before any syscall. */
    struct nf_link both = { "h", "a", NULL, "9", 30, 0, NULL, NULL }, neither = { NULL, NULL, NULL, "9", 0, 0, NULL, NULL };
    struct nf_link noport = { "h", NULL, NULL, NULL, 0, 0, NULL, NULL };
    T(nf_server_link(&both) == -EINVAL && nf_server_link(&neither) == -EINVAL);
    T(nf_server_link(&noport) == -EINVAL && nf_server_link(NULL) == -EINVAL);
    T(nf_peer_link(&noport) == -EINVAL && nf_peer_link(NULL) == -EINVAL);
    return 0;
}

/* Fake clock and scripted outcomes for the connect-retry and accept loops. */
struct step { int rc; uint64_t cost; };
#define FULL UINT64_MAX /* wait: advance by the whole timeout */
struct fake {
    uint64_t t, deadline_seen;
    const struct step *script;
    unsigned n, i, calls, accepts, sleeps;
    uint64_t sleep_ns[64];
    int wait_ms[64];
    int sleep_rc, def_rc;
    const struct step *accept_script;
    unsigned an;
    bool broken_clock;
};

static uint64_t f_now(void *x)
{
    struct fake *f = x;
    return f->broken_clock ? UINT64_MAX : f->t;
}

static int f_attempt(void *x, uint64_t deadline)
{
    struct fake *f = x;
    f->deadline_seen = deadline;
    ++f->calls;
    struct step s = f->i < f->n ? f->script[f->i++] : (struct step){ f->def_rc, 0 };
    f->t += s.cost;
    return s.rc;
}

static int f_sleep(void *x, uint64_t ns)
{
    struct fake *f = x;
    if (f->sleeps < 64)
        f->sleep_ns[f->sleeps] = ns;
    ++f->sleeps;
    f->t += ns;
    return f->sleep_rc;
}

static int f_wait(void *x, int ms)
{
    struct fake *f = x;
    if (f->calls < 64)
        f->wait_ms[f->calls] = ms;
    ++f->calls;
    struct step s = f->i < f->n ? f->script[f->i++] : (struct step){ 0, FULL };
    f->t += s.cost == FULL ? (uint64_t)ms * 1000000 : s.cost;
    return s.rc;
}

static int f_accept(void *x)
{
    struct fake *f = x;
    unsigned k = f->accepts++;
    return k < f->an ? f->accept_script[k].rc : 11;
}

#define MS UINT64_C(1000000)
#define SEC UINT64_C(1000000000)

static int test_link_loops(void)
{
    T(nf_remaining_ms(0, 0) == 0 && nf_remaining_ms(5, 4) == 0);
    T(nf_remaining_ms(0, 1) == 1 && nf_remaining_ms(0, MS) == 1 && nf_remaining_ms(0, MS + 1) == 2);
    T(nf_remaining_ms(10, 10 + 30 * SEC) == 30000);
    T(nf_remaining_ms(0, UINT64_MAX) == INT_MAX);
    T(nf_connect_error_merge(0, ECONNREFUSED) == ECONNREFUSED);
    T(nf_connect_error_merge(ECONNREFUSED, ECONNREFUSED) == ECONNREFUSED);
    T(nf_connect_error_merge(ECONNREFUSED, ENETUNREACH) == ENETUNREACH);
    T(nf_connect_error_merge(ENETUNREACH, ECONNREFUSED) == ENETUNREACH);
    T(nf_connect_error_merge(EHOSTUNREACH, ENETUNREACH) == EHOSTUNREACH);

    static const struct nf_connect_ops cops = { f_now, f_attempt, f_sleep };
    struct fake f;
    /* Immediate success. */
    static const struct step ok[] = { { 7, 2 * MS } };
    f = (struct fake){ .t = 5 * SEC, .script = ok, .n = 1, .def_rc = -ECONNREFUSED };
    T(nf_connect_loop(&cops, &f, 30) == 7 && f.calls == 1 && f.sleeps == 0);
    T(f.deadline_seen == 35 * SEC);
    /* Refused five times, then connected: 100 ms between attempts. */
    static const struct step later[] = { { -ECONNREFUSED, MS }, { -ECONNREFUSED, MS },
        { -ECONNREFUSED, MS }, { -ECONNREFUSED, MS }, { -ECONNREFUSED, MS }, { 9, MS } };
    f = (struct fake){ .script = later, .n = 6, .def_rc = -ECONNREFUSED };
    T(nf_connect_loop(&cops, &f, 30) == 9 && f.calls == 6 && f.sleeps == 5);
    for (unsigned i = 0; i < 5; ++i)
        T(f.sleep_ns[i] == 100 * MS);
    T(f.t == 6 * MS + 500 * MS);
    /* Always refused: ETIMEDOUT exactly at the deadline, never sleeping past it. */
    f = (struct fake){ .def_rc = -ECONNREFUSED };
    T(nf_connect_loop(&cops, &f, 1) == -ETIMEDOUT && f.calls == 10 && f.sleeps == 10 && f.t == SEC);
    static const struct step slow[] = { { -ECONNREFUSED, 30 * MS }, { -ECONNREFUSED, 30 * MS },
        { -ECONNREFUSED, 30 * MS }, { -ECONNREFUSED, 30 * MS }, { -ECONNREFUSED, 30 * MS },
        { -ECONNREFUSED, 30 * MS }, { -ECONNREFUSED, 30 * MS }, { -ECONNREFUSED, 30 * MS } };
    f = (struct fake){ .script = slow, .n = 8, .def_rc = -ECONNREFUSED };
    T(nf_connect_loop(&cops, &f, 1) == -ETIMEDOUT && f.calls == 8 && f.t == SEC);
    T(f.sleeps == 8 && f.sleep_ns[6] == 100 * MS && f.sleep_ns[7] == 60 * MS);
    f = (struct fake){ .def_rc = -ECONNREFUSED };
    T(nf_connect_loop(&cops, &f, 600) == -ETIMEDOUT && f.calls == 6000 && f.t == 600 * SEC);
    /* Only ECONNREFUSED is retried. */
    const int fatal[] = { -ENETUNREACH, -EHOSTUNREACH, -ETIMEDOUT, -ECONNRESET, -EACCES, -EINVAL };
    for (unsigned k = 0; k < sizeof(fatal) / sizeof(fatal[0]); ++k) {
        struct step s[] = { { -ECONNREFUSED, MS }, { -ECONNREFUSED, MS }, { fatal[k], MS } };
        f = (struct fake){ .script = s, .n = 3, .def_rc = 3 };
        T(nf_connect_loop(&cops, &f, 30) == fatal[k] && f.calls == 3 && f.sleeps == 2);
        f = (struct fake){ .script = s + 2, .n = 1, .def_rc = 3 };
        T(nf_connect_loop(&cops, &f, 30) == fatal[k] && f.calls == 1 && f.sleeps == 0);
    }
    /* Interrupted sleep continues; a failed sleep is fatal. */
    static const struct step two[] = { { -ECONNREFUSED, 0 }, { 4, 0 } };
    f = (struct fake){ .script = two, .n = 2, .sleep_rc = -EINTR };
    T(nf_connect_loop(&cops, &f, 30) == 4 && f.calls == 2);
    f = (struct fake){ .script = two, .n = 2, .sleep_rc = -EFAULT };
    T(nf_connect_loop(&cops, &f, 30) == -EFAULT && f.calls == 1);
    /* Arguments and clock failure. */
    f = (struct fake){ .def_rc = 3 };
    T(nf_connect_loop(&cops, &f, 0) == -EINVAL && nf_connect_loop(&cops, &f, 601) == -EINVAL);
    T(nf_connect_loop(NULL, &f, 30) == -EINVAL && f.calls == 0);
    struct nf_connect_ops no_sleep = { f_now, f_attempt, NULL };
    T(nf_connect_loop(&no_sleep, &f, 30) == -EINVAL);
    f = (struct fake){ .def_rc = 3, .broken_clock = true };
    T(nf_connect_loop(&cops, &f, 30) == -ETIMEDOUT && f.calls == 0);

    static const struct nf_accept_ops aops = { f_now, f_wait, f_accept };
    /* Ready at once. */
    static const struct step ready[] = { { 1, 3 * MS } };
    f = (struct fake){ .script = ready, .n = 1 };
    T(nf_accept_loop(&aops, &f, 30) == 11 && f.calls == 1 && f.accepts == 1 && f.wait_ms[0] == 30000);
    /* Nobody connects: ETIMEDOUT at the deadline, accept never called. */
    f = (struct fake){ 0 };
    T(nf_accept_loop(&aops, &f, 30) == -ETIMEDOUT && f.accepts == 0 && f.calls == 1 && f.t == 30 * SEC);
    f = (struct fake){ 0 };
    T(nf_accept_loop(&aops, &f, 1) == -ETIMEDOUT && f.accepts == 0 && f.t == SEC);
    /* Early wakeups and EINTR recompute the remaining time. */
    static const struct step early[] = { { 0, 400 * MS + 1 }, { -EINTR, 100 * MS }, { 1, MS } };
    f = (struct fake){ .script = early, .n = 3 };
    T(nf_accept_loop(&aops, &f, 1) == 11 && f.calls == 3 && f.accepts == 1);
    T(f.wait_ms[0] == 1000 && f.wait_ms[1] == 600 && f.wait_ms[2] == 500);
    static const struct step late[] = { { 0, 999 * MS }, { 0, MS } };
    f = (struct fake){ .script = late, .n = 2 };
    T(nf_accept_loop(&aops, &f, 1) == -ETIMEDOUT && f.calls == 2 && f.wait_ms[1] == 1 && f.accepts == 0);
    /* A wait failure is fatal. */
    static const struct step badwait[] = { { -EBADF, 0 } };
    f = (struct fake){ .script = badwait, .n = 1 };
    T(nf_accept_loop(&aops, &f, 30) == -EBADF && f.accepts == 0);
    /* Aborted or spurious readiness keeps waiting; one connection is accepted. */
    static const struct step rdy3[] = { { 1, MS }, { 1, MS }, { 1, MS }, { 1, MS } };
    static const struct step spurious[] = { { -ECONNABORTED, 0 }, { -EAGAIN, 0 }, { -EINTR, 0 }, { 13, 0 } };
    f = (struct fake){ .script = rdy3, .n = 4, .accept_script = spurious, .an = 4 };
    T(nf_accept_loop(&aops, &f, 30) == 13 && f.accepts == 4 && f.calls == 4);
    static const struct step spur_timeout[] = { { -EAGAIN, 0 } };
    static const struct step rdy_then_full[] = { { 1, 500 * MS } };
    f = (struct fake){ .script = rdy_then_full, .n = 1, .accept_script = spur_timeout, .an = 1 };
    T(nf_accept_loop(&aops, &f, 1) == -ETIMEDOUT && f.accepts == 1 && f.t == SEC);
    const int afatal[] = { -EMFILE, -ENOBUFS, -EINVAL, -EBADF };
    for (unsigned k = 0; k < sizeof(afatal) / sizeof(afatal[0]); ++k) {
        struct step a[] = { { afatal[k], 0 } };
        f = (struct fake){ .script = ready, .n = 1, .accept_script = a, .an = 1 };
        T(nf_accept_loop(&aops, &f, 30) == afatal[k] && f.accepts == 1);
    }
    f = (struct fake){ 0 };
    T(nf_accept_loop(&aops, &f, 0) == -EINVAL && nf_accept_loop(&aops, &f, 601) == -EINVAL);
    T(nf_accept_loop(NULL, &f, 30) == -EINVAL && f.calls == 0);
    f = (struct fake){ .broken_clock = true };
    T(nf_accept_loop(&aops, &f, 600) == -ETIMEDOUT && f.calls == 0);
    return 0;
}

static int test_mode_parser(void)
{
    struct nf_config c;
    char *s_def[] = { "serve", S_BASE, "--host=h" };
    T(nf_parse_args(NARGS(s_def), s_def, &c) == 0 && c.mode == NF_MODE_FUNCTIONAL &&
      c.ring == NF_RING_PLAIN);
    char *s_timed[] = { "serve", "--mode=timed", S_BASE, "--listen=0.0.0.0", "--ring", "matched" };
    T(nf_parse_args(NARGS(s_timed), s_timed, &c) == 0 && c.mode == NF_MODE_TIMED &&
      c.ring == NF_RING_MATCHED && c.role == NF_ROLE_SERVE);
    char *s_plain[] = { "serve", S_BASE, "--host=h", "--mode", "functional", "--ring=plain" };
    T(nf_parse_args(NARGS(s_plain), s_plain, &c) == 0 && c.mode == NF_MODE_FUNCTIONAL &&
      c.ring == NF_RING_PLAIN);
    char *sw_timed[] = { "serve-write", S_BASE, "--host=h", "--mode=timed", "--ring=matched" };
    T(nf_parse_args(NARGS(sw_timed), sw_timed, &c) == 0 && c.mode == NF_MODE_TIMED &&
      c.ring == NF_RING_MATCHED && c.role == NF_ROLE_SERVE_WRITE);
    char *so_def[] = { "serve", "--backend=opaque", "--device=/dev/mock", "--port=9", "--offset=0",
        "--length=4096", "--chunk=4096", "--depth=1", "--seed=0", "--host=h" };
    T(nf_parse_args(NARGS(so_def), so_def, &c) == 0 && c.mode == NF_MODE_FUNCTIONAL &&
      c.ring == NF_RING_NONE);
    char *so_timed[] = { "serve", "--backend=opaque", "--device=/dev/mock", "--port=9", "--offset=0",
        "--length=4096", "--chunk=4096", "--depth=1", "--seed=0", "--host=h", "--mode=timed" };
    T(nf_parse_args(NARGS(so_timed), so_timed, &c) == 0 && c.mode == NF_MODE_TIMED);
    char *swo_timed[] = { "serve-write", "--backend=opaque", "--device=/dev/mock", "--port=9",
        "--offset=0", "--length=4096", "--chunk=4096", "--depth=1", "--seed=0", "--host=h",
        "--mode=timed" };
    T(nf_parse_args(NARGS(swo_timed), swo_timed, &c) == 0 && c.mode == NF_MODE_TIMED &&
      c.backend == NF_BACKEND_OPAQUE);
    char *pr_def[] = { "peer", "--direction=read", P_BASE };
    T(nf_parse_args(NARGS(pr_def), pr_def, &c) == 0 && c.mode == NF_MODE_VERIFY && !c.ring);
    char *pr_sink[] = { "peer", "--mode=sink", "--direction=read", P_BASE, "--connect=h" };
    T(nf_parse_args(NARGS(pr_sink), pr_sink, &c) == 0 && c.mode == NF_MODE_SINK);
    char *pr_verify[] = { "peer", "--direction=read", P_BASE, "--mode=verify" };
    T(nf_parse_args(NARGS(pr_verify), pr_verify, &c) == 0 && c.mode == NF_MODE_VERIFY);
    char *pw_def[] = { "peer", "--direction=write", P_BASE };
    T(nf_parse_args(NARGS(pw_def), pw_def, &c) == 0 && c.mode == NF_MODE_STREAM);
    char *pw_pre[] = { "peer", "--direction=write", P_BASE, "--mode", "prefill" };
    T(nf_parse_args(NARGS(pw_pre), pw_pre, &c) == 0 && c.mode == NF_MODE_PREFILL);
    char *pw_stream[] = { "peer", "--mode=stream", "--direction=write", P_BASE };
    T(nf_parse_args(NARGS(pw_stream), pw_stream, &c) == 0 && c.mode == NF_MODE_STREAM);

    /* Wrong role, direction or backend. */
    const char *server_bad[] = { "--mode=sink", "--mode=verify", "--mode=stream", "--mode=prefill",
                                 "--mode=", "--mode=Timed", "--ring=", "--ring=fast" };
    for (unsigned k = 0; k < sizeof(server_bad) / sizeof(server_bad[0]); ++k) {
        char *a[] = { "serve", S_BASE, "--host=h", (char *)server_bad[k] };
        char *b[] = { "serve-write", S_BASE, "--host=h", (char *)server_bad[k] };
        T(nf_parse_args(NARGS(a), a, &c) == -EINVAL && nf_parse_args(NARGS(b), b, &c) == -EINVAL);
    }
    const char *opaque_ring[] = { "--ring=plain", "--ring=matched" };
    for (unsigned k = 0; k < 2; ++k) {
        char *a[] = { "serve", "--backend=opaque", "--device=/dev/mock", "--port=9", "--offset=0",
            "--length=4096", "--chunk=4096", "--depth=1", "--seed=0", "--host=h", (char *)opaque_ring[k] };
        char *b[] = { "serve-write", "--backend=opaque", "--device=/dev/mock", "--port=9", "--offset=0",
            "--length=4096", "--chunk=4096", "--depth=1", "--seed=0", "--host=h", (char *)opaque_ring[k] };
        T(nf_parse_args(NARGS(a), a, &c) == -EINVAL && nf_parse_args(NARGS(b), b, &c) == -EINVAL);
    }
    const char *read_bad[] = { "--mode=stream", "--mode=prefill", "--mode=timed", "--mode=functional",
                               "--ring=plain", "--mode=bogus" };
    for (unsigned k = 0; k < sizeof(read_bad) / sizeof(read_bad[0]); ++k) {
        char *a[] = { "peer", "--direction=read", P_BASE, (char *)read_bad[k] };
        T(nf_parse_args(NARGS(a), a, &c) == -EINVAL);
    }
    const char *write_bad[] = { "--mode=sink", "--mode=verify", "--mode=timed", "--mode=functional",
                                "--ring=matched" };
    for (unsigned k = 0; k < sizeof(write_bad) / sizeof(write_bad[0]); ++k) {
        char *a[] = { "peer", "--direction=write", P_BASE, (char *)write_bad[k] };
        T(nf_parse_args(NARGS(a), a, &c) == -EINVAL);
    }
    char *v_mode[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096",
        "--seed=0", "--mode=functional" };
    char *v_ring[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096",
        "--seed=0", "--ring=plain" };
    T(nf_parse_args(NARGS(v_mode), v_mode, &c) == -EINVAL && nf_parse_args(NARGS(v_ring), v_ring, &c) == -EINVAL);
    char *d_mode[] = { "serve", S_BASE, "--host=h", "--mode=timed", "--mode=timed" };
    char *d_ring[] = { "serve", S_BASE, "--host=h", "--ring=plain", "--ring=matched" };
    char *d_pmode[] = { "peer", "--direction=read", P_BASE, "--mode=sink", "--mode=verify" };
    T(nf_parse_args(NARGS(d_mode), d_mode, &c) == -EEXIST && nf_parse_args(NARGS(d_ring), d_ring, &c) == -EEXIST);
    T(nf_parse_args(NARGS(d_pmode), d_pmode, &c) == -EEXIST);
    return 0;
}

static int test_status_binding(void)
{
    uint8_t in[2 * NF_FRAME_SIZE];
    /* Timed server sends BBRQ status 1. */
    nf_frame_make(in, "BBPG", 0, 0, 0, 0);
    nf_frame_make(in + NF_FRAME_SIZE, "BBPA", 0, 4096, 96, 91);
    struct mock_duplex d = { .input = { in, sizeof(in), 0, 9, false, false, false }, .output = { .fragment = 32 } };
    T(nf_client_handshake_as(duplex_read, duplex_write, &d, NF_STATUS_TIMED_REQUEST, 4096, 96, 91) == 0);
    T(nf_frame_check(d.output.bytes, "BBRQ", 1, 4096, 96, 91) == 0);
    /* The verifying peer refuses a timed request; the sink peer refuses a functional one. */
    nf_frame_make(in, "BBRQ", 1, 4096, 96, 91);
    d = (struct mock_duplex){ .input = { in, NF_FRAME_SIZE, 0, 32, false, false, false }, .output = { .fragment = 32 } };
    T(nf_server_handshake(duplex_read, duplex_write, &d, 4096, 96, 91) == -EPROTO);
    T(nf_frame_check(d.output.bytes + NF_FRAME_SIZE, "BBPA", 1, 4096, 96, 91) == 0);
    d = (struct mock_duplex){ .input = { in, NF_FRAME_SIZE, 0, 32, false, false, false }, .output = { .fragment = 32 } };
    T(nf_server_handshake_as(duplex_read, duplex_write, &d, NF_STATUS_TIMED_REQUEST, 4096, 96, 91) == 0);
    T(nf_frame_check(d.output.bytes + NF_FRAME_SIZE, "BBPA", 0, 4096, 96, 91) == 0);
    nf_frame_make(in, "BBRQ", 0, 4096, 96, 91);
    d = (struct mock_duplex){ .input = { in, NF_FRAME_SIZE, 0, 32, false, false, false }, .output = { .fragment = 32 } };
    T(nf_server_handshake_as(duplex_read, duplex_write, &d, NF_STATUS_TIMED_REQUEST, 4096, 96, 91) == -EPROTO);
    T(nf_frame_check(d.output.bytes + NF_FRAME_SIZE, "BBPA", 1, 4096, 96, 91) == 0);
    /* Result binding: timed accepts only 2, functional only 0. */
    const struct { uint8_t sent, want; int rc; } results[] = {
        { 2, 2, 0 }, { 0, 2, -EPROTO }, { 1, 2, -EPROTO }, { 2, 0, -EPROTO }, { 0, 0, 0 }, { 1, 0, -EPROTO },
    };
    for (unsigned k = 0; k < sizeof(results) / sizeof(results[0]); ++k) {
        struct mock_writer w = { .fragment = 32 };
        T(nf_server_result(mock_write, &w, results[k].sent, 4096, 96, 91) == 0);
        struct mock_stream m = { w.bytes, NF_FRAME_SIZE, 0, 7, false, false, true };
        T(nf_client_result_as(mock_read, &m, results[k].want, 4096, 96, 91) == results[k].rc);
        m = (struct mock_stream){ w.bytes, NF_FRAME_SIZE, 0, 7, false, false, false };
        if (!results[k].want)
            T(nf_client_result(mock_read, &m, 4096, 96, 91) == results[k].rc);
    }
    struct mock_writer w = { .fragment = 32 };
    T(nf_server_result(mock_write, &w, NF_STATUS_COUNT_ONLY, 4096, 96, 91) == 0);
    struct mock_stream m = { w.bytes, NF_FRAME_SIZE, 0, 32, true, false, false };
    T(nf_client_result_as(mock_read, &m, NF_STATUS_COUNT_ONLY, 4096, 96, 91) == -EPROTO); /* extra byte */
    return 0;
}

static int test_sink(void)
{
    static uint8_t bytes[20000];
    uint8_t buf[7];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)(i * 31);
    const size_t frags[] = { 1, 3, 7, 4096, 30000 };
    for (unsigned f = 0; f < 5; ++f) {
        struct mock_stream m = { bytes, sizeof(bytes), 0, frags[f], false, false, f == 1 };
        T(nf_peer_sink(mock_read, &m, buf, sizeof(buf), sizeof(bytes)) == 0 && m.position == sizeof(bytes));
    }
    /* Count-only: content is not checked (the content proof is the verified run). */
    struct mock_stream m = { bytes, sizeof(bytes), 0, 4096, false, false, false };
    static uint8_t big[1 << 16];
    T(nf_peer_sink(mock_read, &m, big, sizeof(big), sizeof(bytes)) == 0);
    m = (struct mock_stream){ bytes, sizeof(bytes) - 1, 0, 4096, false, false, false };
    T(nf_peer_sink(mock_read, &m, big, sizeof(big), sizeof(bytes)) == -ECONNRESET); /* early EOF */
    m = (struct mock_stream){ bytes, sizeof(bytes), 0, 4096, true, false, false };
    T(nf_peer_sink(mock_read, &m, big, sizeof(big), sizeof(bytes)) == -EPROTO);     /* extra byte */
    m = (struct mock_stream){ bytes, sizeof(bytes), 0, 4096, false, true, false };
    T(nf_peer_sink(mock_read, &m, big, sizeof(big), sizeof(bytes)) == -ECONNRESET); /* reset at EOF */
    m = (struct mock_stream){ bytes, 100, 0, 4096, false, true, false };
    T(nf_peer_sink(mock_read, &m, big, sizeof(big), sizeof(bytes)) == -ECONNRESET); /* reset mid-stream */
    T(nf_peer_sink(mock_read, &m, big, 0, 10) == -EINVAL && nf_peer_sink(mock_read, &m, big, 10, 0) == -EINVAL);
    T(nf_peer_sink(NULL, &m, big, 10, 10) == -EINVAL && nf_peer_sink(mock_read, &m, NULL, 10, 10) == -EINVAL);
    T(NF_SINK_BUFFER == 1048576);
    return 0;
}

static int test_ring_profile(void)
{
    const uint32_t depths[] = { 1, NF_MAX_DEPTH };
    for (unsigned i = 0; i < 2; ++i) {
        struct io_uring_params plain, matched, base;
        unsigned e1, e2, e3;
        T(nf_ring_setup_config(depths[i], &base, &e3) == 0);
        T(nf_ring_profile_config(depths[i], NF_RING_PLAIN, &plain, &e1) == 0);
        T(nf_ring_profile_config(depths[i], NF_RING_MATCHED, &matched, &e2) == 0);
        T(memcmp(&plain, &base, sizeof(base)) == 0 && e1 == e3 && e2 == e3);
        T(plain.flags == IORING_SETUP_CQSIZE);
        T(matched.flags == (IORING_SETUP_CQSIZE | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN));
        T(matched.cq_entries == plain.cq_entries);
    }
    struct io_uring_params p;
    unsigned e;
    T(nf_ring_profile_config(1, NF_RING_NONE, &p, &e) == -EINVAL);
    T(nf_ring_profile_config(0, NF_RING_MATCHED, &p, &e) == -EINVAL);
    T(NF_IOWQ_BOUNDED == 2 && NF_IOWQ_UNBOUNDED == 4);
    return 0;
}

/* Balanced braces/brackets outside strings and each listed key exactly once. */
static bool json_shape(const char *s, const char *const *keys, unsigned nkeys)
{
    int depth = 0;
    bool str = false;
    for (const char *p = s; *p; ++p) {
        if (str) {
            if (*p == '\\' && p[1])
                ++p;
            else if (*p == '"')
                str = false;
            continue;
        }
        if (*p == '"') str = true;
        else if (*p == '{' || *p == '[') ++depth;
        else if (*p == '}' || *p == ']') { if (--depth < 0) return false; }
        else if (*p == ',' && p[1] == ',') return false;
    }
    if (depth || str)
        return false;
    for (unsigned k = 0; k < nkeys; ++k) {
        char pat[64];
        snprintf(pat, sizeof(pat), "\"%s\":", keys[k]);
        const char *first = strstr(s, pat);
        if (!first || strstr(first + 1, pat))
            return false;
    }
    return true;
}

static int test_timing(void)
{
    static struct bb_snap s0, s1, s2;
    const char *stat0 =
        "cpu  100 0 50 1000 3 1 2 0 0 0\n"
        "cpu0 10 1 5 100 1 0 1 0 0 0\n"
        "cpu1 20 2 6 200 2 1 0 3 0 0\n"
        "cpu3 30 3 7 300 3 2 1 0 0 0\n"
        "intr 12345 0 0\nctxt 999\n";
    const char *stat1 =
        "cpu  200 0 80 2000 3 1 2 0 0 0\n"
        "cpu0 15 1 9 150 1 0 4 0 0 0\n"
        "cpu1 40 2 6 260 1 3 0 5 0 0\n"
        "cpu3 31 3 9 400 3 2 2 0\n";
    T(bb_parse_proc_stat(stat0, &s0) == 3 && s0.ncpu == 4 && s0.cpu[0].present &&
      s0.cpu[1].present && !s0.cpu[2].present && s0.cpu[3].present);
    T(s0.cpu[1].t[0] == 20 && s0.cpu[1].t[7] == 3 && s0.cpu[3].t[3] == 300);
    T(bb_parse_proc_stat(stat1, &s1) == 3 && s1.cpu[3].t[6] == 2);
    T(bb_parse_proc_stat("cpu0 1 2 3 4 5 6 7\n", &s2) == -EPROTO);
    T(bb_parse_proc_stat("cpu0 1 2 3 4 5 6 7 8\ncpu0 1 2 3 4 5 6 7 8\n", &s2) == -EPROTO);
    T(bb_parse_proc_stat("cpu300 1 2 3 4 5 6 7 8\n", &s2) == -E2BIG);
    T(bb_parse_proc_stat("cpu 1 2 3 4 5 6 7 8\nintr 1\n", &s2) == -EPROTO);
    T(bb_parse_proc_stat("cpu0 1 2 x 4 5 6 7 8\n", &s2) == -EPROTO);
    T(bb_parse_proc_stat("cpu0 1 2 3 4 5 6 7 8", &s2) == 1 && s2.cpu[0].t[7] == 8); /* no final LF */
    T(bb_parse_blk_stat("     100        2      800        5       50        1      400        9        0\n", &s0.blk) == 0);
    T(s0.blk.present && s0.blk.rd_ios == 100 && s0.blk.rd_sectors == 800 && s0.blk.wr_ios == 50 &&
      s0.blk.wr_sectors == 400);
    T(bb_parse_blk_stat("1 2 3 4 5 6\n", &s2.blk) == -EPROTO && !s2.blk.present);
    T(bb_parse_blk_stat("    1100 2 9000 5 70 1 1400 9 0 0 0 0 0 0 0 0 0\n", &s1.blk) == 0);
    s2 = s1;
    s2.blk.rd_sectors += 8;
    s0.ns = 5000; s1.ns = 9000; s2.ns = 12000;
    s0.utime_us = 10; s2.utime_us = 70; s1.utime_us = 40;
    s0.stime_us = 5; s2.stime_us = 25; s1.stime_us = 15;
    s0.nvcsw = 3; s2.nvcsw = 9; s0.nivcsw = 1; s2.nivcsw = 2;
    struct bb_timed t = {
        .mode_status = "TIMED_COUNT_ONLY", .backend = "fixed", .direction = "read", .ring = "matched",
        .kernel = "7.3.0-\"q\\", .ring_flags = 0x3020, .iowq = true, .iowq_bounded = 2,
        .iowq_unbounded = 4, .offset = 1 << 30, .length = 1 << 20, .chunk = 65536, .depth = 16,
        .seed = 42, .setup_start_ns = 1000, .teardown_end_ns = 15000, .s0 = &s0, .s1 = &s1,
        .s2 = &s2, .threads_at_s1 = 3, .max_reads = 16, .max_writes = -1, .max_notifs = 5,
    };
    static char line[65536];
    strcpy(line, "{\"mode\":\"fixed-read-send_zc\",\"status\":\"FUNCTIONAL_ONLY_VERIFIED\",\"bytes\":1048576,\"errors\":0}\n");
    int n = bb_timed_line(line, sizeof(line), "TIMED_COUNT_ONLY", &t);
    T(n > 0 && (size_t)n == strlen(line) && line[n - 1] == '\n' && line[n - 2] == '}');
    T(!strstr(line, "FUNCTIONAL_ONLY_VERIFIED") && strstr(line, "\"status\":\"TIMED_COUNT_ONLY\",\"bytes\":1048576"));
    T(strstr(line, "\"mode_status\":\"TIMED_COUNT_ONLY\"") && strstr(line, "\"timed\":true"));
    T(strstr(line, "\"kernel\":\"7.3.0-\\\"q\\\\\"") && strstr(line, "\"ring_flags\":\"0x3020\""));
    T(strstr(line, "\"iowq_max\":[2,4]") && strstr(line, "\"offset\":1073741824,\"length\":1048576,\"chunk\":65536,\"depth\":16,\"seed\":42"));
    T(strstr(line, "\"setup_ns\":4000,\"wall_drained_ns\":4000,\"wall_delivered_ns\":7000,\"teardown_ns\":3000"));
    T(strstr(line, "\"utime_us\":60,\"stime_us\":20,\"nvcsw\":6,\"nivcsw\":1,\"threads_at_s1\":3"));
    T(strstr(line, "\"blk_sectors_read\":8208,\"blk_sectors_written\":1000,\"blk_ios\":1020"));
    T(strstr(line, "\"max_outstanding_reads\":16,\"max_outstanding_writes\":null,\"max_outstanding_notifs\":5"));
    T(strstr(line, "\"cpu_ticks\":{\"fields\":[\"user\",\"nice\",\"system\",\"idle\",\"iowait\",\"irq\",\"softirq\",\"steal\"],\"delta\":[[5,0,4,50,0,0,3,0],[20,0,0,60,-1,2,0,2],null,[1,0,2,100,0,0,1,0]]}}\n"));
    static const char *const read_keys[] = { "status", "timed", "mode_status", "backend", "direction",
        "ring", "ring_flags", "iowq_max", "kernel", "offset", "length", "chunk", "depth", "seed",
        "setup_ns", "wall_drained_ns", "wall_delivered_ns", "teardown_ns", "utime_us", "stime_us",
        "nvcsw", "nivcsw", "threads_at_s1", "blk_sectors_read", "blk_sectors_written", "blk_ios",
        "max_outstanding_reads", "max_outstanding_writes", "max_outstanding_notifs", "cpu_ticks" };
    T(json_shape(line, read_keys, sizeof(read_keys) / sizeof(read_keys[0])));
    /* WRITE: no delivered end, the status is kept, existing keys are not repeated. */
    t.s2 = NULL; t.mode_status = "WRITE_COMPLETED_UNVERIFIED"; t.direction = "write";
    t.iowq = false; t.max_reads = -1; t.max_writes = 7; t.max_notifs = -1;
    strcpy(line, "{\"mode\":\"fixed-recv-write_fixed\",\"status\":\"WRITE_COMPLETED_UNVERIFIED\",\"offset\":1073741824,\"chunk\":65536,\"depth\":16,\"max_outstanding_writes\":7,\"errors\":0}\n");
    n = bb_timed_line(line, sizeof(line), NULL, &t);
    T(n > 0 && strstr(line, "\"wall_delivered_ns\":null") && strstr(line, "\"iowq_max\":null"));
    T(strstr(line, "\"teardown_ns\":6000") && strstr(line, "\"utime_us\":30") &&
      strstr(line, "\"status\":\"WRITE_COMPLETED_UNVERIFIED\""));
    static const char *const write_keys[] = { "offset", "chunk", "depth", "max_outstanding_writes",
        "length", "seed", "wall_drained_ns", "blk_ios", "cpu_ticks", "status", "mode_status" };
    T(json_shape(line, write_keys, sizeof(write_keys) / sizeof(write_keys[0])));
    /* Block stat missing on either side: nulls. */
    s1.blk.present = false;
    strcpy(line, "{\"status\":\"X\"}\n");
    T(bb_timed_line(line, sizeof(line), NULL, &t) > 0 && strstr(line, "\"blk_sectors_read\":null,\"blk_sectors_written\":null,\"blk_ios\":null"));
    /* Refusals. */
    strcpy(line, "{\"status\":\"X\"}");
    T(bb_timed_line(line, sizeof(line), NULL, &t) == -EINVAL);
    strcpy(line, "{\"bytes\":1}\n");
    T(bb_timed_line(line, sizeof(line), "Y", &t) == -EINVAL);
    strcpy(line, "{\"status\":\"X\"}\n");
    T(bb_timed_line(line, 200, NULL, &t) == -ENOSPC);
    t.s0 = NULL;
    T(bb_timed_line(line, sizeof(line), NULL, &t) == -EINVAL);
    /* Peer line. */
    n = bb_peer_json(line, sizeof(line), "sink", 1 << 20, &s0, &s1, 1);
    T(n > 0 && !strcmp(line, "{\"peer\":\"sink\",\"bytes\":1048576,\"eof\":true,\"data_ns\":4000,\"utime_us\":30,\"stime_us\":10,\"cpu\":1,\"cpu_ticks\":{\"fields\":[\"user\",\"nice\",\"system\",\"idle\",\"iowait\",\"irq\",\"softirq\",\"steal\"],\"delta\":[[20,0,0,60,-1,2,0,2]]}}\n"));
    n = bb_peer_json(line, sizeof(line), "prefill", 7, &s0, &s1, -1);
    T(n > 0 && strstr(line, "\"peer\":\"prefill\"") && strstr(line, "\"cpu\":null,\"cpu_ticks\":null}\n"));
    T(bb_peer_json(line, 20, "sink", 7, &s0, &s1, 1) == -ENOSPC);
    T(bb_peer_json(line, sizeof(line), NULL, 7, &s0, &s1, 1) == -EINVAL);
    return 0;
}

static int test_source_parser(void)
{
    struct nf_config c;
    struct nf_link l;
    /* Valid: both directions, every peer mode, IPv4 and IPv6 literals, any order. */
    const char *modes[][2] = { { "--direction=read", "--mode=verify" }, { "--direction=read", "--mode=sink" },
                               { "--direction=write", "--mode=stream" }, { "--direction=write", "--mode=prefill" } };
    const char *addrs[] = { "10.251.64.6", "0.0.0.0", "::1", "fe80::1", "2001:db8::5", "::ffff:10.251.64.6" };
    for (unsigned m = 0; m < 4; ++m)
        for (unsigned k = 0; k < sizeof(addrs) / sizeof(addrs[0]); ++k) {
            char src[64];
            snprintf(src, sizeof(src), "--source=%s", addrs[k]);
            char *a[] = { "peer", (char *)modes[m][0], (char *)modes[m][1], P_BASE, "--connect=kc-block", src };
            T(nf_parse_args(NARGS(a), a, &c) == 0 && c.source && !strcmp(c.source, addrs[k]) &&
              !strcmp(c.connect, "kc-block"));
            nf_link_from_config(&c, &l);
            T(l.source == c.source && l.connect == c.connect && l.connect_timeout == 30);
        }
    char *first[] = { "peer", "--source", "10.251.64.6", "--direction=read", P_BASE, "--connect-timeout=5", "--connect", "h" };
    T(nf_parse_args(NARGS(first), first, &c) == 0 && !strcmp(c.source, "10.251.64.6") && c.connect_timeout == 5);
    char *none[] = { "peer", "--direction=read", P_BASE, "--connect=h" };
    T(nf_parse_args(NARGS(none), none, &c) == 0 && !c.source);
    nf_link_from_config(&c, &l);
    T(!l.source);
    /* Invalid: not a literal address. */
    const char *bad[] = { "", "kc-1", "localhost", "10.251.64.6:0", "10.251.64.256", "1.2.3", "[::1]", "::1%ens3",
                          " 10.251.64.6", "10.251.64.6 ", "10.251.64.6/24", "::g" };
    for (unsigned k = 0; k < sizeof(bad) / sizeof(bad[0]); ++k) {
        char src[64];
        snprintf(src, sizeof(src), "--source=%s", bad[k]);
        char *a[] = { "peer", "--direction=write", P_BASE, "--connect=h", src };
        T(nf_parse_args(NARGS(a), a, &c) == -EINVAL);
    }
    /* Invalid: without --connect, on other roles, duplicated. */
    char *no_connect_r[] = { "peer", "--direction=read", P_BASE, "--source=10.251.64.6" };
    char *no_connect_w[] = { "peer", "--direction=write", P_BASE, "--mode=prefill", "--source=10.251.64.6" };
    char *only_timeout[] = { "peer", "--direction=read", P_BASE, "--connect-timeout=5", "--source=10.251.64.6" };
    char *srv_host[] = { "serve", S_BASE, "--host=h", "--source=10.251.64.6" };
    char *srv_listen[] = { "serve", S_BASE, "--listen=10.251.64.16", "--source=10.251.64.6" };
    char *sw_host[] = { "serve-write", S_BASE, "--host=h", "--source=10.251.64.6" };
    char *so_host[] = { "serve", "--backend=opaque", "--device=/dev/mock", "--port=9", "--offset=0", "--length=4096",
        "--chunk=4096", "--depth=1", "--seed=0", "--host=h", "--source=10.251.64.6" };
    char *v_src[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0",
        "--source=10.251.64.6" };
    char **inv[] = { no_connect_r, no_connect_w, only_timeout, srv_host, srv_listen, sw_host, so_host, v_src };
    const int invn[] = { NARGS(no_connect_r), NARGS(no_connect_w), NARGS(only_timeout), NARGS(srv_host),
        NARGS(srv_listen), NARGS(sw_host), NARGS(so_host), NARGS(v_src) };
    for (unsigned k = 0; k < sizeof(invn) / sizeof(invn[0]); ++k)
        T(nf_parse_args(invn[k], inv[k], &c) == -EINVAL);
    char *dup[] = { "peer", "--direction=read", P_BASE, "--connect=h", "--source=10.251.64.6", "--source=10.251.64.6" };
    char *dup2[] = { "peer", "--direction=read", P_BASE, "--connect=h", "--source=10.251.64.6", "--source", "::1" };
    T(nf_parse_args(NARGS(dup), dup, &c) == -EEXIST && nf_parse_args(NARGS(dup2), dup2, &c) == -EEXIST);
    return 0;
}

/* Fake bind/connect: records the order and the arguments. */
struct bc_fake { char order[8]; unsigned n; int fd_bind, fd_connect; struct sockaddr_storage bound, dst; socklen_t bound_len, dst_len;
                 int bind_rc, connect_rc; };

static int bc_bind(void *ctx, int fd, const struct sockaddr *sa, socklen_t len)
{
    struct bc_fake *f = ctx;
    if (f->n < sizeof(f->order) - 1)
        f->order[f->n++] = 'b';
    f->fd_bind = fd;
    memcpy(&f->bound, sa, len);
    f->bound_len = len;
    return f->bind_rc;
}

static int bc_connect(void *ctx, int fd, const struct sockaddr *sa, socklen_t len)
{
    struct bc_fake *f = ctx;
    if (f->n < sizeof(f->order) - 1)
        f->order[f->n++] = 'c';
    f->fd_connect = fd;
    memcpy(&f->dst, sa, len);
    f->dst_len = len;
    return f->connect_rc;
}

static int test_source_bind(void)
{
    struct nf_source s4, s6;
    T(nf_source_parse("10.251.64.6", &s4) == 0 && s4.family == AF_INET && s4.len == sizeof(struct sockaddr_in));
    const struct sockaddr_in *a4 = (const struct sockaddr_in *)&s4.addr;
    const uint8_t want4[4] = { 10, 251, 64, 6 };
    T(a4->sin_family == AF_INET && a4->sin_port == 0 && !memcmp(&a4->sin_addr, want4, 4));
    T(nf_source_parse("2001:db8::5", &s6) == 0 && s6.family == AF_INET6 && s6.len == sizeof(struct sockaddr_in6));
    const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&s6.addr;
    T(a6->sin6_family == AF_INET6 && a6->sin6_port == 0 && a6->sin6_addr.s6_addr[0] == 0x20 &&
      a6->sin6_addr.s6_addr[1] == 0x01 && a6->sin6_addr.s6_addr[15] == 5 && !a6->sin6_scope_id);
    struct nf_source junk;
    T(nf_source_parse("kc-1", &junk) == -EINVAL && junk.family == 0 && junk.len == 0);
    T(nf_source_parse(NULL, &junk) == -EINVAL && nf_source_parse("::1", NULL) == -EINVAL);

    static const struct nf_bind_connect_ops ops = { bc_bind, bc_connect };
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(29613) };
    const uint8_t peer4[4] = { 10, 251, 64, 16 };
    memcpy(&dst.sin_addr, peer4, 4);
    /* With --source: bind(A, port 0) on the same fd, then connect. */
    struct bc_fake f = { .connect_rc = -EINPROGRESS };
    T(nf_bind_connect(&ops, &f, 17, &s4, (const struct sockaddr *)&dst, sizeof(dst)) == EINPROGRESS);
    T(!strcmp(f.order, "bc") && f.fd_bind == 17 && f.fd_connect == 17);
    T(f.bound_len == sizeof(struct sockaddr_in) && !memcmp(&f.bound, &s4.addr, sizeof(struct sockaddr_in)));
    T(((struct sockaddr_in *)&f.bound)->sin_port == 0);
    T(f.dst_len == sizeof(dst) && ((struct sockaddr_in *)&f.dst)->sin_port == htons(29613));
    f = (struct bc_fake){ .connect_rc = 0 };
    T(nf_bind_connect(&ops, &f, 3, &s4, (const struct sockaddr *)&dst, sizeof(dst)) == 0 && !strcmp(f.order, "bc"));
    f = (struct bc_fake){ .connect_rc = -ECONNREFUSED };
    T(nf_bind_connect(&ops, &f, 3, &s4, (const struct sockaddr *)&dst, sizeof(dst)) == ECONNREFUSED); /* retryable */
    f = (struct bc_fake){ .connect_rc = 0 };
    T(nf_bind_connect(&ops, &f, 4, &s6, (const struct sockaddr *)&dst, sizeof(dst)) == 0 &&
      f.bound_len == sizeof(struct sockaddr_in6) && !memcmp(&f.bound, &s6.addr, sizeof(struct sockaddr_in6)));
    /* A failed bind is fatal (negative) and connect is never called. */
    const int bind_errs[] = { -EADDRNOTAVAIL, -EADDRINUSE, -EACCES, -EINVAL };
    for (unsigned k = 0; k < 4; ++k) {
        f = (struct bc_fake){ .bind_rc = bind_errs[k] };
        T(nf_bind_connect(&ops, &f, 5, &s4, (const struct sockaddr *)&dst, sizeof(dst)) == bind_errs[k]);
        T(!strcmp(f.order, "b") && f.fd_connect == 0);
    }
    f = (struct bc_fake){ .bind_rc = 1 };
    T(nf_bind_connect(&ops, &f, 5, &s4, (const struct sockaddr *)&dst, sizeof(dst)) == -EIO && !strcmp(f.order, "b"));
    /* Without --source: connect only. */
    f = (struct bc_fake){ .connect_rc = -EINPROGRESS };
    T(nf_bind_connect(&ops, &f, 6, NULL, (const struct sockaddr *)&dst, sizeof(dst)) == EINPROGRESS && !strcmp(f.order, "c"));
    static const struct nf_bind_connect_ops no_bind = { NULL, bc_connect };
    T(nf_bind_connect(&no_bind, &f, 6, NULL, (const struct sockaddr *)&dst, sizeof(dst)) == EINPROGRESS);
    T(nf_bind_connect(&no_bind, &f, 6, &s4, (const struct sockaddr *)&dst, sizeof(dst)) == -EINVAL);
    T(nf_bind_connect(NULL, &f, 6, NULL, (const struct sockaddr *)&dst, sizeof(dst)) == -EINVAL);
    T(nf_bind_connect(&ops, &f, 6, NULL, NULL, 0) == -EINVAL);
    return 0;
}

/* The loop treats a bind failure like any non-ECONNREFUSED error: fatal at once. */
static int test_source_bind_fatal_in_loop(void)
{
    static const struct nf_connect_ops cops = { f_now, f_attempt, f_sleep };
    static const struct step s[] = { { -ECONNREFUSED, MS }, { -EADDRNOTAVAIL, 0 } };
    struct fake f = { .script = s, .n = 2, .def_rc = 3 };
    T(nf_connect_loop(&cops, &f, 30) == -EADDRNOTAVAIL && f.calls == 2 && f.sleeps == 1);
    return 0;
}

static int test_bind_dev_parser(void)
{
    struct nf_config c;
    struct nf_link l;
    /* Valid: both directions, every peer mode, with and without --source, any order. */
    const char *modes[][2] = { { "--direction=read", "--mode=verify" }, { "--direction=read", "--mode=sink" },
                               { "--direction=write", "--mode=stream" }, { "--direction=write", "--mode=prefill" } };
    const char *devs[] = { "ens3", "eth0", "lo", "e", "abcdefghijklmno", "vlan.100", "br-x_1", "tap:0" };
    for (unsigned m = 0; m < 4; ++m)
        for (unsigned k = 0; k < sizeof(devs) / sizeof(devs[0]); ++k) {
            char dev[64];
            snprintf(dev, sizeof(dev), "--bind-dev=%s", devs[k]);
            char *a[] = { "peer", (char *)modes[m][0], (char *)modes[m][1], P_BASE, "--connect=kc-block", dev };
            T(nf_parse_args(NARGS(a), a, &c) == 0 && c.bind_dev && !strcmp(c.bind_dev, devs[k]) && !c.source);
            nf_link_from_config(&c, &l);
            T(l.bind_dev == c.bind_dev && !l.source && l.connect == c.connect);
            char *b[] = { "peer", (char *)modes[m][0], (char *)modes[m][1], P_BASE, "--connect=kc-block", dev,
                          "--source=10.251.64.6" };
            T(nf_parse_args(NARGS(b), b, &c) == 0 && !strcmp(c.bind_dev, devs[k]) && !strcmp(c.source, "10.251.64.6"));
            nf_link_from_config(&c, &l);
            T(l.bind_dev == c.bind_dev && l.source == c.source);
        }
    char *first[] = { "peer", "--bind-dev", "ens3", "--source", "10.251.64.6", "--direction=read", P_BASE,
                      "--connect-timeout=7", "--connect", "h" };
    T(nf_parse_args(NARGS(first), first, &c) == 0 && !strcmp(c.bind_dev, "ens3") && c.connect_timeout == 7);
    char *none[] = { "peer", "--direction=read", P_BASE, "--connect=h", "--source=10.251.64.6" };
    T(nf_parse_args(NARGS(none), none, &c) == 0 && !c.bind_dev);
    nf_link_from_config(&c, &l);
    T(!l.bind_dev);
    /* Invalid names. */
    const char *bad[] = { "", "abcdefghijklmnop", "a/b", "/", "ens 3", " ens3", "ens3 ", "ens3\t", "en\ns3", "ens3\v" };
    for (unsigned k = 0; k < sizeof(bad) / sizeof(bad[0]); ++k) {
        char dev[64];
        snprintf(dev, sizeof(dev), "--bind-dev=%s", bad[k]);
        char *a[] = { "peer", "--direction=write", P_BASE, "--connect=h", dev };
        T(nf_parse_args(NARGS(a), a, &c) == -EINVAL);
        T(!nf_ifname_valid(bad[k]));
    }
    for (unsigned k = 0; k < sizeof(devs) / sizeof(devs[0]); ++k)
        T(nf_ifname_valid(devs[k]));
    T(!nf_ifname_valid(NULL));
    /* Invalid: without --connect, on other roles, duplicated. */
    char *no_connect_r[] = { "peer", "--direction=read", P_BASE, "--bind-dev=ens3" };
    char *no_connect_w[] = { "peer", "--direction=write", P_BASE, "--mode=prefill", "--bind-dev=ens3" };
    char *no_connect_s[] = { "peer", "--direction=read", P_BASE, "--bind-dev=ens3", "--source=10.251.64.6" };
    char *only_timeout[] = { "peer", "--direction=read", P_BASE, "--connect-timeout=5", "--bind-dev=ens3" };
    char *srv_host[] = { "serve", S_BASE, "--host=h", "--bind-dev=ens3" };
    char *srv_listen[] = { "serve", S_BASE, "--listen=10.251.64.16", "--bind-dev=ens3" };
    char *sw_host[] = { "serve-write", S_BASE, "--host=h", "--bind-dev=ens3" };
    char *so_host[] = { "serve", "--backend=opaque", "--device=/dev/mock", "--port=9", "--offset=0", "--length=4096",
        "--chunk=4096", "--depth=1", "--seed=0", "--host=h", "--bind-dev=ens3" };
    char *v_dev[] = { "verify", "--device=/dev/mock", "--offset=0", "--length=4096", "--chunk=4096", "--seed=0",
        "--bind-dev=ens3" };
    char **inv[] = { no_connect_r, no_connect_w, no_connect_s, only_timeout, srv_host, srv_listen, sw_host, so_host, v_dev };
    const int invn[] = { NARGS(no_connect_r), NARGS(no_connect_w), NARGS(no_connect_s), NARGS(only_timeout),
        NARGS(srv_host), NARGS(srv_listen), NARGS(sw_host), NARGS(so_host), NARGS(v_dev) };
    for (unsigned k = 0; k < sizeof(invn) / sizeof(invn[0]); ++k)
        T(nf_parse_args(invn[k], inv[k], &c) == -EINVAL);
    char *dup[] = { "peer", "--direction=read", P_BASE, "--connect=h", "--bind-dev=ens3", "--bind-dev=ens3" };
    char *dup2[] = { "peer", "--direction=read", P_BASE, "--connect=h", "--bind-dev=ens3", "--bind-dev", "ens4" };
    T(nf_parse_args(NARGS(dup), dup, &c) == -EEXIST && nf_parse_args(NARGS(dup2), dup2, &c) == -EEXIST);
    return 0;
}

/* The device bind is recorded as 'd' in the same order string as bind 'b' and connect 'c'. */
struct dev_fake { struct bc_fake bc; int fd_dev, dev_rc; char name[NF_IFNAMSIZ + 4]; };

static int bc_dev(void *ctx, int fd, const char *name)
{
    struct dev_fake *f = ctx;
    if (f->bc.n < sizeof(f->bc.order) - 1)
        f->bc.order[f->bc.n++] = 'd';
    f->fd_dev = fd;
    snprintf(f->name, sizeof(f->name), "%s", name);
    return f->dev_rc;
}

static int dev_bind(void *ctx, int fd, const struct sockaddr *sa, socklen_t len)
{
    return bc_bind(&((struct dev_fake *)ctx)->bc, fd, sa, len);
}

static int dev_connect(void *ctx, int fd, const struct sockaddr *sa, socklen_t len)
{
    return bc_connect(&((struct dev_fake *)ctx)->bc, fd, sa, len);
}

static int test_bind_dev_seam(void)
{
    static const struct nf_bind_connect_ops ops = { dev_bind, dev_connect };
    struct nf_source s4;
    T(nf_source_parse("10.251.64.6", &s4) == 0);
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(29613) };
    /* Device bind, then source bind, then connect, all on the same fd. */
    struct dev_fake f = { .bc = { .connect_rc = -EINPROGRESS } };
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 21, "ens3", &s4, (const struct sockaddr *)&dst, sizeof(dst)) == EINPROGRESS);
    T(!strcmp(f.bc.order, "dbc") && f.fd_dev == 21 && f.bc.fd_bind == 21 && f.bc.fd_connect == 21 && !strcmp(f.name, "ens3"));
    T(!memcmp(&f.bc.bound, &s4.addr, sizeof(struct sockaddr_in)));
    /* Device bind without a source: device, then connect. */
    f = (struct dev_fake){ .bc = { .connect_rc = 0 } };
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 22, "ens3", NULL, (const struct sockaddr *)&dst, sizeof(dst)) == 0);
    T(!strcmp(f.bc.order, "dc") && f.fd_dev == 22 && f.bc.fd_connect == 22);
    f = (struct dev_fake){ .bc = { .connect_rc = -ECONNREFUSED } };
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 22, "ens3", &s4, (const struct sockaddr *)&dst, sizeof(dst)) == ECONNREFUSED);
    T(!strcmp(f.bc.order, "dbc"));
    /* A device-bind failure is fatal and prevents both later steps. */
    const int errs[] = { -EPERM, -ENODEV, -EINVAL, -ENOPROTOOPT };
    for (unsigned k = 0; k < 4; ++k) {
        f = (struct dev_fake){ .dev_rc = errs[k] };
        T(nf_bind_connect_dev(bc_dev, &ops, &f, 23, "ens3", &s4, (const struct sockaddr *)&dst, sizeof(dst)) == errs[k]);
        T(!strcmp(f.bc.order, "d") && f.bc.fd_bind == 0 && f.bc.fd_connect == 0);
        f = (struct dev_fake){ .dev_rc = errs[k] };
        T(nf_bind_connect_dev(bc_dev, &ops, &f, 23, "ens3", NULL, (const struct sockaddr *)&dst, sizeof(dst)) == errs[k]);
        T(!strcmp(f.bc.order, "d"));
    }
    f = (struct dev_fake){ .dev_rc = 1 };
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 23, "ens3", NULL, (const struct sockaddr *)&dst, sizeof(dst)) == -EIO &&
      !strcmp(f.bc.order, "d"));
    /* A source-bind failure after a successful device bind: fatal, no connect. */
    f = (struct dev_fake){ .bc = { .bind_rc = -EADDRNOTAVAIL } };
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 24, "ens3", &s4, (const struct sockaddr *)&dst, sizeof(dst)) == -EADDRNOTAVAIL);
    T(!strcmp(f.bc.order, "db"));
    /* No device: identical to nf_bind_connect (no 'd'). */
    f = (struct dev_fake){ .bc = { .connect_rc = -EINPROGRESS } };
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 25, NULL, &s4, (const struct sockaddr *)&dst, sizeof(dst)) == EINPROGRESS);
    T(!strcmp(f.bc.order, "bc"));
    f = (struct dev_fake){ .bc = { .connect_rc = 0 } };
    T(nf_bind_connect_dev(NULL, &ops, &f, 25, NULL, NULL, (const struct sockaddr *)&dst, sizeof(dst)) == 0 &&
      !strcmp(f.bc.order, "c"));
    /* Refusals before any step: no device function, an invalid name. */
    f = (struct dev_fake){ 0 };
    T(nf_bind_connect_dev(NULL, &ops, &f, 26, "ens3", NULL, (const struct sockaddr *)&dst, sizeof(dst)) == -EINVAL);
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 26, "a/b", NULL, (const struct sockaddr *)&dst, sizeof(dst)) == -EINVAL);
    T(nf_bind_connect_dev(bc_dev, &ops, &f, 26, "", NULL, (const struct sockaddr *)&dst, sizeof(dst)) == -EINVAL);
    T(f.bc.n == 0);
    /* The loop treats a device-bind failure as fatal at once. */
    static const struct nf_connect_ops cops = { f_now, f_attempt, f_sleep };
    static const struct step s[] = { { -EPERM, 0 } };
    struct fake lf = { .script = s, .n = 1, .def_rc = 3 };
    T(nf_connect_loop(&cops, &lf, 30) == -EPERM && lf.calls == 1 && lf.sleeps == 0);
    static const struct step s2[] = { { -ECONNREFUSED, MS }, { -ENODEV, 0 } };
    lf = (struct fake){ .script = s2, .n = 2, .def_rc = 3 };
    T(nf_connect_loop(&cops, &lf, 30) == -ENODEV && lf.calls == 2);
    return 0;
}

int main(void)
{
    if (bb_test_guard_install(0) != 0)
        return 77;
    T(nf_validate(4096,8192,16384,4096,1,4096)==0);
    T(nf_validate(4096,12288,16384,4096,16,4096)==0);
    T(nf_validate(1,4096,16384,4096,1,4096)==-EINVAL);
    T(nf_validate(UINT64_MAX-1,8,UINT64_MAX,1,1,1)==-EINVAL);
    T(nf_validate(0,4096,4096,4096,17,4096)==-EINVAL);
    struct nf_engine too_deep;
    T(nf_engine_init(&too_deep,0,4096,4096,17)==-EINVAL);
    T(test_peer_and_protocol()==0);
    T(test_parser()==0);
    T(test_ring_configuration()==0);
    T(test_engine_errors_and_lifetime()==0);
    T(test_depth_and_notification_overlap()==0);
    T(test_attempt_table_backpressure()==0);
    T(test_link_parser()==0);
    T(test_link_loops()==0);
    T(test_mode_parser()==0);
    T(test_status_binding()==0);
    T(test_sink()==0);
    T(test_ring_profile()==0);
    T(test_timing()==0);
    T(test_source_parser()==0);
    T(test_source_bind()==0);
    T(test_source_bind_fatal_in_loop()==0);
    T(test_bind_dev_parser()==0);
    T(test_bind_dev_seam()==0);
    for (unsigned cycle=0; cycle<3; ++cycle) {
        T(run_engine(1,3)==0);
        T(run_engine(16,3)==0);
    }
    printf("native_fixed_test: PASS checks=%u\n", checks);
    return 0;
}
