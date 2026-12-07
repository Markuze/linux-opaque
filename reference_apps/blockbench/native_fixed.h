#ifndef BLOCKBENCH_NATIVE_FIXED_H
#define BLOCKBENCH_NATIVE_FIXED_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <linux/io_uring.h>
#include "native_engine.h"

int nf_validate(uint64_t offset, uint64_t length, uint64_t capacity,
                uint32_t alignment, uint32_t depth, uint32_t chunk);
int nf_ring_setup_config(uint32_t depth, struct io_uring_params *params,
                         unsigned *requested_entries);
int nf_ring_capacity_valid(uint32_t depth, unsigned returned_sq_entries,
                           unsigned returned_cq_entries);
#define NF_IOWQ_BOUNDED 2u
#define NF_IOWQ_UNBOUNDED 4u
uint8_t nf_pattern_byte(uint64_t seed, uint64_t index);
/* out[i] = nf_pattern_byte(seed, index + i), one mix per 8-byte word. */
void nf_pattern_fill(uint64_t seed, uint64_t index, uint8_t *out, size_t length);
int nf_peer_check(const uint8_t *bytes, size_t length, uint64_t seed,
                  uint64_t offset);
typedef ssize_t (*nf_reader_fn)(void *context, void *buffer, size_t length);
int nf_peer_stream(nf_reader_fn read_fn, void *context, uint8_t *scratch,
                   size_t chunk, uint64_t offset, uint64_t length,
                   uint64_t seed);
enum nf_role { NF_ROLE_NONE=0, NF_ROLE_SERVE, NF_ROLE_PEER, NF_ROLE_SERVE_WRITE, NF_ROLE_VERIFY };
/* SENDFILE: the sendfile(2) READ baseline (serve only; no --ring, no WRITE). */
enum nf_backend { NF_BACKEND_NONE=0, NF_BACKEND_FIXED, NF_BACKEND_OPAQUE, NF_BACKEND_SENDFILE };
enum nf_direction { NF_DIRECTION_NONE=0, NF_DIRECTION_READ, NF_DIRECTION_WRITE };
/* Server: functional (default) or timed. Peer: verify (default) or sink for
 * READ, stream (default) or prefill for WRITE. */
enum nf_mode { NF_MODE_NONE=0, NF_MODE_FUNCTIONAL, NF_MODE_TIMED, NF_MODE_VERIFY,
               NF_MODE_SINK, NF_MODE_STREAM, NF_MODE_PREFILL };
/* Fixed servers only: plain is CQSIZE (default); matched adds
 * SINGLE_ISSUER|DEFER_TASKRUN and io-wq caps {2,4}, as the candidate's ring. */
enum nf_ring { NF_RING_NONE=0, NF_RING_PLAIN, NF_RING_MATCHED };
struct nf_opts { enum nf_mode mode; enum nf_ring ring; };
/* nf_ring_setup_config plus the profile's extra setup flags. */
int nf_ring_profile_config(uint32_t depth, enum nf_ring ring,
                           struct io_uring_params *params, unsigned *requested_entries);
struct nf_config { enum nf_role role; enum nf_backend backend; enum nf_direction direction; const char *device,*host,*port; uint64_t offset,length,seed; uint32_t chunk,depth; const char *listen,*connect; uint32_t accept_timeout,connect_timeout; enum nf_mode mode; enum nf_ring ring; const char *source; const char *bind_dev; };
#define NF_LINK_TIMEOUT_DEFAULT 30u
#define NF_LINK_TIMEOUT_MAX 600u
#define NF_CONNECT_RETRY_NS UINT64_C(100000000)
/* How the TCP connection is made. Server: host (connect, unchanged) or listen
 * (accept one within accept_timeout). Peer: listen on port (unchanged) or
 * connect (retry ECONNREFUSED every 100 ms within connect_timeout). */
struct nf_link { const char *host, *listen, *connect, *port; uint32_t accept_timeout, connect_timeout; const char *source; const char *bind_dev; };
/* Peer --source: a literal IPv4 or IPv6 address (no name resolution), bound
 * with port 0 before every connect attempt; --connect resolves in its family. */
struct nf_source { int family; socklen_t len; struct sockaddr_storage addr; };
int nf_source_parse(const char *text, struct nf_source *source);
/* bind and connect return 0 or -errno. nf_bind_connect binds source (when not
 * NULL) and only then connects: 0 connected, a positive errno from connect
 * (EINPROGRESS, ECONNREFUSED, ...), or a negative errno when the bind failed
 * (fatal, never retried). */
struct nf_bind_connect_ops {
    int (*bind)(void *context, int fd, const struct sockaddr *, socklen_t);
    int (*connect)(void *context, int fd, const struct sockaddr *, socklen_t);
};
int nf_bind_connect(const struct nf_bind_connect_ops *, void *, int fd,
                    const struct nf_source *source, const struct sockaddr *dst, socklen_t dst_len);
/* Peer --bind-dev: SO_BINDTODEVICE IFNAME on every attempt's socket, before the
 * optional source bind and the connect. IFNAME: non-empty, shorter than
 * IFNAMSIZ, no '/' and no whitespace. */
#define NF_IFNAMSIZ 16
bool nf_ifname_valid(const char *name);
typedef int (*nf_bind_device_fn)(void *context, int fd, const char *name); /* 0 or -errno */
/* Device bind (when dev is not NULL), then nf_bind_connect. A device-bind
 * failure is returned negative (fatal) and neither later step runs. */
int nf_bind_connect_dev(nf_bind_device_fn, const struct nf_bind_connect_ops *, void *, int fd,
                        const char *dev, const struct nf_source *source,
                        const struct sockaddr *dst, socklen_t dst_len);
void nf_link_from_config(const struct nf_config *config, struct nf_link *link);
int nf_server_link(const struct nf_link *link);
int nf_peer_link(const struct nf_link *link);
/* Pure seams for the deadline logic; the native code supplies real ops. */
int nf_remaining_ms(uint64_t now_ns, uint64_t deadline_ns);
int nf_connect_error_merge(int accumulated, int error);
struct nf_connect_ops {
    uint64_t (*now)(void *context);
    int (*attempt)(void *context, uint64_t deadline_ns); /* fd or -errno */
    int (*sleep)(void *context, uint64_t ns);
};
int nf_connect_loop(const struct nf_connect_ops *, void *, uint32_t timeout_s);
struct nf_accept_ops {
    uint64_t (*now)(void *context);
    int (*wait)(void *context, int timeout_ms); /* >0 ready, 0 none, -errno */
    int (*accept)(void *context);               /* fd or -errno */
};
int nf_accept_loop(const struct nf_accept_ops *, void *, uint32_t timeout_s);
int nf_parse_args(int argc, char *const argv[], struct nf_config *config);
#define NF_FRAME_SIZE 32u
void nf_frame_make(uint8_t frame[NF_FRAME_SIZE], const char magic[4],
                   uint8_t status, uint64_t offset, uint64_t length,
                   uint64_t seed);
int nf_frame_check(const uint8_t frame[NF_FRAME_SIZE], const char magic[4],
                   uint8_t status, uint64_t offset, uint64_t length,
                   uint64_t seed);
typedef ssize_t (*nf_frame_reader_fn)(void *context, void *buffer, size_t length);
int nf_frame_read(nf_frame_reader_fn reader, void *context,
                  uint8_t frame[NF_FRAME_SIZE]);
typedef ssize_t (*nf_frame_writer_fn)(void *context, const void *buffer, size_t length);
int nf_frame_write(nf_frame_writer_fn writer, void *context,
                   const uint8_t frame[NF_FRAME_SIZE]);
int nf_client_handshake(nf_frame_reader_fn, nf_frame_writer_fn, void *,
                        uint64_t offset, uint64_t length, uint64_t seed);
int nf_server_handshake(nf_frame_reader_fn, nf_frame_writer_fn, void *,
                        uint64_t offset, uint64_t length, uint64_t seed);
int nf_client_result(nf_frame_reader_fn, void *, uint64_t offset,
                     uint64_t length, uint64_t seed);
/* Status-bound variants. Functional READ: request 0, result 0. Timed READ:
 * request 1 (count-only), result 2. The unsuffixed functions are status 0. */
#define NF_STATUS_TIMED_REQUEST 1u
#define NF_STATUS_COUNT_ONLY 2u
int nf_client_handshake_as(nf_frame_reader_fn, nf_frame_writer_fn, void *, uint8_t request,
                           uint64_t offset, uint64_t length, uint64_t seed);
int nf_server_handshake_as(nf_frame_reader_fn, nf_frame_writer_fn, void *, uint8_t request,
                           uint64_t offset, uint64_t length, uint64_t seed);
int nf_client_result_as(nf_frame_reader_fn, void *, uint8_t status, uint64_t offset,
                        uint64_t length, uint64_t seed);
/* Sink peer: count exactly length bytes into buffer (reused), then EOF. */
int nf_peer_sink(nf_reader_fn, void *, uint8_t *buffer, size_t size, uint64_t length);
#define NF_SINK_BUFFER (1u << 20)
int nf_server_result(nf_frame_writer_fn, void *, uint8_t status,
                     uint64_t offset, uint64_t length, uint64_t seed);
int nf_serve(const char *device, const struct nf_link *link,
             uint64_t offset, uint64_t length, uint32_t chunk,
             uint32_t depth, uint64_t seed, const struct nf_opts *opts);
int nf_peer(const struct nf_link *link, uint64_t offset, uint64_t length, uint32_t chunk, uint64_t seed,
            const struct nf_opts *opts);
int nf_connect_peer(const char *host, const char *port);
ssize_t nf_socket_reader(void *context, void *buffer, size_t length);
ssize_t nf_socket_writer(void *context, const void *buffer, size_t length);
#endif
