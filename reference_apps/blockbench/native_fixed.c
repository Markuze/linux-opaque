#define _GNU_SOURCE
#include "native_fixed.h"
#include "native_write.h"
#include "bb_timing.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/io_uring.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

_Static_assert(offsetof(struct io_uring_sqe, off) == 8, "standard SQE offset");
_Static_assert(offsetof(struct io_uring_sqe, addr) == 16, "standard SQE address");
_Static_assert(offsetof(struct io_uring_sqe, len) == 24, "standard SQE length");
_Static_assert(offsetof(struct io_uring_sqe, user_data) == 32, "standard SQE tag");
_Static_assert(offsetof(struct io_uring_sqe, buf_index) == 40, "standard SQE buffer index");
_Static_assert(offsetof(struct io_uring_cqe, res) == 8, "standard CQE result");
_Static_assert(offsetof(struct io_uring_cqe, flags) == 12, "standard CQE flags");

int nf_validate(uint64_t off, uint64_t len, uint64_t cap,
                uint32_t align, uint32_t depth, uint32_t chunk)
{
    if (!len || len > (UINT64_C(1) << 40) || !align || !depth ||
        depth > NF_MAX_DEPTH || !chunk || chunk > 1048576 ||
        (len + chunk - 1) / chunk > UINT64_C(1048576) ||
        off > UINT64_MAX - len || off + len > cap ||
        off % align || len % align || chunk % align)
        return -EINVAL;
    return 0;
}

static unsigned round_up_power_of_two(unsigned value)
{
    if (!value || value > (1u << 31))
        return 0;
    unsigned rounded = 1;
    while (rounded < value)
        rounded <<= 1;
    return rounded;
}

int nf_ring_setup_config(uint32_t depth, struct io_uring_params *params,
                         unsigned *requested_entries)
{
    if (!params || !requested_entries || !depth || depth > NF_MAX_DEPTH)
        return -EINVAL;
    unsigned required_cq = depth + NF_MAX_ATTEMPTS + 1;
    unsigned requested_cq = round_up_power_of_two(required_cq);
    if (!requested_cq)
        return -EOVERFLOW;
    memset(params, 0, sizeof(*params));
    params->flags = IORING_SETUP_CQSIZE;
    params->cq_entries = requested_cq;
    *requested_entries = depth * 2;
    return 0;
}

int nf_ring_profile_config(uint32_t depth, enum nf_ring ring,
                           struct io_uring_params *params, unsigned *requested_entries)
{
    if (ring != NF_RING_PLAIN && ring != NF_RING_MATCHED)
        return -EINVAL;
    int rc = nf_ring_setup_config(depth, params, requested_entries);
    if (!rc && ring == NF_RING_MATCHED)
        params->flags |= IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
    return rc;
}

int nf_ring_capacity_valid(uint32_t depth, unsigned returned_sq_entries,
                           unsigned returned_cq_entries)
{
    if (!depth || depth > NF_MAX_DEPTH || returned_sq_entries < depth)
        return -EINVAL;
    if (returned_cq_entries < depth + NF_MAX_ATTEMPTS + 1)
        return -ENOSPC;
    return 0;
}

static uint64_t mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

uint8_t nf_pattern_byte(uint64_t seed, uint64_t index)
{
    return (uint8_t)(mix64(seed ^ (index & ~UINT64_C(7))) >> (8 * (index & 7)));
}

void nf_pattern_fill(uint64_t seed, uint64_t index, uint8_t *out, size_t n)
{
    uint64_t word = 0;
    for (size_t i = 0; i < n; ++i) {
        uint64_t at = index + i;
        if (!i || !(at & 7))
            word = mix64(seed ^ (at & ~UINT64_C(7)));
        out[i] = (uint8_t)(word >> (8 * (at & 7)));
    }
}

int nf_peer_check(const uint8_t *bytes, size_t n, uint64_t seed, uint64_t off)
{
    for (size_t i = 0; i < n; ++i)
        if (bytes[i] != nf_pattern_byte(seed, off + i))
            return -EBADMSG;
    return 0;
}

int nf_peer_stream(nf_reader_fn reader, void *context, uint8_t *scratch,
                   size_t chunk, uint64_t off, uint64_t len, uint64_t seed)
{
    if (!reader || !scratch || !chunk || !len || off > UINT64_MAX - len)
        return -EINVAL;
    uint64_t received = 0;
    bool mismatch = false;
    while (received < len) {
        size_t target = (size_t)((len - received) < chunk ? len - received : chunk);
        size_t got = 0;
        while (got < target) {
            ssize_t n = reader(context, scratch + got, target - got);
            if (n == -EINTR)
                continue;
            if (n <= 0)
                return n < 0 ? (int)n : -ECONNRESET;
            if ((size_t)n > target - got)
                return -EPROTO;
            got += (size_t)n;
        }
        if (nf_peer_check(scratch, got, seed, off + received))
            mismatch = true;
        received += got;
    }
    uint8_t extra;
    ssize_t n;
    do {
        n = reader(context, &extra, 1);
    } while (n == -EINTR);
    if (n != 0)
        return n < 0 ? (int)n : -EPROTO;
    return mismatch ? -EBADMSG : 0;
}

int nf_peer_sink(nf_reader_fn reader, void *context, uint8_t *buffer,
                 size_t size, uint64_t len)
{
    if (!reader || !buffer || !size || !len)
        return -EINVAL;
    uint64_t received = 0;
    while (received < len) {
        size_t want = (size_t)((len - received) < size ? len - received : size);
        ssize_t n = reader(context, buffer, want);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? (int)n : -ECONNRESET;
        if ((size_t)n > want)
            return -EPROTO;
        received += (uint64_t)n;
    }
    uint8_t extra;
    ssize_t n;
    do {
        n = reader(context, &extra, 1);
    } while (n == -EINTR);
    if (n != 0)
        return n < 0 ? (int)n : -EPROTO;
    return 0;
}

static void put64be(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i)
        p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static uint64_t get64be(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i)
        v = (v << 8) | p[i];
    return v;
}

void nf_frame_make(uint8_t frame[NF_FRAME_SIZE], const char magic[4],
                   uint8_t status, uint64_t off, uint64_t len, uint64_t seed)
{
    memcpy(frame, magic, 4);
    frame[4] = 1;
    frame[5] = status;
    frame[6] = frame[7] = 0;
    put64be(frame + 8, off);
    put64be(frame + 16, len);
    put64be(frame + 24, seed);
}

int nf_frame_check(const uint8_t frame[NF_FRAME_SIZE], const char magic[4],
                   uint8_t status, uint64_t off, uint64_t len, uint64_t seed)
{
    if (memcmp(frame, magic, 4) || frame[4] != 1 || frame[5] != status ||
        frame[6] || frame[7] || get64be(frame + 8) != off ||
        get64be(frame + 16) != len || get64be(frame + 24) != seed)
        return -EPROTO;
    return 0;
}

int nf_frame_read(nf_frame_reader_fn reader, void *context,
                  uint8_t frame[NF_FRAME_SIZE])
{
    if (!reader || !frame)
        return -EINVAL;
    size_t got = 0;
    while (got < NF_FRAME_SIZE) {
        ssize_t n = reader(context, frame + got, NF_FRAME_SIZE - got);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? (int)n : -ECONNRESET;
        if ((size_t)n > NF_FRAME_SIZE - got)
            return -EPROTO;
        got += (size_t)n;
    }
    return 0;
}

int nf_frame_write(nf_frame_writer_fn writer, void *context,
                   const uint8_t frame[NF_FRAME_SIZE])
{
    if (!writer || !frame)
        return -EINVAL;
    size_t sent = 0;
    while (sent < NF_FRAME_SIZE) {
        ssize_t n = writer(context, frame + sent, NF_FRAME_SIZE - sent);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? (int)n : -EPIPE;
        if ((size_t)n > NF_FRAME_SIZE - sent)
            return -EPROTO;
        sent += (size_t)n;
    }
    return 0;
}

int nf_client_handshake(nf_frame_reader_fn reader, nf_frame_writer_fn writer,
                        void *ctx, uint64_t off, uint64_t len, uint64_t seed)
{
    return nf_client_handshake_as(reader, writer, ctx, 0, off, len, seed);
}

int nf_client_handshake_as(nf_frame_reader_fn reader, nf_frame_writer_fn writer,
                           void *ctx, uint8_t request, uint64_t off, uint64_t len,
                           uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE];
    int rc = nf_frame_read(reader, ctx, frame);
    if (rc || nf_frame_check(frame, "BBPG", 0, 0, 0, 0))
        return rc ? rc : -EPROTO;
    nf_frame_make(frame, "BBRQ", request, off, len, seed);
    rc = nf_frame_write(writer, ctx, frame);
    if (rc)
        return rc;
    rc = nf_frame_read(reader, ctx, frame);
    if (rc)
        return rc;
    return nf_frame_check(frame, "BBPA", 0, off, len, seed);
}

int nf_server_handshake(nf_frame_reader_fn reader, nf_frame_writer_fn writer,
                        void *ctx, uint64_t off, uint64_t len, uint64_t seed)
{
    return nf_server_handshake_as(reader, writer, ctx, 0, off, len, seed);
}

int nf_server_handshake_as(nf_frame_reader_fn reader, nf_frame_writer_fn writer,
                           void *ctx, uint8_t request, uint64_t off, uint64_t len,
                           uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE];
    nf_frame_make(frame, "BBPG", 0, 0, 0, 0);
    int rc = nf_frame_write(writer, ctx, frame);
    if (rc)
        return rc;
    rc = nf_frame_read(reader, ctx, frame);
    bool accepted = !rc && !nf_frame_check(frame, "BBRQ", request, off, len, seed);
    nf_frame_make(frame, "BBPA", accepted ? 0 : 1, off, len, seed);
    int wr = nf_frame_write(writer, ctx, frame);
    if (wr)
        return wr;
    return accepted ? 0 : (rc ? rc : -EPROTO);
}

int nf_client_result(nf_frame_reader_fn reader, void *ctx,
                     uint64_t off, uint64_t len, uint64_t seed)
{
    return nf_client_result_as(reader, ctx, 0, off, len, seed);
}

int nf_client_result_as(nf_frame_reader_fn reader, void *ctx, uint8_t status,
                        uint64_t off, uint64_t len, uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE], extra;
    int rc = nf_frame_read(reader, ctx, frame);
    if (rc)
        return rc;
    rc = nf_frame_check(frame, "BBRS", status, off, len, seed);
    if (rc)
        return rc;
    ssize_t n;
    do {
        n = reader(ctx, &extra, 1);
    } while (n == -EINTR);
    if (n != 0)
        return n < 0 ? (int)n : -EPROTO;
    return 0;
}

int nf_server_result(nf_frame_writer_fn writer, void *ctx, uint8_t status,
                     uint64_t off, uint64_t len, uint64_t seed)
{
    uint8_t frame[NF_FRAME_SIZE];
    nf_frame_make(frame, "BBRS", status, off, len, seed);
    return nf_frame_write(writer, ctx, frame);
}

static int parse_u64(const char *s, uint64_t *out)
{
    if (!s || !*s)
        return -EINVAL;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p)
        if (*p < '0' || *p > '9')
            return -EINVAL;
    errno = 0;
    char *end;
    unsigned long long value = strtoull(s, &end, 10);
    if (errno == ERANGE || *end)
        return -ERANGE;
    *out = (uint64_t)value;
    return 0;
}

int nf_parse_args(int argc, char *const argv[], struct nf_config *c)
{
    enum {
        B_BACKEND = 1u << 0, B_DIRECTION = 1u << 1, B_DEVICE = 1u << 2,
        B_HOST = 1u << 3, B_PORT = 1u << 4, B_OFFSET = 1u << 5,
        B_LENGTH = 1u << 6, B_CHUNK = 1u << 7, B_DEPTH = 1u << 8,
        B_SEED = 1u << 9, B_LISTEN = 1u << 10, B_ACCEPT_TIMEOUT = 1u << 11,
        B_CONNECT = 1u << 12, B_CONNECT_TIMEOUT = 1u << 13, B_MODE = 1u << 14,
        B_RING = 1u << 15, B_SOURCE = 1u << 16, B_BIND_DEV = 1u << 17
    };
    if (!argv || !c || argc < 1)
        return -EINVAL;
    memset(c, 0, sizeof(*c));
    if (!strcmp(argv[0], "serve"))
        c->role = NF_ROLE_SERVE;
    else if (!strcmp(argv[0], "peer"))
        c->role = NF_ROLE_PEER;
    else if (!strcmp(argv[0], "serve-write"))
        c->role = NF_ROLE_SERVE_WRITE;
    else if (!strcmp(argv[0], "verify"))
        c->role = NF_ROLE_VERIFY;
    else
        return -EINVAL;
    bool server = c->role == NF_ROLE_SERVE || c->role == NF_ROLE_SERVE_WRITE;

    unsigned seen = 0;
    for (int i = 1; i < argc; ++i) {
        const char *key = argv[i], *value = NULL;
        char name[32];
        const char *eq = strchr(key, '=');
        if (eq) {
            size_t n = (size_t)(eq - key);
            if (n >= sizeof(name))
                return -EINVAL;
            memcpy(name, key, n);
            name[n] = '\0';
            key = name;
            value = eq + 1;
        } else {
            if (i + 1 >= argc)
                return -EINVAL;
            value = argv[++i];
        }

        unsigned bit;
        uint64_t number;
        if (!strcmp(key, "--backend")) {
            bit = B_BACKEND;
            if (!server)
                return -EINVAL;
            if (!strcmp(value, "fixed"))
                c->backend = NF_BACKEND_FIXED;
            else if (!strcmp(value, "opaque"))
                c->backend = NF_BACKEND_OPAQUE;
            else if (!strcmp(value, "sendfile") && c->role == NF_ROLE_SERVE)
                c->backend = NF_BACKEND_SENDFILE; /* READ only: no WRITE analog */
            else
                return -EINVAL;
        } else if (!strcmp(key, "--direction")) {
            bit = B_DIRECTION;
            if (c->role != NF_ROLE_PEER)
                return -EINVAL;
            if (!strcmp(value, "read"))
                c->direction = NF_DIRECTION_READ;
            else if (!strcmp(value, "write"))
                c->direction = NF_DIRECTION_WRITE;
            else
                return -EINVAL;
        } else if (!strcmp(key, "--device")) {
            bit = B_DEVICE;
            if ((!server && c->role != NF_ROLE_VERIFY) || !*value)
                return -EINVAL;
            c->device = value;
        } else if (!strcmp(key, "--host")) {
            bit = B_HOST;
            if (!server || !*value)
                return -EINVAL;
            c->host = value;
        } else if (!strcmp(key, "--listen")) {
            bit = B_LISTEN;
            if (!server || !*value)
                return -EINVAL;
            c->listen = value;
        } else if (!strcmp(key, "--accept-timeout")) {
            bit = B_ACCEPT_TIMEOUT;
            if (!server || parse_u64(value, &number) || !number ||
                number > NF_LINK_TIMEOUT_MAX)
                return -EINVAL;
            c->accept_timeout = (uint32_t)number;
        } else if (!strcmp(key, "--connect")) {
            bit = B_CONNECT;
            if (c->role != NF_ROLE_PEER || !*value)
                return -EINVAL;
            c->connect = value;
        } else if (!strcmp(key, "--connect-timeout")) {
            bit = B_CONNECT_TIMEOUT;
            if (c->role != NF_ROLE_PEER || parse_u64(value, &number) || !number ||
                number > NF_LINK_TIMEOUT_MAX)
                return -EINVAL;
            c->connect_timeout = (uint32_t)number;
        } else if (!strcmp(key, "--source")) {
            bit = B_SOURCE;
            struct nf_source source;
            if (c->role != NF_ROLE_PEER || nf_source_parse(value, &source))
                return -EINVAL;
            c->source = value;
        } else if (!strcmp(key, "--bind-dev")) {
            bit = B_BIND_DEV;
            if (c->role != NF_ROLE_PEER || !nf_ifname_valid(value))
                return -EINVAL;
            c->bind_dev = value;
        } else if (!strcmp(key, "--mode")) {
            bit = B_MODE;
            if (c->role == NF_ROLE_VERIFY)
                return -EINVAL;
            static const struct { const char *name; enum nf_mode mode; } modes[] = {
                { "functional", NF_MODE_FUNCTIONAL }, { "timed", NF_MODE_TIMED },
                { "verify", NF_MODE_VERIFY }, { "sink", NF_MODE_SINK },
                { "stream", NF_MODE_STREAM }, { "prefill", NF_MODE_PREFILL },
            };
            c->mode = NF_MODE_NONE;
            for (size_t k = 0; k < sizeof(modes) / sizeof(modes[0]); ++k)
                if (!strcmp(value, modes[k].name))
                    c->mode = modes[k].mode;
            if (c->mode == NF_MODE_NONE)
                return -EINVAL;
        } else if (!strcmp(key, "--ring")) {
            bit = B_RING;
            if (!server)
                return -EINVAL;
            if (!strcmp(value, "plain"))
                c->ring = NF_RING_PLAIN;
            else if (!strcmp(value, "matched"))
                c->ring = NF_RING_MATCHED;
            else
                return -EINVAL;
        } else if (!strcmp(key, "--port")) {
            bit = B_PORT;
            if (c->role == NF_ROLE_VERIFY || !*value)
                return -EINVAL;
            c->port = value;
        } else if (!strcmp(key, "--offset")) {
            bit = B_OFFSET;
            if (parse_u64(value, &number))
                return -EINVAL;
            c->offset = number;
        } else if (!strcmp(key, "--length")) {
            bit = B_LENGTH;
            if (parse_u64(value, &number))
                return -EINVAL;
            c->length = number;
        } else if (!strcmp(key, "--chunk")) {
            bit = B_CHUNK;
            if (parse_u64(value, &number) || number > UINT32_MAX)
                return -EINVAL;
            c->chunk = (uint32_t)number;
        } else if (!strcmp(key, "--depth")) {
            bit = B_DEPTH;
            if (!server || parse_u64(value, &number) ||
                number > UINT32_MAX)
                return -EINVAL;
            c->depth = (uint32_t)number;
        } else if (!strcmp(key, "--seed")) {
            bit = B_SEED;
            if (parse_u64(value, &number))
                return -EINVAL;
            c->seed = number;
        } else {
            return -EINVAL;
        }
        if (seen & bit)
            return -EEXIST;
        seen |= bit;
    }

    unsigned need = B_PORT | B_OFFSET | B_LENGTH | B_CHUNK | B_SEED;
    if (server)
        need |= B_BACKEND | B_DEVICE | B_DEPTH;
    else if (c->role == NF_ROLE_VERIFY)
        need = B_DEVICE | B_OFFSET | B_LENGTH | B_CHUNK | B_SEED;
    else
        need |= B_DIRECTION;
    if ((seen & need) != need || !c->length || c->length > (UINT64_C(1) << 40) ||
        c->offset > UINT64_MAX - c->length || !c->chunk || c->chunk > 1048576)
        return -EINVAL;
    if (server && (!c->depth || c->depth > NF_MAX_DEPTH))
        return -EINVAL;
    /* Server: exactly one of --host/--listen. Timeouts only with their mode. */
    if (server && !(seen & B_HOST) == !(seen & B_LISTEN))
        return -EINVAL;
    if ((seen & B_ACCEPT_TIMEOUT) && !(seen & B_LISTEN))
        return -EINVAL;
    if ((seen & B_CONNECT_TIMEOUT) && !(seen & B_CONNECT))
        return -EINVAL;
    if ((seen & B_SOURCE) && !(seen & B_CONNECT))
        return -EINVAL;
    if ((seen & B_BIND_DEV) && !(seen & B_CONNECT))
        return -EINVAL;
    if ((seen & B_LISTEN) && !c->accept_timeout)
        c->accept_timeout = NF_LINK_TIMEOUT_DEFAULT;
    if ((seen & B_CONNECT) && !c->connect_timeout)
        c->connect_timeout = NF_LINK_TIMEOUT_DEFAULT;
    /* --mode must suit the role and direction; --ring is for fixed servers. */
    if (server) {
        if (!(seen & B_MODE))
            c->mode = NF_MODE_FUNCTIONAL;
        if (c->mode != NF_MODE_FUNCTIONAL && c->mode != NF_MODE_TIMED)
            return -EINVAL;
        if ((seen & B_RING) && c->backend != NF_BACKEND_FIXED)
            return -EINVAL;
        if (c->backend == NF_BACKEND_FIXED && !(seen & B_RING))
            c->ring = NF_RING_PLAIN;
    } else if (c->role == NF_ROLE_PEER) {
        bool read = c->direction == NF_DIRECTION_READ;
        if (!(seen & B_MODE))
            c->mode = read ? NF_MODE_VERIFY : NF_MODE_STREAM;
        if (read ? c->mode != NF_MODE_VERIFY && c->mode != NF_MODE_SINK
                 : c->mode != NF_MODE_STREAM && c->mode != NF_MODE_PREFILL)
            return -EINVAL;
    }
    return 0;
}

void nf_link_from_config(const struct nf_config *c, struct nf_link *l)
{
    *l = (struct nf_link){ c->host, c->listen, c->connect, c->port,
                           c->accept_timeout, c->connect_timeout, c->source, c->bind_dev };
}

int nf_source_parse(const char *text, struct nf_source *out)
{
    if (!text || !out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    struct sockaddr_in *v4 = (struct sockaddr_in *)&out->addr;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&out->addr;
    if (inet_pton(AF_INET, text, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET; /* port 0: the kernel picks one */
        out->family = AF_INET;
        out->len = sizeof(*v4);
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET6, text, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        out->family = AF_INET6;
        out->len = sizeof(*v6);
        return 0;
    }
    memset(out, 0, sizeof(*out));
    return -EINVAL;
}

int nf_bind_connect(const struct nf_bind_connect_ops *ops, void *ctx, int fd,
                    const struct nf_source *source, const struct sockaddr *dst,
                    socklen_t dst_len)
{
    if (!ops || !ops->connect || (source && !ops->bind) || !dst)
        return -EINVAL;
    if (source) {
        int rc = ops->bind(ctx, fd, (const struct sockaddr *)&source->addr, source->len);
        if (rc)
            return rc < 0 ? rc : -EIO;
    }
    int rc = ops->connect(ctx, fd, dst, dst_len);
    return rc < 0 ? -rc : rc ? EIO : 0;
}

bool nf_ifname_valid(const char *name)
{
    if (!name || !*name || strlen(name) >= NF_IFNAMSIZ)
        return false;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
        if (*p == '/' || isspace(*p))
            return false;
    return true;
}

int nf_bind_connect_dev(nf_bind_device_fn bind_device, const struct nf_bind_connect_ops *ops,
                        void *ctx, int fd, const char *dev, const struct nf_source *source,
                        const struct sockaddr *dst, socklen_t dst_len)
{
    if (dev) {
        if (!bind_device || !nf_ifname_valid(dev))
            return -EINVAL;
        int rc = bind_device(ctx, fd, dev);
        if (rc)
            return rc < 0 ? rc : -EIO;
    }
    return nf_bind_connect(ops, ctx, fd, source, dst, dst_len);
}

/* Milliseconds until the deadline, rounded up so a wait never ends early. */
int nf_remaining_ms(uint64_t now, uint64_t deadline)
{
    if (now >= deadline)
        return 0;
    uint64_t left = deadline - now;
    uint64_t ms = left / 1000000 + (left % 1000000 != 0);
    return ms > INT_MAX ? INT_MAX : (int)ms;
}

/* Per-attempt error over all addresses: the first error other than
 * ECONNREFUSED wins; only all-refused stays retryable. */
int nf_connect_error_merge(int acc, int err)
{
    if (acc && acc != ECONNREFUSED)
        return acc;
    return err ? err : acc;
}

int nf_connect_loop(const struct nf_connect_ops *ops, void *ctx, uint32_t timeout_s)
{
    if (!ops || !ops->now || !ops->attempt || !ops->sleep || !timeout_s ||
        timeout_s > NF_LINK_TIMEOUT_MAX)
        return -EINVAL;
    uint64_t start = ops->now(ctx), span = (uint64_t)timeout_s * UINT64_C(1000000000);
    if (start > UINT64_MAX - span)
        return -ETIMEDOUT; /* clock failure */
    uint64_t deadline = start + span;
    for (;;) {
        if (ops->now(ctx) >= deadline)
            return -ETIMEDOUT;
        int fd = ops->attempt(ctx, deadline);
        if (fd >= 0)
            return fd;
        if (fd != -ECONNREFUSED)
            return fd;
        uint64_t now = ops->now(ctx);
        if (now >= deadline)
            return -ETIMEDOUT;
        uint64_t wait = deadline - now < NF_CONNECT_RETRY_NS ? deadline - now : NF_CONNECT_RETRY_NS;
        int sr = ops->sleep(ctx, wait);
        if (sr && sr != -EINTR)
            return sr;
    }
}

int nf_accept_loop(const struct nf_accept_ops *ops, void *ctx, uint32_t timeout_s)
{
    if (!ops || !ops->now || !ops->wait || !ops->accept || !timeout_s ||
        timeout_s > NF_LINK_TIMEOUT_MAX)
        return -EINVAL;
    uint64_t start = ops->now(ctx), span = (uint64_t)timeout_s * UINT64_C(1000000000);
    if (start > UINT64_MAX - span)
        return -ETIMEDOUT; /* clock failure */
    uint64_t deadline = start + span;
    for (;;) {
        uint64_t now = ops->now(ctx);
        if (now >= deadline)
            return -ETIMEDOUT;
        int r = ops->wait(ctx, nf_remaining_ms(now, deadline));
        if (r == -EINTR || r == 0)
            continue;
        if (r < 0)
            return r;
        int fd = ops->accept(ctx);
        if (fd >= 0)
            return fd;
        /* Readiness without a connection (aborted before accept): keep waiting. */
        if (fd != -EAGAIN && fd != -EWOULDBLOCK && fd != -EINTR && fd != -ECONNABORTED)
            return fd;
    }
}

int nf_connect_peer(const char *host, const char *port)
{
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM, .ai_family = AF_UNSPEC };
    struct addrinfo *list = NULL;
    int e = getaddrinfo(host, port, &hints, &list);
    if (e)
        return -EINVAL;
    int fd = -1;
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (fd >= 0 && connect(fd, a->ai_addr, a->ai_addrlen) == 0)
            break;
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd < 0 ? -errno : fd;
}

struct ring_map {
    int fd;
    struct io_uring_params params;
    void *sq, *cq;
    size_t sq_len, cq_len, sqe_len;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_array;
    unsigned *cq_head, *cq_tail, *cq_mask;
};

static int ring_close(struct ring_map *r)
{
    int rc = 0;
    if (r->sqes && r->sqes != MAP_FAILED && munmap(r->sqes, r->sqe_len) < 0)
        rc = -errno;
    if (r->cq && r->cq != r->sq && r->cq != MAP_FAILED && munmap(r->cq, r->cq_len) < 0 && !rc)
        rc = -errno;
    if (r->sq && r->sq != MAP_FAILED && munmap(r->sq, r->sq_len) < 0 && !rc)
        rc = -errno;
    if (r->fd >= 0 && close(r->fd) < 0 && !rc)
        rc = -errno;
    r->fd = -1;
    return rc;
}

static int ring_open(struct ring_map *r, unsigned entries, enum nf_ring ring)
{
    memset(r, 0, sizeof(*r));
    r->fd = -1;
    unsigned requested_entries;
    int config_rc = nf_ring_profile_config(entries / 2, ring, &r->params,
                                           &requested_entries);
    if (config_rc || requested_entries != entries)
        return config_rc ? config_rc : -EINVAL;
    r->fd = syscall(__NR_io_uring_setup, entries, &r->params);
    if (r->fd < 0)
        return -errno;
    config_rc = nf_ring_capacity_valid(entries / 2, r->params.sq_entries,
                                       r->params.cq_entries);
    if (config_rc)
        return config_rc;
    r->sq_len = r->params.sq_off.array + r->params.sq_entries * sizeof(unsigned);
    r->cq_len = r->params.cq_off.cqes + r->params.cq_entries * sizeof(struct io_uring_cqe);
    r->sqe_len = r->params.sq_entries * sizeof(struct io_uring_sqe);
    if (r->params.features & IORING_FEAT_SINGLE_MMAP) {
        if (r->cq_len > r->sq_len)
            r->sq_len = r->cq_len;
        r->cq_len = r->sq_len;
        r->sq = mmap(NULL, r->sq_len, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
        r->cq = r->sq;
    } else {
        r->sq = mmap(NULL, r->sq_len, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
        r->cq = mmap(NULL, r->cq_len, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_CQ_RING);
    }
    r->sqes = mmap(NULL, r->sqe_len, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQES);
    if (r->sq == MAP_FAILED || r->cq == MAP_FAILED || r->sqes == MAP_FAILED)
        return -errno;
#define SQ_PTR(field) ((unsigned *)((char *)r->sq + r->params.sq_off.field))
#define CQ_PTR(field) ((unsigned *)((char *)r->cq + r->params.cq_off.field))
    r->sq_head = SQ_PTR(head);
    r->sq_tail = SQ_PTR(tail);
    r->sq_mask = SQ_PTR(ring_mask);
    r->sq_array = SQ_PTR(array);
    r->cq_head = CQ_PTR(head);
    r->cq_tail = CQ_PTR(tail);
    r->cq_mask = CQ_PTR(ring_mask);
    r->cqes = (void *)((char *)r->cq + r->params.cq_off.cqes);
#undef SQ_PTR
#undef CQ_PTR
    if (ring == NF_RING_MATCHED) {
        unsigned workers[2] = { NF_IOWQ_BOUNDED, NF_IOWQ_UNBOUNDED };
        if (syscall(__NR_io_uring_register, r->fd, IORING_REGISTER_IOWQ_MAX_WORKERS,
                    workers, 2) < 0)
            return -errno;
    }
    return 0;
}

/* A negative return means submission is ambiguous; caller must retain all
 * owners and must not recycle the SQE's buffer or ring mappings. */
static int ring_submit_one(struct ring_map *r, const struct io_uring_sqe *sqe)
{
    unsigned head = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
    unsigned tail = __atomic_load_n(r->sq_tail, __ATOMIC_RELAXED);
    if (tail - head >= r->params.sq_entries)
        return -EAGAIN;
    unsigned index = tail & *r->sq_mask;
    r->sqes[index] = *sqe;
    r->sq_array[index] = index;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
    unsigned zero_progress = 0;
    for (;;) {
        int rc = syscall(__NR_io_uring_enter, r->fd, 1, 0, 0, NULL, 0);
        if (rc > 0)
            return rc == 1 ? 0 : -EPROTO;
        if (rc == 0) {
            if (++zero_progress == 8)
                return -EAGAIN;
            continue;
        }
        if (errno == EINTR) {
            unsigned now = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
            if (now != head)
                return 0;
            continue;
        }
        return -errno;
    }
}

static int ring_next(struct ring_map *r, struct io_uring_cqe *out)
{
    for (;;) {
        unsigned head = __atomic_load_n(r->cq_head, __ATOMIC_RELAXED);
        unsigned tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
        if (head != tail) {
            *out = r->cqes[head & *r->cq_mask];
            __atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
            return 0;
        }
        int rc = syscall(__NR_io_uring_enter, r->fd, 0, 1,
                         IORING_ENTER_GETEVENTS, NULL, 0);
        if (rc < 0 && errno != EINTR)
            return -errno;
    }
}

ssize_t nf_socket_reader(void *context, void *buffer, size_t length)
{
    ssize_t n = recv(*(int *)context, buffer, length, 0);
    return n < 0 ? -errno : n;
}

ssize_t nf_socket_writer(void *context, const void *buffer, size_t length)
{
    ssize_t n = send(*(int *)context, buffer, length, MSG_NOSIGNAL);
    return n < 0 ? -errno : n;
}

static int peer_handshake(int fd, uint64_t off, uint64_t len, uint64_t seed)
{
    return nf_server_handshake(nf_socket_reader, nf_socket_writer, &fd, off, len, seed);
}

static int serve_handshake(int fd, uint64_t off, uint64_t len, uint64_t seed)
{
    return nf_client_handshake(nf_socket_reader, nf_socket_writer, &fd, off, len, seed);
}

/* On an unrecoverable wait/submission failure, do not free, unregister, or
 * unmap any possibly live source. The application is single-shot; _exit avoids
 * returning these owners to an allocator. Kernel teardown behavior remains a
 * platform limitation, not evidence of notification retirement. */
static _Noreturn void undrained_exit(struct ring_map *r, int sock, int fd,
                                     void **buffers, unsigned depth,
                                     struct nf_engine *engine, int error)
{
    char msg[192];
    int n = snprintf(msg, sizeof(msg),
        "blockbench: undrained io_uring ownership; first_error=%d drain_error=%d terminal_error=%d; no result emitted\n",
        engine->first_error, engine->drain_error, error);
    if (n > 0 && write(STDERR_FILENO, msg, (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg)) < 0) {
        /* best effort; exit status 125 is authoritative */
    }
    (void)r;
    (void)sock;
    (void)fd;
    (void)buffers;
    (void)depth;
    _exit(125);
}

int nf_serve(const char *device, const struct nf_link *link,
             uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
             uint64_t seed, const struct nf_opts *opts)
{
    /* Timed mode: set up everything before the handshake, then time S0..S2. */
    bool timed = opts && opts->mode == NF_MODE_TIMED;
    enum nf_ring profile = opts && opts->ring == NF_RING_MATCHED ? NF_RING_MATCHED : NF_RING_PLAIN;
    uint64_t setup_start = timed ? bb_now_ns() : 0;
    int fd = open(device, O_RDONLY | O_DIRECT | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    struct stat st;
    uint64_t capacity = 0;
    int sector = 0;
    if (fstat(fd, &st) < 0) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISBLK(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (ioctl(fd, BLKGETSIZE64, &capacity) < 0 || ioctl(fd, BLKSSZGET, &sector) < 0) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || sector <= 0) {
        close(fd);
        return -EINVAL;
    }
    uint32_t align = (uint32_t)(sector > (int)sizeof(void *) ? sector : (int)sizeof(void *));
    int rc = nf_validate(off, len, capacity, align, depth, chunk);
    if (rc || chunk % (uint32_t)page) {
        close(fd);
        return rc ? rc : -EINVAL;
    }
    int sock = -1;
    if (!timed) {
        sock = nf_server_link(link);
        if (sock < 0) {
            close(fd);
            return sock;
        }
        rc = serve_handshake(sock, off, len, seed);
        if (rc) {
            close(sock);
            close(fd);
            return rc;
        }
    }

    struct ring_map ring;
    rc = ring_open(&ring, depth * 2, profile);
    if (rc) {
        ring_close(&ring);
        if (sock >= 0)
            close(sock);
        close(fd);
        return rc;
    }
    void **buffers = calloc(depth, sizeof(*buffers));
    struct iovec *iov = calloc(depth, sizeof(*iov));
    if (!buffers || !iov) {
        rc = -ENOMEM;
        goto setup_fail;
    }
    for (unsigned i = 0; i < depth; ++i) {
        if (posix_memalign(&buffers[i], (size_t)page, chunk)) {
            rc = -ENOMEM;
            goto setup_fail;
        }
        iov[i] = (struct iovec){ .iov_base = buffers[i], .iov_len = chunk };
    }
    long reg_rc = syscall(__NR_io_uring_register, ring.fd, IORING_REGISTER_BUFFERS,
                          iov, depth);
    if (reg_rc != 0) {
        rc = reg_rc < 0 ? -errno : -EIO;
        goto setup_fail;
    }

    if (timed) {
        sock = nf_server_link(link);
        if (sock < 0) {
            rc = sock;
            goto registered_fail;
        }
        rc = nf_client_handshake_as(nf_socket_reader, nf_socket_writer, &sock,
                                    NF_STATUS_TIMED_REQUEST, off, len, seed);
        if (rc)
            goto registered_fail;
    }

    struct nf_engine engine;
    rc = nf_engine_init(&engine, off, len, chunk, depth);
    if (rc)
        goto registered_fail;
    static struct bb_snap s0, s1, s2;
    long threads = -1;
    int snap_rc = 0;
    if (timed && (rc = bb_snap_take(&s0, st.st_rdev, true)))
        goto registered_fail;
    for (;;) {
        struct nf_action a;
        while ((rc = nf_engine_next_read(&engine, &a)) > 0) {
            struct io_uring_sqe sqe = {
                .opcode = IORING_OP_READ_FIXED,
                .fd = fd,
                .off = a.offset,
                .addr = (uint64_t)buffers[a.slot],
                .len = (uint32_t)a.length,
                .buf_index = (uint16_t)a.slot,
                .user_data = a.tag,
            };
            int sr = ring_submit_one(&ring, &sqe);
            if (sr) {
                nf_engine_drain_fail(&engine, sr);
                undrained_exit(&ring, sock, fd, buffers, depth, &engine, sr);
            }
        }
        if (rc < 0)
            nf_engine_fail(&engine, rc);
        if (!engine.stopped) {
            while ((rc = nf_engine_next_send(&engine, &a)) > 0) {
                struct nf_slot *s = &engine.slots[a.slot];
                struct io_uring_sqe sqe = {
                    .opcode = IORING_OP_SEND_ZC,
                    .fd = sock,
                    .addr = (uint64_t)((uint8_t *)buffers[a.slot] + s->send_offset),
                    .len = (uint32_t)a.length,
                    .msg_flags = MSG_NOSIGNAL,
                    .ioprio = IORING_RECVSEND_FIXED_BUF,
                    .buf_index = (uint16_t)a.slot,
                    .user_data = a.tag,
                };
                int sr = ring_submit_one(&ring, &sqe);
                if (sr) {
                    nf_engine_drain_fail(&engine, sr);
                    undrained_exit(&ring, sock, fd, buffers, depth, &engine, sr);
                }
            }
            if (rc < 0)
                nf_engine_fail(&engine, rc);
        }
        if (nf_engine_drained(&engine)) {
            if (timed) {
                snap_rc = bb_snap_take(&s1, st.st_rdev, false);
                threads = bb_threads();
            }
            break;
        }
        struct io_uring_cqe cqe;
        rc = ring_next(&ring, &cqe);
        if (rc) {
            nf_engine_drain_fail(&engine, rc);
            undrained_exit(&ring, sock, fd, buffers, depth, &engine, rc);
        }
        (void)nf_engine_cqe(&engine, cqe.user_data, cqe.res,
                            !!(cqe.flags & IORING_CQE_F_MORE),
                            !!(cqe.flags & IORING_CQE_F_NOTIF));
        if (engine.ownership_unknown)
            undrained_exit(&ring, sock, fd, buffers, depth, &engine, -ESTALE);
    }
    if (!nf_engine_can_release(&engine))
        undrained_exit(&ring, sock, fd, buffers, depth, &engine, -EUCLEAN);
    if (engine.first_error)
        rc = engine.first_error;
    if (!rc && !nf_engine_complete(&engine))
        rc = -EIO;
    if (!rc && snap_rc)
        rc = snap_rc;
    if (rc)
        goto registered_fail;

    if (shutdown(sock, SHUT_WR) < 0) {
        rc = -errno;
        goto registered_fail;
    }
    if (timed)
        rc = nf_client_result_as(nf_socket_reader, &sock, NF_STATUS_COUNT_ONLY, off, len, seed);
    else
        rc = nf_client_result(nf_socket_reader, &sock, off, len, seed);
    if (!rc && timed)
        rc = bb_snap_take(&s2, st.st_rdev, false);
    if (rc)
        goto registered_fail;
    unsigned ring_flags = ring.params.flags;

    long unreg_rc = syscall(__NR_io_uring_register, ring.fd, IORING_UNREGISTER_BUFFERS,
                            NULL, 0);
    if (unreg_rc != 0) {
        rc = unreg_rc < 0 ? -errno : -EIO;
        goto registered_fail;
    }
    rc = ring_close(&ring);
    for (unsigned i = 0; i < depth; ++i)
        free(buffers[i]);
    free(buffers);
    free(iov);
    int close_error = 0;
    if (close(sock) < 0)
        close_error = -errno;
    if (close(fd) < 0 && !close_error)
        close_error = -errno;
    if (rc || close_error)
        return rc ? rc : close_error;
    uint64_t teardown_end = timed ? bb_now_ns() : 0;
    static char line[65536];
    int n = snprintf(line, sizeof(line), "{\"mode\":\"fixed-read-send_zc\",\"status\":\"FUNCTIONAL_ONLY_VERIFIED\",\"bytes\":%llu,\"logical_chunks\":%llu,\"send_data_completions\":%llu,\"errors\":0,\"drained\":true,\"outstanding_reads\":0,\"outstanding_data\":0,\"outstanding_notifications\":0}\n",
               (unsigned long long)engine.useful_bytes,
               (unsigned long long)(len / chunk + (len % chunk != 0)),
               (unsigned long long)engine.send_data_completions);
    if (n < 0 || (size_t)n >= sizeof(line))
        return -EIO;
    if (timed) {
        char kernel[128] = "";
        (void)bb_kernel(kernel, sizeof(kernel));
        struct bb_timed t = {
            .mode_status = "TIMED_COUNT_ONLY", .backend = "fixed", .direction = "read",
            .ring = profile == NF_RING_MATCHED ? "matched" : "plain", .kernel = kernel,
            .ring_flags = ring_flags, .iowq = profile == NF_RING_MATCHED,
            .iowq_bounded = NF_IOWQ_BOUNDED, .iowq_unbounded = NF_IOWQ_UNBOUNDED,
            .offset = off, .length = len, .chunk = chunk, .depth = depth, .seed = seed,
            .setup_start_ns = setup_start, .teardown_end_ns = teardown_end,
            .s0 = &s0, .s1 = &s1, .s2 = &s2, .threads_at_s1 = threads,
            .max_reads = engine.max_outstanding_reads, .max_writes = -1,
            .max_notifs = engine.max_outstanding_notifs,
        };
        n = bb_timed_line(line, sizeof(line), "TIMED_COUNT_ONLY", &t);
        if (n < 0)
            return n;
    }
    if (fputs(line, stdout) == EOF || fflush(stdout) == EOF)
        return -EIO;
    return 0;

registered_fail:
    /* All engine-owned requests were drained before reaching this path. */
    (void)syscall(__NR_io_uring_register, ring.fd, IORING_UNREGISTER_BUFFERS, NULL, 0);
setup_fail:
    (void)ring_close(&ring);
    if (buffers)
        for (unsigned i = 0; i < depth; ++i)
            free(buffers[i]);
    free(buffers);
    free(iov);
    if (sock >= 0)
        close(sock);
    close(fd);
    return rc;
}

static int listen_one(const char *port)
{
    struct addrinfo hints = {
        .ai_socktype = SOCK_STREAM, .ai_family = AF_UNSPEC, .ai_flags = AI_PASSIVE,
    };
    struct addrinfo *list = NULL;
    if (getaddrinfo(NULL, port, &hints, &list))
        return -EINVAL;
    int listener = -1;
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        listener = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (listener < 0)
            continue;
        int one = 1;
        (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(listener, a->ai_addr, a->ai_addrlen) == 0 && listen(listener, 1) == 0)
            break;
        close(listener);
        listener = -1;
    }
    freeaddrinfo(list);
    if (listener < 0)
        return -errno;
    int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
    int err = errno;
    close(listener);
    return fd < 0 ? -err : fd;
}

static uint64_t monotonic_ns(void *ctx)
{
    (void)ctx;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return UINT64_MAX; /* fails closed: the deadline has passed */
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int sleep_ns(void *ctx, uint64_t ns)
{
    (void)ctx;
    struct timespec ts = { (time_t)(ns / 1000000000), (long)(ns % 1000000000) };
    return nanosleep(&ts, NULL) < 0 ? -errno : 0;
}

static int set_blocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0)
        return -errno;
    return 0;
}

struct connect_ctx { struct addrinfo *list; const struct nf_source *source; const char *dev; };

static int sys_bind_device(void *ctx, int fd, const char *name)
{
    (void)ctx;
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, (socklen_t)strlen(name) + 1) < 0 ? -errno : 0;
}

static int sys_bind(void *ctx, int fd, const struct sockaddr *sa, socklen_t len)
{
    (void)ctx;
    return bind(fd, sa, len) < 0 ? -errno : 0;
}

static int sys_connect(void *ctx, int fd, const struct sockaddr *sa, socklen_t len)
{
    (void)ctx;
    return connect(fd, sa, len) < 0 ? -errno : 0;
}

/* One pass over the resolved addresses; each connect is bounded by the deadline. */
static int connect_attempt(void *context, uint64_t deadline)
{
    struct connect_ctx *c = context;
    int acc = 0;
    for (struct addrinfo *a = c->list; a; a = a->ai_next) {
        int fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK,
                        a->ai_protocol);
        if (fd < 0) {
            acc = nf_connect_error_merge(acc, errno);
            continue;
        }
        static const struct nf_bind_connect_ops sock_ops = { sys_bind, sys_connect };
        int err = nf_bind_connect_dev(sys_bind_device, &sock_ops, NULL, fd, c->dev, c->source,
                                      a->ai_addr, a->ai_addrlen);
        if (err < 0) {
            close(fd); /* the --bind-dev or --source bind failed: fatal, not retried */
            return err;
        }
        if (err) {
            if (err == EINPROGRESS) {
                err = 0;
                for (;;) {
                    int ms = nf_remaining_ms(monotonic_ns(NULL), deadline);
                    if (!ms) {
                        close(fd);
                        return -ETIMEDOUT;
                    }
                    struct pollfd p = { .fd = fd, .events = POLLOUT };
                    int pr = poll(&p, 1, ms);
                    if (pr < 0 && errno == EINTR)
                        continue;
                    if (pr < 0)
                        err = errno;
                    else if (pr == 0)
                        continue;
                    else {
                        socklen_t n = sizeof(err);
                        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &n) < 0)
                            err = errno;
                    }
                    break;
                }
            }
        }
        if (!err) {
            int rc = set_blocking(fd);
            if (!rc)
                return fd;
            err = -rc;
        }
        close(fd);
        acc = nf_connect_error_merge(acc, err);
    }
    return acc ? -acc : -ECONNREFUSED;
}

static int connect_retry(const char *host, const char *port, uint32_t timeout_s,
                         const char *source_text, const char *dev)
{
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM, .ai_family = AF_UNSPEC };
    struct nf_source source;
    struct connect_ctx c = { NULL, NULL, dev };
    if (dev && !nf_ifname_valid(dev))
        return -EINVAL;
    if (source_text) {
        if (nf_source_parse(source_text, &source))
            return -EINVAL;
        hints.ai_family = source.family; /* resolve only in the source's family */
        c.source = &source;
    }
    if (getaddrinfo(host, port, &hints, &c.list))
        return -EINVAL;
    static const struct nf_connect_ops ops = { monotonic_ns, connect_attempt, sleep_ns };
    int fd = nf_connect_loop(&ops, &c, timeout_s);
    freeaddrinfo(c.list);
    return fd;
}

struct accept_ctx { int listener; };

static int accept_wait(void *context, int ms)
{
    struct accept_ctx *c = context;
    struct pollfd p = { .fd = c->listener, .events = POLLIN };
    int pr = poll(&p, 1, ms);
    return pr < 0 ? -errno : pr;
}

static int accept_conn(void *context)
{
    struct accept_ctx *c = context;
    int fd = accept4(c->listener, NULL, NULL, SOCK_CLOEXEC); /* blocking socket */
    return fd < 0 ? -errno : fd;
}

/* Bind address:port, backlog 1, accept exactly one connection before the
 * deadline, then close the listener at once. */
static int accept_one(const char *address, const char *port, uint32_t timeout_s)
{
    struct addrinfo hints = {
        .ai_socktype = SOCK_STREAM, .ai_family = AF_UNSPEC, .ai_flags = AI_PASSIVE,
    };
    struct addrinfo *list = NULL;
    if (getaddrinfo(address, port, &hints, &list))
        return -EINVAL;
    int listener = -1, err = EADDRNOTAVAIL;
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        listener = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK,
                          a->ai_protocol);
        if (listener < 0) {
            err = errno;
            continue;
        }
        int one = 1;
        (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(listener, a->ai_addr, a->ai_addrlen) == 0 && listen(listener, 1) == 0)
            break;
        err = errno;
        close(listener);
        listener = -1;
    }
    freeaddrinfo(list);
    if (listener < 0)
        return -err;
    struct accept_ctx c = { listener };
    static const struct nf_accept_ops ops = { monotonic_ns, accept_wait, accept_conn };
    int fd = nf_accept_loop(&ops, &c, timeout_s);
    close(listener);
    return fd;
}

int nf_server_link(const struct nf_link *l)
{
    if (!l || !l->port || !l->host == !l->listen)
        return -EINVAL;
    if (l->listen)
        return accept_one(l->listen, l->port, l->accept_timeout);
    return nf_connect_peer(l->host, l->port);
}

int nf_peer_link(const struct nf_link *l)
{
    if (!l || !l->port)
        return -EINVAL;
    if (l->connect)
        return connect_retry(l->connect, l->port, l->connect_timeout, l->source, l->bind_dev);
    return listen_one(l->port);
}

static int peer_line(const char *kind, uint64_t bytes, const struct bb_snap *p0,
                     const struct bb_snap *p1)
{
    static char line[16384];
    int n = bb_peer_json(line, sizeof(line), kind, bytes, p0, p1, bb_pinned_cpu());
    if (n < 0)
        return n;
    return fputs(line, stdout) == EOF || fflush(stdout) == EOF ? -EIO : 0;
}

/* Count-only READ peer for timed runs: accepts only a timed request (BBRQ
 * status 1) and answers count-only (BBRS status 2); content is not checked. */
static int peer_sink(int fd, uint64_t off, uint64_t len, uint64_t seed)
{
    static struct bb_snap p0, p1;
    int rc = nf_server_handshake_as(nf_socket_reader, nf_socket_writer, &fd,
                                    NF_STATUS_TIMED_REQUEST, off, len, seed);
    if (!rc)
        rc = bb_snap_take(&p0, 0, true);
    uint8_t *buffer = NULL;
    if (!rc) {
        buffer = malloc(NF_SINK_BUFFER);
        if (!buffer)
            rc = -ENOMEM;
    }
    if (!rc)
        rc = nf_peer_sink(nf_socket_reader, &fd, buffer, NF_SINK_BUFFER, len);
    if (!rc)
        rc = bb_snap_take(&p1, 0, false);
    int send_rc = nf_server_result(nf_socket_writer, &fd, rc ? 1 : NF_STATUS_COUNT_ONLY,
                                   off, len, seed);
    if (!rc)
        rc = send_rc;
    free(buffer);
    close(fd);
    return rc ? rc : peer_line("sink", len, &p0, &p1);
}

int nf_peer(const struct nf_link *link, uint64_t off, uint64_t len,
            uint32_t chunk, uint64_t seed, const struct nf_opts *opts)
{
    if (!link || !link->port || !len || len > (UINT64_C(1) << 40) || off > UINT64_MAX - len ||
        !chunk || chunk > 1048576)
        return -EINVAL;
    int fd = nf_peer_link(link);
    if (fd < 0)
        return fd;
    if (opts && opts->mode == NF_MODE_SINK)
        return peer_sink(fd, off, len, seed);
    int rc = peer_handshake(fd, off, len, seed);
    uint8_t *scratch = NULL;
    if (!rc) {
        scratch = malloc(chunk);
        if (!scratch)
            rc = -ENOMEM;
    }
    if (!rc)
        rc = nf_peer_stream(nf_socket_reader, &fd, scratch, chunk, off, len, seed);
    int verify_rc = rc;
    int send_rc = nf_server_result(nf_socket_writer, &fd, verify_rc ? 1 : 0,
                                   off, len, seed);
    if (!rc)
        rc = send_rc;
    free(scratch);
    close(fd);
    return rc;
}

/* Conventional baseline WRITE: the kc-1 peer sends the pattern, RECV fills
 * each registered chunk completely, then WRITE_FIXED writes it. Completed
 * writes only: no fsync and no durability claim. */
static int open_block(const char *device, int flags, uint64_t off, uint64_t len,
                      uint32_t chunk, uint32_t depth, long *page)
{
    int fd = open(device, flags | O_DIRECT | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    struct stat st;
    uint64_t capacity = 0;
    int sector = 0, rc = 0;
    if (fstat(fd, &st) < 0)
        rc = -errno;
    else if (!S_ISBLK(st.st_mode))
        rc = -EINVAL;
    else if (ioctl(fd, BLKGETSIZE64, &capacity) < 0 || ioctl(fd, BLKSSZGET, &sector) < 0)
        rc = -errno;
    if (!rc) {
        *page = sysconf(_SC_PAGESIZE);
        rc = nw_geometry(capacity, sector, *page, off, len, chunk, depth);
    }
    if (rc) {
        close(fd);
        return rc;
    }
    return fd;
}

struct write_ring {
    struct ring_map *ring;
    int fd, sock;
    void **buffers;
};

static int write_submit(void *context, const struct nw_action *a)
{
    struct write_ring *w = context;
    struct io_uring_sqe sqe;
    if (a->kind == NW_ACTION_RECV)
        sqe = (struct io_uring_sqe){
            .opcode = IORING_OP_RECV,
            .fd = w->sock,
            .addr = (uint64_t)((uint8_t *)w->buffers[a->slot] + a->offset),
            .len = (uint32_t)a->length,
            .user_data = a->tag,
        };
    else if (a->kind == NW_ACTION_WRITE)
        sqe = (struct io_uring_sqe){
            .opcode = IORING_OP_WRITE_FIXED,
            .fd = w->fd,
            .off = a->offset,
            .addr = (uint64_t)w->buffers[a->slot],
            .len = (uint32_t)a->length,
            .buf_index = (uint16_t)a->slot,
            .user_data = a->tag,
        };
    else
        return -EINVAL;
    return ring_submit_one(w->ring, &sqe);
}

static int write_wait(void *context, uint64_t *tag, int *result, bool *more,
                      bool *notification)
{
    struct write_ring *w = context;
    struct io_uring_cqe cqe;
    int rc = ring_next(w->ring, &cqe);
    if (rc)
        return rc;
    *tag = cqe.user_data;
    *result = cqe.res;
    *more = !!(cqe.flags & IORING_CQE_F_MORE);
    *notification = !!(cqe.flags & IORING_CQE_F_NOTIF);
    return 0;
}

/* Same policy as undrained_exit: keep every possibly live buffer and mapping. */
static _Noreturn void write_undrained_exit(const struct nw_engine *e)
{
    char msg[224];
    int terminal = e->drain_error ? e->drain_error :
                   e->ownership_unknown ? -ESTALE : -EUCLEAN;
    int n = snprintf(msg, sizeof(msg),
        "blockbench: undrained io_uring ownership; first_error=%d drain_error=%d terminal_error=%d recv_pending=%d outstanding_writes=%u; no result emitted\n",
        e->first_error, e->drain_error, terminal, e->recv_pending ? 1 : 0,
        e->outstanding_writes);
    if (n > 0 && write(STDERR_FILENO, msg, (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg)) < 0) {
        /* best effort; exit status 125 is authoritative */
    }
    _exit(125);
}

/* Timed WRITE: S1 is taken when nw_run has drained, before EOF and BBWS. */
struct write_mark { dev_t dev; struct bb_snap s0, s1; long threads; int rc; };

static void write_drained(void *context)
{
    struct write_mark *m = context;
    m->rc = bb_snap_take(&m->s1, m->dev, false);
    m->threads = bb_threads();
}

int nf_serve_write(const char *device, const struct nf_link *link,
                   uint64_t off, uint64_t len, uint32_t chunk, uint32_t depth,
                   uint64_t seed, const struct nf_opts *opts)
{
    /* Timed mode: set up everything before the handshake, then time S0..S1. */
    bool timed = opts && opts->mode == NF_MODE_TIMED;
    enum nf_ring profile = opts && opts->ring == NF_RING_MATCHED ? NF_RING_MATCHED : NF_RING_PLAIN;
    uint64_t setup_start = timed ? bb_now_ns() : 0;
    long page = 0;
    int fd = open_block(device, O_WRONLY, off, len, chunk, depth, &page);
    if (fd < 0)
        return fd;
    struct stat st = { 0 };
    if (timed && fstat(fd, &st) < 0) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    int sock = -1, rc = 0;
    if (!timed) {
        sock = nf_server_link(link);
        if (sock < 0) {
            close(fd);
            return sock;
        }
        rc = nw_client_handshake(nf_socket_reader, nf_socket_writer, &sock,
                                 off, len, seed);
        if (rc) {
            close(sock);
            close(fd);
            return rc;
        }
    }

    struct ring_map ring;
    rc = ring_open(&ring, depth * 2, profile);
    if (rc) {
        ring_close(&ring);
        if (sock >= 0)
            close(sock);
        close(fd);
        return rc;
    }
    void **buffers = calloc(depth, sizeof(*buffers));
    struct iovec *iov = calloc(depth, sizeof(*iov));
    if (!buffers || !iov) {
        rc = -ENOMEM;
        goto setup_fail;
    }
    for (unsigned i = 0; i < depth; ++i) {
        if (posix_memalign(&buffers[i], (size_t)page, chunk)) {
            rc = -ENOMEM;
            goto setup_fail;
        }
        iov[i] = (struct iovec){ .iov_base = buffers[i], .iov_len = chunk };
    }
    long reg_rc = syscall(__NR_io_uring_register, ring.fd, IORING_REGISTER_BUFFERS,
                          iov, depth);
    if (reg_rc != 0) {
        rc = reg_rc < 0 ? -errno : -EIO;
        goto setup_fail;
    }

    if (timed) {
        sock = nf_server_link(link);
        if (sock < 0) {
            rc = sock;
            goto registered_fail;
        }
        rc = nw_client_handshake(nf_socket_reader, nf_socket_writer, &sock,
                                 off, len, seed);
        if (rc)
            goto registered_fail;
    }

    struct nw_engine engine;
    rc = nw_engine_init(&engine, off, len, chunk, depth);
    if (rc)
        goto registered_fail;
    struct write_ring w = { &ring, fd, sock, buffers };
    static const struct nw_ops ops = { write_submit, write_wait };
    static struct write_mark mark;
    mark = (struct write_mark){ .dev = st.st_rdev, .threads = -1 };
    if (timed && (rc = bb_snap_take(&mark.s0, st.st_rdev, true)))
        goto registered_fail;
    rc = nw_timed_session(&engine, &ops, &w, nf_socket_reader, nf_socket_writer,
                          &sock, off, len, seed, timed ? write_drained : NULL, &mark);
    if (rc == NW_UNDRAINED)
        write_undrained_exit(&engine);
    if (!rc && mark.rc)
        rc = mark.rc;
    if (rc)
        goto registered_fail;
    unsigned ring_flags = ring.params.flags;

    long unreg_rc = syscall(__NR_io_uring_register, ring.fd, IORING_UNREGISTER_BUFFERS,
                            NULL, 0);
    if (unreg_rc != 0) {
        rc = unreg_rc < 0 ? -errno : -EIO;
        goto registered_fail;
    }
    rc = ring_close(&ring);
    for (unsigned i = 0; i < depth; ++i)
        free(buffers[i]);
    free(buffers);
    free(iov);
    int close_error = 0;
    if (close(sock) < 0)
        close_error = -errno;
    if (close(fd) < 0 && !close_error)
        close_error = -errno;
    if (rc || close_error)
        return rc ? rc : close_error;
    uint64_t teardown_end = timed ? bb_now_ns() : 0;
    static char json[65536];
    int n = nw_write_json(json, timed ? sizeof(json) : 512, &engine);
    if (n < 0)
        return n;
    if (timed) {
        char kernel[128] = "";
        (void)bb_kernel(kernel, sizeof(kernel));
        struct bb_timed t = {
            .mode_status = "WRITE_COMPLETED_UNVERIFIED", .backend = "fixed", .direction = "write",
            .ring = profile == NF_RING_MATCHED ? "matched" : "plain", .kernel = kernel,
            .ring_flags = ring_flags, .iowq = profile == NF_RING_MATCHED,
            .iowq_bounded = NF_IOWQ_BOUNDED, .iowq_unbounded = NF_IOWQ_UNBOUNDED,
            .offset = off, .length = len, .chunk = chunk, .depth = depth, .seed = seed,
            .setup_start_ns = setup_start, .teardown_end_ns = teardown_end,
            .s0 = &mark.s0, .s1 = &mark.s1, .s2 = NULL, .threads_at_s1 = mark.threads,
            .max_reads = -1, .max_writes = engine.max_outstanding_writes, .max_notifs = -1,
        };
        n = bb_timed_line(json, sizeof(json), NULL, &t);
        if (n < 0)
            return n;
    }
    if (fputs(json, stdout) == EOF || fflush(stdout) == EOF)
        return -EIO;
    return 0;

registered_fail:
    /* All engine-owned requests were drained before reaching this path. */
    (void)syscall(__NR_io_uring_register, ring.fd, IORING_UNREGISTER_BUFFERS, NULL, 0);
setup_fail:
    (void)ring_close(&ring);
    if (buffers)
        for (unsigned i = 0; i < depth; ++i)
            free(buffers[i]);
    free(buffers);
    free(iov);
    if (sock >= 0)
        close(sock);
    close(fd);
    return rc;
}

/* Prefill WRITE peer: the whole pattern is generated before connecting, so
 * generation stays outside the data phase. */
static int peer_prefill(const struct nf_link *link, uint64_t off, uint64_t len, uint64_t seed)
{
    static struct bb_snap p0, p1;
    if (len > SIZE_MAX)
        return -ENOMEM;
    uint8_t *extent = malloc((size_t)len);
    if (!extent)
        return -ENOMEM;
    nf_pattern_fill(seed, off, extent, (size_t)len);
    int fd = nf_peer_link(link);
    if (fd < 0) {
        free(extent);
        return fd;
    }
    int rc = nw_server_handshake(nf_socket_reader, nf_socket_writer, &fd, off, len, seed);
    if (!rc)
        rc = bb_snap_take(&p0, 0, true);
    if (!rc)
        rc = nw_peer_send(nf_socket_writer, &fd, extent, len, NW_PREFILL_PIECE);
    if (!rc)
        rc = bb_snap_take(&p1, 0, false);
    if (!rc && shutdown(fd, SHUT_WR) < 0)
        rc = -errno;
    if (!rc)
        rc = nw_client_result(nf_socket_reader, &fd, off, len, seed);
    free(extent);
    close(fd);
    return rc ? rc : peer_line("prefill", len, &p0, &p1);
}

int nf_peer_write(const struct nf_link *link, uint64_t off, uint64_t len,
                  uint32_t chunk, uint64_t seed, const struct nf_opts *opts)
{
    if (!link || !link->port || !len || len > (UINT64_C(1) << 40) || off > UINT64_MAX - len ||
        !chunk || chunk > 1048576)
        return -EINVAL;
    if (opts && opts->mode == NF_MODE_PREFILL)
        return peer_prefill(link, off, len, seed);
    int fd = nf_peer_link(link);
    if (fd < 0)
        return fd;
    int rc = nw_server_handshake(nf_socket_reader, nf_socket_writer, &fd,
                                 off, len, seed);
    uint8_t *scratch = NULL;
    if (!rc) {
        scratch = malloc(chunk);
        if (!scratch)
            rc = -ENOMEM;
    }
    if (!rc)
        rc = nw_peer_source(nf_socket_writer, &fd, scratch, chunk, off, len, seed);
    if (!rc && shutdown(fd, SHUT_WR) < 0)
        rc = -errno;
    if (!rc)
        rc = nw_client_result(nf_socket_reader, &fd, off, len, seed);
    free(scratch);
    close(fd);
    return rc;
}

static ssize_t device_pread(void *context, void *buffer, size_t length,
                            uint64_t offset)
{
    if (offset > (uint64_t)INT64_MAX)
        return -EINVAL;
    ssize_t n = pread(*(int *)context, buffer, length, (off_t)offset);
    return n < 0 ? -errno : n;
}

/* Readback verifier: never part of a timed run. */
int nf_verify_device(const char *device, uint64_t off, uint64_t len,
                     uint32_t chunk, uint64_t seed)
{
    long page = 0;
    int fd = open_block(device, O_RDONLY, off, len, chunk, 1, &page);
    if (fd < 0)
        return fd;
    void *buffer = NULL;
    if (posix_memalign(&buffer, (size_t)page, chunk)) {
        close(fd);
        return -ENOMEM;
    }
    struct nw_verify_result r;
    int rc = nw_verify_extent(device_pread, &fd, buffer, chunk, off, len, seed, &r);
    free(buffer);
    int close_error = close(fd) < 0 ? -errno : 0;
    if (rc && rc != -EBADMSG)
        return rc;
    if (!rc && close_error)
        return close_error;
    char json[384];
    int n = nw_verify_json(json, sizeof(json), off, seed, &r);
    if (n < 0)
        return n;
    if (fputs(json, stdout) == EOF || fflush(stdout) == EOF)
        return -EIO;
    return rc;
}
