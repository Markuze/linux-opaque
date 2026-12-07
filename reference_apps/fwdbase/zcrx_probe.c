/* SPDX-License-Identifier: MIT */
/*
 * zcrx_probe: can this host run io_uring zero-copy receive (IORING_OP_RECV_ZC)?
 *
 *   zcrx_probe IFNAME [RXQ]          needs CAP_NET_ADMIN: run it with sudo
 *
 * Evidence for the forwarding study (README.md). zcrx needs NIC support
 * (Documentation/networking/iou-zcrx.rst): header/data split, flow steering
 * and RSS to direct a flow to one rx queue, and a driver that can restart
 * that queue on user memory. The OPAQUE forwarder needs none of it. The
 * probe makes the call a zcrx receiver makes first, in the order of
 * tools/testing/selftests/drivers/net/hw/iou-zcrx.c setup_zcrx():
 *
 *   1. io_uring_setup with SINGLE_ISSUER | DEFER_TASKRUN | CQE32 (the flags
 *      libdp uses; CQE_MIXED is the other form the kernel accepts)
 *   2. a page-aligned user memory area and a refill ring in user memory
 *   3. IORING_REGISTER_ZCRX_IFQ for IFNAME and rx queue RXQ (default 0)
 *
 * and prints the driver (SIOCETHTOOL), each step, and the kernel's answer
 * with the exact errno. When registration fails it repeats the call for an
 * interface index that does not exist: ENODEV there shows the kernel has zcrx
 * and accepted the arguments, so the refusal came from the device (an
 * EOPNOTSUPP from a kernel built without zcrx would look the same otherwise).
 * Nothing is configured: no ethtool setting, steering rule or RSS change, and
 * no socket carries traffic. Where registration succeeds the queue is bound
 * to the zcrx memory provider and handed back when the ring closes at exit.
 *
 * exit status: 0 registered, 1 refused by the kernel, 2 the probe could not run
 *
 * gcc -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -o zcrx_probe zcrx_probe.c
 */
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <linux/ethtool.h>
#include <linux/io_uring.h>
#include <linux/sockios.h>

#ifndef IORING_ZCRX_AREA_SHIFT
#error "zcrx_probe: <linux/io_uring.h> has no zcrx uapi (struct io_uring_zcrx_ifq_reg, IORING_REGISTER_ZCRX_IFQ); install kernel headers from Linux 6.15 or newer (linux-libc-dev)"
#endif

#define ARRAY_SIZE(a)	(sizeof(a) / sizeof((a)[0]))
#define ALIGN_UP(v, a)	(((v) + (a) - 1) & ~((size_t)(a) - 1))

#define SQ_ENTRIES	8
#define AREA_PAGES	256	/* small; a real NIC wants at least its rx ring size */
#define RQ_ENTRIES	256	/* refill ring entries */
#define NO_IFINDEX	0x7fffffffu	/* the control call: no such interface */

/* The receive area and the refill ring (a header page, then the rqes). */
static struct {
	void *area, *rq;
	size_t area_len, rq_len;
} mem;

static const struct {
	unsigned int flags;
	const char *name;
} setups[] = {
	{ IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQE32,
	  "SINGLE_ISSUER|DEFER_TASKRUN|CQE32" },
#ifdef IORING_SETUP_CQE_MIXED
	{ IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQE_MIXED,
	  "SINGLE_ISSUER|DEFER_TASKRUN|CQE_MIXED" },
#endif
};

/* Why IORING_REGISTER_ZCRX_IFQ returns each errno (io_uring/zcrx.c, net/core/netdev_rx_queue.c). */
static const struct {
	int err;
	const char *meaning;
} errs[] = {
	{ EPERM, "registration needs CAP_NET_ADMIN (zcrx sees other tasks' flows); run as root" },
	{ ENOMEM, "out of memory, or the pinned area and ring exceed RLIMIT_MEMLOCK" },
	{ EFAULT, "a pointer in the registration structs is invalid" },
	{ EBUSY, "the rx queue is in use: bound to an AF_XDP socket or leased to a virtual device" },
	{ EEXIST, "the rx queue already has a memory provider (devmem or zcrx), or an XDP program is attached" },
	{ ENODEV, "no such interface in this network namespace" },
	{ EINVAL, "rejected: a kernel older than 6.15 has no such register opcode; otherwise (the ring flags "
		  "and zeroed reserved fields are right) the device has header/data split off or unsupported "
		  "('ethtool -g': TCP data split) or a non-zero hds-thresh, which zcrx requires" },
	{ ERANGE, "the rx queue index is out of range for this device" },
	{ EOPNOTSUPP, "the device cannot hand one rx queue to a user memory provider: no DMA-capable parent "
		      "device (lo, veth, bridge, tun) or a driver without queue management ops "
		      "(ndo_queue_mem_alloc/ndo_queue_start), which zcrx needs to restart a single queue "
		      "on user pages; also what a kernel built without zcrx returns (the control line says which)" },
};

static void usage(void)
{
	fprintf(stderr, "usage: zcrx_probe IFNAME [RXQ]   (needs CAP_NET_ADMIN)\n");
	exit(2);
}

static const char *errname(int err)
{
#if defined(_GNU_SOURCE) && defined(__GLIBC__) && __GLIBC_PREREQ(2, 32)
	const char *name = strerrorname_np(err);

	return name ? name : "?";
#else
	(void)err;
	return "?";
#endif
}

static void print_errno(int err)
{
	printf("errno=%d (%s): %s\n", err, errname(err), strerror(err));
}

/* The kernel's answer to the registration, with what that errno means for zcrx. */
static void explain(int err)
{
	const char *meaning = "not an errno the zcrx path documents; see io_uring/zcrx.c and net/core/netdev_rx_queue.c";

	for (size_t i = 0; i < ARRAY_SIZE(errs); i++)
		if (errs[i].err == err)
			meaning = errs[i].meaning;
	print_errno(err);
	printf("meaning: %s\n", meaning);
}

/* SIOCETHTOOL queries are read-only and need no privilege. */
static int ethtool_get(const char *ifname, void *cmd)
{
	struct ifreq ifr = {};
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), ret, e;

	if (fd < 0)
		return -1;
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	ifr.ifr_data = cmd;
	ret = ioctl(fd, SIOCETHTOOL, &ifr);
	e = errno;
	close(fd);
	errno = e;
	return ret;
}

/* The interface, its driver and queue counts; the driver name goes to driver. */
static void print_iface(const char *ifname, unsigned int ifindex, unsigned int rxq,
			char *driver, size_t len)
{
	struct ethtool_drvinfo di = { .cmd = ETHTOOL_GDRVINFO };
	struct ethtool_channels ch = { .cmd = ETHTOOL_GCHANNELS };
	const char *parent = "none (virtual device)";
	char path[64 + IFNAMSIZ], link[256];
	ssize_t n;

	snprintf(path, sizeof(path), "/sys/class/net/%s/device", ifname);
	n = readlink(path, link, sizeof(link) - 1);
	if (n > 0) {
		char *slash;

		link[n] = 0;
		slash = strrchr(link, '/');
		parent = slash ? slash + 1 : link;
	}
	printf("ifname=%s ifindex=%u rxq=%u parent_device=%s\n", ifname, ifindex, rxq, parent);
	if (ethtool_get(ifname, &di)) {
		printf("driver: ETHTOOL_GDRVINFO failed: %s\n", strerror(errno));
	} else {
		snprintf(driver, len, "%s", di.driver);
		printf("driver=%s version=%s firmware=%s bus_info=%s\n", di.driver,
		       di.version, di.fw_version, di.bus_info);
	}
	if (ethtool_get(ifname, &ch))
		printf("channels: ETHTOOL_GCHANNELS failed: %s\n", strerror(errno));
	else
		printf("channels: rx=%u tx=%u other=%u combined=%u (max combined=%u)\n",
		       ch.rx_count, ch.tx_count, ch.other_count, ch.combined_count,
		       ch.max_combined);
}

/* Ring with the setup flags zcrx requires; returns the fd, or -1 with the errno printed. */
static int setup_ring(const char **flagname)
{
	int fd = -1;

	for (size_t i = 0; i < ARRAY_SIZE(setups); i++) {
		struct io_uring_params p = { .flags = setups[i].flags };
		int err;

		fd = (int)syscall(__NR_io_uring_setup, SQ_ENTRIES, &p);
		err = errno;
		printf("io_uring_setup(entries=%d, flags=0x%x %s): ", SQ_ENTRIES,
		       setups[i].flags, setups[i].name);
		if (fd >= 0) {
			printf("ok, ring fd %d\n", fd);
			*flagname = setups[i].name;
			return fd;
		}
		printf("FAILED\n");
		print_errno(err);
		if (err != EINVAL)	/* EINVAL: try the next flag combination */
			break;
	}
	return -1;
}

static void *map_anon(size_t len)
{
	void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
		       MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);

	return p == MAP_FAILED ? NULL : p;
}

/* One IORING_REGISTER_ZCRX_IFQ call: 0 or the errno. The kernel fills reg and area. */
static int register_ifq(int ring_fd, unsigned int ifindex, unsigned int rxq,
			struct io_uring_zcrx_ifq_reg *reg, struct io_uring_zcrx_area_reg *area)
{
	struct io_uring_region_desc rd = {};

	rd.user_addr = (uintptr_t)mem.rq;
	rd.size = mem.rq_len;
	rd.flags = IORING_MEM_REGION_TYPE_USER;
	memset(area, 0, sizeof(*area));
	area->addr = (uintptr_t)mem.area;
	area->len = mem.area_len;
	memset(reg, 0, sizeof(*reg));
	reg->if_idx = ifindex;
	reg->if_rxq = rxq;
	reg->rq_entries = RQ_ENTRIES;
	reg->area_ptr = (uintptr_t)area;
	reg->region_ptr = (uintptr_t)&rd;
	if (syscall(__NR_io_uring_register, ring_fd, IORING_REGISTER_ZCRX_IFQ, reg, 1))
		return errno;
	return 0;
}

/* Same call for an interface that does not exist: tells the device's refusal from the kernel's. */
static void control(int ring_fd, unsigned int rxq)
{
	struct io_uring_zcrx_ifq_reg reg;
	struct io_uring_zcrx_area_reg area;
	const char *what = "unexpected";
	int err = register_ifq(ring_fd, NO_IFINDEX, rxq, &reg, &area);

	if (err == ENODEV)
		what = "zcrx is built in and took the arguments up to the device lookup: the refusal above is the device's";
	else if (err == EOPNOTSUPP)
		what = "no zcrx in this kernel (CONFIG_IO_URING_ZCRX=n): the device was never consulted";
	else if (err == EINVAL)
		what = "no zcrx before Linux 6.15, or the arguments were rejected: the device was never consulted";
	else if (err == EPERM)
		what = "no CAP_NET_ADMIN: the device was never consulted";
	printf("control: IORING_REGISTER_ZCRX_IFQ(ifindex=%u, no such interface): ", NO_IFINDEX);
	if (err)
		printf("errno=%d (%s): %s\n", err, errname(err), what);
	else
		printf("ok (unexpected: that interface exists)\n");
}

int main(int argc, char **argv)
{
	size_t page = (size_t)sysconf(_SC_PAGESIZE);
	char driver[32] = "?";
	const char *ifname, *flagname = "";
	unsigned int ifindex, rxq = 0;
	int major = 0, minor = 0, ring_fd, err;
	struct io_uring_zcrx_ifq_reg reg;
	struct io_uring_zcrx_area_reg area;
	struct utsname un;

	if (argc < 2 || argc > 3 || strlen(argv[1]) >= IFNAMSIZ)
		usage();
	ifname = argv[1];
	if (argc == 3) {
		char *end;
		unsigned long v = strtoul(argv[2], &end, 10);

		if (!*argv[2] || *end || v > 0xffff)
			usage();
		rxq = (unsigned int)v;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);

	uname(&un);
	sscanf(un.release, "%d.%d", &major, &minor);
	printf("zcrx_probe: kernel %s%s, page size %zu\n", un.release,
	       major < 6 || (major == 6 && minor < 15) ? " (older than 6.15: no zcrx)" : "", page);
	ifindex = if_nametoindex(ifname);
	if (!ifindex) {
		printf("zcrx_probe: %s: no such interface\n", ifname);
		return 2;
	}
	print_iface(ifname, ifindex, rxq, driver, sizeof(driver));

	/* 1. the ring */
	ring_fd = setup_ring(&flagname);
	if (ring_fd < 0) {
		printf("meaning: io_uring refused the ring: ENOSYS no io_uring, EPERM kernel.io_uring_disabled or seccomp, "
		       "EINVAL flags unknown (DEFER_TASKRUN needs 6.1, CQE_MIXED 6.18)\n");
		printf("result: zcrx unusable on %s (driver %s): no ring with the required setup flags\n",
		       ifname, driver);
		return 1;
	}

	/* 2. the memory */
	mem.area_len = AREA_PAGES * page;
	mem.rq_len = ALIGN_UP(RQ_ENTRIES * sizeof(struct io_uring_zcrx_rqe) + page, page);
	mem.area = map_anon(mem.area_len);
	mem.rq = map_anon(mem.rq_len);
	if (!mem.area || !mem.rq) {
		perror("zcrx_probe: mmap");
		return 2;
	}
	printf("zcrx memory: area %zu bytes (%d pages) at %p, refill ring %zu bytes (%d entries) at %p\n",
	       mem.area_len, AREA_PAGES, mem.area, mem.rq_len, RQ_ENTRIES, mem.rq);

	/* 3. the registration */
	printf("IORING_REGISTER_ZCRX_IFQ(%s ifindex=%u rxq=%u rq_entries=%d area=%zu bytes, ring %s): ",
	       ifname, ifindex, rxq, RQ_ENTRIES, mem.area_len, flagname);
	err = register_ifq(ring_fd, ifindex, rxq, &reg, &area);
	if (err) {
		printf("FAILED\n");
		explain(err);
		control(ring_fd, rxq);
		printf("result: zcrx REFUSED on %s (driver %s): errno=%d %s\n", ifname,
		       driver, err, errname(err));
		close(ring_fd);
		return 1;
	}
	printf("ok\n");
	printf("refill ring offsets head=%u tail=%u rqes=%u, area token 0x%llx\n",
	       reg.offsets.head, reg.offsets.tail, reg.offsets.rqes,
	       (unsigned long long)area.rq_area_token);
	printf("result: zcrx ACCEPTED on %s (driver %s) rxq %u; released at exit\n", ifname,
	       driver, rxq);
	close(ring_fd);
	return 0;
}
