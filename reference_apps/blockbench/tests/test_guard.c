#define _GNU_SOURCE
#include "test_guard.h"
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define BB_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define BB_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "No reviewed syscall-filter architecture: fail closed"
#endif

#define STMT(code, k) ((struct sock_filter)BPF_STMT((code), (k)))
#define JUMP(code, k, jt, jf) ((struct sock_filter)BPF_JUMP((code), (k), (jt), (jf)))

static int close_inherited_fds(void)
{
    if (close(STDIN_FILENO) != 0 && errno != EBADF) return -1;
#ifdef SYS_close_range
    return (int)syscall(SYS_close_range, 3u, ~0u, 0u);
#else
    errno = ENOTSUP;
    return -1;
#endif
}

int bb_test_guard_install(int force_failure)
{
    if (force_failure) { errno = EIO; return -1; }
    if (close_inherited_fds() != 0) return -1;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;

    /* Allow only output and process termination. Everything not explicitly
     * listed returns EPERM, including open, ioctl, networking, exec/clone and
     * all io_uring syscalls. No test body runs if this filter cannot install. */
    struct sock_filter code[] = {
        STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, BB_AUDIT_ARCH, 1, 0),
        STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_write, 0, 1),
        STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit, 0, 1),
        STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit_group, 0, 1),
        STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    };
    struct sock_fprog program = { .len = (unsigned short)(sizeof(code) / sizeof(code[0])), .filter = code };
#ifdef SYS_seccomp
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
#else
    errno = ENOTSUP;
    return -1;
#endif
}
