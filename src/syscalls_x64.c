#include "utrace.h"

typedef struct {
    uint64_t nr;
    const char *name;
    bool security_relevant;
} syscall_entry_t;

static const syscall_entry_t k_syscalls[] = {
    {0, "read", false},
    {1, "write", false},
    {2, "open", false},
    {3, "close", false},
    {4, "stat", false},
    {5, "fstat", false},
    {6, "lstat", false},
    {7, "poll", false},
    {8, "lseek", false},
    {9, "mmap", true},
    {10, "mprotect", true},
    {11, "munmap", false},
    {12, "brk", false},
    {13, "rt_sigaction", false},
    {14, "rt_sigprocmask", false},
    {15, "rt_sigreturn", true},
    {16, "ioctl", false},
    {17, "pread64", false},
    {18, "pwrite64", false},
    {19, "readv", false},
    {20, "writev", false},
    {21, "access", false},
    {22, "pipe", false},
    {23, "select", false},
    {24, "sched_yield", false},
    {25, "mremap", true},
    {28, "madvise", false},
    {32, "dup", true},
    {33, "dup2", true},
    {35, "nanosleep", false},
    {39, "getpid", false},
    {41, "socket", true},
    {42, "connect", true},
    {43, "accept", true},
    {44, "sendto", false},
    {45, "recvfrom", false},
    {46, "sendmsg", false},
    {47, "recvmsg", false},
    {49, "bind", true},
    {50, "listen", true},
    {51, "getsockname", false},
    {54, "setsockopt", false},
    {55, "getsockopt", false},
    {56, "clone", true},
    {57, "fork", true},
    {58, "vfork", true},
    {59, "execve", true},
    {60, "exit", false},
    {61, "wait4", false},
    {62, "kill", false},
    {63, "uname", false},
    {72, "fcntl", false},
    {78, "getdents", false},
    {79, "getcwd", false},
    {80, "chdir", false},
    {82, "rename", false},
    {83, "mkdir", false},
    {84, "rmdir", false},
    {87, "unlink", false},
    {89, "readlink", false},
    {90, "chmod", true},
    {92, "chown", true},
    {95, "umask", false},
    {96, "gettimeofday", false},
    {97, "getrlimit", false},
    {99, "sysinfo", false},
    {101, "ptrace", true},
    {102, "getuid", false},
    {104, "getgid", false},
    {105, "setuid", true},
    {106, "setgid", true},
    {107, "geteuid", false},
    {108, "getegid", false},
    {110, "getppid", false},
    {137, "statfs", false},
    {157, "prctl", true},
    {158, "arch_prctl", false},
    {186, "gettid", false},
    {202, "futex", false},
    {217, "getdents64", false},
    {218, "set_tid_address", false},
    {228, "clock_gettime", false},
    {230, "clock_nanosleep", false},
    {231, "exit_group", false},
    {232, "epoll_wait", false},
    {233, "epoll_ctl", false},
    {257, "openat", false},
    {262, "newfstatat", false},
    {263, "unlinkat", false},
    {267, "readlinkat", false},
    {268, "fchmodat", true},
    {273, "set_robust_list", false},
    {288, "accept4", true},
    {291, "epoll_create1", false},
    {292, "dup3", true},
    {293, "pipe2", false},
    {302, "prlimit64", false},
    {317, "seccomp", true},
    {318, "getrandom", false},
    {319, "memfd_create", true},
    {322, "execveat", true},
    {332, "statx", false},
    {334, "rseq", false},
    {435, "clone3", true},
    {439, "faccessat2", false},
};

const char *syscall_name_x64(uint64_t nr) {
    size_t n = sizeof(k_syscalls) / sizeof(k_syscalls[0]);
    for (size_t i = 0; i < n; i++) {
        if (k_syscalls[i].nr == nr) {
            return k_syscalls[i].name;
        }
    }
    return "syscall_unmapped";
}

bool syscall_is_security_relevant(uint64_t nr) {
    size_t n = sizeof(k_syscalls) / sizeof(k_syscalls[0]);
    for (size_t i = 0; i < n; i++) {
        if (k_syscalls[i].nr == nr) {
            return k_syscalls[i].security_relevant;
        }
    }
    return false;
}
