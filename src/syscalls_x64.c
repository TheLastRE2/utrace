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
    {8, "lseek", false},
    {9, "mmap", true},
    {10, "mprotect", true},
    {11, "munmap", false},
    {12, "brk", false},
    {13, "rt_sigaction", false},
    {14, "rt_sigprocmask", false},
    {15, "rt_sigreturn", true},
    {16, "ioctl", false},
    {20, "writev", false},
    {21, "access", false},
    {22, "pipe", false},
    {32, "dup", true},
    {33, "dup2", true},
    {39, "getpid", false},
    {41, "socket", true},
    {42, "connect", true},
    {56, "clone", true},
    {57, "fork", true},
    {59, "execve", true},
    {60, "exit", false},
    {62, "kill", false},
    {63, "uname", false},
    {72, "fcntl", false},
    {79, "getcwd", false},
    {101, "ptrace", true},
    {102, "getuid", false},
    {105, "setuid", true},
    {106, "setgid", true},
    {157, "prctl", true},
    {158, "arch_prctl", false},
    {186, "gettid", false},
    {217, "getdents64", false},
    {231, "exit_group", false},
    {257, "openat", false},
    {262, "newfstatat", false},
    {292, "dup3", true},
    {302, "prlimit64", false},
    {317, "seccomp", true},
    {318, "getrandom", false},
    {322, "execveat", true},
    {334, "rseq", false},
    {435, "clone3", true},
};

const char *syscall_name_x64(uint64_t nr) {
    size_t n = sizeof(k_syscalls) / sizeof(k_syscalls[0]);
    for (size_t i = 0; i < n; i++) {
        if (k_syscalls[i].nr == nr) {
            return k_syscalls[i].name;
        }
    }
    return "syscall_unknown";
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
