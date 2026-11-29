#define _GNU_SOURCE
#include "utrace.h"

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define C_RST(nc) ((nc) ? "" : "\033[0m")
#define C_RED(nc) ((nc) ? "" : "\033[1;31m")
#define C_YEL(nc) ((nc) ? "" : "\033[1;33m")
#define C_CYN(nc) ((nc) ? "" : "\033[1;36m")
#define C_GRN(nc) ((nc) ? "" : "\033[1;32m")
#define C_DIM(nc) ((nc) ? "" : "\033[2m")

typedef struct {
    uint64_t calls[UTRACE_MAX_NR];
    uint64_t errors[UTRACE_MAX_NR];
    uint64_t total_calls;
    uint64_t total_errors;
} sc_stats_t;

static void print_syscall_summary(const sc_stats_t *st, bool nc) {
    fprintf(stderr, "\n%s--[ Syscall Execution Summary ]--%s\n", C_CYN(nc), C_RST(nc));
    fprintf(stderr, "  %-5s %-18s %10s %10s  %s\n", "NR", "SYSCALL", "CALLS", "ERRORS", "PROFILE");
    fprintf(stderr, "  %-5s %-18s %10s %10s  %s\n", "-----", "------------------", "----------", "----------", "--------");

    for (size_t nr = 0; nr < UTRACE_MAX_NR; nr++) {
        if (st->calls[nr] == 0) {
            continue;
        }
        bool sec = syscall_is_security_relevant(nr);
        fprintf(stderr, "  %-5zu %-18s %10" PRIu64 " %10" PRIu64 "  %s%s%s\n",
                nr,
                syscall_name_x64(nr),
                st->calls[nr],
                st->errors[nr],
                sec ? C_YEL(nc) : "",
                sec ? "security-sensitive" : "-",
                sec ? C_RST(nc) : "");
    }
    fprintf(stderr, "  %-5s %-18s %10" PRIu64 " %10" PRIu64 "\n",
            "TOTAL", "", st->total_calls, st->total_errors);
}

static void print_reg(const char *name, uint64_t val, const proc_maps_t *maps, bool nc) {
    const mem_region_t *r = maps_find(maps, val);
    ssize_t cyc = cyclic_find_u64(val, 4096);

    printf("  %s%-4s%s 0x%016" PRIx64, C_CYN(nc), name, C_RST(nc), val);
    if (r) {
        const char *col = strchr(r->perms, 'x') ? C_RED(nc) :
                          (strchr(r->perms, 'w') ? C_YEL(nc) : C_GRN(nc));
        printf("  %s[%s %s +0x%" PRIx64 "]%s",
               col, r->perms, r->pathname, val - r->start, C_RST(nc));
    } else if (val != 0) {
        printf("  %s[unmapped]%s", C_DIM(nc), C_RST(nc));
    }
    if (cyc >= 0) {
        printf("  %s<cyclic offset: %zd>%s", C_YEL(nc), cyc, C_RST(nc));
    }
    putchar('\n');
}

static void write_json_report(const char *path, int sig, uint64_t fault_addr,
                              const struct user_regs_struct *regs,
                              ssize_t rip_cyc, ssize_t rsp_top_cyc) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return;
    }
    fprintf(fp, "{\n");
    fprintf(fp, "  \"tool\": \"utrace\",\n");
    fprintf(fp, "  \"version\": \"%s\",\n", UTRACE_VERSION);
    fprintf(fp, "  \"signal\": %d,\n", sig);
    fprintf(fp, "  \"signal_name\": \"%s\",\n", strsignal(sig) ? strsignal(sig) : "unknown");
    fprintf(fp, "  \"fault_address\": \"0x%016" PRIx64 "\",\n", fault_addr);
    fprintf(fp, "  \"abi_rsp_16b_aligned\": %s,\n", ((regs->rsp & 0xfULL) == 0) ? "true" : "false");
    fprintf(fp, "  \"registers\": {\n");
    fprintf(fp, "    \"rip\": \"0x%016llx\",\n", (unsigned long long)regs->rip);
    fprintf(fp, "    \"rsp\": \"0x%016llx\",\n", (unsigned long long)regs->rsp);
    fprintf(fp, "    \"rbp\": \"0x%016llx\",\n", (unsigned long long)regs->rbp);
    fprintf(fp, "    \"rdi\": \"0x%016llx\",\n", (unsigned long long)regs->rdi);
    fprintf(fp, "    \"rsi\": \"0x%016llx\",\n", (unsigned long long)regs->rsi);
    fprintf(fp, "    \"rdx\": \"0x%016llx\",\n", (unsigned long long)regs->rdx);
    fprintf(fp, "    \"rax\": \"0x%016llx\"\n", (unsigned long long)regs->rax);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"cyclic_rip_offset\": %zd,\n", rip_cyc);
    fprintf(fp, "  \"cyclic_rsp_top_offset\": %zd\n", rsp_top_cyc);
    fprintf(fp, "}\n");
    fclose(fp);
}

static void dump_crash_state(pid_t pid, int sig, const utrace_opts_t *opts) {
    bool nc = opts->no_color;
    struct user_regs_struct regs;
    siginfo_t siginfo;
    memset(&regs, 0, sizeof(regs));
    memset(&siginfo, 0, sizeof(siginfo));

    ptrace(PTRACE_GETREGS, pid, NULL, &regs);
    ptrace(PTRACE_GETSIGINFO, pid, NULL, &siginfo);

    proc_maps_t maps;
    maps_load(pid, &maps);

    uint64_t fault_addr = (uint64_t)(uintptr_t)siginfo.si_addr;
    printf("\n%s====================[ utrace crash triage ]====================%s\n",
           C_RED(nc), C_RST(nc));
    printf("  PID          : %d\n", (int)pid);
    printf("  Signal       : %d (%s) [si_code=%d]\n",
           sig, strsignal(sig) ? strsignal(sig) : "unknown", siginfo.si_code);
    printf("  Fault Addr   : 0x%016" PRIx64, fault_addr);
    ssize_t fault_cyc = cyclic_find_u64(fault_addr, 4096);
    if (fault_cyc >= 0) {
        printf("  %s<cyclic offset: %zd>%s", C_YEL(nc), fault_cyc, C_RST(nc));
    }
    printf("\n\n%s--[ x86-64 Registers ]--%s\n", C_CYN(nc), C_RST(nc));

    print_reg("RIP", regs.rip, &maps, nc);
    print_reg("RSP", regs.rsp, &maps, nc);
    print_reg("RBP", regs.rbp, &maps, nc);
    print_reg("RAX", regs.rax, &maps, nc);
    print_reg("RBX", regs.rbx, &maps, nc);
    print_reg("RCX", regs.rcx, &maps, nc);
    print_reg("RDX", regs.rdx, &maps, nc);
    print_reg("RSI", regs.rsi, &maps, nc);
    print_reg("RDI", regs.rdi, &maps, nc);
    print_reg("R8",  regs.r8,  &maps, nc);
    print_reg("R9",  regs.r9,  &maps, nc);
    print_reg("R12", regs.r12, &maps, nc);
    print_reg("R13", regs.r13, &maps, nc);
    print_reg("R14", regs.r14, &maps, nc);
    print_reg("R15", regs.r15, &maps, nc);

    if ((regs.rsp & 0xfULL) != 0) {
        printf("\n  %s[!] ABI Alignment:%s RSP (0x%llx) is not 16-byte aligned (SSE movaps hazard).\n",
               C_YEL(nc), C_RST(nc), (unsigned long long)regs.rsp);
    }

    printf("\n%s--[ Stack Telescope (RSP) ]--%s\n", C_CYN(nc), C_RST(nc));
    ssize_t rsp_top_cyc = -1;
    for (size_t i = 0; i < opts->telescope_depth; i++) {
        uint64_t slot_addr = regs.rsp + (i * 8ULL);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)slot_addr, NULL);
        if (errno != 0) {
            printf("  +%02zx | 0x%016" PRIx64 " -> <unreadable>\n", i * 8, slot_addr);
            break;
        }
        uint64_t uword = (uint64_t)word;
        const mem_region_t *r = maps_find(&maps, uword);
        ssize_t cyc = cyclic_find_u64(uword, 4096);
        if (i == 0) {
            rsp_top_cyc = cyc;
        }
        printf("  +%02zx | 0x%016" PRIx64 " -> 0x%016" PRIx64, i * 8, slot_addr, uword);
        if (r) {
            printf("  [%s %s]", r->perms, r->pathname);
        }
        if (cyc >= 0) {
            printf("  %s<cyclic offset: %zd>%s", C_YEL(nc), cyc, C_RST(nc));
        }
        putchar('\n');
    }
    printf("%s===============================================================%s\n",
           C_RED(nc), C_RST(nc));

    if (opts->json_out) {
        ssize_t rip_cyc = cyclic_find_u64(regs.rip, 4096);
        write_json_report(opts->json_out, sig, fault_addr, &regs, rip_cyc, rsp_top_cyc);
    }
}

static bool is_fatal_fault(int sig) {
    return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL ||
           sig == SIGABRT || sig == SIGFPE;
}

int utrace_run(const utrace_opts_t *opts, char *const argv[]) {
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }

    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace(TRACEME)");
            _exit(127);
        }
        raise(SIGSTOP);
        execvp(argv[0], argv);
        perror("execvp");
        _exit(127);
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    long pt_opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXIT;
    ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)pt_opts);

    sc_stats_t stats;
    memset(&stats, 0, sizeof(stats));

    bool need_sc = opts->trace_syscalls || opts->syscall_summary || opts->security_only;
    bool in_syscall = false;
    uint64_t active_sc = 0;
    uint64_t sc_args[3] = {0};

    enum __ptrace_request step_req = need_sc ? PTRACE_SYSCALL : PTRACE_CONT;
    ptrace(step_req, child, NULL, NULL);

    while (waitpid(child, &status, 0) > 0) {
        if (WIFEXITED(status)) {
            if (opts->syscall_summary) {
                print_syscall_summary(&stats, opts->no_color);
            }
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) {
            if (opts->syscall_summary) {
                print_syscall_summary(&stats, opts->no_color);
            }
            return 128 + WTERMSIG(status);
        }
        if (!WIFSTOPPED(status)) {
            continue;
        }

        int sig = WSTOPSIG(status);
        if (sig == (SIGTRAP | 0x80) && need_sc) {
            struct user_regs_struct regs;
            ptrace(PTRACE_GETREGS, child, NULL, &regs);
            if (!in_syscall) {
                active_sc = regs.orig_rax;
                sc_args[0] = regs.rdi;
                sc_args[1] = regs.rsi;
                sc_args[2] = regs.rdx;
                in_syscall = true;
            } else {
                int64_t sret = (int64_t)regs.rax;
                bool is_err = (sret < 0 && sret >= -4095);
                if (active_sc < UTRACE_MAX_NR) {
                    stats.calls[active_sc]++;
                    if (is_err) {
                        stats.errors[active_sc]++;
                    }
                }
                stats.total_calls++;
                if (is_err) {
                    stats.total_errors++;
                }

                bool sec = syscall_is_security_relevant(active_sc);
                if (opts->trace_syscalls || (opts->security_only && sec)) {
                    const char *name = syscall_name_x64(active_sc);
                    fprintf(stderr, "%s[sc #%-3" PRIu64 "] %-16s(0x%" PRIx64 ", 0x%" PRIx64 ", 0x%" PRIx64 ") = 0x%llx%s\n",
                            sec ? C_YEL(opts->no_color) : C_DIM(opts->no_color),
                            active_sc, name, sc_args[0], sc_args[1], sc_args[2],
                            (unsigned long long)regs.rax,
                            C_RST(opts->no_color));
                }
                in_syscall = false;
            }
            ptrace(step_req, child, NULL, NULL);
            continue;
        }

        if ((status >> 8) == (SIGTRAP | (PTRACE_EVENT_EXIT << 8))) {
            ptrace(step_req, child, NULL, NULL);
            continue;
        }

        if (sig == SIGTRAP) {
            ptrace(step_req, child, NULL, NULL);
            continue;
        }

        if (is_fatal_fault(sig)) {
            dump_crash_state(child, sig, opts);
            if (opts->syscall_summary) {
                print_syscall_summary(&stats, opts->no_color);
            }
            ptrace(PTRACE_CONT, child, NULL, (void *)(uintptr_t)sig);
            waitpid(child, &status, 0);
            return 128 + sig;
        }

        ptrace(step_req, child, NULL, (void *)(uintptr_t)sig);
    }

    return 0;
}
