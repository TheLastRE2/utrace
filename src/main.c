#include "utrace.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *prog) {
    fprintf(stderr,
            "utrace v%s - x86-64 Linux ptrace crash analyzer & syscall profiler\n\n"
            "Usage:\n"
            "  %s [options] -- <program> [args...]\n"
            "  %s --cyclic <length>\n"
            "  %s --offset <hex_value_or_subsequence>\n\n"
            "Tracing & Triage Options:\n"
            "  -s, --syscalls       Trace all x86-64 syscalls and return values\n"
            "  -S, --security-only  Trace only security-sensitive syscalls (execve, mprotect, seccomp, ...)\n"
            "  -c, --summary        Print aggregated syscall invocation & error table on exit\n"
            "  -t, --telescope <n>  Number of RSP QWORD slots to inspect on fault (default: 8)\n"
            "  -j, --json <file>    Export structured JSON crash telemetry to <file>\n"
            "      --no-color       Disable ANSI terminal color formatting\n"
            "  -V, --version        Print version and exit\n"
            "  -h, --help           Display this help text\n",
            UTRACE_VERSION, prog, prog, prog);
}

int main(int argc, char **argv) {
    utrace_opts_t opts = {
        .trace_syscalls = false,
        .syscall_summary = false,
        .security_only = false,
        .no_color = false,
        .json_out = NULL,
        .telescope_depth = 8,
    };

    int idx = 1;
    while (idx < argc) {
        const char *arg = argv[idx];
        if (strcmp(arg, "--") == 0) {
            idx++;
            break;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            printf("utrace %s\n", UTRACE_VERSION);
            return 0;
        } else if (strcmp(arg, "-s") == 0 || strcmp(arg, "--syscalls") == 0) {
            opts.trace_syscalls = true;
            idx++;
        } else if (strcmp(arg, "-S") == 0 || strcmp(arg, "--security-only") == 0) {
            opts.security_only = true;
            idx++;
        } else if (strcmp(arg, "-c") == 0 || strcmp(arg, "--summary") == 0) {
            opts.syscall_summary = true;
            idx++;
        } else if (strcmp(arg, "--no-color") == 0) {
            opts.no_color = true;
            idx++;
        } else if ((strcmp(arg, "-t") == 0 || strcmp(arg, "--telescope") == 0) && idx + 1 < argc) {
            opts.telescope_depth = (size_t)strtoul(argv[++idx], NULL, 10);
            if (opts.telescope_depth == 0 || opts.telescope_depth > 64) {
                opts.telescope_depth = 8;
            }
            idx++;
        } else if ((strcmp(arg, "-j") == 0 || strcmp(arg, "--json") == 0) && idx + 1 < argc) {
            opts.json_out = argv[++idx];
            idx++;
        } else if (strcmp(arg, "--cyclic") == 0 && idx + 1 < argc) {
            size_t len = (size_t)strtoul(argv[++idx], NULL, 10);
            if (len == 0 || len > 65536) {
                fprintf(stderr, "error: cyclic length must be in 1..65536\n");
                return 1;
            }
            char *buf = malloc(len + 1);
            if (!buf) {
                return 1;
            }
            cyclic_generate(buf, len);
            puts(buf);
            free(buf);
            return 0;
        } else if (strcmp(arg, "--offset") == 0 && idx + 1 < argc) {
            const char *q = argv[++idx];
            ssize_t off = -1;
            if (strncmp(q, "0x", 2) == 0 || strncmp(q, "0X", 2) == 0) {
                uint64_t val = strtoull(q, NULL, 16);
                off = cyclic_find_u64(val, 65536);
            } else {
                off = cyclic_find_str(q, 65536);
            }
            if (off < 0) {
                fprintf(stderr, "pattern not found in first 65536 bytes\n");
                return 1;
            }
            printf("%zd\n", off);
            return 0;
        } else if (arg[0] != '-') {
            break;
        } else {
            fprintf(stderr, "unknown option: %s\n", arg);
            usage(argv[0]);
            return 1;
        }
    }

    if (idx >= argc) {
        usage(argv[0]);
        return 1;
    }

    return utrace_run(&opts, &argv[idx]);
}
