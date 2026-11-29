#ifndef UTRACE_H
#define UTRACE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define UTRACE_VERSION  "0.2.0"
#define UTRACE_MAX_MAPS 512
#define UTRACE_PATH_MAX 256
#define UTRACE_MAX_NR   512

typedef struct {
    uint64_t start;
    uint64_t end;
    char perms[5];
    uint64_t offset;
    char pathname[UTRACE_PATH_MAX];
} mem_region_t;

typedef struct {
    mem_region_t regions[UTRACE_MAX_MAPS];
    size_t count;
} proc_maps_t;

typedef struct {
    bool trace_syscalls;
    bool syscall_summary;
    bool security_only;
    bool no_color;
    const char *json_out;
    size_t telescope_depth;
} utrace_opts_t;

/* /proc/<pid>/maps parsing and lookup */
int maps_load(pid_t pid, proc_maps_t *maps);
int maps_parse_line(const char *line, mem_region_t *out);
const mem_region_t *maps_find(const proc_maps_t *maps, uint64_t addr);

/* De Bruijn cyclic sequence generation and offset lookup */
int cyclic_generate(char *buf, size_t len);
ssize_t cyclic_find_u32(uint32_t needle_le, size_t max_len);
ssize_t cyclic_find_u64(uint64_t needle_le, size_t max_len);
ssize_t cyclic_find_str(const char *sub, size_t max_len);

/* x86-64 Linux syscall metadata */
const char *syscall_name_x64(uint64_t nr);
bool syscall_is_security_relevant(uint64_t nr);

/* Main ptrace execution driver */
int utrace_run(const utrace_opts_t *opts, char *const argv[]);

#endif /* UTRACE_H */
