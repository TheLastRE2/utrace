#include "utrace.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void test_cyclic(void) {
    char pat[256];
    assert(cyclic_generate(pat, 128) == 0);
    assert(strlen(pat) == 128);

    /* Every 4-byte window in the generated 128-byte sequence must be unique */
    for (size_t i = 0; i + 4 <= 128; i++) {
        char sub[5];
        memcpy(sub, pat + i, 4);
        sub[4] = '\0';
        ssize_t found = cyclic_find_str(sub, 256);
        assert(found == (ssize_t)i);
    }

    /* Verify little-endian QWORD lookup at offset 72 */
    uint64_t qw = 0;
    for (int b = 0; b < 8; b++) {
        qw |= ((uint64_t)(uint8_t)pat[72 + b]) << (b * 8);
    }
    assert(cyclic_find_u64(qw, 256) == 72);
    printf("[PASS] cyclic generator & De Bruijn lookup\n");
}

static void test_maps_parser(void) {
    const char *sample = "7ffff7d80000-7ffff7fa8000 r-xp 00028000 08:02 131090 /usr/lib/x86_64-linux-gnu/libc.so.6\n";
    mem_region_t r;
    assert(maps_parse_line(sample, &r) == 0);
    assert(r.start == 0x7ffff7d80000ULL);
    assert(r.end == 0x7ffff7fa8000ULL);
    assert(strcmp(r.perms, "r-xp") == 0);
    assert(r.offset == 0x28000ULL);
    assert(strcmp(r.pathname, "/usr/lib/x86_64-linux-gnu/libc.so.6") == 0);

    proc_maps_t self_maps;
    assert(maps_load(getpid(), &self_maps) == 0);
    assert(self_maps.count > 0);
    const mem_region_t *found = maps_find(&self_maps, (uint64_t)(uintptr_t)&test_maps_parser);
    assert(found != NULL);
    assert(strchr(found->perms, 'x') != NULL);
    printf("[PASS] /proc/<pid>/maps parser & self-address resolution (%zu regions)\n", self_maps.count);
}

static void test_syscalls(void) {
    assert(strcmp(syscall_name_x64(59), "execve") == 0);
    assert(syscall_is_security_relevant(59) == true);
    assert(strcmp(syscall_name_x64(317), "seccomp") == 0);
    assert(syscall_is_security_relevant(317) == true);
    assert(strcmp(syscall_name_x64(0), "read") == 0);
    assert(syscall_is_security_relevant(0) == false);
    printf("[PASS] x86-64 syscall metadata table\n");
}

int main(void) {
    test_cyclic();
    test_maps_parser();
    test_syscalls();
    return 0;
}
