#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/*
 * Controlled test fixture for verifying utrace SIGSEGV register + cyclic detection.
 * Jumps to or dereferences a deterministic De Bruijn pointer without corrupting host state.
 */
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "fault") == 0) {
        /* "aaabaaac" in little-endian = 0x6361616162616161 (cyclic offset 1) */
        volatile uint64_t *bad_ptr = (volatile uint64_t *)(uintptr_t)0x6361616162616161ULL;
        *bad_ptr = 0xdeadbeefULL;
    }
    puts("healthy execution");
    return 0;
}
