# `utrace` Architecture

## 1. Execution & `ptrace` State Machine

`utrace` spawns the target process via `fork()` + `PTRACE_TRACEME`, pauses the child with `SIGSTOP` before `execvp()` so options (`PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXIT`) are attached deterministically prior to dynamic loader initialization (`ld-linux-x86-64.so.2`).

- **Crash-Only Mode (default):** Resumes execution with `PTRACE_CONT`, imposing zero per-syscall context-switch overhead until a signal stops the tracee.
- **Syscall Inspection Mode (`-s`, `-S`, `-c`):** Drives the tracee with `PTRACE_SYSCALL`, distinguishing kernel syscall traps (`SIGTRAP | 0x80`) from standard breakpoints (`SIGTRAP`) via `PTRACE_O_TRACESYSGOOD`. Entry stops record `orig_rax` and `rdi`/`rsi`/`rdx`; exit stops inspect `rax` (`-4095 <= rax < 0` classified as `-errno`).

## 2. Virtual Memory Resolution (`/proc/<pid>/maps`)

At fault time, `maps_load()` snapshots `/proc/<pid>/maps` into a sorted array of `mem_region_t` descriptors. Every x86-64 general-purpose register and stack-telescoped QWORD (`PTRACE_PEEKDATA`) is resolved to its backing VMA permissions (`r-xp`, `rw-p`, `r--p`) and relative segment offset.

## 3. De Bruijn Offset Engine

`src/cyclic.c` implements recursive Lyndon-word generation (Fredricksen–Maiorana–Martin algorithm) over a 26-symbol alphabet (`k = 26, n = 4`, period $26^4 = 456{,}976$ bytes). During crash dumps, register values and `[RSP]` slots are automatically tested as little-endian 8-byte and 4-byte subsequences to report exact buffer-to-register distances without external scripts.
