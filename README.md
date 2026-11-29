# utrace

[![CI](https://github.com/AceOfH34rts/utrace/actions/workflows/ci.yml/badge.svg)](https://github.com/AceOfH34rts/utrace/actions/workflows/ci.yml)
![Language](https://img.shields.io/badge/language-C17-00599C)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-FCC624)
![License](https://img.shields.io/badge/license-MIT-green)

**`utrace`** is a zero-dependency C17 `ptrace` crash triager, `/proc/<pid>/maps` register resolver, De Bruijn cyclic offset calculator, and x86-64 syscall inspector built for rapid binary analysis and CTF debugging workflows.

When investigating a crash or debugging an unfamiliar binary in minimal containers without `gdb` + `pwndbg`, `utrace` captures fatal signals (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGABRT`, `SIGFPE`) in a single command and renders annotated register state, System V ABI alignment checks, stack telescoping, and automatic De Bruijn cyclic offset resolution.

---

## Features

- **Annotated Crash Context:** Reads `user_regs_struct` and `siginfo_t` via `ptrace`, cross-referencing every register against `/proc/<pid>/maps` (`r-xp`, `rw-p`, `[stack]`, `[heap]`, shared objects, or `[unmapped]`).
- **System V x86-64 ABI Checks:** Flags misaligned `RSP` values (`RSP & 0xf != 0`) that trigger SSE `movaps` faults inside `glibc`.
- **Stack Telescoping:** Peeks `N` QWORD slots starting at `RSP` via `PTRACE_PEEKDATA` and resolves target mappings.
- **Built-in De Bruijn Engine:** Generates order-4 (`k=26, n=4`) cyclic sequences (`--cyclic`) and resolves 32-bit/64-bit little-endian register values (`--offset`) automatically during crash dumps.
- **Security-Focused Syscall Tracing (`-s`):** Uses `PTRACE_SYSCALL | PTRACE_O_TRACESYSGOOD` to trace syscalls while highlighting security-relevant transitions (`execve`, `mmap`, `mprotect`, `seccomp`, `prctl`, `ptrace`).
- **Structured JSON Telemetry (`-j`):** Emits machine-readable crash reports for fuzzing harnesses and automated triage scripts.

---

## Quick Start

```bash
make
make test
```

### 1. Crash Triage & Cyclic Pattern Lookup

```bash
# Generate a 128-byte De Bruijn test vector
./bin/utrace --cyclic 128

# Compute the exact byte offset of a crashed 64-bit value
./bin/utrace --offset 0x6361616162616161

# Run a target under utrace and export crash state to JSON
./bin/utrace -j crash.json -- ./target_binary input.bin
```

### Sample Crash Output

```text
====================[ utrace crash triage ]====================
  PID          : 18492
  Signal       : 11 (Segmentation fault) [si_code=128]
  Fault Addr   : 0x0000000000000000

--[ x86-64 Registers ]--
  RIP  0x000055c9a1201189  [r-xp /work/target_binary +0x1189]
  RSP  0x00007ffd42a9e410  [rw-p [stack] +0x1f410]
  RBP  0x6161616b6161616a  [unmapped]  <cyclic offset: 36>
  RAX  0x6361616162616161  [unmapped]  <cyclic offset: 1>
  ...

--[ Stack Telescope (RSP) ]--
  +00 | 0x00007ffd42a9e410 -> 0x00007f91c4029d90  [r-xp /usr/lib/x86_64-linux-gnu/libc.so.6]
  +08 | 0x00007ffd42a9e418 -> 0x0000000000000000
===============================================================
```

### 2. Syscall Tracing

```bash
./bin/utrace -s -- ./target_binary
```

---

## Repository Layout

```text
utrace/
├── include/
│   └── utrace.h          # Core data structures and public API
├── src/
│   ├── main.c            # CLI parser and subcommand dispatch
│   ├── tracer.c          # ptrace event loop, signal triage, stack telescope
│   ├── maps.c            # /proc/<pid>/maps parser and VMA range resolver
│   ├── cyclic.c          # Order-4 De Bruijn generator and LE offset solver
│   └── syscalls_x64.c    # Linux x86-64 syscall table & security annotations
└── tests/
    ├── test_unit.c       # Unit tests (De Bruijn, maps parser, syscall table)
    └── fault_fixture.c   # Deterministic fault target for end-to-end tests
```

## License

MIT — see [LICENSE](LICENSE).
