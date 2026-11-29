# utrace

[![CI](https://github.com/AceOfH34rts/utrace/actions/workflows/ci.yml/badge.svg)](https://github.com/AceOfH34rts/utrace/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AceOfH34rts/utrace)](https://github.com/AceOfH34rts/utrace/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**`utrace`** is a standalone x86-64 Linux `ptrace` crash analyzer, stack/register VMA resolver, and syscall profiler written in C17 with zero external dependencies. It provides immediate crash context, ABI alignment diagnostics, De Bruijn offset resolution, and syscall profiling in minimal environments and containers where `gdb` + `pwndbg` are unavailable.

---

## Key Capabilities

- **Annotated Signal & Fault Triage:** Captures `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGABRT`, and `SIGFPE` via `PTRACE_GETREGS` and `PTRACE_GETSIGINFO`, mapping `RIP`, `RSP`, `RBP`, and `RAX`–`R15` to backing `/proc/<pid>/maps` regions, permissions, and relative offsets.
- **System V AMD64 ABI Diagnostics:** Detects misaligned `RSP` (`RSP & 0xf != 0`) at fault boundaries to surface SSE `movaps` stack-alignment faults immediately.
- **Stack Telescoping:** Reads `N` QWORD slots starting at `RSP` via `PTRACE_PEEKDATA` and annotates target VMAs.
- **Integrated De Bruijn Solver:** Generates order-4 (`k=26, n=4`) cyclic inputs (`--cyclic`) and automatically resolves 32/64-bit little-endian register values during crash dumps (`--offset`).
- **Syscall Tracing & Profiling (`-s`, `-S`, `-c`):** Decodes 95+ Linux x86-64 syscalls with `-S` filtering for security-critical transitions (`execve`, `mmap`, `mprotect`, `seccomp`, `prctl`, `memfd_create`, `ptrace`) and `-c` aggregated invocation/error summaries.
- **JSON Telemetry (`-j`):** Emits structured crash reports for automated fuzzing and triage pipelines.

---

## Build & Installation

```bash
make
make test
sudo make install PREFIX=/usr/local
```

---

## Usage

```bash
# Run a binary under crash triage and export structured JSON telemetry
utrace -j crash.json -- ./target_binary payload.bin

# Trace only security-sensitive syscalls and print an execution summary table
utrace -S -c -- ./target_binary

# Generate a 256-byte De Bruijn test vector and query a 64-bit little-endian value
utrace --cyclic 256
utrace --offset 0x6361616162616161
```

### Example Crash Output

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

--[ Stack Telescope (RSP) ]--
  +00 | 0x00007ffd42a9e410 -> 0x00007f91c4029d90  [r-xp /usr/lib/x86_64-linux-gnu/libc.so.6]
  +08 | 0x00007ffd42a9e418 -> 0x0000000000000000
===============================================================
```

---

## Documentation

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for `ptrace` stop-state transitions, `/proc/<pid>/maps` VMA resolution, and Lyndon-word De Bruijn generation details.

## License

MIT — see [LICENSE](LICENSE).
