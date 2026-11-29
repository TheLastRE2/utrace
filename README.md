# utrace [![ci](https://github.com/AceOfH34rts/utrace/actions/workflows/ci.yml/badge.svg)](https://github.com/AceOfH34rts/utrace/actions/workflows/ci.yml)

Minimal x86-64 `ptrace` crash reporter and syscall tracer in C17. Built for quick binary triage inside stripped containers where `gdb` + `pwndbg` isn't installed.

Catches fatal signals (`SIGSEGV`, `SIGILL`, `SIGBUS`, `SIGABRT`), maps registers against `/proc/<pid>/maps`, telescopes `RSP`, checks 16-byte ABI stack alignment, and resolves order-4 De Bruijn cyclic offsets automatically.

## build

```bash
make
make test
```

## usage

```bash
# run a target and dump annotated crash state
./bin/utrace -- ./vuln input.bin

# trace syscalls (highlights execve, mmap, mprotect, seccomp, prctl)
./bin/utrace -s -- ./target

# generate a cyclic pattern / resolve a crashed register value
./bin/utrace --cyclic 128
./bin/utrace --offset 0x6361616162616161
```

```text
====================[ utrace crash triage ]====================
  PID          : 18492
  Signal       : 11 (Segmentation fault) [si_code=128]
  Fault Addr   : 0x0000000000000000

--[ x86-64 Registers ]--
  RIP  0x000055c9a1201189  [r-xp /work/vuln +0x1189]
  RSP  0x00007ffd42a9e410  [rw-p [stack] +0x1f410]
  RBP  0x6161616b6161616a  [unmapped]  <cyclic offset: 36>

--[ Stack Telescope (RSP) ]--
  +00 | 0x00007ffd42a9e410 -> 0x00007f91c4029d90  [r-xp /usr/lib/x86_64-linux-gnu/libc.so.6]
  +08 | 0x00007ffd42a9e418 -> 0x0000000000000000
===============================================================
```

## license

MIT
