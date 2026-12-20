# FlowCoin

A post-quantum UTXO cryptocurrency. Transactions are signed with
SLH-DSA-SHAKE-256s (FIPS 205); peer transport uses ML-KEM-1024 (FIPS 203).
Written in pure C23 from scratch, with zero external dependencies.
FlowCoin does not copy Bitcoin Core's architecture or code.

Status: M0 foundation — the Keccak/SHAKE primitive is implemented and
verified against known-answer vectors, with a scalar path and an AVX2
batch path (four independent messages per permutation on x86-64).
There is no node yet.

## Requirements

- GCC 16 (C23) or a compiler with equivalent C23 support
- CMake 3.28+ and Ninja

## Build and test

```sh
cmake --preset release
cmake --build --preset release
ctest --preset release --output-on-failure
```

Presets: `release` (optimised), `dev` (debug assertions),
`sanitizers` (ASan + UBSan, abort on recovery).

## Layout

```text
src/
  status.h          fc_status codes returned by every fallible function
  crypto/keccak.*   Keccak-f[1600] and SHAKE128 / SHAKE256 (scalar lanes)
  crypto/keccak_avx2.*  AVX2 batch backend: 4 streams per permutation
tests/              dependency-free harness, explicit test registry
doc/                SPEC.md and decisions.md
```

Sources are listed explicitly in each `CMakeLists.txt` — never globbed.

## Design rules

- Pure C23, no compiler extensions, `-Wall -Wextra -Wpedantic -Werror`,
  plus `-Wsign-conversion`, `-Wshadow`, `-Wmissing-prototypes`.
- All multi-byte data is length-prefixed, never NUL-terminated.
  Hashing and signature inputs use fixed-width little-endian fields.
- Library functions return `fc_status`; they never exit, abort, or print.
- No global mutable state outside tests. Memory ownership is explicit:
  callers own their buffers unless a header says otherwise.
- Every cryptographic primitive lands with known-answer tests generated
  independently of the implementation, before any consensus code uses it.
