# FlowCoin (FLC)

FlowCoin is a post-quantum, proof-of-work, UTXO cryptocurrency written from
scratch in C++23.

| Component            | Choice                                              |
|----------------------|-----------------------------------------------------|
| Hashing / PoW        | SHAKE256 (FIPS 202)                                 |
| Signatures           | SLH-DSA-SHAKE-128s (FIPS 205), 128-bit security     |
| Mnemonic             | 24 words, SHA3-based checksum and seed derivation   |
| P2P key exchange     | ML-KEM-768 (FIPS 203)                               |
| P2P encryption       | ChaCha20-Poly1305 (RFC 8439)                        |
| Block interval       | 10 minutes, ASERT difficulty adjustment per block   |
| Supply               | 21,000,000 FLC, halving every 210,000 blocks        |
| Launch               | Fair launch, no premine                             |

All cryptography is implemented in this repository and verified against
official test vectors. See [docs/SPEC.md](docs/SPEC.md) for the full design.

Websites: [flowcoin.org](https://flowcoin.org) and
[flowprotocol.net](https://flowprotocol.net).

## Status

Phase 1 is in progress: the cryptographic library (Keccak with scalar,
BMI2, AVX2 and AVX-512 back ends, SHA-3/SHAKE/cSHAKE, SLH-DSA-SHAKE-128s
signatures).

## Building

Requirements: GCC 13+ or Clang 17+, CMake 3.25+, Ninja (optional).

On Fedora:

```sh
sudo dnf install gcc-c++ cmake ninja-build
```

Build and test:

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
./build/bin/bench_flowcoin
```

Speed comparison with XKCP (fetches XKCP at a pinned commit into
`build/xkcp`, checks identical output, then benchmarks both; needs git, make
and xsltproc):

```sh
contrib/bench/xkcp/run.sh build
```

## License

Released under the MIT license; see [LICENSE](LICENSE).
Copyright (c) 2026 Kristian Pilatovich.
