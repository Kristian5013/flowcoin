# FlowCoin

FlowCoin is a proof-of-work cryptocurrency designed to stay secure against
quantum computers. It keeps Bitcoin's model (unspent transaction outputs,
ten-minute blocks, a supply of 21 million coins and a fair launch) and
replaces every primitive that a quantum computer could break:

- transactions are signed with SLH-DSA (FIPS 205), a hash-based signature
  scheme, instead of ECDSA;
- peers encrypt their connections with ML-KEM-768 (FIPS 203) and
  ChaCha20-Poly1305, like Bitcoin's BIP 324 transport but without elliptic
  curves;
- proof of work and every consensus hash use SHAKE256 (FIPS 202).

The software is written from scratch in C++23, the cryptography included,
and each primitive is checked against official test vectors. The design is
specified in [doc/SPEC.md](doc/SPEC.md).

FlowCoin is under development and has no network yet. Nothing in this
repository is ready to hold value.

## Status

| Phase                 | Scope                                                               | State       |
|-----------------------|---------------------------------------------------------------------|-------------|
| 1. Cryptography       | Keccak and SHA-3, SLH-DSA, ML-KEM, ChaCha20-Poly1305, PBKDF2, RNG   | done        |
| 2. Primitives         | serialization, transactions, blocks, proof of work, consensus rules | done        |
| 3. Chainstate         | block storage, UTXO set, validation, reorganizations                | in progress |
| 4. Network            | encrypted transport, peer discovery, block sync, mempool            | planned     |
| 5. Wallet and RPC     | mnemonic, keys, coin selection, JSON-RPC, command line              | planned     |
| 6. Mining and testnet | block templates, SIMD miner, public testnet                         | planned     |
| 7. Release            | GUI, external audit, mainnet                                        | planned     |

## Performance

One core of an Intel Core Ultra 9 275HX with the AVX2 back ends, against
OpenSSL 4.0.3:

| Operation                       | FlowCoin      | OpenSSL       |
|---------------------------------|---------------|---------------|
| SLH-DSA-SHAKE-128s verification | 0.15 ms       | 0.41 ms       |
| SLH-DSA-SHAKE-128s signing      | 150 ms        | 392 ms        |
| ML-KEM-768 encapsulation        | 5.3 µs        | 15 µs         |
| ML-KEM-768 decapsulation        | 7.0 µs        | 24 µs         |
| ChaCha20-Poly1305, 1 MiB        | 1.66 cycles/B | 1.40 cycles/B |

Keccak-f[1600] matches XKCP, the Keccak team's own package: 707 cycles for
one permutation and 323 per permutation for four at once. How each number
was measured is in [doc/SPEC.md](doc/SPEC.md).

## Building

FlowCoin needs a C++23 compiler, CMake 3.25 or later and Ninja. It is built
and tested with GCC 16 on Fedora 45:

```sh
sudo dnf install gcc-c++ cmake ninja-build
cmake --workflow --preset release
```

This configures, builds and tests in `build/`; the benchmarks are
`build/bin/bench_flowcoin`. [doc/build.md](doc/build.md) describes the other
presets, the build options, and the sanitizer and constant-time builds.

## Repository layout

| Directory        | Contents                                                              |
|------------------|-----------------------------------------------------------------------|
| `src/crypto`     | Keccak and SHA-3, ChaCha20-Poly1305, HMAC and PBKDF2, SLH-DSA, ML-KEM |
| `src/primitives` | transactions and blocks                                               |
| `src/consensus`  | the rules that transactions and blocks must follow, Merkle trees      |
| `src/kernel`     | the parameters and genesis block of each chain                        |
| `src/script`     | the sighash, and the witnesses that spend outputs                     |
| `src/test`       | unit tests and their test vectors                                     |
| `src/bench`      | benchmarks                                                            |
| `contrib`        | test vector generators, comparison with XKCP                          |
| `doc`            | specification, build notes, developer notes                           |
| `cmake`          | the build's CMake modules                                             |
| `test/lint`      | checks of the source files that CI runs                               |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues as
[SECURITY.md](SECURITY.md) describes, not in public issues.

## License

FlowCoin is released under the MIT license; see [LICENSE](LICENSE).
