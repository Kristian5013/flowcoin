# FlowCoin

A post-quantum cryptocurrency.

- Signatures: SLH-DSA-SHAKE-128s (FIPS 205) — 32-byte public keys, 7,856-byte signatures.
- Hash: SHAKE256 everywhere — proof of work, txids, merkle root, addresses.
- Transport: ML-KEM-768 (FIPS 203), ephemeral per session.
- Supply: 21,000,000 FLC, 8 decimals. Initial reward 50 FLC, halving every 210,000 blocks. Zero premine, zero dev fee.
- Blocks: 10-minute target, 128 MB fixed, retarget every 2,016 blocks.
- Addresses: Base58Check(public key), no hashing.

Implementation: C++23. Cryptographic code hand-rolled (zero deps in crypto /
consensus); LevelDB (vendored in src/) for storage.
Style: flat source tree, files by role.

## Build

    cmake -B build && cmake --build build
    ctest --test-dir build --output-on-failure

KAT/bench against the XKCP reference need `refs/xkcp` (gitignored):

    git clone --depth 1 https://github.com/XKCP/XKCP refs/xkcp

The db backend is LevelDB, vendored in `src/leveldb` (gitignored):

    git clone --depth 1 https://github.com/google/leveldb src/leveldb

Sanitizer build:

    cmake -B build-asan -DFLOWCOIN_ASAN=ON && cmake --build build-asan
    ctest --test-dir build-asan --output-on-failure

## Contact

Kristian Pilatovich — pilatovichkristian2@gmail.com — flowcoin.org

Distributed under the MIT license (see COPYING).