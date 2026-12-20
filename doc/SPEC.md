# FlowCoin specification — draft v0.1

This document is the single source of truth for the C23 rewrite. It is
a draft: sections marked `[open]` are not yet decided and must not be
implemented from guesswork. Decisions and their history live in
`doc/decisions.md`.

## 1. Purpose and non-goals

FlowCoin is a post-quantum UTXO cryptocurrency whose signatures depend
only on hash functions. Non-goals: compatibility with Bitcoin's wire
format, consensus rules, or script semantics; reuse of Bitcoin Core's
architecture, thread model, or database.

## 2. Language and code discipline

Pure C23, `.h` / `.c`, no extensions, no third-party code. Warnings are
errors, including sign conversion. Buffers are length-prefixed; there
are no NUL-terminated cryptographic values. Functions return `fc_status`
and never terminate the process. The scalar SHAKE-256 path measures
about 675 MiB/s on the development machine; the AVX2 batch path
(four messages per permutation) measures about 1 000 MiB/s aggregate,
roughly 1.5×. A single-stream AVX2 permutation is the next optimisation
target and is not claimed until measured.

## 3. Security model

Minimum bar (D11, open): NIST security category 1 for every primitive
in the system — signatures, KEM, hashes, KDFs, and any truncation or
address encoding. A component below category 1 invalidates the whole
claim regardless of stronger components elsewhere.

| Primitive | Parameter set | Category | Size |
|---|---|---|---|
| Signatures | SLH-DSA-SHAKE-128s | 1 | pk 32 B, sig 7 856 B |
| Transport KEM | ML-KEM-768 | 3 | ek 1 184 B, ct 1 088 B |
| Hash / XOF | SHAKE-256, cSHAKE256 | 1 (category floor, 512-bit capacity) | domain-separated |

Signing is slow by design; verification must be fast enough for a
600-second block budget. Speed numbers are measured, never quoted from
other implementations.

## 4. Consensus parameters

| Parameter | Value | Status |
|---|---|---|
| Model | UTXO | frozen |
| Max block size | 128 MiB (134 217 728 bytes) | frozen |
| Target interval | 600 s | frozen |
| Supply cap | 21 000 000 | provisional |
| Initial reward | 50 | provisional |
| Halving interval | 210 000 blocks | provisional |
| Outputs | script VM, P2PK base model | `[open]` opcode set |
| Unit name, ports, DNS seeds, genesis time/bits | — | `[open]` |

At 600 s, a 128s signature of 7 856 bytes caps a block at 17 084 inputs
(signatures alone, zero overhead). Emission and other numbers above are
Bitcoin-shaped starting points, revisable until genesis.

## 5. Propagation

128 MiB is 1.074 s of raw payload at 1 Gbit/s and 10.737 s at
100 Mbit/s; with IP/TCP overhead (42 bytes per 1 500-byte packet) the
figures are 1.104 s and 11.038 s. Targets are therefore measured on the
wire, not asserted from payload arithmetic.

## 6. Storage

Append-only block files, a hash→offset index, and a persisted UTXO
set, all written from scratch (D10). Crash safety rules, compaction,
and pruning are `[open]` and are designed before the first chainstate
code. No vendored LevelDB or similar.

## 7. Testing discipline

Known-answer tests first, generated independently of the code under
test (for example Python's hashlib for SHAKE). Then refusal tests
(trailing bytes, out-of-range values), boundary tests, and mutation
testing of constants and guards. Release, dev, and sanitizer presets
must all pass before a commit is considered done.

## 8. Open questions

1. D11: NIST-category definition of 128-bit quantum security (default
   yes) versus the literal Grover-halved definition.
2. Script VM opcode set and sighash construction.
3. Difficulty adjustment, fees, and mempool admission policy.
4. Threading model for networking and validation.
5. Genesis parameters and launch checklist.
