# FlowCoin decisions

Recorded 2026-12-20, at the start of the C23 rewrite. A decision marked
*provisional* may change only before the genesis block; a decision marked
*open* blocks the milestone that depends on it.

| ID | Decision | Status |
|---|---|---|
| D01 | Language: pure C23, `.h` / `.c`, no compiler extensions. C++ was rejected: it adds no unique capability over C for this design and obscures ownership and ABI boundaries. | confirmed |
| D02 | Build: CMake + Ninja presets (`release`, `dev`, `sanitizers`), zero external dependencies. `build.sh` rejected as unprofessional. | confirmed |
| D03 | The previous Core-like codebase was deleted entirely (424 files, preserved only as a git bundle outside the repository). Nothing from it is reused. | confirmed |
| D04 | Signature scheme: SLH-DSA-SHAKE-128s (FIPS 205), pending D11. Public key 32 bytes, signature 7 856 bytes, NIST security category 1. | provisional |
| D05 | Key-encapsulation for transport: ML-KEM-768 (FIPS 203), security category 3 — above the D11 floor. 1024 rejected as unnecessary cost for the same floor. | confirmed |
| D06 | Ledger model: UTXO. | confirmed |
| D07 | Block size: exactly 128 MiB. Target interval: 600 seconds. | confirmed |
| D08 | Supply: 21 000 000 coins, initial reward 50, halving every 210 000 blocks. | provisional (revisable before genesis) |
| D09 | Outputs: a script language from the start, built on the P2PK model. Exact opcode set is open. | direction confirmed, VM open |
| D10 | Storage: append-only block files plus a hash→offset index and a persisted UTXO set written from scratch. Both goals are required: full-sync speed and auditability. No vendored database. | confirmed direction |
| D11 | "128-bit quantum security" definition: **open**. Two readings exist (see SPEC §3): NIST category 1 (attack cost at least AES-128 key search under classical *and* depth-limited quantum cost metrics), which 128s satisfies, or a literal Grover-halved reading (256 classical bits → 128 effective), which would require 256s and cut the 600 s block ceiling from 17 084 to 4 524 inputs. Default: NIST category 1. | open — blocks D04 finalisation |
| D12 | Hash family: SHAKE-256 / cSHAKE256 with domain separators (`FLC/txid`, `FLC/merkle`, `FLC/pow`, `FLC/rng`). SHAKE128 is used only where FIPS 205 requires it inside SLH-DSA-SHAKE. | confirmed |
| D13 | Propagation targets: ≤1.11 s for 128 MiB at 1 Gbit/s and ≤11.04 s at 100 Mbit/s including IP/TCP overhead. A literal "one second" is impossible once headers are counted. | provisional |
| D14 | Coin unit name, network ports, DNS seeds, genesis timestamp and difficulty: open, launch-time decisions. | open |

## Why D11 matters

NIST security categories compare an attack's cost, in several metrics
(classical gates and quantum gates at bounded circuit depth), against a
reference symmetric attack. Category 1 is AES-128 key search. A naive
Grover calculation gives 2^64 iterations for a 128-bit preimage, which
is why "categories are not bit counts of quantum security": parallelising
Grover forces many shallow instances, so the real quantum cost is far
above the iteration count. NIST treats all primitives with at least 128
bits of classical strength, subject only to generic quantum speedups,
as meeting category 1.
