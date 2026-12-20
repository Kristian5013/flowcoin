# FlowCoin decisions

Recorded 2026-12-20, at the start of the C23 rewrite. A decision marked
*provisional* may change only before the genesis block; a decision marked
*open* blocks the milestone that depends on it.

| ID | Decision | Status |
|---|---|---|
| D01 | Language: pure C23, `.h` / `.c`, no compiler extensions. C++ was rejected: it adds no unique capability over C for this design and obscures ownership and ABI boundaries. | confirmed |
| D02 | Build: CMake + Ninja presets (`release`, `dev`, `sanitizers`), zero external dependencies. `build.sh` rejected as unprofessional. | confirmed |
| D03 | The previous Core-like codebase was deleted entirely (424 files, preserved only as a git bundle outside the repository). Nothing from it is reused. | confirmed |
| D04 | Signature scheme: SLH-DSA-SHAKE-256s (FIPS 205), per the D11 literal reading. Public key 64 bytes, signature 29 792 bytes, NIST security category 5. | confirmed |
| D05 | Key-encapsulation for transport: ML-KEM-1024 (FIPS 203), security category 5 — ek 1 568 bytes, ct 1 568 bytes. Lifted from 768 on 2026-12-20 together with D11: the literal bar puts every primitive at 2^256 classical / 2^128 quantum work, and 768 (category 3) would leave the transport layer a step below the ledger. The old "1024 rejected" verdict assumed the category-1 floor. | confirmed |
| D06 | Ledger model: UTXO. | confirmed |
| D07 | Block size: exactly 128 MiB. Target interval: 600 seconds. | confirmed |
| D08 | Supply: 21 000 000 coins, initial reward 50, halving every 210 000 blocks. | provisional (revisable before genesis) |
| D09 | Outputs: a script language from the start, built on the P2PK model. Exact opcode set is open. | direction confirmed, VM open |
| D10 | Storage: append-only block files plus a hash→offset index and a persisted UTXO set written from scratch. Both goals are required: full-sync speed and auditability. No vendored database. | confirmed direction |
| D11 | "128-bit quantum security" definition: **resolved 2026-12-20 — literal Grover-halved reading.** A quantum adversary must spend at least 2^128 operations against every consensus-critical primitive, i.e. 2^256 classically. The NIST-category reading (128s passes at category 1) was rejected as answering a different question. Consequences: D04 finalises as SLH-DSA-SHAKE-256s; D05 lifts to ML-KEM-1024; the 600 s block ceiling falls from 17 084 to 4 505 signature-only inputs. | confirmed |
| D12 | Hash family: SHAKE-256 / cSHAKE256 with domain separators (`FLC/txid`, `FLC/merkle`, `FLC/pow`, `FLC/rng`). SHAKE128 is used only where FIPS 205 requires it inside SLH-DSA-SHAKE. | confirmed |
| D13 | Propagation targets: ≤1.11 s for 128 MiB at 1 Gbit/s and ≤11.04 s at 100 Mbit/s including IP/TCP overhead. A literal "one second" is impossible once headers are counted. | provisional |
| D14 | Coin unit name, network ports, DNS seeds, genesis timestamp and difficulty: open, launch-time decisions. | open |

## D11 resolution (2026-12-20)

Two readings were on the table. The NIST-category reading: category 1
means attack cost at least AES-128 key search under several metrics,
including quantum circuits at bounded depth; Grover parallelises badly
(many shallow instances), so its real cost runs above the bare
iteration count, and 128s would pass. The literal reading: work is
counted in iterations, Grover halves the exponent, and 128-bit
classical strength yields only ~64 effective quantum bits.

The literal reading was chosen because FlowCoin's stated condition is
128 bits of *quantum* security, and the category reading answers a
different question. Under it every consensus-critical primitive costs
a quantum adversary 2^128 operations — 2^256 classically — which lands
on NIST category 5 across the board: SLH-DSA-SHAKE-256s (D04) and
ML-KEM-1024 (D05).

Consequences, against FIPS 205 Table 2 and FIPS 203 Table 3:

- Signature grows 3.79×: 7 856 → 29 792 bytes; public key 32 → 64
  bytes. P2PK outputs carry 64-byte keys; the address encoding is
  revisited when the output format freezes.
- The 600 s, 128 MiB block ceiling falls from 17 084 to 4 505
  signature-only inputs (29 792 × 4 505 = 134 212 960 ≤ 134 217 728;
  the 4 524 drafted while D11 was open overshot the block by 561 280
  bytes).
- Signing does roughly double the WOTS+ work of 128s; verification
  stays far inside the 600 s budget. Both measured at implementation,
  per the SPEC §2 discipline — no numbers quoted before measurement.
- The transport KEM pays once per session handshake, so ek/ct growth
  (1 184 → 1 568 bytes each way) is invisible on the wire.

The one place the literal halving is not clean: collision search.
Grover halves *search* problems (preimage, key recovery) exactly, but
quantum collision finding (BHT) costs ~2^(n/3), so a 256-bit digest
offers ~2^85 quantum collisions with large quantum memory. Accepted:
the category-5 analyses of both standards already account for the hash
internals, and closing the gap would mean SHAKE-512 — doubling every
txid, merkle proof and address for a bound no realistic attacker
reaches. Revisit only if implementation-time analysis surprises us.

History note: the signature choice flipped across earlier attempts
(SHAKE-256s → 128s on 7 December 2026 → back to 256s now), and D05
flipped with it (1024 rejected → 768 → 1024). What makes these freezes
durable is the recorded reason: a revisit must bring a new argument,
not a mood.
