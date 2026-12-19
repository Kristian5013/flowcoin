# FlowCoin (FLC) — Design Specification

Status: draft v0.1 (2026-12-14). Items marked **[open]** are proposals that
still need a final decision.

## 1. Goals

- A Bitcoin-like UTXO proof-of-work currency that stays secure against both
  classical and quantum adversaries.
- A from-scratch C++23 implementation at the scale of Bitcoin Core: full node,
  wallet, JSON-RPC, CLI, GUI, and unit, functional, fuzz and benchmark suites.
- Every cryptographic primitive lives in this repository, is pinned with the
  consensus code, and is verified against official test vectors. No consensus
  rule depends on a system library.

## 2. Cryptographic primitives

| Purpose                  | Primitive                               | Standard        |
|--------------------------|-----------------------------------------|-----------------|
| General hashing, PoW     | SHAKE256 / cSHAKE256, 256-bit output    | FIPS 202, SP 800-185 |
| Transaction signatures   | SLH-DSA-SHAKE-128s                      | FIPS 205        |
| Mnemonic checksum / seed | SHA3-256, PBKDF2-HMAC-SHA3-512          | FIPS 202, FIPS 198-1, SP 800-132 |
| P2P key encapsulation    | ML-KEM-768                              | FIPS 203        |
| P2P AEAD                 | ChaCha20-Poly1305                       | RFC 8439        |
| Random numbers           | cSHAKE256 pool, ChaCha20 (section 2.7)  | SP 800-185, RFC 8439 |
| Node-local hash tables   | SipHash-2-4, a key per node (section 2.8) | SipHash (2012) |

### 2.1 Keccak

One Keccak-p[1600,24] core with runtime CPU dispatch. All back ends must give
bit-identical results; the test suite checks this.

| Back end | Single state                                  | Multi-state                              | Sponge absorb             |
|----------|-----------------------------------------------|------------------------------------------|---------------------------|
| generic  | lane complementing, four-round loop body      | 4×/8× scalar loop                        | state kept in registers   |
| bmi2     | all 24 rounds expanded, ANDN + RORX           | 4×/8× scalar loop                        | state kept in registers   |
| avx2     | bmi2                                          | 4-way AVX2, four-round loop body; 8 = 2×4 | bmi2                      |
| avx512   | AVX-512, one row per zmm register             | 4-way AVX-512VL, 8-way AVX-512F          | rows kept in zmm registers |

The sponge absorb fast path takes whole blocks for the rates of SHA3-256 and
SHAKE256 (17 lanes) and SHAKE128 (21 lanes). The lanes stay in registers from
one block to the next; other rates go through the plain permutation.

Round layout (all rounds expanded or a loop) is chosen by measurement, not by
habit. On the reference machine, expanding all 24 rounds is fastest for the
BMI2 code. For the generic code (no RORX, so every rotation costs a register
copy), the fully expanded version overflows the decoded-instruction cache, and
a four-round loop body is about 30% faster. The same holds, to a smaller
degree, for the 4-way AVX2 code.

Measured against XKCP at commit `79847d2` with `contrib/bench/xkcp/run.sh`.
Setup: Intel Core Ultra 9 275HX, one P-core pinned, core cycles from
perf_event, GCC 16.2. Each FlowCoin row is compared with the fastest XKCP
build for this CPU.

| Operation                         | FlowCoin       | XKCP                                   |
|-----------------------------------|----------------|----------------------------------------|
| Keccak-f[1600], BMI2              | 707 cycles     | 709 (`generic64`, `-march=native`)     |
| Keccak-f[1600], generic           | 766 cycles     | 1074 (`generic64lc`)                   |
| Keccak-f[1600] ×4, per permutation | 323 cycles     | 325 (`AVX2`)                           |
| SHAKE256, 1 MiB message           | 5.22 cycles/B  | 5.20 (`generic64`, `-march=native`)    |
| SHA3-256, 32-byte message         | 754 cycles     | 759 (`generic64`, `-march=native`)     |

Before every run the script checks that XKCP and every FlowCoin back end give
identical permutation and SHAKE256 output. The AVX-512 back end has so far
been checked only through its portable emulation build (`avx512_logic_emulated`
test). It still needs a run on AVX-512 hardware or under Intel SDE, and its
round layout has not been tuned.

### 2.2 Domain-separated hashing

Consensus hashes use cSHAKE256 with a fixed customization string per purpose
(for example `"FLC/txid"`, `"FLC/merkle"`, `"FLC/pow"`). The customization block
is absorbed once and cached, so the separation costs nothing per hash. SHA-3
family hashes are not vulnerable to length extension, so there is no double
hashing.

### 2.3 Signatures

- SLH-DSA-SHAKE-128s: public key 32 bytes, secret key 64 bytes, signature
  7,856 bytes. NIST security category 1 (128-bit classical and quantum).
  It is stateless, so reusing a key is safe.
- Pure SLH-DSA with context string `"FLC/tx/v1"`. The signed message is the
  transaction's 32-byte sighash.
- Signing is hedged (randomized) by default. Verification does not depend on
  this choice.
- **Signature deduplication:** all inputs of a transaction that spend outputs
  locked to the same public key share one signature. The sighash commits to
  every input, every spent amount and every spent script.

Implementation: the `flowcoin_slhdsa` library in `src/crypto/slhdsa/`, one
file per part of FIPS 205 (parameter set, ADRS, toInt/base_2b, the hash
functions, WOTS+, XMSS with the hypertree, FORS, and the signing and
verification entry points). Only `slhdsa.h` is public; the rest is internal
(`namespace detail`) and tested block by block, at every batch width, against
reference code that follows the FIPS 205 pseudocode literally.

XMSS and FORS trees are built level by level. This gives the same output with
no recursion and lines up independent hashes for the SIMD back ends. F, H and
PRF run as many at a time as the Keccak back end permutes in parallel: 4 with
AVX2, 8 with AVX-512, 1 on the scalar back ends. The WOTS+ keys of
neighbouring XMSS leaves are generated in lock-step, FORS leaves and tree
levels in batches, and the chains of a WOTS+ signature are spread over the
ways, longest first.

Every signature is verified before it is returned, which costs about 0.1% of
signing time. This guards against fault attacks that would otherwise leak a
one-time key used for two messages. The implementation matches OpenSSL 4.0.3
byte for byte, at every batch width: on fixed vectors in the unit tests, and
on random keys, messages and contexts through both the pure and the internal
interface.

| One core, Core Ultra 9 275HX | FlowCoin, AVX2 | FlowCoin, scalar | OpenSSL 4.0.3 |
|------------------------------|----------------|------------------|---------------|
| Key generation               | 19.8 ms        | 40.3 ms          | 51.2 ms       |
| Signing                      | 150 ms         | 304 ms           | 392 ms        |
| Verification                 | 0.15 ms        | 0.29 ms          | 0.41 ms       |

The scalar column is the BMI2 back end. The 8-way AVX-512 path is tested
(by forcing 8 ways onto the other back ends, and through the emulated
AVX-512 permutation) but not yet measured on AVX-512 hardware.

Verification time depends on the message, whose digest sets how far each
WOTS+ chain still has to run: over 40 messages, 134 to 159 µs with AVX2,
148 µs in the median.

A transaction's sighash is cSHAKE256(S = `"FLC/sighash"`) of its txid
followed by the outputs its inputs spend, in input order, each serialized
as in section 3.4. Through the txid it commits to every field but the
witnesses, and through the spent outputs to every amount and program the
inputs spend: a signer shown the outputs it spends knows the fee and which
inputs are its own without the transactions that created them, as BIP 341
allows. Every signature of a transaction signs this one message.

The witness of an input must hold, by the version of the program of the
output it spends:

- v0: one item, a signature by the program's public key, if no earlier
  input of the transaction spends an output locked to the same key, and
  no item if one does;
- v1: nothing for now: a v1 output cannot be spent until the script
  language is specified **[open]**;
- any other version: anything.

These rules need the spent outputs, so a node applies them with the
chainstate (section 3.6).

Implementation: `src/script/witness.cpp`, after the witness program
checks of Bitcoin Core's `script/interpreter.cpp`. What the checks of a
transaction share, the sighash and which inputs carry a signature, is
computed once; then each input is checked on its own, so that a node can
spread the checks over its cores as Bitcoin Core spreads its script
checks. Which inputs carry a signature comes from sorting the inputs by
key, O(n log n) for n inputs, where comparing every pair would let a
transaction of millions of inputs cost O(n²). The tests check the sighash
spelled out byte by byte against an independent cSHAKE256; signatures
made with the library under each rule, with every part of what they sign
changed; and which inputs carry a signature against a comparison of every
pair. 30 typical slips in this code were introduced one at a time, and
each was caught. The sighash of a payment takes 0.16 µs, and checking its
witness 0.05 to 0.4 µs more than verifying its signature.

### 2.4 Key encapsulation

- ML-KEM-768: encapsulation key 1,184 bytes, ciphertext 1,088 bytes, shared
  secret 32 bytes. NIST security category 3. Used only for the P2P
  handshake (section 5), with a fresh key pair per connection.
- The functions take their randomness as input (the 64-byte seed d || z,
  the 32-byte m) and are otherwise deterministic. Encapsulation checks the
  encapsulation key (FIPS 203 section 7.2) and decapsulation checks the
  decapsulation key (section 7.3) on every call. A ciphertext is never
  rejected: when it fails the re-encryption check, the result is the
  implicit rejection key J(z || c).

Implementation: the `flowcoin_mlkem` library in `src/crypto/mlkem/`, one file
per part of FIPS 203 (parameter set, arithmetic mod q, NTT, compression and
encoding, sampling, the hash functions, K-PKE, and the KEM). Only `mlkem.h`
is public. Coefficients are signed 16-bit values with lazy Montgomery and
Barrett reduction. The K products of an inner product are summed in 32 bits
and reduced once. Compression divides by q with a multiplication and a
shift; the object code contains no division instruction (KyberSlash).
Intermediate values are wiped, as FIPS 203 section 3.3 requires.

The kernels (NTT and its inverse, products in the NTT domain, rejection
sampling, the binomial noise, compression and the byte encodings) have two
back ends, chosen at run time from the CPU features like the Keccak back
ends: portable C++, and AVX2 in the `*_avx2.cpp` files, the only ones built
with `-mavx2`. Both give bit-identical results. The AVX2 code computes the
portable arithmetic sixteen lanes at a time, with the same Montgomery and
Barrett roundings and the same reduction schedule. Coefficients are in
standard order at every interface, so no other code depends on the back
end.

- NTT layers with a distance of 16 or more pair whole registers. For the
  last three, two registers exchange their 128-, 64- and 32-bit halves
  before the butterflies and exchange them back after, so the result needs
  no reordering pass.
- Products in the NTT domain use VPMADDWD, which multiplies 16-bit lanes
  and adds each pair into 32 bits. The cache of b holds b0 and γ·b1 side
  by side, so one instruction gives a0·b0 + a1·γ·b1 for eight pairs.
- Compression multiplies by ⌈2^(16+d)/q⌉ and corrects the estimate once.
- Rejection sampling turns 24 bytes into 16 candidates and moves the
  accepted ones together with a shuffle from a 256-entry table. The table
  index depends only on the matrix seed ρ, which is public.

On the reference machine the AVX2 kernels take the NTT from 1,905 to 271
cycles, its inverse from 2,174 to 272, and the inner product of two
vectors from 947 to 110.

Most of the Keccak work is sampling: the matrix takes nine SHAKE128
expansions of about three blocks each, the noise six or seven SHAKE256
calls of one block each. They run as many at a time as the Keccak back end
permutes in parallel: 4 with AVX2, 8 with AVX-512, 1 on the scalar back
ends. Every width gives the same bytes.

Secret data never decides a branch or a memory address. Where a secret
bit becomes a mask, a value barrier keeps the compiler from turning the
selection back into a branch ("clangover"). Configuring with
`-DFLOWCOIN_CT_VALGRIND=ON` makes the code mark its secrets for valgrind;
`ctest` then runs key generation, encapsulation and decapsulation (of a
valid and of a forged ciphertext) under memcheck, on every pair of Keccak
and kernel back ends and at every batch width, and fails on any branch or
memory access that depends on a secret.

Tests: all ML-KEM-768 vectors of the NIST ACVP server (key generation,
encapsulation, decapsulation with modified ciphertexts, both key checks),
pinned to a server commit and extracted by
`contrib/testgen/gen_mlkem_acvp_vectors.py`, on every back end; a chain of
1,000 key generations, encapsulations and decapsulations whose digest
matches OpenSSL 4.0.3 on every pair of back ends and at every batch width;
every building block against reference code that follows the FIPS 203
pseudocode literally, the reductions and compression exhaustively; and
every AVX2 kernel against the portable one. That last group covers the
encoders and compression on every 16-bit coefficient value, the decoders
on every value of each width and on random bytes, the modulus check with
an out-of-range value at every position, the NTT and the products on
random inputs and at the bounds of the reduction schedule, and rejection
sampling for buffer lengths up to 504 bytes and partly filled polynomials.
The tests give the kernels buffers of exactly the size they need, so
AddressSanitizer reports any access past the end.

Typical slips were introduced one at a time and each was caught: a wrong
rounding constant, a missing reduction, a swapped matrix index, a wrong
noise counter, a batch that stops before all of its ways are done. In the
AVX2 code they included a wrong twiddle factor, a wrong lane exchange, a
skipped Barrett reduction, a wrong byte order, an off-by-one bound and a
32-byte load past the end of the input (the last caught by
AddressSanitizer). Several are invisible to the end-to-end vectors,
because decryption tolerates small errors.

| One core, Core Ultra 9 275HX | FlowCoin, AVX2 | FlowCoin, scalar | OpenSSL 4.0.3 |
|------------------------------|----------------|------------------|---------------|
| Key generation               | 5.2 µs         | 11.5 µs          | 24 µs         |
| Encapsulation                | 5.3 µs         | 13.6 µs          | 15 µs         |
| Decapsulation                | 7.0 µs         | 17.2 µs          | 24 µs         |

The AVX2 column uses the AVX2 back ends for both Keccak and the kernels.
The scalar column uses the BMI2 Keccak and the portable kernels.
FlowCoin's times include the key checks of every call: the hash of the
encapsulation key alone takes 1.2 µs of each decapsulation. With the AVX2
kernels, most of the remaining time goes to Keccak: that hash and the
expansion of the matrix take 70% of an encapsulation.

### 2.5 Authenticated encryption

- AEAD_CHACHA20_POLY1305 of RFC 8439: 256-bit key, 96-bit nonce, 16-byte
  tag. Used only for P2P traffic (section 5).
- On top of it, the packet layer of BIP 324. FSChaCha20Poly1305 encrypts
  packet i under the nonce LE32(i mod 224) || LE64(i / 224) and replaces
  its key after every 224 packets with the first 32 bytes of keystream
  under the nonce LE32(0xffffffff) || LE64(number of rekeyings). FSChaCha20
  encrypts the 3-byte packet lengths as one stream and is rekeyed on the
  same schedule with the next 32 bytes of that stream. A packet that fails
  to decrypt still counts.
- Past block 2^32 - 1 the ChaCha20 block counter carries into the first
  nonce word, as in Bitcoin Core and OpenSSL.
- Decryption compares the tags in constant time and zeroes the plaintext
  of a forged packet. Each part of the plaintext may be the same memory as
  its place in the ciphertext.

Implementation: `src/crypto/chacha20`, `poly1305` and `chacha20poly1305`
(`.h` and `.cpp`), next to Keccak. The AEAD encrypts and authenticates
4 KiB at a time, so each piece is authenticated while it is still in the
L1 cache. Keystream, one-time keys and replaced keys are wiped.

ChaCha20 and Poly1305 each have two back ends, chosen at run time like the
others: portable C++, and AVX2 in the `*_avx2.cpp` files. Both give
bit-identical results.

- ChaCha20 with AVX2 computes eight blocks at a time, one state word of
  all eight per register. Rotations by 16 and 8 bits are byte shuffles.
  Three stages of unpacks and lane permutes turn the words into blocks. A
  single block goes to the scalar code, which computes it in the time of
  two of the eight; that covers the one-time key of every packet.
- Poly1305 is computed in radix 2^64 by the portable code, with 128-bit
  products. The AVX2 code uses radix 2^26 (Goll and Gueron). Four lanes
  run Horner's rule with r^4, and the last step multiplies them by r^4,
  r^3, r^2 and r. Carries are lazy. Interval arithmetic over the loop keeps
  every operand of a multiplication below 2^28 and every sum of products
  below 2^58. The powers of r are computed once per key. Below 16 blocks
  the scalar code runs.

Tests:
- Vectors: RFC 8439, and Bitcoin Core's further vectors (among them the
  counter carry into the nonce, poly1305-donna, FSChaCha20 and
  FSChaCha20Poly1305).
- The BIP 324 packet vectors, pinned to a commit of the BIPs repository
  and extracted by `contrib/testgen/gen_bip324_vectors.py`. They cover
  packets 0 to 1,024 across four rekeyings, and contents of up to
  2^24 - 1 bytes.
- All of the above on every combination of back ends.
- Every back end against a reference that follows the RFC 8439
  pseudocode, with Poly1305 in plain big-number arithmetic. This covers
  every length up to 33 blocks, random splits into pieces, and streams
  that start just before the counter wraps.
- The kernels on their own, with guard bytes around their output.
- Poly1305 at the largest accumulator, r and s.
- Tampering: every bit of short ciphertexts, the associated data, the
  nonce and the key.
- 30,000 random cases matched OpenSSL 4.0.3 on every back end: ChaCha20
  across the counter carry, Poly1305, and the AEAD in both directions,
  forgeries included.
- Under memcheck, the constant-time test runs the BIP 324 packet layer
  with secret keys and plaintext, including a forged packet, on every
  combination of back ends.
- 43 typical slips were introduced one at a time. 40 were caught. The
  other three change no result: a piece size that is not a multiple of 16
  bytes; sending a single trailing block through the eight-way code; and
  a mask in the full reduction. That mask matters only when a power of r
  falls between p and 2^130, which a random key does with probability
  about 2^-125.

| One core, Core Ultra 9 275HX, 1 MiB | FlowCoin, AVX2 | FlowCoin, scalar | OpenSSL 4.0.3 |
|-------------------------------------|----------------|------------------|---------------|
| ChaCha20                            | 1.13 cycles/B  | 5.12 cycles/B    | 0.95 cycles/B |
| Poly1305                            | 0.52 cycles/B  | 1.25 cycles/B    | 0.45 cycles/B |
| ChaCha20-Poly1305                   | 1.66 cycles/B  | 6.38 cycles/B    | 1.40 cycles/B |

At 5.2 GHz the AEAD runs at 3.1 GB/s and OpenSSL at 3.7 GB/s. A 64-byte
packet takes 0.81k cycles on either FlowCoin back end and about 0.36k
cycles with OpenSSL, whose single-block code is faster. In initial sync
each input brings about 7.9 KB, mostly its signature, whose check takes
741k cycles. Decrypting those bytes takes 13k cycles; OpenSSL would save
2k of them, about 0.3% of the checking time.

### 2.6 Mnemonic and key derivation

- 24 words (256-bit entropy), BIP-39 English word list.
- Checksum: the first 8 bits of SHA3-256(entropy).
- Seed: PBKDF2-HMAC-SHA3-512(mnemonic, `"flowcoin-mnemonic" || passphrase`),
  2^18 = 262,144 iterations, 64 bytes.
- The iteration count protects only the passphrase: the 24 words alone
  carry 256 bits of entropy. A passphrase guess is cheap to check for
  someone who holds the mnemonic. PK.seed, the first 16 bytes of a v0
  output program, comes from the seed by one cSHAKE256 call, so the check
  needs no SLH-DSA key generation (20 ms), and PBKDF2 is the whole cost of
  a guess. 2^18 iterations are 128 times the 2,048 of BIP-39, seven more
  bits for the passphrase, and take 72 ms on the reference machine, once
  per wallet creation or restore.
- SLH-DSA has no algebraic structure, so there are no public (non-hardened)
  derivations and no xpub. Child key seeds come from
  `cSHAKE256(seed || path, S = "FLC/hd")` → (SK.seed, SK.prf, PK.seed).
  Watch-only wallets import lists of addresses.

Implementation: `src/crypto/hmac_sha3` (`.h` and `.cpp`), HMAC with
SHA3-256 and SHA3-512 and PBKDF2 on top of it. The block size of HMAC is
the rate of the hash (136 and 72 bytes), as NIST specifies for SHA-3. The
two padded key blocks are hashed once per password. After that, each
PBKDF2 iteration hashes one digest behind each of them, a message whose
padding never changes, so an iteration costs two Keccak-f[1600]
permutations and little else: 1,453 cycles on the reference machine, of
which the permutations take 1,414.

Tests:
- The NIST examples of HMAC-SHA3-256 and HMAC-SHA3-512.
- 430 NIST ACVP vectors, pinned to an ACVP-Server commit and extracted by
  `contrib/testgen/gen_hmac_sha3_acvp_vectors.py`: keys of 1 to 256 bytes
  (among them exactly one block), messages of up to 128 bytes, truncated
  MACs. ACVP has no PBKDF2 vectors for SHA-3.
- PBKDF2 vectors computed with OpenSSL 4.0.3, among them the parameters of
  the seed.
- Random cases against a reference that follows FIPS 198-1 and SP 800-132
  step by step, with key and password lengths around one and two blocks.
- All of the above on every Keccak back end.
- 60,000 random cases matched OpenSSL 4.0.3: whole MACs, outputs of up to
  1,000 bytes, up to 5,000 iterations.
- Under memcheck, the constant-time test runs PBKDF2 with the password and
  the salt secret.
- 21 typical slips (a wrong pad byte, a key of exactly one block hashed, a
  padding bit in the wrong lane, one iteration too many, a little-endian
  block index, swapped inner and outer states) were introduced one at a
  time, and each was caught.

| One core, Core Ultra 9 275HX            | FlowCoin     | OpenSSL 4.0.3 |
|-----------------------------------------|--------------|---------------|
| PBKDF2-HMAC-SHA3-512, per iteration     | 1,453 cycles | 1,897 cycles  |
| Seed from a mnemonic (2^18 iterations)  | 72 ms        | 95 ms         |
| HMAC-SHA3-512, new key, 64-byte message | 2,993 cycles | 5,187 cycles  |

### 2.7 Random numbers

The RNG follows the design of Bitcoin Core's `random.h`.

- One global 256-bit state serves all randomness that matters. Each call
  hashes new entropy, the state and a counter with cSHAKE256 (S =
  `"FLC/rng"`) and squeezes the requested bytes, then the next state.
  The old state cannot be computed from the new one, so a state that
  leaks reveals no earlier output. A call may ask for any number of
  bytes; Bitcoin Core's give at most 32.
- `GetRandBytes` seeds fast: the stack pointer, 64 bits from RDRAND and
  the cycle counter. They guard against a virtual machine whose memory
  was restored or cloned.
- `GetStrongRandBytes`, for keys, adds 32 bytes from `getrandom` (the
  process aborts if they cannot be read), the event pool and a second
  timestamp.
- `RandAddPeriodic`, which the node calls once a minute, adds
  environment data that changes (clocks, resource usage, kernel
  statistics) and strengthens for 10 ms.
- The first use in a process seeds from everything: 256 bits from RDSEED
  (or RDRAND, each word the XOR of 1,024 results), all of the above, and
  environment data that rarely changes (CPU, operating system, network
  interfaces, environment variables, system files, the 16 random bytes
  the kernel gives each process), then strengthens for 100 ms.
  `RandomInit` does this at startup.
- Strengthening hashes a value drawn from the state with SHA3-512 over
  and over for the given time, mixing in the cycle counter after every
  thousand hashes: about 690,000 hashes in 100 ms on the reference
  machine. Whoever guesses a weakly seeded state must redo that work for
  each guess.
- `RandAddEvent` adds 32 bits of event data, such as a hash of a network
  message, and the low 32 bits of the cycle counter to a pool of its own
  (cSHAKE256, S = `"FLC/rng/events"`). The pool enters the state at the
  next slow seeding.
- fork(), which OpenBSD's arc4random also guards against: handlers
  registered with `pthread_atfork` hold the RNG's locks across the call
  and advance a generation counter in the child. The child's first use
  seeds from everything again, and each FastRandomContext seeded from
  the RNG reseeds itself.
- The state has memory pages of its own, locked into RAM (again in the
  child of a fork, which does not inherit locks) and left out of core
  dumps.
- `FastRandomContext` serves values that must be unpredictable but need
  not stay secret for long: salts, nonces, shuffles, timers. It is
  ChaCha20 with fast key erasure: 512 bytes of keystream at a time, of
  which the first 32 are the next key and the other 480 are handed out
  in order and wiped as they go. Its memory never holds output it has
  returned or an earlier key; Bitcoin Core's keeps one key for its
  lifetime. It seeds itself from `GetRandBytes` on first use. `RandBits`
  takes up to 32 bits from a buffered 64-bit value, `RandRange` rejects
  draws out of range, and the class is a UniformRandomBitGenerator for
  `std::shuffle` and `<random>`.
- For tests, `MakeRandDeterministicDANGEROUS` makes everything except
  `GetStrongRandBytes` return the ChaCha20 keystream under a fixed seed.

Implementation: `src/random` and `src/randomenv` (`.h` and `.cpp`), in the
utility library. `src/crypto/cpu_features` detects RDRAND and RDSEED.

Tests:
- The operating system's RNG overwrites all of its output. Outputs of the
  global RNG differ, at lengths from 0 to 10,000 bytes and across eight
  threads.
- Deterministic mode gives exactly the ChaCha20 keystream, and strong
  randomness stays real.
- A seeded FastRandomContext matches a reference built on the RFC 8439
  block function: pieces of 0 to 700 bytes, Rand64, RandBits, Rand32 and
  RandBool across refills, and Reseed.
- The memory of a FastRandomContext holds none of the output it has
  returned and none of its earlier keys.
- RandRange, RandBool and `std::shuffle` pass chi-squared tests.
- After fork(), parent and child get different output from the global
  RNG and from a context seeded before the fork. The child spends at
  least 100 ms seeding, and its page is locked again.
- The page of the state is locked and left out of core dumps, by the
  flags in `/proc/self/smaps`.
- 35 typical slips (a fork that goes unnoticed, a key or output left in
  memory, a wrong bit mask, an off-by-one in RandRange, deterministic
  output for keys, no strengthening) were introduced one at a time, and
  each was caught. Nine more change only what goes into the state, which
  no test can see from outside because the output looks random either
  way: no entropy from the operating system, no events, no RDRAND in
  fast seeding, no static environment data, one RDSEED word instead of
  four, the state not hashed or not replaced, the counter not advanced,
  and a context that reseeds at every call after a fork (slower, no less
  random).

| One core, Core Ultra 9 275HX         | Time             |
|--------------------------------------|------------------|
| `GetRandBytes`, 32 bytes             | 482 ns           |
| `GetStrongRandBytes`, 32 bytes       | 962 ns           |
| `getrandom`, 32 bytes                | 150 ns           |
| RDRAND or RDSEED, 64 bits            | 284 ns           |
| `RandAddEvent`                       | 20 ns            |
| `FastRandomContext::Rand64`          | 3.3 ns           |
| `FastRandomContext::RandRange(1000)` | 1.7 ns           |
| `FastRandomContext`, 1 MiB           | 1.35 cycles/byte |

RDRAND takes 284 of the 482 ns of `GetRandBytes`, a cost Bitcoin Core
accepts too. Code that needs many random values takes them from a
FastRandomContext, which needs no lock or system call after seeding
itself once.


### 2.8 Hash tables

The node's in-memory hash tables whose keys peers choose, first the UTXO
cache (section 4), hash their keys with SipHash-2-4 (Aumasson and
Bernstein, 2012) under a 128-bit key the node draws at random, as Bitcoin
Core does: without the key nobody can grind outpoints into one bucket and
slow every lookup. It is not a consensus hash, and no peer sees its output.

Implementation: `src/crypto/siphash.{h,cpp}`, after Bitcoin Core's, with
`SipHashUint256Extra` hashing an outpoint, a txid and an index, in one
pass. The tests check the 64 vectors of the SipHash reference as OpenSSL
4.0.3 computes them, the same messages written in pieces and in words,
and `SipHashUint256Extra` against the general hasher. 19 typical slips
were introduced one at a time, and each was caught. An outpoint hashes in
12.5 ns (65 cycles) on one core of the Core Ultra 9 275HX.

## 3. Consensus

| Parameter                  | Value                                         |
|----------------------------|-----------------------------------------------|
| Proof of work              | cSHAKE256(header, S = "FLC/pow") ≤ target     |
| Target block interval      | 600 s                                         |
| Difficulty adjustment      | ASERT, every block; half-life 2 days          |
| Maximum block size         | 128 MB (128,000,000 bytes), signatures included |
| Initial subsidy            | 50 FLC                                        |
| Halving interval           | 210,000 blocks (~4 years)                     |
| Maximum supply             | < 21,000,000 FLC                              |
| Smallest unit              | 1 FLC = 10^8 base units (unit name **[open]**) |
| Premine                    | none (fair launch); genesis output unspendable |
| Coinbase maturity          | 100 blocks                                    |
| Timestamp rules            | > median of last 11; ≤ node's clock + 2 h     |

### 3.1 Blocks (88-byte header, one Keccak block)

| Field        | Size | Notes                                            |
|--------------|------|--------------------------------------------------|
| version      | 4    |                                                  |
| prev_hash    | 32   |                                                  |
| merkle_root  | 32   | roots of the txid and wtxid trees (3.3)          |
| time         | 8    | unsigned 64-bit Unix time (no year-2106 problem) |
| bits         | 4    | compact target                                   |
| nonce        | 8    | 64-bit nonce, less extranonce rolling            |

The header fits into one SHAKE256 block (rate 136 bytes), so each nonce
attempt costs exactly one Keccak-f[1600] permutation. Miners can try 4 or 8
nonces at a time with the SIMD back ends.

All fields are little-endian. The block hash is the proof-of-work hash,
cSHAKE256(header, S = `"FLC/pow"`). Read as a big-endian number, it must
not exceed the target, which `bits` encodes as Bitcoin does (a mantissa
and a base-256 exponent). Hashes are written in hex in their natural byte
order, so the leading zeros of a block hash come first; Bitcoin reverses
its hashes for display.

A target that `bits` encodes is valid if it is not negative (the sign bit
set with a nonzero mantissa), not zero, not too large for 256 bits, and
no easier than the chain's `pow_limit` (section 3.9). A header with an
invalid target fails, whatever its hash.

A block is its header, the transaction count (CompactSize) and the
transactions, the coinbase first. Whatever the chain holds, a block must,
in this order:

1. meet its target;
2. contain the transactions its merkle_root commits to;
3. contain at least one transaction, and take no more than 128,000,000
   bytes, the header included;
4. start with a coinbase, and contain no other;
5. contain only transactions that follow the rules of section 3.2 that
   need no chain.

A block that fails rule 2 is *mutated*: its transactions were changed on
the way, and it says nothing about the block its hash names, which may be
valid. A node must not remember that hash as invalid. A block that fails
any other rule is invalid for good: the header commits to every byte of
the block, witnesses included, so no one can make a valid block look
invalid. Bitcoin's header commits to the witnesses only through the
coinbase, so Bitcoin Core must tell a block with changed witnesses apart
from an invalid one.

Implementation: `src/primitives/block.h`, `src/pow.cpp` with the 256-bit
arithmetic of `src/arith_uint256.h`, and `src/consensus/block_check.cpp`,
after Bitcoin Core's. The tests check the encoding and hash of a header
built by hand and the roots of a block, with the hashes from an
independent cSHAKE256; the arithmetic and the compact encoding against
658 vectors computed with Python's integers, Bitcoin Core's own cases
and each bound of the encoding; and each block rule at its bounds, down
to a block of exactly 128,000,000 bytes and one a byte larger. 80
typical slips in this code and the Merkle trees were introduced one at a
time, and each is caught.

On one core of a Core Ultra 9 275HX, for a full block of a coinbase and
16,000 payments like the one in section 3.2:

| Operation                                        | Time    |
|--------------------------------------------------|---------|
| Block hash (872 cycles; one permutation is 707)  | 0.17 µs |
| Read the block and hash its transactions         | 94 ms   |
| Both Merkle roots                                | 4.8 ms  |
| `CheckBlock`, the Merkle roots included          | 5.8 ms  |
| Verify the signatures (16,000 × 145 µs)          | 2.3 s   |

`CheckBlock` thus adds about 0.25% to the cost of the signatures. Hashing
four Merkle nodes at a time with AVX2 (323 cycles a permutation instead
of 707) would save about 2.5 ms a block, 0.1%, so the trees hash one
node at a time. Reading the block is mostly hashing it, since the wtxids
cover every byte, and it runs on one thread, while the signatures can be
checked on every core. One transaction at a time it took 194 ms, 8% as
much as the signatures. A block read from memory, as one is from its
file, hashes its transactions together instead, as many at a time as
the Keccak back end permutes: four with AVX2, at 2.55 cycles a byte
instead of 5.25, and eight with AVX-512. That halves the read, to 4% of
the signatures.

### 3.2 Transactions and outputs

- UTXO model. A transaction has a version (u32), inputs, outputs, a
  locktime (u64) and one witness per input. Its txid hashes everything
  but the witnesses, cSHAKE256(S = `"FLC/txid"`), so signatures cannot
  change it and nodes can prune them. Its wtxid hashes everything,
  cSHAKE256(S = `"FLC/wtxid"`).
- An input names the output it spends (txid and u32 index) and has a u32
  sequence. There is no scriptSig: what authorizes a spend is in the
  witness.
- An output has an amount (i64 in base units, 0 to 21,000,000 FLC; the
  outputs of a transaction may not add up to more either) and a program:
  a version byte and 2 to 64 bytes. A program of another length does not
  decode.
  - v0: 32-byte SLH-DSA public key (pay-to-public-key; the key is only 32 bytes).
  - v1: 32-byte script hash for multisig and timelocks (script language
    **[open]**; until it is specified, no witness can spend a v1 output).
  - A v0 or v1 program of any other length makes the transaction
    invalid. No one could spend such an output, so the rule turns a
    mistake that would burn coins into a rejected transaction.
  - Any other version can be spent by anyone, as segwit treats unknown
    witness versions. A soft fork can give it a meaning, such as another
    post-quantum signature should SLH-DSA weaken; until then, relay
    policy does not spend such outputs.
- The locktime is Bitcoin's nLockTime, 64 bits wide: below 500,000,000 a
  block height, otherwise a Unix time, with no year-2106 limit. Sequence
  numbers leave room for relative timelocks (BIP 68).
- The witness of an input is a stack of byte strings, as in segwit. A v0
  input carries one item, the signature, unless an earlier input of the
  same transaction spends an output locked to the same public key: then
  its stack is empty and that signature covers it (section 2.3). The
  inputs fix this layout, so no one can move a signature to another
  input or pad a witness.
- The coinbase, the first transaction of a block, has one input, which
  spends the null outpoint (no txid, index 0xFFFFFFFF); no other input
  may. Its locktime is the block's height, so no two coinbases have the
  same txid (Bitcoin needed BIP 34 for this). Its sequence is final
  (0xFFFFFFFF), so that locktime does not delay it. Its witness holds at
  most one item, of 1 to 100 bytes, for the miner's data, such as an
  extranonce or a pool's tag.
- Every transaction, whatever the chain holds, has at least one input and
  one output, is no larger than a block, and spends no outpoint twice.
- Addresses: bech32m with HRP `flc` (mainnet), `tflc` (testnet), `rflc`
  (regtest); section 3.10 specifies them.

Implementation: `src/primitives/transaction.h` and
`src/consensus/tx_check.cpp`, after Bitcoin Core's. A `Transaction`
cannot change once made, and it computes its txid and wtxid once. Txids
and wtxids have different types, so one cannot be passed for the other.
A program keeps its bytes inline, without a heap allocation per output.
Bitcoin Core hashes a transaction as it is read; FlowCoin does too,
except for the transactions of a block read from memory, which
`UnserializeTransactions` hashes together afterwards, with
`CSHAKE256Batch` of `src/crypto/sha3.h`, from the bytes they were read
from. A field reads only from the encoding it is written as, so those
bytes are the serialization that the hashes cover. The tests check the
encoding, txid and wtxid of a transaction built by hand, with the hashes
from an independent cSHAKE256, and every rule at its bounds, down to a
transaction of exactly 128,000,000 bytes and one a byte larger. Of
10,000 damaged encodings, every one the reader accepts is written back
byte for byte. 66 typical slips were introduced one at a time, and each
was caught.

The tests of the batch check that it gives each message the hash it has
alone, at every length up to three blocks and beyond, on every Keccak
back end and with four and eight states, and that a block read from
memory gives the transactions, hashes and errors that reading it from a
stream gives. 61 typical slips in the batch and in reading a block were
introduced one at a time. The tests catch the 51 that change a result.
Of the other 10, seven change only the speed (fewer states, a state left
idle, no batch, no reservation); the others change the size of an
allocation step, a loop bound whose last bytes the byte loop then takes,
and whether the batch wipes its states.

On one core of a Core Ultra 9 275HX, for a payment with one input and two
outputs (7,998 bytes, nearly all of it the signature):

| Operation                     | Time    |
|-------------------------------|---------|
| Read it                       | 0.09 µs |
| txid                          | 0.33 µs |
| wtxid (5.3 cycles/byte)       | 8.1 µs  |
| `CheckTransaction`            | 0.01 µs |
| Verify its SLH-DSA signature  | 145 µs  |

Hashing a transaction thus adds about 6% to the cost of checking its
signature.

### 3.3 Merkle trees

A block commits to its transactions with two trees, one over the txids
and one over the wtxids, in block order. An inner node is cSHAKE256(S =
`"FLC/merkle"`) of its two children. Each level pairs neighbours from the
left, and an odd last node moves up unchanged: the tree shape of RFC
6962. Bitcoin duplicates that node instead, which lets two different
transaction lists share a root (CVE-2012-2459). The header's merkle_root
is cSHAKE256(S = `"FLC/merkle/root"`) of the txid root followed by the
wtxid root.

- A node that prunes old signatures keeps the 32-byte wtxid root of each
  block and can still check the block's transactions against its header.
- A proof that a transaction is in a block is its txid branch plus the
  wtxid root, without signatures.
- Leaves and inner nodes are hashed under different customization
  strings, so no transaction can pass for an inner node: the weakness
  behind Bitcoin's 64-byte transactions.

Implementation: `src/consensus/merkle.cpp`. The tests check roots
against an independent cSHAKE256, the shape against RFC 6962's recursive
definition for every count of leaves up to 300, and that changing,
swapping, dropping or repeating leaves always changes the root, Bitcoin's
CVE-2012-2459 mutation included. A root costs one Keccak-f permutation
per inner node, 0.15 µs a leaf.

### 3.4 Serialization

As in Bitcoin: integers little-endian, lengths and counts as CompactSize.
Only the shortest CompactSize encoding of a value is valid, and none may
exceed 2^25, as in Bitcoin Core. A transaction is serialized as

    version (4)
    input count, then per input: txid (32), index (4), sequence (4)
    output count, then per output: amount (8), program version (1),
        program length, program
    locktime (8)
    per input: item count, then per item: length, bytes

The txid covers the bytes up to and including the locktime, the wtxid
covers all of them.

A coin of the UTXO set (`src/primitives/coin.h`) is stored the way
Bitcoin Core's coins database stores one: the amount as Core's compact
amount, the program as it is (version, length, bytes), then height * 2 +
coinbase as a varint. The compact amount moves an amount's decimal zeros
into an exponent, so 50 FLC is one byte. The varint is Core's, most
significant byte first and seven bits to a byte, so a height of 100,000
takes three bytes where a CompactSize would take five. Height and flag
share a uint32_t, so a height runs to 2^31 - 1, some forty thousand years
of blocks. A v0 coinbase of 50 FLC is 38 bytes, where an int64 amount and
a uint32_t height would take 46. Reading refuses an amount outside
MoneyRange, a code wider than a uint32_t, and a compact amount whose
decoding overflows 64 bits; Core's decoder lets that one wrap into a
second code for a smaller amount, so here every code read is the one the
encoder writes.

Implementation: `src/serialize.h`, after Bitcoin Core's, with the streams
in `src/streams.h`, `HashWriter` in `src/hash.h` and `uint256` in
`src/uint256.h`. A vector is read in pieces of at most 5 MB, so a false
length makes a node allocate no more than the data it received plus 5 MB.
The tests check exact encodings, the varint and the compact amount against
the vectors of Bitcoin Core's tests, and the refusal of non-canonical
CompactSize and bool values. Of 20,000 damaged encodings, every one the
reader accepts is written back byte for byte, so no value has two
encodings, and of 200,000 compact amount codes, every one the reader
accepts is the code its amount compresses to. 31 typical slips
in the serialization, and 25 in the varint, the compact amount and the
coin, were introduced one at a time, and each was caught.

### 3.5 Throughput and storage

A typical one-input, two-output transaction is about 8 KB, about 16,000 per
full block, or about 28 tx/s. At full capacity an archive node grows by up to
~18 GB/day. Without old signatures (witness pruning) it grows ~40× slower.

### 3.6 Rules that need the chain

A block that follows the rules of section 3.1 must also, given the chain
it extends, in this order:

1. have the bits that the difficulty adjustment (section 3.7) gives
   after its parent;
2. have a time later than its parent's median time past: the median of
   the times of the parent and the 10 blocks before it, or of all of them
   back to the genesis block if there are fewer (of an even count, the
   later of the two middle ones);
3. have a time no more than 2 hours past the node's clock;
4. contain only final transactions: a transaction is final if its
   locktime is 0, or below the block's height if it counts blocks, or
   below the parent's median time past if it counts seconds (BIP 113),
   or if all its inputs have the final sequence;
5. start with a coinbase whose locktime is the block's height.

Rules 1 to 3 need only the header. A block that fails rule 3 is not
invalid but early: it may become valid as the clock moves on, so a node
rejects it for now without remembering it as invalid, as Bitcoin Core
does. A block that fails any other rule is invalid for good.

The rules that need the outputs a block spends come with the chainstate
(section 7, step 3): every input spends an output that exists and is
unspent, and a coinbase's output only 100 or more blocks after it; no
transaction pays out more than it spends; the coinbase claims no more
than the subsidy (section 3.8) and the fees; and the witness of every
input can spend the output it spends (section 2.3).

Of the valid chains a node knows, it follows the one with the most work:
the sum over its blocks of 2^256 / (target + 1), rounded down, the
expected number of hashes to meet each block's target. A block at
mainnet's `pow_limit` is worth 0x100010001 hashes, about 2^32.

Implementation: `src/chain.cpp`, the block index after Bitcoin Core's
CBlockIndex, whose skip pointers reach any ancestor in O(log n) steps;
`src/consensus/tx_verify.cpp`, with CheckTxInputs after Bitcoin Core's;
and `src/validation.cpp`, after Bitcoin Core's ContextualCheckBlockHeader
and ContextualCheckBlock.
CheckTxInputs is the chainstate half of the rules above: every input
spends an output that exists and is unspent, refused as TX_MISSING_INPUTS
so that the mempool can hold the transaction as an orphan; a coinbase's
output (COINBASE_MATURITY, 100 blocks) is spent only after it has aged;
every amount and the sum of the inputs stay within MoneyRange; and the
inputs are worth at least the outputs (bad-txns-in-belowout). It hands
back the fee, what the inputs are worth over the outputs. A coinbase
spends no coin and passes; what it claims against the subsidy and the
fees is a block-level check. The tests check the skip list on a chain of
100,000 blocks, with Bitcoin Core's skip heights; the median time past of
one to twelve blocks out of order; the work of a block against Python's
integers; finality at the bounds of each kind of locktime; each rule at
its bounds, down to a time 2 hours and 1 second past the clock; and
CheckTxInputs at the maturity boundary, on a missing and on a spent
output, on an input of a negative amount and on an input or a sum out of
MoneyRange, on the fee it hands back, nothing included, and on a
transaction that spends one unit more than it takes in. 50 typical slips
in this code were introduced one at a time. The tests catch the 48 that
change a result; of the other two, one changes nothing, and one makes
GetAncestor take a few more steps.

### 3.7 Difficulty adjustment

Each block's target follows from its parent's height and time by ASERT,
the absolutely scheduled exponentially rising targets of Bitcoin Cash
(aserti3-2d). The schedule puts block h at the genesis block's time plus
h × 600 s. After a parent at height h with time t, the next block's
target is about

    genesis target × 2^((t − genesis time − 600 × h) / 172,800)

so each 2 days the chain falls behind the schedule double the target, and
each 2 days it runs ahead halve it. The target depends on the parent's
height and time alone, not on the blocks between it and the genesis
block, so errors do not add up from block to block. The half-life of 2
days is Bitcoin Cash's: the target follows a change in hash rate within
days, and a time set the 2 hours ahead that section 3.6 allows raises the
next block's target by only 2.9%.

In integers, as aserti3-2d computes it:

1. the schedule error e = t − genesis time − 600 × h, in seconds, clamped
   to ±(2^47 − 1);
2. the exponent e × 65536 / 172,800, rounded toward zero: e divided by
   the half-life, in 16-bit fixed point;
3. `shifts`, the exponent divided by 65536 and rounded down, and `frac`,
   the remainder, from 0 to 65535;
4. factor = 65536 + ((195,766,423,245,049 × frac + 971,821,376 × frac² +
   5,127 × frac³ + 2^47) >> 48), which is 65536 × 2^(frac / 65536)
   within 0.013%;
5. the target, genesis target × factor × 2^shifts / 2^16, rounded down;
   1 if that is 0, and `pow_limit` if it is larger.

Bitcoin Cash anchors its schedule at a block of its chain and counts from
the time of the anchor's parent. The genesis block has no parent:
FlowCoin's schedule is Bitcoin Cash's with a parent 600 s before the
genesis block, and Bitcoin Cash's test vectors apply to it unchanged.
Bitcoin Cash's times are 32 bits wide, so its schedule error stays far
below 2^47 s, which its code asserts. FlowCoin's are 64 bits wide, so it
clamps the error instead; at 2^47 s, 814 million half-lives, the target
is `pow_limit` or 1 whatever the exact error, so the clamp changes no
target.

`pow_limit` must be below 2^224, so that the genesis target times the
factor, below 2^17, fits in 256 bits. Regtest's is larger, and its
blocks all keep the genesis block's target (section 3.9).

Implementation: `src/pow.cpp`. The tests check every target of the 12
runs of aserti3-2d vectors that Bitcoin Cash Node publishes, 14,000 in
all, which `contrib/testgen/gen_asert_vectors.py` converts after
checking each with its own aserti3-2d; exact doubling and halving at whole
half-lives; the rounding toward zero; that a later parent never gets a
harder target; and the bounds of the clamp, of 256 bits and of
`pow_limit`, out to the ends of the 64-bit range of times. 24 typical
slips in this code were introduced one at a time, and each was caught.

### 3.8 Subsidy

A block's coinbase may claim the fees of its transactions and the
subsidy: 50 FLC, halved every 210,000 blocks (about 4 years) and rounded
down to a base unit. The subsidy is 1 base unit from block 6,720,000, the
32nd halving, and 0 from block 6,930,000, the 33rd, after 20,999,999.9769
FLC in all: Bitcoin's schedule. The 50 FLC of the genesis block can never
be spent (section 3.9).

Implementation: `GetBlockSubsidy` in `src/validation.cpp`, after Bitcoin
Core's. The tests check the subsidy at both ends of each of the first 70
halving intervals and, as Bitcoin Core's do, its sum over all blocks.
Three typical slips in it were introduced one at a time, and each was
caught.

### 3.9 Chains

| Parameter             | Mainnet                               | Regtest                            |
|-----------------------|---------------------------------------|------------------------------------|
| `pow_limit`           | 0x1d00ffff, about 2^32 hashes a block | 0x207fffff, about 2 hashes a block |
| Difficulty adjustment | ASERT, half-life 2 days (section 3.7) | none                               |
| Halving interval      | 210,000 blocks                        | 150 blocks                         |
| Genesis block bits    | 0x1d00ffff **[open]**                 | 0x207fffff                         |
| Genesis block nonce   | 1,081,035,233                         | 1                                  |
| Message start         | 26 62 36 89 **[open]**                | 83 bd 02 d3                        |

Both genesis blocks have version 1, a prev_hash of zero and the time
1,797,379,200 (2026-12-16 00:00:00 UTC) **[open]**. Their one
transaction is a coinbase of version 1, as section 3.2 describes: it
spends the null outpoint with the final sequence, has locktime 0, its
height, and the witness item "FlowCoin genesis block (provisional)" (36
bytes), and pays 50 FLC to the v0 program of 32 zero bytes, a public key
whose secret key no one can find. Their hashes and Merkle root are

    mainnet      00000000d556e85349094be0273b25804a7f026a87bc54ebe71c6448a579b2ba
    regtest      223ea2d98b7ffa951535b54b0ae358d791e51b7c100339b4c3417dd2d85234db
    merkle_root  bf3f013626f6c5ded30bbc6af5e669de85613b88f55ebb18da2438f5f596e76b

The genesis block's time and mainnet's starting difficulty, its bits, are
chosen at the launch, and the genesis block is mined again then. The
message start, which begins each record of the block files (section 4)
and will name the chain on the network, is provisional too: the first four
bytes of cSHAKE256(S = `"FLC/magic"`) of the chain's name, "main" and
"regtest" ("test" gives 2a 72 44 84, for the testnet to come), fixed at the
launch together with the ports. Bitcoin Core picks bytes that are not ASCII
for a protocol read in the clear; FlowCoin's transport is encrypted
(section 5), so the derivation needs no such tweak. A public
testnet, with parameters of its own, comes with step 6 of section 7.

Implementation: `src/kernel/chainparams.cpp`, after Bitcoin Core's. The
tests build each genesis block byte for byte from this section, hash it
with an independent cSHAKE256, and check that it follows the rules of
section 3.1 and anchors the schedule of section 3.7; the message starts
are checked against their derivation, which a Keccak written in Python from
SP 800-185 confirms. Ten typical slips in the parameters were introduced
one at a time, and each was caught.

### 3.10 Addresses

- An address is the Bech32m encoding (BIP 350) of a witness program under
  the human-readable part of its chain: `flc` for mainnet, `tflc` for
  testnet and `rflc` for regtest (section 3.2). It is an encoding, not a
  consensus rule; what a program means is the witness rules' (section 2.3),
  and an address decodes to any program the format holds.
- The encoding: the witness version as a single 5-bit value, the program
  regrouped from 8 to 5 bits, and a 6-character Bech32m checksum, the
  constant 0x2bc830a3 that BIP 350 puts in place of Bech32's 1. FlowCoin has
  no Bech32 legacy, so every address, a version 0 included, is Bech32m.
- An address holds a version 0 to 16, the range BIP 350 assigns. A version 0
  program is a pay-to-public-key of 32 bytes and a version 1 a script hash;
  2 to 16 are reserved for the signature schemes a soft fork may add. A
  program of version 17 to 255 is valid but has no address; the 5-bit field
  holds up to 31, so raising this bound needs no fork.
- The program is 2 to 64 bytes, the range of section 3.2. The address layer
  does not judge it: a version 0 of 2 bytes encodes and decodes, though no
  witness spends it.
- FlowCoin sets its own length limit, 115 characters, the longest address
  any of its human-readable parts allows: 4 for the part, 1 for the
  separator, 1 for the version, 103 for a 64-byte program and 6 for the
  checksum. BIP 173 limits a string to 90, which covers Bitcoin's programs
  of at most 40 bytes; FlowCoin keeps its whole 2 to 64 byte range
  addressable instead. The checksum is the same BCH code either way: it
  detects up to 4 errors within a window of 89 characters and up to 3 within
  1023, and BIP 352 already encodes silent payments to 1023 with it. The
  addresses of the 32-byte programs, a version 0 key and a version 1 script
  hash, carry 59 characters of data and sit well inside that window, so
  every four-error pattern in one is detected; the weakening to three errors
  falls only on the addresses of the longest programs, which run past 89
  characters. The limit is an encoding choice, and it changes without a fork.
- Decoding accepts a string of one case in either case: the BIP 173
  reference lowercases it, so an upper-case address, as a QR code holds one,
  is the address of its lower-case form. A mixed case is not an address. The
  human-readable part must be the chain's and the checksum must be a
  Bech32m one.
- The address of the genesis output and of a script hash, from the test
  vectors:

      v0  flc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2gd2u7
      v1  flc1pq5jyxc5p5zlaalgu8dd8nx9h6m63gv6jwxg2lnhdps4556vg5lrqrpasrp

Implementation: `src/bech32.{h,cpp}`, the codec after Bitcoin Core's, and
`src/script/address.{h,cpp}`, the addresses. The tests check the codec
against the valid and invalid vectors of BIP 350 and against the Bech32
checksum of BIP 173, the convertbits at their padding, the case rules and
the length limit, and the addresses by round-tripping every program at the
bounds of the version and of the program on all three chains and against the
vectors of `src/test/data/bech32m_vectors.txt`, which
`contrib/testgen/gen_bech32m_vectors.py` writes from a Python Bech32m that
checks itself against the BIP first. 13 typical slips in the codec and the
addresses were introduced one at a time, and each was caught.

## 4. Storage

- Raw blocks in append-only files `blocks/blkNNNNN.dat` of up to 1 GiB, undo data in
  `revNNNNN.dat`, masked with the key in `blocks/xor.dat`.
- Block index and UTXO set (chainstate) in LevelDB, vendored and pinned in the
  repository. In-memory UTXO cache with batched flushes.

The pin is `src/leveldb`: a snapshot of the copy Bitcoin Core itself vendors,
bitcoin-core/leveldb-subtree at `e267773` on its `bitcoin-fork` branch, minus
`.github` and `.gitignore`. It keeps its own license and style, the lint leaves
it alone, and its CMake builds the library with its tests, benchmarks and
install turned off.

The chainstate reaches LevelDB only through `src/dbwrapper.{h,cpp}`, after
Bitcoin Core's dbwrapper and narrowed to what the chainstate needs. A
`DBWrapper`'s constructor opens the database and throws `DBError` when it
cannot; there is no Close, so a database lives exactly as long as the wrapper
that holds it. The wrapper is not moved either: move assignment would close
the target's database under its live iterators, and Bitcoin Core keeps its
wrapper in a unique_ptr rather than moving it. A move-only `DBBatch`
accumulates writes and the wrapper applies one with `WriteBatch`; a batch
holds no reference to a database, so it outlives the wrapper it was made
for. A batch can be cleared and sized, so the UTXO cache flushes in pieces
and reuses it, and `WriteBatch` takes a flag that pushes the write through to
stable storage first, as the block index will need. The database opens with a
bloom filter of ten bits per key, a block cache the wrapper owns, and a 32 MiB
maximum table file; each is a knob in `Options`, and `Options::ForCache` gives
the memory meant for a database half to the block cache and a quarter to the
write buffer, of which LevelDB may hold two, as Bitcoin Core does.
`EstimateSize` is LevelDB's estimate of the bytes a range of keys takes in its
tables. A
`DBIterator`'s keys and values are views into the iterator, and an iterator
borrows the database, so it must be destroyed before the wrapper or LevelDB
trips an assert on the way down. LevelDB's `Status` and `Slice` stay behind the
wrapper, and the chainstate works with `bool`, `string_view` and `DBError`.

`Read` returns false for a missing key and throws `DBError` for anything else —
a read that fails, a block whose checksum no longer matches the data on disk,
or a table that has gone missing — so a coin the database could not read is
never mistaken for a spent one. A missing key is LevelDB's `NotFound` with no
message; a vanished table is a `NotFound` carrying the path, and only the empty
one is a false. Reads and iterators verify their checksums, as Bitcoin Core's
do. `Write`, `Erase` and `WriteBatch` throw the same way, and so does an
iterator's Seek, Next and Prev when a block read fails — LevelDB's iterator
would otherwise record the error and skip the block, passing a rotted key over
in silence. Compression is none whatever the build machine has, LevelDB's CMake
is pinned to build without snappy, crc32c or tcmalloc, and LevelDB builds with
RTTI on, which the sanitizers' vptr check needs in order to link.

A database opened with `obfuscate` masks its values, as Bitcoin Core masks its
chainstate's. One found empty draws a random 8-byte key and writes it,
unmasked, under Bitcoin Core's record: the string "\0obfuscate_key" with its
length before it, holding the key with its length before it. Every value
written after is XORed with the key, repeated from the value's first byte, and
unmasked as it is read, by `Read` or by an iterator; keys are not masked, so
the records sort as they would without it. A database that has the record is
read with its key whether `obfuscate` is asked for or not, as in Bitcoin Core,
and a record that is not the length 8 followed by eight bytes is a `DBError`.
Bitcoin Core leaves a database that holds data but no key unmasked, as its chainstates
from before the key were; FlowCoin has none such to keep, and refuses one with
`DBError`. A batch takes the key of the database it is made for and masks the
values as they are put into it, so `WriteBatch` throws `std::logic_error` for a
batch made for a database with another key, or made for none and given to one
that has a key. The key lies next to the data, so the mask keeps nothing from
anyone who can read the directory: it is there so that bytes from the chain,
which anyone can choose, do not lie on disk as they came, for a virus scanner
to find a signature in and quarantine a file of the node's. The XOR is
`Obfuscation`, which takes eight bytes at a time and the position in its stream
at which a piece starts, so that a stream masked in pieces is the stream
masked at once.

LevelDB maps up to 1,000 tables into memory, about 33 GB at 32 MiB a table,
and keeps no mapped block in its block cache, which therefore serves only the
tables past those. Every read of a coin parses its 4 KiB block again and,
checked, hashes all of it again with the software CRC32C that LevelDB uses
while HAVE_CRC32C is off. On one core of the Core Ultra 9 275HX the CRC takes
0.61 µs a block (6.7 GB/s), and a coin read from a table in the page cache
takes about 1.6 µs checked and 0.95 µs not: the check is 40% of the read. A
read that goes to the disk costs far more, and the share only falls. Even a
free CRC would save at most 0.65 µs a coin, 10 ms in a full block whose
16,000 inputs all miss the coins cache, against 2.3 s of signatures and 94 ms
of reading the block on one thread (section 3.1). The CRC therefore stays in
software. bench_flowcoin measures the CRC,
a coin read through `CoinsViewDB`, and a read through LevelDB with the check
and without it.

Implementation: `src/dbwrapper.{h,cpp}` and `src/util/obfuscation.h`.
`src/test/dbwrapper_tests.cpp` constructs and opens, reads and writes,
batches, erases, clears and sizes a batch and writes one in sync, iterates
forward, back and by seek, keeps binary keys whole, reopens, opens with the
bloom filter and block cache turned off, sizes the options from a cache and
estimates the size of a range, and fails a read on data rotted under it, an
iteration on a rotted block, a read of a table removed from under an open
database, and a write into the database's own removed directory. Those
failures do not depend on file permissions, so they happen under root and in
CI exactly as they do under a user. It checks the masking on disk byte for
byte: the key record, and values written alone and in a batch, which reads and
iterators give back plain, as they do after a reopen without `obfuscate`; and
it refuses a database with data but no key, a key record cut short or with the
wrong length, and a batch made for another key or for none. 36 typical slips
in the wrapper were introduced one at a time, and each was caught.
`src/test/obfuscation_tests.cpp` checks `Obfuscation` against a byte-by-byte
XOR at every offset into the key and at lengths across the word boundaries,
and a stream masked in pieces at their offsets against the stream masked at
once; 5 typical slips in it were introduced one at a time, and each was
caught.

The UTXO set is read and changed through views, after Bitcoin Core's
coins.h. A `CoinsViewCache` sits over another view, a cache or the database,
and keeps the coins it has read or changed in a hash map keyed by outpoint
under SipHash (section 2.8). An entry is DIRTY when the view beneath may not
know of it, and FRESH when the view beneath holds no unspent coin there, so
that spending a FRESH coin simply forgets it: a coin created and spent
between two flushes never reaches the database. `Flush` writes the dirty
entries down and empties the cache, bucket array and all; `Sync` writes them
down and keeps the unspent coins, now clean, as Bitcoin Core's does. A coin
the view beneath does not have leaves no entry, so a spent entry is always a
spend not yet written down.

Outpoints are unique in FlowCoin, as the coinbase's locktime is its height
(sections 3.2 and 3.6), so no block ever adds a coin over an unspent one,
where Bitcoin Core has to allow it for the duplicate coinbases BIP 30 lets
stand. `AddCoin` therefore does not read the view beneath, and a new coin is
FRESH, unless it comes back over a spend that has not been written down, as
when a reorganization disconnects the block that spent it: the old coin may
still be unspent beneath, so the new one is only DIRTY. The one exception is
a block taken back over the coins a flush cut short left behind, below:
`AddCoin` then takes `possible_overwrite`, as Bitcoin Core's does, replaces
a coin that may be there, in the cache or beneath it, and never makes the
new one FRESH. Without it, a coin added over an unspent one in the same
cache, and a FRESH coin written into a parent that holds it unspent, throw
`std::logic_error`: each is a bug, never an outcome of consensus. The
cache's memory is its map's nodes and bucket array, each counted as
glibc's malloc takes it: an 8-byte header, in steps of 16, at least
32, as `malloc_usable_size` shows on glibc 2.44. Bitcoin Core's formula
counts 16 bytes more for half the sizes. A coin's program is held inline, so
a coin is one node of 144 bytes, 160 with malloc's share, and allocates
nothing of its own. Bitcoin Core allocates the nodes from a pool, which
saves malloc's share; that is worth measuring once a chain can be synced.

Implementation: `src/coins.{h,cpp}` and `src/memusage.h`.
`src/test/coins_tests.cpp` checks what a spend, an add and a write into a
parent leave behind, from every state the entries can be in, in tables after
Bitcoin Core's coins_tests; that a coin created and spent between flushes
never reaches the view beneath; what Flush, Sync and Uncache keep; the memory
estimate; and adding a transaction's outputs and checking its inputs. A
simulation runs 40,000 random adds, spends, reads, uncaches, flushes and
syncs on a stack of up to four caches against a reference map of the UTXO
set: every view on top agrees with the reference, and once everything is
flushed the view at the bottom holds exactly it, with no FRESH coin ever
written over one it holds. 46 typical slips in the cache were introduced one
at a time, and each was caught.

The coins database, `CoinsViewDB`, is the view at the bottom, after Bitcoin
Core's txdb and with its records: a coin under 'C', the txid and the index as
a varint, holding the coin as section 3.4 serializes it, and under 'B' the
block whose UTXO set the database holds. A flush is written in batches of
about 16 MiB, Bitcoin Core's default, so that a flush of millions of coins is
not one write held in memory. LevelDB applies each batch atomically but not a
flush as a whole, so the first batch erases 'B' and writes under 'H' the block
the flush moves to and the block it moves from, and the last batch writes 'B'
again and erases 'H'. A flush cut short, by a crash or a failed write, leaves
the database at no best block, with the coins of the two blocks mixed. The
next flush must then go to the same block, and it keeps the block the first
one moved from, should it be cut short as well; a flush to another block
throws `std::logic_error`. Bringing such a database to its block is
ReplayBlocks, below. A record that does not parse is a `DBError`, as a read
that fails is; Bitcoin Core's wrapper reads such a record as an absent key.
Batches are written without sync, as in Bitcoin Core, and the values are
masked, as Bitcoin Core masks its chainstate's: the coins database opens with
`obfuscate` whatever options it is given, so a new one draws its key, and one
that holds data but no key is refused.

Implementation: `src/txdb.{h,cpp}`. `src/test/txdb_tests.cpp` checks the
records on disk byte for byte, unmasked with the key the database drew, and
that a database with data but no key does not open; reading, writing and
spending coins, directly
and through a cache; a flush in 4 KiB batches, with the database between any
two of them at no best block and naming the two blocks; a flush cut short,
which survives a reopen, refuses a flush to another block, is cut short again
and still moves from the same block, and then finishes with exactly the coins
of the new block; records and keys that do not parse; the cursor, which visits
every coin and nothing else; the size estimate, which leaves out what sorts
next to the coins; and 20,000 random adds, spends and reads through a cache
over the database, flushed and synced in 1 KiB batches and reopened more than
a hundred times, against a reference map. 31 typical slips in the database
were introduced one at a time, and each was caught.

Undo data, after Bitcoin Core's undo.h, is what disconnecting a block needs
to put the UTXO set back: for each of its transactions but the coinbase, the
coins it spent, in the order of its inputs, each as the coins database holds
it, so that a coin comes back with its height and coinbase flag. Bitcoin Core
writes a version byte that no longer means anything before each coin;
FlowCoin has nothing to stay compatible with and leaves it out, so the spent
coin of a 50 FLC coinbase takes 38 bytes. `UpdateCoins` applies a
transaction to a cache: it spends the inputs into the undo data and adds the
outputs.

Implementation: `src/undo.h`, and `UpdateCoins` in `src/coins.{h,cpp}`.
`src/test/undo_tests.cpp` checks the bytes of a transaction's and a block's
undo data; that undo data cut short, or holding a coin above MAX_MONEY, does
not parse; what UpdateCoins spends, records and adds, and that it throws on
an input that is not an unspent coin; and ten blocks of random transactions
applied to a UTXO set and taken off again with nothing but their undo data,
read back from its bytes, which gives back the set exactly. 5 typical slips
in UpdateCoins were introduced one at a time, and each was caught.

ConnectBlock and DisconnectBlock, after Bitcoin Core's, apply a block to
the UTXO set and take it back off. ConnectBlock checks the block again
with CheckBlock, as Core does: a block read back from the block files is
guarded against damage there only by its header's hash and by the merkle
root, so a damaged one comes out BLOCK_MUTATED, which says nothing about
the block its hash names. It then checks each transaction's inputs with
CheckTxInputs, verifies their witnesses over the coins they spend, spends
the inputs into the undo data and adds the outputs through UpdateCoins, a
coinbase spending nothing, and refuses fees that add up past MoneyRange
and a coinbase that claims more than the subsidy and the fees. It does
not run ContextualCheckBlock again, as Core's does not. The block must be
the one its index names, and the cache must stand at its parent, at no
block for the genesis block: either mistake is the caller's, a
`std::logic_error`. The genesis block's coinbase is never spent (section
3.8), so connecting the genesis block only moves the cache's best block.
On a failure the cache is left half applied, as in Core: the caller
applies a block into a temporary cache over the main one.
Checking a full block again costs the 5.8 ms of CheckBlock (section
3.1), 0.25% of verifying its signatures, so FlowCoin has no counterpart of
Core's fChecked, which skips the check for a block checked once.

DisconnectBlock takes back the coins the block's transactions created and
puts back the ones they spent, from the undo data, in the reverse of the
order they spent them, and moves the cache's best block back to the
parent. It returns Core's DisconnectResult: OK; UNCLEAN for a coin that is
missing, not the one expected in its output, height or coinbase flag, or
already there; or FAILED for undo data that disagrees in size with the
block. UNCLEAN is what ReplayBlocks relies on when it takes blocks back
over the coins a flush cut short left in the database. A coin already
there is looked for beneath the cache too, as Core's HaveCoin does, and
the coin put back replaces it through `possible_overwrite`, never FRESH:
were it FRESH, a later spend would forget it in the cache while the
database still held the old coin, and a spent coin would come back to
life. The genesis block is never disconnected.

Implementation: `src/validation.{h,cpp}`, as in Bitcoin Core, and
`src/test/validation_block_tests.cpp`, on mined regtest blocks. The tests
check a block whose payment spends two coins to two outputs, applied to a
UTXO set and taken back off it, with the set exactly as it was; a chain of
transactions within one block, and a coin spent twice; the coinbase at the
subsidy and the fees and one unit over, at heights 1, 149 and 150, where
regtest halves the subsidy; a coinbase's output spent at 99 and at 100
blocks deep; fees that add up past MoneyRange; a signature over the coins
spent, one over a coin worth one unit more, and bytes that are no
signature; a block whose transactions are not the ones its header commits
to; the genesis block; each of the caller's mistakes; undo data of the
wrong size; each UNCLEAN case; and a block taken back over a database that
a flush cut short, with the coin the block spent still unspent there,
beneath the cache or read into it already, then connected again and
flushed, which leaves that coin spent in the database. 48 typical slips in
ConnectBlock, DisconnectBlock and AddCoin's overwrite were introduced one
at a time, and each was caught.

ReplayBlocks, after Bitcoin Core's, brings a coins database that a flush
cut short to the block the flush moved to. The database names that block
and the block the flush moved from, null for a first flush. ReplayBlocks
takes the blocks from the old block down to the last block the two share
back off, with DisconnectBlock and their undo data, and rolls those from
there up to the new block forward, as Core's RollforwardBlock does: it
spends a block's inputs where they are still unspent and adds its outputs
through AddCoins with `check_for_overwrite`, which puts a coin over one
already there, in the cache or in the database, rather than refuse it, and
does not make it FRESH. A coin written or erased twice is written or erased
once, so each block leaves the coins as they were before it or after it,
whatever part of it the flush wrote, and the database ends with the UTXO
set of the new block, flushed to it. The blocks are not checked again, as
in Core: each was connected once. The last block the two share comes from
LastCommonAncestor, after Core's, in `src/chain.cpp`. Where Core logs a
failure and returns false, ReplayBlocks throws, as FlowCoin's block files
and databases do: a head block the block index does not hold, or heads that
are not two, as a `DBError`; undo data that disagrees in size with its
block as a `BlockFileError`, as a block or undo data that cannot be read.
The database is left as it was, to be replayed once the block index or the
files are put right, and a replay cut short in turn leaves the same two
heads and is run again.

Implementation: `src/validation.{h,cpp}`, and
`src/test/validation_replay_tests.cpp`, on mined regtest blocks kept in a
block manager with their undo data: 100 blocks of coinbases, two more, and
two branches off the last, of four and five blocks, that spend coins made
before the fork, in an earlier block of the branch and in the same block,
some on both branches and some on one, and a payment of two coins. A flush
that moves the database forward, from one branch to the other and back,
back to the fork, from the genesis block and from nothing is cut short
after each coin it writes, and the replay ends with exactly the UTXO set of
the block the flush moved to, without sending a FRESH coin over one the
database holds; a replay cut short at each point and run again ends there
too; a database at a block, or new, is left alone, even by an empty block
index; and each failure throws and leaves the database as it was.
`src/test/chain_tests.cpp` checks LastCommonAncestor on branches off a
chain of 1,000 blocks and on pairs at random against stepping back a parent
at a time, and `src/test/coins_tests.cpp` AddCoins's overwrite. 38 typical
slips in ReplayBlocks, RollforwardBlock, AddCoins's overwrite and
LastCommonAncestor were introduced one at a time. The tests catch the 37
that change a result; the other one, a coinbase's input spent in the roll
forward, changes nothing, for that input spends no coin.

The blocks and their undo data are stored in flat files, after Bitcoin
Core's flatfile.h. A `FlatFileSeq` names the files of one sequence by a
prefix and a number of at least five digits, grows a file in whole chunks
ahead of its data, so that a file appended to a block at a time is laid out
in one piece, and cuts it back to its data when it is finalized. A file
grows only if the disk keeps 50 MiB free besides, as in Bitcoin Core.
Bitcoin Core writes the zeros out when posix_fallocate fails; FlowCoin does
not, since glibc already writes them where a file system cannot allocate,
so the failure is a real one, out of space or past the largest file, and
the zeros would only fill the disk. `AutoFile`, after Bitcoin Core's, reads
and writes a file through stdio and masks each byte with `Obfuscation` by
its position in the file, so that a file is masked the same whatever pieces
it is written and read in. It takes the position from the file it is handed
and follows it through reads, writes, skips and seeks, and it refuses to
mask where the position cannot be known, as on a pipe. A sequence holds its
key, so its files are not opened without it.

Implementation: `src/flatfile.{h,cpp}`, `AutoFile` in
`src/streams.{h,cpp}`, and `src/util/fs_helpers.{h,cpp}`.
`src/test/streams_tests.cpp` checks a file masked by position against a
byte-by-byte reference, through writes longer than the buffer a masked
write goes through, reads from the position a file was opened at, skips,
and seeks from each origin; a pipe, which is not masked; committing and
cutting a file; and the failures of a null file, a read past the end and a
write to a file opened for reading. `src/test/flatfile_tests.cpp` checks,
after Bitcoin Core's flatfile_tests, the names of the files, opening them
to write and to read at a position, data masked through a sequence,
growing a file in chunks and running out of space, cutting a file back on
a flush, and the 50 MiB kept free. 34 typical slips in this code were
introduced one at a time, and each was caught.

The block files hold the blocks as they arrive, after Bitcoin Core's
BlockManager: a block is appended to the last file, or to the next one when
it would bring the file to 1 GiB, and its undo data, once the block is
connected, to the undo file of the same number. Bitcoin Core's files of 128
MiB were made for blocks of 4 MB and would hold one full FlowCoin block; a
file of 1 GiB holds eight, so that a chain at full capacity adds 18 block
files a day, about 6,600 a year, instead of 144 a day, and as many undo
files. The files grow in Bitcoin Core's chunks, 16 MiB for blocks and 1 MiB
for undo data. Each record is the chain's message start (section 3.9), the
length of the data as 4 bytes, and the data, as in Bitcoin Core; an undo
record ends with cSHAKE256(S = `"FLC/undo"`) of the parent block's hash and
the undo data, where Bitcoin Core has double SHA-256, so that undo data read
back for another block than it was written for does not check out. A block
file left behind is cut back to its data, and its undo file with it when the
undo data has kept up; blocks may arrive ahead of their connection, and an
undo file that lags is cut back once the undo data of its file's last block
is in.

All of it is masked with an 8-byte key, as Bitcoin Core masks its block
files since version 28. A new blocks directory draws a random key, or the
key of zeros when masking is turned off, and keeps it in `blocks/xor.dat`,
committed to disk with its directory entry; a key that masks cannot be
turned off later. Bitcoin Core takes a directory that holds files but no
`xor.dat` for one from before its key, and leaves it unmasked; FlowCoin has
no such directories, since block files without their key cannot be read,
and refuses one, as it refuses a coins database with data but no key.

A record is read back only as it was written. Its position must leave room
for its header, it must start with the chain's message start, and its
length must stay within the largest block and within its file, checked
before anything is allocated for it, so that a rotted length fails rather
than asks for gigabytes. A block must take up its record to the byte, which
Bitcoin Core does not check, meet its target and, when asked, have the hash
expected; undo data must match its checksum and take up its record to the
byte. A failure is a `BlockFileError` that names its reason, where Bitcoin
Core logs the reason and returns false. Reads run on any thread: ReadRawBlock
and ReadBlockUndo read into buffers of their own, and ReadBlock takes the
manager's spare buffer from a slot under its own small mutex, reads and
parses without the lock, and puts the buffer back if it is the larger, so a
block is read without cs_main, as Bitcoin Core's is — a peer's block, an RPC
call, the index thread — and a second reader that finds the slot empty simply
allocates its own buffer. Writes and flushes are serialized by the caller, as
cs_main serializes them in Bitcoin Core.

On the core of section 3.1, with the files in memory, a full block takes
about 0.12 s to write to its file and 68 ms to read back raw, as for a
peer; read back with its transactions parsed and checked it takes 118 ms,
about 23 ms more than the parse alone, under 3% of its signatures. About
40 ms of the raw read is the kernel handing over, zeroed, the 128 MB that
the record is read into, which is never the memory the last read freed,
since glibc mmaps anything past its 32 MiB threshold afresh. ReadBlock does
not pay it: it reads into a buffer the manager keeps and reuses, grown to
the largest block read and kept at that capacity. ReadRawBlock hands its
buffer to the caller and so allocates its own.

Implementation: `src/node/blockstorage.{h,cpp}`, and the message starts in
`src/kernel/chainparams.cpp`. `src/test/blockstorage_tests.cpp` checks,
after Bitcoin Core's blockmanager_tests, the key in `xor.dat`, drawn, kept,
turned off, refused when it is not 8 bytes, and missing next to other
files; the block and undo records byte for byte, masked by position; each
read failure above by its reason, a length beyond the largest block in a
file grown sparse past it included; the move to the next file at the limit,
a block larger than a file, and the cutting back of the files left behind,
with the undo data keeping up and lagging; that reading a big block, then a
small one, then a big one again, each comes back whole from the buffer the
manager reuses; that several threads reading different blocks at once each
come back whole, the buffer going through its slot under the mutex; and
flushing. 42 typical slips in this code were introduced one at a time, and
each was caught.

The block index database, `blocks/index`, holds Bitcoin Core's records:

| Key                            | Value                                          |
|--------------------------------|------------------------------------------------|
| `b`, a block's hash            | the block's record                             |
| `f`, a file's number (4 bytes) | what the block file and its undo file hold     |
| `l`                            | the number of the last block file (4 bytes)    |
| `R`                            | `1`, while a reindex is under way              |
| `F`, a flag's name             | `1` or `0`, such as for `prunedblockfiles`     |

What a file holds is, as in Bitcoin Core, its count of blocks, the bytes
used in the block file and in the undo file, and the first and last heights
and times of its blocks, each a varint. A block's record is, as in Bitcoin
Core, the version of the client that wrote it, the block's height, status
and count of transactions as varints; the file, when the block or its undo
data is on disk, and the position of each that is, as varints; and the
header, the parent by its hash. The version is the client's, ten thousand
times the major version plus a hundred times the minor plus the patch, 100
for 0.1.0, as in Bitcoin Core; Bitcoin Core now writes a fixed 259900
there, the last version it wrote, and never reads it. FlowCoin writes its
own, so that a later format can tell records apart, and reads it without a
check. The status flags have Bitcoin Core's values, without its
BLOCK_OPT_WITNESS (128), which means nothing where every block has its
witnesses. As Bitcoin Core now does, a failure marks the failed block and
every descendant `BLOCK_FAILED_VALID`; `BLOCK_FAILED_CHILD` (64), which
Core once set on the descendants, is unused and read as
`BLOCK_FAILED_VALID`.

The database is not masked, as in Bitcoin Core: it holds headers, counts
and positions, nothing a transaction chose, which is what the masking of
the chainstate and the block files keeps from antivirus scanners. What the
files hold, the last file and the blocks are written in one batch, synced
to disk. A load reads every block record and refuses one that does not
parse to the byte, lies under another hash than its header's, has a status
flag or validity level Bitcoin Core does not have, or fails its proof of
work, where Bitcoin Core checks only the proof of work; a flag other than
`1` or `0` is refused too.
Each refusal is a `DBError` that names its reason.

Implementation: `BlockTreeDB` in `src/node/blockstorage.{h,cpp}`, the
status, positions and `DiskBlockIndex` in `src/chain.{h,cpp}`, and
`src/clientversion.h`. `src/test/chain_tests.cpp` checks the status and
positions, and the record byte for byte against varints computed in Python;
`src/test/blocktreedb_tests.cpp` checks the records in LevelDB byte for
byte, unmasked though masking is asked for, each refusal above by its
reason, and the index loaded back field by field with its links. 50
typical slips in this code were introduced one at a time, and each was
caught.

The node keeps the block index in memory, every block under its hash, as
Bitcoin Core's `BlockManager` does. The hash table hashes a block hash to
eight of its bytes: Bitcoin Core takes the first eight, the low ones in its
byte order, and FlowCoin the last, since its hashes compare as big-endian
numbers and proof of work zeros the first. A header is added under its
parent, which must be there unless it is the genesis block, one higher,
with the chain's work and latest time so far, at `BLOCK_VALID_TREE`. The
blocks and files changed since the last write go to the database with the
next, in one synced batch; before the first block the last file is file 0,
with nothing in it, as in Bitcoin Core.

The block index and the `BlockManager` are kept under `cs_main`, after
Bitcoin Core: the index map, the block tree database and the cursor, and a
`BlockIndex`'s status, file, the positions of its data and undo, and its
transaction counts, are guarded by it. The methods that read or change them
carry `EXCLUSIVE_LOCKS_REQUIRED(cs_main)` and assert it under
`DEBUG_LOCKORDER`. The `ReadBlock` and `ReadBlockUndo` overloads that take an
index take `cs_main` for the position from the index and read the block and
its undo data without it, as the index thread and a peer do.

A load reads every block, then goes through them in height order: it works
out each block's chain work, latest time and count of the chain's
transactions, sets its skip pointer, and marks a block under a failed one
`BLOCK_FAILED_VALID`, as it does one marked `BLOCK_FAILED_CHILD`, which
loses that flag, either change written back with the next write, as Bitcoin
Core does. Where Bitcoin Core checks only that the heights leave no gap, it
refuses a block whose header, rebuilt from the index, does not hash to its
key, which is how a parent with no record of its own shows, a block without
a parent that is not this chain's genesis block, a height that does not
follow the parent's, and a block in a file past the last; and, as Bitcoin
Core does, a block file that holds blocks and is missing. Blocks then go on
in the last file, where they stopped.

Implementation: `BlockManager` in `src/node/blockstorage.{h,cpp}`.
`src/test/blockindex_tests.cpp` checks, after Bitcoin Core's
blockmanager_tests, the adding of headers; headers, then blocks, then undo
data written with a write of the index after each and loaded back with all
a load works out; an index written before the first block; the files going
on after a load; the count of transactions through ancestors without
theirs; failed blocks' descendants marked and the mark written back; a
record marked `BLOCK_FAILED_CHILD` read as `BLOCK_FAILED_VALID`, with its
descendants, and written back so; and each refusal above by its reason. 51
typical slips in this code were introduced one at a time, 11 more in the
failure flags when they followed Bitcoin Core's change, 3 more in the
cs_main locking and 2 more in the Clang thread-safety check, and each was
caught.

The chain a node follows is a `Chain`, after Bitcoin Core's `CChain`: its
blocks from the genesis block to the tip, by height, so that the block at
a height, and whether a block is in the chain, take one look-up. A new tip
rewrites the chain from the tip down to the first block it already holds;
the blocks above a lower tip go. A block forks from the chain at the last
block of the chain it is or descends from, where a reorganization to it
turns.

Implementation: `Chain` in `src/chain.{h,cpp}`. `src/test/chain_tests.cpp`
checks an empty chain; tips set up a chain of 1,000 blocks, down it, onto
branches off it ending below its tip and past it, and onto another tree,
each time against the tip's ancestors; forks of blocks on the chain, on
branches, past the tip and in another tree; and 1,000 tips and blocks at
random against the last common ancestor found a parent at a time. 18
typical slips in this code were introduced one at a time, and each was
caught.

The chainstate takes headers and blocks in as Bitcoin Core's
`ChainstateManager` does, under `cs_main` (`src/kernel/cs_main.h`). A
header already in the block index is taken as it is, unless it failed:
then it is refused as `duplicate-invalid`. A new header must pass its own
checks, have its parent in the index, or it is `prev-blk-not-found`, a
parent that did not fail, or it is `bad-prevblk`, and pass the checks
against its parent and the node's clock; and the caller must have found,
as Bitcoin Core's anti-DoS check does before it takes a chain of headers,
that the chain the header leads has enough work, or it is
`too-little-chainwork`. It is then added at `BLOCK_VALID_TREE`. The genesis
block has nothing to be checked against and needs only that last check. A
chain of headers is taken up to the first header refused.

A block's header is taken first. A block already on disk is taken as it
is. One nobody asked for is stored only if its chain has as much work as
the tip's, it is at most 288 blocks (`MIN_BLOCKS_TO_KEEP`) past the tip,
and its chain has the minimum chain work, so that nobody can fill the disk
with blocks of a side chain or a cheap one; otherwise only its header is
kept. A block that passes its checks, alone and against its parent, is
written to disk, at `BLOCK_VALID_TRANSACTIONS` with its count of
transactions. Once its transactions and every ancestor's are counted, a
block can be connected: it gets the next sequence id and is a candidate
for the tip if it has as much work as the tip, and so, in turn, do the
blocks that waited for it, in the order they came to be connectable;
until then it waits under its parent. The candidates are ordered as in
Bitcoin Core: by chain work, then by sequence id, the block that could be
connected first ahead, then, for blocks loaded from disk, which share
their sequence id, by address, the lower ahead. When the tip moves, the
candidates worse than it go.

A block that fails its checks is marked `BLOCK_FAILED_VALID`, and so is
every descendant, each written so with the next write. A mutated block,
whose transactions are not the ones its header commits to, says nothing
about the block its hash names and marks nothing. The best failed block
is the failed one of most work, and the best header the one of most work
that did not fail; of two of the same work, the first stays. When the
best header or an ancestor fails, the best header is found again: the
tip, unless a block that did not fail has more work. A load of the block
index finds both again, the best header by the candidates' order. Where
Bitcoin Core stops the node, as when a block cannot be written, FlowCoin
throws. There is one chainstate: Bitcoin Core runs a second only for a
node started from a snapshot of the UTXO set, which FlowCoin does not
have.

With `check_block_index`, Bitcoin Core's `-checkblockindex`, each change is
followed by a walk of the whole block index that aborts on any invariant
broken: every block is at `BLOCK_VALID_TREE` or above, and a level implies
it of every ancestor; a block failed exactly when it or an ancestor did,
and none that did not fail has more work than the best header; a block's
data is on disk exactly when its transactions are counted, its undo data
only with its data, and the chain's count of transactions adds up; the
candidates are exactly the blocks as good as the tip whose transactions
and every ancestor's are counted, failed ones aside; and the blocks that
wait are exactly those with their data under an ancestor whose
transactions are not counted, each once. Before the tip is first set, the
index holds the genesis block at most. The tests turn the walk on, as
Bitcoin Core's do.

Implementation: `Chainstate` and `ChainstateManager` in
`src/validation.{h,cpp}`, and the candidates' order in
`src/node/blockstorage.{h,cpp}`.
`src/test/validation_chainstatemanager_tests.cpp` checks, on mined regtest
blocks with the walk after each change, the candidates' order; the genesis
block, loaded once or taken as any block; headers, known ones again, and
each refusal, a header early by a second taken once the clock has moved
on; the best header through forks, and through failures on it and off it;
blocks in order and ahead of their ancestors, with their files, their
transactions, the chain's and their sequence ids; blocks nobody asked
for, at each bound; failed blocks with their descendants, the best failed
block, and a mutated block that marks nothing; the block index written,
the failures with it, and loaded back; the walk itself, which must abort
on each of 31 ways to break the index and not on 3 changes that break
nothing; and PruneBlockIndexCandidates, which must abort rather than leave
no candidate. 126 typical slips in this code were introduced one at a
time. The tests catch the 119 that change a result; the other 7 change
nothing they can see: six checks of the walk that, without snapshots and
pruning, other checks imply, and which of two failed blocks of the same
work a load takes for the best failed one, which no rule settles.

The chainstate holds the UTXO set as Bitcoin Core's does: a database in
the `chainstate` directory of the data directory, masked with a key of its
own, under a cache of the coins changed since the last flush.
ActivateBestChain moves the tip to the best candidate: it takes the
chain's blocks off down to the fork with the candidate's chain, then
connects the candidate's blocks 32 at a time, as Bitcoin Core does. Each
block is connected in a cache of its own over the UTXO set's, which takes
the changes only if the block passes; it is then raised to
`BLOCK_VALID_SCRIPTS` with its undo data written. The genesis block, whose
coinbase is never spent, has no undo data and stays at
`BLOCK_VALID_TRANSACTIONS`, as in Bitcoin Core. A block taken off keeps its
data, its undo data and its level. One thread at a time moves the tip,
under `m_chainstate_mutex`, which comes before `cs_main`; it lets go of
`cs_main` between steps only once the tip is no worse than when it took
it, so a reorganization holds it from the first block taken off until the
tip is at least as good as before.

A block that fails to connect is marked failed with its descendants, and
the tip goes to the best candidate left: the chain the reorganization
left, connected again, or the failed branch up to the failure if that has
more work. The failed candidates are dropped as the search for the best
one comes to them, which keeps the best failed block the failed one of
most work. ProcessNewBlock takes a block from a peer as Bitcoin Core's
does: CheckBlock first, without `cs_main`, then AcceptBlock, then
ActivateBestChain. A block that fails CheckBlock is not stored, nor its
header, nor marked: a mutated copy of a valid block fails it, and marking
it would let anyone mark the valid block failed.

A failure while connecting a block or taking one off that is not the
block's own is the node's, and throws where Bitcoin Core shuts the node
down: a block read back from disk that comes out mutated, damaged there,
and undo data that does not fit its block, as `node::BlockFileError`; a
UTXO set without a coin that a block's undo data says the block made, as
`DBError`. The tip stays where the reorganization had got to, and the
block is not marked.

Implementation: `ActivateBestChain`, `ConnectTip`, `DisconnectTip`,
`FindMostWorkChain` and `ProcessNewBlock` in `src/validation.{h,cpp}`.
`src/test/validation_chainstate_tests.cpp` checks, on mined regtest blocks
(`src/test/util/mining.h`), with the walk of the block index after each
change and the UTXO set against the one the chain's blocks make: the
genesis block connected; blocks connected in turn, each at
`BLOCK_VALID_SCRIPTS` with its undo data; the UTXO set's database, where it
lies, masked, with the options it was opened with; reorganizations to a
branch and back, with transactions that spend one coin on both branches
and an output of the same block, and one 70 blocks deep; a block that
fails to connect after blocks of as much work as the chain, after blocks
of more, and deep in a branch that came all at once, headers first;
blocks that ProcessNewBlock refuses or keeps only the header of;
DisconnectTip and its failures, and the walk once ActivateBestChain moved
the tip, and not when it moved nothing; a block damaged on disk; and a
tree of 61 blocks, some failing, taken in by four threads at once, each in
an order of its own.
68 typical slips in this code were introduced one at a time. The tests
catch the 53 that change a result. Of the other 15, seven change only the
work done: how many blocks a batch looks up, whether a block in hand is
read back from disk, whether the best candidate is looked for again each
round, and where a step stops so that `cs_main` can be let go of. Six are
checks and marks that other code implies, as the walk below a candidate,
which has failed itself whenever a block below it has. And two let a second
thread move the tip at the same time, or let go of `cs_main` while the tip
is worse, which only a race at the right moment would show.

The chainstate is written to disk as Bitcoin Core writes it
(FlushStateToDisk): first the block and undo data of the file that blocks
go to, committed to stable storage, then the block index, which points
into them, then the UTXO set, which stands at a block the index holds, so
that a crash at any point leaves a chainstate the node can start from.
ConnectTip and DisconnectTip write when the cache of the UTXO set is over
its limit, and empty it. ActivateBestChain, once it has moved the tip,
writes when the cache is near its limit, within a tenth of it or, for a
limit over 100 MiB, within 10 MiB, and empties it while there is time;
otherwise it writes, keeping the cache, at a time drawn at random from 50
to 70 minutes after the last write, so that a crash costs little to catch
up on and the nodes of the network do not settle into groups that write
at once. A node that stops writes everything and empties the cache. Where
Bitcoin Core shuts the node down, FlowCoin throws: `DBError` when the disk
is nearly full, with less than 50 MiB to spare and, for the UTXO set, 192
bytes more for each coin in the cache, as Bitcoin Core reckons, or when a
database write fails; `node::BlockFileError` when the block files cannot
be committed.

The caches get 450 MiB unless the node is told otherwise, Bitcoin Core's
default for `-dbcache`, split as Bitcoin Core splits it: an eighth, at
most 2 MiB, for the block index database; half of the rest, at most 8 MiB,
for the UTXO set's database; and the rest, 440 MiB, for the cache of the
UTXO set, which needs it most.

A node starts as Bitcoin Core's does (LoadChainstate): it loads the block
index, adds the genesis block on a first start, opens the UTXO set's
database and brings it to the block a write cut short was moving it to
(ReplayBlocks), puts the cache in front of it, and makes the block the
UTXO set stands at the tip (LoadChainTip). That block and its ancestors
get sequence id 0 and the other blocks 1, so that the tip stays ahead of
blocks of as much work, whatever order the index loads them in. The
candidates are then the tip and the blocks of at least as much work whose
transactions, and every ancestor's, are counted, failed ones aside, and
ActivateBestChain connects what the tip lacks: the blocks a crash kept
from the UTXO set or, on a first start, the genesis block. A UTXO set that
stands at a block the index does not hold cannot be started from:
`DBError`.

Implementation: `FlushStateToDisk`, `LoadChainTip` and
`PopulateBlockIndexCandidates` in `src/validation.{h,cpp}`,
`LoadChainstate` in `src/node/chainstate.{h,cpp}`, and `CacheSizes` in
`src/kernel/caches.h`. `src/test/validation_flush_tests.cpp` checks, on
mined regtest blocks and a node that the tests stop, start and crash
(`src/test/util/chainstate.h`): the split of the caches; a cache going
from under its limit to near it and over it, at each bound; what each mode
writes, and what a crash then loses; a cache without memory, written with
each block connected and each taken off, as far as a reorganization cut
short by a block damaged on disk got; the periodic write, on a clock the
tests set, in eight rounds, and nothing written by a reorganization cut
short once its time has come; a cache near its limit, which a periodic
write empties before its time and the other modes leave; a node stopped
and started again at its tip, which stays ahead of seven blocks of as much
work; the candidates at a start, without failed blocks, headers without
their blocks, or a block whose parent is missing; a crash in the middle of
writing the UTXO set, after blocks that spend coins written before, and
one between the block index and the UTXO set, each caught up at the next
start; and a lost block index, which the node cannot start from.
62 typical slips in this code were introduced one at a time. The tests
catch the 56 that change a result. Of the other 6, three take out a check
of the disk space left or the commit of the block files to stable
storage, which only a nearly full disk or a power cut would show; and
three change nothing: a write of a UTXO set that stands at no block,
which leaves the database as new; a periodic write only after its time
rather than at it, a time drawn to the microsecond; and blocks at
`BLOCK_VALID_TREE` rather than `BLOCK_VALID_TRANSACTIONS` made candidates,
for a block whose transactions and every ancestor's are counted is at
`BLOCK_VALID_TRANSACTIONS` unless it failed.

Before it moves the tip, a node checks the last blocks of its chain as
Bitcoin Core's does (VerifyLoadedChainstate and VerifyDB): the last 6 at
level 3, unless told otherwise (Bitcoin Core's `-checkblocks` and
`-checklevel`). Each level adds to the checks of the one below: level 0
reads each block back from its block file, as the block its index names;
level 1 runs CheckBlock on it, which a damaged transaction fails; level 2
reads its undo data back and checks its checksum; level 3 takes the blocks
off the UTXO set's database, one after another in a cache over it, and
fails if one does not come off cleanly; level 4 connects them again, their
witnesses verified. The genesis block, never connected, is not checked.
Level 3 takes a block off only while that cache and the cache of the UTXO
set together use no more memory than the latter was given; the blocks past
that stay on and level 4 is skipped, which fails the start when every
check was asked for (a Bitcoin Core node asks for them when told
`-checklevel` or `-checkblocks`) and passes it otherwise. A tip more than
two hours past the node's clock fails the start too, as in Bitcoin Core,
the clock perhaps to blame rather than the databases. A UTXO set that is
new is not checked. The verdict comes back as a status, as Bitcoin Core's
does, rather than thrown, so that a caller can tell a failure that
rebuilding the databases may put right from a lack of memory; coins that
cannot be read are a `DBError`. Bitcoin Core passes a block without undo
data at level 2, as pruning or a snapshot may leave one; FlowCoin, with
neither, keeps the undo data of every block of the chain but the genesis
block, and fails a block without it.

Implementation: `VerifyDB` in `src/validation.{h,cpp}` and
`VerifyLoadedChainstate` in `src/node/chainstate.{h,cpp}`.
`src/test/validation_verifydb_tests.cpp` checks, on mined regtest blocks
that spend coins: damage that each level finds and the levels below it
miss, a block's header, its coinbase and its undo data damaged on disk, a
block whose index points at another block's data or lost its undo data, a
UTXO set without a coin the tip made, and undo data written again, with
its checksum, with a spent coin worth less, which only level 4 finds while
the block that made the coin stays on; a UTXO set that disagrees with the
blocks in each way that keeps a block from coming off cleanly; the depth,
at its bound, down to the first block and never the genesis block; the
memory of level 3, at its bound to the byte, before the tip and before the
sixth block down; a node's start, at the default depth and level, a tip
from the future, at its bound to the second, and a new UTXO set; and coins
behind the tip, which abort, or that cannot be read, which throw.
47 typical slips in this code were introduced one at a time. The tests
catch the 42 that change a result; each of the other 5 takes out one of
two checks that cover the same case: the depth's bound at the tip's
height, or the walk's stop above the genesis block; the return for a
chain of the genesis block alone, which the walk and level 4 pass over
anyway; and, at the start, the check for a new UTXO set, or for a tip, for
after LoadChainstate a UTXO set is new exactly when there is no tip.

## 5. P2P network

- Transport: ML-KEM-768 handshake (initiator sends the encapsulation key,
  responder answers with the ciphertext). Session keys come from SHAKE256 over
  the shared secret and the handshake transcript. Traffic uses the packet
  layer of BIP-324 (section 2.5): each direction has a key for the 3-byte
  lengths (FSChaCha20) and one for the packets (FSChaCha20Poly1305), and
  both are rekeyed every 224 packets. Peers are not authenticated, as in
  BIP-324: the transport protects against passive observers. Pure
  post-quantum, no X25519.
- Headers-first sync, compact block relay (required at 128 MB blocks),
  parallel signature verification with a signature cache.
- Ports **[open]**: mainnet 7333 (P2P) / 7332 (RPC); testnet 17333 / 17332;
  regtest 17444 / 17443.
- DNS seeds on `flowprotocol.net` **[open]**; website on `flowcoin.org`.

Implementation: the `flowcoin_net` library in `src/bip324.{h,cpp}`, after
Bitcoin Core's `BIP324Cipher`, with the ECDH of an EllSwift key pair replaced
by an ML-KEM-768 key encapsulation and the HKDF-SHA256 expansion of the
session keys by SHAKE256 over the shared secret and the handshake
transcript; the packet layer is BIP-324's, as section 2.5 describes. 5
typical slips — a length written big-endian, the initiator sending with the
responder's keys, the ignore bit read inverted, and the session keys derived
without the shared secret or without the transcript — were introduced one at
a time, and each was caught by a known-answer test that pins the session id,
the garbage terminators and the first packet's bytes.

Implementation: the address types are in `src/netaddress.{h,cpp}`, in the same
`flowcoin_net` library, after Bitcoin Core's `CNetAddr`, `CSubNet` and
`CService`. The address bytes are a `std::vector` rather than Core's prevector,
and serialisation is BIP155 only — the legacy fixed-width encoding and the
stream parameters that choose between the two are gone, a new protocol having
no pre-BIP155 file to read; an internal address, the hash of a DNS-seed name,
is stored wrapped in IPv6 as Core stores it. 6 typical slips — IPv4 bytes
emitted in reverse, the `.onion` and `.b32.i2p` suffixes dropped, the broadcast
address counted as valid, RFC1918 private space counted as routable, and a
subnet's netmask ORed instead of ANDed — were introduced one at a time, and
each was caught.

Implementation: the peer address the addrman stores — a CService with the time
it was last seen and the service flags it advertises — is `CAddress` in
`src/protocol.h`, after Bitcoin Core's, with one serialisation format rather
than Core's disk and network variants, and the time clamped to 32 bits on the
wire as Core's lossy formatter does. 3 typical slips — the time left unclamped,
a fresh address stamped with the epoch, and the services left out of the
equality — were introduced one at a time, and each was caught.

Implementation: the address manager is `src/addrman.{h,cpp}`, in the same
`flowcoin_net` library, after Bitcoin Core's AddrMan and AddrInfo, with Core's
pimpl split folded into one class and Core's NetGroupManager and asmap replaced
by a direct /16 for IPv4 and /32 for IPv6 prefix grouping. Bucket placement
hashes with cSHAKE256 under a domain separator rather than Core's cheap SipHash,
taking the leading 64 bits as Core's GetCheapHash does; the secret key
randomises placement, so no peer can predict or control the selection. 4
typical slips — IPv4 grouped by /8 instead of /16, GetAddr ignoring the
max_addresses cap, Size ignoring the new/tried filter, and Good not moving an
address to the tried table — were introduced one at a time, and each was caught.

Implementation: the message framing is CMessageHeader, NetMsgType, MessageChecksum, FrameMessage and ParseMessage in `src/protocol.{h,cpp}`, the same `flowcoin_net` library, after Bitcoin Core's CMessageHeader and NetMsgType. The 24-byte header — four magic bytes, a twelve-byte type, the length, and the checksum — serialises field by field, and the checksum is the leading bytes of the payload's cSHAKE256 under the "FLC/msg" domain separator, in place of Core's leading bytes of a double SHA-256. FrameMessage and ParseMessage wrap that into a tested round trip: frame a message, parse it back, and reject a wrong magic, a truncated buffer, or a mismatched checksum. 4 typical slips — the checksum under the wrong domain separator, the checksum announced but not enforced, the announced payload length off by one, and the payload left out of the framed message — were introduced one at a time, and each was caught.

Implementation: the version message that opens a connection is `CVersion` in
`src/protocol.h`, after Bitcoin Core's version message — the same fields in
the same order as Core's `PushNodeVersion` sends and its handler reads them:
the protocol version, the services, the time, the two addresses, the nonce
that detects a connection back to ourselves, the user agent, the best known
height, and the relay flag of BIP 37. One deviation, FlowCoin's: the two
addresses are `CAddress` — the address step's BIP155 encoding, carrying the
time it was last seen — where Core's version message sends each address as
bare service bits plus a fixed-width V1 address, without a time. The rest
matches Core's wire in kind: fixed-width little-endian integers — Core's
bare integers serialize that way, `ser_writedata32` and its kin, which is
why its handler reads the protocol version, the time, the nonce and the
height bare — the user agent a CompactSize length and its bytes, and a
one-byte relay flag, as section 3.4 describes. Core's own reading-side
guards are kept: a negative time clamps to the epoch as Core's handler
clamps it, and a user agent above `MAX_SUBVERSION_LENGTH` — Core's 256 —
throws as Core's LIMITED_STRING does. The known-answer test pins the 128
bytes of a full message field by field, and a negative start height pins the
height's signedness. Seven typical slips — the version time serialised as zero, the
nonce serialised as zero, the relay flag serialised as always true, the two
addresses sent in the wrong order, the message time narrowed to 32 bits, a
negative time left unclamped, and the user agent's length limit dropped —
were introduced one at a time, and each was caught; an eighth, the start
height written as uint32_t, survives by construction, the wire's own:
int32_t and uint32_t serialise to the same bytes.

Implementation: the version/verack exchange that opens a connection is
`Handshake` in `src/protocol.h`, after Bitcoin Core's — the VERSION branch
of `ProcessMessage` and its VERACK branch — as a sequence the caller drives
one message at a time, because Core's handler is driven by its message loop
and the socket layer that will be is not yet: the dialer sends its version,
the other side answers with its own version and a verack, and the dialer
answers with a verack; each side runs the same four steps, and the channel's
ordering makes the exchange work. A received version is judged as Core's
handler judges one — the protocol version at least `MIN_PEER_PROTO_VERSION`,
a nonce that is not ours, as `CheckIncomingNonce` detects a connection back
to ourselves, and no trailing bytes — while Core's other answers, the
expected-services check and the user-agent sanitising, wait for the
connection step. The protocol versions are `src/node/protocol_version.h`,
after Core's: `PROTOCOL_VERSION` 70017 and `MIN_PEER_PROTO_VERSION` 31800,
Core's own values — advertisements, not consensus, so they can move without
a fork. The channel is the `MessageChannel` concept — `Send` and `Receive` —
that the socket layer will implement over the BIP 324 packets; the tests
implement it over queues. 11 typical slips — an obsolete protocol version
accepted, a peer at exactly the minimum rejected, a connection back to
ourselves accepted, trailing bytes accepted, a redundant version taken
twice, a redundant verack taken twice, a verack sent before the peer's
version, a verack read before any version, a message that is not a verack
taken as one, the version message sent as a verack, and the verack sent
with a payload — were introduced one at a time, and each was caught.

Implementation: the BIP 324 transport — the thing that turns a connection's
messages into wire bytes, and wire bytes back into messages — is `Transport`
in `src/net.{h,cpp}`, after Bitcoin Core's `V2Transport`, with its v1
fallback dropped, FlowCoin speaking BIP 324 only, and Core's EllSwift key
agreement in place of the ML-KEM-768 the cipher already does. The state
machine is Core's: the key exchange, the garbage and its terminator, the
version packet that authenticates the garbage as its associated data, then
application packets, one message per packet. The receive side and the send
side each have a mutex of their own, the receive one taken before the send
one, as Core's transport has. One difference from Core's v2 packets: Core's
carry a marker byte, the message type and the payload, dropping the v1
header; FlowCoin's carry the framed message whole — magic, type, length,
checksum and payload — so `ParseMessage` judges each message as it judges
the wire, and the framing format stays the message format on the wire; the
AEAD tag makes the header's checksum redundant but not wrong. A message
whose framed bytes exceed a packet's — the 3-byte length descriptor caps
the contents at 2^24 - 1, so a 128 MB block message is one too large — is a
packet too large, and how large blocks move is block relay's. 11 typical
slips — the key message's size swapped between the sides, the garbage
terminator compared against the send one instead of the receive one, the
version packet built without the garbage as associated data, the associated
data not cleared after the packet that used it, the transport not returning
to the APP state after a message, the send buffer's empty check dropped, the
READY state check dropped, the send buffer not wiped when it has been sent,
the initiator sending its key without the garbage, the responder not
answering with its ciphertext, and the session id reported before the
version packet — were introduced one at a time, and each was caught; a
twelfth, every packet changing state decoys included, survives by
construction, the transport never sending a decoy, so the ignore bit never
appears in the tests.

Implementation: one peer connection is `Connection` in `src/net.{h,cpp}`,
after Bitcoin Core's `CNode` and the send and receive halves of its
`SocketHandler`, minus the threads and the connection manager — the caller
drives `Pump`, and the connection is synchronous: one call moves as much as
the socket and the transport allow without blocking. The connection owns the
socket and the transport, and sets the socket non-blocking, as Core's are.
`Pump` reads the socket into the transport and takes completed messages off
it, runs the version/verack `Handshake` once the transport's keys are agreed
— the dialer's version first, the answerer answering with its own version
and a verack — queues outgoing messages through the transport, and writes
the transport's bytes to the socket. The handshake consumes the version and
verack itself; the messages after it wait in the receive queue for the
caller, which reads them once `Connected` is true. The connection manager
with its threads and the address-manager integration follow in a later
commit. 5 typical slips — the handshake channel handing messages back-first,
reversing version and verack; completed messages not taken off the transport
into the receive queue; queued messages never going through the transport to
the socket; the socket left blocking, so a Pump with nothing to read holds
the thread; and the version sent again and again without the handshake
advancing past it — were introduced one at a time, and each was caught.

Implementation: the connection manager is `ConnectionManager` in
`src/net.{h,cpp}`, after Bitcoin Core's `CConnman`, minus the threads, the
address manager and the message processor: the caller drives `Pump`, and the
connections the manager owns are the node's. `OpenOutbound` connects a socket
to an address and owns the connection as a dialer; `AcceptInbound` takes the
pending connections from a listening socket as an answerer; `Pump` pumps
every connection — socket bytes through the transports and the version/verack
handshakes forward — gathering the messages they received into the manager's
queue, and dropping the connections whose sockets closed. The sockets are
set `TCP_NODELAY`: a handshake sends small packets back to back, and Nagle's
algorithm waiting for the previous acknowledgement would stall the exchange
against the peer's delayed acknowledgement — a deadlock the loopback tests
caught, and which a socketpair, having no Nagle, hid. The threads, the
address-manager integration and the message processor follow in a later
commit. 4 typical slips — the manager's pump not draining the connections'
messages into its queue, the dead connections not dropped, the outbound
socket left without `TCP_NODELAY` so the handshake stalls, and the dialer's
transport built as a responder so neither side speaks first — were
introduced one at a time, and each was caught.

## 6. Software components

`flowcoind` (node), `flowcoin-cli`, `flowcoin-qt` (Qt 6 GUI), `flowcoin-wallet`,
`flowcoin-tx`; JSON-RPC, REST and ZMQ notifications; unit tests, Python
functional tests, fuzz targets, benchmarks.

Every build type keeps its assertions, as Bitcoin Core's builds do:
cmake/module/ProcessConfigurations.cmake takes NDEBUG out of the flags of
CMake's optimized build types. The benchmarks show no cost beyond noise.

Threads share state under mutexes, as in Bitcoin Core. `src/sync.h` has
its `Mutex` and `RecursiveMutex`, `LOCK` and its kin, and the annotations
of Clang's thread safety analysis (`src/threadsafety.h`): built with Clang,
which takes `-Wthread-safety`, the compiler checks that what a mutex guards
is used only with the mutex held, and that a function that takes a mutex
is not called with it held; GCC ignores them. CI builds with Clang as well,
in a job of its own, so a change that drops an annotation or reads a guarded
field without the mutex held fails the build rather than rotting unnoticed.
As in Bitcoin Core, one recursive mutex, `cs_main`, guards the chainstate
and the block index, and new code takes a `Mutex` of its own.

Builds with `DEBUG_LOCKORDER` check the locks as they are taken, too: a
thread that takes two locks in the opposite order to an earlier one, which
could deadlock, takes a `Mutex` it holds already, or lets go, by a reverse
lock, of a lock other than the one it took last, aborts with the locks
involved, as `AssertLockHeld` and `AssertLockNotHeld` do when they fail.
The orders a mutex was taken in go with it. Bitcoin Core defines
`DEBUG_LOCKORDER` in its Debug build type; FlowCoin has the CMake option
`FLOWCOIN_DEBUG_LOCKORDER`, on in the dev preset, which CI builds and the
sanitizer and constant-time presets inherit.

Implementation: `src/sync.{h,cpp}`, `src/threadsafety.h` and
`src/util/macros.h`, after Bitcoin Core's. `src/test/sync_tests.cpp`
checks, after Bitcoin Core's sync_tests and reverselock_tests, each failure
above, by its message where a test asks for an exception rather than the
abort, and by the abort of a child process otherwise, with the records of
the locks left as they were; a `RecursiveMutex` taken again, also with a
lock taken after it held; reverse locks; `TRY_LOCK`, `WITH_LOCK` and
threads counting under one lock; and the orders of a mutex forgotten when
it goes, whether it came first in a pair or second. 50 typical slips in
this code were introduced one at a time, and each was caught.

The node's clock is Bitcoin Core's `NodeClock` (`src/util/time.h`): the
system clock or, while a test has set one with `SetMockTime`, the time it
set, so that a test can put a node at any time the rules that judge time
need, such as a block's time being at most 2 hours past the node's clock
(section 3.6). `src/test/util_time_tests.cpp` checks the clock following
the system clock, a time set, moved and cleared, and the tick helpers; 7
typical slips were introduced one at a time, and each was caught.

## 7. Roadmap

1. **Crypto:** Keccak back ends, SHA-3/SHAKE/cSHAKE, SLH-DSA-SHAKE-128s,
   ML-KEM-768, ChaCha20-Poly1305, PBKDF2-HMAC-SHA3, CSPRNG; NIST ACVP vectors;
   benchmarks against XKCP and OpenSSL.
2. **Primitives:** serialization, transactions, blocks, Merkle trees,
   consensus rules, script/witness.
3. **Chainstate:** block storage, LevelDB, UTXO cache, validation, reorgs.
4. **Network:** encrypted transport, address manager, sync, compact blocks, mempool.
5. **Wallet and RPC:** mnemonic, keys, coin selection, signing, CLI.
6. **Mining and testnet:** block templates, SIMD miner, public testnet.
7. **GUI, explorer, website, external audit, mainnet.**
