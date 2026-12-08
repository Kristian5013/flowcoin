// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa.h — SLH-DSA-SHAKE-128s (FIPS 205): own implementation on our keccak.
//
// Parameters (FIPS 205): n=16, h=63, d=7, h'=9, a=12, k=14, w=16, m=30.
//   PK 32 B; SK 64 B = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (4n);
//   SIG 7,856 B = R(n) ‖ SIG_FORS(k(1+a)n) ‖ SIG_HT(d(h'+len)n), len = 35.
// Every hash is SHAKE256 (our keccak). Byte-identical to the slhdsasa-c
// reference (refs/slhdsasa-c) and to the ACVP internal vectors.
//
// The 35 WOTS+ chains of a leaf can be batched 4-way over shake256x4
// (slhdsa_use_batch, default on; AVX2, scalar fallback) — byte-identical.
//
// Structure mirrors slhdsasa-c / PQClean: the public API lives here; the
// internals (ADRS, the key-material context, the hash instantiations, WOTS+,
// XMSS, the hypertree, FORS) are separate parts in src/slhdsa/ — see
// slhdsa_internal.h.
#ifndef FLOWCOIN_SLHDSA_H
#define FLOWCOIN_SLHDSA_H

#include <cstddef>
#include <cstdint>

/* ---- sizes (FIPS 205, SLH-DSA-SHAKE-128s) ---- */

// n = hash/output size; PK = 2n; SK = 4n; SEED = 3n (keygen input);
// SIG = R(n) + SIG_FORS(k(1+a)n) + SIG_HT(d(h'+len)n), len = 35 → 7856 B.
constexpr int SLHDSA_N = 16;
constexpr int SLHDSA_PK_SIZE = 2 * SLHDSA_N;      // 32
constexpr int SLHDSA_SK_SIZE = 4 * SLHDSA_N;      // 64
constexpr int SLHDSA_SEED_SIZE = 3 * SLHDSA_N;    // 48: SK.seed ‖ SK.prf ‖ PK.seed
constexpr int SLHDSA_SIG_SIZE = 7856;

/* ---- API ---- */

// Keygen. seed = SK.seed ‖ SK.prf ‖ PK.seed (3n bytes, ACVP keyGen form);
// PK.root is computed (top XMSS tree) and stored into sk.
void slhdsa_keygen(uint8_t sk[SLHDSA_SK_SIZE], uint8_t pk[SLHDSA_PK_SIZE],
                 const uint8_t seed[SLHDSA_SEED_SIZE]);

// Sign. addrnd = n bytes of randomness (hedged variant), or NULL for the
// deterministic variant (opt_rand = PK.seed). Returns the signature size.
size_t slhdsa_sign(uint8_t sig[SLHDSA_SIG_SIZE], const uint8_t sk[SLHDSA_SK_SIZE],
                 const uint8_t m[], size_t m_len, const uint8_t addrnd[SLHDSA_N]);

// Verify: true when (m, sig, pk) agree.
bool slhdsa_verify(const uint8_t pk[SLHDSA_PK_SIZE], const uint8_t m[],
                 size_t m_len, const uint8_t sig[SLHDSA_SIG_SIZE]);

// 4-way WOTS+ chain batching over shake256x4. Default: on. Byte-identical
// either way; test/bench hook.
void slhdsa_use_batch(int on);

#endif // FLOWCOIN_SLHDSA_H