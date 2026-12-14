// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the number-theoretic transform and multiplication in the NTT
// domain (FIPS 203 section 4.3).

#ifndef FLOWCOIN_CRYPTO_MLKEM_NTT_H
#define FLOWCOIN_CRYPTO_MLKEM_NTT_H

#include <crypto/mlkem/params.h>
#include <crypto/mlkem/poly.h>

#include <array>
#include <cstdint>

namespace flow::crypto::mlkem::detail {

/**
 * NTT (algorithm 9) in place. Input: |coefficients| < q. Output in
 * [-(q-1)/2, (q-1)/2].
 */
void Ntt(Poly& p) noexcept;

/**
 * NTT^-1 (algorithm 10) in place, multiplied by R = 2^16, which cancels the
 * 2^-16 factor of InnerProductNtt. Input and output: |coefficients| < q.
 */
void InvNttMont(Poly& p) noexcept;

/**
 * b[2i + 1] * gamma_i for i = 0 .. 127, the one product of BaseCaseMultiply
 * (algorithm 12) that depends on b alone. A vector that is multiplied by
 * every row of a matrix gets its cache computed once.
 */
struct PolyMulCache {
    alignas(32) int16_t coeffs[DEGREE / 2];
};
using PolyVecMulCache = std::array<PolyMulCache, K>;

/** The cache of b, for |coefficients of b| <= (q-1)/2. Output: |cache| < q. */
void ComputeMulCache(const Poly& b, PolyMulCache& cache) noexcept;
void ComputeMulCache(const PolyVec& b, PolyVecMulCache& cache) noexcept;

/**
 * r = (a[0] * b[0] + ... + a[K-1] * b[K-1]) * 2^-16 with * the product in
 * the NTT domain (MultiplyNTTs, algorithm 11): the inner product a^T o b of
 * FIPS 203. Inputs: |a| < q, |b| <= (q-1)/2, b_cache from b. Output: |r| < q.
 *
 * Each output coefficient is accumulated over the K terms in 32 bits and
 * reduced once.
 */
void InnerProductNtt(const PolyVec& a, const PolyVec& b, const PolyVecMulCache& b_cache, Poly& r) noexcept;

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_NTT_H
