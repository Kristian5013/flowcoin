// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: polynomials of R_q = Z_q[X] / (X^256 + 1), vectors and
// matrices of them. Types only, so that the SIMD kernels can include it
// (see backend.h).

#ifndef FLOWCOIN_CRYPTO_MLKEM_POLY_H
#define FLOWCOIN_CRYPTO_MLKEM_POLY_H

#include <crypto/mlkem/params.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace flow::crypto::mlkem::detail {

/**
 * A polynomial, or its NTT representation. Coefficients are signed
 * representatives, see field.h; each producer documents its output bounds.
 */
struct Poly {
    alignas(32) int16_t coeffs[DEGREE];
};

using PolyVec = std::array<Poly, K>;
/** K x K, stored by rows. */
using PolyMatrix = std::array<PolyVec, K>;

/**
 * A factor b of products in the NTT domain, prepared for them: b with each
 * odd coefficient b[2i + 1] multiplied by gamma_i, the one product of
 * BaseCaseMultiply (algorithm 12) that depends on b alone. A vector that is
 * multiplied by every row of a matrix is prepared once. See ntt.h.
 */
struct PolyMulCache {
    alignas(32) int16_t coeffs[DEGREE];
};
using PolyVecMulCache = std::array<PolyMulCache, K>;

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_POLY_H
