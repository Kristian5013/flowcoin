// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: polynomials of R_q = Z_q[X] / (X^256 + 1), vectors and
// matrices of them, and their coefficient-wise operations.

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

/** r += a. */
inline void PolyAdd(Poly& r, const Poly& a) noexcept
{
    for (size_t i = 0; i < DEGREE; ++i) r.coeffs[i] = static_cast<int16_t>(r.coeffs[i] + a.coeffs[i]);
}

/** r = a - b. */
inline void PolySub(Poly& r, const Poly& a, const Poly& b) noexcept
{
    for (size_t i = 0; i < DEGREE; ++i) r.coeffs[i] = static_cast<int16_t>(a.coeffs[i] - b.coeffs[i]);
}

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_POLY_H
