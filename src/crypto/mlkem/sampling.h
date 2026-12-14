// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: sampling of the matrix and the noise (FIPS 203 section 4.2.2)
// with the XOF and PRF of section 4.1.

#ifndef FLOWCOIN_CRYPTO_MLKEM_SAMPLING_H
#define FLOWCOIN_CRYPTO_MLKEM_SAMPLING_H

#include <crypto/mlkem/params.h>
#include <crypto/mlkem/poly.h>

#include <cstddef>
#include <cstdint>

namespace flow::crypto::mlkem::detail {

/**
 * The loop of SampleNTT (algorithm 7) on len bytes of XOF output, len a
 * multiple of 3: appends the 12-bit values below q to a, starting at index
 * count, and returns the new count, at most 256.
 */
size_t RejectionSample(const uint8_t* buf, size_t len, Poly& a, size_t count) noexcept;

/** SampleNTT (algorithm 7) of rho || j || i. Coefficients in [0, q). */
void SampleNtt(const uint8_t rho[SYM_SIZE], uint8_t j, uint8_t i, Poly& a) noexcept;

/**
 * The matrix A of algorithm 13, A[i][j] = SampleNTT(rho || j || i), or with
 * `transposed` its transpose, which algorithm 14 uses. Coefficients in
 * [0, q).
 */
void SampleMatrix(const uint8_t rho[SYM_SIZE], bool transposed, PolyMatrix& a) noexcept;

/** SamplePolyCBD_2 (algorithm 8) of 128 bytes. Coefficients in [-2, 2]. */
void SamplePolyCbd2(const uint8_t in[PRF_SIZE], Poly& a) noexcept;

/**
 * a[i] = SamplePolyCBD_2(PRF_2(sigma, first + i)) for i < count: the noise
 * of algorithms 13 and 14. Coefficients in [-2, 2].
 */
void SampleNoise(const uint8_t sigma[SYM_SIZE], size_t first, Poly* a, size_t count) noexcept;

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_SAMPLING_H
