// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: sampling of the matrix and the noise (FIPS 203 section 4.2.2)
// with the XOF and PRF of section 4.1, several polynomials at a time.
//
// Most of the Keccak work of ML-KEM is here: the matrix takes 9 SHAKE128
// expansions of about three blocks each, the noise 6 or 7 SHAKE256 calls
// of one block each, and all of them are independent of each other. They
// run in batches as wide as the active Keccak back end permutes in
// parallel (KeccakBackend::simd_states): 4 with AVX2, 8 with AVX-512 and
// 1 for the scalar back ends. Every width gives the same results.
// RejectionSample and SamplePolyCbd2 run on the active back end
// (backend.h).

#ifndef FLOWCOIN_CRYPTO_MLKEM_SAMPLING_H
#define FLOWCOIN_CRYPTO_MLKEM_SAMPLING_H

#include <crypto/mlkem/params.h>
#include <crypto/mlkem/poly.h>

#include <cstddef>
#include <cstdint>
#include <span>

namespace flow::crypto::mlkem::detail {

/**
 * How many polynomials to sample at a time: as many states as the active
 * Keccak back end permutes in parallel, rounded down to 1, 4 or 8, unless
 * a test forced a width.
 */
unsigned BatchWidth() noexcept;

/**
 * Tests and benchmarks only: use `width` instead of the back end's width
 * (rounded down to 1, 4 or 8), or the back end's width again for 0.
 */
void SetBatchWidthForTesting(unsigned width) noexcept;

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
 * *out[n] = SamplePolyCBD_2(PRF_2(sigma, n)) for n < out.size() <= 256:
 * the noise of algorithms 13 and 14, whose counter N runs over all their
 * noise polynomials in order. Coefficients in [-2, 2].
 */
void SampleNoise(const uint8_t sigma[SYM_SIZE], std::span<Poly* const> out) noexcept;

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_SAMPLING_H
