// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal header: entry points of the individual Keccak back ends.
// Code outside src/crypto must use keccak.h instead.
//
// The SIMD back ends are compiled with extra instruction-set flags, so this
// header deliberately contains declarations only: no inline functions or
// templates that could be instantiated with AVX code and then shared with
// portable translation units by the linker.

#ifndef FLOWCOIN_CRYPTO_KECCAK_IMPL_H
#define FLOWCOIN_CRYPTO_KECCAK_IMPL_H

#include <cstddef>
#include <cstdint>

namespace flow::crypto::keccak_detail {

// Absorb functions follow KeccakAbsorbFn (keccak.h): they consume whole
// blocks and return 0 for rates without a fast path (only 17 and 21 lanes,
// i.e. SHA3-256/SHAKE256 and SHAKE128, have one).

/** Portable lane-complementing implementation (four-round loop body). */
void F1600Generic(uint64_t* st) noexcept;
size_t AbsorbGeneric(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept;

/** Apply a single-state permutation to n lane-interleaved states. */
void PermuteInterleaved(void (*x1)(uint64_t*) noexcept, uint64_t* st, unsigned n) noexcept;

#ifdef FLOWCOIN_KECCAK_HAVE_BMI2
/** Fully unrolled scalar implementation using ANDN (BMI1) and RORX (BMI2). */
void F1600Bmi2(uint64_t* st) noexcept;
size_t AbsorbBmi2(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept;
#endif

#ifdef FLOWCOIN_KECCAK_HAVE_AVX2
/** Four states in parallel, one state per 64-bit element of a YMM register. */
void F1600x4Avx2(uint64_t* st) noexcept;
/** Eight states as two four-way AVX2 batches. */
void F1600x8Avx2(uint64_t* st) noexcept;
#endif

#ifdef FLOWCOIN_KECCAK_HAVE_AVX512
/** One state in five ZMM registers (one row per register). */
void F1600Avx512(uint64_t* st) noexcept;
/** Four states in YMM registers using AVX-512VL ternary logic and rotates. */
void F1600x4Avx512(uint64_t* st) noexcept;
/** Eight states in parallel, one state per 64-bit element of a ZMM register. */
void F1600x8Avx512(uint64_t* st) noexcept;
/** Sponge fast path on the single-state code, rows kept in ZMM registers. */
size_t AbsorbAvx512(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept;
#endif

} // namespace flow::crypto::keccak_detail

#endif // FLOWCOIN_CRYPTO_KECCAK_IMPL_H
