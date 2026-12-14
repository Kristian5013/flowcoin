// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: arithmetic in Z_q, q = 3329, and the NTT constants.
//
// Coefficients are int16_t and are reduced lazily: a coefficient is any
// representative of its residue class within the bounds each function
// documents, not necessarily the one in [0, q). Multiplication uses
// Montgomery reduction with R = 2^16. A constant c is stored as c * R mod q
// ("Montgomery form"), so that MontgomeryMul(x, c * R) = x * c mod q costs
// one product and one reduction. None of the functions branch or index
// memory on their inputs.

#ifndef FLOWCOIN_CRYPTO_MLKEM_FIELD_H
#define FLOWCOIN_CRYPTO_MLKEM_FIELD_H

#include <crypto/mlkem/params.h>

#include <array>
#include <cstdint>

namespace flow::crypto::mlkem::detail {

/** q^-1 mod 2^16, as a signed 16-bit value. */
inline constexpr int16_t QINV{-3327};
static_assert(static_cast<int16_t>(Q * QINV) == 1);

/**
 * Montgomery reduction: r = a * 2^-16 mod q with |r| < q, for
 * |a| < q * 2^15.
 */
constexpr int16_t MontgomeryReduce(int32_t a) noexcept
{
    // t = a * q^-1 mod 2^16, so a - t * q is divisible by 2^16 and the
    // shift is exact.
    const int16_t t = static_cast<int16_t>(static_cast<int16_t>(a) * QINV);
    return static_cast<int16_t>((a - int32_t{t} * Q) >> 16);
}

/** a * b * 2^-16 mod q with |result| < q, for |a * b| < q * 2^15. */
constexpr int16_t MontgomeryMul(int16_t a, int16_t b) noexcept
{
    return MontgomeryReduce(int32_t{a} * b);
}

/** round(2^26 / q), the multiplier of BarrettReduce. */
inline constexpr int32_t BARRETT_V{((1 << 26) + Q / 2) / Q};

/** Barrett reduction: the representative of a mod q in [-(q-1)/2, (q-1)/2], for every int16_t a. */
constexpr int16_t BarrettReduce(int16_t a) noexcept
{
    const int16_t t = static_cast<int16_t>((BARRETT_V * a + (1 << 25)) >> 26); // round(a / q)
    return static_cast<int16_t>(a - t * Q);
}

/** The representative of a mod q in [0, q), for every int16_t a. */
constexpr int16_t Canonical(int16_t a) noexcept
{
    const int16_t r = BarrettReduce(a);
    return static_cast<int16_t>(r + ((r >> 15) & Q)); // add q to negative values
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** x mod q in [0, q). */
consteval int32_t ModQ(int64_t x)
{
    x %= Q;
    return static_cast<int32_t>(x < 0 ? x + Q : x);
}

consteval int32_t PowModQ(int32_t base, unsigned exponent)
{
    int64_t result{1};
    for (unsigned i = 0; i < exponent; ++i) result = ModQ(result * base);
    return static_cast<int32_t>(result);
}

/** The Montgomery form of x: x * R mod q, as its representative in [-(q-1)/2, (q-1)/2]. */
consteval int16_t ToMontgomery(int64_t x)
{
    const int32_t m = ModQ(ModQ(x) * int64_t{1 << 16});
    return static_cast<int16_t>(m > Q / 2 ? m - Q : m);
}

/** The 7-bit reversal of i (FIPS 203 section 2.3, BitRev7). */
consteval unsigned BitRev7(unsigned i)
{
    unsigned r{0};
    for (unsigned b = 0; b < 7; ++b) r |= ((i >> b) & 1) << (6 - b);
    return r;
}

/** zeta = 17, the primitive 256-th root of unity the NTT is defined with. */
inline constexpr int32_t ZETA{17};

/** zeta^BitRev7(i) in Montgomery form, i = 0 .. 127: the twiddle factors of NTT and NTT^-1 (algorithms 9 and 10). */
inline constexpr std::array<int16_t, 128> NTT_ZETAS = [] {
    std::array<int16_t, 128> zetas{};
    for (unsigned i = 0; i < 128; ++i) zetas[i] = ToMontgomery(PowModQ(ZETA, BitRev7(i)));
    return zetas;
}();

/** zeta^(2 BitRev7(i) + 1) in Montgomery form, i = 0 .. 127: the gamma of BaseCaseMultiply (algorithms 11 and 12). */
inline constexpr std::array<int16_t, 128> BASEMUL_GAMMAS = [] {
    std::array<int16_t, 128> gammas{};
    for (unsigned i = 0; i < 128; ++i) gammas[i] = ToMontgomery(PowModQ(ZETA, 2 * BitRev7(i) + 1));
    return gammas;
}();

/** R in Montgomery form: MontgomeryMul(x, MONT_R) = x * R mod q. */
inline constexpr int16_t MONT_R{ToMontgomery(1 << 16)};

/**
 * 128^-1 * R in Montgomery form: MontgomeryMul(x, INVNTT_SCALE) = x * R /
 * 128 mod q: the final scaling of NTT^-1 (algorithm 10 multiplies by
 * 3303 = 128^-1 mod q), which also removes the 2^-16 factor that
 * Montgomery multiplication left in its input.
 */
inline constexpr int16_t INVNTT_SCALE{ToMontgomery(ModQ(int64_t{3303} * (1 << 16)))};

/**
 * The twiddle factor of the last layer of NTT^-1 with that scaling:
 * MontgomeryMul(x, INVNTT_LAST_ZETA) = MontgomeryMul(MontgomeryMul(x,
 * NTT_ZETAS[1]), INVNTT_SCALE) mod q.
 */
inline constexpr int16_t INVNTT_LAST_ZETA{
    ToMontgomery(ModQ(int64_t{PowModQ(ZETA, BitRev7(1))} * 3303 % Q * (1 << 16)))};

static_assert(ModQ(int64_t{3303} * 128) == 1);
static_assert(ModQ(int64_t{INVNTT_LAST_ZETA} * (1 << 16)) == ModQ(int64_t{NTT_ZETAS[1]} * INVNTT_SCALE));
static_assert(PowModQ(ZETA, 128) == Q - 1); // zeta^128 = -1: zeta is a primitive 256-th root of unity
// Values from the CRYSTALS-Kyber reference implementation, as a cross-check.
static_assert(NTT_ZETAS[0] == -1044 && NTT_ZETAS[1] == -758 && MONT_R == 1353 && INVNTT_SCALE == 1441);

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_FIELD_H
