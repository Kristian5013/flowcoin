// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: compression and byte encoding of polynomials (FIPS 203
// section 4.2.1, algorithms 5 and 6). The functions on polynomials run on
// the active back end (backend.h); every back end gives the same results.

#ifndef FLOWCOIN_CRYPTO_MLKEM_ENCODING_H
#define FLOWCOIN_CRYPTO_MLKEM_ENCODING_H

#include <crypto/mlkem/params.h>
#include <crypto/mlkem/poly.h>

#include <cstdint>

namespace flow::crypto::mlkem::detail {

/**
 * Compress_d (equation 4.7): round(2^d / q * x) mod 2^d, for x in [0, q).
 *
 * The rounded quotient is floor((2^d x + (q-1)/2) / q). Dividing by q is
 * a multiplication by ceil(2^35 / q) and a shift instead, which is exact
 * for every numerator below 2^35 / q (about 10.3 million; at most
 * 2^11 * 3328 + 1664 here) and, unlike a division instruction, takes the
 * same time for every x ("KyberSlash").
 */
template <unsigned D>
constexpr uint16_t Compress(uint16_t x) noexcept
{
    static_assert(D >= 1 && D <= 11);
    constexpr uint64_t RECIPROCAL{((uint64_t{1} << 35) + Q - 1) / Q};
    const uint64_t numerator = (uint64_t{x} << D) + (Q - 1) / 2;
    return static_cast<uint16_t>((numerator * RECIPROCAL >> 35) & ((1u << D) - 1));
}

/** Decompress_d (equation 4.8): round(q / 2^d * y), for y in [0, 2^d). */
template <unsigned D>
constexpr uint16_t Decompress(uint16_t y) noexcept
{
    static_assert(D >= 1 && D <= 11);
    return static_cast<uint16_t>((uint32_t{y} * Q + (1u << (D - 1))) >> D);
}

/** ByteEncode_12 (algorithm 5) of a, any coefficients: each is reduced to [0, q) first. */
void EncodePoly12(const Poly& a, uint8_t out[POLY_BYTES]) noexcept;

/** ByteDecode_12 (algorithm 6): the 12-bit values reduced mod q, so the coefficients are in [0, q). */
void DecodePoly12(const uint8_t in[POLY_BYTES], Poly& a) noexcept;

/**
 * Whether every 12-bit value in the encoding is below q, which is to say
 * ByteEncode_12(ByteDecode_12(in)) = in: the modulus check of section 7.2.
 */
bool IsReducedPoly12(const uint8_t in[POLY_BYTES]) noexcept;

/** ByteEncode_d(Compress_d(a)), d = DU or DV, any coefficients: each is reduced to [0, q) first. */
template <unsigned D>
void CompressEncode(const Poly& a, uint8_t out[EncodedSize(D)]) noexcept;

/** Decompress_d(ByteDecode_d(in)), d = DU or DV. Coefficients in [0, q). */
template <unsigned D>
void DecodeDecompress(const uint8_t in[EncodedSize(D)], Poly& a) noexcept;

/**
 * Decompress_1(ByteDecode_1(m)), the message in algorithm 14: coefficient
 * i is (q+1)/2 where bit i of m is set and 0 elsewhere.
 */
void MessageToPoly(const uint8_t m[SYM_SIZE], Poly& a) noexcept;

/** ByteEncode_1(Compress_1(a)), the message in algorithm 15, for any coefficients. */
void PolyToMessage(const Poly& a, uint8_t m[SYM_SIZE]) noexcept;

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_ENCODING_H
