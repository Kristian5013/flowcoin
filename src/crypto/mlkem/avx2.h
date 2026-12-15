// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: helpers of the AVX2 kernels (ntt_avx2.cpp, sampling_avx2.cpp,
// encoding_avx2.cpp). Include only from files compiled with -mavx2.
//
// Everything here has internal linkage, so each of those files gets its own
// copy and no AVX code can be shared with portable translation units by the
// linker. For the same reason the kernels call no inline function or
// template from the other headers of the library, whose definitions are
// shared; they use their constants and constexpr functions only at
// compile time.
//
// A YMM register holds sixteen int16_t coefficients. VPMULHW and VPMULLW
// ("mulhi", "mullo") give the high and low 16 bits of the products of the
// lanes.

#ifndef FLOWCOIN_CRYPTO_MLKEM_AVX2_H
#define FLOWCOIN_CRYPTO_MLKEM_AVX2_H

#include <crypto/mlkem/field.h>
#include <crypto/mlkem/params.h>

#include <cstddef>
#include <cstdint>
#include <immintrin.h>

namespace flow::crypto::mlkem::detail::avx2 {
namespace {

/** Sixteen lanes of constant data, for aligned loads. */
struct alignas(32) Lanes {
    int16_t v[16];
};

/**
 * A constant multiplier in the two forms a Montgomery multiplication needs:
 * z (already in Montgomery form) and z * q^-1 mod 2^16, lane by lane.
 */
struct Twiddle {
    Lanes z;
    Lanes z_qinv;
};

/** z * q^-1 mod 2^16 as a signed 16-bit value. */
consteval int16_t TimesQinv(int16_t z)
{
    return static_cast<int16_t>(z * QINV);
}

consteval Twiddle Broadcast(int16_t z)
{
    Twiddle t{};
    for (size_t lane = 0; lane < 16; ++lane) {
        t.z.v[lane] = z;
        t.z_qinv.v[lane] = TimesQinv(z);
    }
    return t;
}

inline __m256i Load(const int16_t* p)
{
    return _mm256_load_si256(reinterpret_cast<const __m256i*>(p));
}

inline __m256i Load(const Lanes& l)
{
    return Load(l.v);
}

inline void Store(int16_t* p, __m256i x)
{
    _mm256_store_si256(reinterpret_cast<__m256i*>(p), x);
}

/**
 * MontgomeryMul of every lane of a by t: mulhi(a, z) - mulhi(mullo(a, z *
 * q^-1), q). The low halves of a * z and of t * q are equal by the choice
 * of t, so the difference of the high halves is (a * z - t * q) / 2^16, the
 * same value as MontgomeryReduce(a * z).
 */
inline __m256i MulMont(__m256i a, const Twiddle& t)
{
    const __m256i hi = _mm256_mulhi_epi16(a, Load(t.z));
    const __m256i lo = _mm256_mullo_epi16(a, Load(t.z_qinv));
    return _mm256_sub_epi16(hi, _mm256_mulhi_epi16(lo, _mm256_set1_epi16(Q)));
}

/**
 * BarrettReduce of every lane. mulhi(a, V) is floor(a V / 2^16), and
 * VPMULHRSW by 2^5 computes floor((x + 2^9) / 2^10) of it, so t =
 * floor((a V + 2^25) / 2^26) as in field.h.
 */
inline __m256i Reduce(__m256i a)
{
    const __m256i t =
        _mm256_mulhrs_epi16(_mm256_mulhi_epi16(a, _mm256_set1_epi16(BARRETT_V)), _mm256_set1_epi16(1 << 5));
    return _mm256_sub_epi16(a, _mm256_mullo_epi16(t, _mm256_set1_epi16(Q)));
}

/** Canonical of every lane: the representative in [0, q). */
inline __m256i Canonical(__m256i a)
{
    const __m256i r = Reduce(a);
    return _mm256_add_epi16(r, _mm256_and_si256(_mm256_srai_epi16(r, 15), _mm256_set1_epi16(Q)));
}

// Byte strings of 12- and 10-bit values: 24 or 20 bytes hold sixteen of
// them, eight per 128-bit half once the bytes are split as below.

/** p[0..15] in the low half, p[8..23] in the high half. Reads p[0..31]. */
inline __m256i LoadSplit(const uint8_t* p)
{
    return _mm256_permute4x64_epi64(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p)), 0x94);
}

/** The same, reading only p[0..23]. */
inline __m256i LoadSplit24(const uint8_t* p)
{
    const __m128i lo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
    const __m128i hi = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(p + 16));
    return _mm256_inserti128_si256(_mm256_castsi128_si256(lo), _mm_alignr_epi8(hi, lo, 8), 1);
}

/** The same, reading only p[0..19]; the bytes from p[20] on read as zero. */
inline __m256i LoadSplit20(const uint8_t* p)
{
    const __m128i lo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
    const __m128i hi = _mm_loadu_si32(p + 16);
    return _mm256_inserti128_si256(_mm256_castsi128_si256(lo), _mm_alignr_epi8(hi, lo, 8), 1);
}

/** The sixteen 12-bit values of 24 bytes split by LoadSplit: ByteDecode_12 without the reduction. */
inline __m256i Unpack12(__m256i v)
{
    // Value 2j of a half is in bytes 3j and 3j + 1, value 2j + 1 in the
    // high 12 bits of bytes 3j + 1 and 3j + 2. The high half starts 4
    // bytes in.
    const __m256i gather = _mm256_setr_epi8(0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11,
                                            4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15);
    v = _mm256_shuffle_epi8(v, gather);
    return _mm256_blend_epi16(_mm256_and_si256(v, _mm256_set1_epi16(0x0FFF)), _mm256_srli_epi16(v, 4), 0xAA);
}

} // namespace
} // namespace flow::crypto::mlkem::detail::avx2

#endif // FLOWCOIN_CRYPTO_MLKEM_AVX2_H
