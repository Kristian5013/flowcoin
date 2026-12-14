// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Compression and byte encoding with AVX2. Compiled with -mavx2; see
// avx2.h for what this file may use. The results are those of the
// portable code in encoding.cpp.

#include <crypto/mlkem/avx2.h>
#include <crypto/mlkem/backend.h>

namespace flow::crypto::mlkem::detail::avx2 {
namespace {

static_assert(DU == 10 && DV == 4);

/**
 * Compress_d of every lane, for lanes in [0, q): c = floor((2^d x +
 * (q-1)/2) / q) mod 2^d, with no division.
 *
 * The estimate e = floor(x M / 2^16), M = ceil(2^(16+d) / q), is c or
 * c - 1: x M / 2^16 exceeds 2^d x / q by less than x / 2^16 < 0.06, and
 * the rounding term (q-1)/2 / q is above 0.49. So the remainder 2^d x +
 * (q-1)/2 - e q is in [0, 2q), exact in 16 bits although its terms are
 * not, and it is at least q exactly when e = c - 1.
 */
template <unsigned D>
inline __m256i Compress(__m256i x)
{
    static_assert(D >= 1 && D <= 11);
    constexpr int32_t M{((1 << (16 + D)) + Q - 1) / Q};
    const __m256i e = _mm256_mulhi_epu16(x, _mm256_set1_epi16(static_cast<int16_t>(M)));
    const __m256i y = _mm256_add_epi16(_mm256_slli_epi16(x, D), _mm256_set1_epi16((Q - 1) / 2));
    const __m256i r = _mm256_sub_epi16(y, _mm256_mullo_epi16(e, _mm256_set1_epi16(Q)));
    const __m256i c = _mm256_sub_epi16(e, _mm256_cmpgt_epi16(r, _mm256_set1_epi16(Q - 1)));
    return _mm256_and_si256(c, _mm256_set1_epi16((1 << D) - 1));
}

/**
 * Decompress_d of every lane, given as y * 2^(15-d): VPMULHRSW by q
 * computes (y q 2^(15-d) + 2^14) >> 15 = (y q + 2^(d-1)) >> d.
 */
inline __m256i DecompressScaled(__m256i y_scaled)
{
    return _mm256_mulhrs_epi16(y_scaled, _mm256_set1_epi16(Q));
}

} // namespace

void EncodePoly12(const Poly& a, uint8_t* out) noexcept
{
    // Pairs of 12-bit values to 24-bit words, of which VPSHUFB keeps three
    // bytes each, twelve per half; VPERMD then puts the 24 bytes first.
    const __m256i pair = _mm256_set1_epi32(1 | 4096 << 16);
    const __m256i bytes = _mm256_setr_epi8(0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1,
                                           0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1);
    const __m256i order = _mm256_setr_epi32(0, 1, 2, 4, 5, 6, 3, 7);
    for (size_t i = 0; i < 16; ++i) {
        __m256i w = _mm256_madd_epi16(Canonical(Load(a.coeffs + 16 * i)), pair);
        w = _mm256_permutevar8x32_epi32(_mm256_shuffle_epi8(w, bytes), order);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 24 * i), _mm256_castsi256_si128(w));
        _mm_storel_epi64(reinterpret_cast<__m128i*>(out + 24 * i + 16), _mm256_extracti128_si256(w, 1));
    }
}

void DecodePoly12(const uint8_t* in, Poly& a) noexcept
{
    // value < 2^12 < 2q: one conditional subtraction of q, by mask.
    const __m256i q = _mm256_set1_epi16(Q);
    for (size_t i = 0; i < 16; ++i) {
        // The last group is read without the 32-byte load, which would
        // pass the end of the input.
        const __m256i v = Unpack12(i < 15 ? LoadSplit(in + 24 * i) : LoadSplit24(in + 24 * i));
        const __m256i t = _mm256_sub_epi16(v, q);
        Store(a.coeffs + 16 * i, _mm256_add_epi16(t, _mm256_and_si256(_mm256_srai_epi16(t, 15), q)));
    }
}

bool IsReducedPoly12(const uint8_t* in) noexcept
{
    const __m256i q_minus_1 = _mm256_set1_epi16(Q - 1);
    __m256i too_large = _mm256_setzero_si256();
    for (size_t i = 0; i < 16; ++i) {
        const __m256i v = Unpack12(i < 15 ? LoadSplit(in + 24 * i) : LoadSplit24(in + 24 * i));
        too_large = _mm256_or_si256(too_large, _mm256_cmpgt_epi16(v, q_minus_1));
    }
    return _mm256_testz_si256(too_large, too_large) != 0;
}

void CompressEncodeDu(const Poly& a, uint8_t* out) noexcept
{
    // Pairs of 10-bit values to 20-bit words, pairs of those to 40 bits in
    // each 64-bit quarter (the even word shifted up by 12, the quarter down
    // by 12), five bytes of which VPSHUFB keeps: ten per half. The low half
    // keeps its bytes in front, the high half places its first six behind
    // them and its last four in front, for one 16-byte and one 4-byte store.
    const __m256i pair = _mm256_set1_epi32(1 | 1024 << 16);
    const __m256i shift = _mm256_set1_epi64x(12);
    const __m256i bytes = _mm256_setr_epi8(0, 1, 2, 3, 4, 8, 9, 10, 11, 12, -1, -1, -1, -1, -1, -1,
                                           9, 10, 11, 12, -1, -1, -1, -1, -1, -1, 0, 1, 2, 3, 4, 8);
    for (size_t i = 0; i < 16; ++i) {
        __m256i w = _mm256_madd_epi16(Compress<10>(Canonical(Load(a.coeffs + 16 * i))), pair);
        w = _mm256_srli_epi64(_mm256_sllv_epi32(w, shift), 12);
        w = _mm256_shuffle_epi8(w, bytes);
        const __m128i lo = _mm256_castsi256_si128(w);
        const __m128i hi = _mm256_extracti128_si256(w, 1);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 20 * i), _mm_blend_epi16(lo, hi, 0xE0));
        _mm_storeu_si32(out + 20 * i + 16, hi);
    }
}

void CompressEncodeDv(const Poly& a, uint8_t* out) noexcept
{
    // Pairs of 4-bit values to bytes; 32 coefficients give 16 bytes. The
    // packs work within the 128-bit halves, VPERMD restores the order.
    const __m256i pair = _mm256_set1_epi32(1 | 16 << 16);
    const __m256i order = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
    for (size_t i = 0; i < 8; ++i) {
        const __m256i w0 = _mm256_madd_epi16(Compress<4>(Canonical(Load(a.coeffs + 32 * i))), pair);
        const __m256i w1 = _mm256_madd_epi16(Compress<4>(Canonical(Load(a.coeffs + 32 * i + 16))), pair);
        const __m256i w = _mm256_packus_epi16(_mm256_packus_epi32(w0, w1), _mm256_setzero_si256());
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 16 * i),
                         _mm256_castsi256_si128(_mm256_permutevar8x32_epi32(w, order)));
    }
}

void DecodeDecompressDu(const uint8_t* in, Poly& a) noexcept
{
    // Value j of eight in 10 bytes starts at bit 10j: its 16-bit word is
    // bytes (5j / 4, 5j / 4 + 1), shifted right by 2 (j % 4). Multiplying
    // by 2^(6 - 2 (j % 4)) aligns every value at bit 6; it is then masked
    // to y * 2^5 for DecompressScaled. The high half starts 2 bytes in.
    const __m256i gather = _mm256_setr_epi8(0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9,
                                            2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 8, 9, 9, 10, 10, 11);
    const __m256i align = _mm256_setr_epi16(64, 16, 4, 1, 64, 16, 4, 1, 64, 16, 4, 1, 64, 16, 4, 1);
    const __m256i mask = _mm256_set1_epi16(0x7FE0);
    for (size_t i = 0; i < 16; ++i) {
        const __m256i v = _mm256_shuffle_epi8(i < 15 ? LoadSplit(in + 20 * i) : LoadSplit20(in + 20 * i), gather);
        const __m256i y = _mm256_and_si256(_mm256_srli_epi16(_mm256_mullo_epi16(v, align), 1), mask);
        Store(a.coeffs + 16 * i, DecompressScaled(y));
    }
}

void DecodeDecompressDv(const uint8_t* in, Poly& a) noexcept
{
    // Byte j / 2 to word j; the low nibble for even j, the high one for
    // odd j, aligned at bit 11 by the multiplication and masked to y *
    // 2^11 for DecompressScaled.
    const __m256i spread = _mm256_setr_epi8(0, -1, 0, -1, 1, -1, 1, -1, 2, -1, 2, -1, 3, -1, 3, -1,
                                            4, -1, 4, -1, 5, -1, 5, -1, 6, -1, 6, -1, 7, -1, 7, -1);
    const __m256i align = _mm256_setr_epi16(2048, 128, 2048, 128, 2048, 128, 2048, 128,
                                            2048, 128, 2048, 128, 2048, 128, 2048, 128);
    const __m256i mask = _mm256_set1_epi16(0x7800);
    for (size_t i = 0; i < 16; ++i) {
        const __m128i bytes = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(in + 8 * i));
        const __m256i v = _mm256_shuffle_epi8(_mm256_broadcastsi128_si256(bytes), spread);
        Store(a.coeffs + 16 * i, DecompressScaled(_mm256_and_si256(_mm256_mullo_epi16(v, align), mask)));
    }
}

void MessageToPoly(const uint8_t* m, Poly& a) noexcept
{
    // Coefficient 16i + j is (q+1)/2 where bit j of the 16-bit word i is
    // set: compare every lane's own bit, with no branch on the message.
    const __m256i bit = _mm256_setr_epi16(1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384,
                                          static_cast<int16_t>(0x8000));
    const __m256i half = _mm256_set1_epi16((Q + 1) / 2);
    for (size_t i = 0; i < 16; ++i) {
        const auto word = static_cast<int16_t>(m[2 * i] | m[2 * i + 1] << 8);
        const __m256i set = _mm256_cmpeq_epi16(_mm256_and_si256(_mm256_set1_epi16(word), bit), bit);
        Store(a.coeffs + 16 * i, _mm256_and_si256(set, half));
    }
}

void PolyToMessage(const Poly& a, uint8_t* m) noexcept
{
    // Compress_1(x) = 1 exactly for x in [833, 2496], that is where the
    // representative in [-(q-1)/2, (q-1)/2] has |r| > 832. The comparison
    // masks become bytes and VPMOVMSKB takes one bit of each: 32
    // coefficients per 4 bytes of m.
    const __m256i quarter = _mm256_set1_epi16(832);
    for (size_t i = 0; i < 8; ++i) {
        const __m256i b0 = _mm256_cmpgt_epi16(_mm256_abs_epi16(Reduce(Load(a.coeffs + 32 * i))), quarter);
        const __m256i b1 = _mm256_cmpgt_epi16(_mm256_abs_epi16(Reduce(Load(a.coeffs + 32 * i + 16))), quarter);
        const __m256i b = _mm256_permute4x64_epi64(_mm256_packs_epi16(b0, b1), 0xD8);
        const auto bits = static_cast<uint32_t>(_mm256_movemask_epi8(b));
        for (size_t j = 0; j < 4; ++j) m[4 * i + j] = static_cast<uint8_t>(bits >> (8 * j));
    }
}

} // namespace flow::crypto::mlkem::detail::avx2
