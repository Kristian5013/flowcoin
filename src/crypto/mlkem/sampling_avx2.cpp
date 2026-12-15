// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Rejection sampling and binomial sampling with AVX2. Compiled with
// -mavx2; see avx2.h for what this file may use. The results are those of
// the portable code in sampling.cpp.

#include <crypto/mlkem/avx2.h>
#include <crypto/mlkem/backend.h>

namespace flow::crypto::mlkem::detail::avx2 {
namespace {

/**
 * For each 8-bit mask: VPSHUFB indices that move the 16-bit lanes whose
 * bit is set to the front, in order, and the number of those lanes.
 */
struct RejectionTable {
    alignas(16) uint8_t shuffle[256][16];
    uint8_t count[256];
};

consteval RejectionTable MakeRejectionTable()
{
    RejectionTable t{};
    for (unsigned mask = 0; mask < 256; ++mask) {
        unsigned n = 0;
        for (unsigned lane = 0; lane < 8; ++lane) {
            if ((mask >> lane & 1) == 0) continue;
            t.shuffle[mask][2 * n] = static_cast<uint8_t>(2 * lane);
            t.shuffle[mask][2 * n + 1] = static_cast<uint8_t>(2 * lane + 1);
            ++n;
        }
        for (unsigned k = 2 * n; k < 16; ++k) t.shuffle[mask][k] = 0x80;
        t.count[mask] = static_cast<uint8_t>(n);
    }
    return t;
}

constexpr RejectionTable REJECTION = MakeRejectionTable();

/** Store the lanes of x selected by mask at a[count] on, in order; return the new count. */
inline size_t StoreAccepted(__m128i x, unsigned mask, Poly& a, size_t count)
{
    const __m128i shuffle = _mm_load_si128(reinterpret_cast<const __m128i*>(REJECTION.shuffle[mask]));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(a.coeffs + count), _mm_shuffle_epi8(x, shuffle));
    return count + REJECTION.count[mask];
}

} // namespace

size_t RejectionSample(const uint8_t* buf, size_t len, Poly& a, size_t count) noexcept
{
    // 24 bytes hold sixteen 12-bit candidates, eight per 128-bit half. The
    // accepted ones of each half are moved to its front and stored at the
    // end of a, all eight lanes of it; the vector loop therefore runs while
    // 16 lanes of a are left. The data is public, see sampling.cpp: the
    // table lookups may depend on it. The rest, and the last coefficients,
    // are left to the portable code.
    const __m256i q = _mm256_set1_epi16(Q);
    size_t pos = 0;
    for (; pos + 24 <= len && count + 16 <= DEGREE; pos += 24) {
        const __m256i v = Unpack12(pos + 32 <= len ? LoadSplit(buf + pos) : LoadSplit24(buf + pos));
        // One byte per lane, 0xFF where the value is below q: bits 0-7 of
        // the mask for the low half, bits 16-23 for the high half.
        const __m256i accepted = _mm256_packs_epi16(_mm256_cmpgt_epi16(q, v), _mm256_setzero_si256());
        const auto mask = static_cast<uint32_t>(_mm256_movemask_epi8(accepted));
        count = StoreAccepted(_mm256_castsi256_si128(v), mask & 0xFF, a, count);
        count = StoreAccepted(_mm256_extracti128_si256(v, 1), mask >> 16 & 0xFF, a, count);
    }
    return portable::RejectionSample(buf + pos, len - pos, a, count);
}

void SamplePolyCbd2(const uint8_t* in, Poly& a) noexcept
{
    // Coefficient i is (b[4i] + b[4i+1]) - (b[4i+2] + b[4i+3]) for the bits
    // b of the input: the low nibble of byte j gives coefficient 2j, the
    // high nibble 2j + 1. 32 bytes give 64 coefficients.
    const __m256i bits01 = _mm256_set1_epi8(0x55);
    const __m256i pairs = _mm256_set1_epi8(0x33);
    const __m256i nibble = _mm256_set1_epi8(0x0F);
    const __m256i bias = _mm256_set1_epi8(3);
    for (size_t i = 0; i < 4; ++i) {
        const __m256i x = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + 32 * i));
        // Each 2-bit field: the sum of its two bits.
        const __m256i s =
            _mm256_add_epi8(_mm256_and_si256(x, bits01), _mm256_and_si256(_mm256_srli_epi16(x, 1), bits01));
        // Each nibble: first pair - second pair + 3, in [1, 5], so no
        // nibble borrows from the next.
        const __m256i d = _mm256_sub_epi8(_mm256_add_epi8(_mm256_and_si256(s, pairs), pairs),
                                          _mm256_and_si256(_mm256_srli_epi16(s, 2), pairs));
        const __m256i lo = _mm256_sub_epi8(_mm256_and_si256(d, nibble), bias);
        const __m256i hi = _mm256_sub_epi8(_mm256_and_si256(_mm256_srli_epi16(d, 4), nibble), bias);
        // Interleaved: coefficients 0-15 and 32-47 of the 64, then 16-31
        // and 48-63, as bytes; sign-extended to 16 bits.
        const __m256i first = _mm256_unpacklo_epi8(lo, hi);
        const __m256i second = _mm256_unpackhi_epi8(lo, hi);
        int16_t* out = a.coeffs + 64 * i;
        Store(out, _mm256_cvtepi8_epi16(_mm256_castsi256_si128(first)));
        Store(out + 16, _mm256_cvtepi8_epi16(_mm256_castsi256_si128(second)));
        Store(out + 32, _mm256_cvtepi8_epi16(_mm256_extracti128_si256(first, 1)));
        Store(out + 48, _mm256_cvtepi8_epi16(_mm256_extracti128_si256(second, 1)));
    }
}

} // namespace flow::crypto::mlkem::detail::avx2
