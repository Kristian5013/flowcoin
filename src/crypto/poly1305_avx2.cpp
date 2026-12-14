// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Four-way Poly1305 with AVX2. Compiled with -mavx2.
//
// The blocks are dealt to four lanes in turn, and each lane runs Horner's
// rule with r^4 in place of r: h_lane = (h_lane + block) r^4. The last step
// multiplies the lane that holds block j of the last group by r^(4 - j)
// instead, and the sum of the lanes is then the polynomial of the whole
// message (Goll and Gueron, "Vectorization of Poly1305", 2015). Numbers are
// held in radix 2^26, one 64-bit element per limb and lane, so that
// VPMULUDQ multiplies one limb of all four lanes at once.
//
// Limb bounds (checked by interval arithmetic over the whole loop): after a
// multiplication and the lazy carries, limbs 1 and 4 may exceed 2^26 - 1 by
// up to 49 and 25, the others not at all; adding a block keeps every limb
// below 2^28, so the 25 products of a multiplication, with r limbs below
// 2^26 and 5 r below 2^29, sum to less than 2^58 per limb.

#include <crypto/poly1305_impl.h>

#include <cstddef>
#include <cstdint>
#include <immintrin.h>

namespace flow::crypto::poly1305_detail {
namespace {

__extension__ typedef unsigned __int128 u128; // GCC and Clang; -Wpedantic needs __extension__

constexpr uint64_t MASK26{(uint64_t{1} << 26) - 1};

/** Below this many blocks the setup costs more than the vectors save. */
constexpr size_t MIN_BLOCKS{16};

/** A number per lane, limb i of all four lanes in v[i]. */
struct Limbs {
    __m256i v[5];
};

/** Multiplier: r[i] its limbs, s[i] = 5 r[i] for the products that wrap past 2^130. */
struct Multiplier {
    __m256i r[5];
    __m256i s[5];
};

inline __m256i Mul(__m256i a, __m256i b) { return _mm256_mul_epu32(a, b); }

inline __m256i Add(__m256i a, __m256i b) { return _mm256_add_epi64(a, b); }

/** d = h * m mod p before carrying: limb k of the product collects h_i m_j with i + j = k or k + 5. */
inline Limbs Multiply(const Limbs& h, const Multiplier& m)
{
    const __m256i* x = h.v;
    const __m256i* r = m.r;
    const __m256i* s = m.s;
    Limbs d;
    d.v[0] = Add(Add(Add(Mul(x[0], r[0]), Mul(x[1], s[4])), Add(Mul(x[2], s[3]), Mul(x[3], s[2]))), Mul(x[4], s[1]));
    d.v[1] = Add(Add(Add(Mul(x[0], r[1]), Mul(x[1], r[0])), Add(Mul(x[2], s[4]), Mul(x[3], s[3]))), Mul(x[4], s[2]));
    d.v[2] = Add(Add(Add(Mul(x[0], r[2]), Mul(x[1], r[1])), Add(Mul(x[2], r[0]), Mul(x[3], s[4]))), Mul(x[4], s[3]));
    d.v[3] = Add(Add(Add(Mul(x[0], r[3]), Mul(x[1], r[2])), Add(Mul(x[2], r[1]), Mul(x[3], r[0]))), Mul(x[4], s[4]));
    d.v[4] = Add(Add(Add(Mul(x[0], r[4]), Mul(x[1], r[3])), Add(Mul(x[2], r[2]), Mul(x[3], r[1]))), Mul(x[4], r[0]));
    return d;
}

/**
 * Lazy carries, two chains side by side (Bernstein and Schwabe, "NEON
 * crypto", 2012): 3 -> 4 and 0 -> 1, 4 -> 0 (times 5) and 1 -> 2, 0 -> 1 and
 * 2 -> 3, then 3 -> 4.
 */
inline void Carry(Limbs& d)
{
    const __m256i mask = _mm256_set1_epi64x(MASK26);
    __m256i c;
    c = _mm256_srli_epi64(d.v[3], 26);
    d.v[3] = _mm256_and_si256(d.v[3], mask);
    d.v[4] = Add(d.v[4], c);
    c = _mm256_srli_epi64(d.v[0], 26);
    d.v[0] = _mm256_and_si256(d.v[0], mask);
    d.v[1] = Add(d.v[1], c);
    c = _mm256_srli_epi64(d.v[4], 26);
    d.v[4] = _mm256_and_si256(d.v[4], mask);
    d.v[0] = Add(d.v[0], Add(c, _mm256_slli_epi64(c, 2)));
    c = _mm256_srli_epi64(d.v[1], 26);
    d.v[1] = _mm256_and_si256(d.v[1], mask);
    d.v[2] = Add(d.v[2], c);
    c = _mm256_srli_epi64(d.v[0], 26);
    d.v[0] = _mm256_and_si256(d.v[0], mask);
    d.v[1] = Add(d.v[1], c);
    c = _mm256_srli_epi64(d.v[2], 26);
    d.v[2] = _mm256_and_si256(d.v[2], mask);
    d.v[3] = Add(d.v[3], c);
    c = _mm256_srli_epi64(d.v[3], 26);
    d.v[3] = _mm256_and_si256(d.v[3], mask);
    d.v[4] = Add(d.v[4], c);
}

/**
 * Four blocks in 26-bit limbs, the 2^128 bit set. The unpacks deal them to
 * the lanes in the order 0, 2, 1, 3.
 */
inline Limbs LoadBlocks(const uint8_t* in)
{
    const __m256i mask = _mm256_set1_epi64x(MASK26);
    const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in));      // blocks 0, 1
    const __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + 32)); // blocks 2, 3
    const __m256i lo = _mm256_unpacklo_epi64(a, b); // bits 0 .. 63 of blocks 0, 2, 1, 3
    const __m256i hi = _mm256_unpackhi_epi64(a, b); // bits 64 .. 127
    Limbs m;
    m.v[0] = _mm256_and_si256(lo, mask);
    m.v[1] = _mm256_and_si256(_mm256_srli_epi64(lo, 26), mask);
    m.v[2] = _mm256_and_si256(_mm256_or_si256(_mm256_srli_epi64(lo, 52), _mm256_slli_epi64(hi, 12)), mask);
    m.v[3] = _mm256_and_si256(_mm256_srli_epi64(hi, 14), mask);
    m.v[4] = _mm256_or_si256(_mm256_srli_epi64(hi, 40), _mm256_set1_epi64x(uint64_t{1} << 24));
    return m;
}

inline Multiplier MakeMultiplier(__m256i r0, __m256i r1, __m256i r2, __m256i r3, __m256i r4)
{
    Multiplier m{{r0, r1, r2, r3, r4}, {}};
    for (size_t i = 0; i < 5; ++i) m.s[i] = Add(m.r[i], _mm256_slli_epi64(m.r[i], 2));
    return m;
}

inline uint64_t SumLanes(__m256i v)
{
    const __m128i s = _mm_add_epi64(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
    return static_cast<uint64_t>(_mm_cvtsi128_si64(s)) + static_cast<uint64_t>(_mm_extract_epi64(s, 1));
}

} // namespace

void BlocksAvx2(Poly1305State& st, const uint8_t* in, size_t count) noexcept
{
    if (count < MIN_BLOCKS) {
        BlocksPortable(st, in, count, 1);
        return;
    }
    if (!st.powers_ready) ComputePowers(st);
    const auto& p = st.powers; // p[k] = r^(k+1)
    const auto power = [&](size_t k, size_t i) { return static_cast<long long>(p[k][i]); };

    // r^4 in every lane for the loop; for the last step, r^4, r^2, r^3, r
    // in the lanes holding blocks 0, 2, 1, 3 of the last group.
    Multiplier loop, last;
    {
        __m256i rl[5], rf[5];
        for (size_t i = 0; i < 5; ++i) {
            rl[i] = _mm256_set1_epi64x(power(3, i));
            rf[i] = _mm256_setr_epi64x(power(3, i), power(1, i), power(2, i), power(0, i));
        }
        loop = MakeMultiplier(rl[0], rl[1], rl[2], rl[3], rl[4]);
        last = MakeMultiplier(rf[0], rf[1], rf[2], rf[3], rf[4]);
    }

    // The accumulator so far joins block 0 in lane 0. It is below
    // 2^130 + 2^128 (h[2] <= 4), so its top limb is below 2^27.
    const uint64_t h0 = st.h[0], h1 = st.h[1], h2 = st.h[2];
    Limbs h = LoadBlocks(in);
    h.v[0] = Add(h.v[0], _mm256_setr_epi64x(static_cast<long long>(h0 & MASK26), 0, 0, 0));
    h.v[1] = Add(h.v[1], _mm256_setr_epi64x(static_cast<long long>((h0 >> 26) & MASK26), 0, 0, 0));
    h.v[2] = Add(h.v[2], _mm256_setr_epi64x(static_cast<long long>(((h0 >> 52) | (h1 << 12)) & MASK26), 0, 0, 0));
    h.v[3] = Add(h.v[3], _mm256_setr_epi64x(static_cast<long long>((h1 >> 14) & MASK26), 0, 0, 0));
    h.v[4] = Add(h.v[4], _mm256_setr_epi64x(static_cast<long long>((h1 >> 40) | (h2 << 24)), 0, 0, 0));

    const size_t groups = count / 4;
    for (size_t g = 1; g < groups; ++g) {
        Limbs d = Multiply(h, loop);
        Carry(d);
        const Limbs m = LoadBlocks(in + 64 * g);
        for (size_t i = 0; i < 5; ++i) h.v[i] = Add(d.v[i], m.v[i]);
    }
    Limbs d = Multiply(h, last);
    Carry(d);

    // Sum of the lanes, carried into limbs below 2^26 (limb 1 at most
    // 2^26), then back to radix 2^64: below 2^130 + 2^26, so h[2] <= 4.
    uint64_t l[5];
    for (size_t i = 0; i < 5; ++i) l[i] = SumLanes(d.v[i]);
    for (size_t i = 0; i < 4; ++i) {
        l[i + 1] += l[i] >> 26;
        l[i] &= MASK26;
    }
    l[0] += (l[4] >> 26) * 5;
    l[4] &= MASK26;
    l[1] += l[0] >> 26;
    l[0] &= MASK26;
    u128 t = u128{l[0]} + (u128{l[1]} << 26) + (u128{l[2]} << 52);
    st.h[0] = static_cast<uint64_t>(t);
    t = (t >> 64) + (u128{l[3]} << 14) + (u128{l[4]} << 40);
    st.h[1] = static_cast<uint64_t>(t);
    st.h[2] = static_cast<uint64_t>(t >> 64);

    BlocksPortable(st, in + 64 * groups, count % 4, 1);
}

} // namespace flow::crypto::poly1305_detail
