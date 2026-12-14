// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The NTT, NTT^-1 and the products in the NTT domain with AVX2. Compiled
// with -mavx2; see avx2.h for what this file may use.
//
// The arithmetic is that of ntt.cpp, operation for operation, so the
// results are bit-identical. Register r holds coefficients 16r to 16r + 15.
// A butterfly layer with len >= 16 combines whole registers. For len = 8, 4
// and 2 the two registers of a pair are first rearranged (Swap128, Swap64,
// Swap32) so that the partners of each butterfly sit in the same lane of
// the two registers, and arranged back afterwards: every function takes and
// returns the coefficients in their natural order.

#include <crypto/mlkem/avx2.h>
#include <crypto/mlkem/backend.h>

namespace flow::crypto::mlkem::detail::avx2 {
namespace {

/** Twiddle factors whose lane l holds NTT_ZETAS[first + step * (l / width)]. */
consteval Twiddle Spread(int first, int step, int width)
{
    Twiddle t{};
    for (int lane = 0; lane < 16; ++lane) {
        const int16_t z = NTT_ZETAS[static_cast<size_t>(first + step * (lane / width))];
        t.z.v[lane] = z;
        t.z_qinv.v[lane] = TimesQinv(z);
    }
    return t;
}

/**
 * The twiddle factors in the order the kernels use them. The pairs of
 * registers (2p, 2p + 1), p = 0 .. 7, have their own for the layers with
 * len <= 8.
 */
struct NttTables {
    /** NTT_ZETAS[k] in every lane, k = 1 .. 15; [0] is unused. */
    Twiddle broadcast[16];
    /** NTT, len = 8, 4, 2: one twiddle per 8, 4 and 2 lanes. */
    Twiddle len8[8];
    Twiddle len4[8];
    Twiddle len2[8];
    /** NTT^-1, len = 2, 4, 8. */
    Twiddle inv_len2[8];
    Twiddle inv_len4[8];
    Twiddle inv_len8[8];
    /** The last layer of NTT^-1: INVNTT_SCALE for the sums, INVNTT_LAST_ZETA for the differences. */
    Twiddle inv_scale;
    Twiddle inv_last;
    /** BASEMUL_GAMMAS[8i + l / 2] in lane l of entry i. */
    Twiddle gammas[16];
};

consteval NttTables MakeNttTables()
{
    NttTables t{};
    for (int k = 1; k < 16; ++k) t.broadcast[k] = Broadcast(NTT_ZETAS[static_cast<size_t>(k)]);
    for (int p = 0; p < 8; ++p) {
        // Pair p covers the blocks 2p .. 2p + 1 of len 8, 4p .. 4p + 3 of
        // len 4 and 8p .. 8p + 7 of len 2. The NTT takes the twiddle
        // factors of a layer in increasing order, NTT^-1 in decreasing.
        t.len8[p] = Spread(16 + 2 * p, 1, 8);
        t.len4[p] = Spread(32 + 4 * p, 1, 4);
        t.len2[p] = Spread(64 + 8 * p, 1, 2);
        t.inv_len2[p] = Spread(127 - 8 * p, -1, 2);
        t.inv_len4[p] = Spread(63 - 4 * p, -1, 4);
        t.inv_len8[p] = Spread(31 - 2 * p, -1, 8);
    }
    t.inv_scale = Broadcast(INVNTT_SCALE);
    t.inv_last = Broadcast(INVNTT_LAST_ZETA);
    for (size_t i = 0; i < 16; ++i) {
        for (size_t lane = 0; lane < 16; ++lane) {
            const int16_t gamma = BASEMUL_GAMMAS[8 * i + lane / 2];
            t.gammas[i].z.v[lane] = gamma;
            t.gammas[i].z_qinv.v[lane] = TimesQinv(gamma);
        }
    }
    return t;
}

constexpr NttTables TABLES = MakeNttTables();

/** Cooley-Tukey butterflies: (a, b) = (a + b * z, a - b * z). */
inline void ForwardButterfly(__m256i& a, __m256i& b, const Twiddle& t)
{
    const __m256i bz = MulMont(b, t);
    b = _mm256_sub_epi16(a, bz);
    a = _mm256_add_epi16(a, bz);
}

/** Gentleman-Sande butterflies: (a, b) = (a + b, (b - a) * z). */
inline void InverseButterfly(__m256i& a, __m256i& b, const Twiddle& t)
{
    const __m256i diff = _mm256_sub_epi16(b, a);
    a = _mm256_add_epi16(a, b);
    b = MulMont(diff, t);
}

// The rearrangements of a pair of registers. Each is its own inverse.

/** (a, b) = (a0 b0, a1 b1) in 128-bit halves. */
inline void Swap128(__m256i& a, __m256i& b)
{
    const __m256i lo = _mm256_permute2x128_si256(a, b, 0x20);
    b = _mm256_permute2x128_si256(a, b, 0x31);
    a = lo;
}

/** (a, b) = (a0 b0 a2 b2, a1 b1 a3 b3) in 64-bit quarters. */
inline void Swap64(__m256i& a, __m256i& b)
{
    const __m256i lo = _mm256_unpacklo_epi64(a, b);
    b = _mm256_unpackhi_epi64(a, b);
    a = lo;
}

/** (a, b) = (a0 b0 a2 b2 .., a1 b1 a3 b3 ..) in 32-bit elements. */
inline void Swap32(__m256i& a, __m256i& b)
{
    const __m256i lo = _mm256_blend_epi32(a, _mm256_slli_epi64(b, 32), 0xAA);
    b = _mm256_blend_epi32(_mm256_srli_epi64(a, 32), b, 0xAA);
    a = lo;
}

/**
 * The NTT layers with len = 8, 4 and 2 on the registers 2p and 2p + 1, and
 * the final reduction. After Swap128, lanes 0-7 of a and b are the halves
 * of register 2p, lanes 8-15 those of 2p + 1: one block of len 8 per 8
 * lanes. After Swap64 a 64-bit quarter of a and the same quarter of b form
 * a block of len 4, and after Swap32 a 32-bit element of each a block of
 * len 2, in the order of the blocks.
 */
inline void NttLastLayers(__m256i& a, __m256i& b, size_t p)
{
    Swap128(a, b);
    ForwardButterfly(a, b, TABLES.len8[p]);
    Swap64(a, b);
    ForwardButterfly(a, b, TABLES.len4[p]);
    Swap32(a, b);
    ForwardButterfly(a, b, TABLES.len2[p]);
    a = Reduce(a);
    b = Reduce(b);
    Swap32(a, b);
    Swap64(a, b);
    Swap128(a, b);
}

/** The NTT^-1 layers with len = 2, 4 and 8 on the registers 2p and 2p + 1, the reverse of NttLastLayers. */
inline void InvNttFirstLayers(__m256i& a, __m256i& b, size_t p)
{
    Swap128(a, b);
    Swap64(a, b);
    Swap32(a, b);
    InverseButterfly(a, b, TABLES.inv_len2[p]);
    Swap32(a, b);
    InverseButterfly(a, b, TABLES.inv_len4[p]);
    a = Reduce(a);
    Swap64(a, b);
    InverseButterfly(a, b, TABLES.inv_len8[p]);
    Swap128(a, b);
}

/** MontgomeryReduce of each 32-bit lane; the result is in the low 16 bits of the lane. */
inline __m256i MontgomeryReduce32(__m256i x)
{
    const __m256i t = _mm256_mullo_epi16(x, _mm256_set1_epi16(QINV));
    return _mm256_sub_epi16(_mm256_srli_epi32(x, 16), _mm256_mulhi_epi16(t, _mm256_set1_epi16(Q)));
}

} // namespace

void Ntt(Poly& p) noexcept
{
    int16_t* c = p.coeffs;
    // Layer 1 (len 128): register r with r + 8.
    for (size_t r = 0; r < 8; ++r) {
        __m256i a = Load(c + 16 * r);
        __m256i b = Load(c + 16 * (r + 8));
        ForwardButterfly(a, b, TABLES.broadcast[1]);
        Store(c + 16 * r, a);
        Store(c + 16 * (r + 8), b);
    }
    // Layers 2 to 7 on each half, in registers.
    for (size_t h = 0; h < 2; ++h) {
        int16_t* d = c + 128 * h;
        __m256i r0 = Load(d), r1 = Load(d + 16), r2 = Load(d + 32), r3 = Load(d + 48);
        __m256i r4 = Load(d + 64), r5 = Load(d + 80), r6 = Load(d + 96), r7 = Load(d + 112);
        // len 64: r with r + 4.
        ForwardButterfly(r0, r4, TABLES.broadcast[2 + h]);
        ForwardButterfly(r1, r5, TABLES.broadcast[2 + h]);
        ForwardButterfly(r2, r6, TABLES.broadcast[2 + h]);
        ForwardButterfly(r3, r7, TABLES.broadcast[2 + h]);
        // len 32: r with r + 2.
        ForwardButterfly(r0, r2, TABLES.broadcast[4 + 2 * h]);
        ForwardButterfly(r1, r3, TABLES.broadcast[4 + 2 * h]);
        ForwardButterfly(r4, r6, TABLES.broadcast[5 + 2 * h]);
        ForwardButterfly(r5, r7, TABLES.broadcast[5 + 2 * h]);
        // len 16: r with r + 1.
        ForwardButterfly(r0, r1, TABLES.broadcast[8 + 4 * h]);
        ForwardButterfly(r2, r3, TABLES.broadcast[9 + 4 * h]);
        ForwardButterfly(r4, r5, TABLES.broadcast[10 + 4 * h]);
        ForwardButterfly(r6, r7, TABLES.broadcast[11 + 4 * h]);
        // len 8, 4 and 2.
        NttLastLayers(r0, r1, 4 * h);
        NttLastLayers(r2, r3, 4 * h + 1);
        NttLastLayers(r4, r5, 4 * h + 2);
        NttLastLayers(r6, r7, 4 * h + 3);
        Store(d, r0);
        Store(d + 16, r1);
        Store(d + 32, r2);
        Store(d + 48, r3);
        Store(d + 64, r4);
        Store(d + 80, r5);
        Store(d + 96, r6);
        Store(d + 112, r7);
    }
}

void InvNttMont(Poly& p) noexcept
{
    int16_t* c = p.coeffs;
    // Layers 1 to 6 on each half, in registers; the sums are reduced after
    // the layers with len 4 and 16.
    for (size_t h = 0; h < 2; ++h) {
        int16_t* d = c + 128 * h;
        __m256i r0 = Load(d), r1 = Load(d + 16), r2 = Load(d + 32), r3 = Load(d + 48);
        __m256i r4 = Load(d + 64), r5 = Load(d + 80), r6 = Load(d + 96), r7 = Load(d + 112);
        // len 2, 4 and 8.
        InvNttFirstLayers(r0, r1, 4 * h);
        InvNttFirstLayers(r2, r3, 4 * h + 1);
        InvNttFirstLayers(r4, r5, 4 * h + 2);
        InvNttFirstLayers(r6, r7, 4 * h + 3);
        // len 16: r with r + 1.
        InverseButterfly(r0, r1, TABLES.broadcast[15 - 4 * h]);
        InverseButterfly(r2, r3, TABLES.broadcast[14 - 4 * h]);
        InverseButterfly(r4, r5, TABLES.broadcast[13 - 4 * h]);
        InverseButterfly(r6, r7, TABLES.broadcast[12 - 4 * h]);
        r0 = Reduce(r0);
        r2 = Reduce(r2);
        r4 = Reduce(r4);
        r6 = Reduce(r6);
        // len 32: r with r + 2.
        InverseButterfly(r0, r2, TABLES.broadcast[7 - 2 * h]);
        InverseButterfly(r1, r3, TABLES.broadcast[7 - 2 * h]);
        InverseButterfly(r4, r6, TABLES.broadcast[6 - 2 * h]);
        InverseButterfly(r5, r7, TABLES.broadcast[6 - 2 * h]);
        // len 64: r with r + 4.
        InverseButterfly(r0, r4, TABLES.broadcast[3 - h]);
        InverseButterfly(r1, r5, TABLES.broadcast[3 - h]);
        InverseButterfly(r2, r6, TABLES.broadcast[3 - h]);
        InverseButterfly(r3, r7, TABLES.broadcast[3 - h]);
        Store(d, r0);
        Store(d + 16, r1);
        Store(d + 32, r2);
        Store(d + 48, r3);
        Store(d + 64, r4);
        Store(d + 80, r5);
        Store(d + 96, r6);
        Store(d + 112, r7);
    }
    // Layer 7 (len 128) with the scaling.
    for (size_t r = 0; r < 8; ++r) {
        const __m256i a = Load(c + 16 * r);
        const __m256i b = Load(c + 16 * (r + 8));
        Store(c + 16 * r, MulMont(_mm256_add_epi16(a, b), TABLES.inv_scale));
        Store(c + 16 * (r + 8), MulMont(_mm256_sub_epi16(b, a), TABLES.inv_last));
    }
}

void ComputeMulCache(const Poly& b, PolyMulCache& cache) noexcept
{
    // Odd lanes: b[2i + 1] * gamma_i; even lanes keep b[2i].
    for (size_t i = 0; i < 16; ++i) {
        const __m256i x = Load(b.coeffs + 16 * i);
        Store(cache.coeffs + 16 * i, _mm256_blend_epi16(x, MulMont(x, TABLES.gammas[i]), 0xAA));
    }
}

void InnerProductNtt(const Poly* a, const Poly* b, const PolyMulCache* b_cache, Poly& r) noexcept
{
    // VPMADDWD multiplies the 16-bit lanes and adds the products of each
    // pair into 32 bits: with the cache (b0, b1 * gamma) it gives c0 = a0
    // b0 + a1 b1 gamma, with b's pairs swapped to (b1, b0) c1 = a0 b1 + a1
    // b0. The sums over the K terms are those of ntt.cpp, and so is their
    // reduction.
    const __m256i swap_pairs = _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
                                                2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    for (size_t i = 0; i < DEGREE; i += 16) {
        __m256i c0 = _mm256_setzero_si256();
        __m256i c1 = _mm256_setzero_si256();
        for (size_t j = 0; j < K; ++j) {
            const __m256i x = Load(a[j].coeffs + i);
            c0 = _mm256_add_epi32(c0, _mm256_madd_epi16(x, Load(b_cache[j].coeffs + i)));
            c1 = _mm256_add_epi32(c1, _mm256_madd_epi16(x, _mm256_shuffle_epi8(Load(b[j].coeffs + i), swap_pairs)));
        }
        // c0 to the even lanes, c1 to the odd ones.
        const __m256i odd = _mm256_slli_epi32(MontgomeryReduce32(c1), 16);
        Store(r.coeffs + i, _mm256_blend_epi16(MontgomeryReduce32(c0), odd, 0xAA));
    }
}

} // namespace flow::crypto::mlkem::detail::avx2
