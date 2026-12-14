// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/mlkem/ntt.h>

#include <crypto/mlkem/backend.h>
#include <crypto/mlkem/field.h>

namespace flow::crypto::mlkem::detail {

// The bounds below use |MontgomeryMul(x, z)| <= (|x| * |z| + 2^15 * q) / 2^16,
// which is less than |x| / 39 + 1665 for the twiddle factors, |z| <= (q-1)/2.
// The AVX2 kernels (ntt_avx2.cpp) do the same arithmetic in the same order.

namespace portable {

void Ntt(Poly& p) noexcept
{
    // Cooley-Tukey butterflies, algorithm 9 with the twiddle factors in
    // Montgomery form. A layer adds at most |x| / 39 + 1665 to the bound
    // |x|, so from |x| < q the seven layers stay below 16562 < 2^15
    // without reduction.
    int16_t* r = p.coeffs;
    size_t k = 1;
    for (size_t len = 128; len >= 2; len >>= 1) {
        for (size_t start = 0; start < DEGREE; start += 2 * len) {
            const int16_t zeta = NTT_ZETAS[k++];
            for (size_t j = start; j < start + len; ++j) {
                const int16_t t = MontgomeryMul(zeta, r[j + len]);
                r[j + len] = static_cast<int16_t>(r[j] - t);
                r[j] = static_cast<int16_t>(r[j] + t);
            }
        }
    }
    for (int16_t& c : p.coeffs) c = BarrettReduce(c);
}

void InvNttMont(Poly& p) noexcept
{
    // Gentleman-Sande butterflies, algorithm 10: (a, b) -> (a + b, (b - a)
    // * zeta). The differences come out of a Montgomery multiplication;
    // the sums grow, and are reduced after layers 2 and 4. With |x| < q
    // on input, the bounds after layers 1 to 6 are 6656, 2006, 4012, 1870,
    // 3740 and 7480. The last layer also applies the scaling: its sums are
    // multiplied by INVNTT_SCALE and its differences by INVNTT_LAST_ZETA,
    // which gives |x| < 2049.
    int16_t* r = p.coeffs;
    size_t k = 127;
    for (size_t len = 2; len <= 64; len <<= 1) {
        const bool reduce = len == 4 || len == 16;
        for (size_t start = 0; start < DEGREE; start += 2 * len) {
            const int16_t zeta = NTT_ZETAS[k--];
            for (size_t j = start; j < start + len; ++j) {
                const int16_t t = r[j];
                const auto sum = static_cast<int16_t>(t + r[j + len]);
                r[j] = reduce ? BarrettReduce(sum) : sum;
                r[j + len] = MontgomeryMul(zeta, static_cast<int16_t>(r[j + len] - t));
            }
        }
    }
    for (size_t j = 0; j < DEGREE / 2; ++j) {
        const int16_t t = r[j];
        r[j] = MontgomeryMul(static_cast<int16_t>(t + r[j + DEGREE / 2]), INVNTT_SCALE);
        r[j + DEGREE / 2] = MontgomeryMul(static_cast<int16_t>(r[j + DEGREE / 2] - t), INVNTT_LAST_ZETA);
    }
}

void ComputeMulCache(const Poly& b, PolyMulCache& cache) noexcept
{
    for (size_t i = 0; i < DEGREE / 2; ++i) {
        cache.coeffs[2 * i] = b.coeffs[2 * i];
        cache.coeffs[2 * i + 1] = MontgomeryMul(b.coeffs[2 * i + 1], BASEMUL_GAMMAS[i]);
    }
}

void InnerProductNtt(const Poly* a, const Poly* b, const PolyMulCache* b_cache, Poly& r) noexcept
{
    // BaseCaseMultiply (algorithm 12) per pair of coefficients:
    //   c0 = a0 * b0 + a1 * (b1 * gamma),  c1 = a0 * b1 + a1 * b0.
    // Each product is below q * (q-1)/2 or q * q in absolute value, so a
    // sum of K = 3 terms stays below 3 * (q^2 + q * (q-1)/2) < 5 * 10^7,
    // well within the q * 2^15 that MontgomeryReduce accepts. Only the odd
    // entries of the cache are read: the even ones are copies of b, laid
    // out for the AVX2 back end.
    static_assert(int64_t{K} * (int64_t{Q} * Q + int64_t{Q} * (Q - 1) / 2) < int64_t{Q} << 15);
    for (size_t i = 0; i < DEGREE; i += 2) {
        int32_t c0 = 0;
        int32_t c1 = 0;
        for (size_t j = 0; j < K; ++j) {
            const int32_t a0 = a[j].coeffs[i];
            const int32_t a1 = a[j].coeffs[i + 1];
            const int32_t b0 = b[j].coeffs[i];
            const int32_t b1 = b[j].coeffs[i + 1];
            c0 += a0 * b0 + a1 * b_cache[j].coeffs[i + 1];
            c1 += a0 * b1 + a1 * b0;
        }
        r.coeffs[i] = MontgomeryReduce(c0);
        r.coeffs[i + 1] = MontgomeryReduce(c1);
    }
}

} // namespace portable

void Ntt(Poly& p) noexcept { ActiveBackend().ntt(p); }

void InvNttMont(Poly& p) noexcept { ActiveBackend().inv_ntt_mont(p); }

void ComputeMulCache(const Poly& b, PolyMulCache& cache) noexcept { ActiveBackend().compute_mul_cache(b, cache); }

void ComputeMulCache(const PolyVec& b, PolyVecMulCache& cache) noexcept
{
    const Backend& backend = ActiveBackend();
    for (size_t j = 0; j < K; ++j) backend.compute_mul_cache(b[j], cache[j]);
}

void InnerProductNtt(const PolyVec& a, const PolyVec& b, const PolyVecMulCache& b_cache, Poly& r) noexcept
{
    ActiveBackend().inner_product_ntt(a.data(), b.data(), b_cache.data(), r);
}

} // namespace flow::crypto::mlkem::detail
