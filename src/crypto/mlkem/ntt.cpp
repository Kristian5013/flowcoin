// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/mlkem/ntt.h>

#include <crypto/mlkem/field.h>

namespace flow::crypto::mlkem::detail {

void Ntt(Poly& p) noexcept
{
    // Cooley-Tukey butterflies, algorithm 9 with the twiddle factors in
    // Montgomery form. Each layer adds less than q to the bound, so the
    // coefficients stay below 8q < 2^15 over the seven layers without
    // reduction; |t| < q since |zeta| <= (q-1)/2.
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
    // Gentleman-Sande butterflies, algorithm 10. The sums are reduced in
    // every layer and the differences come out of a Montgomery
    // multiplication, so every layer maps |x| < q to |x| < q.
    int16_t* r = p.coeffs;
    size_t k = 127;
    for (size_t len = 2; len <= 128; len <<= 1) {
        for (size_t start = 0; start < DEGREE; start += 2 * len) {
            const int16_t zeta = NTT_ZETAS[k--];
            for (size_t j = start; j < start + len; ++j) {
                const int16_t t = r[j];
                r[j] = BarrettReduce(static_cast<int16_t>(t + r[j + len]));
                r[j + len] = MontgomeryMul(zeta, static_cast<int16_t>(r[j + len] - t));
            }
        }
    }
    for (int16_t& c : p.coeffs) c = MontgomeryMul(c, INVNTT_SCALE);
}

void ComputeMulCache(const Poly& b, PolyMulCache& cache) noexcept
{
    for (size_t i = 0; i < DEGREE / 2; ++i) cache.coeffs[i] = MontgomeryMul(b.coeffs[2 * i + 1], BASEMUL_GAMMAS[i]);
}

void ComputeMulCache(const PolyVec& b, PolyVecMulCache& cache) noexcept
{
    for (size_t j = 0; j < K; ++j) ComputeMulCache(b[j], cache[j]);
}

void InnerProductNtt(const PolyVec& a, const PolyVec& b, const PolyVecMulCache& b_cache, Poly& r) noexcept
{
    // BaseCaseMultiply (algorithm 12) per pair of coefficients:
    //   c0 = a0 * b0 + a1 * (b1 * gamma),  c1 = a0 * b1 + a1 * b0.
    // Each product is below q * (q-1)/2 or q * q in absolute value, so a
    // sum of K = 3 terms stays below 3 * (q^2 + q * (q-1)/2) < 5 * 10^7,
    // well within the q * 2^15 that MontgomeryReduce accepts.
    static_assert(int64_t{K} * (int64_t{Q} * Q + int64_t{Q} * (Q - 1) / 2) < int64_t{Q} << 15);
    for (size_t i = 0; i < DEGREE / 2; ++i) {
        int32_t c0 = 0;
        int32_t c1 = 0;
        for (size_t j = 0; j < K; ++j) {
            const int32_t a0 = a[j].coeffs[2 * i];
            const int32_t a1 = a[j].coeffs[2 * i + 1];
            const int32_t b0 = b[j].coeffs[2 * i];
            const int32_t b1 = b[j].coeffs[2 * i + 1];
            c0 += a0 * b0 + a1 * b_cache[j].coeffs[i];
            c1 += a0 * b1 + a1 * b0;
        }
        r.coeffs[2 * i] = MontgomeryReduce(c0);
        r.coeffs[2 * i + 1] = MontgomeryReduce(c1);
    }
}

} // namespace flow::crypto::mlkem::detail
