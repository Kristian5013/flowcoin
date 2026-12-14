// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/mlkem/kpke.h>

#include <crypto/cleanse.h>
#include <crypto/ct.h>
#include <crypto/mlkem/encoding.h>
#include <crypto/mlkem/field.h>
#include <crypto/mlkem/hash.h>
#include <crypto/mlkem/ntt.h>
#include <crypto/mlkem/poly.h>
#include <crypto/mlkem/sampling.h>

#include <array>
#include <cstring>

// FIPS 203 section 3.3 requires intermediate values to be destroyed when
// they are no longer needed. Each function keeps its working values in one
// local struct that wipes itself on the way out.

namespace flow::crypto::mlkem::detail {
namespace {

/** r += a. */
void PolyAdd(Poly& r, const Poly& a) noexcept
{
    for (size_t i = 0; i < DEGREE; ++i) r.coeffs[i] = static_cast<int16_t>(r.coeffs[i] + a.coeffs[i]);
}

/** r = a - b. */
void PolySub(Poly& r, const Poly& a, const Poly& b) noexcept
{
    for (size_t i = 0; i < DEGREE; ++i) r.coeffs[i] = static_cast<int16_t>(a.coeffs[i] - b.coeffs[i]);
}

} // namespace

void PkeKeyGen(const uint8_t d[SYM_SIZE], uint8_t ek[ENCAPSULATION_KEY_SIZE], uint8_t dk[POLYVEC_BYTES]) noexcept
{
    struct Work {
        uint8_t rho_sigma[2 * SYM_SIZE];
        PolyMatrix a;
        PolyVec s;
        PolyVec e;
        PolyVecMulCache s_cache;
        Poly t;
        ~Work() { MemoryCleanse(this, sizeof(*this)); }
    } work;

    // (rho, sigma) = G(d || k)
    const auto k = static_cast<uint8_t>(K);
    HashG({d, SYM_SIZE}, {&k, 1}, work.rho_sigma);
    const uint8_t* rho = work.rho_sigma;
    const uint8_t* sigma = work.rho_sigma + SYM_SIZE;
    // rho is part of the public key, and SampleNTT branches on its expansion.
    Declassify(rho, SYM_SIZE);

    SampleMatrix(rho, /*transposed=*/false, work.a);
    // The noise counter N runs over s, then e.
    std::array<Poly*, 2 * K> noise;
    for (size_t i = 0; i < K; ++i) {
        noise[i] = &work.s[i];
        noise[K + i] = &work.e[i];
    }
    SampleNoise(sigma, noise);
    for (Poly& p : work.s) Ntt(p);
    for (Poly& p : work.e) Ntt(p);
    ComputeMulCache(work.s, work.s_cache);

    for (size_t i = 0; i < K; ++i) {
        // t[i] = (A o s)[i] + e[i]. The inner product comes with a factor
        // 2^-16, which multiplying by R in Montgomery form removes:
        // |t| < q + (q-1)/2.
        InnerProductNtt(work.a[i], work.s, work.s_cache, work.t);
        for (size_t c = 0; c < DEGREE; ++c) {
            work.t.coeffs[c] = static_cast<int16_t>(MontgomeryMul(work.t.coeffs[c], MONT_R) + work.e[i].coeffs[c]);
        }
        EncodePoly12(work.t, ek + i * POLY_BYTES);
        EncodePoly12(work.s[i], dk + i * POLY_BYTES);
    }
    std::memcpy(ek + EK_RHO_OFFSET, rho, SYM_SIZE);
}

void PkeEncrypt(const uint8_t ek[ENCAPSULATION_KEY_SIZE], const uint8_t m[SYM_SIZE], const uint8_t r[SYM_SIZE],
                uint8_t c[CIPHERTEXT_SIZE]) noexcept
{
    struct Work {
        PolyMatrix a_transposed;
        PolyVec t;
        PolyVec y;
        PolyVec e1;
        Poly e2;
        PolyVecMulCache y_cache;
        Poly u;
        Poly v;
        Poly mu;
        ~Work() { MemoryCleanse(this, sizeof(*this)); }
    } work;

    for (size_t i = 0; i < K; ++i) DecodePoly12(ek + i * POLY_BYTES, work.t[i]);
    SampleMatrix(ek + EK_RHO_OFFSET, /*transposed=*/true, work.a_transposed);
    // The noise counter N runs over y, then e1, then e2.
    std::array<Poly*, 2 * K + 1> noise;
    for (size_t i = 0; i < K; ++i) {
        noise[i] = &work.y[i];
        noise[K + i] = &work.e1[i];
    }
    noise[2 * K] = &work.e2;
    SampleNoise(r, noise);
    for (Poly& p : work.y) Ntt(p);
    ComputeMulCache(work.y, work.y_cache);

    // u = NTT^-1(A^T o y) + e1, |u| < q + 2
    for (size_t i = 0; i < K; ++i) {
        InnerProductNtt(work.a_transposed[i], work.y, work.y_cache, work.u);
        InvNttMont(work.u);
        PolyAdd(work.u, work.e1[i]);
        CompressEncode<DU>(work.u, c + i * EncodedSize(DU));
    }

    // v = NTT^-1(t^T o y) + e2 + mu, |v| < q + 2 + (q+1)/2
    InnerProductNtt(work.t, work.y, work.y_cache, work.v);
    InvNttMont(work.v);
    PolyAdd(work.v, work.e2);
    MessageToPoly(m, work.mu);
    PolyAdd(work.v, work.mu);
    CompressEncode<DV>(work.v, c + C1_SIZE);
}

void PkeDecrypt(const uint8_t dk[POLYVEC_BYTES], const uint8_t c[CIPHERTEXT_SIZE], uint8_t m[SYM_SIZE]) noexcept
{
    struct Work {
        PolyVec u;
        PolyVec s;
        PolyVecMulCache u_cache;
        Poly v;
        Poly w;
        ~Work() { MemoryCleanse(this, sizeof(*this)); }
    } work;

    for (size_t i = 0; i < K; ++i) {
        DecodeDecompress<DU>(c + i * EncodedSize(DU), work.u[i]);
        Ntt(work.u[i]);
        DecodePoly12(dk + i * POLY_BYTES, work.s[i]);
    }
    DecodeDecompress<DV>(c + C1_SIZE, work.v);
    ComputeMulCache(work.u, work.u_cache);

    // w = v - NTT^-1(s^T o NTT(u)), |w| < 2q
    InnerProductNtt(work.s, work.u, work.u_cache, work.w);
    InvNttMont(work.w);
    PolySub(work.w, work.v, work.w);
    PolyToMessage(work.w, m);
}

} // namespace flow::crypto::mlkem::detail
