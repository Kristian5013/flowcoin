// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the implementations of the polynomial kernels, and the choice
// between them.
//
// The NTT and the products in the NTT domain, rejection and binomial
// sampling, and compression and encoding exist in portable C++ and, on
// x86-64, with AVX2. All implementations give bit-identical results. The
// fastest one the CPU supports is selected on first use; the functions
// declared in ntt.h, sampling.h and encoding.h run it.
//
// The AVX2 kernels are compiled with -mavx2, so this header declares
// functions only: no inline function or template that a SIMD translation
// unit could instantiate with AVX instructions and the linker then share
// with portable code (see keccak_impl.h).

#ifndef FLOWCOIN_CRYPTO_MLKEM_BACKEND_H
#define FLOWCOIN_CRYPTO_MLKEM_BACKEND_H

#include <crypto/mlkem/params.h>
#include <crypto/mlkem/poly.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flow::crypto::mlkem::detail {

/**
 * One implementation of the kernels. Each has the contract of the function
 * of the same name in ntt.h, sampling.h or encoding.h; the vector arguments
 * of inner_product_ntt point to K polynomials.
 */
struct Backend {
    std::string_view name;
    void (*ntt)(Poly& p) noexcept;
    void (*inv_ntt_mont)(Poly& p) noexcept;
    void (*compute_mul_cache)(const Poly& b, PolyMulCache& cache) noexcept;
    void (*inner_product_ntt)(const Poly* a, const Poly* b, const PolyMulCache* b_cache, Poly& r) noexcept;
    size_t (*rejection_sample)(const uint8_t* buf, size_t len, Poly& a, size_t count) noexcept;
    void (*sample_poly_cbd2)(const uint8_t* in, Poly& a) noexcept;
    void (*encode_poly12)(const Poly& a, uint8_t* out) noexcept;
    void (*decode_poly12)(const uint8_t* in, Poly& a) noexcept;
    bool (*is_reduced_poly12)(const uint8_t* in) noexcept;
    void (*compress_encode_du)(const Poly& a, uint8_t* out) noexcept;
    void (*compress_encode_dv)(const Poly& a, uint8_t* out) noexcept;
    void (*decode_decompress_du)(const uint8_t* in, Poly& a) noexcept;
    void (*decode_decompress_dv)(const uint8_t* in, Poly& a) noexcept;
    void (*message_to_poly)(const uint8_t* m, Poly& a) noexcept;
    void (*poly_to_message)(const Poly& a, uint8_t* m) noexcept;
};

/** The implementations usable on this CPU, from the portable one to the fastest. */
std::span<const Backend> AvailableBackends() noexcept;

/** The implementation in use: the fastest available unless SelectBackend chose another. */
const Backend& ActiveBackend() noexcept;

/**
 * Use the implementation called name ("portable", "avx2"). For tests and
 * benchmarks; must not race with ML-KEM operations in other threads.
 * Returns false if it is not available on this CPU.
 */
bool SelectBackend(std::string_view name) noexcept;

namespace portable {
void Ntt(Poly& p) noexcept;
void InvNttMont(Poly& p) noexcept;
void ComputeMulCache(const Poly& b, PolyMulCache& cache) noexcept;
void InnerProductNtt(const Poly* a, const Poly* b, const PolyMulCache* b_cache, Poly& r) noexcept;
size_t RejectionSample(const uint8_t* buf, size_t len, Poly& a, size_t count) noexcept;
void SamplePolyCbd2(const uint8_t* in, Poly& a) noexcept;
void EncodePoly12(const Poly& a, uint8_t* out) noexcept;
void DecodePoly12(const uint8_t* in, Poly& a) noexcept;
bool IsReducedPoly12(const uint8_t* in) noexcept;
void CompressEncodeDu(const Poly& a, uint8_t* out) noexcept;
void CompressEncodeDv(const Poly& a, uint8_t* out) noexcept;
void DecodeDecompressDu(const uint8_t* in, Poly& a) noexcept;
void DecodeDecompressDv(const uint8_t* in, Poly& a) noexcept;
void MessageToPoly(const uint8_t* m, Poly& a) noexcept;
void PolyToMessage(const Poly& a, uint8_t* m) noexcept;
} // namespace portable

#ifdef FLOWCOIN_MLKEM_HAVE_AVX2
namespace avx2 {
void Ntt(Poly& p) noexcept;
void InvNttMont(Poly& p) noexcept;
void ComputeMulCache(const Poly& b, PolyMulCache& cache) noexcept;
void InnerProductNtt(const Poly* a, const Poly* b, const PolyMulCache* b_cache, Poly& r) noexcept;
size_t RejectionSample(const uint8_t* buf, size_t len, Poly& a, size_t count) noexcept;
void SamplePolyCbd2(const uint8_t* in, Poly& a) noexcept;
void EncodePoly12(const Poly& a, uint8_t* out) noexcept;
void DecodePoly12(const uint8_t* in, Poly& a) noexcept;
bool IsReducedPoly12(const uint8_t* in) noexcept;
void CompressEncodeDu(const Poly& a, uint8_t* out) noexcept;
void CompressEncodeDv(const Poly& a, uint8_t* out) noexcept;
void DecodeDecompressDu(const uint8_t* in, Poly& a) noexcept;
void DecodeDecompressDv(const uint8_t* in, Poly& a) noexcept;
void MessageToPoly(const uint8_t* m, Poly& a) noexcept;
void PolyToMessage(const Poly& a, uint8_t* m) noexcept;
} // namespace avx2
#endif

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_BACKEND_H
