// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/mlkem/encoding.h>

#include <crypto/ct.h>
#include <crypto/mlkem/backend.h>
#include <crypto/mlkem/field.h>

#include <numeric>

namespace flow::crypto::mlkem::detail {
namespace {

/**
 * The bit layout of ByteEncode_d and ByteDecode_d: value i occupies bits
 * d*i to d*i + d - 1 of the byte string, least significant bit first
 * (BitsToBytes and BytesToBits, algorithms 3 and 4). VALUES = 8 / gcd(d, 8)
 * consecutive values fill BYTES whole bytes, so strings are processed in
 * groups of that size.
 */
template <unsigned D>
struct Packing {
    static constexpr unsigned VALUES{8 / std::gcd(D, 8u)};
    static constexpr unsigned BYTES{VALUES * D / 8};
    static_assert(VALUES * D <= 64 && DEGREE % VALUES == 0);
};

/** ByteEncode_d of value(0) .. value(255), each below 2^d. */
template <unsigned D, typename ValueFn>
void Pack(uint8_t* out, ValueFn value) noexcept
{
    using P = Packing<D>;
    for (size_t i = 0; i < DEGREE; i += P::VALUES, out += P::BYTES) {
        uint64_t bits = 0;
        for (unsigned j = 0; j < P::VALUES; ++j) bits |= uint64_t{value(i + j)} << (D * j);
        for (unsigned b = 0; b < P::BYTES; ++b) out[b] = static_cast<uint8_t>(bits >> (8 * b));
    }
}

/** ByteDecode_d without the reduction mod q: store(i, value i) for i = 0 .. 255. */
template <unsigned D, typename StoreFn>
void Unpack(const uint8_t* in, StoreFn store) noexcept
{
    using P = Packing<D>;
    for (size_t i = 0; i < DEGREE; i += P::VALUES, in += P::BYTES) {
        uint64_t bits = 0;
        for (unsigned b = 0; b < P::BYTES; ++b) bits |= uint64_t{in[b]} << (8 * b);
        for (unsigned j = 0; j < P::VALUES; ++j) {
            store(i + j, static_cast<uint16_t>((bits >> (D * j)) & ((1u << D) - 1)));
        }
    }
}

/** ByteEncode_d(Compress_d(a)), each coefficient reduced to [0, q) first. */
template <unsigned D>
void CompressEncodeAny(const Poly& a, uint8_t* out) noexcept
{
    Pack<D>(out, [&](size_t i) { return Compress<D>(static_cast<uint16_t>(Canonical(a.coeffs[i]))); });
}

/** Decompress_d(ByteDecode_d(in)). */
template <unsigned D>
void DecodeDecompressAny(const uint8_t* in, Poly& a) noexcept
{
    Unpack<D>(in, [&](size_t i, uint16_t value) { a.coeffs[i] = static_cast<int16_t>(Decompress<D>(value)); });
}

} // namespace

namespace portable {

void EncodePoly12(const Poly& a, uint8_t* out) noexcept
{
    Pack<12>(out, [&](size_t i) { return static_cast<uint16_t>(Canonical(a.coeffs[i])); });
}

void DecodePoly12(const uint8_t* in, Poly& a) noexcept
{
    Unpack<12>(in, [&](size_t i, uint16_t value) {
        // value < 2^12 < 2q, so one conditional subtraction of q reduces
        // it; the condition becomes a mask.
        const int16_t t = static_cast<int16_t>(value - Q);
        a.coeffs[i] = static_cast<int16_t>(t + ((t >> 15) & Q));
    });
}

bool IsReducedPoly12(const uint8_t* in) noexcept
{
    uint32_t too_large = 0;
    Unpack<12>(in, [&](size_t, uint16_t value) { too_large |= (uint32_t{Q} - 1 - value) >> 31; });
    return too_large == 0;
}

void CompressEncodeDu(const Poly& a, uint8_t* out) noexcept { CompressEncodeAny<DU>(a, out); }
void CompressEncodeDv(const Poly& a, uint8_t* out) noexcept { CompressEncodeAny<DV>(a, out); }
void DecodeDecompressDu(const uint8_t* in, Poly& a) noexcept { DecodeDecompressAny<DU>(in, a); }
void DecodeDecompressDv(const uint8_t* in, Poly& a) noexcept { DecodeDecompressAny<DV>(in, a); }

void MessageToPoly(const uint8_t* m, Poly& a) noexcept
{
    for (size_t i = 0; i < SYM_SIZE; ++i) {
        for (unsigned j = 0; j < 8; ++j) {
            // Bit j of m[i] as a mask of all zeros or all ones; the barrier
            // keeps the compiler from selecting with a branch on the bit.
            const uint16_t mask = ValueBarrier(static_cast<uint16_t>(-((m[i] >> j) & 1)));
            a.coeffs[8 * i + j] = static_cast<int16_t>(mask & ((Q + 1) / 2));
        }
    }
}

void PolyToMessage(const Poly& a, uint8_t* m) noexcept
{
    Pack<1>(m, [&](size_t i) { return Compress<1>(static_cast<uint16_t>(Canonical(a.coeffs[i]))); });
}

} // namespace portable

void EncodePoly12(const Poly& a, uint8_t out[POLY_BYTES]) noexcept { ActiveBackend().encode_poly12(a, out); }

void DecodePoly12(const uint8_t in[POLY_BYTES], Poly& a) noexcept { ActiveBackend().decode_poly12(in, a); }

bool IsReducedPoly12(const uint8_t in[POLY_BYTES]) noexcept { return ActiveBackend().is_reduced_poly12(in); }

static_assert(DU != DV);

template <unsigned D>
void CompressEncode(const Poly& a, uint8_t out[EncodedSize(D)]) noexcept
{
    if constexpr (D == DU) {
        ActiveBackend().compress_encode_du(a, out);
    } else {
        ActiveBackend().compress_encode_dv(a, out);
    }
}

template <unsigned D>
void DecodeDecompress(const uint8_t in[EncodedSize(D)], Poly& a) noexcept
{
    if constexpr (D == DU) {
        ActiveBackend().decode_decompress_du(in, a);
    } else {
        ActiveBackend().decode_decompress_dv(in, a);
    }
}

template void CompressEncode<DU>(const Poly&, uint8_t*) noexcept;
template void CompressEncode<DV>(const Poly&, uint8_t*) noexcept;
template void DecodeDecompress<DU>(const uint8_t*, Poly&) noexcept;
template void DecodeDecompress<DV>(const uint8_t*, Poly&) noexcept;

void MessageToPoly(const uint8_t m[SYM_SIZE], Poly& a) noexcept { ActiveBackend().message_to_poly(m, a); }

void PolyToMessage(const Poly& a, uint8_t m[SYM_SIZE]) noexcept { ActiveBackend().poly_to_message(a, m); }

} // namespace flow::crypto::mlkem::detail
