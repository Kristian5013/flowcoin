// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/mlkem/sampling.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/sha3.h>

namespace flow::crypto::mlkem::detail {

size_t RejectionSample(const uint8_t* buf, size_t len, Poly& a, size_t count) noexcept
{
    // The XOF output is public (it depends on rho alone), so the running
    // time may depend on it. The comparisons are unpredictable, though (19%
    // of the values are rejected), so the main loop does not branch on
    // them: it stores every value and advances the count past the ones
    // below q. Both stores of a group stay inside the polynomial as long as
    // the count is at most 254 when the group starts.
    size_t pos = 0;
    for (; pos + 3 <= len && count <= DEGREE - 2; pos += 3) {
        const auto d1 = static_cast<uint16_t>(buf[pos] | (buf[pos + 1] & 0x0F) << 8);
        const auto d2 = static_cast<uint16_t>(buf[pos + 1] >> 4 | buf[pos + 2] << 4);
        a.coeffs[count] = static_cast<int16_t>(d1);
        count += d1 < Q;
        a.coeffs[count] = static_cast<int16_t>(d2);
        count += d2 < Q;
    }
    // The last coefficient, as algorithm 7 writes it.
    for (; pos + 3 <= len && count < DEGREE; pos += 3) {
        const auto d1 = static_cast<uint16_t>(buf[pos] | (buf[pos + 1] & 0x0F) << 8);
        const auto d2 = static_cast<uint16_t>(buf[pos + 1] >> 4 | buf[pos + 2] << 4);
        if (d1 < Q) a.coeffs[count++] = static_cast<int16_t>(d1);
        if (d2 < Q && count < DEGREE) a.coeffs[count++] = static_cast<int16_t>(d2);
    }
    return count;
}

void SampleNtt(const uint8_t rho[SYM_SIZE], uint8_t j, uint8_t i, Poly& a) noexcept
{
    // Algorithm 7 squeezes 3 bytes at a time. The rate is a multiple of 3,
    // so taking whole blocks gives the same triples.
    static_assert(SHAKE128::RATE % 3 == 0);
    SHAKE128 xof;
    const uint8_t indices[2]{j, i};
    xof.Write({rho, SYM_SIZE}).Write(indices);
    uint8_t block[SHAKE128::RATE];
    size_t count = 0;
    while (count < DEGREE) {
        xof.Squeeze(block);
        count = RejectionSample(block, sizeof(block), a, count);
    }
}

void SampleMatrix(const uint8_t rho[SYM_SIZE], bool transposed, PolyMatrix& a) noexcept
{
    for (size_t i = 0; i < K; ++i) {
        for (size_t j = 0; j < K; ++j) {
            const auto row = static_cast<uint8_t>(i);
            const auto column = static_cast<uint8_t>(j);
            if (transposed) {
                SampleNtt(rho, row, column, a[i][j]);
            } else {
                SampleNtt(rho, column, row, a[i][j]);
            }
        }
    }
}

void SamplePolyCbd2(const uint8_t in[PRF_SIZE], Poly& a) noexcept
{
    // Coefficient i is (b[4i] + b[4i+1]) - (b[4i+2] + b[4i+3]) for the bits
    // b of the input, least significant first. Sixteen coefficients per
    // 64-bit word: first add the bits of each pair.
    constexpr uint64_t EVEN_BITS{0x5555555555555555};
    for (size_t w = 0; w < DEGREE / 16; ++w) {
        const uint64_t t = ReadLE64(in + 8 * w);
        const uint64_t pair_sums = (t & EVEN_BITS) + ((t >> 1) & EVEN_BITS);
        for (unsigned j = 0; j < 16; ++j) {
            const auto x = static_cast<int16_t>((pair_sums >> (4 * j)) & 3);
            const auto y = static_cast<int16_t>((pair_sums >> (4 * j + 2)) & 3);
            a.coeffs[16 * w + j] = static_cast<int16_t>(x - y);
        }
    }
}

void SampleNoise(const uint8_t sigma[SYM_SIZE], size_t first, Poly* a, size_t count) noexcept
{
    uint8_t buf[PRF_SIZE];
    for (size_t i = 0; i < count; ++i) {
        // PRF_2(sigma, N) = SHAKE256(sigma || N, 128 bytes)
        const auto n = static_cast<uint8_t>(first + i);
        SHAKE256 prf;
        prf.Write({sigma, SYM_SIZE}).Write({&n, 1});
        prf.Squeeze(buf);
        SamplePolyCbd2(buf, a[i]);
    }
    MemoryCleanse(buf, sizeof(buf));
}

} // namespace flow::crypto::mlkem::detail
