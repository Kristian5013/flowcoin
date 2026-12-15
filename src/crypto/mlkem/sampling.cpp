// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/mlkem/sampling.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/keccak.h>
#include <crypto/mlkem/backend.h>
#include <crypto/sha3.h>

#include <algorithm>
#include <array>
#include <atomic>

namespace flow::crypto::mlkem::detail {

namespace portable {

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

void SamplePolyCbd2(const uint8_t* in, Poly& a) noexcept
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

} // namespace portable

namespace {

std::atomic<unsigned> g_width_for_testing{0};

// ---------------------------------------------------------------------------
// WAYS sponges side by side
// ---------------------------------------------------------------------------
//
// WAYS Keccak states laid out as KeccakF1600x4 and x8 expect: lane i of way
// w at index WAYS * i + w. Both XOF inputs hash a 32-byte seed followed by
// one or two index bytes, which fits the first block: lanes 0 to 3 hold the
// seed, lane 4 the indices and the first padding byte (0x1F for SHAKE), the
// last lane of the block the final padding bit.

constexpr size_t SEED_LANES{SYM_SIZE / 8};
constexpr size_t INDEX_LANE{SEED_LANES};
static_assert(SYM_SIZE == 32);

template <unsigned WAYS>
KeccakPermutationFn Permutation() noexcept
{
    const KeccakBackend& backend = KeccakActiveBackend();
    return WAYS == 8 ? backend.x8 : WAYS == 4 ? backend.x4 : backend.x1;
}

/** Lanes of the first block in every way: the seed, and the final padding bit at the end of the rate. */
template <unsigned WAYS>
void AbsorbSeed(uint64_t* st, const uint8_t seed[SYM_SIZE], size_t rate_bytes) noexcept
{
    for (size_t i = 0; i < KECCAK_LANES * WAYS; ++i) st[i] = 0;
    for (size_t lane = 0; lane < SEED_LANES; ++lane) {
        const uint64_t value = ReadLE64(seed + 8 * lane);
        for (unsigned w = 0; w < WAYS; ++w) st[WAYS * lane + w] = value;
    }
    for (unsigned w = 0; w < WAYS; ++w) st[WAYS * (rate_bytes / 8 - 1) + w] = uint64_t{0x80} << 56;
}

/** Copy the first `lanes` lanes of way w out as bytes. */
template <unsigned WAYS>
void Extract(const uint64_t* st, unsigned w, uint8_t* out, size_t lanes) noexcept
{
    for (size_t i = 0; i < lanes; ++i) WriteLE64(out + 8 * i, st[WAYS * i + w]);
}

/**
 * SampleNTT (algorithm 7) for WAYS polynomials: *out[w] from rho ||
 * index[w], where index[w] holds the bytes j and i. Algorithm 7 squeezes 3
 * bytes at a time; the SHAKE128 rate is a multiple of 3, so taking whole
 * blocks gives the same triples. All ways are permuted until the last
 * polynomial is complete.
 */
template <unsigned WAYS>
void SampleNttWays(const uint8_t rho[SYM_SIZE], const uint16_t* index, Poly* const* out) noexcept
{
    static_assert(SHAKE128::RATE % 3 == 0);
    constexpr size_t RATE_LANES{SHAKE128::RATE / 8};
    alignas(64) uint64_t st[WAYS * KECCAK_LANES];
    AbsorbSeed<WAYS>(st, rho, SHAKE128::RATE);
    for (unsigned w = 0; w < WAYS; ++w) st[WAYS * INDEX_LANE + w] = index[w] | uint64_t{0x1F} << 16;

    const KeccakPermutationFn permute = Permutation<WAYS>();
    const auto reject = ActiveBackend().rejection_sample;
    std::array<size_t, WAYS> count{};
    uint8_t block[SHAKE128::RATE];
    for (bool incomplete = true; incomplete;) {
        permute(st);
        incomplete = false;
        for (unsigned w = 0; w < WAYS; ++w) {
            if (count[w] == DEGREE) continue;
            Extract<WAYS>(st, w, block, RATE_LANES);
            count[w] = reject(block, sizeof(block), *out[w], count[w]);
            incomplete |= count[w] < DEGREE;
        }
    }
}

/**
 * *out[w] = SamplePolyCBD_2(PRF_2(sigma, first + w)) for w < count <= WAYS:
 * PRF_2(s, b) = SHAKE256(s || b) to 128 bytes, one block. Unused ways are
 * computed and ignored.
 */
template <unsigned WAYS>
void SampleNoiseWays(const uint8_t sigma[SYM_SIZE], size_t first, Poly* const* out, size_t count) noexcept
{
    static_assert(PRF_SIZE <= SHAKE256::RATE);
    alignas(64) uint64_t st[WAYS * KECCAK_LANES];
    AbsorbSeed<WAYS>(st, sigma, SHAKE256::RATE);
    for (unsigned w = 0; w < WAYS; ++w) {
        st[WAYS * INDEX_LANE + w] = static_cast<uint8_t>(first + w) | uint64_t{0x1F} << 8;
    }
    Permutation<WAYS>()(st);
    const auto cbd = ActiveBackend().sample_poly_cbd2;
    uint8_t buf[PRF_SIZE];
    for (unsigned w = 0; w < count; ++w) {
        Extract<WAYS>(st, w, buf, PRF_SIZE / 8);
        cbd(buf, *out[w]);
    }
    MemoryCleanse(st, sizeof(st));
    MemoryCleanse(buf, sizeof(buf));
}

} // namespace

unsigned BatchWidth() noexcept
{
    const unsigned forced = g_width_for_testing.load(std::memory_order_relaxed);
    const unsigned width = forced != 0 ? forced : KeccakActiveBackend().simd_states;
    return width >= 8 ? 8 : width >= 4 ? 4 : 1;
}

void SetBatchWidthForTesting(unsigned width) noexcept
{
    g_width_for_testing.store(width, std::memory_order_relaxed);
}

size_t RejectionSample(const uint8_t* buf, size_t len, Poly& a, size_t count) noexcept
{
    return ActiveBackend().rejection_sample(buf, len, a, count);
}

void SampleNtt(const uint8_t rho[SYM_SIZE], uint8_t j, uint8_t i, Poly& a) noexcept
{
    const auto index = static_cast<uint16_t>(j | i << 8);
    Poly* const out[1]{&a};
    SampleNttWays<1>(rho, &index, out);
}

void SampleMatrix(const uint8_t rho[SYM_SIZE], bool transposed, PolyMatrix& a) noexcept
{
    // A[i][j] = SampleNTT(rho || j || i); the transpose swaps j and i.
    constexpr size_t ENTRIES{K * K};
    std::array<uint16_t, ENTRIES> index;
    std::array<Poly*, ENTRIES> out;
    for (size_t i = 0; i < K; ++i) {
        for (size_t j = 0; j < K; ++j) {
            const size_t first = transposed ? i : j;
            const size_t second = transposed ? j : i;
            index[K * i + j] = static_cast<uint16_t>(first | second << 8);
            out[K * i + j] = &a[i][j];
        }
    }
    // Full batches, then the rest one at a time. With K = 3 one entry is
    // left over, and one Keccak-f costs less than a 4-way batch.
    const unsigned width = BatchWidth();
    size_t done = 0;
    if (width == 8) {
        for (; ENTRIES - done >= 8; done += 8) SampleNttWays<8>(rho, &index[done], &out[done]);
    }
    if (width >= 4) {
        for (; ENTRIES - done >= 4; done += 4) SampleNttWays<4>(rho, &index[done], &out[done]);
    }
    for (; done < ENTRIES; ++done) SampleNttWays<1>(rho, &index[done], &out[done]);
}

void SamplePolyCbd2(const uint8_t in[PRF_SIZE], Poly& a) noexcept { ActiveBackend().sample_poly_cbd2(in, a); }

void SampleNoise(const uint8_t sigma[SYM_SIZE], std::span<Poly* const> out) noexcept
{
    // The last batch may be partly filled: with 6 or 7 polynomials and 4
    // ways, a batch with 2 or 3 used ways is still cheaper than 2 or 3
    // single permutations.
    const unsigned width = BatchWidth();
    for (size_t done = 0; done < out.size();) {
        const size_t count = std::min<size_t>(width, out.size() - done);
        switch (width) {
        case 8: SampleNoiseWays<8>(sigma, done, out.data() + done, count); break;
        case 4: SampleNoiseWays<4>(sigma, done, out.data() + done, count); break;
        default: SampleNoiseWays<1>(sigma, done, out.data() + done, count); break;
        }
        done += count;
    }
}

} // namespace flow::crypto::mlkem::detail
