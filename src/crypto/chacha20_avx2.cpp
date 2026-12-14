// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Eight-way ChaCha20 with AVX2. Compiled with -mavx2.
//
// Register i holds state word i of eight consecutive blocks, so a round is
// the scalar round with every operation applied to eight blocks at once.
// Rotations by 16 and 8 bits are byte shuffles (VPSHUFB); by 12 and 7 bits,
// shift, shift and or. After the rounds, three stages of unpacks and lane
// permutes turn the sixteen registers of words into eight blocks of 64
// bytes. A last group of fewer than eight blocks is computed whole and
// only its first blocks are used; a single block is left to the scalar code.

#include <crypto/chacha20_impl.h>
#include <crypto/cleanse.h>

#include <cstddef>
#include <cstdint>
#include <immintrin.h>

namespace flow::crypto::chacha20_detail {
namespace {

template <int N>
inline __m256i Rotl(__m256i x)
{
    return _mm256_or_si256(_mm256_slli_epi32(x, N), _mm256_srli_epi32(x, 32 - N));
}

inline void QuarterRound(__m256i& a, __m256i& b, __m256i& c, __m256i& d, __m256i rot16, __m256i rot8)
{
    a = _mm256_add_epi32(a, b);
    d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot16);
    c = _mm256_add_epi32(c, d);
    b = Rotl<12>(_mm256_xor_si256(b, c));
    a = _mm256_add_epi32(a, b);
    d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot8);
    c = _mm256_add_epi32(c, d);
    b = Rotl<7>(_mm256_xor_si256(b, c));
}

/**
 * Transpose: on entry a_k holds word k of blocks 0 .. 7 (element j for
 * block j); on exit a_j holds words 0 .. 7 of block j.
 */
inline void Transpose(__m256i& a0, __m256i& a1, __m256i& a2, __m256i& a3, __m256i& a4, __m256i& a5, __m256i& a6,
                      __m256i& a7)
{
    // Pairs of words: t0 = (w0 w1 of block 0, of block 1 | of block 4, of block 5), ...
    const __m256i t0 = _mm256_unpacklo_epi32(a0, a1);
    const __m256i t1 = _mm256_unpackhi_epi32(a0, a1);
    const __m256i t2 = _mm256_unpacklo_epi32(a2, a3);
    const __m256i t3 = _mm256_unpackhi_epi32(a2, a3);
    const __m256i t4 = _mm256_unpacklo_epi32(a4, a5);
    const __m256i t5 = _mm256_unpackhi_epi32(a4, a5);
    const __m256i t6 = _mm256_unpacklo_epi32(a6, a7);
    const __m256i t7 = _mm256_unpackhi_epi32(a6, a7);
    // Quads: u0 = (w0 .. w3 of block 0 | of block 4), u4 = (w4 .. w7 of block 0 | of block 4), ...
    const __m256i u0 = _mm256_unpacklo_epi64(t0, t2);
    const __m256i u1 = _mm256_unpackhi_epi64(t0, t2);
    const __m256i u2 = _mm256_unpacklo_epi64(t1, t3);
    const __m256i u3 = _mm256_unpackhi_epi64(t1, t3);
    const __m256i u4 = _mm256_unpacklo_epi64(t4, t6);
    const __m256i u5 = _mm256_unpackhi_epi64(t4, t6);
    const __m256i u6 = _mm256_unpacklo_epi64(t5, t7);
    const __m256i u7 = _mm256_unpackhi_epi64(t5, t7);
    // Whole blocks: the low halves give blocks 0 .. 3, the high halves 4 .. 7.
    a0 = _mm256_permute2x128_si256(u0, u4, 0x20);
    a1 = _mm256_permute2x128_si256(u1, u5, 0x20);
    a2 = _mm256_permute2x128_si256(u2, u6, 0x20);
    a3 = _mm256_permute2x128_si256(u3, u7, 0x20);
    a4 = _mm256_permute2x128_si256(u0, u4, 0x31);
    a5 = _mm256_permute2x128_si256(u1, u5, 0x31);
    a6 = _mm256_permute2x128_si256(u2, u6, 0x31);
    a7 = _mm256_permute2x128_si256(u3, u7, 0x31);
}

/** Write 32 bytes of keystream, XORed with in when in is not null. */
inline void Put(uint8_t* out, const uint8_t* in, __m256i keystream)
{
    if (in != nullptr) {
        keystream = _mm256_xor_si256(keystream, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in)));
    }
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out), keystream);
}

/**
 * Blocks counter .. counter + 7. With FULL, all eight go to out (and in);
 * otherwise their keystream goes to the 512 bytes at out.
 */
template <bool FULL>
inline void EightBlocks(const uint32_t* input, uint32_t counter, const uint8_t* in, uint8_t* out)
{
    const __m256i rot16 = _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
                                           2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    const __m256i rot8 = _mm256_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
                                          3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    const __m256i counters = _mm256_add_epi32(_mm256_set1_epi32(static_cast<int>(counter)),
                                              _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
    const auto word = [&](size_t i) { return _mm256_set1_epi32(static_cast<int>(input[i])); };

    __m256i x0 = word(0), x1 = word(1), x2 = word(2), x3 = word(3);
    __m256i x4 = word(4), x5 = word(5), x6 = word(6), x7 = word(7);
    __m256i x8 = word(8), x9 = word(9), x10 = word(10), x11 = word(11);
    __m256i x12 = counters, x13 = word(13), x14 = word(14), x15 = word(15);
    for (int round = 0; round < 10; ++round) {
        QuarterRound(x0, x4, x8, x12, rot16, rot8);
        QuarterRound(x1, x5, x9, x13, rot16, rot8);
        QuarterRound(x2, x6, x10, x14, rot16, rot8);
        QuarterRound(x3, x7, x11, x15, rot16, rot8);
        QuarterRound(x0, x5, x10, x15, rot16, rot8);
        QuarterRound(x1, x6, x11, x12, rot16, rot8);
        QuarterRound(x2, x7, x8, x13, rot16, rot8);
        QuarterRound(x3, x4, x9, x14, rot16, rot8);
    }
    x0 = _mm256_add_epi32(x0, word(0));
    x1 = _mm256_add_epi32(x1, word(1));
    x2 = _mm256_add_epi32(x2, word(2));
    x3 = _mm256_add_epi32(x3, word(3));
    x4 = _mm256_add_epi32(x4, word(4));
    x5 = _mm256_add_epi32(x5, word(5));
    x6 = _mm256_add_epi32(x6, word(6));
    x7 = _mm256_add_epi32(x7, word(7));
    x8 = _mm256_add_epi32(x8, word(8));
    x9 = _mm256_add_epi32(x9, word(9));
    x10 = _mm256_add_epi32(x10, word(10));
    x11 = _mm256_add_epi32(x11, word(11));
    x12 = _mm256_add_epi32(x12, counters);
    x13 = _mm256_add_epi32(x13, word(13));
    x14 = _mm256_add_epi32(x14, word(14));
    x15 = _mm256_add_epi32(x15, word(15));

    // x0 .. x7 become the first halves of blocks 0 .. 7, x8 .. x15 the second halves.
    Transpose(x0, x1, x2, x3, x4, x5, x6, x7);
    Transpose(x8, x9, x10, x11, x12, x13, x14, x15);
    const uint8_t* const src = FULL ? in : nullptr;
    const auto at = [&](size_t offset) { return src != nullptr ? src + offset : nullptr; };
    Put(out + 0, at(0), x0);
    Put(out + 32, at(32), x8);
    Put(out + 64, at(64), x1);
    Put(out + 96, at(96), x9);
    Put(out + 128, at(128), x2);
    Put(out + 160, at(160), x10);
    Put(out + 192, at(192), x3);
    Put(out + 224, at(224), x11);
    Put(out + 256, at(256), x4);
    Put(out + 288, at(288), x12);
    Put(out + 320, at(320), x5);
    Put(out + 352, at(352), x13);
    Put(out + 384, at(384), x6);
    Put(out + 416, at(416), x14);
    Put(out + 448, at(448), x7);
    Put(out + 480, at(480), x15);
}

} // namespace

void BlocksAvx2(const uint32_t* input, const uint8_t* in, uint8_t* out, size_t count) noexcept
{
    // Eight blocks take as long as two in the scalar code, so a single
    // block (a short message, the Poly1305 key of the AEAD) goes there.
    if (count == 1) {
        BlocksPortable(input, in, out, 1);
        return;
    }
    uint32_t counter = input[12];
    for (; count >= 8; count -= 8, counter += 8) {
        EightBlocks<true>(input, counter, in, out);
        if (in != nullptr) in += 512;
        out += 512;
    }
    if (count == 1) {
        uint32_t state[16];
        for (size_t i = 0; i < 16; ++i) state[i] = input[i];
        state[12] = counter;
        BlocksPortable(state, in, out, 1);
        MemoryCleanse(state, sizeof(state));
    } else if (count > 0) {
        alignas(32) uint8_t keystream[512];
        EightBlocks<false>(input, counter, nullptr, keystream);
        const size_t len = 64 * count;
        if (in != nullptr) {
            for (size_t i = 0; i < len; ++i) out[i] = in[i] ^ keystream[i];
        } else {
            for (size_t i = 0; i < len; ++i) out[i] = keystream[i];
        }
        // The unused blocks are keystream too; do not leave them on the stack.
        MemoryCleanse(keystream, sizeof(keystream));
    }
}

} // namespace flow::crypto::chacha20_detail
