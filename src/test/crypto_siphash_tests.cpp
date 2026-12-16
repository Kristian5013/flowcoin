// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of SipHash-2-4 (src/crypto/siphash.h): the 64 vectors of the SipHash
// reference, key 00..0f and the messages 00, 00 01, ... up to 63 bytes, as
// OpenSSL 4.0.3 computes them; the same messages written in pieces and in
// words; and SipHashUint256Extra against the general hasher.
//
// The vectors come from OpenSSL's SIPHASH MAC, whose eight output bytes are
// the little-endian hash:
//     openssl mac -macopt hexkey:000102030405060708090a0b0c0d0e0f
//                 -macopt size:8 -in <message> SIPHASH

#include <test/util/framework.h>
#include <test/util/random.h>

#include <crypto/siphash.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

using namespace flow;
using namespace flow::crypto;

namespace {

constexpr uint64_t K0{0x0706050403020100};
constexpr uint64_t K1{0x0f0e0d0c0b0a0908};

constexpr std::array<uint64_t, 64> VECTORS{
    0x726fdb47dd0e0e31, 0x74f839c593dc67fd, 0x0d6c8009d9a94f5a,
    0x85676696d7fb7e2d, 0xcf2794e0277187b7, 0x18765564cd99a68d,
    0xcbc9466e58fee3ce, 0xab0200f58b01d137, 0x93f5f5799a932462,
    0x9e0082df0ba9e4b0, 0x7a5dbbc594ddb9f3, 0xf4b32f46226bada7,
    0x751e8fbc860ee5fb, 0x14ea5627c0843d90, 0xf723ca908e7af2ee,
    0xa129ca6149be45e5, 0x3f2acc7f57c29bdb, 0x699ae9f52cbe4794,
    0x4bc1b3f0968dd39c, 0xbb6dc91da77961bd, 0xbed65cf21aa2ee98,
    0xd0f2cbb02e3b67c7, 0x93536795e3a33e88, 0xa80c038ccd5ccec8,
    0xb8ad50c6f649af94, 0xbce192de8a85b8ea, 0x17d835b85bbb15f3,
    0x2f2e6163076bcfad, 0xde4daaaca71dc9a5, 0xa6a2506687956571,
    0xad87a3535c49ef28, 0x32d892fad841c342, 0x7127512f72f27cce,
    0xa7f32346f95978e3, 0x12e0b01abb051238, 0x15e034d40fa197ae,
    0x314dffbe0815a3b4, 0x027990f029623981, 0xcadcd4e59ef40c4d,
    0x9abfd8766a33735c, 0x0e3ea96b5304a7d0, 0xad0c42d6fc585992,
    0x187306c89bc215a9, 0xd4a60abcf3792b95, 0xf935451de4f21df2,
    0xa9538f0419755787, 0xdb9acddff56ca510, 0xd06c98cd5c0975eb,
    0xe612a3cb9ecba951, 0xc766e62cfcadaf96, 0xee64435a9752fe72,
    0xa192d576b245165a, 0x0a8787bf8ecb74b2, 0x81b3e73d20b49b6f,
    0x7fa8220ba3b2ecea, 0x245731c13ca42499, 0xb78dbfaf3a8d83bd,
    0xea1ad565322a1a0b, 0x60e61c23a3795013, 0x6606d7e446282b93,
    0x6ca4ecb15c5f91e1, 0x9f626da15c9625f3, 0xe51b38608ef25f57,
    0x958a324ceb064572,
};

/** The reference message of length n: the bytes 0, 1, ..., n - 1. */
std::vector<uint8_t> Message(size_t n)
{
    std::vector<uint8_t> message(n);
    for (size_t i = 0; i < n; ++i) message[i] = static_cast<uint8_t>(i);
    return message;
}

} // namespace

FLOW_TEST(crypto_siphash, vectors)
{
    bool ok = true;
    for (size_t n = 0; n < VECTORS.size(); ++n) {
        ok = ok && SipHasher{K0, K1}.Write(Message(n)).Finalize() == VECTORS[n];
    }
    FLOW_CHECK(ok);
}

FLOW_TEST(crypto_siphash, pieces_and_words)
{
    // Each message written in random pieces, one hasher finalized along the
    // way: the hash of every prefix is the vector of its length.
    test::TestRng rng{"siphash pieces"};
    bool ok = true;
    for (int round = 0; round < 200; ++round) {
        const std::vector<uint8_t> message = Message(VECTORS.size() - 1);
        SipHasher hasher{K0, K1};
        size_t done = 0;
        while (done < message.size()) {
            const size_t piece = rng.Below(std::min<size_t>(message.size() - done, 17) + 1);
            hasher.Write(std::span{message}.subspan(done, piece));
            done += piece;
            ok = ok && hasher.Finalize() == VECTORS[done];
        }
    }
    FLOW_CHECK(ok);
    // Whole words: the eight bytes 8i..8i+7 as one little-endian word, then
    // the rest as bytes.
    SipHasher words{K0, K1};
    for (uint64_t i = 0; i < 7; ++i) {
        uint64_t word = 0;
        for (uint64_t b = 0; b < 8; ++b) word |= (8 * i + b) << (8 * b);
        words.Write(word);
        FLOW_CHECK_EQUAL(words.Finalize(), VECTORS[8 * (i + 1)]);
    }
    const std::vector<uint8_t> message = Message(63);
    words.Write(std::span{message}.subspan(56));
    FLOW_CHECK_EQUAL(words.Finalize(), VECTORS[63]);
}

FLOW_TEST(crypto_siphash, uint256_extra)
{
    // The 36-byte reference message is a uint256 of bytes 0..31 and the extra
    // word 0x23222120.
    const std::vector<uint8_t> message = Message(32);
    const uint256 value{std::span<const uint8_t, 32>{message}};
    FLOW_CHECK_EQUAL(SipHashUint256Extra(K0, K1, value, 0x23222120), VECTORS[36]);
    // Random keys, values and extras against the general hasher.
    test::TestRng rng{"siphash uint256 extra"};
    bool ok = true;
    for (int i = 0; i < 1000; ++i) {
        const uint64_t k0 = rng.Word64(), k1 = rng.Word64();
        const std::vector<uint8_t> bytes = rng.Next(32);
        const uint256 v{std::span<const uint8_t, 32>{bytes}};
        const uint32_t extra = rng.Word();
        const std::array<uint8_t, 4> extra_bytes{static_cast<uint8_t>(extra), static_cast<uint8_t>(extra >> 8),
                                                 static_cast<uint8_t>(extra >> 16), static_cast<uint8_t>(extra >> 24)};
        const uint64_t expected = SipHasher{k0, k1}.Write(bytes).Write(extra_bytes).Finalize();
        ok = ok && SipHashUint256Extra(k0, k1, v, extra) == expected;
    }
    FLOW_CHECK(ok);
}
