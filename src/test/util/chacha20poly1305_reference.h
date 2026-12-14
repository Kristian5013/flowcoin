// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Reference ChaCha20, Poly1305 and AEAD_CHACHA20_POLY1305 for the tests: the
// pseudocode of RFC 8439 written out, sharing no code with src/crypto/.
// Poly1305 computes with plain big numbers, reduced modulo 2^130 - 5 by
// long division, one bit at a time. Slow on purpose.

#ifndef FLOWCOIN_TEST_UTIL_CHACHA20POLY1305_REFERENCE_H
#define FLOWCOIN_TEST_UTIL_CHACHA20POLY1305_REFERENCE_H

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace flow::test::ref {

using Bytes = std::vector<uint8_t>;

inline uint32_t Load32(const uint8_t* p)
{
    return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
}

inline void Store32(uint8_t* p, uint32_t v)
{
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

inline uint32_t Rotl(uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }

/** The quarter round of RFC 8439 section 2.1, on four words of x. */
inline void QuarterRound(uint32_t* x, int a, int b, int c, int d)
{
    x[a] += x[b]; x[d] ^= x[a]; x[d] = Rotl(x[d], 16);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = Rotl(x[b], 12);
    x[a] += x[b]; x[d] ^= x[a]; x[d] = Rotl(x[d], 8);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = Rotl(x[b], 7);
}

/** chacha20_block of RFC 8439 section 2.3.1. */
inline std::array<uint8_t, 64> ChaCha20Block(std::span<const uint8_t, 32> key, uint32_t counter,
                                             std::span<const uint8_t, 12> nonce)
{
    uint32_t state[16]{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; ++i) state[4 + i] = Load32(key.data() + 4 * i);
    state[12] = counter;
    for (int i = 0; i < 3; ++i) state[13 + i] = Load32(nonce.data() + 4 * i);
    uint32_t working[16];
    std::copy(std::begin(state), std::end(state), working);
    for (int i = 1; i <= 10; ++i) {
        // inner_block: a column round, then a diagonal round.
        QuarterRound(working, 0, 4, 8, 12);
        QuarterRound(working, 1, 5, 9, 13);
        QuarterRound(working, 2, 6, 10, 14);
        QuarterRound(working, 3, 7, 11, 15);
        QuarterRound(working, 0, 5, 10, 15);
        QuarterRound(working, 1, 6, 11, 12);
        QuarterRound(working, 2, 7, 8, 13);
        QuarterRound(working, 3, 4, 9, 14);
    }
    std::array<uint8_t, 64> out;
    for (int i = 0; i < 16; ++i) Store32(out.data() + 4 * i, state[i] + working[i]);
    return out;
}

/**
 * len bytes of keystream from block counter of nonce on. Past block 2^32 - 1
 * the stream goes on at block 0 of the nonce whose first word is one more
 * (mod 2^32), as in Bitcoin Core: the first nonce word and the counter form
 * one 64-bit block number.
 */
inline Bytes ChaCha20Stream(std::span<const uint8_t, 32> key, std::span<const uint8_t, 12> nonce, uint32_t counter,
                            size_t len)
{
    Bytes out;
    out.reserve(len);
    std::array<uint8_t, 12> n;
    std::copy(nonce.begin(), nonce.end(), n.begin());
    uint64_t block = uint64_t{Load32(nonce.data())} << 32 | counter;
    while (out.size() < len) {
        Store32(n.data(), static_cast<uint32_t>(block >> 32));
        const std::array<uint8_t, 64> keystream = ChaCha20Block(key, static_cast<uint32_t>(block), n);
        out.insert(out.end(), keystream.begin(), keystream.begin() + std::min<size_t>(64, len - out.size()));
        ++block;
    }
    return out;
}

/** chacha20_encrypt of RFC 8439 section 2.4.1, with the counter carry of ChaCha20Stream. */
inline Bytes ChaCha20Encrypt(std::span<const uint8_t, 32> key, std::span<const uint8_t, 12> nonce, uint32_t counter,
                             std::span<const uint8_t> plain)
{
    Bytes out = ChaCha20Stream(key, nonce, counter, plain.size());
    for (size_t i = 0; i < plain.size(); ++i) out[i] ^= plain[i];
    return out;
}

/** A number below 2^320: ten 32-bit limbs, the least significant first. */
struct Num {
    std::array<uint32_t, 10> w{};
};

/** The number whose little-endian bytes are le (at most 40). */
inline Num NumFromBytes(std::span<const uint8_t> le)
{
    Num n;
    for (size_t i = 0; i < le.size(); ++i) n.w[i / 4] |= uint32_t{le[i]} << (8 * (i % 4));
    return n;
}

/** a + b; the callers keep sums below 2^320. */
inline Num Add(const Num& a, const Num& b)
{
    Num r;
    uint64_t carry = 0;
    for (size_t i = 0; i < 10; ++i) {
        carry += uint64_t{a.w[i]} + b.w[i];
        r.w[i] = static_cast<uint32_t>(carry);
        carry >>= 32;
    }
    return r;
}

/** a - b for a >= b. */
inline Num Sub(const Num& a, const Num& b)
{
    Num r;
    uint64_t borrow = 0;
    for (size_t i = 0; i < 10; ++i) {
        const uint64_t t = uint64_t{a.w[i]} - b.w[i] - borrow;
        r.w[i] = static_cast<uint32_t>(t);
        borrow = t >> 63;
    }
    return r;
}

/** a * b, schoolbook; the callers keep products below 2^320. */
inline Num Mul(const Num& a, const Num& b)
{
    Num r;
    for (size_t i = 0; i < 10; ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; i + j < 10; ++j) {
            const uint64_t t = uint64_t{a.w[i]} * b.w[j] + r.w[i + j] + carry;
            r.w[i + j] = static_cast<uint32_t>(t);
            carry = t >> 32;
        }
    }
    return r;
}

inline bool Less(const Num& a, const Num& b)
{
    for (size_t i = 10; i-- > 0;) {
        if (a.w[i] != b.w[i]) return a.w[i] < b.w[i];
    }
    return false;
}

/** a mod m by binary long division: the bits of a enter the remainder from the top down. */
inline Num Mod(const Num& a, const Num& m)
{
    Num rem;
    for (size_t bit = 320; bit-- > 0;) {
        for (size_t i = 10; i-- > 1;) rem.w[i] = rem.w[i] << 1 | rem.w[i - 1] >> 31;
        rem.w[0] = rem.w[0] << 1 | ((a.w[bit / 32] >> (bit % 32)) & 1);
        if (!Less(rem, m)) rem = Sub(rem, m);
    }
    return rem;
}

/** p = 2^130 - 5. */
inline Num Poly1305Prime()
{
    Num p;
    p.w = {0xfffffffb, 0xffffffff, 0xffffffff, 0xffffffff, 3};
    return p;
}

/** r from the first half of a Poly1305 key, clamped as RFC 8439 section 2.5.1 says. */
inline Num Poly1305R(std::span<const uint8_t, 32> key)
{
    std::array<uint8_t, 16> r;
    std::copy(key.begin(), key.begin() + 16, r.begin());
    // r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
    r[3] &= 15;
    r[7] &= 15;
    r[11] &= 15;
    r[15] &= 15;
    r[4] &= 252;
    r[8] &= 252;
    r[12] &= 252;
    return NumFromBytes(r);
}

/** poly1305_mac of RFC 8439 section 2.5.1. */
inline std::array<uint8_t, 16> Poly1305(std::span<const uint8_t, 32> key, std::span<const uint8_t> msg)
{
    const Num r = Poly1305R(key);
    const Num s = NumFromBytes(key.subspan(16, 16));
    const Num p = Poly1305Prime();
    Num a;
    for (size_t i = 0; i < msg.size(); i += 16) {
        // The block with a 0x01 byte after it: 2^(8 len) is added.
        const size_t len = std::min<size_t>(16, msg.size() - i);
        uint8_t block[17]{};
        std::copy(msg.begin() + i, msg.begin() + i + len, block);
        block[len] = 1;
        a = Add(a, NumFromBytes(std::span<const uint8_t>{block, len + 1}));
        a = Mod(Mul(r, a), p);
    }
    a = Add(a, s);
    std::array<uint8_t, 16> tag;
    for (size_t i = 0; i < 16; ++i) tag[i] = static_cast<uint8_t>(a.w[i / 4] >> (8 * (i % 4)));
    return tag;
}

/** chacha20_aead_encrypt of RFC 8439 section 2.8.1: the ciphertext, then the tag. */
inline Bytes AeadEncrypt(std::span<const uint8_t, 32> key, std::span<const uint8_t, 12> nonce,
                         std::span<const uint8_t> aad, std::span<const uint8_t> plain)
{
    // poly1305_key_gen (section 2.6): the first 32 bytes of block 0.
    const std::array<uint8_t, 64> block0 = ChaCha20Block(key, 0, nonce);
    std::array<uint8_t, 32> otk;
    std::copy(block0.begin(), block0.begin() + 32, otk.begin());

    Bytes out = ChaCha20Encrypt(key, nonce, 1, plain);
    Bytes mac_data(aad.begin(), aad.end());
    mac_data.resize((mac_data.size() + 15) / 16 * 16);
    mac_data.insert(mac_data.end(), out.begin(), out.end());
    mac_data.resize((mac_data.size() + 15) / 16 * 16);
    for (const uint64_t len : {uint64_t{aad.size()}, uint64_t{plain.size()}}) {
        for (int i = 0; i < 8; ++i) mac_data.push_back(static_cast<uint8_t>(len >> (8 * i)));
    }
    const std::array<uint8_t, 16> tag = Poly1305(otk, mac_data);
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

} // namespace flow::test::ref

#endif // FLOWCOIN_TEST_UTIL_CHACHA20POLY1305_REFERENCE_H
