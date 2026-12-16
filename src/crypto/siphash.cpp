// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/siphash.h>

#include <crypto/common.h>

#include <bit>
#include <cassert>

namespace flow::crypto {
namespace {

// The initial state is the key mixed into "somepseudorandomlygeneratedbytes".
constexpr uint64_t IV0{0x736f6d6570736575};
constexpr uint64_t IV1{0x646f72616e646f6d};
constexpr uint64_t IV2{0x6c7967656e657261};
constexpr uint64_t IV3{0x7465646279746573};

inline void SipRound(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept
{
    v0 += v1;
    v1 = std::rotl(v1, 13);
    v1 ^= v0;
    v0 = std::rotl(v0, 32);
    v2 += v3;
    v3 = std::rotl(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = std::rotl(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = std::rotl(v1, 17);
    v1 ^= v2;
    v2 = std::rotl(v2, 32);
}

/** Two compression rounds over one message word. */
inline void Compress(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3, uint64_t word) noexcept
{
    v3 ^= word;
    SipRound(v0, v1, v2, v3);
    SipRound(v0, v1, v2, v3);
    v0 ^= word;
}

/** The last word, which carries the length in its top byte, then four
 *  finalization rounds. */
inline uint64_t Finish(uint64_t v0, uint64_t v1, uint64_t v2, uint64_t v3, uint64_t last) noexcept
{
    Compress(v0, v1, v2, v3, last);
    v2 ^= 0xFF;
    SipRound(v0, v1, v2, v3);
    SipRound(v0, v1, v2, v3);
    SipRound(v0, v1, v2, v3);
    SipRound(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

} // namespace

SipHasher::SipHasher(uint64_t k0, uint64_t k1) noexcept : m_v{IV0 ^ k0, IV1 ^ k1, IV2 ^ k0, IV3 ^ k1} {}

SipHasher& SipHasher::Write(uint64_t data) noexcept
{
    assert(m_count % 8 == 0);
    Compress(m_v[0], m_v[1], m_v[2], m_v[3], data);
    m_count += 8;
    return *this;
}

SipHasher& SipHasher::Write(std::span<const uint8_t> data) noexcept
{
    uint64_t v0 = m_v[0], v1 = m_v[1], v2 = m_v[2], v3 = m_v[3];
    uint64_t tail = m_tail;
    uint8_t count = m_count;
    for (const uint8_t byte : data) {
        tail |= uint64_t{byte} << (8 * (count % 8));
        ++count;
        if (count % 8 == 0) {
            Compress(v0, v1, v2, v3, tail);
            tail = 0;
        }
    }
    m_v[0] = v0;
    m_v[1] = v1;
    m_v[2] = v2;
    m_v[3] = v3;
    m_tail = tail;
    m_count = count;
    return *this;
}

uint64_t SipHasher::Finalize() const noexcept
{
    return Finish(m_v[0], m_v[1], m_v[2], m_v[3], m_tail | uint64_t{m_count} << 56);
}

uint64_t SipHashUint256Extra(uint64_t k0, uint64_t k1, const uint256& value, uint32_t extra) noexcept
{
    uint64_t v0 = IV0 ^ k0, v1 = IV1 ^ k1, v2 = IV2 ^ k0, v3 = IV3 ^ k1;
    for (size_t i = 0; i < uint256::SIZE; i += 8) {
        Compress(v0, v1, v2, v3, ReadLE64(value.data() + i));
    }
    // 36 bytes in all: the four of extra in the last word, the length on top.
    return Finish(v0, v1, v2, v3, uint64_t{36} << 56 | extra);
}

} // namespace flow::crypto
