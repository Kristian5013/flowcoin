// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <arith_uint256.h>

#include <crypto/common.h>
#include <uint256.h>

#include <bit>
#include <cassert>

namespace flow {

__extension__ typedef unsigned __int128 u128; // GCC and Clang; -Wpedantic needs __extension__

arith_uint256& arith_uint256::operator+=(const arith_uint256& b) noexcept
{
    uint64_t carry = 0;
    for (size_t i = 0; i < WIDTH; ++i) {
        const u128 sum = u128{m_limbs[i]} + b.m_limbs[i] + carry;
        m_limbs[i] = static_cast<uint64_t>(sum);
        carry = static_cast<uint64_t>(sum >> 64);
    }
    return *this;
}

arith_uint256& arith_uint256::operator-=(const arith_uint256& b) noexcept
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < WIDTH; ++i) {
        // A borrow wraps the difference around 2^128 and sets its high half.
        const u128 difference = u128{m_limbs[i]} - b.m_limbs[i] - borrow;
        m_limbs[i] = static_cast<uint64_t>(difference);
        borrow = static_cast<uint64_t>(difference >> 64) & 1;
    }
    return *this;
}

arith_uint256& arith_uint256::operator*=(const arith_uint256& b) noexcept
{
    // Schoolbook, keeping only the products below 2^256. Each step is at
    // most (2^64 - 1)^2 + 2 (2^64 - 1) = 2^128 - 1, so it fits in a u128.
    std::array<uint64_t, WIDTH> product{};
    for (size_t i = 0; i < WIDTH; ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; i + j < WIDTH; ++j) {
            const u128 step = u128{m_limbs[i]} * b.m_limbs[j] + product[i + j] + carry;
            product[i + j] = static_cast<uint64_t>(step);
            carry = static_cast<uint64_t>(step >> 64);
        }
    }
    m_limbs = product;
    return *this;
}

arith_uint256& arith_uint256::operator/=(const arith_uint256& b)
{
    // Long division, one quotient bit at a time, as Bitcoin Core does: slow,
    // but it runs once per header at most.
    const unsigned int divisor_bits = b.bits();
    if (divisor_bits == 0) throw uint_error{"division by zero"};
    arith_uint256 remainder = *this;
    *this = 0;
    const unsigned int dividend_bits = remainder.bits();
    if (divisor_bits > dividend_bits) return *this;
    unsigned int shift = dividend_bits - divisor_bits;
    arith_uint256 divisor = b << shift;
    while (true) {
        if (remainder >= divisor) {
            remainder -= divisor;
            m_limbs[shift / 64] |= uint64_t{1} << (shift % 64);
        }
        if (shift == 0) break;
        divisor >>= 1;
        --shift;
    }
    return *this;
}

arith_uint256& arith_uint256::operator<<=(unsigned int shift) noexcept
{
    const std::array<uint64_t, WIDTH> value = m_limbs;
    const size_t limbs = shift / 64;
    const unsigned int bits = shift % 64;
    m_limbs.fill(0);
    for (size_t i = limbs; i < WIDTH; ++i) {
        m_limbs[i] = value[i - limbs] << bits;
        if (bits != 0 && i > limbs) m_limbs[i] |= value[i - limbs - 1] >> (64 - bits);
    }
    return *this;
}

arith_uint256& arith_uint256::operator>>=(unsigned int shift) noexcept
{
    const std::array<uint64_t, WIDTH> value = m_limbs;
    const size_t limbs = shift / 64;
    const unsigned int bits = shift % 64;
    m_limbs.fill(0);
    for (size_t i = 0; i + limbs < WIDTH; ++i) {
        m_limbs[i] = value[i + limbs] >> bits;
        if (bits != 0 && i + limbs + 1 < WIDTH) m_limbs[i] |= value[i + limbs + 1] << (64 - bits);
    }
    return *this;
}

arith_uint256 arith_uint256::operator~() const noexcept
{
    arith_uint256 result;
    for (size_t i = 0; i < WIDTH; ++i) result.m_limbs[i] = ~m_limbs[i];
    return result;
}

unsigned int arith_uint256::bits() const noexcept
{
    for (size_t i = WIDTH; i-- > 0;) {
        if (m_limbs[i] != 0) return static_cast<unsigned int>(64 * i + std::bit_width(m_limbs[i]));
    }
    return 0;
}

arith_uint256& arith_uint256::SetCompact(uint32_t compact, bool* negative, bool* overflow) noexcept
{
    const uint32_t size = compact >> 24;
    uint32_t word = compact & 0x007fffff;
    if (size <= 3) {
        word >>= 8 * (3 - size);
        *this = word;
    } else {
        *this = word;
        *this <<= 8 * (size - 3);
    }
    if (negative) *negative = word != 0 && (compact & 0x00800000) != 0;
    if (overflow) *overflow = word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    return *this;
}

uint32_t arith_uint256::GetCompact(bool negative) const noexcept
{
    uint32_t size = (bits() + 7) / 8;
    uint32_t compact;
    if (size <= 3) {
        compact = static_cast<uint32_t>(GetLow64() << 8 * (3 - size));
    } else {
        compact = static_cast<uint32_t>((*this >> 8 * (size - 3)).GetLow64());
    }
    // Bit 23 is the sign: a mantissa that reaches it moves a byte down.
    if (compact & 0x00800000) {
        compact >>= 8;
        ++size;
    }
    assert((compact & ~0x007fffffU) == 0);
    assert(size < 256);
    compact |= size << 24;
    if (negative && (compact & 0x007fffff) != 0) compact |= 0x00800000;
    return compact;
}

std::string arith_uint256::ToHex() const { return ArithToUint256(*this).ToHex(); }

uint256 ArithToUint256(const arith_uint256& value) noexcept
{
    uint256 result;
    for (size_t i = 0; i < arith_uint256::WIDTH; ++i) {
        crypto::WriteBE64(result.data() + 8 * i, value.m_limbs[arith_uint256::WIDTH - 1 - i]);
    }
    return result;
}

arith_uint256 UintToArith256(const uint256& value) noexcept
{
    arith_uint256 result;
    for (size_t i = 0; i < arith_uint256::WIDTH; ++i) {
        result.m_limbs[arith_uint256::WIDTH - 1 - i] = crypto::ReadBE64(value.data() + 8 * i);
    }
    return result;
}

} // namespace flow
