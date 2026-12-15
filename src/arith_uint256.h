// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// 256-bit unsigned integers for proof of work, after Bitcoin Core's
// arith_uint256: targets, their compact encoding in a header's bits, and
// the arithmetic that difficulty adjustment and chain work need. A uint256
// holds only bytes; UintToArith256 reads them as a big-endian number, which
// is how proof of work reads a block hash (docs/SPEC.md, section 3.1).

#ifndef FLOWCOIN_ARITH_UINT256_H
#define FLOWCOIN_ARITH_UINT256_H

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace flow {

class uint256;

/** Division by zero. */
class uint_error : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/** An unsigned 256-bit integer. Arithmetic wraps around modulo 2^256. */
class arith_uint256
{
public:
    constexpr arith_uint256() noexcept = default;
    constexpr arith_uint256(uint64_t value) noexcept : m_limbs{value, 0, 0, 0} {}

    friend bool operator==(const arith_uint256&, const arith_uint256&) noexcept = default;
    friend std::strong_ordering operator<=>(const arith_uint256& a, const arith_uint256& b) noexcept
    {
        for (size_t i = WIDTH; i-- > 0;) {
            if (a.m_limbs[i] != b.m_limbs[i]) return a.m_limbs[i] <=> b.m_limbs[i];
        }
        return std::strong_ordering::equal;
    }

    arith_uint256& operator+=(const arith_uint256& b) noexcept;
    arith_uint256& operator-=(const arith_uint256& b) noexcept;
    arith_uint256& operator*=(const arith_uint256& b) noexcept;
    /** Rounds down. Throws uint_error if b is zero. */
    arith_uint256& operator/=(const arith_uint256& b);
    arith_uint256& operator<<=(unsigned int shift) noexcept;
    arith_uint256& operator>>=(unsigned int shift) noexcept;
    arith_uint256 operator~() const noexcept;

    friend arith_uint256 operator+(arith_uint256 a, const arith_uint256& b) noexcept { return a += b; }
    friend arith_uint256 operator-(arith_uint256 a, const arith_uint256& b) noexcept { return a -= b; }
    friend arith_uint256 operator*(arith_uint256 a, const arith_uint256& b) noexcept { return a *= b; }
    friend arith_uint256 operator/(arith_uint256 a, const arith_uint256& b) { return a /= b; }
    friend arith_uint256 operator<<(arith_uint256 a, unsigned int shift) noexcept { return a <<= shift; }
    friend arith_uint256 operator>>(arith_uint256 a, unsigned int shift) noexcept { return a >>= shift; }

    /** The position of the highest set bit, counting from 1; 0 for zero. */
    unsigned int bits() const noexcept;
    uint64_t GetLow64() const noexcept { return m_limbs[0]; }

    /**
     * Decode the compact encoding of a header's bits, as Bitcoin does: the
     * top byte is a base-256 exponent, the low 23 bits the mantissa and bit
     * 23 a sign. negative reports a negative value and overflow one too
     * large for 256 bits, whose decoded value means nothing.
     */
    arith_uint256& SetCompact(uint32_t compact, bool* negative = nullptr, bool* overflow = nullptr) noexcept;
    /** The compact encoding, which keeps the highest 16 to 23 significant bits. */
    uint32_t GetCompact(bool negative = false) const noexcept;

    /** 64 hex digits, most significant first. */
    std::string ToHex() const;

    friend uint256 ArithToUint256(const arith_uint256& value) noexcept;
    friend arith_uint256 UintToArith256(const uint256& value) noexcept;

private:
    static constexpr size_t WIDTH{4};
    /** Least significant first. */
    std::array<uint64_t, WIDTH> m_limbs{};
};

/** The value as 32 bytes, most significant first. */
uint256 ArithToUint256(const arith_uint256& value) noexcept;
/** The 32 bytes read as a big-endian number. */
arith_uint256 UintToArith256(const uint256& value) noexcept;

} // namespace flow

#endif // FLOWCOIN_ARITH_UINT256_H
