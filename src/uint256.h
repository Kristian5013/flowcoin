// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_UINT256_H
#define FLOWCOIN_UINT256_H

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace flow {

/**
 * A 256-bit value kept as 32 bytes: a hash, a txid, a block hash. Its hex
 * form lists the bytes in their natural order (Bitcoin reverses them), and
 * it compares as a big-endian number, which is how proof of work reads a
 * block hash (docs/SPEC.md, section 3.1).
 */
class uint256
{
public:
    static constexpr size_t SIZE{32};

    /** Zero. */
    constexpr uint256() noexcept = default;
    constexpr explicit uint256(std::span<const uint8_t, SIZE> bytes) noexcept
    {
        std::ranges::copy(bytes, m_data.begin());
    }

    /** Exactly 64 hex digits of either case, in the byte order they are written; nullopt for anything else. */
    static std::optional<uint256> FromHex(std::string_view hex) noexcept;
    /** 64 lower-case hex digits. */
    std::string ToHex() const;

    constexpr bool IsNull() const noexcept
    {
        return std::ranges::all_of(m_data, [](uint8_t b) { return b == 0; });
    }
    constexpr void SetNull() noexcept { m_data.fill(0); }

    friend bool operator==(const uint256& a, const uint256& b) noexcept
    {
        return std::memcmp(a.m_data.data(), b.m_data.data(), SIZE) == 0;
    }
    /** Byte by byte, which is the order of the values as big-endian numbers. */
    friend std::strong_ordering operator<=>(const uint256& a, const uint256& b) noexcept
    {
        return std::memcmp(a.m_data.data(), b.m_data.data(), SIZE) <=> 0;
    }

    constexpr uint8_t* data() noexcept { return m_data.data(); }
    constexpr const uint8_t* data() const noexcept { return m_data.data(); }
    static constexpr size_t size() noexcept { return SIZE; }
    constexpr uint8_t* begin() noexcept { return m_data.data(); }
    constexpr uint8_t* end() noexcept { return m_data.data() + SIZE; }
    constexpr const uint8_t* begin() const noexcept { return m_data.data(); }
    constexpr const uint8_t* end() const noexcept { return m_data.data() + SIZE; }

    /** The 32 bytes as they are, with no length. */
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s.write(m_data);
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s.read(m_data);
    }

private:
    std::array<uint8_t, SIZE> m_data{};
};

} // namespace flow

#endif // FLOWCOIN_UINT256_H
