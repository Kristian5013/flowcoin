// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <uint256.h>

#include <util/strencodings.h>

namespace flow {
namespace {

int HexDigit(char c) noexcept
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

} // namespace

std::optional<uint256> uint256::FromHex(std::string_view hex) noexcept
{
    if (hex.size() != 2 * SIZE) return std::nullopt;
    uint256 value;
    for (size_t i = 0; i < SIZE; ++i) {
        const int hi = HexDigit(hex[2 * i]);
        const int lo = HexDigit(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        value.m_data[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return value;
}

std::string uint256::ToHex() const { return HexStr(m_data); }

} // namespace flow
