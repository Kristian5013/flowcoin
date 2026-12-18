// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <util/strencodings.h>

#include <array>

namespace flow {
namespace {

int HexDigit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

} // namespace

std::string HexStr(std::span<const uint8_t> bytes)
{
    static constexpr char DIGITS[] = "0123456789abcdef";
    std::string out(bytes.size() * 2, '\0');
    for (size_t i = 0; i < bytes.size(); ++i) {
        out[2 * i] = DIGITS[bytes[i] >> 4];
        out[2 * i + 1] = DIGITS[bytes[i] & 0x0F];
    }
    return out;
}

std::optional<std::vector<uint8_t>> TryParseHex(std::string_view hex)
{
    if (hex.size() % 2 != 0) return std::nullopt;
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        const int hi = HexDigit(hex[2 * i]);
        const int lo = HexDigit(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

std::string EncodeBase32(std::span<const uint8_t> input, bool pad)
{
    static constexpr char ALPHABET[] = "abcdefghijklmnopqrstuvwxyz234567";
    std::string out;
    out.reserve(((input.size() + 4) / 5) * 8);
    uint32_t bits = 0;
    int bitcount = 0;
    for (const uint8_t b : input) {
        bits = (bits << 8) | b;
        bitcount += 8;
        while (bitcount >= 5) {
            bitcount -= 5;
            out += ALPHABET[(bits >> bitcount) & 0x1F];
        }
        bits &= (1u << bitcount) - 1; // keep only the bits not yet emitted
    }
    if (bitcount > 0) {
        // The last group is short; zero-pad it on the right, as RFC 4648 does.
        out += ALPHABET[(bits << (5 - bitcount)) & 0x1F];
    }
    if (pad) {
        while (out.size() % 8 != 0) out += '=';
    }
    return out;
}

std::string EncodeBase32(std::string_view str, bool pad)
{
    return EncodeBase32(StringBytes(str), pad);
}

std::optional<std::vector<uint8_t>> DecodeBase32(std::string_view str)
{
    // 'a'..'z' and 'A'..'Z' decode to 0..25, '2'..'7' to 26..31; anything else
    // is outside the alphabet. Built once rather than as a 256-entry literal.
    static const std::array<int8_t, 256> DECODE = [] {
        std::array<int8_t, 256> table{};
        table.fill(-1);
        for (int i = 0; i < 26; ++i) {
            table[static_cast<uint8_t>('a') + i] = static_cast<int8_t>(i);
            table[static_cast<uint8_t>('A') + i] = static_cast<int8_t>(i);
        }
        for (int i = 0; i < 6; ++i) {
            table[static_cast<uint8_t>('2') + i] = static_cast<int8_t>(26 + i);
        }
        return table;
    }();

    if (str.size() % 8 != 0) return std::nullopt;
    while (!str.empty() && str.back() == '=') str.remove_suffix(1);

    std::vector<uint8_t> out;
    out.reserve(str.size() * 5 / 8);
    uint32_t bits = 0;
    int bitcount = 0;
    for (const char c : str) {
        const int8_t value = DECODE[static_cast<uint8_t>(c)];
        if (value < 0) return std::nullopt;
        bits = (bits << 5) | static_cast<uint32_t>(value);
        bitcount += 5;
        if (bitcount >= 8) {
            bitcount -= 8;
            out.push_back(static_cast<uint8_t>((bits >> bitcount) & 0xFF));
            bits &= (1u << bitcount) - 1; // keep only the bits not yet emitted
        }
    }
    return out;
}

} // namespace flow
