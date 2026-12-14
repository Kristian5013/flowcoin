// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_UTIL_STRENCODINGS_H
#define FLOWCOIN_UTIL_STRENCODINGS_H

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace flow {

/** Lower-case hex encoding of a byte sequence. */
std::string HexStr(std::span<const uint8_t> bytes);

/** Parse an even-length hex string (either case). Returns nullopt on any invalid character. */
std::optional<std::vector<uint8_t>> TryParseHex(std::string_view hex);

/** View the characters of a string as bytes. */
inline std::span<const uint8_t> StringBytes(std::string_view s)
{
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

} // namespace flow

#endif // FLOWCOIN_UTIL_STRENCODINGS_H
