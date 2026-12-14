// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_COMMON_H
#define FLOWCOIN_CRYPTO_COMMON_H

#include <bit>
#include <cstdint>
#include <cstring>

namespace flow::crypto {

inline uint32_t ReadLE32(const uint8_t* ptr) noexcept
{
    uint32_t x;
    std::memcpy(&x, ptr, sizeof(x));
    if constexpr (std::endian::native == std::endian::big) x = std::byteswap(x);
    return x;
}

inline uint64_t ReadLE64(const uint8_t* ptr) noexcept
{
    uint64_t x;
    std::memcpy(&x, ptr, sizeof(x));
    if constexpr (std::endian::native == std::endian::big) x = std::byteswap(x);
    return x;
}

inline void WriteLE32(uint8_t* ptr, uint32_t x) noexcept
{
    if constexpr (std::endian::native == std::endian::big) x = std::byteswap(x);
    std::memcpy(ptr, &x, sizeof(x));
}

inline void WriteLE64(uint8_t* ptr, uint64_t x) noexcept
{
    if constexpr (std::endian::native == std::endian::big) x = std::byteswap(x);
    std::memcpy(ptr, &x, sizeof(x));
}

inline uint32_t ReadBE32(const uint8_t* ptr) noexcept
{
    uint32_t x;
    std::memcpy(&x, ptr, sizeof(x));
    if constexpr (std::endian::native == std::endian::little) x = std::byteswap(x);
    return x;
}

inline void WriteBE32(uint8_t* ptr, uint32_t x) noexcept
{
    if constexpr (std::endian::native == std::endian::little) x = std::byteswap(x);
    std::memcpy(ptr, &x, sizeof(x));
}

inline uint64_t ReadBE64(const uint8_t* ptr) noexcept
{
    uint64_t x;
    std::memcpy(&x, ptr, sizeof(x));
    if constexpr (std::endian::native == std::endian::little) x = std::byteswap(x);
    return x;
}

inline void WriteBE64(uint8_t* ptr, uint64_t x) noexcept
{
    if constexpr (std::endian::native == std::endian::little) x = std::byteswap(x);
    std::memcpy(ptr, &x, sizeof(x));
}

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_COMMON_H
