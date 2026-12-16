// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// XOR masking of stored bytes with an 8-byte key, after Bitcoin Core's
// obfuscation (doc/SPEC.md, section 4), so that bytes from the chain, which
// anyone can choose, do not lie on disk as they came, for a virus scanner to
// find a signature in and quarantine the file.

#ifndef FLOWCOIN_UTIL_OBFUSCATION_H
#define FLOWCOIN_UTIL_OBFUSCATION_H

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace flow {

class Obfuscation
{
public:
    static constexpr size_t KEY_SIZE{8};

    /** The key of all zeros, which masks nothing. */
    Obfuscation() = default;
    explicit Obfuscation(std::span<const uint8_t, KEY_SIZE> key) noexcept { std::ranges::copy(key, m_key.begin()); }

    std::span<const uint8_t, KEY_SIZE> Key() const noexcept { return m_key; }
    /** Whether the key masks anything, that is, is not all zeros. */
    explicit operator bool() const noexcept
    {
        return std::ranges::any_of(m_key, [](uint8_t byte) { return byte != 0; });
    }

    /** XOR data with the key, data starting at offset in the stream it was
     *  cut from: the byte at stream position p with key[p % 8]. Applied twice
     *  it gives the data back. */
    void operator()(std::span<uint8_t> data, size_t offset = 0) const noexcept
    {
        std::array<uint8_t, KEY_SIZE> rotated;
        for (size_t i = 0; i < KEY_SIZE; ++i) rotated[i] = m_key[(offset + i) % KEY_SIZE];
        // Eight bytes at a time, each word loaded and stored in memory order,
        // so that byte i of a word meets rotated[i] on any byte order.
        uint64_t key_word;
        std::memcpy(&key_word, rotated.data(), KEY_SIZE);
        size_t i = 0;
        for (; i + KEY_SIZE <= data.size(); i += KEY_SIZE) {
            uint64_t word;
            std::memcpy(&word, data.data() + i, KEY_SIZE);
            word ^= key_word;
            std::memcpy(data.data() + i, &word, KEY_SIZE);
        }
        for (; i < data.size(); ++i) data[i] ^= rotated[i % KEY_SIZE];
    }

    friend bool operator==(const Obfuscation&, const Obfuscation&) = default;

private:
    std::array<uint8_t, KEY_SIZE> m_key{};
};

} // namespace flow

#endif // FLOWCOIN_UTIL_OBFUSCATION_H
