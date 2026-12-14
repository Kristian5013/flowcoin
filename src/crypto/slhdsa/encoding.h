// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: byte strings as integers (FIPS 205 section 4.4).

#ifndef FLOWCOIN_CRYPTO_SLHDSA_ENCODING_H
#define FLOWCOIN_CRYPTO_SLHDSA_ENCODING_H

#include <cstddef>
#include <cstdint>

namespace flow::crypto::slhdsa::detail {

/** toInt (FIPS 205 algorithm 2): `n` <= 8 big-endian bytes as an integer. */
constexpr uint64_t ToInt(const uint8_t* in, size_t n) noexcept
{
    uint64_t total = 0;
    for (size_t i = 0; i < n; ++i) total = (total << 8) | in[i];
    return total;
}

/**
 * base_2b (FIPS 205 algorithm 4): the first out_len b-bit digits of `in`,
 * most significant first. Reads ceil(out_len * b / 8) bytes; b <= 24.
 */
constexpr void Base2b(const uint8_t* in, unsigned b, unsigned out_len, uint32_t* out) noexcept
{
    size_t pos = 0;
    unsigned bits = 0;
    uint32_t total = 0; // only the low `bits` bits matter, and bits < b + 8
    for (unsigned i = 0; i < out_len; ++i) {
        while (bits < b) {
            total = (total << 8) + in[pos++];
            bits += 8;
        }
        bits -= b;
        out[i] = (total >> bits) & ((1U << b) - 1);
    }
}

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_ENCODING_H
