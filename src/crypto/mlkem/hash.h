// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the hash functions H, J and G (FIPS 203 section 4.1). PRF and
// XOF belong to the samplers, see sampling.h.

#ifndef FLOWCOIN_CRYPTO_MLKEM_HASH_H
#define FLOWCOIN_CRYPTO_MLKEM_HASH_H

#include <crypto/mlkem/params.h>
#include <crypto/sha3.h>

#include <cstdint>
#include <span>

namespace flow::crypto::mlkem::detail {

/** H(s) = SHA3-256(s). */
inline void HashH(std::span<const uint8_t> s, uint8_t out[SYM_SIZE]) noexcept
{
    SHA3_256{}.Write(s).Finalize(std::span<uint8_t, SYM_SIZE>{out, SYM_SIZE});
}

/** J(a || b) = SHAKE256(a || b) to 32 bytes. */
inline void HashJ(std::span<const uint8_t> a, std::span<const uint8_t> b, uint8_t out[SYM_SIZE]) noexcept
{
    SHAKE256{}.Write(a).Write(b).Squeeze({out, SYM_SIZE});
}

/** G(a || b) = SHA3-512(a || b): out = the two 32-byte halves. */
inline void HashG(std::span<const uint8_t> a, std::span<const uint8_t> b, uint8_t out[2 * SYM_SIZE]) noexcept
{
    SHA3_512{}.Write(a).Write(b).Finalize(std::span<uint8_t, 2 * SYM_SIZE>{out, 2 * SYM_SIZE});
}

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_HASH_H
