// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// HMAC (FIPS 198-1) with SHA3-256 and SHA3-512, and PBKDF2 (NIST SP 800-132,
// RFC 8018) with them as the pseudorandom function.

#ifndef FLOWCOIN_CRYPTO_HMAC_SHA3_H
#define FLOWCOIN_CRYPTO_HMAC_SHA3_H

#include <crypto/sha3.h>

#include <cstddef>
#include <cstdint>
#include <span>

namespace flow::crypto {

/**
 * HMAC with SHA3-256 (DIGEST_SIZE 32) or SHA3-512 (DIGEST_SIZE 64).
 *
 * The block size B of FIPS 198-1 is the rate of the sponge, as NIST
 * specifies for the SHA-3 functions: 136 bytes for SHA3-256, 72 for
 * SHA3-512. A key longer than B is replaced by its hash.
 *
 * The constructor absorbs K0 xor ipad and K0 xor opad, one block each.
 * Copying a constructed object reuses that work, so further MACs under the
 * same key cost only the permutations of the message and two for the
 * finalization.
 */
template <size_t DIGEST_SIZE>
class HMAC_SHA3
{
    static_assert(DIGEST_SIZE == 32 || DIGEST_SIZE == 64);

public:
    static constexpr size_t OUTPUT_SIZE{DIGEST_SIZE};
    static constexpr size_t BLOCK_SIZE{200 - 2 * DIGEST_SIZE};

    explicit HMAC_SHA3(std::span<const uint8_t> key) noexcept;

    HMAC_SHA3& Write(std::span<const uint8_t> data) noexcept;

    /** Write the MAC. Must be called once, after the last Write. */
    void Finalize(std::span<uint8_t, OUTPUT_SIZE> out) noexcept;

private:
    KeccakSponge m_inner;
    KeccakSponge m_outer;
};

using HMAC_SHA3_256 = HMAC_SHA3<32>;
using HMAC_SHA3_512 = HMAC_SHA3<64>;

extern template class HMAC_SHA3<32>;
extern template class HMAC_SHA3<64>;

/**
 * PBKDF2 with HMAC-SHA3-256 or HMAC-SHA3-512: out = T_1 || T_2 || ...,
 * cut to out.size() bytes, where T_i = U_1 xor ... xor U_c,
 * U_1 = HMAC(password, salt || INT_32_BE(i)) and U_j = HMAC(password, U_(j-1)).
 *
 * iterations (c) must be at least 1, and out may hold at most 2^32 - 1
 * blocks of the digest size. Each iteration costs two Keccak-f[1600]
 * permutations: the hashes of the padded key blocks are computed once, and
 * an iteration hashes a message of exactly one digest behind each of them.
 */
void Pbkdf2HmacSha3_256(std::span<const uint8_t> password, std::span<const uint8_t> salt, uint32_t iterations,
                        std::span<uint8_t> out) noexcept;
void Pbkdf2HmacSha3_512(std::span<const uint8_t> password, std::span<const uint8_t> salt, uint32_t iterations,
                        std::span<uint8_t> out) noexcept;

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_HMAC_SHA3_H
