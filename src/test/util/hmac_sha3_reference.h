// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Reference HMAC-SHA3 and PBKDF2-HMAC-SHA3 for the tests: the steps of
// FIPS 198-1 (section 4) and NIST SP 800-132 (section 5.3) one by one, on
// whole byte strings, with nothing precomputed. The hash is the one-shot
// SHA-3 of src/crypto/sha3.h, which is tested against the NIST examples.

#ifndef FLOWCOIN_TEST_UTIL_HMAC_SHA3_REFERENCE_H
#define FLOWCOIN_TEST_UTIL_HMAC_SHA3_REFERENCE_H

#include <crypto/sha3.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace flow::test::ref {

/** SHA3-256 (digest_size 32) or SHA3-512 (digest_size 64). */
inline std::vector<uint8_t> Sha3(size_t digest_size, std::span<const uint8_t> data)
{
    if (digest_size == 32) {
        const auto h = crypto::Sha3_256(data);
        return {h.begin(), h.end()};
    }
    const auto h = crypto::Sha3_512(data);
    return {h.begin(), h.end()};
}

/** HMAC (FIPS 198-1) with SHA3-256 or SHA3-512; B is the rate of the hash. */
inline std::vector<uint8_t> HmacSha3(size_t digest_size, std::span<const uint8_t> key, std::span<const uint8_t> text)
{
    const size_t block_size = 200 - 2 * digest_size;
    // Steps 1-3: K0 is K, the hash of K or K padded with zeros to B bytes.
    std::vector<uint8_t> k0;
    if (key.size() == block_size) {
        k0.assign(key.begin(), key.end());
    } else if (key.size() > block_size) {
        k0 = Sha3(digest_size, key);
        k0.resize(block_size, 0x00);
    } else {
        k0.assign(key.begin(), key.end());
        k0.resize(block_size, 0x00);
    }
    // Steps 4-6: H((K0 xor ipad) || text).
    std::vector<uint8_t> inner(block_size);
    for (size_t i = 0; i < block_size; ++i) inner[i] = k0[i] ^ 0x36;
    inner.insert(inner.end(), text.begin(), text.end());
    const std::vector<uint8_t> inner_hash = Sha3(digest_size, inner);
    // Steps 7-9: H((K0 xor opad) || H((K0 xor ipad) || text)).
    std::vector<uint8_t> outer(block_size);
    for (size_t i = 0; i < block_size; ++i) outer[i] = k0[i] ^ 0x5c;
    outer.insert(outer.end(), inner_hash.begin(), inner_hash.end());
    return Sha3(digest_size, outer);
}

/** PBKDF2 (SP 800-132, section 5.3) with HMAC-SHA3-256 or HMAC-SHA3-512 as the PRF. */
inline std::vector<uint8_t> Pbkdf2HmacSha3(size_t digest_size, std::span<const uint8_t> password,
                                           std::span<const uint8_t> salt, uint32_t iterations, size_t dk_len)
{
    // Step 2: len = ceil(kLen / hLen) blocks; the last one is cut (step 5).
    const size_t blocks = (dk_len + digest_size - 1) / digest_size;
    std::vector<uint8_t> dk;
    for (size_t i = 1; i <= blocks; ++i) {
        // Step 4: U_1 = HMAC(P, S || Int(i)), U_j = HMAC(P, U_(j-1)), T_i = U_1 xor ... xor U_C.
        std::vector<uint8_t> message(salt.begin(), salt.end());
        for (int shift = 24; shift >= 0; shift -= 8) message.push_back(static_cast<uint8_t>(i >> shift));
        std::vector<uint8_t> u = HmacSha3(digest_size, password, message);
        std::vector<uint8_t> t = u;
        for (uint32_t j = 2; j <= iterations; ++j) {
            u = HmacSha3(digest_size, password, u);
            for (size_t k = 0; k < t.size(); ++k) t[k] ^= u[k];
        }
        dk.insert(dk.end(), t.begin(), t.end());
    }
    dk.resize(dk_len);
    return dk;
}

} // namespace flow::test::ref

#endif // FLOWCOIN_TEST_UTIL_HMAC_SHA3_REFERENCE_H
