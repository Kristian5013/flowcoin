// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_MLKEM_MLKEM_H
#define FLOWCOIN_CRYPTO_MLKEM_MLKEM_H

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * ML-KEM-768 (FIPS 203), the module-lattice key-encapsulation mechanism
 * FlowCoin uses to agree on P2P session keys: NIST security category 3,
 * 1,184-byte encapsulation keys and 1,088-byte ciphertexts.
 *
 * The functions take their randomness as arguments, so they are
 * deterministic: the 64-byte key generation seed d || z and the 32-byte
 * encapsulation randomness m must come from an approved random bit
 * generator and must never be reused.
 *
 * Encapsulation and decapsulation check their key input as FIPS 203
 * sections 7.2 and 7.3 require. Ciphertexts are never rejected: when
 * re-encrypting the decrypted message does not reproduce the ciphertext,
 * decapsulation returns a key derived from the secret z and the ciphertext
 * (implicit rejection), so the two peers end up with different keys.
 *
 * Key layouts (FIPS 203 algorithms 13 and 16):
 *   encapsulation key = ByteEncode12(t) || rho
 *   decapsulation key = ByteEncode12(s) || encapsulation key || H(encapsulation key) || z
 *
 * This header is the library's interface. The other headers in this
 * directory are internal (namespace detail) and used only by its sources
 * and tests.
 */
namespace flow::crypto::mlkem {

/** d || z, the input of key generation. */
inline constexpr size_t SEED_SIZE{64};
/** m, the input of encapsulation. */
inline constexpr size_t ENCAPSULATION_SEED_SIZE{32};
inline constexpr size_t ENCAPSULATION_KEY_SIZE{1184};
inline constexpr size_t DECAPSULATION_KEY_SIZE{2400};
inline constexpr size_t CIPHERTEXT_SIZE{1088};
inline constexpr size_t SHARED_SECRET_SIZE{32};

/**
 * Key generation from the seed d || z (FIPS 203 algorithm 16,
 * ML-KEM.KeyGen_internal). Seeds are interchangeable with OpenSSL's
 * 64-byte ML-KEM seeds.
 */
void KeyGenFromSeed(std::span<const uint8_t, SEED_SIZE> seed,
                    std::span<uint8_t, ENCAPSULATION_KEY_SIZE> encapsulation_key,
                    std::span<uint8_t, DECAPSULATION_KEY_SIZE> decapsulation_key) noexcept;

/**
 * Encapsulation with the randomness m (FIPS 203 algorithm 17,
 * ML-KEM.Encaps_internal), after the encapsulation key check.
 *
 * Returns false, with both outputs zeroed, when the key fails the check:
 * a coefficient of t is encoded as a value of q or more.
 */
bool Encapsulate(std::span<const uint8_t, ENCAPSULATION_KEY_SIZE> encapsulation_key,
                 std::span<const uint8_t, ENCAPSULATION_SEED_SIZE> m,
                 std::span<uint8_t, CIPHERTEXT_SIZE> ciphertext,
                 std::span<uint8_t, SHARED_SECRET_SIZE> shared_secret) noexcept;

/**
 * Decapsulation (FIPS 203 algorithm 18, ML-KEM.Decaps_internal), after the
 * decapsulation key check.
 *
 * Returns false, with the shared secret zeroed, when the key fails the
 * check: the hash it holds is not H of the encapsulation key it holds.
 * Every ciphertext gives a shared secret; see implicit rejection above.
 */
bool Decapsulate(std::span<const uint8_t, DECAPSULATION_KEY_SIZE> decapsulation_key,
                 std::span<const uint8_t, CIPHERTEXT_SIZE> ciphertext,
                 std::span<uint8_t, SHARED_SECRET_SIZE> shared_secret) noexcept;

/** The encapsulation key check (FIPS 203 section 7.2, modulus check). */
bool CheckEncapsulationKey(std::span<const uint8_t, ENCAPSULATION_KEY_SIZE> encapsulation_key) noexcept;

/** The decapsulation key check (FIPS 203 section 7.3, hash check). */
bool CheckDecapsulationKey(std::span<const uint8_t, DECAPSULATION_KEY_SIZE> decapsulation_key) noexcept;

} // namespace flow::crypto::mlkem

#endif // FLOWCOIN_CRYPTO_MLKEM_MLKEM_H
