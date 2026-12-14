// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_SLHDSA_H
#define FLOWCOIN_CRYPTO_SLHDSA_H

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * SLH-DSA-SHAKE-128s (FIPS 205), the stateless hash-based signature scheme
 * FlowCoin uses for transactions: 128-bit security against classical and
 * quantum attackers, 32-byte public keys and 7,856-byte signatures.
 *
 * Provided: the pure interface with a context string (FIPS 205 section 10.2)
 * and the internal functions (section 9) for tests against NIST vectors.
 * The pre-hash variant (HashSLH-DSA) is not provided.
 *
 * Key layouts (FIPS 205 figure 15):
 *   secret key = SK.seed || SK.prf || PK.seed || PK.root
 *   public key = PK.seed || PK.root
 */
namespace flow::crypto::slhdsa {

/** Security parameter n in bytes. */
inline constexpr size_t N{16};
/** SK.seed || SK.prf || PK.seed, the input of key generation. */
inline constexpr size_t SEED_SIZE{3 * N};
inline constexpr size_t PUBLIC_KEY_SIZE{2 * N};
inline constexpr size_t SECRET_KEY_SIZE{4 * N};
inline constexpr size_t SIGNATURE_SIZE{7856};
inline constexpr size_t MAX_CONTEXT_SIZE{255};

/**
 * Key generation from seeds (FIPS 205 algorithm 18, slh_keygen_internal).
 * The three seeds must come from an approved random bit generator.
 */
void KeyGenFromSeeds(std::span<const uint8_t, SEED_SIZE> seeds,
                     std::span<uint8_t, SECRET_KEY_SIZE> secret_key,
                     std::span<uint8_t, PUBLIC_KEY_SIZE> public_key);

/**
 * Sign message with context (FIPS 205 algorithm 22, slh_sign).
 *
 * addrnd selects the variant: N fresh random bytes give hedged signing (the
 * default for FlowCoin), an empty span gives the deterministic variant
 * (opt_rand = PK.seed). The signature is verified before it is returned, so
 * a computation fault cannot leak a signature under a wrong tree.
 *
 * Returns false, with the signature zeroed, when the context is longer than
 * MAX_CONTEXT_SIZE, addrnd has another size, or the self-check fails (for
 * example because the secret key is corrupt).
 */
bool Sign(std::span<uint8_t, SIGNATURE_SIZE> signature, std::span<const uint8_t> message,
          std::span<const uint8_t> context, std::span<const uint8_t, SECRET_KEY_SIZE> secret_key,
          std::span<const uint8_t> addrnd);

/** Verify a signature with context (FIPS 205 algorithm 24, slh_verify). */
bool Verify(std::span<const uint8_t> signature, std::span<const uint8_t> message,
            std::span<const uint8_t> context,
            std::span<const uint8_t, PUBLIC_KEY_SIZE> public_key) noexcept;

/**
 * slh_sign_internal (FIPS 205 algorithm 19): signs message as given, without
 * the domain-separation prefix of the pure interface. For tests only;
 * addrnd as in Sign.
 */
bool SignInternal(std::span<uint8_t, SIGNATURE_SIZE> signature, std::span<const uint8_t> message,
                  std::span<const uint8_t, SECRET_KEY_SIZE> secret_key,
                  std::span<const uint8_t> addrnd);

/** slh_verify_internal (FIPS 205 algorithm 20). For tests only. */
bool VerifyInternal(std::span<const uint8_t> signature, std::span<const uint8_t> message,
                    std::span<const uint8_t, PUBLIC_KEY_SIZE> public_key) noexcept;

/**
 * Tests and benchmarks only. Hash `width` inputs at a time (1, 4 or 8)
 * instead of as many as the active Keccak back end permutes in parallel;
 * 0 restores that default. Results never depend on the width. Every call
 * above reads the setting once when it starts.
 */
void SetBatchWidthForTesting(unsigned width) noexcept;

} // namespace flow::crypto::slhdsa

#endif // FLOWCOIN_CRYPTO_SLHDSA_H
