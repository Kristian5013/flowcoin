// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the K-PKE component scheme (FIPS 203 section 5).

#ifndef FLOWCOIN_CRYPTO_MLKEM_KPKE_H
#define FLOWCOIN_CRYPTO_MLKEM_KPKE_H

#include <crypto/mlkem/params.h>

#include <cstdint>

namespace flow::crypto::mlkem::detail {

/**
 * K-PKE.KeyGen (algorithm 13) from the seed d:
 * ek = ByteEncode12(t) || rho (ENCAPSULATION_KEY_SIZE bytes) and
 * dk = ByteEncode12(s) (POLYVEC_BYTES bytes).
 */
void PkeKeyGen(const uint8_t d[SYM_SIZE], uint8_t ek[ENCAPSULATION_KEY_SIZE], uint8_t dk[POLYVEC_BYTES]) noexcept;

/** K-PKE.Encrypt (algorithm 14) of the 32-byte message m with the randomness r. */
void PkeEncrypt(const uint8_t ek[ENCAPSULATION_KEY_SIZE], const uint8_t m[SYM_SIZE], const uint8_t r[SYM_SIZE],
                uint8_t c[CIPHERTEXT_SIZE]) noexcept;

/** K-PKE.Decrypt (algorithm 15). */
void PkeDecrypt(const uint8_t dk[POLYVEC_BYTES], const uint8_t c[CIPHERTEXT_SIZE], uint8_t m[SYM_SIZE]) noexcept;

} // namespace flow::crypto::mlkem::detail

#endif // FLOWCOIN_CRYPTO_MLKEM_KPKE_H
