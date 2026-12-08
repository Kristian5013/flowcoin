// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem.h — ML-KEM-768 (FIPS 203): own implementation on our keccak.
//
// Public API: keygen / encaps / decaps. Hashes: hash_h = SHA3-256,
// hash_g = SHA3-512, XOF = SHAKE128 (streaming), prf/rkprf = SHAKE256 — all
// from keccak.h. The internals (reduce / ntt / poly / polyvec / cbd /
// symmetric-shake / indcpa / verify) are separate parts in src/ml-kem-768/;
// the shared parameters + sizes live in mlkem_params.h.
#ifndef FLOWCOIN_MLKEM_H
#define FLOWCOIN_MLKEM_H

#include <cstdint>

#include "mlkem_params.h"

// Keygen: coins (64 B) → pk, sk. Deterministic.
void mlkem_keygen(uint8_t pk[MLKEM768_PK_SIZE], uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t coins[MLKEM768_COINS_SIZE]);

// Encaps: coin (32 B randomness) + pk → ct, ss. Deterministic.
void mlkem_encaps(uint8_t ct[MLKEM768_CT_SIZE], uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t pk[MLKEM768_PK_SIZE], const uint8_t coin[32]);

// Decaps: sk + ct → ss (the true key, or the implicit-rejection value).
void mlkem_decaps(uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t ct[MLKEM768_CT_SIZE]);

#endif // FLOWCOIN_MLKEM_H