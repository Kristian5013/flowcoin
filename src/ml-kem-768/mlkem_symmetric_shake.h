// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_symmetric_shake.h — symmetric-shake: the getnoise (eta1/eta2) +
// rkprf. The SHAKE256 prf is internal to mlkem_symmetric_shake.cpp. Hashes
// run through our keccak.
#ifndef FLOWCOIN_MLKEM_SYMMETRIC_SHAKE_H
#define FLOWCOIN_MLKEM_SYMMETRIC_SHAKE_H

#include <cstddef>
#include <cstdint>

#include "mlkem_params.h"
#include "mlkem_poly.h"

void poly_getnoise_eta1(poly* r, const uint8_t seed[MLK_SYM], uint8_t nonce);
void poly_getnoise_eta2(poly* r, const uint8_t seed[MLK_SYM], uint8_t nonce);
// rkprf(out[32], key[32], input) = SHAKE256(key ‖ input) — one-shot.
void rkprf(uint8_t out[MLK_SYM], const uint8_t key[MLK_SYM],
           const uint8_t* input, size_t inlen);

#endif // FLOWCOIN_MLKEM_SYMMETRIC_SHAKE_H