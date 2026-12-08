// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_symmetric_shake.cpp — symmetric-shake: the SHAKE256 prf (internal) +
// getnoise (eta1/eta2, over cbd2) + rkprf. Hashes via our keccak.
#include "mlkem_symmetric_shake.h"

#include <cstring>

#include "keccak.h"
#include "mlkem_cbd.h"
#include "mlkem_params.h"

// prf(out, outlen, key[32], nonce) = SHAKE256(key ‖ nonce, outlen).
static void prf(uint8_t* out, size_t outlen, const uint8_t key[MLK_SYM],
                uint8_t nonce)
{
    uint8_t extkey[MLK_SYM + 1];
    memcpy(extkey, key, MLK_SYM);
    extkey[MLK_SYM] = nonce;
    shake256(out, outlen, extkey, sizeof(extkey));
}

void poly_getnoise_eta1(poly* r, const uint8_t seed[MLK_SYM], uint8_t nonce)
{
    uint8_t buf[2 * MLK_N / 4];
    prf(buf, sizeof(buf), seed, nonce);
    cbd2(r, buf);
}

void poly_getnoise_eta2(poly* r, const uint8_t seed[MLK_SYM], uint8_t nonce)
{
    uint8_t buf[2 * MLK_N / 4];
    prf(buf, sizeof(buf), seed, nonce);
    cbd2(r, buf);
}

// rkprf(out[32], key[32], input) = SHAKE256(key ‖ input) — one-shot.
void rkprf(uint8_t out[MLK_SYM], const uint8_t key[MLK_SYM],
           const uint8_t* input, size_t inlen)
{
    uint8_t buf[MLK_SYM + MLKEM768_CT_SIZE];
    memcpy(buf, key, MLK_SYM);
    memcpy(buf + MLK_SYM, input, inlen);
    shake256(out, MLK_SYM, buf, MLK_SYM + inlen);
}