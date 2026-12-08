// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem.cpp — the ML-KEM public API (kem.c): keygen / encaps / decaps. Ties
// the parts (indcpa / symmetric-shake / verify) together.
#include "mlkem.h"

#include <cstring>

#include "keccak.h"
#include "mlkem_indcpa.h"
#include "mlkem_params.h"
#include "mlkem_symmetric_shake.h"
#include "mlkem_verify.h"

void mlkem_keygen(uint8_t pk[MLKEM768_PK_SIZE], uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t coins[MLKEM768_COINS_SIZE])
{
    indcpa_keypair_derand(pk, sk, coins);
    memcpy(sk + MLK_POLYVECBYTES, pk, MLKEM768_PK_SIZE);
    sha3_256(sk + MLKEM768_SK_SIZE - 2 * MLK_SYM, pk, MLKEM768_PK_SIZE);
    memcpy(sk + MLKEM768_SK_SIZE - MLK_SYM, coins + MLK_SYM, MLK_SYM);
}

void mlkem_encaps(uint8_t ct[MLKEM768_CT_SIZE], uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t pk[MLKEM768_PK_SIZE], const uint8_t coin[32])
{
    uint8_t buf[2 * MLK_SYM];
    uint8_t kr[2 * MLK_SYM];
    memcpy(buf, coin, MLK_SYM);
    sha3_256(buf + MLK_SYM, pk, MLKEM768_PK_SIZE); // H(pk)
    sha3_512(kr, buf, 2 * MLK_SYM);                // key ‖ coins'
    indcpa_enc(ct, buf, pk, kr + MLK_SYM);
    memcpy(ss, kr, MLKEM768_SS_SIZE);
}

void mlkem_decaps(uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t ct[MLKEM768_CT_SIZE])
{
    uint8_t buf[2 * MLK_SYM];
    uint8_t kr[2 * MLK_SYM];
    uint8_t cmp[MLKEM768_CT_SIZE + MLK_SYM];
    const uint8_t* pk = sk + MLK_POLYVECBYTES;

    indcpa_dec(buf, ct, sk);
    memcpy(buf + MLK_SYM, sk + MLKEM768_SK_SIZE - 2 * MLK_SYM, MLK_SYM);
    sha3_512(kr, buf, 2 * MLK_SYM);
    indcpa_enc(cmp, buf, pk, kr + MLK_SYM);

    const int fail = verify(ct, cmp, MLKEM768_CT_SIZE);

    // Implicit-rejection key: SHAKE256(z ‖ ct).
    rkprf(ss, sk + MLKEM768_SK_SIZE - MLK_SYM, ct, MLKEM768_CT_SIZE);
    cmov(ss, kr, MLKEM768_SS_SIZE, uint8_t(1 - fail));
}