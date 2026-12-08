// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_polyvec.h — the polynomial vector (polyvec.c): struct polyvec + ops.
#ifndef FLOWCOIN_MLKEM_POLYVEC_H
#define FLOWCOIN_MLKEM_POLYVEC_H

#include <cstdint>

#include "mlkem_params.h"
#include "mlkem_poly.h"

struct polyvec {
    poly vec[MLK_K];
};

void polyvec_compress(uint8_t r[MLK_POLYVECCOMP], const polyvec* a);
void polyvec_decompress(polyvec* r, const uint8_t a[MLK_POLYVECCOMP]);
void polyvec_tobytes(uint8_t r[MLK_POLYVECBYTES], const polyvec* a);
void polyvec_frombytes(polyvec* r, const uint8_t a[MLK_POLYVECBYTES]);
void polyvec_ntt(polyvec* r);
void polyvec_invntt_tomont(polyvec* r);
void polyvec_basemul_acc_montgomery(poly* r, const polyvec* a, const polyvec* b);
void polyvec_reduce(polyvec* r);
void polyvec_add(polyvec* r, const polyvec* a, const polyvec* b);

#endif // FLOWCOIN_MLKEM_POLYVEC_H