// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_poly.h — the polynomial (poly.c): struct poly + the poly operations.
// pos_rep is shared (poly_compress + polyvec_compress) — inline here.
#ifndef FLOWCOIN_MLKEM_POLY_H
#define FLOWCOIN_MLKEM_POLY_H

#include <cstdint>

#include "mlkem_params.h"

struct poly {
    int16_t coeffs[MLK_N];
};

// Map an int16 coefficient to its unsigned representative in [0, q).
inline uint16_t pos_rep(int16_t u) { return uint16_t(u + ((u >> 15) & MLK_Q)); }

void poly_reduce(poly* r);
void poly_add(poly* r, const poly* a, const poly* b);
void poly_sub(poly* r, const poly* a, const poly* b);
void poly_tomont(poly* r);
void poly_ntt(poly* r);
void poly_invntt_tomont(poly* r);
void poly_basemul_montgomery(poly* r, const poly* a, const poly* b);
void poly_compress(uint8_t r[MLK_POLYCOMP], const poly* a);
void poly_decompress(poly* r, const uint8_t a[MLK_POLYCOMP]);
void poly_tobytes(uint8_t r[MLK_POLYBYTES], const poly* a);
void poly_frombytes(poly* r, const uint8_t a[MLK_POLYBYTES]);
void poly_frommsg(poly* r, const uint8_t msg[MLK_MSGB]);
void poly_tomsg(uint8_t msg[MLK_MSGB], const poly* a);

#endif // FLOWCOIN_MLKEM_POLY_H