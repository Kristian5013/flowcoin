// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_poly.cpp — the polynomial operations (poly.c).
#include "mlkem_poly.h"

#include "mlkem_ntt.h"
#include "mlkem_params.h"
#include "mlkem_reduce.h"

void poly_reduce(poly* r)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = barrett_reduce(r->coeffs[i]);
}

void poly_add(poly* r, const poly* a, const poly* b)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = int16_t(a->coeffs[i] + b->coeffs[i]);
}

void poly_sub(poly* r, const poly* a, const poly* b)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = int16_t(a->coeffs[i] - b->coeffs[i]);
}

void poly_tomont(poly* r)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = montgomery_reduce(int32_t(r->coeffs[i]) * MONT2);
}

void poly_ntt(poly* r)
{
    ntt(r->coeffs);
    poly_reduce(r);
}

void poly_invntt_tomont(poly* r) { invntt(r->coeffs); }

void poly_basemul_montgomery(poly* r, const poly* a, const poly* b)
{
    for (unsigned i = 0; i < MLK_N / 4; i++) {
        basemul(&r->coeffs[4 * i], &a->coeffs[4 * i], &b->coeffs[4 * i],
                ZETAS[64 + i]);
        basemul(&r->coeffs[4 * i + 2], &a->coeffs[4 * i + 2],
                &b->coeffs[4 * i + 2], int16_t(-ZETAS[64 + i]));
    }
}

void poly_compress(uint8_t r[MLK_POLYCOMP], const poly* a)
{
    for (unsigned i = 0; i < MLK_N / 8; i++) {
        uint8_t t[8];
        for (unsigned j = 0; j < 8; j++) {
            const uint16_t u = pos_rep(a->coeffs[8 * i + j]);
            const uint32_t d0 = ((uint32_t(u) << 4) + 1665) * 80635;
            t[j] = uint8_t((d0 >> 28) & 0xf);
        }
        r[0] = t[0] | (t[1] << 4);
        r[1] = t[2] | (t[3] << 4);
        r[2] = t[4] | (t[5] << 4);
        r[3] = t[6] | (t[7] << 4);
        r += 4;
    }
}

void poly_decompress(poly* r, const uint8_t a[MLK_POLYCOMP])
{
    const uint8_t* p = a;
    for (unsigned i = 0; i < MLK_N / 2; i++) {
        r->coeffs[2 * i] = int16_t((uint16_t(p[0] & 15) * MLK_Q + 8) >> 4);
        r->coeffs[2 * i + 1] = int16_t((uint16_t(p[0] >> 4) * MLK_Q + 8) >> 4);
        p += 1;
    }
}

void poly_tobytes(uint8_t r[MLK_POLYBYTES], const poly* a)
{
    for (unsigned i = 0; i < MLK_N / 2; i++) {
        const uint16_t t0 = pos_rep(a->coeffs[2 * i]);
        const uint16_t t1 = pos_rep(a->coeffs[2 * i + 1]);
        r[3 * i + 0] = uint8_t(t0);
        r[3 * i + 1] = uint8_t((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = uint8_t(t1 >> 4);
    }
}

void poly_frombytes(poly* r, const uint8_t a[MLK_POLYBYTES])
{
    for (unsigned i = 0; i < MLK_N / 2; i++) {
        r->coeffs[2 * i] = int16_t((a[3 * i] | (uint16_t(a[3 * i + 1]) << 8)) & 0xFFF);
        r->coeffs[2 * i + 1] =
            int16_t(((a[3 * i + 1] >> 4) | (uint16_t(a[3 * i + 2]) << 4)) & 0xFFF);
    }
}

void poly_frommsg(poly* r, const uint8_t msg[MLK_MSGB])
{
    for (unsigned i = 0; i < MLK_N / 8; i++)
        for (unsigned j = 0; j < 8; j++)
            r->coeffs[8 * i + j] =
                int16_t((msg[i] >> j) & 1 ? (MLK_Q + 1) / 2 : 0);
}

void poly_tomsg(uint8_t msg[MLK_MSGB], const poly* a)
{
    for (unsigned i = 0; i < MLK_N / 8; i++) {
        msg[i] = 0;
        for (unsigned j = 0; j < 8; j++) {
            uint32_t t = uint32_t(a->coeffs[8 * i + j]);
            t = (t << 1) + 1665;
            t = (t * 80635) >> 28;
            msg[i] |= uint8_t((t & 1) << j);
        }
    }
}