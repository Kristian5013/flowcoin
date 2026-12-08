// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_polyvec.cpp — the polynomial vector operations (polyvec.c).
#include "mlkem_polyvec.h"

#include "mlkem_params.h"
#include "mlkem_poly.h"

void polyvec_compress(uint8_t r[MLK_POLYVECCOMP], const polyvec* a)
{
    for (int i = 0; i < MLK_K; i++) {
        for (unsigned j = 0; j < MLK_N / 4; j++) {
            uint16_t t[4];
            for (unsigned k = 0; k < 4; k++) {
                const uint16_t u = pos_rep(a->vec[i].coeffs[4 * j + k]);
                const uint64_t d0 = ((uint64_t(u) << 10) + 1665) * 1290167;
                t[k] = uint16_t((d0 >> 32) & 0x3ff);
            }
            r[0] = uint8_t(t[0]);
            r[1] = uint8_t((t[0] >> 8) | (t[1] << 2));
            r[2] = uint8_t((t[1] >> 6) | (t[2] << 4));
            r[3] = uint8_t((t[2] >> 4) | (t[3] << 6));
            r[4] = uint8_t(t[3] >> 2);
            r += 5;
        }
    }
}

void polyvec_decompress(polyvec* r, const uint8_t a[MLK_POLYVECCOMP])
{
    const uint8_t* p = a;
    for (int i = 0; i < MLK_K; i++) {
        for (unsigned j = 0; j < MLK_N / 4; j++) {
            const uint16_t t0 = uint16_t(p[0] | (p[1] << 8));
            const uint16_t t1 = uint16_t((p[1] >> 2) | (p[2] << 6));
            const uint16_t t2 = uint16_t((p[2] >> 4) | (p[3] << 4));
            const uint16_t t3 = uint16_t((p[3] >> 6) | (p[4] << 2));
            p += 5;
            r->vec[i].coeffs[4 * j + 0] = int16_t((uint32_t(t0 & 0x3FF) * MLK_Q + 512) >> 10);
            r->vec[i].coeffs[4 * j + 1] = int16_t((uint32_t(t1 & 0x3FF) * MLK_Q + 512) >> 10);
            r->vec[i].coeffs[4 * j + 2] = int16_t((uint32_t(t2 & 0x3FF) * MLK_Q + 512) >> 10);
            r->vec[i].coeffs[4 * j + 3] = int16_t((uint32_t(t3 & 0x3FF) * MLK_Q + 512) >> 10);
        }
    }
}

void polyvec_tobytes(uint8_t r[MLK_POLYVECBYTES], const polyvec* a)
{
    for (int i = 0; i < MLK_K; i++)
        poly_tobytes(r + i * MLK_POLYBYTES, &a->vec[i]);
}

void polyvec_frombytes(polyvec* r, const uint8_t a[MLK_POLYVECBYTES])
{
    for (int i = 0; i < MLK_K; i++)
        poly_frombytes(&r->vec[i], a + i * MLK_POLYBYTES);
}

void polyvec_ntt(polyvec* r)
{
    for (int i = 0; i < MLK_K; i++)
        poly_ntt(&r->vec[i]);
}

void polyvec_invntt_tomont(polyvec* r)
{
    for (int i = 0; i < MLK_K; i++)
        poly_invntt_tomont(&r->vec[i]);
}

void polyvec_basemul_acc_montgomery(poly* r, const polyvec* a,
                                    const polyvec* b)
{
    poly t;
    poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);
    for (int i = 1; i < MLK_K; i++) {
        poly_basemul_montgomery(&t, &a->vec[i], &b->vec[i]);
        poly_add(r, r, &t);
    }
    poly_reduce(r);
}

void polyvec_reduce(polyvec* r)
{
    for (int i = 0; i < MLK_K; i++)
        poly_reduce(&r->vec[i]);
}

void polyvec_add(polyvec* r, const polyvec* a, const polyvec* b)
{
    for (int i = 0; i < MLK_K; i++)
        poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}