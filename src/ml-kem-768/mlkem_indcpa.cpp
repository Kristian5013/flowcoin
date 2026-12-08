// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_indcpa.cpp — the IND-CPA PKE (indcpa.c). gen_matrix + rej_uniform are
// internal; the keypair / enc / dec are the public surface of this part.
#include "mlkem_indcpa.h"

#include <cstring>

#include "keccak.h"
#include "mlkem_params.h"
#include "mlkem_poly.h"
#include "mlkem_polyvec.h"
#include "mlkem_symmetric_shake.h"

static unsigned rej_uniform(int16_t* r, unsigned len, const uint8_t* buf,
                            unsigned buflen)
{
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos + 3 <= buflen) {
        const uint16_t val0 =
            uint16_t((buf[pos] | (uint16_t(buf[pos + 1]) << 8)) & 0xFFF);
        const uint16_t val1 =
            uint16_t(((buf[pos + 1] >> 4) | (uint16_t(buf[pos + 2]) << 4)) & 0xFFF);
        pos += 3;
        if (val0 < MLK_Q)
            r[ctr++] = int16_t(val0);
        if (ctr < len && val1 < MLK_Q)
            r[ctr++] = int16_t(val1);
    }
    return ctr;
}

// GEN_MATRIX_NBLOCKS = (12*N/8*(1<<12)/Q + 168)/168 = 3 (SHAKE128 rate 168).
static constexpr unsigned GEN_NBLOCKS =
    (12 * MLK_N / 8 * (1 << 12) / MLK_Q + 168) / 168;

static void gen_matrix(polyvec* a, const uint8_t seed[MLK_SYM], int transposed)
{
    uint8_t buf[GEN_NBLOCKS * 168];
    uint8_t sbuf[168];
    for (int i = 0; i < MLK_K; i++) {
        for (int j = 0; j < MLK_K; j++) {
            uint8_t extseed[MLK_SYM + 2];
            memcpy(extseed, seed, MLK_SYM);
            extseed[MLK_SYM] = uint8_t(transposed ? i : j);
            extseed[MLK_SYM + 1] = uint8_t(transposed ? j : i);
            shake_ctx x;
            shake_init(&x, 168, 0x1F);
            shake_update(&x, extseed, sizeof(extseed));
            shake_squeeze(&x, buf, sizeof(buf));
            unsigned ctr = rej_uniform(a[i].vec[j].coeffs, MLK_N, buf,
                                       sizeof(buf));
            while (ctr < MLK_N) {
                shake_squeeze(&x, sbuf, 168);
                ctr += rej_uniform(a[i].vec[j].coeffs + ctr, MLK_N - ctr,
                                   sbuf, 168);
            }
        }
    }
}

void indcpa_keypair_derand(uint8_t pk[MLK_POLYVECBYTES + MLK_SYM],
                            uint8_t sk[MLK_POLYVECBYTES],
                            const uint8_t coins[MLK_SYM])
{
    uint8_t buf[2 * MLK_SYM];
    const uint8_t* publicseed = buf;
    const uint8_t* noiseseed = buf + MLK_SYM;
    uint8_t nonce = 0;
    polyvec a[MLK_K], e, pkpv, skpv;

    memcpy(buf, coins, MLK_SYM);
    buf[MLK_SYM] = uint8_t(MLK_K);
    sha3_512(buf, buf, MLK_SYM + 1); // hash_g

    gen_matrix(a, publicseed, 0);

    for (int i = 0; i < MLK_K; i++)
        poly_getnoise_eta1(&skpv.vec[i], noiseseed, nonce++);
    for (int i = 0; i < MLK_K; i++)
        poly_getnoise_eta1(&e.vec[i], noiseseed, nonce++);

    polyvec_ntt(&skpv);
    polyvec_ntt(&e);

    for (int i = 0; i < MLK_K; i++) {
        polyvec_basemul_acc_montgomery(&pkpv.vec[i], &a[i], &skpv);
        poly_tomont(&pkpv.vec[i]);
    }

    polyvec_add(&pkpv, &pkpv, &e);
    polyvec_reduce(&pkpv);

    polyvec_tobytes(sk, &skpv);
    uint8_t* pkr = pk;
    polyvec_tobytes(pkr, &pkpv);
    memcpy(pkr + MLK_POLYVECBYTES, publicseed, MLK_SYM);
}

void indcpa_enc(uint8_t c[MLK_POLYVECCOMP + MLK_POLYCOMP],
                const uint8_t m[MLK_MSGB],
                const uint8_t pk[MLK_POLYVECBYTES + MLK_SYM],
                const uint8_t coins[MLK_SYM])
{
    uint8_t seed[MLK_SYM];
    uint8_t nonce = 0;
    polyvec sp, pkpv, ep, b;
    polyvec at[MLK_K];
    poly v, k, epp;

    polyvec_frombytes(&pkpv, pk);
    memcpy(seed, pk + MLK_POLYVECBYTES, MLK_SYM);
    poly_frommsg(&k, m);
    gen_matrix(at, seed, 1);

    for (int i = 0; i < MLK_K; i++)
        poly_getnoise_eta1(&sp.vec[i], coins, nonce++);
    for (int i = 0; i < MLK_K; i++)
        poly_getnoise_eta2(&ep.vec[i], coins, nonce++);
    poly_getnoise_eta2(&epp, coins, nonce++);

    polyvec_ntt(&sp);

    for (int i = 0; i < MLK_K; i++)
        polyvec_basemul_acc_montgomery(&b.vec[i], &at[i], &sp);

    polyvec_basemul_acc_montgomery(&v, &pkpv, &sp);

    polyvec_invntt_tomont(&b);
    poly_invntt_tomont(&v);

    polyvec_add(&b, &b, &ep);
    poly_add(&v, &v, &epp);
    poly_add(&v, &v, &k);
    polyvec_reduce(&b);
    poly_reduce(&v);

    polyvec_compress(c, &b);
    poly_compress(c + MLK_POLYVECCOMP, &v);
}

void indcpa_dec(uint8_t m[MLK_MSGB],
                const uint8_t c[MLK_POLYVECCOMP + MLK_POLYCOMP],
                const uint8_t sk[MLK_POLYVECBYTES])
{
    polyvec b, skpv;
    poly v, mp;

    polyvec_decompress(&b, c);
    poly_decompress(&v, c + MLK_POLYVECCOMP);
    polyvec_frombytes(&skpv, sk);

    polyvec_ntt(&b);
    polyvec_basemul_acc_montgomery(&mp, &skpv, &b);
    poly_invntt_tomont(&mp);

    poly_sub(&mp, &v, &mp);
    poly_reduce(&mp);

    poly_tomsg(m, &mp);
}