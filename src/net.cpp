// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// net.cpp — ML-KEM-768 (FIPS 203), own implementation.
//
// Mechanical transcription of the pq-code-package/slhdsasa... pqclean
// ml-kem-768/clean reference (kem.c / indcpa.c / ntt.c / poly.c / polyvec.c /
// cbd.c / reduce.c / symmetric-shake.c / verify.c) onto our keccak. The
// python mirror (flowcoin-meta/tools/mlkem_mirror.py, 135/135 ACVP vectors
// byte-exact) is the verification layer; this file is the port.
//
// Hashes: hash_h = SHA3-256, hash_g = SHA3-512, XOF = SHAKE128 (streaming),
// prf/rkprf = SHAKE256 — all from keccak.h.

#include "net.h"
#include "main.h"

#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "keccak.h"

/* ---- parameters (FIPS 203, ML-KEM-768) ---- */

static constexpr int MLK_N = 256;
static constexpr int MLK_Q = 3329;
static constexpr int MLK_K = 3;
static constexpr int MLK_SYM = 32;
static constexpr int MLK_POLYBYTES = 384;
static constexpr int MLK_POLYVECBYTES = MLK_K * MLK_POLYBYTES;   // 1152
static constexpr int MLK_POLYCOMP = 128;
static constexpr int MLK_POLYVECCOMP = MLK_K * 320;              // 960
static constexpr int MLK_MSGB = MLK_SYM;                         // 32

// zetas[128] — copied verbatim from the reference ntt.c (never retype).
static const int16_t ZETAS[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
    -171,   622,  1577,   182,   962, -1202, -1474,  1468,
    573, -1325,   264,   383,  -829,  1458, -1602,  -130,
    -681,  1017,   732,   608, -1542,   411,  -205, -1571,
    1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
    516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
    -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
    -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
    422,   587,   177,  -235,  -291,  -460,  1574,  1653,
    -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
    817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
    -108,  -308,   996,   991,   958, -1460,  1522,  1628,
};

static constexpr int16_t QINV = -3327;              // q^-1 mod 2^16
static constexpr int16_t F_INV = 1441;              // mont^2 / 128
static constexpr int32_t MONT2 = int32_t((1ULL << 32) % MLK_Q);

struct poly {
    int16_t coeffs[MLK_N];
};

struct polyvec {
    poly vec[MLK_K];
};

/* ---- reduce.c ---- */

static int16_t montgomery_reduce(int32_t a)
{
    int16_t t = int16_t(int16_t(a) * QINV);
    t = int16_t((a - int32_t(t) * MLK_Q) >> 16);
    return t;
}

static int16_t barrett_reduce(int16_t a)
{
    const int16_t v = int16_t(((1 << 26) + MLK_Q / 2) / MLK_Q);
    int16_t t = int16_t(((int32_t)v * a + (1 << 25)) >> 26);
    t = int16_t(t * MLK_Q);
    return int16_t(a - t);
}

static inline int16_t fqmul(int16_t a, int16_t b)
{
    return montgomery_reduce(int32_t(a) * b);
}

/* ---- ntt.c ---- */

static void ntt(int16_t r[MLK_N])
{
    unsigned k = 1;
    for (unsigned len = 128; len >= 2; len >>= 1) {
        unsigned start = 0;
        while (start < 256) {
            unsigned j = start;
            const int16_t zeta = ZETAS[k++];
            while (j < start + len) {
                const int16_t t = fqmul(zeta, r[j + len]);
                r[j + len] = int16_t(r[j] - t);
                r[j] = int16_t(r[j] + t);
                j++;
            }
            start = j + len;
        }
    }
}

static void invntt(int16_t r[MLK_N])
{
    unsigned k = 127;
    for (unsigned len = 2; len <= 128; len <<= 1) {
        unsigned start = 0;
        while (start < 256) {
            unsigned j = start;
            const int16_t zeta = ZETAS[k--];
            while (j < start + len) {
                const int16_t t = r[j];
                r[j] = barrett_reduce(int16_t(t + r[j + len]));
                r[j + len] = int16_t(r[j + len] - t);
                r[j + len] = fqmul(zeta, r[j + len]);
                j++;
            }
            start = j + len;
        }
    }
    for (unsigned j = 0; j < MLK_N; j++)
        r[j] = fqmul(r[j], F_INV);
}

static void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2],
                    int16_t zeta)
{
    r[0] = fqmul(fqmul(a[1], b[1]), zeta);
    r[0] = int16_t(r[0] + fqmul(a[0], b[0]));
    r[1] = fqmul(a[0], b[1]);
    r[1] = int16_t(r[1] + fqmul(a[1], b[0]));
}

/* ---- poly.c ---- */

static void poly_reduce(poly* r)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = barrett_reduce(r->coeffs[i]);
}

static void poly_add(poly* r, const poly* a, const poly* b)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = int16_t(a->coeffs[i] + b->coeffs[i]);
}

static void poly_sub(poly* r, const poly* a, const poly* b)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = int16_t(a->coeffs[i] - b->coeffs[i]);
}

static void poly_tomont(poly* r)
{
    for (unsigned i = 0; i < MLK_N; i++)
        r->coeffs[i] = montgomery_reduce(int32_t(r->coeffs[i]) * MONT2);
}

static void poly_ntt(poly* r)
{
    ntt(r->coeffs);
    poly_reduce(r);
}

static void poly_invntt_tomont(poly* r) { invntt(r->coeffs); }

static void poly_basemul_montgomery(poly* r, const poly* a, const poly* b)
{
    for (unsigned i = 0; i < MLK_N / 4; i++) {
        basemul(&r->coeffs[4 * i], &a->coeffs[4 * i], &b->coeffs[4 * i],
                ZETAS[64 + i]);
        basemul(&r->coeffs[4 * i + 2], &a->coeffs[4 * i + 2],
                &b->coeffs[4 * i + 2], int16_t(-ZETAS[64 + i]));
    }
}

// Map an int16 coefficient to its unsigned representative in [0, q).
static inline uint16_t pos_rep(int16_t u)
{
    return uint16_t(u + ((u >> 15) & MLK_Q));
}

static void poly_compress(uint8_t r[MLK_POLYCOMP], const poly* a)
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

static void poly_decompress(poly* r, const uint8_t a[MLK_POLYCOMP])
{
    const uint8_t* p = a;
    for (unsigned i = 0; i < MLK_N / 2; i++) {
        r->coeffs[2 * i] = int16_t((uint16_t(p[0] & 15) * MLK_Q + 8) >> 4);
        r->coeffs[2 * i + 1] = int16_t((uint16_t(p[0] >> 4) * MLK_Q + 8) >> 4);
        p += 1;
    }
}

static void poly_tobytes(uint8_t r[MLK_POLYBYTES], const poly* a)
{
    for (unsigned i = 0; i < MLK_N / 2; i++) {
        const uint16_t t0 = pos_rep(a->coeffs[2 * i]);
        const uint16_t t1 = pos_rep(a->coeffs[2 * i + 1]);
        r[3 * i + 0] = uint8_t(t0);
        r[3 * i + 1] = uint8_t((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = uint8_t(t1 >> 4);
    }
}

static void poly_frombytes(poly* r, const uint8_t a[MLK_POLYBYTES])
{
    for (unsigned i = 0; i < MLK_N / 2; i++) {
        r->coeffs[2 * i] = int16_t((a[3 * i] | (uint16_t(a[3 * i + 1]) << 8)) & 0xFFF);
        r->coeffs[2 * i + 1] =
            int16_t(((a[3 * i + 1] >> 4) | (uint16_t(a[3 * i + 2]) << 4)) & 0xFFF);
    }
}

static void poly_frommsg(poly* r, const uint8_t msg[MLK_MSGB])
{
    for (unsigned i = 0; i < MLK_N / 8; i++)
        for (unsigned j = 0; j < 8; j++)
            r->coeffs[8 * i + j] =
                int16_t((msg[i] >> j) & 1 ? (MLK_Q + 1) / 2 : 0);
}

static void poly_tomsg(uint8_t msg[MLK_MSGB], const poly* a)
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

/* ---- cbd.c (eta1 = eta2 = 2 → cbd2) ---- */

static void cbd2(poly* r, const uint8_t buf[2 * MLK_N / 4])
{
    for (unsigned i = 0; i < MLK_N / 8; i++) {
        const uint32_t t = uint32_t(buf[4 * i]) | (uint32_t(buf[4 * i + 1]) << 8) |
                          (uint32_t(buf[4 * i + 2]) << 16) | (uint32_t(buf[4 * i + 3]) << 24);
        uint32_t d = t & 0x55555555u;
        d += (t >> 1) & 0x55555555u;
        for (unsigned j = 0; j < 8; j++) {
            const int a = int((d >> (4 * j)) & 0x3);
            const int b = int((d >> (4 * j + 2)) & 0x3);
            r->coeffs[8 * i + j] = int16_t(a - b);
        }
    }
}

/* ---- symmetric-shake.c (prf / rkprf; hashes via our keccak) ---- */

static void prf(uint8_t* out, size_t outlen, const uint8_t key[MLK_SYM],
                uint8_t nonce)
{
    uint8_t extkey[MLK_SYM + 1];
    memcpy(extkey, key, MLK_SYM);
    extkey[MLK_SYM] = nonce;
    shake256(out, outlen, extkey, sizeof(extkey));
}

static void poly_getnoise_eta1(poly* r, const uint8_t seed[MLK_SYM], uint8_t nonce)
{
    uint8_t buf[2 * MLK_N / 4];
    prf(buf, sizeof(buf), seed, nonce);
    cbd2(r, buf);
}

static void poly_getnoise_eta2(poly* r, const uint8_t seed[MLK_SYM], uint8_t nonce)
{
    uint8_t buf[2 * MLK_N / 4];
    prf(buf, sizeof(buf), seed, nonce);
    cbd2(r, buf);
}

// rkprf(out[32], key[32], input[ct]) = SHAKE256(key ‖ input) — one-shot.
static void rkprf(uint8_t out[MLK_SYM], const uint8_t key[MLK_SYM],
                  const uint8_t* input, size_t inlen)
{
    uint8_t buf[MLK_SYM + MLKEM768_CT_SIZE];
    memcpy(buf, key, MLK_SYM);
    memcpy(buf + MLK_SYM, input, inlen);
    shake256(out, MLK_SYM, buf, MLK_SYM + inlen);
}

/* ---- polyvec.c ---- */

static void polyvec_compress(uint8_t r[MLK_POLYVECCOMP], const polyvec* a)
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

static void polyvec_decompress(polyvec* r, const uint8_t a[MLK_POLYVECCOMP])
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

static void polyvec_tobytes(uint8_t r[MLK_POLYVECBYTES], const polyvec* a)
{
    for (int i = 0; i < MLK_K; i++)
        poly_tobytes(r + i * MLK_POLYBYTES, &a->vec[i]);
}

static void polyvec_frombytes(polyvec* r, const uint8_t a[MLK_POLYVECBYTES])
{
    for (int i = 0; i < MLK_K; i++)
        poly_frombytes(&r->vec[i], a + i * MLK_POLYBYTES);
}

static void polyvec_ntt(polyvec* r)
{
    for (int i = 0; i < MLK_K; i++)
        poly_ntt(&r->vec[i]);
}

static void polyvec_invntt_tomont(polyvec* r)
{
    for (int i = 0; i < MLK_K; i++)
        poly_invntt_tomont(&r->vec[i]);
}

static void polyvec_basemul_acc_montgomery(poly* r, const polyvec* a,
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

static void polyvec_reduce(polyvec* r)
{
    for (int i = 0; i < MLK_K; i++)
        poly_reduce(&r->vec[i]);
}

static void polyvec_add(polyvec* r, const polyvec* a, const polyvec* b)
{
    for (int i = 0; i < MLK_K; i++)
        poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}

/* ---- indcpa.c ---- */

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

static void indcpa_keypair_derand(uint8_t pk[MLK_POLYVECBYTES + MLK_SYM],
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

static void indcpa_enc(uint8_t c[MLK_POLYVECCOMP + MLK_POLYCOMP],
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

static void indcpa_dec(uint8_t m[MLK_MSGB],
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

/* ---- verify.c (constant-time) ---- */

static int verify(const uint8_t* a, const uint8_t* b, size_t len)
{
    uint8_t r = 0;
    for (size_t i = 0; i < len; i++)
        r |= uint8_t(a[i] ^ b[i]);
    return int((-(uint64_t(r))) >> 63);
}

static void cmov(uint8_t* r, const uint8_t* x, size_t len, uint8_t b)
{
    b = uint8_t(-b);
    for (size_t i = 0; i < len; i++)
        r[i] = uint8_t(r[i] ^ (b & (r[i] ^ x[i])));
}

/* ---- kem.c (public API) ---- */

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

/* ---- P2P message layer (CMessageHeader / CInv framing) ---- */

std::vector<uint8_t> header_serialize(const MessageHeader& h)
{
    Writer w;
    w.bytes(h.magic, 4);
    w.bytes(reinterpret_cast<const uint8_t*>(h.command), MESSAGE_COMMAND_SIZE);
    w.u32le(h.length);
    return w.buf;
}

bool header_parse(MessageHeader& h, Reader& r)
{
    const std::span<const uint8_t> magic = r.bytes(4);
    std::memcpy(h.magic, magic.data(), 4);
    const std::span<const uint8_t> cmd = r.bytes(MESSAGE_COMMAND_SIZE);
    std::memcpy(h.command, cmd.data(), MESSAGE_COMMAND_SIZE);
    h.length = r.u32le();
    return true;
}

std::vector<uint8_t> inv_serialize(const CInv& inv)
{
    Writer w;
    w.u32le(uint32_t(inv.type));
    w.bytes(inv.hash.b, 32);
    return w.buf;
}

bool inv_parse(CInv& inv, Reader& r)
{
    inv.type = int32_t(r.u32le());
    const std::span<const uint8_t> h = r.bytes(32);
    std::memcpy(inv.hash.b, h.data(), 32);
    return true;
}

std::vector<uint8_t> message_serialize(const Message& m)
{
    MessageHeader h;
    std::memcpy(h.magic, MESSAGE_START, 4);
    std::memset(h.command, 0, MESSAGE_COMMAND_SIZE);
    const size_t n = m.command.size() < MESSAGE_COMMAND_SIZE
                           ? m.command.size()
                           : MESSAGE_COMMAND_SIZE;
    std::memcpy(h.command, m.command.data(), n);
    h.length = uint32_t(m.payload.size());
    std::vector<uint8_t> out = header_serialize(h);
    out.insert(out.end(), m.payload.begin(), m.payload.end());
    return out;
}

bool message_parse(Message& m, Reader& r)
{
    MessageHeader h;
    if (!header_parse(h, r)) return false;
    if (std::memcmp(h.magic, MESSAGE_START, 4) != 0) return false;
    size_t n = 0;
    while (n < MESSAGE_COMMAND_SIZE && h.command[n]) n++;
    m.command.assign(h.command, n);
    m.payload.resize(h.length);
    if (h.length) {
        const std::span<const uint8_t> p = r.bytes(h.length);
        std::memcpy(m.payload.data(), p.data(), h.length);
    }
    return true;
}

/* ---- P2P part 2: sockets + CNode + handshake ---- */

bool connect_socket(uint32_t ip, uint16_t port, int& sock_out)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ip);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    sock_out = fd;
    return true;
}

bool listen_socket(uint16_t port, int& listen_fd)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    const int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    if (listen(fd, 4) < 0) {
        close(fd);
        return false;
    }
    listen_fd = fd;
    return true;
}

bool accept_socket(int listen_fd, int& sock_out)
{
    const int fd = accept(listen_fd, nullptr, nullptr);
    if (fd < 0) return false;
    sock_out = fd;
    return true;
}

bool socket_pair(int& a, int& b)
{
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0) return false;
    a = fds[0];
    b = fds[1];
    return true;
}

bool send_all(int fd, const uint8_t* data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        const ssize_t w = send(fd, data + off, len - off, 0);
        if (w <= 0) return false;
        off += size_t(w);
    }
    return true;
}

bool recv_all(int fd, uint8_t* buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        const ssize_t rd = recv(fd, buf + off, len - off, 0);
        if (rd <= 0) return false;
        off += size_t(rd);
    }
    return true;
}

void close_socket(int fd)
{
    if (fd >= 0) close(fd);
}

bool node_send(CNode& n, const Message& m)
{
    const std::vector<uint8_t> bytes = message_serialize(m);
    return send_all(n.sock, bytes.data(), bytes.size());
}

bool node_recv(CNode& n, Message& m)
{
    uint8_t hdr[20];
    if (!recv_all(n.sock, hdr, sizeof(hdr))) return false;
    MessageHeader h;
    Reader hr(hdr, hdr + sizeof(hdr));
    if (!header_parse(h, hr)) return false;
    if (std::memcmp(h.magic, MESSAGE_START, 4) != 0) return false;
    size_t cn = 0;
    while (cn < MESSAGE_COMMAND_SIZE && h.command[cn]) cn++;
    m.command.assign(h.command, cn);
    m.payload.resize(h.length);
    if (h.length && !recv_all(n.sock, m.payload.data(), h.length)) return false;
    return true;
}

bool node_send_version(CNode& n, uint32_t proto, uint64_t nonce)
{
    Message m;
    m.command = "version";
    Writer w;
    w.u32le(proto);
    w.u64le(nonce);
    m.payload = w.buf;
    n.sent_version = node_send(n, m);
    return n.sent_version;
}

bool node_recv_version(CNode& n, uint32_t& proto, uint64_t& nonce)
{
    Message m;
    if (!node_recv(n, m) || m.command != "version") return false;
    Reader r(m.payload);
    proto = r.u32le();
    nonce = r.u64le();
    n.recv_version = true;
    return true;
}

bool node_send_verack(CNode& n)
{
    Message m;
    m.command = "verack";
    n.sent_verack = node_send(n, m);
    return n.sent_verack;
}

bool node_recv_verack(CNode& n)
{
    Message m;
    if (!node_recv(n, m) || m.command != "verack") return false;
    n.recv_verack = true;
    return true;
}

/* ---- P2P part 3: addrman + node registry + relay + threaded driver ---- */

bool AddrMan::AddAddress(const CAddress& a)
{
    for (const CAddress& x : addrs)
        if (x.ip == a.ip && x.port == a.port) return false;
    addrs.push_back(a);
    return true;
}

void NodeRegistry::Add(CNode&& n)
{
    std::lock_guard<std::mutex> lk(cs);
    nodes.push_back(std::move(n));
}

bool NodeRegistry::Remove(int sock)
{
    std::lock_guard<std::mutex> lk(cs);
    for (auto it = nodes.begin(); it != nodes.end(); ++it)
        if (it->sock == sock) {
            nodes.erase(it);
            return true;
        }
    return false;
}

size_t NodeRegistry::Size() const
{
    std::lock_guard<std::mutex> lk(cs);
    return nodes.size();
}

void NodeRegistry::RelayInventory(const CInv& inv)
{
    Message m;
    m.command = "inv";
    m.payload = inv_serialize(inv);
    std::lock_guard<std::mutex> lk(cs);
    for (CNode& n : nodes)
        node_send(n, m); // best-effort; a dead peer just fails its send
}

void NodeRegistry::Clear()
{
    std::lock_guard<std::mutex> lk(cs);
    for (CNode& n : nodes) close_socket(n.sock);
    nodes.clear();
}

static NodeRegistry g_nodes;
static AddrMan g_addrman;
static int g_listen_fd = -1;
static std::thread g_accept_thread;
static std::thread g_message_thread;
static std::atomic<bool> g_running{false};

NodeRegistry& Nodes() { return g_nodes; }
AddrMan& Addresses() { return g_addrman; }

bool StartNode(uint16_t port)
{
    if (g_running.load()) return false;
    if (!listen_socket(port, g_listen_fd)) return false;
    g_running = true;
    g_accept_thread = std::thread([]() {
        while (g_running.load()) {
            pollfd pfd{g_listen_fd, POLLIN, 0};
            if (poll(&pfd, 1, 100) > 0) {
                int sock;
                if (accept_socket(g_listen_fd, sock)) {
                    CNode n;
                    n.sock = sock;
                    n.inbound = true;
                    node_send_version(n, 1, 0); // announce ourselves
                    g_nodes.Add(std::move(n));
                }
            }
        }
    });
    g_message_thread = std::thread([]() {
        while (g_running.load()) {
            std::vector<int> socks;
            {
                std::lock_guard<std::mutex> lk(g_nodes.cs);
                socks.reserve(g_nodes.nodes.size());
                for (const CNode& n : g_nodes.nodes) socks.push_back(n.sock);
            }
            if (socks.empty()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            std::vector<pollfd> pf(socks.size());
            for (size_t i = 0; i < socks.size(); i++) {
                pf[i].fd = socks[i];
                pf[i].events = POLLIN;
                pf[i].revents = 0;
            }
            if (poll(pf.data(), pf.size(), 100) <= 0) continue;
            for (size_t i = 0; i < pf.size(); i++) {
                if (!(pf[i].revents & POLLIN)) continue;
                CNode* n = g_nodes.FindBySock(socks[i]);
                if (!n) continue;
                Message m;
                if (node_recv(*n, m)) ProcessMessage(*n, m);
            }
        }
    });
    return true;
}

void StopNode()
{
    g_running = false;
    if (g_accept_thread.joinable()) g_accept_thread.join();
    if (g_message_thread.joinable()) g_message_thread.join();
    close_socket(g_listen_fd);
    g_listen_fd = -1;
    g_nodes.Clear();
}

/* ---- P2P part 3b: dispatch + outbound connect ---- */

CNode* NodeRegistry::FindBySock(int sock)
{
    std::lock_guard<std::mutex> lk(cs);
    for (auto& n : nodes)
        if (n.sock == sock) return &n;
    return nullptr;
}

std::vector<uint8_t> inv_list_serialize(const std::vector<CInv>& invs)
{
    Writer w;
    w.varuint(invs.size());
    for (const CInv& inv : invs) {
        const std::vector<uint8_t> s = inv_serialize(inv);
        w.bytes(s.data(), s.size());
    }
    return w.buf;
}

bool inv_list_parse(std::vector<CInv>& invs, Reader& r)
{
    const uint64_t n = r.varuint();
    invs.clear();
    for (uint64_t i = 0; i < n; i++) {
        CInv inv;
        if (!inv_parse(inv, r)) return false;
        invs.push_back(inv);
    }
    return true;
}

bool ProcessMessage(CNode& n, const Message& m)
{
    if (m.command == "version") {
        return node_send_verack(n);
    }
    if (m.command == "verack") {
        n.recv_verack = true;
        return true;
    }
    if (m.command == "ping") {
        Message pong;
        pong.command = "pong";
        pong.payload = m.payload;
        return node_send(n, pong);
    }
    if (m.command == "pong") {
        return true;
    }
    if (m.command == "tx") {
        Tx tx;
        Reader r(m.payload);
        tx_deserialize(tx, r, true);
        std::vector<OutPoint> spent;
        if (!validate_tx(tx, utxo_as_get, &g_utxo, spent)) return false;
        if (!g_mempool.add(tx, g_utxo)) return false;
        const Uint256 id = txid(tx);
        g_known.insert(id);
        Nodes().RelayInventory(CInv{INV_TX, id});
        return true;
    }
    if (m.command == "block") {
        Block b;
        Reader r(m.payload);
        block_deserialize(b, r);
        if (!validate_block(b, utxo_as_get, &g_utxo)) return false;
        if (!g_chain.connect(b, g_chain.tip, g_utxo)) return false;
        const Uint256 bh = block_hash(b.header);
        g_blocks[bh] = b;
        g_known.insert(bh);
        Nodes().RelayInventory(CInv{INV_BLOCK, bh});
        return true;
    }
    if (m.command == "inv") {
        // peer announces inventory: request what we don't already hold
        std::vector<CInv> invs;
        Reader r(m.payload);
        inv_list_parse(invs, r);
        std::vector<CInv> want;
        for (const CInv& inv : invs) {
            if (g_known.count(inv.hash)) continue;
            g_known.insert(inv.hash);
            want.push_back(inv);
        }
        if (want.empty()) return true;
        Message gd;
        gd.command = "getdata";
        gd.payload = inv_list_serialize(want);
        return node_send(n, gd);
    }
    if (m.command == "getdata") {
        // peer requests inventory: serve what we have
        std::vector<CInv> invs;
        Reader r(m.payload);
        inv_list_parse(invs, r);
        for (const CInv& inv : invs) {
            if (inv.type == INV_TX) {
                for (const Tx& tx : g_mempool.pool) {
                    if (txid(tx).equal(inv.hash)) {
                        Message t;
                        t.command = "tx";
                        t.payload = tx_serialize(tx, true);
                        node_send(n, t);
                        break;
                    }
                }
            } else if (inv.type == INV_BLOCK) {
                const auto it = g_blocks.find(inv.hash);
                if (it != g_blocks.end()) {
                    Message b;
                    b.command = "block";
                    b.payload = block_serialize(it->second);
                    node_send(n, b);
                }
            }
        }
        return true;
    }
    return true;
}

bool ConnectNode(const CAddress& a)
{
    int sock;
    if (!connect_socket(a.ip, a.port, sock)) return false;
    CNode n;
    n.sock = sock;
    n.ip = a.ip;
    n.port = a.port;
    n.inbound = false;
    if (!node_send_version(n, 1, 0)) {
        close_socket(sock);
        return false;
    }
    uint32_t proto;
    uint64_t peer_nonce;
    if (!node_recv_version(n, proto, peer_nonce)) {
        close_socket(sock);
        return false;
    }
    if (!node_send_verack(n)) {
        close_socket(sock);
        return false;
    }
    if (!node_recv_verack(n)) {
        close_socket(sock);
        return false;
    }
    Nodes().Add(std::move(n));
    return true;
}