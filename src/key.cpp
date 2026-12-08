// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// key.cpp — SLH-DSA-SHAKE-128s (FIPS 205), own implementation.
//
// Mechanical port of the verified python mirror (flowcoin-meta/tools/
// sldsa_mirror.py, byte-exact against the ACVP internal vectors) onto our
// keccak: ADRS machinery, WOTS+, XMSS, hypertree, FORS. The 35 WOTS+ chains
// of a leaf run 4-way in lockstep over shake256x4 when batching is on
// (byte-identical to the scalar path; the reference's own shake_chain does
// the same lockstep trick one state at a time).

#include "key.h"

#include <cstring>

#include "keccak.h"

/* ---- FIPS 205 parameters: SLH-DSA-SHAKE-128s ---- */

static constexpr uint32_t P_N = 16;    // hash/output size
static constexpr uint32_t P_H = 63;    // tree height bits
static constexpr uint32_t P_D = 7;     // hypertree layers
static constexpr uint32_t P_HP = 9;    // XMSS tree height h'
static constexpr uint32_t P_A = 12;    // FORS tree height (t = 2**A leaves)
static constexpr uint32_t P_K = 14;    // FORS indices
static constexpr uint32_t P_LG_W = 4;  // WOTS+ base = 2**LG_W = 16
static constexpr uint32_t P_M = 30;    // message digest size
static constexpr uint32_t P_W1 = (1u << P_LG_W) - 1;            // 15
static constexpr uint32_t P_LEN1 = (8 * P_N + P_LG_W - 1) / P_LG_W;  // 32
static constexpr uint32_t P_LEN2 = 3;  // lg_w == 4 && 9 <= n <= 136
static constexpr uint32_t P_LEN = P_LEN1 + P_LEN2;              // 35

// ADRS types (FIPS 205 Section 4.3).
enum {
    ADRS_WOTS_HASH = 0,
    ADRS_WOTS_PK = 1,
    ADRS_TREE = 2,
    ADRS_FORS_TREE = 3,
    ADRS_FORS_ROOTS = 4,
    ADRS_WOTS_PRF = 5,
    ADRS_FORS_PRF = 6,
};

// 4-way chain batching (default on; byte-identical, shake256x4 falls back to
// 4x scalar without AVX2).
static bool g_slhd_batch = true;

void slhd_use_batch(int on) { g_slhd_batch = on != 0; }

/* ---- ADRS: 32 B, big-endian u32 fields ----
 * a[0:4] layer | a[4:8] zero | a[8:16] tree | a[16:20] type |
 * a[20:24] keypair | a[24:28] height / WOTS+ chain | a[28:32] tidx / hash.
 */

struct adrs_t {
    uint32_t u32[8]; // fields stored big-endian
};

static inline uint32_t be32(uint32_t x)
{
    return (x >> 24) | ((x >> 8) & 0xFF00u) | ((x << 8) & 0xFF0000u) | (x << 24);
}

static inline void adrs_zero(adrs_t* a) { std::memset(a, 0, sizeof(*a)); }

static inline void adrs_set_layer(adrs_t* a, uint32_t x) { a->u32[0] = be32(x); }

static inline void adrs_set_tree(adrs_t* a, uint64_t x)
{
    a->u32[1] = 0; // a[4:8] always zero
    a->u32[2] = be32(uint32_t(x >> 32));
    a->u32[3] = be32(uint32_t(x));
}

static inline void adrs_set_type(adrs_t* a, uint32_t y) { a->u32[4] = be32(y); }

static inline void adrs_set_type_and_clear(adrs_t* a, uint32_t y)
{
    a->u32[4] = be32(y);
    a->u32[5] = a->u32[6] = a->u32[7] = 0;
}

static inline void adrs_set_type_and_clear_not_kp(adrs_t* a, uint32_t y)
{
    a->u32[4] = be32(y);
    a->u32[6] = a->u32[7] = 0;
}

static inline void adrs_set_keypair(adrs_t* a, uint32_t x) { a->u32[5] = be32(x); }
static inline void adrs_set_height(adrs_t* a, uint32_t x) { a->u32[6] = be32(x); }
static inline void adrs_set_chain(adrs_t* a, uint32_t x) { a->u32[6] = be32(x); }
static inline void adrs_set_tidx(adrs_t* a, uint32_t x) { a->u32[7] = be32(x); }

/* ---- key material context (slh_var_t equivalent) ---- */

struct slhd_var {
    uint8_t sk_seed[P_N];
    uint8_t sk_prf[P_N];
    uint8_t pk_seed[P_N];
    uint8_t pk_root[P_N];
    adrs_t adrs;

    void mk_var_sk(const uint8_t* sk)
    {
        std::memcpy(sk_seed, sk, P_N);
        std::memcpy(sk_prf, sk + P_N, P_N);
        std::memcpy(pk_seed, sk + 2 * P_N, P_N);
        std::memcpy(pk_root, sk + 3 * P_N, P_N);
        adrs_zero(&adrs);
    }

    void mk_var_pk(const uint8_t* pk)
    {
        std::memcpy(pk_seed, pk, P_N);
        std::memcpy(pk_root, pk + P_N, P_N);
        adrs_zero(&adrs);
    }
};

/* ---- hash instantiations (all SHAKE256) ---- */

// Hmsg(R, PK.seed, PK.root, M) = SHAKE256(R ‖ PK.seed ‖ PK.root ‖ M, 8m).
static void h_msg(slhd_var* v, uint8_t* h, const uint8_t* r, const uint8_t* m,
                  size_t m_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x1F);
    shake_update(&c, r, P_N);
    shake_update(&c, v->pk_seed, P_N);
    shake_update(&c, v->pk_root, P_N);
    shake_update(&c, m, m_len);
    shake_squeeze(&c, h, P_M);
}

// F(PK.seed, ADRS, M1) = SHAKE256(PK.seed ‖ ADRS ‖ M1, 8n); M1 is n bytes.
static void h_f(slhd_var* v, uint8_t* h, const uint8_t* m1)
{
    uint8_t buf[P_N + 32 + P_N];
    std::memcpy(buf, v->pk_seed, P_N);
    std::memcpy(buf + P_N, (const uint8_t*)&v->adrs, 32);
    std::memcpy(buf + P_N + 32, m1, P_N);
    shake256(h, P_N, buf, sizeof(buf));
}

// PRF(PK.seed, SK.seed, ADRS) = F(PK.seed, ADRS, SK.seed).
static void prf(slhd_var* v, uint8_t* h) { h_f(v, h, v->sk_seed); }

// PRFmsg(SK.prf, opt_rand, M) = SHAKE256(SK.prf ‖ opt_rand ‖ M, 8n).
static void prf_msg(slhd_var* v, uint8_t* h, const uint8_t* opt_rand,
                    const uint8_t* m, size_t m_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x1F);
    shake_update(&c, v->sk_prf, P_N);
    shake_update(&c, opt_rand, P_N);
    shake_update(&c, m, m_len);
    shake_squeeze(&c, h, P_N);
}

// T(PK.seed, ADRS, M) = SHAKE256(PK.seed ‖ ADRS ‖ M, 8n).
static void h_t(slhd_var* v, uint8_t* h, const uint8_t* m, size_t m_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x1F);
    shake_update(&c, v->pk_seed, P_N);
    shake_update(&c, (const uint8_t*)&v->adrs, 32);
    shake_update(&c, m, m_len);
    shake_squeeze(&c, h, P_N);
}

// H(PK.seed, ADRS, M1 ‖ M2) = SHAKE256(PK.seed ‖ ADRS ‖ M1 ‖ M2, 8n).
static void h_h(slhd_var* v, uint8_t* h, const uint8_t* m1, const uint8_t* m2)
{
    uint8_t buf[P_N + 32 + 2 * P_N];
    std::memcpy(buf, v->pk_seed, P_N);
    std::memcpy(buf + P_N, (const uint8_t*)&v->adrs, 32);
    std::memcpy(buf + P_N + 32, m1, P_N);
    std::memcpy(buf + P_N + 32 + P_N, m2, P_N);
    shake256(h, P_N, buf, sizeof(buf));
}

/* ---- Algorithm 5: chain(X, i, s, PK.seed, ADRS) — scalar ----
 * s SHAKE256 steps of SHAKE256(PK.seed ‖ ADRS ‖ x, n); the hash address
 * (a[28:32]) takes i+j per step; s == 0 is the identity.
 */

static void chain(slhd_var* v, uint8_t* tmp, const uint8_t* x, uint32_t i,
                  uint32_t s)
{
    if (s == 0) {
        std::memcpy(tmp, x, P_N);
        return;
    }
    const size_t blk = P_N + 32 + P_N;
    uint8_t buf[blk];
    uint8_t cur[P_N];
    std::memcpy(buf, v->pk_seed, P_N);
    std::memcpy(buf + P_N, (const uint8_t*)&v->adrs, 32);
    std::memcpy(buf + P_N + 32, x, P_N);
    std::memcpy(cur, x, P_N);
    for (uint32_t j = 0; j < s; j++) {
        adrs_set_tidx(&v->adrs, i + j);
        std::memcpy(buf + P_N, (const uint8_t*)&v->adrs, 32);
        shake256(cur, P_N, buf, blk);
        std::memcpy(buf + P_N + 32, cur, P_N);
    }
    std::memcpy(tmp, cur, P_N);
}

// WOTS+ chain: PRF (type WOTS_PRF, tidx 0) then chain (type WOTS_HASH).
static void wots_chain(slhd_var* v, uint8_t* tmp, uint32_t s)
{
    adrs_set_type(&v->adrs, ADRS_WOTS_PRF);
    adrs_set_tidx(&v->adrs, 0);
    prf(v, tmp);
    adrs_set_type(&v->adrs, ADRS_WOTS_HASH);
    chain(v, tmp, tmp, 0, s);
}

/* ---- 4-way WOTS+ chains in lockstep over shake256x4 ----
 * xs[q] = chain-q start state, s[q] = its step count (0 = identity);
 * chain addresses = first+q, hash address = tbase[q] + j (sign/pk-gen:
 * tbase = 0; pk-from-sig: tbase = the digit vm[i], per Algorithm 8).
 * The type must already be ADRS_WOTS_HASH. Byte-identical to the scalar
 * wots_chain per chain; completed chains keep their final state.
 */

static void wots_chains4(slhd_var* v, uint8_t out[4 * P_N],
                         const uint8_t xs[4 * P_N], const uint32_t s[4],
                         const uint32_t tbase[4], uint32_t first)
{
    uint32_t smax = 0;
    for (int q = 0; q < 4; q++) smax = s[q] > smax ? s[q] : smax;
    if (smax == 0) {
        std::memcpy(out, xs, 4 * P_N);
        return;
    }
    const size_t blk = P_N + 32 + P_N;
    uint8_t cur[4 * P_N];
    uint8_t in[4 * blk];
    uint8_t nxt[4 * P_N];
    std::memcpy(cur, xs, 4 * P_N);
    for (uint32_t j = 0; j < smax; j++) {
        for (int q = 0; q < 4; q++) {
            uint8_t* b = in + q * blk;
            adrs_set_tidx(&v->adrs, tbase[q] + j);
            adrs_set_chain(&v->adrs, first + uint32_t(q));
            std::memcpy(b, v->pk_seed, P_N);
            std::memcpy(b + P_N, (const uint8_t*)&v->adrs, 32);
            std::memcpy(b + P_N + 32, cur + q * P_N, P_N);
        }
        shake256x4(nxt, P_N, in, blk);
        for (int q = 0; q < 4; q++)
            if (j < s[q]) std::memcpy(cur + q * P_N, nxt + q * P_N, P_N);
    }
    std::memcpy(out, cur, 4 * P_N);
}

/* ---- Algorithm 4: base_2b(X, b, out_len) — big-endian digits ---- */

static void base_2b(uint32_t* v, const uint8_t* x, uint32_t b, size_t v_len)
{
    size_t j = 0, l = 0;
    uint32_t t = 0;
    const uint32_t m = (1u << b) - 1;
    for (size_t i = 0; i < v_len; i++) {
        while (l < b) {
            t = (t << 8) + x[j++];
            l += 8;
        }
        l -= b;
        v[i] = (t >> l) & m;
    }
}

/* ---- wots_csum (shared by algorithms 7 and 8) ---- */

static void wots_csum(uint32_t* vm, const uint8_t* m)
{
    base_2b(vm, m, P_LG_W, P_LEN1);
    uint32_t csum = 0;
    for (uint32_t i = 0; i < P_LEN1; i++) csum += P_W1 - vm[i];
    csum <<= (8 - ((P_LEN2 * P_LG_W) & 7)) & 7;
    uint8_t buf[4] = {0};
    const uint32_t t = (P_LEN2 * P_LG_W + 7) / 8;
    for (uint32_t k = t; k > 0; k--) {
        buf[k - 1] = uint8_t(csum & 0xFF);
        csum >>= 8;
    }
    base_2b(vm + P_LEN1, buf, P_LG_W, P_LEN2);
}

/* ---- WOTS+ sign / pk-from-sig / pk-gen (35 chains; batched when on) ---- */

// Runs P_LEN chains: xs[q] start states, s[q] step counts, chain addresses
// base+q, outputs to out[base+q]. Padding lanes (base+q >= P_LEN) get s=0.
static void wots_chains_all(slhd_var* v, uint8_t* out,
                            const uint8_t xs_shared[P_N],
                            const uint8_t* xs_per, // per-chain starts or NULL
                            const uint32_t* s, const uint32_t* tbase)
{
    for (uint32_t base = 0; base < P_LEN; base += 4) {
        uint8_t xs[4 * P_N];
        uint32_t ss[4];
        uint32_t tb[4];
        for (int q = 0; q < 4; q++) {
            uint32_t i = base + uint32_t(q);
            if (i < P_LEN) {
                if (xs_per) std::memcpy(xs + q * P_N, xs_per + size_t(i) * P_N, P_N);
                else std::memcpy(xs + q * P_N, xs_shared, P_N);
                ss[q] = s[i];
                tb[q] = tbase ? tbase[i] : 0;
            } else {
                if (xs_shared) std::memcpy(xs + q * P_N, xs_shared, P_N);
                else std::memset(xs + q * P_N, 0, P_N);
                ss[q] = 0;
                tb[q] = 0;
            }
        }
        uint8_t o[4 * P_N];
        wots_chains4(v, o, xs, ss, tb, base);
        uint32_t cnt = (P_LEN - base < 4) ? P_LEN - base : 4;
        for (uint32_t q = 0; q < cnt; q++)
            std::memcpy(out + size_t(base + q) * P_N, o + q * P_N, P_N);
    }
}

// Algorithm 7: wots_sign(M, SK.seed, PK.seed, ADRS) — writes len*n bytes.
static size_t wots_sign(slhd_var* v, uint8_t* sig, const uint8_t* m)
{
    uint32_t vm[P_LEN];
    wots_csum(vm, m);
    if (g_slhd_batch) {
        // The PRF input includes the chain address (a[24:28]) → per-chain
        // PRF, then batch the chains from their per-chain starts.
        uint8_t prf_all[P_LEN * P_N];
        adrs_set_type(&v->adrs, ADRS_WOTS_PRF);
        adrs_set_tidx(&v->adrs, 0);
        for (uint32_t i = 0; i < P_LEN; i++) {
            adrs_set_chain(&v->adrs, i);
            prf(v, prf_all + size_t(i) * P_N);
        }
        adrs_set_type(&v->adrs, ADRS_WOTS_HASH);
        wots_chains_all(v, sig, prf_all, prf_all, vm, nullptr);
    } else {
        for (uint32_t i = 0; i < P_LEN; i++) {
            adrs_set_chain(&v->adrs, i);
            wots_chain(v, sig + size_t(i) * P_N, vm[i]);
        }
    }
    return P_LEN * P_N;
}

// Algorithm 8: wots_PKFromSig(sig, M, PK.seed, ADRS).
static void wots_pk_from_sig(slhd_var* v, uint8_t* pk, const uint8_t* sig,
                             const uint8_t* m)
{
    uint32_t vm[P_LEN];
    uint8_t tmp[P_LEN * P_N];
    wots_csum(vm, m);
    if (g_slhd_batch) {
        uint32_t s[P_LEN];
        for (uint32_t i = 0; i < P_LEN; i++) s[i] = P_W1 - vm[i];
        wots_chains_all(v, tmp, nullptr, sig, s, vm);
    } else {
        for (uint32_t i = 0; i < P_LEN; i++) {
            adrs_set_chain(&v->adrs, i);
            chain(v, tmp + size_t(i) * P_N, sig + size_t(i) * P_N, vm[i],
                  P_W1 - vm[i]);
        }
    }
    adrs_set_type_and_clear_not_kp(&v->adrs, ADRS_WOTS_PK);
    h_t(v, pk, tmp, P_LEN * P_N);
}

// Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) — full chains s = W1.
static void wots_pkgen(slhd_var* v, uint8_t* leaf)
{
    uint8_t tmp[P_LEN * P_N];
    if (g_slhd_batch) {
        // Per-chain PRF (chain address is inside the PRF's ADRS), then batch.
        uint8_t prf_all[P_LEN * P_N];
        uint32_t s[P_LEN];
        adrs_set_type(&v->adrs, ADRS_WOTS_PRF);
        adrs_set_tidx(&v->adrs, 0);
        for (uint32_t i = 0; i < P_LEN; i++) {
            adrs_set_chain(&v->adrs, i);
            prf(v, prf_all + size_t(i) * P_N);
        }
        adrs_set_type(&v->adrs, ADRS_WOTS_HASH);
        for (uint32_t i = 0; i < P_LEN; i++) s[i] = P_W1;
        wots_chains_all(v, tmp, prf_all, prf_all, s, nullptr);
    } else {
        for (uint32_t i = 0; i < P_LEN; i++) {
            adrs_set_chain(&v->adrs, i);
            wots_chain(v, tmp + size_t(i) * P_N, P_W1);
        }
    }
    adrs_set_type_and_clear_not_kp(&v->adrs, ADRS_WOTS_PK);
    h_t(v, leaf, tmp, P_LEN * P_N);
}

/* ---- Algorithm 9: xmss_node(SK.seed, i, z, PK.seed, ADRS) — recursive ---- */

static void xmss_node(slhd_var* v, uint8_t* node, uint32_t i, uint32_t z)
{
    if (z == 0) {
        adrs_set_keypair(&v->adrs, i);
        wots_pkgen(v, node);
        return;
    }
    uint8_t left[P_N], right[P_N];
    xmss_node(v, left, i << 1, z - 1);
    xmss_node(v, right, (i << 1) | 1, z - 1);
    adrs_set_type_and_clear(&v->adrs, ADRS_TREE);
    adrs_set_height(&v->adrs, z);
    adrs_set_tidx(&v->adrs, i);
    h_h(v, node, left, right);
}

/* ---- Algorithm 10: xmss_sign — SIG_XMSS = [WOTS+ sig][auth path] ---- */

static size_t xmss_sign(slhd_var* v, uint8_t* sx, const uint8_t* m, uint32_t idx)
{
    uint8_t* auth = sx + P_LEN * P_N;
    for (uint32_t j = 0; j < P_HP; j++) {
        uint32_t k = (idx >> j) ^ 1;
        xmss_node(v, auth, k, j);
        auth += P_N;
    }
    adrs_set_type_and_clear_not_kp(&v->adrs, ADRS_WOTS_HASH);
    adrs_set_keypair(&v->adrs, idx);
    wots_sign(v, sx, m);
    return (P_LEN + P_HP) * P_N;
}

/* ---- Algorithm 11: xmss_PKFromSig(idx, SIGXMSS, M, PK.seed, ADRS) ---- */

static void xmss_pk_from_sig(slhd_var* v, uint8_t* root, uint32_t idx,
                             const uint8_t* sig, const uint8_t* m)
{
    adrs_set_type_and_clear_not_kp(&v->adrs, ADRS_WOTS_HASH);
    adrs_set_keypair(&v->adrs, idx);
    wots_pk_from_sig(v, root, sig, m);
    adrs_set_type_and_clear(&v->adrs, ADRS_TREE);
    const uint8_t* auth = sig + P_LEN * P_N;
    for (uint32_t k = 0; k < P_HP; k++) {
        adrs_set_height(&v->adrs, k + 1);
        adrs_set_tidx(&v->adrs, idx >> (k + 1));
        if (((idx >> k) & 1) == 0) h_h(v, root, root, auth);
        else h_h(v, root, auth, root);
        auth += P_N;
    }
}

/* ---- Algorithm 12: ht_sign — layer messages chain XMSS roots ---- */

static size_t ht_sign(slhd_var* v, uint8_t* sh, const uint8_t* m0,
                      uint64_t i_tree, uint32_t i_leaf)
{
    adrs_zero(&v->adrs);
    adrs_set_tree(&v->adrs, i_tree);
    uint8_t mbuf[P_N];
    std::memcpy(mbuf, m0, P_N); // layer-0 message = pk_fors
    uint8_t* cur = sh;
    for (uint32_t j = 0; j < P_D; j++) {
        uint8_t* layer = cur;
        cur += xmss_sign(v, layer, mbuf, i_leaf);
        if (j + 1 < P_D) {
            xmss_pk_from_sig(v, mbuf, i_leaf, layer, mbuf); // root = next message
            i_leaf = uint32_t(i_tree & ((1u << P_HP) - 1));
            i_tree >>= P_HP;
            adrs_set_layer(&v->adrs, j + 1);
            adrs_set_tree(&v->adrs, i_tree);
        }
    }
    return P_D * (P_LEN + P_HP) * P_N;
}

/* ---- Algorithm 13: ht_verify ---- */

static bool ht_verify(slhd_var* v, const uint8_t* m, const uint8_t* sig_ht,
                      uint64_t i_tree, uint32_t i_leaf)
{
    uint8_t node[P_N] = {0};
    adrs_zero(&v->adrs);
    adrs_set_tree(&v->adrs, i_tree);
    xmss_pk_from_sig(v, node, i_leaf, sig_ht, m);
    const size_t st_sz = (P_HP + P_LEN) * P_N;
    for (uint32_t j = 1; j < P_D; j++) {
        i_leaf = uint32_t(i_tree & ((1u << P_HP) - 1));
        i_tree >>= P_HP;
        adrs_set_layer(&v->adrs, j);
        adrs_set_tree(&v->adrs, i_tree);
        sig_ht += st_sz;
        xmss_pk_from_sig(v, node, i_leaf, sig_ht, node);
    }
    return std::memcmp(node, v->pk_root, P_N) == 0;
}

/* ---- FORS ---- */

// fors_SKgen + hash (algorithm 14/15 leaf): PRF, plus F when s == 1.
static void fors_hash(slhd_var* v, uint8_t* tmp, uint32_t s)
{
    adrs_set_type(&v->adrs, ADRS_FORS_PRF);
    adrs_set_height(&v->adrs, 0);
    prf(v, tmp);
    if (s == 1) {
        adrs_set_type(&v->adrs, ADRS_FORS_TREE);
        h_f(v, tmp, tmp);
    }
}

// Algorithm 15: fors_node(SK.seed, i, z, PK.seed, ADRS) — recursive.
static void fors_node(slhd_var* v, uint8_t* node, uint32_t i, uint32_t z)
{
    if (z == 0) {
        adrs_set_tidx(&v->adrs, i);
        fors_hash(v, node, 1);
        return;
    }
    uint8_t left[P_N], right[P_N];
    fors_node(v, left, i << 1, z - 1);
    fors_node(v, right, (i << 1) | 1, z - 1);
    adrs_set_height(&v->adrs, z);
    adrs_set_tidx(&v->adrs, i);
    h_h(v, node, left, right);
}

// Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS).
static size_t fors_sign(slhd_var* v, uint8_t* sf, const uint8_t* md)
{
    uint32_t vi[P_K];
    base_2b(vi, md, P_A, P_K);
    for (uint32_t i = 0; i < P_K; i++) {
        adrs_set_tidx(&v->adrs, (i << P_A) + vi[i]);
        fors_hash(v, sf, 0);
        sf += P_N;
        for (uint32_t j = 0; j < P_A; j++) {
            uint32_t s = (vi[i] >> j) ^ 1;
            fors_node(v, sf, (i << (P_A - j)) + s, j);
            sf += P_N;
        }
    }
    return P_K * (1 + P_A) * P_N;
}

// Algorithm 17: fors_PKFromSig(SIGFORS, md, PK.seed, ADRS).
static void fors_pk_from_sig(slhd_var* v, uint8_t* pk, const uint8_t* sf,
                             const uint8_t* md)
{
    uint32_t vi[P_K];
    uint8_t roots[P_K * P_N];
    uint8_t* node = roots;
    base_2b(vi, md, P_A, P_K);
    for (uint32_t i = 0; i < P_K; i++) {
        adrs_set_height(&v->adrs, 0);
        const uint32_t idx = (i << P_A) + vi[i];
        adrs_set_tidx(&v->adrs, idx);
        h_f(v, node, sf);
        sf += P_N;
        for (uint32_t j = 0; j < P_A; j++) {
            adrs_set_height(&v->adrs, j + 1);
            adrs_set_tidx(&v->adrs, idx >> (j + 1));
            if (((vi[i] >> j) & 1) == 0) h_h(v, node, node, sf);
            else h_h(v, node, sf, node);
            sf += P_N;
        }
        node += P_N;
    }
    adrs_set_type_and_clear_not_kp(&v->adrs, ADRS_FORS_ROOTS);
    h_t(v, pk, roots, P_K * P_N);
}

/* ---- split_digest (shared helper) ----
 * digest = md(k*a/8) ‖ i_tree((h-h'+7)/8) ‖ i_leaf((h'+7)/8), big-endian.
 */

static void split_digest(const uint8_t* digest, uint64_t* i_tree,
                         uint32_t* i_leaf)
{
    const size_t md_sz = (P_K * P_A + 7) / 8;
    const uint8_t* pi_tree = digest + md_sz;
    const size_t i_tree_sz = (P_H - P_HP + 7) / 8;
    const size_t i_leaf_sz = (P_HP + 7) / 8;
    const uint8_t* pi_leaf = pi_tree + i_tree_sz;
    *i_tree = 0;
    for (size_t k = 0; k < i_tree_sz; k++) *i_tree = (*i_tree << 8) | pi_tree[k];
    *i_leaf = 0;
    for (size_t k = 0; k < i_leaf_sz; k++) *i_leaf = (*i_leaf << 8) | pi_leaf[k];
    if ((P_H - P_HP) != 64) *i_tree &= (uint64_t(1) << (P_H - P_HP)) - 1;
    *i_leaf &= (1u << P_HP) - 1;
}

/* ---- public API ---- */

// Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed).
void slhd_keygen(uint8_t sk[SLHD_SK_SIZE], uint8_t pk[SLHD_PK_SIZE],
                 const uint8_t seed[SLHD_SEED_SIZE])
{
    slhd_var v;
    std::memcpy(v.sk_seed, seed, P_N);
    std::memcpy(v.sk_prf, seed + P_N, P_N);
    std::memcpy(v.pk_seed, seed + 2 * P_N, P_N);
    std::memset(v.pk_root, 0, P_N);
    adrs_zero(&v.adrs);
    adrs_set_layer(&v.adrs, P_D - 1);
    std::memcpy(pk, v.pk_seed, P_N);
    xmss_node(&v, pk + P_N, 0, P_HP); // PK.root
    std::memcpy(sk, seed, 3 * P_N);
    std::memcpy(sk + 3 * P_N, pk + P_N, P_N);
}

// Algorithm 19: slh_sign_internal(M, SK, addrnd).
size_t slhd_sign(uint8_t sig[SLHD_SIG_SIZE], const uint8_t sk[SLHD_SK_SIZE],
                 const uint8_t m[], size_t m_len, const uint8_t addrnd[SLHD_N])
{
    slhd_var v;
    v.mk_var_sk(sk);
    const uint8_t* opt_rand = addrnd ? addrnd : v.pk_seed;
    uint8_t r[P_N];
    prf_msg(&v, r, opt_rand, m, m_len); // R = first n bytes of the signature
    uint8_t digest[P_M];
    h_msg(&v, digest, r, m, m_len);
    uint64_t i_tree;
    uint32_t i_leaf;
    split_digest(digest, &i_tree, &i_leaf);
    adrs_zero(&v.adrs);
    adrs_set_tree(&v.adrs, i_tree);
    adrs_set_type_and_clear_not_kp(&v.adrs, ADRS_FORS_TREE);
    adrs_set_keypair(&v.adrs, i_leaf);
    uint8_t* sig_fors = sig + P_N;
    const size_t fors_sz = fors_sign(&v, sig_fors, digest);
    uint8_t pk_fors[P_N];
    fors_pk_from_sig(&v, pk_fors, sig_fors, digest);
    ht_sign(&v, sig_fors + fors_sz, pk_fors, i_tree, i_leaf);
    std::memcpy(sig, r, P_N);
    return SLHD_SIG_SIZE;
}

// Algorithm 20: slh_verify_internal(M, SIG, PK).
bool slhd_verify(const uint8_t pk[SLHD_PK_SIZE], const uint8_t m[],
                 size_t m_len, const uint8_t sig[SLHD_SIG_SIZE])
{
    slhd_var v;
    v.mk_var_pk(pk);
    uint8_t digest[P_M];
    h_msg(&v, digest, sig, m, m_len);
    uint64_t i_tree;
    uint32_t i_leaf;
    split_digest(digest, &i_tree, &i_leaf);
    const uint8_t* sig_fors = sig + P_N;
    const uint8_t* sig_ht = sig + (1 + P_K * (1 + P_A)) * P_N;
    adrs_zero(&v.adrs);
    adrs_set_tree(&v.adrs, i_tree);
    adrs_set_type_and_clear_not_kp(&v.adrs, ADRS_FORS_TREE);
    adrs_set_keypair(&v.adrs, i_leaf);
    uint8_t pk_fors[P_N];
    fors_pk_from_sig(&v, pk_fors, sig_fors, digest);
    return ht_verify(&v, pk_fors, sig_ht, i_tree, i_leaf);
}