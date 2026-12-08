// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_wots.cpp — WOTS+ (the 35-chain leaf signature). The chains run 4-way
// in lockstep over shake256x4 when g_slhdsa_batch (byte-identical to scalar).
#include "slhdsa_wots.h"

#include <cstring>

#include "keccak.h"
#include "slhdsa_adrs.h"
#include "slhdsa_hash.h"
#include "slhdsa_params.h"

/* ---- Algorithm 5: chain(X, i, s, PK.seed, ADRS) — scalar ----
 * s SHAKE256 steps of SHAKE256(PK.seed ‖ ADRS ‖ x, n); the hash address
 * (a[28:32]) takes i+j per step; s == 0 is the identity.
 */
static void chain(slhdsa_var* v, uint8_t* tmp, const uint8_t* x, uint32_t i,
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
static void wots_chain(slhdsa_var* v, uint8_t* tmp, uint32_t s)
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
static void wots_chains4(slhdsa_var* v, uint8_t out[4 * P_N],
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
void base_2b(uint32_t* v, const uint8_t* x, uint32_t b, size_t v_len)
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
static void wots_chains_all(slhdsa_var* v, uint8_t* out,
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
size_t wots_sign(slhdsa_var* v, uint8_t* sig, const uint8_t* m)
{
    uint32_t vm[P_LEN];
    wots_csum(vm, m);
    if (g_slhdsa_batch) {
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
void wots_pk_from_sig(slhdsa_var* v, uint8_t* pk, const uint8_t* sig,
                      const uint8_t* m)
{
    uint32_t vm[P_LEN];
    uint8_t tmp[P_LEN * P_N];
    wots_csum(vm, m);
    if (g_slhdsa_batch) {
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
void wots_pkgen(slhdsa_var* v, uint8_t* leaf)
{
    uint8_t tmp[P_LEN * P_N];
    if (g_slhdsa_batch) {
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