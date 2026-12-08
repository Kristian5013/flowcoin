// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa.cpp — the SLH-DSA public API (algorithms 18-20): keygen / sign /
// verify, the batch switch, and the split_digest helper. Ties the parts
// (hash / wots / xmss / ht / fors) together.
#include "slhdsa.h"

#include <cstring>

#include "slhdsa_adrs.h"
#include "slhdsa_fors.h"
#include "slhdsa_hash.h"
#include "slhdsa_ht.h"
#include "slhdsa_params.h"
#include "slhdsa_var.h"
#include "slhdsa_xmss.h"

// 4-way WOTS+ chain batching (default on; byte-identical, shake256x4 falls
// back to 4x scalar without AVX2). Read by slhdsa_wots.
bool g_slhdsa_batch = true;

void slhdsa_use_batch(int on) { g_slhdsa_batch = on != 0; }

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

// Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed).
void slhdsa_keygen(uint8_t sk[SLHDSA_SK_SIZE], uint8_t pk[SLHDSA_PK_SIZE],
                 const uint8_t seed[SLHDSA_SEED_SIZE])
{
    slhdsa_var v;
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
size_t slhdsa_sign(uint8_t sig[SLHDSA_SIG_SIZE], const uint8_t sk[SLHDSA_SK_SIZE],
                 const uint8_t m[], size_t m_len, const uint8_t addrnd[SLHDSA_N])
{
    slhdsa_var v;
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
    return SLHDSA_SIG_SIZE;
}

// Algorithm 20: slh_verify_internal(M, SIG, PK).
bool slhdsa_verify(const uint8_t pk[SLHDSA_PK_SIZE], const uint8_t m[],
                 size_t m_len, const uint8_t sig[SLHDSA_SIG_SIZE])
{
    slhdsa_var v;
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