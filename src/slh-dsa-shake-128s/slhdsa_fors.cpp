// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_fors.cpp — FORS (algorithms 14-17): a keyed hash tree over the digest
// indices. base_2b comes from slhdsa_wots (the shared digit decomposition).
#include "slhdsa_fors.h"

#include <cstring>

#include "slhdsa_adrs.h"
#include "slhdsa_hash.h"
#include "slhdsa_params.h"
#include "slhdsa_wots.h"

// fors_SKgen + hash (algorithm 14/15 leaf): PRF, plus F when s == 1.
static void fors_hash(slhdsa_var* v, uint8_t* tmp, uint32_t s)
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
static void fors_node(slhdsa_var* v, uint8_t* node, uint32_t i, uint32_t z)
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
size_t fors_sign(slhdsa_var* v, uint8_t* sf, const uint8_t* md)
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
void fors_pk_from_sig(slhdsa_var* v, uint8_t* pk, const uint8_t* sf,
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