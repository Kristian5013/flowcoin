// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_xmss.cpp — the XMSS tree (algorithms 9-11): a WOTS+ leaf per index +
// the auth path up to the root.
#include "slhdsa_xmss.h"

#include <cstring>

#include "slhdsa_adrs.h"
#include "slhdsa_hash.h"
#include "slhdsa_params.h"
#include "slhdsa_wots.h"

// Algorithm 9: xmss_node(SK.seed, i, z, PK.seed, ADRS) — recursive.
void xmss_node(slhdsa_var* v, uint8_t* node, uint32_t i, uint32_t z)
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

// Algorithm 10: xmss_sign — SIG_XMSS = [WOTS+ sig][auth path].
size_t xmss_sign(slhdsa_var* v, uint8_t* sx, const uint8_t* m, uint32_t idx)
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

// Algorithm 11: xmss_PKFromSig(idx, SIGXMSS, M, PK.seed, ADRS).
void xmss_pk_from_sig(slhdsa_var* v, uint8_t* root, uint32_t idx,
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