// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_ht.cpp — the hypertree (algorithms 12-13): each layer's message is the
// previous layer's XMSS root; the top verifies against PK.root.
#include "slhdsa_ht.h"

#include <cstring>

#include "slhdsa_adrs.h"
#include "slhdsa_params.h"
#include "slhdsa_xmss.h"

// Algorithm 12: ht_sign — layer messages chain XMSS roots.
size_t ht_sign(slhdsa_var* v, uint8_t* sh, const uint8_t* m0, uint64_t i_tree,
               uint32_t i_leaf)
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

// Algorithm 13: ht_verify.
bool ht_verify(slhdsa_var* v, const uint8_t* m, const uint8_t* sig_ht,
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