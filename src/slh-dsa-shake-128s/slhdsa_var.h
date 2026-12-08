// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_var.h — the key-material context (slh_var_t in slhdsasa-c): SK.seed /
// SK.prf / PK.seed / PK.root + a working ADRS, carried through every part.
// Header-only (a struct + inline mk_var helpers).
#ifndef FLOWCOIN_SLHDSA_VAR_H
#define FLOWCOIN_SLHDSA_VAR_H

#include <cstdint>
#include <cstring>

#include "slhdsa_adrs.h"
#include "slhdsa_params.h"

struct slhdsa_var {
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

#endif // FLOWCOIN_SLHDSA_VAR_H