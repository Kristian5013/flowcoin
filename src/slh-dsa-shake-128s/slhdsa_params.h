// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_params.h — FIPS 205 parameters: SLH-DSA-SHAKE-128s. The tree/hash
// dimensions + the ADRS type enum, shared by every slhdsa part.
#ifndef FLOWCOIN_SLHDSA_PARAMS_H
#define FLOWCOIN_SLHDSA_PARAMS_H

#include <cstdint>

/* ---- FIPS 205 parameters: SLH-DSA-SHAKE-128s ---- */

constexpr uint32_t P_N = 16;    // hash/output size
constexpr uint32_t P_H = 63;    // tree height bits
constexpr uint32_t P_D = 7;     // hypertree layers
constexpr uint32_t P_HP = 9;    // XMSS tree height h'
constexpr uint32_t P_A = 12;    // FORS tree height (t = 2**A leaves)
constexpr uint32_t P_K = 14;    // FORS indices
constexpr uint32_t P_LG_W = 4;  // WOTS+ base = 2**LG_W = 16
constexpr uint32_t P_M = 30;    // message digest size
constexpr uint32_t P_W1 = (1u << P_LG_W) - 1;            // 15
constexpr uint32_t P_LEN1 = (8 * P_N + P_LG_W - 1) / P_LG_W;  // 32
constexpr uint32_t P_LEN2 = 3;  // lg_w == 4 && 9 <= n <= 136
constexpr uint32_t P_LEN = P_LEN1 + P_LEN2;              // 35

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

// 4-way WOTS+ chain batching (default on; byte-identical, shake256x4 falls
// back to 4x scalar without AVX2). Defined in slhdsa.cpp; read by slhdsa_wots.
extern bool g_slhdsa_batch;

#endif // FLOWCOIN_SLHDSA_PARAMS_H