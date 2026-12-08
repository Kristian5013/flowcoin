// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_params.h — FIPS 203 parameters: ML-KEM-768. The lattice dims + the
// public sizes + the modular constants + the NTT zetas table (extern; defined
// in mlkem_ntt.cpp), shared by every mlkem part.
#ifndef FLOWCOIN_MLKEM_PARAMS_H
#define FLOWCOIN_MLKEM_PARAMS_H

#include <cstdint>

/* ---- FIPS 203 parameters: ML-KEM-768 (k=3) ---- */

static constexpr int MLK_N = 256;
static constexpr int MLK_Q = 3329;
static constexpr int MLK_K = 3;
static constexpr int MLK_SYM = 32;
static constexpr int MLK_POLYBYTES = 384;
static constexpr int MLK_POLYVECBYTES = MLK_K * MLK_POLYBYTES;   // 1152
static constexpr int MLK_POLYCOMP = 128;
static constexpr int MLK_POLYVECCOMP = MLK_K * 320;              // 960
static constexpr int MLK_MSGB = MLK_SYM;                         // 32

// Public sizes (FIPS 203, ML-KEM-768): pk 1184, sk 2400, ct 1088, ss 32.
// sk = indcpa secret (1152) ‖ pk (1184) ‖ H(pk) (32) ‖ z (32); z is the
// implicit-rejection seed kept for decapsulation. Keygen coins = d ‖ z (64 B).
static constexpr int MLKEM768_PK_SIZE = 1184;
static constexpr int MLKEM768_SK_SIZE = 2400;
static constexpr int MLKEM768_CT_SIZE = 1088;
static constexpr int MLKEM768_SS_SIZE = 32;
static constexpr int MLKEM768_COINS_SIZE = 64;

static constexpr int16_t QINV = -3327;              // q^-1 mod 2^16
static constexpr int16_t F_INV = 1441;              // mont^2 / 128
static constexpr int32_t MONT2 = int32_t((1ULL << 32) % MLK_Q);

// zetas[128] — the NTT twiddle factors, copied verbatim from the reference
// ntt.c. Defined in mlkem_ntt.cpp; used by ntt/invntt and poly_basemul.
extern const int16_t ZETAS[128];

#endif // FLOWCOIN_MLKEM_PARAMS_H