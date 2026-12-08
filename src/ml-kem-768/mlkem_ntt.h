// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_ntt.h — the NTT (ntt.c): ntt / invntt / basemul. The zetas table is
// declared extern in mlkem_params.h and defined here.
#ifndef FLOWCOIN_MLKEM_NTT_H
#define FLOWCOIN_MLKEM_NTT_H

#include <cstdint>

#include "mlkem_params.h"

void ntt(int16_t r[MLK_N]);
void invntt(int16_t r[MLK_N]);
void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);

#endif // FLOWCOIN_MLKEM_NTT_H