// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_indcpa.h — the IND-CPA PKE (indcpa.c): keypair / enc / dec. The
// matrix generation + rejection sampling are internal to mlkem_indcpa.cpp.
#ifndef FLOWCOIN_MLKEM_INDCPA_H
#define FLOWCOIN_MLKEM_INDCPA_H

#include <cstdint>

#include "mlkem_params.h"

void indcpa_keypair_derand(uint8_t pk[MLK_POLYVECBYTES + MLK_SYM],
                           uint8_t sk[MLK_POLYVECBYTES],
                           const uint8_t coins[MLK_SYM]);
void indcpa_enc(uint8_t c[MLK_POLYVECCOMP + MLK_POLYCOMP],
                const uint8_t m[MLK_MSGB],
                const uint8_t pk[MLK_POLYVECBYTES + MLK_SYM],
                const uint8_t coins[MLK_SYM]);
void indcpa_dec(uint8_t m[MLK_MSGB],
                const uint8_t c[MLK_POLYVECCOMP + MLK_POLYCOMP],
                const uint8_t sk[MLK_POLYVECBYTES]);

#endif // FLOWCOIN_MLKEM_INDCPA_H