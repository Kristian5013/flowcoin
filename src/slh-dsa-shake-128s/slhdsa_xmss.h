// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_xmss.h — the XMSS tree (algorithm 9-11): node, sign, pk-from-sig.
// Cross-part: xmss_node (public keygen), xmss_sign / xmss_pk_from_sig (ht).
#ifndef FLOWCOIN_SLHDSA_XMSS_H
#define FLOWCOIN_SLHDSA_XMSS_H

#include <cstdint>

#include "slhdsa_var.h"

// Algorithm 9: xmss_node(SK.seed, i, z, PK.seed, ADRS) — recursive.
void xmss_node(slhdsa_var* v, uint8_t* node, uint32_t i, uint32_t z);
// Algorithm 10: xmss_sign — SIG_XMSS = [WOTS+ sig][auth path].
size_t xmss_sign(slhdsa_var* v, uint8_t* sx, const uint8_t* m, uint32_t idx);
// Algorithm 11: xmss_PKFromSig(idx, SIGXMSS, M, PK.seed, ADRS).
void xmss_pk_from_sig(slhdsa_var* v, uint8_t* root, uint32_t idx,
                      const uint8_t* sig, const uint8_t* m);

#endif // FLOWCOIN_SLHDSA_XMSS_H