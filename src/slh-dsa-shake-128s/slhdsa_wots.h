// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_wots.h — WOTS+ (the leaf signature): base_2b, sign, pk-from-sig,
// pk-gen. The chain internals (chain / wots_chain / wots_chains4 / wots_csum
// / wots_chains_all) stay in slhdsa_wots.cpp. Cross-part: base_2b (fors),
// wots_sign / wots_pk_from_sig / wots_pkgen (xmss).
#ifndef FLOWCOIN_SLHDSA_WOTS_H
#define FLOWCOIN_SLHDSA_WOTS_H

#include <cstddef>
#include <cstdint>

#include "slhdsa_var.h"

// Algorithm 4: base_2b(X, b, out_len) — big-endian digits.
void base_2b(uint32_t* v, const uint8_t* x, uint32_t b, size_t v_len);
// Algorithm 7: wots_sign(M, SK.seed, PK.seed, ADRS) — writes len*n bytes.
size_t wots_sign(slhdsa_var* v, uint8_t* sig, const uint8_t* m);
// Algorithm 8: wots_PKFromSig(sig, M, PK.seed, ADRS).
void wots_pk_from_sig(slhdsa_var* v, uint8_t* pk, const uint8_t* sig,
                      const uint8_t* m);
// Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) — full chains s = W1.
void wots_pkgen(slhdsa_var* v, uint8_t* leaf);

#endif // FLOWCOIN_SLHDSA_WOTS_H