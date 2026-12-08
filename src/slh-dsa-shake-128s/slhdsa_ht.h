// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_ht.h — the hypertree (algorithm 12-13): chain XMSS roots over the
// layer messages. Used by the public API (slhdsa_sign / slhdsa_verify).
#ifndef FLOWCOIN_SLHDSA_HT_H
#define FLOWCOIN_SLHDSA_HT_H

#include <cstdint>

#include "slhdsa_var.h"

// Algorithm 12: ht_sign — layer messages chain XMSS roots.
size_t ht_sign(slhdsa_var* v, uint8_t* sh, const uint8_t* m0, uint64_t i_tree,
               uint32_t i_leaf);
// Algorithm 13: ht_verify.
bool ht_verify(slhdsa_var* v, const uint8_t* m, const uint8_t* sig_ht,
               uint64_t i_tree, uint32_t i_leaf);

#endif // FLOWCOIN_SLHDSA_HT_H