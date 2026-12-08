// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_fors.h — FORS (algorithm 14-17): the few-times signature over the
// digest. Cross-part: fors_sign / fors_pk_from_sig (the public API); the
// fors tree internals stay in slhdsa_fors.cpp.
#ifndef FLOWCOIN_SLHDSA_FORS_H
#define FLOWCOIN_SLHDSA_FORS_H

#include <cstddef>
#include <cstdint>

#include "slhdsa_var.h"

// Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS).
size_t fors_sign(slhdsa_var* v, uint8_t* sf, const uint8_t* md);
// Algorithm 17: fors_PKFromSig(SIGFORS, md, PK.seed, ADRS).
void fors_pk_from_sig(slhdsa_var* v, uint8_t* pk, const uint8_t* sf,
                      const uint8_t* md);

#endif // FLOWCOIN_SLHDSA_FORS_H