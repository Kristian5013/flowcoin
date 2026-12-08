// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhd_hash.h — the SLH-DSA hash instantiations (all SHAKE256 on our keccak):
// Hmsg / F / PRF / PRFmsg / T / H. Cross-part — wots / xmss / fors / the
// public API all hash through these.
#ifndef FLOWCOIN_SLHD_HASH_H
#define FLOWCOIN_SLHD_HASH_H

#include <cstddef>
#include <cstdint>

#include "slhd_var.h"

// Hmsg(R, PK.seed, PK.root, M) = SHAKE256(R ‖ PK.seed ‖ PK.root ‖ M, 8m).
void h_msg(slhd_var* v, uint8_t* h, const uint8_t* r, const uint8_t* m,
           size_t m_len);
// F(PK.seed, ADRS, M1) = SHAKE256(PK.seed ‖ ADRS ‖ M1, 8n).
void h_f(slhd_var* v, uint8_t* h, const uint8_t* m1);
// PRF(PK.seed, SK.seed, ADRS) = F(PK.seed, ADRS, SK.seed).
void prf(slhd_var* v, uint8_t* h);
// PRFmsg(SK.prf, opt_rand, M) = SHAKE256(SK.prf ‖ opt_rand ‖ M, 8n).
void prf_msg(slhd_var* v, uint8_t* h, const uint8_t* opt_rand,
             const uint8_t* m, size_t m_len);
// T(PK.seed, ADRS, M) = SHAKE256(PK.seed ‖ ADRS ‖ M, 8n).
void h_t(slhd_var* v, uint8_t* h, const uint8_t* m, size_t m_len);
// H(PK.seed, ADRS, M1 ‖ M2) = SHAKE256(PK.seed ‖ ADRS ‖ M1 ‖ M2, 8n).
void h_h(slhd_var* v, uint8_t* h, const uint8_t* m1, const uint8_t* m2);

#endif // FLOWCOIN_SLHD_HASH_H