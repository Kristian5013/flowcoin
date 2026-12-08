// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_hash.cpp — the SLH-DSA hash instantiations (SHAKE256 on our keccak).
#include "slhdsa_hash.h"

#include <cstring>

#include "keccak.h"
#include "slhdsa_params.h"

// Hmsg(R, PK.seed, PK.root, M) = SHAKE256(R ‖ PK.seed ‖ PK.root ‖ M, 8m).
void h_msg(slhdsa_var* v, uint8_t* h, const uint8_t* r, const uint8_t* m,
           size_t m_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x1F);
    shake_update(&c, r, P_N);
    shake_update(&c, v->pk_seed, P_N);
    shake_update(&c, v->pk_root, P_N);
    shake_update(&c, m, m_len);
    shake_squeeze(&c, h, P_M);
}

// F(PK.seed, ADRS, M1) = SHAKE256(PK.seed ‖ ADRS ‖ M1, 8n); M1 is n bytes.
void h_f(slhdsa_var* v, uint8_t* h, const uint8_t* m1)
{
    uint8_t buf[P_N + 32 + P_N];
    std::memcpy(buf, v->pk_seed, P_N);
    std::memcpy(buf + P_N, (const uint8_t*)&v->adrs, 32);
    std::memcpy(buf + P_N + 32, m1, P_N);
    shake256(h, P_N, buf, sizeof(buf));
}

// PRF(PK.seed, SK.seed, ADRS) = F(PK.seed, ADRS, SK.seed).
void prf(slhdsa_var* v, uint8_t* h) { h_f(v, h, v->sk_seed); }

// PRFmsg(SK.prf, opt_rand, M) = SHAKE256(SK.prf ‖ opt_rand ‖ M, 8n).
void prf_msg(slhdsa_var* v, uint8_t* h, const uint8_t* opt_rand,
             const uint8_t* m, size_t m_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x1F);
    shake_update(&c, v->sk_prf, P_N);
    shake_update(&c, opt_rand, P_N);
    shake_update(&c, m, m_len);
    shake_squeeze(&c, h, P_N);
}

// T(PK.seed, ADRS, M) = SHAKE256(PK.seed ‖ ADRS ‖ M, 8n).
void h_t(slhdsa_var* v, uint8_t* h, const uint8_t* m, size_t m_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x1F);
    shake_update(&c, v->pk_seed, P_N);
    shake_update(&c, (const uint8_t*)&v->adrs, 32);
    shake_update(&c, m, m_len);
    shake_squeeze(&c, h, P_N);
}

// H(PK.seed, ADRS, M1 ‖ M2) = SHAKE256(PK.seed ‖ ADRS ‖ M1 ‖ M2, 8n).
void h_h(slhdsa_var* v, uint8_t* h, const uint8_t* m1, const uint8_t* m2)
{
    uint8_t buf[P_N + 32 + 2 * P_N];
    std::memcpy(buf, v->pk_seed, P_N);
    std::memcpy(buf + P_N, (const uint8_t*)&v->adrs, 32);
    std::memcpy(buf + P_N + 32, m1, P_N);
    std::memcpy(buf + P_N + 32 + P_N, m2, P_N);
    shake256(h, P_N, buf, sizeof(buf));
}