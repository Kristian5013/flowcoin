// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// net.h — ML-KEM-768 (FIPS 203): own implementation on our keccak.
// Role in Bitcoin 0.1.0: net.h/net.cpp (transport). Session transport =
// ML-KEM-768 (ephemeral per session, PFS); the P2P protocol lands on top.
//
// Sizes: pk 1,184 B, sk 2,400 B, ct 1,088 B, ss 32 B.
// sk = indcpa secret (1,152) ‖ pk (1,184) ‖ H(pk) (32) ‖ z (32); z is the
// implicit-rejection seed kept for decapsulation.

#ifndef FLOWCOIN_NET_H
#define FLOWCOIN_NET_H

#include <cstddef>
#include <cstdint>

// ML-KEM-768 (k=3): pk 1,184 B, sk 2,400 B, ciphertext 1,088 B.
static constexpr int MLKEM768_PK_SIZE = 1184;
static constexpr int MLKEM768_SK_SIZE = 2400;
static constexpr int MLKEM768_CT_SIZE = 1088;
static constexpr int MLKEM768_SS_SIZE = 32;
// Keygen coins = d ‖ z (64 B; z is stored into sk for implicit rejection).
static constexpr int MLKEM768_COINS_SIZE = 64;

// Keygen: coins (64 B) → pk, sk. Deterministic.
void mlkem_keygen(uint8_t pk[MLKEM768_PK_SIZE], uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t coins[MLKEM768_COINS_SIZE]);

// Encaps: coin (32 B randomness) + pk → ct, ss. Deterministic.
void mlkem_encaps(uint8_t ct[MLKEM768_CT_SIZE], uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t pk[MLKEM768_PK_SIZE], const uint8_t coin[32]);

// Decaps: sk + ct → ss (the true key, or the implicit-rejection value).
void mlkem_decaps(uint8_t ss[MLKEM768_SS_SIZE],
                  const uint8_t sk[MLKEM768_SK_SIZE],
                  const uint8_t ct[MLKEM768_CT_SIZE]);

#endif // FLOWCOIN_NET_H