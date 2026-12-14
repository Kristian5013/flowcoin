// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: WOTS+ one-time signatures (FIPS 205 section 5).
//
// Two departures from the order of work in the standard, neither of which
// changes any output: the keys of WAYS neighbouring XMSS leaves are
// generated in lock-step, chain by chain (WotsLeaves), and the chains of
// one signature are spread over the ways, longest first (WotsSign,
// WotsPkFromSig).

#ifndef FLOWCOIN_CRYPTO_SLHDSA_WOTS_H
#define FLOWCOIN_CRYPTO_SLHDSA_WOTS_H

#include <crypto/slhdsa/address.h>
#include <crypto/slhdsa/hasher.h>
#include <crypto/slhdsa/params.h>

#include <cstdint>

namespace flow::crypto::slhdsa::detail {

/**
 * The digits an N-byte message is signed with: its base-w digits followed
 * by those of the checksum (the start of algorithm 7).
 */
void WotsDigits(const uint8_t* msg, uint32_t digits[WOTS_LEN]) noexcept;

/**
 * wots_pkGen (algorithm 6) for the key pairs first .. first + WAYS - 1 of
 * the XMSS tree at adrs (layer and tree address set): their XMSS leaves,
 * WAYS * N bytes.
 */
template <unsigned WAYS>
void WotsLeaves(Hasher<WAYS>& hasher, const Address& adrs, uint32_t first, uint8_t* leaves) noexcept;

/**
 * wots_sign (algorithm 7) of the N-byte msg. adrs: layer and tree address,
 * type WOTS_HASH and key pair set. sig: WOTS_SIG_SIZE bytes.
 */
template <unsigned WAYS>
void WotsSign(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* msg, uint8_t* sig) noexcept;

/** wots_pkFromSig (algorithm 8). adrs as for WotsSign; pk: N bytes. */
template <unsigned WAYS>
void WotsPkFromSig(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* sig, const uint8_t* msg,
                   uint8_t* pk) noexcept;

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_WOTS_H
