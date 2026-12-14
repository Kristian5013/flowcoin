// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: FORS few-time signatures (FIPS 205 section 8).

#ifndef FLOWCOIN_CRYPTO_SLHDSA_FORS_H
#define FLOWCOIN_CRYPTO_SLHDSA_FORS_H

#include <crypto/slhdsa/address.h>
#include <crypto/slhdsa/hasher.h>

#include <cstdint>

namespace flow::crypto::slhdsa::detail {

/**
 * fors_sign (algorithm 16) of the MD_SIZE-byte digest md, and the FORS
 * public key it leads to (the end of algorithm 17), whose tree roots
 * signing gets for free. adrs: tree address set, type FORS_TREE, key pair
 * set. sig: FORS_SIG_SIZE bytes; pk: N bytes; nodes: scratch space for
 * FORS_LEAVES * N bytes.
 */
template <unsigned WAYS>
void ForsSign(Hasher<WAYS>& hasher, const uint8_t* md, const Address& adrs, uint8_t* sig, uint8_t* pk,
              uint8_t* nodes) noexcept;

/** fors_pkFromSig (algorithm 17), WAYS trees at a time. adrs as for ForsSign. */
template <unsigned WAYS>
void ForsPkFromSig(Hasher<WAYS>& hasher, const uint8_t* sig, const uint8_t* md, const Address& adrs,
                   uint8_t* pk) noexcept;

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_FORS_H
