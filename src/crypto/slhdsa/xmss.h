// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: XMSS (FIPS 205 section 6) and the hypertree of XMSS trees
// (section 7).

#ifndef FLOWCOIN_CRYPTO_SLHDSA_XMSS_H
#define FLOWCOIN_CRYPTO_SLHDSA_XMSS_H

#include <crypto/slhdsa/address.h>
#include <crypto/slhdsa/hasher.h>

#include <cstdint>

namespace flow::crypto::slhdsa::detail {

/**
 * Build the XMSS tree at adrs (layer and tree address set) from all its
 * leaves: the root (xmss_node(0, h'), algorithm 9) and, unless auth is
 * null, the authentication path of `leaf` (the start of algorithm 10),
 * h' nodes. nodes: scratch space for XMSS_LEAVES * N bytes.
 */
template <unsigned WAYS>
void XmssTree(Hasher<WAYS>& hasher, const Address& adrs, uint32_t leaf, uint8_t* auth, uint8_t* root,
              uint8_t* nodes) noexcept;

/**
 * xmss_pkFromSig (algorithm 11): the root that the XMSS signature `sig` of
 * the N-byte msg by key pair `leaf` leads to. msg and root may be the same
 * buffer.
 */
template <unsigned WAYS>
void XmssPkFromSig(Hasher<WAYS>& hasher, const Address& adrs, uint32_t leaf, const uint8_t* sig,
                   const uint8_t* msg, uint8_t* root) noexcept;

/**
 * ht_sign (algorithm 12): sign the N-byte msg with XMSS key pair `leaf` of
 * tree `tree` in layer 0, and each tree root with the tree above it. Every
 * root falls out of building its tree, so xmss_pkFromSig is not needed.
 * sig: HT_SIG_SIZE bytes; nodes: scratch space for XMSS_LEAVES * N bytes.
 */
template <unsigned WAYS>
void HtSign(Hasher<WAYS>& hasher, const uint8_t* msg, uint64_t tree, uint32_t leaf, uint8_t* sig,
            uint8_t* nodes) noexcept;

/** ht_verify (algorithm 13): whether sig leads from msg to pk_root. */
template <unsigned WAYS>
bool HtVerify(Hasher<WAYS>& hasher, const uint8_t* msg, const uint8_t* sig, uint64_t tree, uint32_t leaf,
              const uint8_t* pk_root) noexcept;

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_XMSS_H
