// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the Merkle tree hashing shared by XMSS and FORS.
//
// FIPS 205 computes every node with a recursive call (xmss_node,
// fors_node), once for the root and once for each authentication node.
// Here a tree is built level by level from all its leaves instead,
// picking up the authentication path on the way: the same hashes, no
// recursion, and every level a run of independent hashes for the batches.

#ifndef FLOWCOIN_CRYPTO_SLHDSA_MERKLE_H
#define FLOWCOIN_CRYPTO_SLHDSA_MERKLE_H

#include <crypto/slhdsa/address.h>
#include <crypto/slhdsa/hasher.h>

#include <cstdint>

namespace flow::crypto::slhdsa::detail {

/**
 * Hash the 2^height nodes in `nodes` (tree height 0, left to right) up to
 * the root, which ends up in the first N bytes. node_adrs: everything set
 * but tree height and index; first: tree index of the leftmost node. Copies
 * the authentication path of node `leaf` to auth (height * N bytes) unless
 * auth is null.
 */
template <unsigned WAYS>
void ReduceTree(Hasher<WAYS>& hasher, Address node_adrs, unsigned height, uint32_t first, uint32_t leaf,
                uint8_t* auth, uint8_t* nodes) noexcept;

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_MERKLE_H
