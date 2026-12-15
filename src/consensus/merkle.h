// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The Merkle trees a block commits to (docs/SPEC.md, section 3.3).

#ifndef FLOWCOIN_CONSENSUS_MERKLE_H
#define FLOWCOIN_CONSENSUS_MERKLE_H

#include <uint256.h>

#include <vector>

namespace flow {

struct Block;

/**
 * The root of the tree over leaves. An inner node is cSHAKE256(S =
 * "FLC/merkle") of its two children; each level pairs neighbours from the
 * left, and an odd last node moves up unchanged, the shape of RFC 6962, in
 * which no two lists of leaves share a root. A single leaf is its own root;
 * no leaves give the null uint256.
 */
uint256 ComputeMerkleRoot(std::vector<uint256> leaves);

/** The root of the tree over the block's txids. */
uint256 BlockTxidRoot(const Block& block);

/** The root of the tree over the block's wtxids, the coinbase's included. */
uint256 BlockWtxidRoot(const Block& block);

/**
 * What the header's merkle_root must be: cSHAKE256(S = "FLC/merkle/root")
 * of the txid root followed by the wtxid root. It commits to every byte of
 * the transactions, so the header leaves nothing in them to malleate.
 */
uint256 BlockMerkleRoot(const Block& block);

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_MERKLE_H
