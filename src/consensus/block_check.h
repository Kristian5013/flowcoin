// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_BLOCK_CHECK_H
#define FLOWCOIN_CONSENSUS_BLOCK_CHECK_H

#include <consensus/params.h>
#include <consensus/validation.h>

namespace flow {

struct Block;
struct BlockHeader;

/** The header's proof of work, unless check_pow is false. A failure is BLOCK_INVALID_HEADER. */
bool CheckBlockHeader(const BlockHeader& header, BlockValidationState& state, const consensus::Params& params,
                      bool check_pow = true);

/**
 * The rules a block must follow whatever the chain holds (docs/SPEC.md,
 * section 3.1), after Bitcoin Core's CheckBlock, in this order:
 *
 * - CheckBlockHeader;
 * - the transactions are the ones the header's merkle_root commits to,
 *   unless check_merkle_root is false. If not, the block is BLOCK_MUTATED:
 *   it says nothing about the block its hash names, which may be valid;
 * - at least one transaction, and no more than MAX_BLOCK_SIZE bytes in all;
 * - the first transaction, and no other, is a coinbase;
 * - every transaction passes CheckTransaction.
 *
 * Once the merkle root matches, every failure is BLOCK_CONSENSUS: the header
 * commits to every byte checked after it.
 */
bool CheckBlock(const Block& block, BlockValidationState& state, const consensus::Params& params,
                bool check_pow = true, bool check_merkle_root = true);

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_BLOCK_CHECK_H
