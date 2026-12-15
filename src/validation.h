// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Validation (doc/SPEC.md, sections 3.6 and 3.8), after Bitcoin Core's
// validation.cpp: the rules a block must follow given the chain it extends,
// and the subsidy. The rules that need the UTXO set join them with the
// chainstate.

#ifndef FLOWCOIN_VALIDATION_H
#define FLOWCOIN_VALIDATION_H

#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>

#include <cstdint>

namespace flow {

class BlockIndex;
struct Block;
struct BlockHeader;

/** The subsidy of the block at height: 50 FLC, halved every subsidy_halving_interval blocks. */
Amount GetBlockSubsidy(int height, const consensus::Params& params);

/**
 * The rules a header must follow given its parent prev, after Bitcoin
 * Core's ContextualCheckBlockHeader, in this order:
 *
 * - its bits are those GetNextWorkRequired gives;
 * - its time is later than prev's median time past;
 * - its time is at most MAX_FUTURE_BLOCK_TIME past now, the node's clock.
 *
 * A failure of the last rule is BLOCK_TIME_FUTURE, the others are
 * BLOCK_INVALID_HEADER.
 */
bool ContextualCheckBlockHeader(const BlockHeader& header, BlockValidationState& state, const BlockIndex& prev,
                                const consensus::Params& params, uint64_t now);

/**
 * The rules a block that passed CheckBlock must follow given its parent
 * prev, after Bitcoin Core's ContextualCheckBlock, in this order:
 *
 * - every transaction is final at the block's height and prev's median
 *   time past;
 * - the coinbase's locktime is the block's height.
 *
 * Every failure is BLOCK_CONSENSUS.
 */
bool ContextualCheckBlock(const Block& block, BlockValidationState& state, const BlockIndex& prev);

} // namespace flow

#endif // FLOWCOIN_VALIDATION_H
