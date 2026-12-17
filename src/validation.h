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
class CoinsViewCache;
class Transaction;

/** How many blocks a coinbase's output must age before a block can spend it. */
inline constexpr int COINBASE_MATURITY{100};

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

/**
 * The rules a transaction's inputs must follow given the chainstate, after
 * Bitcoin Core's CheckTxInputs:
 *
 * - every input spends an output that exists and is unspent, which is
 *   TX_MISSING_INPUTS, so that the mempool can orphan a transaction by it;
 * - a coinbase's output is spent only COINBASE_MATURITY blocks or more after
 *   the block that created it;
 * - every amount, and the sum of the inputs, stay within MoneyRange;
 * - the inputs are worth at least the outputs, so the transaction spends no
 *   more than it takes in.
 *
 * It hands back the fee, what the inputs are worth over the outputs. A
 * coinbase spends no coin and passes with a fee of zero; what it claims
 * against the subsidy and the fees is a block-level check.
 */
bool CheckTxInputs(const Transaction& tx, TxValidationState& state, const CoinsViewCache& coins, int height,
                   Amount& fee);

} // namespace flow

#endif // FLOWCOIN_VALIDATION_H
