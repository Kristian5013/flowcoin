// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <validation.h>

#include <chain.h>
#include <coins.h>
#include <consensus/tx_verify.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>

#include <cassert>
#include <string>

namespace flow {

Amount GetBlockSubsidy(int height, const consensus::Params& params)
{
    assert(height >= 0 && params.subsidy_halving_interval > 0);
    const int halvings = height / params.subsidy_halving_interval;
    // A shift by 64 or more bits is undefined; the subsidy is 0 from the
    // 33rd halving anyway.
    if (halvings >= 64) return 0;
    return (50 * COIN) >> halvings;
}

bool ContextualCheckBlockHeader(const BlockHeader& header, BlockValidationState& state, const BlockIndex& prev,
                                const consensus::Params& params, uint64_t now)
{
    if (header.bits != GetNextWorkRequired(prev, params)) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-diffbits", "incorrect proof of work");
    }
    if (header.time <= prev.GetMedianTimePast()) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "time-too-old",
                             "block's timestamp is too early");
    }
    if (header.time > now && header.time - now > MAX_FUTURE_BLOCK_TIME) {
        return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new",
                             "block timestamp too far in the future");
    }
    return true;
}

bool ContextualCheckBlock(const Block& block, BlockValidationState& state, const BlockIndex& prev)
{
    const int height = prev.height + 1;
    // Locktimes are judged by the median time past, not by the block's own
    // time, which its miner chooses (BIP 113).
    const uint64_t lock_time_cutoff = prev.GetMedianTimePast();
    for (const TransactionRef& tx : block.transactions) {
        if (!IsFinalTx(*tx, height, lock_time_cutoff)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal",
                                 "non-final transaction " + tx->GetTxid().ToHex());
        }
    }
    // The height in the coinbase's locktime keeps every coinbase's txid
    // unique (Bitcoin needed BIP 34 for this).
    if (block.transactions.empty() || block.transactions[0]->locktime != static_cast<uint64_t>(height)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-height",
                             "coinbase locktime is not the block height");
    }
    return true;
}

bool CheckTxInputs(const Transaction& tx, TxValidationState& state, const CoinsViewCache& coins, int height,
                   Amount& fee)
{
    // A coinbase spends no coin. What it claims against the subsidy and the
    // fees is a block-level check, not an input check.
    if (tx.IsCoinbase()) {
        fee = 0;
        return true;
    }

    Amount value_in{0};
    for (const TxIn& input : tx.inputs) {
        const std::optional<Coin> coin = coins.GetCoin(input.prevout);
        if (!coin) {
            return state.Invalid(TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent",
                                 "transaction " + tx.GetTxid().ToHex() + " spends an output that is missing or spent");
        }
        const int depth = height - static_cast<int>(coin->height);
        if (coin->coinbase && depth < COINBASE_MATURITY) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-premature-spend-of-coinbase",
                                 "transaction " + tx.GetTxid().ToHex() + " spends a coinbase " +
                                     std::to_string(depth) + " blocks deep, short of " +
                                     std::to_string(COINBASE_MATURITY));
        }
        // Every amount and the running sum stay within MoneyRange, so the sum
        // never overflows.
        if (!MoneyRange(coin->out.amount) || !MoneyRange(value_in + coin->out.amount)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-inputvalues-outofrange",
                                 "transaction " + tx.GetTxid().ToHex() + " spends an output out of MoneyRange");
        }
        value_in += coin->out.amount;
    }
    const Amount value_out = tx.GetValueOut();
    if (value_in < value_out) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-in-belowout",
                             "transaction " + tx.GetTxid().ToHex() + " spends " + std::to_string(value_out) +
                                 " but its inputs are worth " + std::to_string(value_in));
    }
    // After the checks above the fee cannot leave MoneyRange; Bitcoin Core
    // checks it all the same, and so does this.
    fee = value_in - value_out;
    if (!MoneyRange(fee)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-fee-outofrange",
                             "transaction " + tx.GetTxid().ToHex() + " has a fee out of MoneyRange");
    }
    return true;
}

} // namespace flow
