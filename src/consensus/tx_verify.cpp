// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <consensus/tx_verify.h>

#include <coins.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <script/witness.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <optional>
#include <string>

namespace flow {

bool IsFinalTx(const Transaction& tx, int height, uint64_t lock_time_cutoff)
{
    if (tx.locktime == 0) return true;
    const uint64_t passed = tx.locktime < LOCKTIME_THRESHOLD ? static_cast<uint64_t>(height) : lock_time_cutoff;
    if (tx.locktime < passed) return true;
    // A locktime still in the future binds only if an input opts in to it.
    return std::ranges::all_of(tx.inputs, [](const TxIn& input) { return input.sequence == TxIn::SEQUENCE_FINAL; });
}

bool CheckInputWitnesses(const Transaction& tx, std::span<const TxOut> spent_outputs, TxValidationState& state)
{
    assert(!tx.IsCoinbase());
    const PrecomputedTransactionData txdata{tx, spent_outputs};
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        const WitnessError error = VerifyWitness(tx, i, spent_outputs[i], txdata);
        if (error != WitnessError::OK) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, std::string{WitnessErrorString(error)},
                                 "input " + std::to_string(i));
        }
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
