// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <consensus/tx_verify.h>

#include <primitives/transaction.h>
#include <script/witness.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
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

} // namespace flow
