// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <consensus/tx_check.h>

#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <primitives/transaction.h>

#include <algorithm>
#include <vector>

namespace flow {

bool CheckTransaction(const Transaction& tx, TxValidationState& state)
{
    if (tx.inputs.empty()) return state.Invalid("bad-txns-vin-empty");
    if (tx.outputs.empty()) return state.Invalid("bad-txns-vout-empty");
    if (tx.GetTotalSize() > MAX_BLOCK_SIZE) return state.Invalid("bad-txns-oversize");

    Amount total = 0;
    for (const TxOut& output : tx.outputs) {
        if (output.amount < 0) return state.Invalid("bad-txns-vout-negative");
        if (output.amount > MAX_MONEY) return state.Invalid("bad-txns-vout-toolarge");
        // Both terms are at most MAX_MONEY, so the sum cannot overflow.
        total += output.amount;
        if (!MoneyRange(total)) return state.Invalid("bad-txns-txouttotal-toolarge");
        // A public key (v0) or a script hash (v1) of the wrong length could
        // never be spent; refusing it here keeps a mistake from burning coins.
        if (output.program.version() <= 1 && output.program.size() != 32) {
            return state.Invalid("bad-txns-program-length");
        }
    }

    std::vector<OutPoint> prevouts;
    prevouts.reserve(tx.inputs.size());
    for (const TxIn& input : tx.inputs) prevouts.push_back(input.prevout);
    std::ranges::sort(prevouts);
    if (std::ranges::adjacent_find(prevouts) != prevouts.end()) return state.Invalid("bad-txns-inputs-duplicate");

    if (tx.IsCoinbase()) {
        // The block height is the coinbase's locktime, which only the block
        // can check; the input itself waits for nothing.
        const TxIn& input = tx.inputs[0];
        if (input.sequence != TxIn::SEQUENCE_FINAL) return state.Invalid("bad-cb-sequence");
        if (input.witness.size() > 1) return state.Invalid("bad-cb-witness");
        if (input.witness.size() == 1 && (input.witness[0].empty() || input.witness[0].size() > MAX_COINBASE_DATA)) {
            return state.Invalid("bad-cb-witness");
        }
    } else {
        for (const TxIn& input : tx.inputs) {
            if (input.prevout.IsNull()) return state.Invalid("bad-txns-prevout-null");
        }
    }
    return true;
}

} // namespace flow
