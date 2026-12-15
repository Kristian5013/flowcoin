// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <consensus/tx_verify.h>

#include <primitives/transaction.h>

#include <algorithm>

namespace flow {

bool IsFinalTx(const Transaction& tx, int height, uint64_t lock_time_cutoff)
{
    if (tx.locktime == 0) return true;
    const uint64_t passed = tx.locktime < LOCKTIME_THRESHOLD ? static_cast<uint64_t>(height) : lock_time_cutoff;
    if (tx.locktime < passed) return true;
    // A locktime still in the future binds only if an input opts in to it.
    return std::ranges::all_of(tx.inputs, [](const TxIn& input) { return input.sequence == TxIn::SEQUENCE_FINAL; });
}

} // namespace flow
