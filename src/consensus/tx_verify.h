// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_TX_VERIFY_H
#define FLOWCOIN_CONSENSUS_TX_VERIFY_H

#include <cstdint>

namespace flow {

class Transaction;

/** Locktimes below this are block heights, the others Unix times (doc/SPEC.md, section 3.2). */
constexpr uint64_t LOCKTIME_THRESHOLD{500'000'000};

/**
 * Whether tx may be in the block at height, whose locktime cutoff is the
 * median time past of its parent (BIP 113; doc/SPEC.md, section 3.6): its
 * locktime is 0, or below the height or the cutoff, whichever it counts,
 * or else every input has the final sequence.
 */
bool IsFinalTx(const Transaction& tx, int height, uint64_t lock_time_cutoff);

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_TX_VERIFY_H
