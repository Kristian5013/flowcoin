// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_TX_CHECK_H
#define FLOWCOIN_CONSENSUS_TX_CHECK_H

#include <consensus/validation.h>

namespace flow {

class Transaction;

/**
 * The rules a transaction must follow whatever the chain holds (docs/SPEC.md,
 * section 3.2), after Bitcoin Core's CheckTransaction:
 *
 * - at least one input and one output, and no larger than a block;
 * - output amounts and their sum within MoneyRange;
 * - v0 and v1 programs exactly 32 bytes;
 * - no output spent twice;
 * - a coinbase input has the final sequence and a witness of at most one
 *   item of 1 to 100 bytes; no other input spends the null outpoint.
 *
 * Rules that need the chain (the coinbase locktime, the spent outputs, the
 * signatures) are checked elsewhere. Every failure is TX_CONSENSUS.
 */
bool CheckTransaction(const Transaction& tx, TxValidationState& state);

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_TX_CHECK_H
