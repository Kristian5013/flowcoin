// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_TX_VERIFY_H
#define FLOWCOIN_CONSENSUS_TX_VERIFY_H

#include <consensus/amount.h>
#include <consensus/validation.h>

#include <cstdint>
#include <span>

namespace flow {

class CoinsViewCache;
class Transaction;
struct TxOut;

/** Locktimes below this are block heights, the others Unix times (doc/SPEC.md, section 3.2). */
constexpr uint64_t LOCKTIME_THRESHOLD{500'000'000};

/**
 * Whether tx may be in the block at height, whose locktime cutoff is the
 * median time past of its parent (BIP 113; doc/SPEC.md, section 3.6): its
 * locktime is 0, or below the height or the cutoff, whichever it counts,
 * or else every input has the final sequence.
 */
bool IsFinalTx(const Transaction& tx, int height, uint64_t lock_time_cutoff);

/**
 * Whether the witness of every input of tx can spend the output it spends,
 * spent_outputs[i] for input i (doc/SPEC.md, section 2.3). One check after
 * another, in input order; the first failure is TX_CONSENSUS, with a reject
 * reason from WitnessErrorString and the input's index in the debug message.
 * tx must not be a coinbase.
 */
bool CheckInputWitnesses(const Transaction& tx, std::span<const TxOut> spent_outputs, TxValidationState& state);

/**
 * The rules a transaction's inputs must follow given the coins they spend,
 * after Bitcoin Core's CheckTxInputs (doc/SPEC.md, section 3.6):
 *
 * - every input spends a coin that exists and is unspent, which is
 *   TX_MISSING_INPUTS, so that the mempool can hold the transaction as an
 *   orphan;
 * - a coinbase's coin is spent only COINBASE_MATURITY blocks or more after
 *   the block that created it, height being that of the block that spends
 *   it;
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

#endif // FLOWCOIN_CONSENSUS_TX_VERIFY_H
