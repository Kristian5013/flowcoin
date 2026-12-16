// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Witnesses (doc/SPEC.md, section 2.3), after the witness program checks of
// Bitcoin Core's script/interpreter.cpp: the message the signatures of a
// transaction sign, and what the witness of an input must hold to spend an
// output.

#ifndef FLOWCOIN_SCRIPT_WITNESS_H
#define FLOWCOIN_SCRIPT_WITNESS_H

#include <primitives/transaction.h>
#include <uint256.h>

#include <cstddef>
#include <span>
#include <string_view>
#include <vector>

namespace flow {

/** The context string of every transaction signature, in SLH-DSA's pure interface. */
inline constexpr std::string_view SIGNATURE_CONTEXT{"FLC/tx/v1"};

/**
 * The message every signature of the transaction with this txid signs:
 * cSHAKE256(S = "FLC/sighash") of the txid, then of spent_outputs, the
 * outputs its inputs spend in input order, each serialized as in a
 * transaction. The witnesses are not part of it, so it is known before
 * the first signature is made.
 */
uint256 SignatureHash(const Txid& txid, std::span<const TxOut> spent_outputs);

/** Why the witness of an input cannot spend the output it spends. */
enum class WitnessError {
    OK = 0,
    PROGRAM,        ///< no witness can spend the program: v1 for now, or a v0 program not of 32 bytes
    STACK_SIZE,     ///< the stack does not hold the one item or the none the layout calls for
    SIGNATURE_SIZE, ///< the item is not 7,856 bytes, the size of a signature
    SIGNATURE,      ///< the signature does not verify
};

/** The reject reason for error, such as "bad-witness-signature"; empty for OK. */
std::string_view WitnessErrorString(WitnessError error);

/**
 * What the witness checks of a transaction share, computed once per
 * transaction, after Bitcoin Core's PrecomputedTransactionData.
 */
struct PrecomputedTransactionData {
    /** The message the transaction's signatures sign. */
    uint256 sighash;
    /**
     * For each input, whether its witness carries a signature: it spends a
     * v0 output, and no earlier input spends one locked to the same key.
     */
    std::vector<bool> carries_signature;

    /** spent_outputs[i] is the output input i of tx spends. */
    PrecomputedTransactionData(const Transaction& tx, std::span<const TxOut> spent_outputs);
};

/**
 * Whether the witness of the input at index can spend spent, the output it
 * spends, given txdata for tx:
 *
 * - v0: one item, a signature of the sighash by the program's public key,
 *   if the input carries the signature for that key, and no item if not;
 * - v1: nothing, until the script language is specified;
 * - any other version: any witness.
 *
 * The checks of a transaction's inputs change nothing they share, so they
 * can run on different threads.
 */
WitnessError VerifyWitness(const Transaction& tx, size_t index, const TxOut& spent,
                           const PrecomputedTransactionData& txdata);

} // namespace flow

#endif // FLOWCOIN_SCRIPT_WITNESS_H
