// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_VALIDATION_H
#define FLOWCOIN_CONSENSUS_VALIDATION_H

#include <string>
#include <utility>

namespace flow {

/** Why a transaction failed a check. Relay policy will add its own reasons. */
enum class TxValidationResult {
    TX_RESULT_UNSET = 0, ///< it has not failed
    TX_CONSENSUS,        ///< it breaks a consensus rule
    TX_MISSING_INPUTS,   ///< an input is not an unspent coin; the mempool orphans the transaction by it
};

/**
 * Why a block failed a check. Whoever remembers invalid blocks by their hash
 * must tell these apart: a mutated block says nothing about the block its
 * hash names, which may be valid, and an early one may be valid later.
 */
enum class BlockValidationResult {
    BLOCK_RESULT_UNSET = 0, ///< it has not failed
    BLOCK_CONSENSUS,        ///< the block its header commits to breaks a consensus rule
    BLOCK_CACHED_INVALID,   ///< it failed before, and the reason was not kept
    BLOCK_INVALID_HEADER,   ///< the header itself is invalid, such as its proof of work
    BLOCK_MUTATED,          ///< the transactions are not the ones the header commits to
    BLOCK_MISSING_PREV,     ///< its parent is not known
    BLOCK_INVALID_PREV,     ///< its parent, or an ancestor of it, failed
    BLOCK_TIME_FUTURE,      ///< its time is too far past the node's clock, for now
    BLOCK_HEADER_LOW_WORK,  ///< its header may be on a chain of too little work
};

/**
 * Whether a check passed and, if not, why: a result, a short reject reason
 * in the style of Bitcoin Core ("bad-txns-vin-empty") and an optional detail.
 */
template <typename Result>
class ValidationState
{
public:
    /** Record a failure. Returns false, so that a check can end with return state.Invalid(...). */
    bool Invalid(Result result, std::string reject_reason, std::string debug_message = {})
    {
        m_valid = false;
        m_result = result;
        m_reject_reason = std::move(reject_reason);
        m_debug_message = std::move(debug_message);
        return false;
    }

    bool IsValid() const noexcept { return m_valid; }
    bool IsInvalid() const noexcept { return !m_valid; }
    Result GetResult() const noexcept { return m_result; }
    const std::string& GetRejectReason() const noexcept { return m_reject_reason; }
    const std::string& GetDebugMessage() const noexcept { return m_debug_message; }

    std::string ToString() const
    {
        if (m_valid) return "valid";
        return m_debug_message.empty() ? m_reject_reason : m_reject_reason + ", " + m_debug_message;
    }

private:
    bool m_valid{true};
    Result m_result{};
    std::string m_reject_reason;
    std::string m_debug_message;
};

using TxValidationState = ValidationState<TxValidationResult>;
using BlockValidationState = ValidationState<BlockValidationResult>;

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_VALIDATION_H
