// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_VALIDATION_H
#define FLOWCOIN_CONSENSUS_VALIDATION_H

#include <string>
#include <utility>

namespace flow {

/**
 * Whether a check passed and, if not, why: a short reject reason in the
 * style of Bitcoin Core ("bad-txns-vin-empty") and an optional detail.
 */
class ValidationState
{
public:
    /** Record a failure. Returns false, so that a check can end with return state.Invalid(...). */
    bool Invalid(std::string reject_reason, std::string debug_message = {})
    {
        m_valid = false;
        m_reject_reason = std::move(reject_reason);
        m_debug_message = std::move(debug_message);
        return false;
    }

    bool IsValid() const noexcept { return m_valid; }
    bool IsInvalid() const noexcept { return !m_valid; }
    const std::string& GetRejectReason() const noexcept { return m_reject_reason; }
    const std::string& GetDebugMessage() const noexcept { return m_debug_message; }

    std::string ToString() const
    {
        if (m_valid) return "valid";
        return m_debug_message.empty() ? m_reject_reason : m_reject_reason + ", " + m_debug_message;
    }

private:
    bool m_valid{true};
    std::string m_reject_reason;
    std::string m_debug_message;
};

using TxValidationState = ValidationState;

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_VALIDATION_H
