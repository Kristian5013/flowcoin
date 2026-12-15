// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_AMOUNT_H
#define FLOWCOIN_CONSENSUS_AMOUNT_H

#include <cstdint>

namespace flow {

/** An amount of base units; one FLC is 10^8 of them. */
using Amount = int64_t;

constexpr Amount COIN{100'000'000};

/**
 * No amount, and no sum of the amounts of a transaction's outputs, may
 * exceed the 21,000,000 FLC that the subsidies approach but never reach.
 */
constexpr Amount MAX_MONEY{21'000'000 * COIN};

constexpr bool MoneyRange(Amount value) noexcept { return value >= 0 && value <= MAX_MONEY; }

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_AMOUNT_H
