// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Consensus limits (doc/SPEC.md, section 3).

#ifndef FLOWCOIN_CONSENSUS_CONSENSUS_H
#define FLOWCOIN_CONSENSUS_CONSENSUS_H

#include <cstddef>

namespace flow {

/** The largest serialized block, signatures included. */
constexpr size_t MAX_BLOCK_SIZE{128'000'000};

/** The most bytes of miner data a coinbase may carry, in its one witness item. */
constexpr size_t MAX_COINBASE_DATA{100};

/** How many blocks a coinbase's output must age before a block can spend it. */
constexpr int COINBASE_MATURITY{100};

} // namespace flow

#endif // FLOWCOIN_CONSENSUS_CONSENSUS_H
