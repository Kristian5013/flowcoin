// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_PARAMS_H
#define FLOWCOIN_CONSENSUS_PARAMS_H

#include <uint256.h>

namespace flow::consensus {

/** The consensus parameters that differ between chains (main, test, regtest). */
struct Params {
    /** The easiest target a block may claim. */
    uint256 pow_limit;
};

} // namespace flow::consensus

#endif // FLOWCOIN_CONSENSUS_PARAMS_H
