// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CONSENSUS_PARAMS_H
#define FLOWCOIN_CONSENSUS_PARAMS_H

#include <uint256.h>

#include <cstdint>

namespace flow::consensus {

/** The consensus parameters that differ between chains (doc/SPEC.md, section 3.9). */
struct Params {
    /** The hash of the genesis block. */
    uint256 hash_genesis_block;
    /** The number of blocks between halvings of the subsidy. */
    int subsidy_halving_interval{0};
    /** The easiest target a block may claim. ASERT needs it below 2^224. */
    uint256 pow_limit;
    /** The time the schedule allows for each block, in seconds: 1 to 2^32. */
    int64_t pow_target_spacing{0};
    /** The time, in seconds, by which a chain behind its schedule doubles its target: 1 to 2^38. */
    int64_t asert_half_life{0};
    /** Whether every block keeps its parent's bits instead (regtest). */
    bool pow_no_retargeting{false};
};

} // namespace flow::consensus

#endif // FLOWCOIN_CONSENSUS_PARAMS_H
