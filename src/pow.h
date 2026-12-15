// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Proof of work (doc/SPEC.md, section 3.1): a block hash, read as a
// big-endian number, may not exceed the target its header's bits encode.
// The difficulty adjustment (section 3.7) sets each block's target.

#ifndef FLOWCOIN_POW_H
#define FLOWCOIN_POW_H

#include <arith_uint256.h>
#include <consensus/params.h>
#include <uint256.h>

#include <cstdint>
#include <optional>

namespace flow {

class BlockIndex;

/**
 * The target bits encodes, if it is a valid one: not negative, not zero, not
 * too large for 256 bits, and no easier than pow_limit.
 */
std::optional<arith_uint256> DeriveTarget(uint32_t bits, const uint256& pow_limit);

/** Whether hash is at most the valid target bits encodes. */
bool CheckProofOfWork(const uint256& hash, uint32_t bits, const consensus::Params& params);

/**
 * The target ASERT gives a block whose parent is schedule_error seconds
 * behind the schedule (ahead, if negative): ref_target * 2^(schedule_error
 * / half_life), in the integer arithmetic of Bitcoin Cash's aserti3-2d, at
 * least 1 and at most pow_limit. ref_target must be 1 to pow_limit,
 * pow_limit below 2^224, and half_life 1 to 2^38 seconds.
 */
arith_uint256 CalculateASERT(const arith_uint256& ref_target, int64_t schedule_error, int64_t half_life,
                             const arith_uint256& pow_limit);

/**
 * The bits of the block after prev: ASERT anchored at the genesis block, or
 * prev's own bits on a chain that does not adjust its difficulty.
 */
uint32_t GetNextWorkRequired(const BlockIndex& prev, const consensus::Params& params);

} // namespace flow

#endif // FLOWCOIN_POW_H
