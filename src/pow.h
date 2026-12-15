// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Proof of work (docs/SPEC.md, section 3.1): a block hash, read as a
// big-endian number, may not exceed the target its header's bits encode.

#ifndef FLOWCOIN_POW_H
#define FLOWCOIN_POW_H

#include <arith_uint256.h>
#include <consensus/params.h>
#include <uint256.h>

#include <cstdint>
#include <optional>

namespace flow {

/**
 * The target bits encodes, if it is a valid one: not negative, not zero, not
 * too large for 256 bits, and no easier than pow_limit.
 */
std::optional<arith_uint256> DeriveTarget(uint32_t bits, const uint256& pow_limit);

/** Whether hash is at most the valid target bits encodes. */
bool CheckProofOfWork(const uint256& hash, uint32_t bits, const consensus::Params& params);

} // namespace flow

#endif // FLOWCOIN_POW_H
