// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The block index (doc/SPEC.md, section 3.6), after Bitcoin Core's
// CBlockIndex: what the rules that need the chain know of a block and its
// ancestors, without the transactions.

#ifndef FLOWCOIN_CHAIN_H
#define FLOWCOIN_CHAIN_H

#include <arith_uint256.h>
#include <uint256.h>

#include <cstdint>

namespace flow {

struct BlockHeader;

/** How far past the node's clock a block's time may be, in seconds. */
constexpr uint64_t MAX_FUTURE_BLOCK_TIME{2 * 60 * 60};

/**
 * A block in the tree of known headers. Each links to its parent and, for
 * GetAncestor, to an earlier ancestor (Bitcoin Core's skip list), so that
 * any ancestor is reached in O(log n) steps.
 */
class BlockIndex
{
public:
    /** The number of blocks whose median time a new block's time must exceed. */
    static constexpr int MEDIAN_TIME_SPAN{11};

    /** The parent, or null for the genesis block. */
    BlockIndex* pprev{nullptr};
    /** An earlier ancestor; BuildSkip sets it. */
    BlockIndex* pskip{nullptr};
    /** The number of blocks before this one: 0 for the genesis block. */
    int height{0};
    /** The work of the chain up to and including this block. */
    arith_uint256 chain_work;

    // The header's fields; its prev_hash is the parent's hash.
    uint32_t version{0};
    uint256 merkle_root;
    uint64_t time{0};
    uint32_t bits{0};
    uint64_t nonce{0};

    BlockIndex() = default;
    explicit BlockIndex(const BlockHeader& header);

    /**
     * The median of the times of this block and the MEDIAN_TIME_SPAN - 1
     * blocks before it, or of all blocks back to the genesis block if
     * there are fewer: of an even count, the later of the two middle ones.
     */
    uint64_t GetMedianTimePast() const;

    /** Set pskip, once pprev and height are set and pprev's own pskip is. */
    void BuildSkip();

    /** The ancestor at the height, this block itself included, or null if there is none. */
    BlockIndex* GetAncestor(int ancestor_height);
    const BlockIndex* GetAncestor(int ancestor_height) const;
};

/**
 * The work of a block: the expected number of hashes to meet its target,
 * 2^256 / (target + 1), rounded down. 0 if its bits encode no valid target.
 */
arith_uint256 GetBlockProof(const BlockIndex& block);

} // namespace flow

#endif // FLOWCOIN_CHAIN_H
