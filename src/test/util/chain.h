// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// A chain of block indexes for the tests of the rules that need the chain.

#ifndef FLOWCOIN_TEST_UTIL_CHAIN_H
#define FLOWCOIN_TEST_UTIL_CHAIN_H

#include <arith_uint256.h>
#include <chain.h>

#include <cstddef>
#include <cstdint>
#include <deque>

namespace flow::test {

/** Block indexes linked into one chain, as a node links them: parent, skip pointer and chain work. */
class IndexChain
{
public:
    IndexChain() = default;
    // The blocks point at each other, so a copy would point into the original.
    IndexChain(const IndexChain&) = delete;
    IndexChain& operator=(const IndexChain&) = delete;
    IndexChain(IndexChain&&) noexcept = default;
    IndexChain& operator=(IndexChain&&) noexcept = default;

    /** Add a block with the time and bits after the last one; the first block added is the genesis block. */
    BlockIndex& Append(uint64_t time, uint32_t bits)
    {
        BlockIndex* parent = m_blocks.empty() ? nullptr : &m_blocks.back();
        BlockIndex& block = m_blocks.emplace_back();
        block.pprev = parent;
        block.height = parent == nullptr ? 0 : parent->height + 1;
        block.time = time;
        block.bits = bits;
        block.BuildSkip();
        block.chain_work = (parent == nullptr ? arith_uint256{} : parent->chain_work) + GetBlockProof(block);
        return block;
    }

    BlockIndex& operator[](size_t height) { return m_blocks.at(height); }
    BlockIndex& Tip() { return m_blocks.back(); }
    size_t size() const noexcept { return m_blocks.size(); }

private:
    /** A deque, so that adding a block, or moving the chain, moves none of the blocks. */
    std::deque<BlockIndex> m_blocks;
};

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_CHAIN_H
