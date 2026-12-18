// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <chain.h>

#include <kernel/cs_main.h>
#include <primitives/block.h>
#include <sync.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <span>
#include <utility>

namespace flow {
namespace {

/** n with its lowest set bit cleared. */
int InvertLowestOne(int n) { return n & (n - 1); }

/**
 * The height a block's skip pointer leads to. Any lower height would be
 * correct; this choice, Bitcoin Core's, reaches any ancestor among 2^18
 * blocks in at most 110 steps.
 */
int GetSkipHeight(int height)
{
    if (height < 2) return 0;
    return (height & 1) != 0 ? InvertLowestOne(InvertLowestOne(height - 1)) + 1 : InvertLowestOne(height);
}

} // namespace

BlockIndex::BlockIndex(const BlockHeader& header)
    : version{header.version}, merkle_root{header.merkle_root}, time{header.time}, bits{header.bits},
      nonce{header.nonce}
{
}

const uint256& BlockIndex::GetBlockHash() const
{
    assert(phash_block != nullptr);
    return *phash_block;
}

BlockHeader BlockIndex::GetBlockHeader() const
{
    BlockHeader header;
    header.version = version;
    if (pprev != nullptr) header.prev_hash = pprev->GetBlockHash();
    header.merkle_root = merkle_root;
    header.time = time;
    header.bits = bits;
    header.nonce = nonce;
    return header;
}

FlatFilePos BlockIndex::GetBlockPos() const noexcept
{
    AssertLockHeld(cs_main);
    if ((status & BLOCK_HAVE_DATA) == 0) return {};
    return {file, data_pos};
}

FlatFilePos BlockIndex::GetUndoPos() const noexcept
{
    AssertLockHeld(cs_main);
    if ((status & BLOCK_HAVE_UNDO) == 0) return {};
    return {file, undo_pos};
}

bool BlockIndex::IsValid(BlockStatus up_to) const
{
    AssertLockHeld(cs_main);
    assert((up_to & ~BLOCK_VALID_MASK) == 0);
    if ((status & BLOCK_FAILED_VALID) != 0) return false;
    return (status & BLOCK_VALID_MASK) >= up_to;
}

bool BlockIndex::RaiseValidity(BlockStatus up_to)
{
    AssertLockHeld(cs_main);
    assert((up_to & ~BLOCK_VALID_MASK) == 0);
    if ((status & BLOCK_FAILED_VALID) != 0) return false;
    if ((status & BLOCK_VALID_MASK) >= up_to) return false;
    status = (status & ~BLOCK_VALID_MASK) | up_to;
    return true;
}

uint64_t BlockIndex::GetMedianTimePast() const
{
    std::array<uint64_t, MEDIAN_TIME_SPAN> times{};
    size_t count = 0;
    for (const BlockIndex* block = this; block != nullptr && count < times.size(); block = block->pprev) {
        times[count++] = block->time;
    }
    const std::span<uint64_t> collected = std::span{times}.first(count);
    std::ranges::sort(collected);
    return collected[count / 2];
}

void BlockIndex::BuildSkip()
{
    if (pprev != nullptr) pskip = pprev->GetAncestor(GetSkipHeight(height));
}

const BlockIndex* BlockIndex::GetAncestor(int ancestor_height) const
{
    if (ancestor_height < 0 || ancestor_height > height) return nullptr;

    const BlockIndex* walk = this;
    int walk_height = height;
    while (walk_height > ancestor_height) {
        const int skip_height = GetSkipHeight(walk_height);
        const int prev_skip_height = GetSkipHeight(walk_height - 1);
        // Take the skip pointer if it lands on the ancestor or above it,
        // unless a step to the parent leads further: the parent's skip
        // pointer lands more than two blocks lower, still not below the
        // ancestor.
        if (walk->pskip != nullptr &&
            (skip_height == ancestor_height ||
             (skip_height > ancestor_height &&
              !(prev_skip_height < skip_height - 2 && prev_skip_height >= ancestor_height)))) {
            walk = walk->pskip;
            walk_height = skip_height;
        } else {
            assert(walk->pprev != nullptr);
            walk = walk->pprev;
            --walk_height;
        }
    }
    return walk;
}

BlockIndex* BlockIndex::GetAncestor(int ancestor_height)
{
    return const_cast<BlockIndex*>(std::as_const(*this).GetAncestor(ancestor_height));
}

DiskBlockIndex::DiskBlockIndex(const BlockIndex& index) : BlockIndex{index}
{
    if (pprev != nullptr) hash_prev = pprev->GetBlockHash();
}

uint256 DiskBlockIndex::ConstructBlockHash() const
{
    BlockHeader header;
    header.version = version;
    header.prev_hash = hash_prev;
    header.merkle_root = merkle_root;
    header.time = time;
    header.bits = bits;
    header.nonce = nonce;
    return header.GetHash();
}

arith_uint256 GetBlockProof(const BlockIndex& block)
{
    bool negative = false;
    bool overflow = false;
    arith_uint256 target;
    target.SetCompact(block.bits, &negative, &overflow);
    if (negative || overflow || target == 0) return 0;
    // 2^256 does not fit in 256 bits, but 2^256 / (target + 1) rounded down
    // equals (2^256 - target - 1) / (target + 1) + 1, and 2^256 - target - 1
    // is ~target.
    return ~target / (target + 1) + 1;
}

const BlockIndex* LastCommonAncestor(const BlockIndex& a, const BlockIndex& b)
{
    // From the same height the two step back together until they meet, or
    // both run past a genesis block.
    const int height = std::min(a.height, b.height);
    const BlockIndex* pa = a.GetAncestor(height);
    const BlockIndex* pb = b.GetAncestor(height);
    while (pa != pb) {
        pa = pa->pprev;
        pb = pb->pprev;
    }
    return pa;
}

void Chain::SetTip(BlockIndex& block)
{
    BlockIndex* walk = &block;
    m_chain.resize(walk->height + 1);
    // Down to the first block already in place, below which the chain is
    // too.
    while (walk != nullptr && m_chain[walk->height] != walk) {
        m_chain[walk->height] = walk;
        walk = walk->pprev;
    }
}

const BlockIndex* Chain::FindFork(const BlockIndex* block) const
{
    if (block == nullptr) return nullptr;
    if (block->height > Height()) block = block->GetAncestor(Height());
    while (block != nullptr && !Contains(*block)) block = block->pprev;
    return block;
}

} // namespace flow
