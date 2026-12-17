// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Block index tests (chain.h): the skip list, after Bitcoin Core's
// skiplist_tests.cpp, the last common ancestor of two blocks, a chain of
// blocks by height set to tips up and down it and across branches and trees,
// the median time past at its bounds, the work of a block, against values
// computed with Python's integers, the status and positions of a block, and
// its record in the block index database byte for byte.

#include <test/util/framework.h>
#include <test/util/chain.h>
#include <test/util/primitives.h>
#include <test/util/random.h>

#include <arith_uint256.h>
#include <chain.h>
#include <clientversion.h>
#include <flatfile.h>
#include <primitives/block.h>
#include <serialize.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <set>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

/** A chain of blocks with these times, at difficulty 1. */
IndexChain ChainWithTimes(const std::vector<uint64_t>& times)
{
    IndexChain chain;
    for (uint64_t time : times) chain.Append(time, 0x1d00ffff);
    return chain;
}

/** length blocks on fork, added to blocks, a deque so that adding a block
 *  moves none; the last of them. */
BlockIndex& Branch(std::deque<BlockIndex>& blocks, BlockIndex& fork, int length)
{
    BlockIndex* parent = &fork;
    for (int i = 0; i < length; ++i) {
        BlockIndex& block = blocks.emplace_back();
        block.pprev = parent;
        block.height = parent->height + 1;
        block.BuildSkip();
        parent = &block;
    }
    return *parent;
}

/** The last common ancestor, found by stepping back a parent at a time. */
const BlockIndex* SlowLastCommonAncestor(const BlockIndex* a, const BlockIndex* b)
{
    std::set<const BlockIndex*> ancestors;
    for (; a != nullptr; a = a->pprev) ancestors.insert(a);
    for (; b != nullptr; b = b->pprev) {
        if (ancestors.contains(b)) return b;
    }
    return nullptr;
}

/** Whether chain holds tip and its ancestors, each at its height, and no
 *  other block. */
bool Holds(const Chain& chain, const BlockIndex& tip)
{
    if (chain.Tip() != &tip || chain.Height() != tip.height || chain.Genesis() != tip.GetAncestor(0)) return false;
    if (chain[tip.height + 1] != nullptr || chain[-1] != nullptr) return false;
    for (const BlockIndex* block = &tip; block != nullptr; block = block->pprev) {
        if (chain[block->height] != block || !chain.Contains(*block)) return false;
    }
    return true;
}

} // namespace

FLOW_TEST(chain, skip_list)
{
    constexpr int LENGTH{100'000};
    IndexChain chain;
    for (int i = 0; i < LENGTH; ++i) chain.Append(0, 0x1d00ffff);

    for (int i = 0; i < LENGTH; ++i) {
        const BlockIndex& block = chain[static_cast<size_t>(i)];
        if (i == 0) {
            FLOW_CHECK(block.pskip == nullptr);
        } else {
            // A skip pointer leads to an earlier block of the same chain.
            FLOW_CHECK(block.pskip != nullptr && block.pskip->height < i &&
                       block.pskip == &chain[static_cast<size_t>(block.pskip->height)]);
        }
    }

    TestRng rng{"chain skip list"};
    BlockIndex& tip = chain.Tip();
    for (int i = 0; i < 1000; ++i) {
        const int from = static_cast<int>(rng.Below(LENGTH - 1));
        const int to = static_cast<int>(rng.Below(static_cast<size_t>(from) + 1));
        FLOW_CHECK(tip.GetAncestor(from) == &chain[static_cast<size_t>(from)]);
        FLOW_CHECK(chain[static_cast<size_t>(from)].GetAncestor(to) == &chain[static_cast<size_t>(to)]);
        FLOW_CHECK(chain[static_cast<size_t>(from)].GetAncestor(0) == &chain[0]);
    }

    // Every ancestor of one block, and the heights it has none at.
    BlockIndex& block = chain[1234];
    for (int height = 0; height <= 1234; ++height) {
        FLOW_CHECK(block.GetAncestor(height) == &chain[static_cast<size_t>(height)]);
    }
    FLOW_CHECK(block.GetAncestor(1235) == nullptr);
    FLOW_CHECK(block.GetAncestor(-1) == nullptr);
    FLOW_CHECK(chain[0].GetAncestor(0) == &chain[0]);
    FLOW_CHECK(chain[0].GetAncestor(1) == nullptr);
}

FLOW_TEST(chain, skip_heights)
{
    // Bitcoin Core's skip pointers, which reach any of 2^18 ancestors in
    // at most 110 steps; any lower heights would give the same answers,
    // only more slowly. Computed with Python from Core's GetSkipHeight.
    IndexChain chain;
    for (int i = 0; i <= 100'000; ++i) chain.Append(0, 0x1d00ffff);
    const std::vector<int> first{0, 0, 1, 0, 1, 4, 1, 0, 1, 8, 1, 8, 1, 12, 9, 0,
                                 1, 16, 1, 16, 1, 20, 17, 16, 1, 24, 17, 24, 17, 28, 25, 0};
    for (size_t i = 0; i < first.size(); ++i) FLOW_CHECK_EQUAL(chain[i + 1].pskip->height, first[i]);
    FLOW_CHECK_EQUAL(chain[1000].pskip->height, 992);
    FLOW_CHECK_EQUAL(chain[1001].pskip->height, 961);
    FLOW_CHECK_EQUAL(chain[4095].pskip->height, 4089);
    FLOW_CHECK_EQUAL(chain[65537].pskip->height, 1);
    FLOW_CHECK_EQUAL(chain[99999].pskip->height, 99993);
}

FLOW_TEST(chain, ancestor_without_skip_pointers)
{
    // GetAncestor falls back to the parents where no skip pointer is set.
    IndexChain chain;
    for (int i = 0; i < 100; ++i) chain.Append(0, 0x1d00ffff);
    for (size_t i = 0; i < chain.size(); ++i) chain[i].pskip = nullptr;
    for (int height = 0; height < 100; ++height) {
        FLOW_CHECK(chain.Tip().GetAncestor(height) == &chain[static_cast<size_t>(height)]);
    }
}

FLOW_TEST(chain, last_common_ancestor)
{
    // Branches off a chain of 1,000 blocks: one at 400 to 450, one off it at
    // 420 to the same height, and one at 700 past the chain's tip, to 1,200.
    IndexChain chain;
    for (int i = 0; i < 1000; ++i) chain.Append(0, 0x1d00ffff);
    std::deque<BlockIndex> branches;
    BlockIndex& low = Branch(branches, chain[400], 50);
    BlockIndex& twig = Branch(branches, *low.GetAncestor(420), 30);
    BlockIndex& high = Branch(branches, chain[700], 500);
    FLOW_CHECK(twig.height == 450 && high.height == 1200);
    FLOW_CHECK(LastCommonAncestor(low, chain.Tip()) == &chain[400]);
    FLOW_CHECK(LastCommonAncestor(chain.Tip(), low) == &chain[400]);
    FLOW_CHECK(LastCommonAncestor(high, chain.Tip()) == &chain[700]);
    FLOW_CHECK(LastCommonAncestor(low, high) == &chain[400]);
    FLOW_CHECK(LastCommonAncestor(twig, low) == low.GetAncestor(420));
    FLOW_CHECK(LastCommonAncestor(twig, high) == &chain[400]);
    FLOW_CHECK(LastCommonAncestor(chain[401], *low.GetAncestor(401)) == &chain[400]);
    // A block is the last common ancestor of itself and of its descendants.
    FLOW_CHECK(LastCommonAncestor(chain[300], chain.Tip()) == &chain[300]);
    FLOW_CHECK(LastCommonAncestor(chain.Tip(), chain[300]) == &chain[300]);
    FLOW_CHECK(LastCommonAncestor(high, chain[700]) == &chain[700]);
    FLOW_CHECK(LastCommonAncestor(chain[500], chain[500]) == &chain[500]);
    FLOW_CHECK(LastCommonAncestor(chain[0], high) == &chain[0]);

    // Blocks of two trees have none, whatever their heights.
    IndexChain other;
    for (int i = 0; i < 10; ++i) other.Append(0, 0x1d00ffff);
    FLOW_CHECK(LastCommonAncestor(other[0], chain[0]) == nullptr);
    FLOW_CHECK(LastCommonAncestor(other.Tip(), chain[5]) == nullptr);
    FLOW_CHECK(LastCommonAncestor(chain.Tip(), other[3]) == nullptr);

    // Pairs at random, against stepping back a parent at a time.
    std::vector<const BlockIndex*> blocks;
    for (size_t i = 0; i < chain.size(); ++i) blocks.push_back(&chain[i]);
    for (const BlockIndex& block : branches) blocks.push_back(&block);
    for (size_t i = 0; i < other.size(); ++i) blocks.push_back(&other[i]);
    TestRng rng{"chain last common ancestor"};
    for (int i = 0; i < 1000; ++i) {
        const BlockIndex* a = blocks[rng.Below(blocks.size())];
        const BlockIndex* b = blocks[rng.Below(blocks.size())];
        FLOW_CHECK(LastCommonAncestor(*a, *b) == SlowLastCommonAncestor(a, b));
    }
}

FLOW_TEST(chain, chain_by_height)
{
    // The chain of 1,000 blocks with branches off it at 400, to 450, and at
    // 700, to 1,200, and another tree of 10 blocks.
    IndexChain blocks;
    for (int i = 0; i < 1000; ++i) blocks.Append(0, 0x1d00ffff);
    std::deque<BlockIndex> branches;
    BlockIndex& low = Branch(branches, blocks[400], 50);
    BlockIndex& high = Branch(branches, blocks[700], 500);
    IndexChain other;
    for (int i = 0; i < 10; ++i) other.Append(0, 0x1d00ffff);

    Chain chain;
    FLOW_CHECK(chain.Genesis() == nullptr && chain.Tip() == nullptr && chain.Height() == -1);
    FLOW_CHECK(chain[0] == nullptr && chain[-1] == nullptr);
    FLOW_CHECK(!chain.Contains(blocks[0]) && chain.Next(blocks[0]) == nullptr);
    FLOW_CHECK(chain.FindFork(&blocks[0]) == nullptr && chain.FindFork(nullptr) == nullptr);

    chain.SetTip(blocks[0]);
    FLOW_CHECK(Holds(chain, blocks[0]));
    FLOW_CHECK(chain.Next(blocks[0]) == nullptr);

    chain.SetTip(blocks.Tip());
    FLOW_CHECK(Holds(chain, blocks.Tip()));
    bool next_ok = true;
    for (size_t i = 0; i + 1 < blocks.size(); ++i) next_ok = next_ok && chain.Next(blocks[i]) == &blocks[i + 1];
    FLOW_CHECK(next_ok && chain.Next(blocks.Tip()) == nullptr);
    FLOW_CHECK(!chain.Contains(low) && chain.Next(low) == nullptr);
    FLOW_CHECK(chain.Contains(*low.GetAncestor(400)) && !chain.Contains(*low.GetAncestor(401)));
    // A block of the chain forks at itself; a branch where it leaves the
    // chain, whether it ends below the tip or past it.
    FLOW_CHECK(chain.FindFork(&blocks[300]) == &blocks[300]);
    FLOW_CHECK(chain.FindFork(&low) == &blocks[400]);
    FLOW_CHECK(chain.FindFork(&high) == &blocks[700]);
    FLOW_CHECK(chain.FindFork(&other.Tip()) == nullptr && chain.FindFork(nullptr) == nullptr);

    // Onto the branch past the tip, as a reorganization does.
    chain.SetTip(high);
    FLOW_CHECK(Holds(chain, high));
    FLOW_CHECK(!chain.Contains(blocks[701]) && !chain.Contains(blocks.Tip()));
    FLOW_CHECK(chain.Next(blocks[700]) == high.GetAncestor(701));
    FLOW_CHECK(chain.FindFork(&blocks.Tip()) == &blocks[700]);

    // Down: the blocks above go, and a block past the tip that descends from
    // it forks at the tip.
    chain.SetTip(blocks[300]);
    FLOW_CHECK(Holds(chain, blocks[300]));
    FLOW_CHECK(chain.Next(blocks[300]) == nullptr);
    FLOW_CHECK(chain.FindFork(&high) == &blocks[300] && chain.FindFork(&blocks[301]) == &blocks[300]);

    // Onto the other tree, whose blocks take every height, and back.
    chain.SetTip(other.Tip());
    FLOW_CHECK(Holds(chain, other.Tip()));
    FLOW_CHECK(!chain.Contains(blocks[0]) && chain.FindFork(&blocks[5]) == nullptr);
    chain.SetTip(blocks[5]);
    FLOW_CHECK(Holds(chain, blocks[5]));

    // Tips and blocks at random: a block forks at its last common ancestor
    // with the tip.
    std::vector<BlockIndex*> all;
    for (size_t i = 0; i < blocks.size(); ++i) all.push_back(&blocks[i]);
    for (BlockIndex& block : branches) all.push_back(&block);
    for (size_t i = 0; i < other.size(); ++i) all.push_back(&other[i]);
    TestRng rng{"chain by height"};
    for (int i = 0; i < 1000; ++i) {
        BlockIndex& tip = *all[rng.Below(all.size())];
        chain.SetTip(tip);
        FLOW_CHECK(Holds(chain, tip));
        const BlockIndex* block = all[rng.Below(all.size())];
        FLOW_CHECK(chain.FindFork(block) == SlowLastCommonAncestor(&tip, block));
    }
}

FLOW_TEST(chain, median_time_past)
{
    // One block: its own time. Two: the later one, the upper median.
    FLOW_CHECK_EQUAL(ChainWithTimes({500}).Tip().GetMedianTimePast(), 500u);
    FLOW_CHECK_EQUAL(ChainWithTimes({500, 400}).Tip().GetMedianTimePast(), 500u);
    FLOW_CHECK_EQUAL(ChainWithTimes({500, 400, 450}).Tip().GetMedianTimePast(), 450u);
    FLOW_CHECK_EQUAL(ChainWithTimes({10, 40, 30, 20}).Tip().GetMedianTimePast(), 30u);

    // Eleven blocks out of order: the sixth smallest time.
    const std::vector<uint64_t> eleven{90, 10, 100, 30, 60, 50, 110, 20, 80, 40, 70};
    FLOW_CHECK_EQUAL(ChainWithTimes(eleven).Tip().GetMedianTimePast(), 60u);

    // A twelfth block: the first one no longer counts. Medians of the last
    // 10 or of all 12 blocks would be 70 and 70, then 60 and 60.
    std::vector<uint64_t> twelve = eleven;
    twelve.push_back(1000);
    FLOW_CHECK_EQUAL(ChainWithTimes(twelve).Tip().GetMedianTimePast(), 60u);
    twelve.back() = 5;
    FLOW_CHECK_EQUAL(ChainWithTimes(twelve).Tip().GetMedianTimePast(), 50u);

    // Each block's own median covers its ancestors only.
    IndexChain chain = ChainWithTimes(eleven);
    FLOW_CHECK_EQUAL(chain[0].GetMedianTimePast(), 90u);
    FLOW_CHECK_EQUAL(chain[4].GetMedianTimePast(), 60u);

    // The full range of 64-bit times.
    FLOW_CHECK_EQUAL(ChainWithTimes({UINT64_MAX, 0, UINT64_MAX}).Tip().GetMedianTimePast(), UINT64_MAX);
}

FLOW_TEST(chain, block_proof)
{
    // 2^256 / (target + 1), rounded down, computed with Python's integers.
    BlockIndex block;
    block.bits = 0x1d00ffff;
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{0x1'0001'0001}); // Bitcoin's genesis block
    block.bits = 0x1c0fffff;
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{0x10'0001'0000});
    block.bits = 0x1b0404cb;
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{0x3fb3'ab76'4c00});
    block.bits = 0x207fffff; // regtest: every second hash
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{2});
    block.bits = 0x01010000; // the target 1, which 2 of the 2^256 hashes meet
    FLOW_CHECK(GetBlockProof(block) == arith_uint256{1} << 255);

    // Bits that encode no valid target are worth nothing, 0x21010001 too,
    // although 2^256 + 2^240 wraps around to the value 2^240.
    for (uint32_t bits :
         {0x00000000u, 0x01000000u, 0x01810000u, 0x04923456u, 0x21010000u, 0x21010001u, 0xff123456u}) {
        block.bits = bits;
        FLOW_CHECK(GetBlockProof(block) == arith_uint256{0});
    }
}

FLOW_TEST(chain, chain_work)
{
    // The work of a chain is the sum of its blocks' work, whatever the order.
    IndexChain chain;
    chain.Append(0, 0x1d00ffff);
    chain.Append(0, 0x1c0fffff);
    chain.Append(0, 0x207fffff);
    FLOW_CHECK(chain[0].chain_work == arith_uint256{0x1'0001'0001});
    FLOW_CHECK(chain[1].chain_work == arith_uint256{0x1'0001'0001 + 0x10'0001'0000});
    FLOW_CHECK(chain.Tip().chain_work == arith_uint256{0x1'0001'0001 + 0x10'0001'0000 + 2});

    // A target 0xffff00 / 0x0fffff times smaller, just under 16, is worth
    // more than 15 blocks at difficulty 1 and less than 16.
    const arith_uint256 harder = chain[1].chain_work - chain[0].chain_work;
    IndexChain longer;
    for (int i = 0; i < 15; ++i) longer.Append(0, 0x1d00ffff);
    FLOW_CHECK(longer.Tip().chain_work < harder);
    longer.Append(0, 0x1d00ffff);
    FLOW_CHECK(longer.Tip().chain_work > harder);
}

FLOW_TEST(chain, index_from_header)
{
    BlockHeader header;
    header.version = 7;
    header.prev_hash = uint256::FromHex(std::string(64, 'a')).value();
    header.merkle_root = uint256::FromHex(std::string(64, 'b')).value();
    header.time = 0x0102030405060708;
    header.bits = 0x1d00ffff;
    header.nonce = 0x1112131415161718;
    const BlockIndex index{header};
    FLOW_CHECK_EQUAL(index.version, 7u);
    FLOW_CHECK(index.merkle_root == header.merkle_root);
    FLOW_CHECK_EQUAL(index.time, header.time);
    FLOW_CHECK_EQUAL(index.bits, header.bits);
    FLOW_CHECK_EQUAL(index.nonce, header.nonce);
    FLOW_CHECK(index.pprev == nullptr && index.pskip == nullptr && index.height == 0);
}

FLOW_TEST(chain, block_status)
{
    // Validity only rises, keeps the other flags, and stops at a failure.
    BlockIndex block;
    FLOW_CHECK(!block.IsValid(BLOCK_VALID_TREE));
    FLOW_CHECK(block.RaiseValidity(BLOCK_VALID_TREE));
    FLOW_CHECK_EQUAL(block.status, uint32_t{BLOCK_VALID_TREE});
    FLOW_CHECK(!block.RaiseValidity(BLOCK_VALID_TREE));
    FLOW_CHECK(block.IsValid(BLOCK_VALID_TREE));
    FLOW_CHECK(!block.IsValid());
    block.status |= BLOCK_HAVE_DATA;
    FLOW_CHECK(block.RaiseValidity(BLOCK_VALID_SCRIPTS));
    FLOW_CHECK_EQUAL(block.status, uint32_t{BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA});
    FLOW_CHECK(!block.RaiseValidity(BLOCK_VALID_CHAIN));
    FLOW_CHECK_EQUAL(block.status, uint32_t{BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA});
    FLOW_CHECK(block.IsValid() && block.IsValid(BLOCK_VALID_CHAIN) && block.IsValid(BLOCK_VALID_SCRIPTS));
    for (const uint32_t failure : {uint32_t{BLOCK_FAILED_VALID}, uint32_t{BLOCK_FAILED_CHILD}}) {
        BlockIndex failed;
        failed.status = BLOCK_VALID_TREE | failure;
        FLOW_CHECK(!failed.IsValid(BLOCK_VALID_TREE));
        FLOW_CHECK(!failed.RaiseValidity(BLOCK_VALID_CHAIN));
        FLOW_CHECK_EQUAL(failed.status, uint32_t{BLOCK_VALID_TREE} | failure);
    }
}

FLOW_TEST(chain, block_positions)
{
    // A position is the file and the offset only while the flag says the
    // data is there.
    BlockIndex block;
    block.file = 3;
    block.data_pos = 1000;
    block.undo_pos = 8;
    FLOW_CHECK(block.GetBlockPos().IsNull() && block.GetUndoPos().IsNull());
    block.status = BLOCK_HAVE_DATA;
    FLOW_CHECK(block.GetBlockPos() == FlatFilePos(3, 1000));
    FLOW_CHECK(block.GetUndoPos().IsNull());
    block.status = BLOCK_HAVE_UNDO;
    FLOW_CHECK(block.GetBlockPos().IsNull());
    FLOW_CHECK(block.GetUndoPos() == FlatFilePos(3, 8));
}

FLOW_TEST(chain, disk_block_index)
{
    // The header's fields, from index_from_header, under a parent whose
    // hash is HashFrom(0x40).
    const uint256 parent_hash = HashFrom(0x40);
    BlockIndex parent;
    parent.phash_block = &parent_hash;
    BlockIndex block;
    block.pprev = &parent;
    block.height = 300;
    block.status = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO;
    block.file = 3;
    block.data_pos = 1000;
    block.undo_pos = 8;
    block.tx_count = 2;
    block.version = 7;
    block.merkle_root = HashFrom(0x60);
    block.time = 0x0102030405060708;
    block.bits = 0x1d00ffff;
    block.nonce = 0x1112131415161718;

    const BlockHeader header = block.GetBlockHeader();
    FLOW_CHECK(header.prev_hash == parent_hash && header.merkle_root == block.merkle_root);
    FLOW_CHECK(header.version == 7 && header.time == block.time && header.bits == block.bits &&
               header.nonce == block.nonce);
    FLOW_CHECK(parent.GetBlockHeader().prev_hash.IsNull());

    // The client's version, the height (300), the status (29), the count of
    // transactions, the file and both positions as Bitcoin Core's varints,
    // then the header, the parent by its hash.
    int version = CLIENT_VERSION;
    const Bytes header_bytes = Ser(header);
    const DiskBlockIndex disk{block};
    FLOW_CHECK(disk.hash_prev == parent_hash);
    FLOW_CHECK(DiskBlockIndex{parent}.hash_prev.IsNull());
    FLOW_CHECK(Ser(disk) == Concat({Ser(VARINT(version)), Hex("812c" "1d" "02" "03" "8668" "08"), header_bytes}));
    FLOW_CHECK(disk.ConstructBlockHash() == header.GetHash());

    // Without its data or undo data on disk, a block has no file and no
    // positions in its record; with one of them, the file and that one.
    BlockIndex bare = block;
    bare.status = BLOCK_VALID_TREE;
    FLOW_CHECK(Ser(DiskBlockIndex{bare}) == Concat({Ser(VARINT(version)), Hex("812c" "02" "02"), header_bytes}));
    bare.status = BLOCK_VALID_TREE | BLOCK_HAVE_DATA;
    FLOW_CHECK(Ser(DiskBlockIndex{bare}) ==
               Concat({Ser(VARINT(version)), Hex("812c" "0a" "02" "03" "8668"), header_bytes}));
    bare.status = BLOCK_VALID_TREE | BLOCK_HAVE_UNDO;
    bare.undo_pos = 70000;
    FLOW_CHECK(Ser(DiskBlockIndex{bare}) ==
               Concat({Ser(VARINT(version)), Hex("812c" "12" "02" "03" "83a170"), header_bytes}));

    // Read back, field by field, whatever version wrote it.
    const Bytes other_version = Concat({Hex("8eed3c" "812c" "1d" "02" "03" "8668" "08"), header_bytes});
    const auto read = Unser<DiskBlockIndex>(other_version);
    FLOW_CHECK_EQUAL(read.record_version, 259900);
    FLOW_CHECK_EQUAL(read.height, 300);
    FLOW_CHECK_EQUAL(read.status, block.status);
    FLOW_CHECK_EQUAL(read.tx_count, 2u);
    FLOW_CHECK_EQUAL(read.file, 3);
    FLOW_CHECK_EQUAL(read.data_pos, 1000u);
    FLOW_CHECK_EQUAL(read.undo_pos, 8u);
    FLOW_CHECK(read.version == 7 && read.merkle_root == block.merkle_root && read.time == block.time &&
               read.bits == block.bits && read.nonce == block.nonce);
    FLOW_CHECK(read.hash_prev == parent_hash);
    FLOW_CHECK(read.ConstructBlockHash() == header.GetHash());
}
