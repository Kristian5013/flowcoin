// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Block index tests (node/blockstorage.h), after Bitcoin Core's
// blockmanager_tests: blocks added to the BlockManager's index, the index
// and the files written to the block index database and loaded back, what a
// load works out, and what it refuses.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/tempdir.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <dbwrapper.h>
#include <flatfile.h>
#include <kernel/chainparams.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <undo.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::node;
using namespace flow::test;

namespace {

using Path = std::filesystem::path;

/** A regtest block on parent at time, with a coinbase and extra copies of
 *  the transaction transaction_tests spells out, mined. */
Block MakeBlock(const ChainParams& params, const BlockHeader& parent, uint64_t time, size_t extra = 0)
{
    Block block = CreateGenesisBlock(time, 0, parent.bits);
    block.header.prev_hash = parent.GetHash();
    for (size_t i = 0; i < extra; ++i) block.transactions.push_back(MakeTransactionRef(KnownTransaction()));
    block.header.merkle_root = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.header.GetHash(), block.header.bits, params.GetConsensus())) ++block.header.nonce;
    return block;
}

BlockUndo MakeUndo(uint8_t seed)
{
    BlockUndo undo;
    undo.txundo.emplace_back().prevouts.push_back(Coin{TxOut{seed * COIN, Program{0, Run(seed, 32)}}, seed, false});
    return undo;
}

/** Block indexes kept under their hashes, for records written past the
 *  BlockManager. */
class IndexMap
{
public:
    BlockIndex& Add(const BlockHeader& header, BlockIndex* parent, int height) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        auto [it, inserted] = m_blocks.try_emplace(header.GetHash(), header);
        it->second.phash_block = &it->first;
        it->second.pprev = parent;
        it->second.height = height;
        it->second.status = BLOCK_VALID_TREE;
        return it->second;
    }

private:
    std::map<uint256, BlockIndex> m_blocks;
};

/** Write blocks, and last as the last block file, into the block index
 *  database of the blocks directory dir, set up with its key first. */
void WriteIndex(const ChainParams& params, const std::string& dir, const std::vector<const BlockIndex*>& blocks,
                int last = 0)
{
    { BlockManager{params, {.blocks_dir = dir}}; }
    BlockTreeDB db{(Path{dir} / "index").string(), {}};
    db.WriteBatchSync({}, last, blocks);
}

/** Whether f throws E for the reason given. */
template <typename E, typename F>
bool FailsFor(F&& f, std::string_view reason)
{
    try {
        f();
    } catch (const E& e) {
        return std::string_view{e.what()}.find(reason) != std::string_view::npos;
    }
    return false;
}

/** Whether loading the index in dir throws E for the reason given. */
template <typename E>
bool LoadFailsFor(const ChainParams& params, const std::string& dir, std::string_view reason)
{
    return FailsFor<E>([&] NO_THREAD_SAFETY_ANALYSIS { BlockManager{params, {.blocks_dir = dir}}.LoadBlockIndexDB(); },
                       reason);
}

} // namespace

FLOW_TEST(blockindex, add_to_block_index)
{
    LOCK(cs_main);
    // A header goes under its parent, one higher, with the chain's work and
    // latest time so far, raised to BLOCK_VALID_TREE; the best header is
    // the one with the most work, the first of those with as much.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockindex_add"};
    BlockManager manager{*params, {.blocks_dir = dir.Path()}};
    const BlockHeader& genesis = params->GenesisBlock().header;
    const BlockHeader first = MakeBlock(*params, genesis, genesis.time + 600).header;
    const BlockHeader second = MakeBlock(*params, first, genesis.time + 300).header;
    const BlockHeader sibling = MakeBlock(*params, first, genesis.time + 900).header;
    FLOW_CHECK(manager.LookupBlockIndex(genesis.GetHash()) == nullptr);

    BlockIndex* best = nullptr;
    BlockIndex* root = manager.AddToBlockIndex(genesis, best);
    FLOW_CHECK(root != nullptr && best == root);
    FLOW_CHECK(root->GetBlockHash() == genesis.GetHash() && manager.LookupBlockIndex(genesis.GetHash()) == root);
    FLOW_CHECK(root->pprev == nullptr && root->height == 0 && root->status == BLOCK_VALID_TREE);
    FLOW_CHECK(root->chain_work == GetBlockProof(*root) && root->chain_work > arith_uint256{});
    FLOW_CHECK_EQUAL(root->time_max, genesis.time);
    FLOW_CHECK(Ser(root->GetBlockHeader()) == Ser(genesis));

    BlockIndex* one = manager.AddToBlockIndex(first, best);
    BlockIndex* two = manager.AddToBlockIndex(second, best);
    FLOW_CHECK(one->pprev == root && one->height == 1 && two->pprev == one && two->height == 2);
    FLOW_CHECK(two->pskip == root);
    FLOW_CHECK(two->chain_work == root->chain_work + GetBlockProof(*one) + GetBlockProof(*two));
    FLOW_CHECK_EQUAL(one->time_max, first.time);
    FLOW_CHECK_EQUAL(two->time_max, first.time);
    FLOW_CHECK(best == two && two->status == BLOCK_VALID_TREE);

    // As much work is not more.
    BlockIndex* other = manager.AddToBlockIndex(sibling, best);
    FLOW_CHECK(other->chain_work == two->chain_work && best == two);
    FLOW_CHECK_EQUAL(other->time_max, sibling.time);

    // A block already there comes back as it is.
    two->status |= BLOCK_FAILED_VALID;
    BlockIndex* none = nullptr;
    FLOW_CHECK(manager.AddToBlockIndex(second, none) == two && none == nullptr);
    FLOW_CHECK_EQUAL(two->status, uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
    FLOW_CHECK_EQUAL(manager.GetAllBlockIndices().size(), size_t{4});

    // Only the genesis block goes without its parent.
    const BlockHeader orphan = MakeBlock(*params, MakeBlock(*params, sibling, genesis.time).header, 1).header;
    FLOW_CHECK_THROWS(manager.AddToBlockIndex(orphan, best), std::logic_error);
    BlockHeader root2 = genesis;
    ++root2.time;
    FLOW_CHECK_THROWS(manager.AddToBlockIndex(root2, best), std::logic_error);
    FLOW_CHECK_EQUAL(manager.GetAllBlockIndices().size(), size_t{4});
}

FLOW_TEST(blockindex, write_and_load)
{
    LOCK(cs_main);
    // Headers, then their blocks and undo data, written with two writes of
    // the index, come back with everything a load works out, and the files
    // go on where they stopped.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockindex_load"};
    const Block& genesis = params->GenesisBlock();
    const Block first = MakeBlock(*params, genesis.header, genesis.header.time + 600, 1);
    const Block second = MakeBlock(*params, first.header, genesis.header.time + 300, 2);
    // Earlier than both before it: its latest time is the first block's.
    const Block third = MakeBlock(*params, second.header, genesis.header.time + 200);
    const std::vector<const Block*> blocks{&genesis, &first, &second};
    const std::vector<BlockHeader> headers{genesis.header, first.header, second.header, third.header};
    const BlockUndo undo1 = MakeUndo(1), undo2 = MakeUndo(2);

    // Copies of the blocks as written, without the pointers into the index.
    std::vector<BlockIndex> expected;
    BlockFileInfo expected_info;
    {
        BlockManager manager{*params, {.blocks_dir = dir.Path()}};
        manager.LoadBlockIndexDB();
        FLOW_CHECK(manager.GetAllBlockIndices().empty() && manager.MaxBlockfileNum() == -1);
        BlockIndex* best = nullptr;
        std::vector<BlockIndex*> indexes;
        for (const Block* block : blocks) indexes.push_back(manager.AddToBlockIndex(block->header, best));
        BlockIndex* header_only = manager.AddToBlockIndex(third.header, best);
        manager.WriteBlockIndexDB();
        for (size_t height = 0; height < blocks.size(); ++height) {
            const FlatFilePos pos = manager.WriteBlock(*blocks[height], static_cast<int>(height));
            BlockIndex& index = *indexes[height];
            index.tx_count = static_cast<uint32_t>(blocks[height]->transactions.size());
            index.file = pos.file;
            index.data_pos = pos.pos;
            index.status |= BLOCK_HAVE_DATA;
            index.RaiseValidity(BLOCK_VALID_TRANSACTIONS);
            manager.SetDirty(index);
        }
        // The undo data marks its blocks and file for the next write itself.
        manager.WriteBlockIndexDB();
        FLOW_CHECK_THROWS(manager.WriteBlockUndo(undo1, *indexes[0]), std::logic_error);
        FLOW_CHECK_THROWS(manager.WriteBlockUndo(undo1, *header_only), std::logic_error);
        manager.WriteBlockUndo(undo1, *indexes[1]);
        manager.WriteBlockUndo(undo2, *indexes[2]);
        const uint32_t undo_size = manager.GetBlockFileInfo(0)->undo_size;
        manager.WriteBlockUndo(undo1, *indexes[2]);
        FLOW_CHECK_EQUAL(manager.GetBlockFileInfo(0)->undo_size, undo_size);
        FLOW_CHECK(manager.ReadBlockUndo(*indexes[2]) == undo2);
        manager.WriteBlockIndexDB();
        indexes.push_back(header_only);
        for (const BlockIndex* index : indexes) {
            BlockIndex& copy = expected.emplace_back(*index);
            copy.pprev = copy.pskip = nullptr;
            copy.phash_block = nullptr;
        }
        expected_info = *manager.GetBlockFileInfo(0);
    }

    BlockManager loaded{*params, {.blocks_dir = dir.Path()}};
    loaded.LoadBlockIndexDB();
    FLOW_CHECK_EQUAL(loaded.GetAllBlockIndices().size(), expected.size());
    const uint64_t chain_tx_counts[] = {1, 3, 6, 0};
    // Skip pointers lead to heights 0, 0 and 1 from heights 1 to 3.
    const BlockIndex* const skips[] = {nullptr, loaded.LookupBlockIndex(headers[0].GetHash()),
                                       loaded.LookupBlockIndex(headers[0].GetHash()),
                                       loaded.LookupBlockIndex(headers[1].GetHash())};
    for (size_t i = 0; i < expected.size(); ++i) {
        const BlockIndex& want = expected[i];
        const BlockIndex* got = loaded.LookupBlockIndex(headers[i].GetHash());
        FLOW_CHECK(got != nullptr);
        if (got == nullptr) continue;
        FLOW_CHECK(got->pprev == (i == 0 ? nullptr : loaded.LookupBlockIndex(headers[i - 1].GetHash())));
        FLOW_CHECK(got->pskip == skips[i]);
        FLOW_CHECK_EQUAL(got->height, want.height);
        FLOW_CHECK_EQUAL(got->status, want.status);
        FLOW_CHECK_EQUAL(got->file, want.file);
        FLOW_CHECK_EQUAL(got->data_pos, want.data_pos);
        FLOW_CHECK_EQUAL(got->undo_pos, want.undo_pos);
        FLOW_CHECK_EQUAL(got->tx_count, want.tx_count);
        FLOW_CHECK(got->chain_work == want.chain_work);
        FLOW_CHECK_EQUAL(got->time_max, want.time_max);
        FLOW_CHECK_EQUAL(got->chain_tx_count, chain_tx_counts[i]);
        FLOW_CHECK(Ser(got->GetBlockHeader()) == Ser(headers[i]));
        if (i < blocks.size()) FLOW_CHECK(Ser(loaded.ReadBlock(*got)) == Ser(*blocks[i]));
    }
    FLOW_CHECK(loaded.BlocksUnlinked().empty());
    const BlockIndex& root = *loaded.LookupBlockIndex(headers[0].GetHash());
    FLOW_CHECK(loaded.ReadBlockUndo(*loaded.LookupBlockIndex(headers[1].GetHash())) == undo1);
    FLOW_CHECK(loaded.ReadBlockUndo(*loaded.LookupBlockIndex(headers[2].GetHash())) == undo2);
    FLOW_CHECK(FailsFor<BlockFileError>([&] { loaded.ReadBlockUndo(root); }, "has no undo data"));
    const BlockIndex& header_only = *loaded.LookupBlockIndex(headers[3].GetHash());
    FLOW_CHECK(FailsFor<BlockFileError>([&] { loaded.ReadBlockUndo(header_only); }, "has no undo data"));
    // A block read for an index is the index's block.
    BlockIndex misplaced = *loaded.LookupBlockIndex(headers[1].GetHash());
    misplaced.data_pos = root.data_pos;
    FLOW_CHECK(FailsFor<BlockFileError>([&] { loaded.ReadBlock(misplaced); }, "not the one expected"));
    FLOW_CHECK(loaded.MaxBlockfileNum() == 0 && *loaded.GetBlockFileInfo(0) == expected_info);
    FLOW_CHECK_THROWS(loaded.LoadBlockIndexDB(), std::logic_error);
    const FlatFilePos next = loaded.WriteBlock(third, 3);
    FLOW_CHECK(next == FlatFilePos(0, expected_info.size + STORAGE_HEADER_BYTES));
}

FLOW_TEST(blockindex, empty_index)
{
    LOCK(cs_main);
    // Written before the first block, the index holds file 0, empty, as
    // Bitcoin Core's does, and a load finds it so.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockindex_empty"};
    {
        BlockManager manager{*params, {.blocks_dir = dir.Path()}};
        manager.LoadBlockIndexDB();
        manager.WriteBlockIndexDB();
    }
    BlockManager loaded{*params, {.blocks_dir = dir.Path()}};
    loaded.LoadBlockIndexDB();
    FLOW_CHECK(loaded.GetAllBlockIndices().empty());
    FLOW_CHECK(loaded.MaxBlockfileNum() == 0 && *loaded.GetBlockFileInfo(0) == BlockFileInfo{});
    FLOW_CHECK(loaded.WriteBlock(params->GenesisBlock(), 0) == FlatFilePos(0, STORAGE_HEADER_BYTES));

    // A load comes before any block is added or written.
    const TempDir written_dir{"blockindex_written"};
    BlockManager written{*params, {.blocks_dir = written_dir.Path()}};
    written.WriteBlock(params->GenesisBlock(), 0);
    FLOW_CHECK_THROWS(written.LoadBlockIndexDB(), std::logic_error);
    const TempDir added_dir{"blockindex_added"};
    BlockManager added{*params, {.blocks_dir = added_dir.Path()}};
    BlockIndex* best = nullptr;
    added.AddToBlockIndex(params->GenesisBlock().header, best);
    FLOW_CHECK_THROWS(added.LoadBlockIndexDB(), std::logic_error);
}

FLOW_TEST(blockindex, files_after_load)
{
    LOCK(cs_main);
    // With two blocks to a file, three blocks fill file 0 and start file 1;
    // after a load, the next block goes to file 1, after the first, and
    // what each file holds comes back.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockindex_files"};
    const Block& genesis = params->GenesisBlock();
    std::vector<Block> blocks{genesis};
    for (int i = 1; i < 4; ++i) blocks.push_back(MakeBlock(*params, blocks.back().header, genesis.header.time + i));
    const uint32_t record = static_cast<uint32_t>(Ser(genesis).size()) + STORAGE_HEADER_BYTES;
    const BlockManager::Options options{.blocks_dir = dir.Path(), .max_blockfile_size = 2 * record + 1};
    std::vector<BlockFileInfo> infos;
    {
        BlockManager manager{*params, options};
        manager.LoadBlockIndexDB();
        for (int height = 0; height < 3; ++height) manager.WriteBlock(blocks[static_cast<size_t>(height)], height);
        FLOW_CHECK_EQUAL(manager.MaxBlockfileNum(), 1);
        manager.WriteBlockIndexDB();
        for (int file = 0; file <= 1; ++file) infos.push_back(*manager.GetBlockFileInfo(file));
    }
    BlockManager loaded{*params, options};
    loaded.LoadBlockIndexDB();
    FLOW_CHECK_EQUAL(loaded.MaxBlockfileNum(), 1);
    FLOW_CHECK(*loaded.GetBlockFileInfo(0) == infos[0] && *loaded.GetBlockFileInfo(1) == infos[1]);
    FLOW_CHECK(infos[0].blocks == 2 && infos[1].blocks == 1);
    FLOW_CHECK(loaded.WriteBlock(blocks[3], 3) == FlatFilePos(1, record + STORAGE_HEADER_BYTES));
}

FLOW_TEST(blockindex, block_hasher)
{
    // The last eight bytes, which proof of work leaves random, little-endian.
    FLOW_CHECK_EQUAL(BlockHasher{}(HashFrom(0)), size_t{0x1f1e1d1c1b1a1918});
    FLOW_CHECK_EQUAL(BlockHasher{}(HashFrom(0x40)), size_t{0x5f5e5d5c5b5a5958});
}

FLOW_TEST(blockindex, counts_and_failures)
{
    LOCK(cs_main);
    // The chain's transactions are counted up to a block only through
    // ancestors with theirs counted; a block with its own counted under one
    // without waits under its parent. A failed block's descendants are
    // marked failed, and the mark is written with the next write.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockindex_counts"};
    const BlockHeader& genesis = params->GenesisBlock().header;
    std::vector<BlockHeader> headers{genesis};
    for (int i = 1; i < 7; ++i) headers.push_back(MakeBlock(*params, headers.back(), genesis.time + 600 * i).header);
    const uint32_t tx_counts[] = {1, 0, 5, 2, 4, 0, 0};
    {
        BlockManager manager{*params, {.blocks_dir = dir.Path()}};
        manager.LoadBlockIndexDB();
        BlockIndex* best = nullptr;
        for (size_t i = 0; i < headers.size(); ++i) {
            BlockIndex* index = manager.AddToBlockIndex(headers[i], best);
            index->tx_count = tx_counts[i];
        }
        manager.LookupBlockIndex(headers[3].GetHash())->status |= BLOCK_FAILED_VALID;
        manager.LookupBlockIndex(headers[6].GetHash())->status |= BLOCK_FAILED_VALID;
        manager.WriteBlockIndexDB();
    }
    auto status_of = [&](BlockManager& manager, size_t height) NO_THREAD_SAFETY_ANALYSIS {
        return manager.LookupBlockIndex(headers[height].GetHash())->status;
    };
    {
        BlockManager loaded{*params, {.blocks_dir = dir.Path()}};
        loaded.LoadBlockIndexDB();
        BlockIndex* one = loaded.LookupBlockIndex(headers[1].GetHash());
        BlockIndex* two = loaded.LookupBlockIndex(headers[2].GetHash());
        BlockIndex* three = loaded.LookupBlockIndex(headers[3].GetHash());
        BlockIndex* four = loaded.LookupBlockIndex(headers[4].GetHash());
        FLOW_CHECK_EQUAL(loaded.LookupBlockIndex(headers[0].GetHash())->chain_tx_count, 1u);
        FLOW_CHECK(one->chain_tx_count == 0 && two->chain_tx_count == 0 && three->chain_tx_count == 0 &&
                   four->chain_tx_count == 0);
        const std::multimap<BlockIndex*, BlockIndex*> unlinked{{one, two}, {two, three}, {three, four}};
        FLOW_CHECK(loaded.BlocksUnlinked() == unlinked);
        FLOW_CHECK_EQUAL(status_of(loaded, 2), uint32_t{BLOCK_VALID_TREE});
        FLOW_CHECK_EQUAL(status_of(loaded, 3), uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
        FLOW_CHECK_EQUAL(status_of(loaded, 4), uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
        FLOW_CHECK_EQUAL(status_of(loaded, 5), uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
        FLOW_CHECK_EQUAL(status_of(loaded, 6), uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
        loaded.WriteBlockIndexDB();
    }
    // The mark came from the database: the failed block is cleared there,
    // which a load would not do.
    IndexMap records;
    BlockIndex* parent = nullptr;
    std::vector<const BlockIndex*> written;
    for (size_t i = 0; i < headers.size(); ++i) {
        BlockIndex& index = records.Add(headers[i], parent, static_cast<int>(i));
        parent = &index;
        if (i == 3) written.push_back(&index);
    }
    {
        BlockTreeDB db{(Path{dir.Path()} / "index").string(), {}};
        db.WriteBatchSync({}, 0, written);
    }
    BlockManager reloaded{*params, {.blocks_dir = dir.Path()}};
    reloaded.LoadBlockIndexDB();
    FLOW_CHECK_EQUAL(status_of(reloaded, 3), uint32_t{BLOCK_VALID_TREE});
    FLOW_CHECK_EQUAL(status_of(reloaded, 4), uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
}

FLOW_TEST(blockindex, failed_child_replaced)
{
    LOCK(cs_main);
    // BLOCK_FAILED_CHILD, which Bitcoin Core no longer sets, loads as
    // BLOCK_FAILED_VALID, as in Core, with the block's descendants failed
    // too, and the record is written back so.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockindex_failed_child"};
    const BlockHeader& genesis = params->GenesisBlock().header;
    std::vector<BlockHeader> headers{genesis};
    for (int i = 1; i < 4; ++i) headers.push_back(MakeBlock(*params, headers.back(), genesis.time + 600 * i).header);
    IndexMap records;
    BlockIndex* parent = nullptr;
    std::vector<const BlockIndex*> written;
    for (size_t i = 0; i < headers.size(); ++i) {
        BlockIndex& index = records.Add(headers[i], parent, static_cast<int>(i));
        if (i == 2) index.status |= BLOCK_FAILED_CHILD;
        written.push_back(&index);
        parent = &index;
    }
    WriteIndex(*params, dir.Path(), written);
    {
        BlockManager manager{*params, {.blocks_dir = dir.Path()}};
        manager.LoadBlockIndexDB();
        auto status_of = [&](size_t height) NO_THREAD_SAFETY_ANALYSIS {
            return manager.LookupBlockIndex(headers[height].GetHash())->status;
        };
        FLOW_CHECK_EQUAL(status_of(1), uint32_t{BLOCK_VALID_TREE});
        FLOW_CHECK_EQUAL(status_of(2), uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
        FLOW_CHECK_EQUAL(status_of(3), uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
        manager.WriteBlockIndexDB();
    }
    std::map<uint256, BlockIndex> read;
    BlockTreeDB db{(Path{dir.Path()} / "index").string(), {}};
    db.LoadBlockIndexGuts(params->GetConsensus(), [&](const uint256& hash) -> BlockIndex* {
        if (hash.IsNull()) return nullptr;
        auto [it, inserted] = read.try_emplace(hash);
        if (inserted) it->second.phash_block = &it->first;
        return &it->second;
    });
    FLOW_CHECK_EQUAL(read.at(headers[1].GetHash()).status, uint32_t{BLOCK_VALID_TREE});
    FLOW_CHECK_EQUAL(read.at(headers[2].GetHash()).status, uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
    FLOW_CHECK_EQUAL(read.at(headers[3].GetHash()).status, uint32_t{BLOCK_VALID_TREE | BLOCK_FAILED_VALID});
}

FLOW_TEST(blockindex, load_failures)
{
    LOCK(cs_main);
    // A load refuses a block whose parent has no record, a block without a
    // parent that is not this chain's genesis block, a height that does not
    // follow the parent's, a block in a file past the last, and a block file
    // that holds blocks and is missing.
    const auto params = ChainParams::RegTest();
    const Block& genesis_block = params->GenesisBlock();
    const BlockHeader& genesis = genesis_block.header;
    const BlockHeader first = MakeBlock(*params, genesis, genesis.time + 600).header;
    const BlockHeader second = MakeBlock(*params, first, genesis.time + 1200).header;
    BlockHeader other_root = genesis;
    ++other_root.time;
    while (!CheckProofOfWork(other_root.GetHash(), other_root.bits, params->GetConsensus())) ++other_root.nonce;

    IndexMap records;
    BlockIndex& root = records.Add(genesis, nullptr, 0);
    BlockIndex& one = records.Add(first, &root, 1);
    BlockIndex& two = records.Add(second, &one, 2);
    BlockIndex& stranger = records.Add(other_root, nullptr, 0);

    // The written chain loads.
    {
        const TempDir dir{"blockindex_fails"};
        WriteIndex(*params, dir.Path(), {&root, &one, &two});
        BlockManager manager{*params, {.blocks_dir = dir.Path()}};
        manager.LoadBlockIndexDB();
        FLOW_CHECK_EQUAL(manager.GetAllBlockIndices().size(), size_t{3});
    }
    {
        const TempDir dir{"blockindex_fails"};
        WriteIndex(*params, dir.Path(), {&root, &two});
        const std::string reason = "the block " + first.GetHash().ToHex() + " has no record";
        FLOW_CHECK(LoadFailsFor<DBError>(*params, dir.Path(), reason));
    }
    {
        const TempDir dir{"blockindex_fails"};
        WriteIndex(*params, dir.Path(), {&one});
        const std::string reason = "the block " + genesis.GetHash().ToHex() + " has no record";
        FLOW_CHECK(LoadFailsFor<DBError>(*params, dir.Path(), reason));
    }
    {
        const TempDir dir{"blockindex_fails"};
        WriteIndex(*params, dir.Path(), {&root, &stranger});
        FLOW_CHECK(LoadFailsFor<DBError>(*params, dir.Path(), "is not this chain's genesis block"));
    }
    {
        const TempDir dir{"blockindex_fails"};
        BlockIndex high = one;
        high.height = 2;
        WriteIndex(*params, dir.Path(), {&root, &high, &two});
        FLOW_CHECK(LoadFailsFor<DBError>(*params, dir.Path(), "not at the height after its parent's"));
        high.height = 0;
        WriteIndex(*params, dir.Path(), {&root, &high});
        FLOW_CHECK(LoadFailsFor<DBError>(*params, dir.Path(), "not at the height after its parent's"));
    }
    {
        // Block file 0 holds the genesis block; the index places it in file
        // 1 while the last is 0, then in file 0 with file 0 gone.
        const TempDir dir{"blockindex_fails"};
        FlatFilePos pos;
        {
            BlockManager manager{*params, {.blocks_dir = dir.Path()}};
            pos = manager.WriteBlock(genesis_block, 0);
        }
        BlockIndex stored = root;
        stored.status |= BLOCK_HAVE_DATA;
        stored.file = 1;
        stored.data_pos = pos.pos;
        WriteIndex(*params, dir.Path(), {&stored});
        FLOW_CHECK(LoadFailsFor<DBError>(*params, dir.Path(), "in a file past the last"));
        WriteIndex(*params, dir.Path(), {&stored}, 1);
        FLOW_CHECK(LoadFailsFor<BlockFileError>(*params, dir.Path(), "block file 1 holds blocks and is missing"));
        stored.file = 0;
        WriteIndex(*params, dir.Path(), {&stored}, 0);
        {
            BlockManager manager{*params, {.blocks_dir = dir.Path()}};
            manager.LoadBlockIndexDB();
            FLOW_CHECK(Ser(manager.ReadBlock(*manager.LookupBlockIndex(genesis.GetHash()))) == Ser(genesis_block));
        }
        std::filesystem::remove(Path{dir.Path()} / "blk00000.dat");
        FLOW_CHECK(LoadFailsFor<BlockFileError>(*params, dir.Path(), "block file 0 holds blocks and is missing"));
    }
}
