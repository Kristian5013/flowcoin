// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// A node's chainstate for the tests of validation: regtest blocks taken in
// as a peer's, in a data directory of the test's own, which the node can be
// stopped and started on again or crash on; the UTXO set that the chain's
// blocks make, to check the node's against; and block files damaged on disk.

#ifndef FLOWCOIN_TEST_UTIL_CHAINSTATE_H
#define FLOWCOIN_TEST_UTIL_CHAINSTATE_H

#include <test/util/framework.h>
#include <test/util/mining.h>
#include <test/util/primitives.h>
#include <test/util/tempdir.h>

#include <chain.h>
#include <coins.h>
#include <dbwrapper.h>
#include <kernel/caches.h>
#include <kernel/cs_main.h>
#include <node/blockstorage.h>
#include <node/chainstate.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <sync.h>
#include <txdb.h>
#include <uint256.h>
#include <validation.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <ios>
#include <map>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

namespace flow::test {

using Coins = std::map<OutPoint, Coin>;

/** The standard caches, with bytes of memory for the cache of the UTXO set. */
inline kernel::CacheSizes CoinsCache(size_t bytes)
{
    kernel::CacheSizes sizes{kernel::DEFAULT_KERNEL_CACHE};
    sizes.coins = bytes;
    return sizes;
}

/** The caches of a TestNode, and what its UTXO set's database is opened
 *  with. Outside the class, whose default argument it is. */
struct TestNodeOptions {
    kernel::CacheSizes cache_sizes{kernel::DEFAULT_KERNEL_CACHE};
    CoinsViewDB::Options coins_db{};
};

/** A node's chainstate on regtest blocks, in a data directory of its own,
 *  with every invariant of the block index checked after each change. */
class TestNode
{
public:
    using Options = TestNodeOptions;

    /** The node's first start, in a new data directory named name. */
    explicit TestNode(std::string_view name, Options options = {}) : m_dir{name}, m_options{std::move(options)}
    {
        Start();
    }

    /** What the node starts with from its next start on. */
    void SetOptions(Options options) { m_options = std::move(options); }
    /** What the chainstate is loaded and checked with: as a Bitcoin Core
     *  node told neither -checkblocks nor -checklevel checks it, the last 6
     *  blocks at level 3, as far as the cache of the UTXO set has room. */
    node::ChainstateLoadOptions LoadOptions() const
    {
        return {.coins_db = m_options.coins_db, .require_full_verification = false};
    }

    /** Load the chainstate the data directory holds, as a node does when it
     *  starts (node::LoadChainstate), without checking it or moving the tip. */
    void Load()
    {
        const kernel::CacheSizes& caches = m_options.cache_sizes;
        m_chainman = std::make_unique<ChainstateManager>(
            ChainstateManager::Options{.chainparams = RegTest(), .datadir = DataDir(), .check_block_index = true},
            node::BlockManager::Options{.blocks_dir = BlocksDir(),
                                        .block_tree_db = DBWrapper::Options::ForCache(caches.block_tree_db)});
        node::LoadChainstate(*m_chainman, caches, LoadOptions());
    }
    /** Load the chainstate, check its last blocks (VerifyLoadedChainstate),
     *  which must pass, and move the tip to the best candidate, as a node
     *  starts. */
    void Start()
    {
        Load();
        const auto [status, error] = node::VerifyLoadedChainstate(*m_chainman, LoadOptions());
        FLOW_CHECK(status == node::ChainstateLoadStatus::SUCCESS && error.empty());
        Active().ActivateBestChain();
    }
    /** Write the chainstate to disk and close it, as a node stops. */
    void Stop()
    {
        Active().ForceFlushStateToDisk();
        m_chainman.reset();
    }
    /** Close the chainstate as it is, unwritten, as a crash leaves it. */
    void Crash() { m_chainman.reset(); }
    void Restart()
    {
        Stop();
        Start();
    }

    ChainstateManager& Chainman() { return *m_chainman; }
    Chainstate& Active() { return m_chainman->ActiveChainstate(); }
    node::BlockManager& Blockman() { return m_chainman->GetBlockManager(); }
    std::filesystem::path DataDir() const { return m_dir.Path(); }
    std::filesystem::path BlocksDir() const { return DataDir() / "blocks"; }

    /** Take block in, asked for, as a block that a peer sent. */
    bool Process(const Block& block, bool* new_block = nullptr)
    {
        return m_chainman->ProcessNewBlock(std::make_shared<const Block>(block), /*force_processing=*/true,
                                           /*min_pow_checked=*/true, new_block);
    }

    /** Take every block in, each of which must be taken. */
    void ProcessAll(const std::vector<Block>& blocks)
    {
        for (const Block& block : blocks) FLOW_CHECK(Process(block));
    }

    /** The index of block; null if there is none. */
    BlockIndex* Index(const Block& block)
    {
        LOCK(cs_main);
        return Blockman().LookupBlockIndex(block.header.GetHash());
    }

    const BlockIndex* Tip()
    {
        LOCK(cs_main);
        return m_chainman->ActiveTip();
    }

    bool IsTip(const Block& block) { return Tip() == Index(block); }

    /** The block the UTXO set's database stands at, null for none. */
    uint256 DatabaseBlock()
    {
        LOCK(cs_main);
        return Active().CoinsDB().GetBestBlock();
    }

    /** The UTXO set, written to its database with the rest of the
     *  chainstate, the cache kept (ForceFlushStateToDisk), and read back. */
    Coins UtxoSet()
    {
        Active().ForceFlushStateToDisk(/*wipe_cache=*/false);
        LOCK(cs_main);
        Coins coins;
        for (CoinsViewDBCursor cursor = Active().CoinsDB().Cursor(); cursor.Valid(); cursor.Next()) {
            coins.emplace(cursor.Key(), cursor.Value());
        }
        return coins;
    }

    /** The UTXO set that the chain's blocks make, applied one after another
     *  to an empty one, without the genesis block's coinbase, which is never
     *  spent. */
    Coins Expected()
    {
        LOCK(cs_main);
        Coins coins;
        const Chain& chain = m_chainman->ActiveChain();
        for (int height = 1; height <= chain.Height(); ++height) {
            for (const TransactionRef& tx : Blockman().ReadBlock(*chain[height]).transactions) {
                if (!tx->IsCoinbase()) {
                    for (const TxIn& input : tx->inputs) FLOW_CHECK(coins.erase(input.prevout) == 1);
                }
                for (size_t i = 0; i < tx->outputs.size(); ++i) {
                    coins.emplace(OutPoint{tx->GetTxid(), static_cast<uint32_t>(i)},
                                  Coin{tx->outputs[i], static_cast<uint32_t>(height), tx->IsCoinbase()});
                }
            }
        }
        return coins;
    }

    /** Whether the UTXO set stands at the tip and is the one its chain's
     *  blocks make. */
    bool UtxoSetIsTheChains()
    {
        const Coins coins = UtxoSet();
        LOCK(cs_main);
        return Active().CoinsTip().GetBestBlock() == m_chainman->ActiveTip()->GetBlockHash() && coins == Expected();
    }

private:
    TempDir m_dir;
    Options m_options;
    std::unique_ptr<ChainstateManager> m_chainman;
};

inline bool Failed(const BlockIndex* index) NO_THREAD_SAFETY_ANALYSIS
{
    return (index->status & BLOCK_FAILED_VALID) != 0;
}

inline uint32_t Level(const BlockIndex* index) NO_THREAD_SAFETY_ANALYSIS { return index->status & BLOCK_VALID_MASK; }

inline bool HasUndo(const BlockIndex* index) NO_THREAD_SAFETY_ANALYSIS
{
    return (index->status & BLOCK_HAVE_UNDO) != 0;
}

inline OutPoint CoinbaseOutput(const Block& block) { return OutPoint{block.transactions[0]->GetTxid(), 0}; }

inline OutPoint FirstOutput(const TransactionRef& tx) { return OutPoint{tx->GetTxid(), 0}; }

/** Flip the lowest bit of the byte at offset in the file at path, as damage
 *  on disk would; under the mask of a block or undo file, the same bit of
 *  the data flips. A second call puts the bit back. */
inline void FlipBit(const std::filesystem::path& path, std::streamoff offset)
{
    std::fstream file{path, std::ios::in | std::ios::out | std::ios::binary};
    file.seekg(offset);
    const int byte = file.get();
    file.seekp(offset);
    file.put(static_cast<char>(byte ^ 1));
    FLOW_CHECK(file.good());
}

/** The block file, and the undo file, that hold block's data. */
inline std::filesystem::path BlockFile(TestNode& node, const Block& block) NO_THREAD_SAFETY_ANALYSIS
{
    return node.BlocksDir() / std::format("blk{:05}.dat", node.Index(block)->file);
}
inline std::filesystem::path UndoFile(TestNode& node, const Block& block) NO_THREAD_SAFETY_ANALYSIS
{
    return node.BlocksDir() / std::format("rev{:05}.dat", node.Index(block)->file);
}

/** Flip a bit of block's coinbase program, which is Run(tag, 32), in its
 *  block file, its header left whole. A second call puts the bit back. */
inline void DamageOnDisk(TestNode& node, const Block& block, uint8_t tag) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<uint8_t> bytes;
    VectorWriter{bytes} << block;
    const Bytes program = Run(tag, 32);
    const auto at = std::ranges::search(bytes, program).begin();
    FLOW_CHECK(at != bytes.end());
    FlipBit(BlockFile(node, block), static_cast<std::streamoff>(node.Index(block)->data_pos) + (at - bytes.begin()));
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_CHAINSTATE_H
