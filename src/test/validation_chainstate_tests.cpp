// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Chainstate tests (validation.h): the tip that ActivateBestChain moves, on
// mined regtest blocks that ProcessNewBlock takes in, with every invariant
// of the block index checked after each change, and the UTXO set checked
// against the one the chain's blocks make, applied one after another: the
// genesis block connected; a chain connected block by block, each block
// raised to BLOCK_VALID_SCRIPTS with its undo data; the UTXO set's database,
// masked; reorganizations to a branch of more work and back, with
// transactions that spend one coin on both, and one 70 blocks deep; a block
// that fails to connect, the tip going on as far as its branch is good or
// back to the chain it left; blocks that ProcessNewBlock refuses or only
// keeps the header of; DisconnectTip and its failures; a block damaged on
// disk; and a tree of blocks, some invalid, taken in by four threads at once,
// which ends at its best tip.

#include <test/util/abort.h>
#include <test/util/framework.h>
#include <test/util/mining.h>
#include <test/util/primitives.h>
#include <test/util/random.h>
#include <test/util/tempdir.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <sync.h>
#include <txdb.h>
#include <uint256.h>
#include <undo.h>
#include <validation.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <ios>
#include <iterator>
#include <map>
#include <memory>
#include <numeric>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

using Coins = std::map<OutPoint, Coin>;

/** A node's chainstate on regtest blocks in a directory of its own, the
 *  genesis block loaded and connected, as at a node's first start. */
class TestNode
{
public:
    explicit TestNode(std::string_view name, CoinsViewDB::Options coins_options = {})
        : m_dir{name}, m_chainman{{.chainparams = RegTest(), .datadir = DataDir(), .check_block_index = true},
                                  {.blocks_dir = BlocksDir()}}
    {
        Chainstate& chainstate = m_chainman.ActiveChainstate();
        chainstate.InitCoinsDB(1 << 20, std::move(coins_options));
        WITH_LOCK(cs_main, chainstate.InitCoinsCache());
        m_chainman.LoadGenesisBlock();
        chainstate.ActivateBestChain();
    }

    ChainstateManager& Chainman() { return m_chainman; }
    Chainstate& Active() { return m_chainman.ActiveChainstate(); }
    node::BlockManager& Blockman() { return m_chainman.GetBlockManager(); }
    std::filesystem::path DataDir() const { return m_dir.Path(); }
    std::filesystem::path BlocksDir() const { return DataDir() / "blocks"; }

    /** Take block in, asked for, as a block that a peer sent. */
    bool Process(const Block& block, bool* new_block = nullptr)
    {
        return m_chainman.ProcessNewBlock(std::make_shared<const Block>(block), /*force_processing=*/true,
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
        return m_chainman.ActiveTip();
    }

    bool IsTip(const Block& block) { return Tip() == Index(block); }

    /** The UTXO set, flushed to its database and read back. */
    Coins UtxoSet()
    {
        LOCK(cs_main);
        Active().CoinsTip().Flush();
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
        const Chain& chain = m_chainman.ActiveChain();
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
        return Active().CoinsTip().GetBestBlock() == m_chainman.ActiveTip()->GetBlockHash() && coins == Expected();
    }

private:
    TempDir m_dir;
    ChainstateManager m_chainman;
};

bool Failed(const BlockIndex* index) { return (index->status & BLOCK_FAILED_VALID) != 0; }

uint32_t Level(const BlockIndex* index) { return index->status & BLOCK_VALID_MASK; }

bool HasUndo(const BlockIndex* index) { return (index->status & BLOCK_HAVE_UNDO) != 0; }

OutPoint CoinbaseOutput(const Block& block) { return OutPoint{block.transactions[0]->GetTxid(), 0}; }

OutPoint FirstOutput(const TransactionRef& tx) { return OutPoint{tx->GetTxid(), 0}; }

} // namespace

FLOW_TEST(validation_chainstate, genesis_block)
{
    // The genesis block is connected at the first start, which only moves
    // the UTXO set's best block: it has no undo data, stays at
    // BLOCK_VALID_TRANSACTIONS, and its coinbase is not in the UTXO set.
    MockClock clock;
    TestNode node{"chainstate_genesis"};
    const BlockIndex* genesis = node.Index(Genesis());
    FLOW_CHECK(node.Tip() == genesis);
    FLOW_CHECK(Level(genesis) == BLOCK_VALID_TRANSACTIONS && !HasUndo(genesis));
    FLOW_CHECK(node.UtxoSet().empty() && node.UtxoSetIsTheChains());
    node.Active().ActivateBestChain();
    FLOW_CHECK(node.Tip() == genesis);
}

FLOW_TEST(validation_chainstate, connect)
{
    // Each block becomes the tip as it comes, at BLOCK_VALID_SCRIPTS with
    // its undo data written, and the UTXO set follows it; a block that comes
    // again changes nothing.
    MockClock clock;
    TestNode node{"chainstate_connect"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 3, 0x01);
    for (const Block& block : a) {
        bool new_block = false;
        FLOW_CHECK(node.Process(block, &new_block) && new_block && node.IsTip(block));
        const BlockIndex* index = node.Index(block);
        FLOW_CHECK(Level(index) == BLOCK_VALID_SCRIPTS && HasUndo(index));
        FLOW_CHECK(WITH_LOCK(cs_main, return node.Blockman().ReadBlockUndo(*index)).txundo.empty());
        FLOW_CHECK(node.UtxoSetIsTheChains());
    }
    FLOW_CHECK_EQUAL(node.UtxoSet().size(), size_t{3});
    bool new_block = true;
    FLOW_CHECK(node.Process(a[1], &new_block) && !new_block && node.IsTip(a.back()));
}

FLOW_TEST(validation_chainstate, coins_database)
{
    // The UTXO set lies in the chainstate directory of the data directory,
    // masked: no coin's program shows in its files. The database has the
    // options it was opened with.
    MockClock clock;
    size_t partial_writes = 0;
    TestNode node{"chainstate_coins_database",
                  {.batch_write_bytes = 1, .after_partial_write = [&] { ++partial_writes; }}};
    node.ProcessAll(MineChain(Genesis().header, 1, 3, 0x01));
    FLOW_CHECK_EQUAL(node.UtxoSet().size(), size_t{3});
    FLOW_CHECK(partial_writes > 0);
    const Bytes program = Run(0x01, 32);
    size_t files = 0;
    for (const std::filesystem::directory_entry& entry :
         std::filesystem::directory_iterator{node.DataDir() / "chainstate"}) {
        std::ifstream file{entry.path(), std::ios::binary};
        const Bytes bytes(std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{});
        FLOW_CHECK(std::ranges::search(bytes, program).empty());
        ++files;
    }
    FLOW_CHECK(files > 0);
}

FLOW_TEST(validation_chainstate, reorganization)
{
    // A branch of as much work as the chain leaves it alone; one of more
    // work takes over, the chain's blocks taken off down to the fork; the
    // first takes over again when it grows past it. The tip is the one
    // candidate left.
    MockClock clock;
    TestNode node{"chainstate_reorg"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 5, 0x01);
    const std::vector<Block> b = MineChain(a[0].header, 2, 3, 0x02); // up to height 4
    node.ProcessAll({a[0], a[1], a[2]});
    node.ProcessAll({b[0], b[1]});
    FLOW_CHECK(node.IsTip(a[2]) && Level(node.Index(b[1])) == BLOCK_VALID_TRANSACTIONS);
    FLOW_CHECK(node.Process(b[2]) && node.IsTip(b[2]) && node.UtxoSetIsTheChains());
    // The blocks taken off keep their data, their undo data and their level.
    for (const size_t i : {size_t{1}, size_t{2}}) {
        FLOW_CHECK(Level(node.Index(a[i])) == BLOCK_VALID_SCRIPTS && HasUndo(node.Index(a[i])));
    }
    FLOW_CHECK(node.Process(a[3]) && node.IsTip(b[2]));
    FLOW_CHECK(node.Process(a[4]) && node.IsTip(a[4]) && node.UtxoSetIsTheChains());
    FLOW_CHECK(WITH_LOCK(cs_main, return node.Active().Candidates().size()) == 1);
}

FLOW_TEST(validation_chainstate, reorganization_with_spends)
{
    // Two branches spend the same coin; the second spends another coin too,
    // and an output it made itself. Each reorganization takes one branch's
    // spends back off with their undo data and applies the other's.
    MockClock clock;
    TestNode node{"chainstate_reorg_spends"};
    const std::vector<Block> base = MineChain(Genesis().header, 1, 100, 0x01);
    node.ProcessAll(base);
    const OutPoint first = CoinbaseOutput(base[0]); // spendable from height 101
    const OutPoint second = CoinbaseOutput(base[1]);
    const TransactionRef a_spend = Spend(first, 49 * COIN, 0x0a);
    const TransactionRef b_spend = Spend(first, 48 * COIN, 0x0b);
    std::vector<Block> a{Mine(base.back().header, 101, 0x0a, {a_spend})};
    std::vector<Block> b{Mine(base.back().header, 101, 0x0b, {b_spend})};
    b.push_back(
        Mine(b[0].header, 102, 0x0b, {Spend(second, 50 * COIN, 0x0c), Spend(FirstOutput(b_spend), COIN, 0x0d)}));
    FLOW_CHECK(node.Process(a[0]) && node.IsTip(a[0]) && node.UtxoSetIsTheChains());
    FLOW_CHECK(node.Process(b[0]) && node.IsTip(a[0]));
    FLOW_CHECK(node.Process(b[1]) && node.IsTip(b[1]) && node.UtxoSetIsTheChains());
    Coins coins = node.UtxoSet();
    FLOW_CHECK(!coins.contains(first) && !coins.contains(second));
    FLOW_CHECK(!coins.contains(FirstOutput(a_spend)) && !coins.contains(FirstOutput(b_spend)));
    a.push_back(Mine(a[0].header, 102, 0x0a));
    a.push_back(Mine(a[1].header, 103, 0x0a));
    FLOW_CHECK(node.Process(a[1]) && node.IsTip(b[1]));
    FLOW_CHECK(node.Process(a[2]) && node.IsTip(a[2]) && node.UtxoSetIsTheChains());
    coins = node.UtxoSet();
    FLOW_CHECK(!coins.contains(first) && coins.contains(second) && coins.contains(FirstOutput(a_spend)));
}

FLOW_TEST(validation_chainstate, deep_reorganization)
{
    // A branch of 71 blocks takes over a chain of 70: all 70 come off, and
    // the branch's blocks go on, 32 at a time, in three batches.
    MockClock clock;
    TestNode node{"chainstate_deep_reorg"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 70, 0x01);
    const std::vector<Block> b = MineChain(Genesis().header, 1, 71, 0x02);
    node.ProcessAll(a);
    node.ProcessAll({b.begin(), b.end() - 1});
    FLOW_CHECK(node.IsTip(a.back()));
    FLOW_CHECK(node.Process(b.back()) && node.IsTip(b.back()) && node.UtxoSetIsTheChains());
    for (const Block& block : b) FLOW_CHECK(Level(node.Index(block)) == BLOCK_VALID_SCRIPTS);
}

FLOW_TEST(validation_chainstate, invalid_block_in_branch)
{
    // A branch whose fourth block claims more than its coinbase may, which
    // only connecting it shows, takes over when that block comes, until the
    // block fails: the branch's blocks before it have only as much work as
    // the chain, which came first, so the chain is connected again. The
    // failed block is marked and is the best failed block, and a block on
    // it is refused.
    MockClock clock;
    TestNode node{"chainstate_invalid_branch"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 3, 0x01);
    std::vector<Block> b = MineChain(Genesis().header, 1, 3, 0x02);
    b.push_back(Mine(b.back().header, 4, 0x02, {}, 50 * COIN + 1));
    b.push_back(Mine(b.back().header, 5, 0x02));
    node.ProcessAll(a);
    node.ProcessAll({b[0], b[1], b[2], b[3]});
    FLOW_CHECK(node.IsTip(a.back()) && node.UtxoSetIsTheChains());
    FLOW_CHECK(Failed(node.Index(b[3])) && Level(node.Index(b[3])) == BLOCK_VALID_TRANSACTIONS);
    for (size_t i = 0; i < 3; ++i) {
        FLOW_CHECK(!Failed(node.Index(b[i])) && Level(node.Index(b[i])) == BLOCK_VALID_SCRIPTS);
    }
    FLOW_CHECK(WITH_LOCK(cs_main, return node.Chainman().BestInvalid()) == node.Index(b[3]));
    FLOW_CHECK(!node.Process(b[4]) && node.Index(b[4]) == nullptr);

    // When the block that fails comes after one of more work than the
    // chain, the tip stays there.
    TestNode other{"chainstate_invalid_branch_past"};
    other.ProcessAll({a[0], a[1]});
    other.ProcessAll({b[0], b[1], b[2], b[3]});
    FLOW_CHECK(other.IsTip(b[2]) && Failed(other.Index(b[3])) && other.UtxoSetIsTheChains());
}

FLOW_TEST(validation_chainstate, invalid_block_deep_in_branch)
{
    // A branch of 40 blocks comes all at once, its headers first and its
    // first block last, and its fifth block fails: the tip goes on to the
    // fourth, which has more work than the chain. The branch's blocks past
    // it are marked failed, its fourth block is the best header, and its
    // last, of most work, is the best failed block, found when the
    // candidates over the failure are dropped.
    MockClock clock;
    TestNode node{"chainstate_invalid_deep"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 2, 0x01);
    std::vector<Block> b = MineChain(Genesis().header, 1, 4, 0x02);
    b.push_back(Mine(b.back().header, 5, 0x02, {}, 50 * COIN + 1));
    for (const Block& block : MineChain(b.back().header, 6, 35, 0x02)) b.push_back(block);
    node.ProcessAll(a);
    BlockValidationState state;
    FLOW_CHECK(node.Chainman().ProcessNewBlockHeaders(HeadersOf(b), true, state));
    node.ProcessAll({b.begin() + 1, b.end()});
    FLOW_CHECK(node.IsTip(a.back()));
    FLOW_CHECK(node.Process(b[0]) && node.IsTip(b[3]) && node.UtxoSetIsTheChains());
    for (size_t i = 4; i < b.size(); ++i) FLOW_CHECK(Failed(node.Index(b[i])));
    LOCK(cs_main);
    FLOW_CHECK(node.Chainman().BestInvalid() == node.Index(b.back()));
    FLOW_CHECK(node.Chainman().BestHeader() == node.Index(b[3]));
    FLOW_CHECK(node.Active().Candidates().size() == 1);
}

FLOW_TEST(validation_chainstate, process_new_block)
{
    // ProcessNewBlock refuses a block that fails CheckBlock, mutated or not,
    // keeping neither its header nor a mark, and a block whose parent it
    // does not know; it marks one that fails a check against its parent. Of
    // a block nobody asked for, of less work than the tip, it keeps only the
    // header; a block whose header's work nobody checked it refuses.
    MockClock clock;
    TestNode node{"chainstate_process"};
    const Block good = Mine(Genesis().header, 1, 0x01);
    Block mutated = good;
    mutated.transactions.push_back(Payment(0x02));
    bool new_block = true;
    FLOW_CHECK(!node.Process(mutated, &new_block) && !new_block && node.Index(good) == nullptr);
    Block two_coinbases = Mine(Genesis().header, 1, 0x03);
    two_coinbases.transactions.push_back(Coinbase(1, 0x04));
    Remine(two_coinbases);
    FLOW_CHECK(!node.Process(two_coinbases) && node.Index(two_coinbases) == nullptr);
    const Block orphan = Mine(Mine(Genesis().header, 1, 0x05).header, 2, 0x05);
    FLOW_CHECK(!node.Process(orphan) && node.Index(orphan) == nullptr);
    const Block bad_height = Mine(Genesis().header, 7, 0x06); // the coinbase's height is wrong
    FLOW_CHECK(!node.Process(bad_height) && Failed(node.Index(bad_height)));
    FLOW_CHECK(node.Process(good, &new_block) && new_block && node.IsTip(good));
    FLOW_CHECK(node.Process(good, &new_block) && !new_block);

    const Block next = Mine(good.header, 2, 0x01);
    FLOW_CHECK(node.Process(next) && node.IsTip(next));
    const auto shared = [](const Block& block) { return std::make_shared<const Block>(block); };
    const Block side = Mine(Genesis().header, 1, 0x07);
    FLOW_CHECK(node.Chainman().ProcessNewBlock(shared(side), /*force_processing=*/false, /*min_pow_checked=*/true,
                                               &new_block) &&
               !new_block);
    FLOW_CHECK(node.Index(side) != nullptr && (node.Index(side)->status & BLOCK_HAVE_DATA) == 0);
    const Block last = Mine(next.header, 3, 0x01);
    FLOW_CHECK(!node.Chainman().ProcessNewBlock(shared(last), /*force_processing=*/true, /*min_pow_checked=*/false));
    FLOW_CHECK(node.Index(last) == nullptr && node.Process(last) && node.IsTip(last));
}

FLOW_TEST(validation_chainstate, disconnect_tip)
{
    // DisconnectTip takes the tip's block off, spends and all, and
    // ActivateBestChain puts it back on, as the best candidate still, and
    // walks the block index then, but not when it has nothing to move. A
    // UTXO set without a coin the block made, or undo data that does not fit
    // the block, stops DisconnectTip, with the tip as it was.
    MockClock clock;
    TestNode node{"chainstate_disconnect"};
    const std::vector<Block> base = MineChain(Genesis().header, 1, 100, 0x01);
    node.ProcessAll(base);
    const Block spender = Mine(base.back().header, 101, 0x02, {Spend(CoinbaseOutput(base[0]), 49 * COIN, 0x03)});
    FLOW_CHECK(node.Process(spender) && node.IsTip(spender));
    WITH_LOCK(cs_main, node.Active().DisconnectTip());
    // ActivateBestChain checks the block index once it moved the tip.
    FLOW_CHECK(Aborts([&] {
        WITH_LOCK(cs_main, node.Index(Genesis())->tx_count = 2);
        node.Active().ActivateBestChain();
    }));
    FLOW_CHECK(node.IsTip(base.back()) && node.UtxoSetIsTheChains());
    FLOW_CHECK(node.UtxoSet().contains(CoinbaseOutput(base[0])));
    node.Active().ActivateBestChain();
    FLOW_CHECK(node.IsTip(spender) && node.UtxoSetIsTheChains());
    // With nothing to move, it does nothing, the walk included.
    FLOW_CHECK(!Aborts([&] {
        WITH_LOCK(cs_main, node.Index(Genesis())->tx_count = 2);
        node.Active().ActivateBestChain();
    }));

    LOCK(cs_main);
    BlockIndex* tip = node.Index(spender);
    CoinsViewCache& coins = node.Active().CoinsTip();
    Coin coin;
    FLOW_CHECK(coins.SpendCoin(CoinbaseOutput(spender), &coin));
    FLOW_CHECK_THROWS(node.Active().DisconnectTip(), DBError);
    FLOW_CHECK(node.Chainman().ActiveTip() == tip && coins.GetBestBlock() == tip->GetBlockHash());
    coins.AddCoin(CoinbaseOutput(spender), std::move(coin));
    tip->undo_pos = node.Blockman().WriteBlockUndo(BlockUndo{}, tip->pprev->GetBlockHash(), tip->file, tip->height).pos;
    FLOW_CHECK_THROWS(node.Active().DisconnectTip(), node::BlockFileError);
    FLOW_CHECK(node.Chainman().ActiveTip() == tip && coins.GetBestBlock() == tip->GetBlockHash());
}

FLOW_TEST(validation_chainstate, damaged_block)
{
    // A block whose transactions were damaged on disk, its header intact,
    // comes out mutated when a reorganization reads it back: no verdict on
    // the block, but a failure of the disk, which throws, the tip left where
    // the reorganization had got to and the block not marked.
    MockClock clock;
    TestNode node{"chainstate_damaged"};
    const Block a = Mine(Genesis().header, 1, 0x01);
    const Block side = Mine(Genesis().header, 1, 0x02);
    FLOW_CHECK(node.Process(a) && node.Process(side) && node.IsTip(a));
    {
        // A bit of the side block's coinbase output, the program of its tag,
        // flipped in the block file, whose mask flips with it.
        std::vector<uint8_t> bytes;
        VectorWriter{bytes} << side;
        const Bytes program = Run(0x02, 32);
        const auto at = std::ranges::search(bytes, program).begin();
        FLOW_CHECK(at != bytes.end());
        const auto offset = static_cast<std::streamoff>(node.Index(side)->data_pos) + (at - bytes.begin());
        std::fstream file{node.BlocksDir() / "blk00000.dat", std::ios::in | std::ios::out | std::ios::binary};
        file.seekg(offset);
        const int byte = file.get();
        file.seekp(offset);
        file.put(static_cast<char>(byte ^ 1));
        FLOW_CHECK(file.good());
    }
    FLOW_CHECK_THROWS(node.Process(Mine(side.header, 2, 0x02)), node::BlockFileError);
    FLOW_CHECK(node.IsTip(Genesis()) && !Failed(node.Index(side)) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_chainstate, random_tree)
{
    // A tree of 60 blocks off the genesis block, each on one of the last few
    // before it or on the genesis block, every seventh claiming more than
    // its coinbase may, taken in by four threads at once, each in an order
    // of its own, and then in order, for those that came before their
    // parents: the tip is the block of most work none of whose blocks fail,
    // and the UTXO set is its chain's.
    MockClock clock;
    TestNode node{"chainstate_random_tree"};
    TestRng rng{"chainstate random tree"};
    std::vector<Block> blocks;
    std::vector<int> heights;
    std::vector<bool> good; // the block and every ancestor connect
    for (size_t i = 0; i < 60; ++i) {
        const bool on_genesis = blocks.empty() || rng.Below(8) == 0;
        const size_t parent = on_genesis ? 0 : blocks.size() - 1 - rng.Below(std::min<size_t>(blocks.size(), 6));
        const int height = on_genesis ? 1 : heights[parent] + 1;
        const bool fails = i % 7 == 6;
        blocks.push_back(Mine(on_genesis ? Genesis().header : blocks[parent].header, height, static_cast<uint8_t>(i),
                              {}, fails ? 50 * COIN + 1 : 50 * COIN));
        heights.push_back(height);
        good.push_back(!fails && (on_genesis || good[parent]));
    }
    // A block on the highest good one, so that one block has the most work.
    size_t best = 0;
    for (size_t i = 0; i < blocks.size(); ++i) {
        if (good[i] && (!good[best] || heights[i] > heights[best])) best = i;
    }
    FLOW_CHECK(good[best] && heights[best] > 5);
    blocks.push_back(Mine(blocks[best].header, heights[best] + 1, 0xff));

    std::vector<std::vector<size_t>> orders(4, std::vector<size_t>(blocks.size()));
    for (std::vector<size_t>& order : orders) {
        std::iota(order.begin(), order.end(), size_t{0});
        for (size_t i = order.size() - 1; i > 0; --i) std::swap(order[i], order[rng.Below(i + 1)]);
    }
    std::vector<std::thread> threads;
    for (const std::vector<size_t>& order : orders) {
        threads.emplace_back([&node, &blocks, &order] {
            for (const size_t i : order) node.Process(blocks[i]);
        });
    }
    for (std::thread& thread : threads) thread.join();
    for (const Block& block : blocks) node.Process(block);
    FLOW_CHECK(node.IsTip(blocks.back()) && node.UtxoSetIsTheChains());
}
