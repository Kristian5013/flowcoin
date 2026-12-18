// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// VerifyDB tests (validation.h, node/chainstate.h): the last blocks of the
// chain checked against the block files and the UTXO set, on mined regtest
// blocks: each level finding damage that the levels below it miss, from a
// block that does not read back to undo data that, written again with its
// checksum, takes a block off cleanly but keeps it from connecting again;
// the ways a UTXO set can disagree with the blocks; which blocks are
// checked; the memory that the checks of level 3 need; the checks a node
// makes when it starts, with a tip from the future among them; and coins
// that do not stand at the tip, or cannot be read.

#include <test/util/abort.h>
#include <test/util/chainstate.h>
#include <test/util/framework.h>
#include <test/util/mining.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <node/chainstate.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <uint256.h>
#include <undo.h>
#include <util/time.h>
#include <validation.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

/** 101 blocks, whose first coinbases have matured, then a, which spends the
 *  first, and b, which spends the second; each spend leaves a coin to its
 *  miner. */
struct Spends {
    std::vector<Block> base;
    TransactionRef spend_a;
    TransactionRef spend_b;
    Block a;
    Block b;
};

const Spends& MinedSpends()
{
    static const Spends spends = [] {
        Spends s;
        s.base = MineChain(Genesis().header, 1, 101, 0x01);
        s.spend_a = Spend(CoinbaseOutput(s.base[0]), 49 * COIN, 0x10);
        s.a = Mine(s.base.back().header, 102, 0x02, {s.spend_a});
        s.spend_b = Spend(CoinbaseOutput(s.base[1]), 49 * COIN, 0x11);
        s.b = Mine(s.a.header, 103, 0x03, {s.spend_b});
        return s;
    }();
    return spends;
}

void ProcessSpends(TestNode& node)
{
    const Spends& s = MinedSpends();
    node.ProcessAll(s.base);
    node.ProcessAll({s.a, s.b});
    FLOW_CHECK(node.IsTip(s.b));
}

/** VerifyDB's verdicts at levels 0 to 4 on node's last depth blocks, over
 *  the cache of its UTXO set, as Bitcoin Core's verifychain checks: '.' for
 *  SUCCESS, 'C' for CORRUPTED_BLOCK_DB and 'S' for SKIPPED_L3_CHECKS. */
std::string Verdicts(TestNode& node, int depth = 0)
{
    std::string verdicts;
    for (int level = 0; level <= 4; ++level) {
        LOCK(cs_main);
        Chainstate& chainstate = node.Active();
        switch (VerifyDB(chainstate, RegTest().GetConsensus(), chainstate.CoinsTip(), level, depth)) {
        case VerifyDBResult::SUCCESS:
            verdicts += '.';
            break;
        case VerifyDBResult::CORRUPTED_BLOCK_DB:
            verdicts += 'C';
            break;
        case VerifyDBResult::SKIPPED_L3_CHECKS:
            verdicts += 'S';
            break;
        }
    }
    return verdicts;
}

/** Load the chainstate of node's data directory, as a node that stopped
 *  starts again, and check it with options (VerifyLoadedChainstate). */
node::ChainstateLoadResult LoadAndVerify(TestNode& node, const node::ChainstateLoadOptions& options)
{
    node.Load();
    return node::VerifyLoadedChainstate(node.Chainman(), options);
}

/** Take the coin at outpoint out of node's UTXO set, which must hold it. */
Coin TakeCoin(TestNode& node, const OutPoint& outpoint)
{
    LOCK(cs_main);
    Coin coin;
    FLOW_CHECK(node.Active().CoinsTip().SpendCoin(outpoint, &coin));
    return coin;
}

/** Put coin at outpoint in node's UTXO set, over whatever is there. */
void PutCoin(TestNode& node, const OutPoint& outpoint, Coin coin)
{
    LOCK(cs_main);
    node.Active().CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
}

/** Write block's undo data again, as change leaves it, with its checksum,
 *  and point the block's index at it, to be written with the next write of
 *  the block index: undo data that went wrong before it was written, and
 *  reads back whole. The old position comes back, to put back. */
uint32_t RewriteUndo(TestNode& node, const Block& block, const std::function<void(BlockUndo&)>& change)
{
    LOCK(cs_main);
    BlockIndex* const index = node.Index(block);
    BlockUndo undo = node.Blockman().ReadBlockUndo(*index);
    change(undo);
    const uint32_t old_pos = index->undo_pos;
    index->undo_pos =
        node.Blockman().WriteBlockUndo(undo, index->pprev->GetBlockHash(), index->file, index->height).pos;
    node.Blockman().SetDirty(*index);
    return old_pos;
}

void SetUndoPos(TestNode& node, const Block& block, uint32_t pos)
{
    LOCK(cs_main);
    BlockIndex* const index = node.Index(block);
    index->undo_pos = pos;
    node.Blockman().SetDirty(*index);
}

/** The memory that level 3 of VerifyDB, over node's UTXO set's database
 *  standing at the tip, finds in use before it takes off each of the last
 *  count blocks, its own cache's and the cache of the UTXO set's together:
 *  reckoned by taking the blocks off as it does. */
std::vector<size_t> MemoryBeforeEach(TestNode& node, size_t count)
{
    LOCK(cs_main);
    Chainstate& chainstate = node.Active();
    CoinsViewCache coins{&chainstate.CoinsDB()};
    std::vector<size_t> memory;
    for (const BlockIndex* index = node.Chainman().ActiveTip(); memory.size() < count; index = index->pprev) {
        memory.push_back(coins.DynamicMemoryUsage() + chainstate.CoinsTip().DynamicMemoryUsage());
        const BlockUndo undo = node.Blockman().ReadBlockUndo(*index);
        FLOW_CHECK(DisconnectBlock(node.Blockman().ReadBlock(*index), *index, undo, coins) == DisconnectResult::OK);
    }
    return memory;
}

/** The spent coin of b's undo data worth less than b's spend pays out. */
void Devalue(BlockUndo& undo) { undo.txundo.at(0).prevouts.at(0).out.amount = 48 * COIN; }

/** The coins of the view beneath, none of which can be read, as of a
 *  database that fails. */
class Unreadable : public CoinsView
{
public:
    explicit Unreadable(CoinsView& base) : m_base{base} {}

    std::optional<Coin> GetCoin(const OutPoint&) const override { throw DBError{"the coin cannot be read"}; }
    bool HaveCoin(const OutPoint&) const override { throw DBError{"the coin cannot be read"}; }
    uint256 GetBestBlock() const override { return m_base.GetBestBlock(); }

private:
    CoinsView& m_base;
};

} // namespace

FLOW_TEST(validation_verifydb, each_level)
{
    // Each level finds damage that the levels below it miss. A block whose
    // header was damaged on disk, or whose index points at another block's
    // data, does not read back as the block its index names; one whose
    // coinbase was damaged does, but fails CheckBlock. Damaged undo
    // data does not match its checksum, and a block whose index lost its
    // undo data has none. A UTXO set without a coin that the tip made does
    // not let the tip come off cleanly. Undo data written again, with its
    // checksum, with the spent coin worth less than the spend pays out lets
    // the tip come off cleanly, but not connect again; only when the block
    // that made the coin comes off too does level 3 find the coin changed.
    // Undamaged, every level passes at every depth, and the UTXO set is left
    // as it was.
    MockClock clock;
    TestNode node{"verifydb_each_level"};
    ProcessSpends(node);
    const Spends& s = MinedSpends();
    for (const int depth : {-1, 0, 1, 2, 6, 103, 104}) {
        FLOW_CHECK_EQUAL(Verdicts(node, depth), std::string{"....."});
    }
    FLOW_CHECK(node.UtxoSetIsTheChains());

    BlockIndex* const index = node.Index(s.b);
    const uint32_t data_pos = WITH_LOCK(cs_main, return index->data_pos);
    FlipBit(BlockFile(node, s.b), data_pos);
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"CCCCC"});
    FlipBit(BlockFile(node, s.b), data_pos);
    WITH_LOCK(cs_main, index->data_pos = node.Index(s.a)->data_pos);
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"CCCCC"});
    WITH_LOCK(cs_main, index->data_pos = data_pos);

    DamageOnDisk(node, s.b, 0x03);
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{".CCCC"});
    DamageOnDisk(node, s.b, 0x03);

    const uint32_t undo_pos = WITH_LOCK(cs_main, return index->undo_pos);
    FlipBit(UndoFile(node, s.b), undo_pos);
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"..CCC"});
    FlipBit(UndoFile(node, s.b), undo_pos);
    WITH_LOCK(cs_main, index->status &= ~BLOCK_HAVE_UNDO);
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"..CCC"});
    WITH_LOCK(cs_main, index->status |= BLOCK_HAVE_UNDO);

    Coin coin = TakeCoin(node, FirstOutput(s.spend_b));
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"...CC"});
    PutCoin(node, FirstOutput(s.spend_b), std::move(coin));

    const uint32_t pos = RewriteUndo(node, s.b, Devalue);
    FLOW_CHECK_EQUAL(Verdicts(node, 6), std::string{"....C"});
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"...CC"});
    SetUndoPos(node, s.b, pos);

    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"....."});
    FLOW_CHECK(node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_verifydb, utxo_set)
{
    // Level 3 finds a UTXO set that disagrees with the blocks in each way
    // that keeps a block from coming off cleanly: without a coin the block
    // made, or with one changed; with a coin the block spent still there;
    // and with undo data that, sound, does not fit the block: a transaction
    // too few or too many, an input too few or too many. It takes off only
    // the blocks it is told to check.
    MockClock clock;
    TestNode node{"verifydb_utxo_set"};
    ProcessSpends(node);
    const Spends& s = MinedSpends();

    Coin coin = TakeCoin(node, CoinbaseOutput(s.b));
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"...CC"});
    Coin changed = coin;
    changed.out.amount -= 1;
    PutCoin(node, CoinbaseOutput(s.b), std::move(changed));
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"...CC"});
    PutCoin(node, CoinbaseOutput(s.b), std::move(coin));
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"....."});

    const TransactionRef& spent = s.base[1].transactions[0];
    PutCoin(node, CoinbaseOutput(s.base[1]), Coin{spent->outputs[0], 2, /*coinbase=*/true});
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"...CC"});
    TakeCoin(node, CoinbaseOutput(s.base[1]));
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"....."});

    const std::vector<std::function<void(BlockUndo&)>> misfits{
        [](BlockUndo& undo) { undo.txundo.clear(); },
        [](BlockUndo& undo) { undo.txundo.push_back(undo.txundo.at(0)); },
        [](BlockUndo& undo) { undo.txundo.at(0).prevouts.clear(); },
        [](BlockUndo& undo) { undo.txundo.at(0).prevouts.push_back(undo.txundo.at(0).prevouts.at(0)); },
    };
    for (const auto& misfit : misfits) {
        const uint32_t pos = RewriteUndo(node, s.b, misfit);
        FLOW_CHECK_EQUAL(Verdicts(node), std::string{"...CC"});
        SetUndoPos(node, s.b, pos);
    }

    Coin coin_a = TakeCoin(node, FirstOutput(s.spend_a));
    FLOW_CHECK_EQUAL(Verdicts(node, 1), std::string{"....."});
    FLOW_CHECK_EQUAL(Verdicts(node, 2), std::string{"...CC"});
    PutCoin(node, FirstOutput(s.spend_a), std::move(coin_a));
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"....."});
    FLOW_CHECK(node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_verifydb, depth)
{
    // The last depth blocks are checked, the tip and those below it: a
    // block damaged on disk 6 blocks down is found at a depth of 6, not of
    // 5. A depth of 0 or less, or past the tip, checks the whole chain, down
    // to the first block. The genesis block, never connected, is never
    // checked: its header damaged on disk, every level passes, and on a chain
    // of the genesis block alone, or none, there is nothing to check.
    MockClock clock;
    TestNode node{"verifydb_depth"};
    const std::vector<Block> chain = MineChain(Genesis().header, 1, 10, 0x01);
    node.ProcessAll(chain);
    DamageOnDisk(node, chain[4], 0x01);
    for (const int depth : {6, 7, 10, 11, 0, -1}) FLOW_CHECK_EQUAL(Verdicts(node, depth), std::string{".CCCC"});
    FLOW_CHECK_EQUAL(Verdicts(node, 5), std::string{"....."});
    DamageOnDisk(node, chain[4], 0x01);
    DamageOnDisk(node, chain[0], 0x01);
    for (const int depth : {10, 11, 0, -1}) FLOW_CHECK_EQUAL(Verdicts(node, depth), std::string{".CCCC"});
    FLOW_CHECK_EQUAL(Verdicts(node, 9), std::string{"....."});
    DamageOnDisk(node, chain[0], 0x01);

    const uint32_t header = WITH_LOCK(cs_main, return node.Index(Genesis())->data_pos);
    FlipBit(BlockFile(node, Genesis()), header);
    FLOW_CHECK_EQUAL(Verdicts(node), std::string{"....."});
    FlipBit(BlockFile(node, Genesis()), header);

    TestNode lone{"verifydb_depth_lone"};
    FLOW_CHECK(lone.IsTip(Genesis()));
    const uint32_t lone_header = WITH_LOCK(cs_main, return lone.Index(Genesis())->data_pos);
    FlipBit(BlockFile(lone, Genesis()), lone_header);
    FLOW_CHECK_EQUAL(Verdicts(lone), std::string{"....."});
    FlipBit(BlockFile(lone, Genesis()), lone_header);
    lone.Crash();
    lone.Load();
    FLOW_CHECK(lone.Tip() == nullptr);
    FLOW_CHECK_EQUAL(Verdicts(lone), std::string{"....."});
}

FLOW_TEST(validation_verifydb, memory)
{
    // Level 3 takes a block off only while the cache it takes them off in
    // and the cache of the UTXO set together use no more memory than the
    // latter was given, which the test reckons before each block by taking
    // the blocks off itself. Started with the memory in use before the sixth
    // block down, a node takes all six off; with a byte less, it leaves the
    // sixth on, and a start that asks for every check fails for want of
    // memory, while one that does not, as a node told neither -checkblocks
    // nor -checklevel, passes. Started with the memory in use before the
    // tip, a node takes the tip off and finds the coin it made missing; with
    // a byte less, it takes nothing off and finds nothing. Level 4, which
    // finds undo data written with a spent coin worth less, runs only once
    // every block came off.
    using Status = node::ChainstateLoadStatus;
    MockClock clock;
    TestNode node{"verifydb_memory"};
    ProcessSpends(node);
    const Spends& s = MinedSpends();
    node.Stop();
    node.Load();
    const std::vector<size_t> memory = MemoryBeforeEach(node, 6);
    node::ChainstateLoadOptions full{};
    const node::ChainstateLoadOptions partial{.require_full_verification = false};
    // The status of a start with bytes of memory for the cache of the UTXO set.
    const auto start = [&](size_t bytes, const node::ChainstateLoadOptions& options) {
        node.Crash();
        node.SetOptions({.cache_sizes = CoinsCache(bytes)});
        return std::get<Status>(LoadAndVerify(node, options));
    };

    FLOW_CHECK(start(memory[5], full) == Status::SUCCESS);
    node.Crash();
    node.SetOptions({.cache_sizes = CoinsCache(memory[5] - 1)});
    const auto [status, error] = LoadAndVerify(node, full);
    FLOW_CHECK(status == Status::FAILURE_INSUFFICIENT_DBCACHE &&
               error == "Insufficient dbcache for block verification");
    FLOW_CHECK(start(memory[5] - 1, partial) == Status::SUCCESS);

    Coin coin = TakeCoin(node, FirstOutput(s.spend_b));
    node.Stop();
    FLOW_CHECK(start(memory[0], full) == Status::FAILURE);
    FLOW_CHECK(start(memory[0] - 1, full) == Status::FAILURE_INSUFFICIENT_DBCACHE);
    FLOW_CHECK(start(memory[0] - 1, partial) == Status::SUCCESS);

    PutCoin(node, FirstOutput(s.spend_b), std::move(coin));
    const uint32_t pos = RewriteUndo(node, s.b, Devalue);
    node.Stop();
    full.check_level = 4;
    FLOW_CHECK(start(memory[5], full) == Status::FAILURE);
    FLOW_CHECK(start(memory[5] - 1, full) == Status::FAILURE_INSUFFICIENT_DBCACHE);
    SetUndoPos(node, s.b, pos);
    node.Stop();
    FLOW_CHECK(start(memory[5], full) == Status::SUCCESS);
    node.Active().ActivateBestChain();
    FLOW_CHECK(node.IsTip(s.b) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_verifydb, start)
{
    // A node checks the last 6 blocks at level 3 when it starts, over the
    // UTXO set's database, unless told otherwise: it finds the coin that
    // the sixth block down made missing, but not the one the seventh made,
    // nor undo data that only level 4 finds wrong, which it finds when told
    // level 4. Each is a FAILURE, which rebuilding the databases may put
    // right.
    MockClock clock;
    TestNode node{"verifydb_start"};
    ProcessSpends(node);
    const Spends& s = MinedSpends();
    const node::ChainstateLoadOptions defaults{};

    Coin seventh = TakeCoin(node, CoinbaseOutput(s.base[96]));
    node.Stop();
    auto [status, error] = LoadAndVerify(node, defaults);
    FLOW_CHECK(status == node::ChainstateLoadStatus::SUCCESS && error.empty());
    PutCoin(node, CoinbaseOutput(s.base[96]), std::move(seventh));
    Coin sixth = TakeCoin(node, CoinbaseOutput(s.base[97]));
    node.Stop();
    std::tie(status, error) = LoadAndVerify(node, defaults);
    FLOW_CHECK(status == node::ChainstateLoadStatus::FAILURE && error == "Corrupted block database detected");
    PutCoin(node, CoinbaseOutput(s.base[97]), std::move(sixth));

    const uint32_t pos = RewriteUndo(node, s.b, Devalue);
    node.Stop();
    std::tie(status, error) = LoadAndVerify(node, defaults);
    FLOW_CHECK(status == node::ChainstateLoadStatus::SUCCESS);
    node.Crash();
    std::tie(status, error) = LoadAndVerify(node, {.check_level = 4});
    FLOW_CHECK(status == node::ChainstateLoadStatus::FAILURE && error == "Corrupted block database detected");
    SetUndoPos(node, s.b, pos);
    node.Stop();
    std::tie(status, error) = LoadAndVerify(node, {.check_level = 4});
    FLOW_CHECK(status == node::ChainstateLoadStatus::SUCCESS);
    node.Active().ActivateBestChain();
    FLOW_CHECK(node.IsTip(s.b) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_verifydb, future)
{
    // A tip more than MAX_FUTURE_BLOCK_TIME past the node's clock fails the
    // start, a clock set wrong perhaps to blame rather than the databases;
    // one MAX_FUTURE_BLOCK_TIME past it passes. The genesis block, as the
    // tip, is no exception; a new UTXO set is not checked.
    MockClock clock;
    TestNode node{"verifydb_future"};
    const std::vector<Block> chain = MineChain(Genesis().header, 1, 3, 0x01);
    node.ProcessAll(chain);
    node.Stop();
    const auto tip_time = static_cast<int64_t>(chain.back().header.time);
    const auto max_future = static_cast<int64_t>(MAX_FUTURE_BLOCK_TIME);
    SetMockTime(std::chrono::seconds{tip_time - max_future});
    auto [status, error] = LoadAndVerify(node, {});
    FLOW_CHECK(status == node::ChainstateLoadStatus::SUCCESS);
    node.Crash();
    SetMockTime(std::chrono::seconds{tip_time - max_future - 1});
    std::tie(status, error) = LoadAndVerify(node, {});
    FLOW_CHECK(status == node::ChainstateLoadStatus::FAILURE &&
               error.starts_with("The block database contains a block which appears to be from the future."));

    SetMockTime(std::chrono::seconds{static_cast<int64_t>(Genesis().header.time) - max_future - 1});
    TestNode fresh{"verifydb_future_fresh"};
    FLOW_CHECK(fresh.IsTip(Genesis()));
    fresh.Stop();
    std::tie(status, error) = LoadAndVerify(fresh, {});
    FLOW_CHECK(status == node::ChainstateLoadStatus::FAILURE);
}

FLOW_TEST(validation_verifydb, coins)
{
    // The coins must stand at the tip: over the UTXO set's database, behind
    // it until the next write, level 3 aborts. Coins that cannot be read are
    // a failure of the database, DBError, not a block found corrupted. The
    // levels below 3, which do not look at the coins, pass either way.
    MockClock clock;
    TestNode node{"verifydb_coins"};
    node.ProcessAll(MineChain(Genesis().header, 1, 3, 0x01));
    FLOW_CHECK(node.DatabaseBlock().IsNull());
    const auto verify = [&](CoinsView& coins, int level) {
        LOCK(cs_main);
        return VerifyDB(node.Active(), RegTest().GetConsensus(), coins, level, 0);
    };
    CoinsView* const database = WITH_LOCK(cs_main, return &node.Active().CoinsDB());
    FLOW_CHECK(verify(*database, 2) == VerifyDBResult::SUCCESS);
    FLOW_CHECK(Aborts([&] { (void)verify(*database, 3); }));

    CoinsView* const tip = WITH_LOCK(cs_main, return &node.Active().CoinsTip());
    Unreadable unreadable{*tip};
    FLOW_CHECK(verify(unreadable, 2) == VerifyDBResult::SUCCESS);
    FLOW_CHECK_THROWS((void)verify(unreadable, 3), DBError);
    FLOW_CHECK(verify(*tip, 4) == VerifyDBResult::SUCCESS);
}
