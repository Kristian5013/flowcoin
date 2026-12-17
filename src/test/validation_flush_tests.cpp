// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Flush tests (validation.h, node/chainstate.h, kernel/caches.h): the
// chainstate written to disk and started from, on mined regtest blocks: the
// memory of the caches, split as Bitcoin Core splits it; how full the cache
// of the UTXO set is; what each mode of FlushStateToDisk writes, and when
// ConnectTip, DisconnectTip and ActivateBestChain write; a node stopped and
// started again at its tip, which stays ahead of blocks of as much work; the
// candidates at the start; a node that crashes in the middle of a write, or
// between the block index and the UTXO set, and catches up when it starts;
// and one whose block index was lost, which cannot start.

#include <test/util/abort.h>
#include <test/util/chainstate.h>
#include <test/util/framework.h>
#include <test/util/mining.h>
#include <test/util/primitives.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <kernel/caches.h>
#include <kernel/cs_main.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <uint256.h>
#include <validation.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <set>
#include <vector>

using namespace flow;
using namespace flow::test;
using namespace std::chrono_literals;

namespace {

/** The standard caches, with bytes of memory for the cache of the UTXO set. */
kernel::CacheSizes CoinsCache(size_t bytes)
{
    kernel::CacheSizes sizes{kernel::DEFAULT_KERNEL_CACHE};
    sizes.coins = bytes;
    return sizes;
}

/** Add the n-th of a run of coins that no block made to cache. */
void AddTestCoin(CoinsViewCache& cache, uint32_t n)
{
    cache.AddCoin(OutPoint{TxidFrom(0x77), n}, Coin{TxOut{COIN, Program{5, Run(0x77, 32)}}, 1, false});
}

/** Thrown from after_partial_write to cut a write of the UTXO set short. */
struct CutShort {
};

uint256 Hash(const Block& block) { return block.header.GetHash(); }

} // namespace

FLOW_TEST(validation_flush, cache_sizes)
{
    // An eighth of the memory, at most 2 MiB, for the block index database;
    // half of the rest, at most 8 MiB, for the UTXO set's database; the
    // rest, with what rounding leaves, for the cache of the UTXO set.
    const kernel::CacheSizes standard{kernel::DEFAULT_KERNEL_CACHE};
    FLOW_CHECK_EQUAL(standard.block_tree_db, size_t{2} << 20);
    FLOW_CHECK_EQUAL(standard.coins_db, size_t{8} << 20);
    FLOW_CHECK_EQUAL(standard.coins, size_t{440} << 20);
    const kernel::CacheSizes small{size_t{8} << 20};
    FLOW_CHECK_EQUAL(small.block_tree_db, size_t{1} << 20);
    FLOW_CHECK_EQUAL(small.coins_db, size_t{7} << 19);
    FLOW_CHECK_EQUAL(small.coins, size_t{7} << 19);
    const kernel::CacheSizes odd{1002};
    FLOW_CHECK_EQUAL(odd.block_tree_db, size_t{125});
    FLOW_CHECK_EQUAL(odd.coins_db, size_t{438});
    FLOW_CHECK_EQUAL(odd.coins, size_t{439});
}

FLOW_TEST(validation_flush, cache_size_state)
{
    // A cache is near its limit past nine tenths of it or, for a limit over
    // 100 MiB, past 10 MiB short of it, and over its limit past the limit
    // itself: as coins come in, it goes from OK to LARGE to CRITICAL. The
    // node's own limit, 440 MiB, is far off; emptied, the cache is back
    // under its limit.
    FLOW_CHECK_EQUAL(LargeCoinsCacheThreshold(0), int64_t{0});
    FLOW_CHECK_EQUAL(LargeCoinsCacheThreshold(1000), int64_t{900});
    FLOW_CHECK_EQUAL(LargeCoinsCacheThreshold(int64_t{100} << 20), int64_t{90} << 20);
    FLOW_CHECK_EQUAL(LargeCoinsCacheThreshold(int64_t{200} << 20), int64_t{190} << 20);
    MockClock clock;
    TestNode node{"flush_cache_size_state"};
    LOCK(cs_main);
    Chainstate& chainstate = node.Active();
    CoinsViewCache& cache = chainstate.CoinsTip();
    const auto usage = [&] { return static_cast<int64_t>(cache.DynamicMemoryUsage()); };
    const auto state = [&](int64_t limit) { return chainstate.GetCoinsCacheSizeState(static_cast<size_t>(limit)); };
    constexpr int64_t LIMIT{int64_t{64} << 10};
    uint32_t n = 0;
    while (usage() <= LargeCoinsCacheThreshold(LIMIT)) {
        FLOW_CHECK(state(LIMIT) == CoinsCacheSizeState::OK);
        AddTestCoin(cache, n++);
    }
    while (usage() <= LIMIT) {
        FLOW_CHECK(state(LIMIT) == CoinsCacheSizeState::LARGE);
        AddTestCoin(cache, n++);
    }
    FLOW_CHECK(state(LIMIT) == CoinsCacheSizeState::CRITICAL);
    FLOW_CHECK(chainstate.GetCoinsCacheSizeState() == CoinsCacheSizeState::OK);
    // A cache at its limit is near it, not over it; one at the threshold is
    // not near it.
    const int64_t used = usage();
    FLOW_CHECK(state(used) == CoinsCacheSizeState::LARGE);
    FLOW_CHECK(state(used - 1) == CoinsCacheSizeState::CRITICAL);
    const int64_t at_threshold = (used * 10 + 8) / 9;
    FLOW_CHECK_EQUAL(LargeCoinsCacheThreshold(at_threshold), used);
    FLOW_CHECK(state(at_threshold) == CoinsCacheSizeState::OK);
    FLOW_CHECK(state(at_threshold - 1) == CoinsCacheSizeState::LARGE);
    cache.Flush();
    FLOW_CHECK(state(LIMIT) == CoinsCacheSizeState::OK);
}

FLOW_TEST(validation_flush, modes)
{
    // NONE writes nothing, nor do IF_NEEDED with the cache of the UTXO set
    // under its limit and PERIODIC before its time, nor does taking blocks
    // in: a crash loses the blocks taken in since the first start, which
    // the node, started again at the genesis block, has never heard of.
    // ForceFlushStateToDisk writes the block index and the UTXO set, keeping
    // the cache (FORCE_SYNC) or emptying it (FORCE_FLUSH): the node starts
    // again at the block written either way, without the blocks after it.
    MockClock clock;
    TestNode node{"flush_modes"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 4, 0x01);
    node.ProcessAll({a[0], a[1]});
    for (const FlushStateMode mode : {FlushStateMode::NONE, FlushStateMode::IF_NEEDED, FlushStateMode::PERIODIC}) {
        node.Active().FlushStateToDisk(mode);
    }
    FLOW_CHECK(node.DatabaseBlock().IsNull());
    node.Crash();
    node.Start();
    FLOW_CHECK(node.IsTip(Genesis()) && node.Index(a[0]) == nullptr);

    node.ProcessAll({a[0], a[1]});
    FLOW_CHECK_EQUAL(WITH_LOCK(cs_main, return node.Active().CoinsTip().GetCacheSize()), size_t{2});
    node.Active().ForceFlushStateToDisk(/*wipe_cache=*/false);
    FLOW_CHECK(node.DatabaseBlock() == Hash(a[1]));
    FLOW_CHECK_EQUAL(WITH_LOCK(cs_main, return node.Active().CoinsTip().GetCacheSize()), size_t{2});
    FLOW_CHECK(node.Process(a[2]));
    node.Crash();
    node.Start();
    FLOW_CHECK(node.IsTip(a[1]) && node.Index(a[2]) == nullptr && node.UtxoSetIsTheChains());

    node.ProcessAll({a[2], a[3]});
    node.Active().ForceFlushStateToDisk();
    FLOW_CHECK(node.DatabaseBlock() == Hash(a[3]));
    FLOW_CHECK_EQUAL(WITH_LOCK(cs_main, return node.Active().CoinsTip().GetCacheSize()), size_t{0});
    node.Crash();
    node.Start();
    FLOW_CHECK(node.IsTip(a[3]) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_flush, if_needed)
{
    // With no memory for the cache of the UTXO set, over its limit once it
    // holds anything, each block connected or taken off is written, with
    // the block index, and the cache emptied: a crash loses nothing. A
    // reorganization cut short by a block damaged on disk leaves the UTXO
    // set's database where it got to: at the fork when the branch's first
    // block is damaged, and at that block when the second is. With the disk
    // put right, the reorganization ends.
    MockClock clock;
    TestNode node{"flush_if_needed", {.cache_sizes = CoinsCache(0)}};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 3, 0x01);
    for (const Block& block : a) {
        FLOW_CHECK(node.Process(block) && node.DatabaseBlock() == Hash(block));
        FLOW_CHECK_EQUAL(WITH_LOCK(cs_main, return node.Active().CoinsTip().GetCacheSize()), size_t{0});
    }
    node.Crash();
    node.Start();
    FLOW_CHECK(node.IsTip(a[2]) && node.UtxoSetIsTheChains());
    const std::vector<Block> b = MineChain(a[0].header, 2, 3, 0x02);
    FLOW_CHECK(node.Process(b[0]) && node.Process(b[1]) && node.IsTip(a[2]));
    DamageOnDisk(node, b[0], 0x02);
    FLOW_CHECK_THROWS(node.Process(b[2]), node::BlockFileError);
    FLOW_CHECK(node.IsTip(a[0]) && node.DatabaseBlock() == Hash(a[0]));
    DamageOnDisk(node, b[0], 0x02);
    DamageOnDisk(node, b[1], 0x02);
    FLOW_CHECK_THROWS(node.Active().ActivateBestChain(), node::BlockFileError);
    FLOW_CHECK(node.IsTip(b[0]) && node.DatabaseBlock() == Hash(b[0]));
    DamageOnDisk(node, b[1], 0x02);
    node.Active().ActivateBestChain();
    FLOW_CHECK(node.IsTip(b[2]) && node.DatabaseBlock() == Hash(b[2]) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_flush, periodic)
{
    // ActivateBestChain writes the block index and the UTXO set, keeping
    // the cache, once the time set for it has come: a time drawn at random
    // from 50 to 70 minutes after the last write, or after the first call
    // of FlushStateToDisk. In each of eight rounds, a block taken in a
    // second before 50 minutes are up is not written; one taken in a second
    // after is only when the time drawn falls in the first second, as it
    // does in one round in 1200, so not in all eight; and one taken in at 70
    // minutes is. A reorganization cut short after the time has come writes
    // nothing: ConnectTip and DisconnectTip write only for a cache over its
    // limit.
    MockClock clock;
    TestNode node{"flush_periodic"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 24, 0x01);
    size_t taken = 0;
    uint256 written;
    // Take the next block of a in; whether it was written.
    const auto take = [&] {
        FLOW_CHECK(node.Process(a[taken]));
        const uint256 database_block = node.DatabaseBlock();
        const bool write = database_block == Hash(a[taken++]);
        FLOW_CHECK(write || database_block == written);
        if (write) written = database_block;
        return write;
    };
    size_t early = 0;
    for (int round = 0; round < 8; ++round) {
        clock.Advance(50min - 1s);
        FLOW_CHECK(!take());
        clock.Advance(2s);
        if (take()) {
            ++early;
        } else {
            clock.Advance(20min - 1s);
            FLOW_CHECK(take());
        }
        FLOW_CHECK_EQUAL(WITH_LOCK(cs_main, return node.Active().CoinsTip().GetCacheSize()), taken);
    }
    FLOW_CHECK(early < 8);
    // A branch of more work from two blocks below the tip, its second block
    // damaged on disk.
    const std::vector<Block> b = MineChain(a[taken - 3].header, static_cast<int>(taken) - 1, 3, 0x02);
    FLOW_CHECK(node.Process(b[0]) && node.Process(b[1]) && node.IsTip(a[taken - 1]));
    DamageOnDisk(node, b[1], 0x02);
    clock.Advance(70min);
    FLOW_CHECK_THROWS(node.Process(b[2]), node::BlockFileError);
    FLOW_CHECK(node.IsTip(b[0]) && node.DatabaseBlock() == written);
}

FLOW_TEST(validation_flush, large_cache)
{
    // With the cache of the UTXO set near its limit, PERIODIC writes and
    // empties it before the time set for it, while IF_NEEDED waits until
    // the cache is over its limit. NONE writes nothing even then. The coins
    // added are bounded, as in Bitcoin Core's test, so that a cache that
    // never gets there fails the test rather than fill the memory.
    MockClock clock;
    TestNode node{"flush_large_cache", {.cache_sizes = CoinsCache(size_t{64} << 10)}};
    LOCK(cs_main);
    Chainstate& chainstate = node.Active();
    constexpr uint32_t MAX_COINS{10'000};
    uint32_t n = 0;
    while (n < MAX_COINS && chainstate.GetCoinsCacheSizeState() == CoinsCacheSizeState::OK) {
        AddTestCoin(chainstate.CoinsTip(), n++);
    }
    FLOW_CHECK(chainstate.GetCoinsCacheSizeState() == CoinsCacheSizeState::LARGE);
    chainstate.FlushStateToDisk(FlushStateMode::IF_NEEDED);
    FLOW_CHECK(chainstate.CoinsDB().GetBestBlock().IsNull());
    FLOW_CHECK_EQUAL(chainstate.CoinsTip().GetCacheSize(), size_t{n});
    chainstate.FlushStateToDisk(FlushStateMode::PERIODIC);
    FLOW_CHECK(chainstate.CoinsDB().GetBestBlock() == Hash(Genesis()));
    FLOW_CHECK_EQUAL(chainstate.CoinsTip().GetCacheSize(), size_t{0});
    const uint32_t written = n;
    while (n < 2 * MAX_COINS && chainstate.GetCoinsCacheSizeState() != CoinsCacheSizeState::CRITICAL) {
        AddTestCoin(chainstate.CoinsTip(), n++);
    }
    FLOW_CHECK(chainstate.GetCoinsCacheSizeState() == CoinsCacheSizeState::CRITICAL);
    chainstate.FlushStateToDisk(FlushStateMode::NONE);
    FLOW_CHECK_EQUAL(chainstate.CoinsTip().GetCacheSize(), size_t{n - written});
    chainstate.FlushStateToDisk(FlushStateMode::IF_NEEDED);
    FLOW_CHECK_EQUAL(chainstate.CoinsTip().GetCacheSize(), size_t{0});
    FLOW_CHECK(chainstate.CoinsDB().HaveCoin(OutPoint{TxidFrom(0x77), n - 1}));
}

FLOW_TEST(validation_flush, restart)
{
    // A node stopped, which writes everything, starts again at its tip with
    // its UTXO set, the tip the one candidate. The tip and its ancestors get
    // SEQ_ID_BEST_CHAIN_FROM_DISK and the other blocks
    // SEQ_ID_INIT_FROM_DISK, so that the tip stays ahead of the seven blocks
    // of as much work that came after it, whatever order the block index
    // loads them in. LoadChainTip, called again at the tip, changes nothing.
    MockClock clock;
    TestNode node{"flush_restart"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 3, 0x01);
    node.ProcessAll(a);
    std::vector<Block> twins;
    for (uint8_t tag = 0x10; tag < 0x17; ++tag) twins.push_back(Mine(a[1].header, 3, tag));
    node.ProcessAll(twins);
    const Coins coins = node.UtxoSet();
    node.Restart();
    FLOW_CHECK(node.IsTip(a[2]) && node.UtxoSet() == coins && node.UtxoSetIsTheChains());
    {
        LOCK(cs_main);
        const auto& candidates = node.Active().Candidates();
        FLOW_CHECK(candidates.size() == 1 && *candidates.begin() == node.Index(a[2]));
        for (const BlockIndex* block = node.Tip(); block != nullptr; block = block->pprev) {
            FLOW_CHECK_EQUAL(block->sequence_id, SEQ_ID_BEST_CHAIN_FROM_DISK);
        }
        for (const Block& twin : twins) FLOW_CHECK_EQUAL(node.Index(twin)->sequence_id, SEQ_ID_INIT_FROM_DISK);
    }
    FLOW_CHECK(!Aborts([&] {
        LOCK(cs_main);
        if (!node.Active().LoadChainTip()) std::abort();
    }));
}

FLOW_TEST(validation_flush, candidates)
{
    // At the start, the candidates are the tip and the blocks of at least
    // as much work that could follow it: not blocks that failed, nor
    // headers without their blocks, nor a block whose parent the node
    // lacks, which it connects once the parent comes.
    MockClock clock;
    TestNode node{"flush_candidates"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 3, 0x01);
    node.ProcessAll(a);
    std::vector<Block> failed{Mine(a[0].header, 2, 0x02)};
    failed.push_back(Mine(failed[0].header, 3, 0x02, {}, 50 * COIN + 1));
    failed.push_back(Mine(failed[1].header, 4, 0x02));
    node.ProcessAll(failed);
    FLOW_CHECK(node.IsTip(a[2]) && Failed(node.Index(failed[1])) && Failed(node.Index(failed[2])));
    const std::vector<Block> headers = MineChain(a[2].header, 4, 2, 0x03);
    const std::vector<Block> unlinked = MineChain(a[2].header, 4, 2, 0x04);
    BlockValidationState state;
    FLOW_CHECK(node.Chainman().ProcessNewBlockHeaders(HeadersOf(headers), true, state));
    FLOW_CHECK(node.Chainman().ProcessNewBlockHeaders(HeadersOf(unlinked), true, state));
    FLOW_CHECK(node.Process(unlinked[1]) && node.IsTip(a[2]));
    node.Stop();
    node.Load();
    {
        LOCK(cs_main);
        const auto& candidates = node.Active().Candidates();
        FLOW_CHECK(candidates.size() == 1 && *candidates.begin() == node.Index(a[2]));
    }
    node.Active().ActivateBestChain();
    FLOW_CHECK(node.IsTip(a[2]));
    FLOW_CHECK(node.Process(unlinked[0]) && node.IsTip(unlinked[1]) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_flush, crash_during_flush)
{
    // A crash in the middle of writing the UTXO set, after the block index:
    // the database stands at no block, with one change of the blocks since
    // the last write, and the node, started again, rolls those blocks
    // forward over it (ReplayBlocks), back at the tip. They spend four coins
    // written before, which connecting them again from the genesis block
    // would leave behind.
    MockClock clock;
    bool crash = false;
    const auto cut = [&] {
        if (crash) throw CutShort{};
    };
    TestNode node{"flush_crash_during", {.coins_db = {.batch_write_bytes = 1, .after_partial_write = cut}}};
    const std::vector<Block> base = MineChain(Genesis().header, 1, 103, 0x01);
    node.ProcessAll(base);
    node.Active().ForceFlushStateToDisk();
    std::vector<TransactionRef> spends;
    for (uint8_t i = 0; i < 4; ++i) spends.push_back(Spend(CoinbaseOutput(base[i]), 49 * COIN, 0x10 + i));
    const Block a = Mine(base.back().header, 104, 0x02, {spends[0], spends[1]});
    const Block b = Mine(a.header, 105, 0x03, {spends[2], spends[3], Spend(FirstOutput(spends[0]), 48 * COIN, 0x20)});
    node.ProcessAll({a, b});
    crash = true;
    FLOW_CHECK_THROWS(node.Active().ForceFlushStateToDisk(), CutShort);
    crash = false;
    FLOW_CHECK(node.DatabaseBlock().IsNull());
    const std::vector<uint256> heads{Hash(b), Hash(base.back())};
    FLOW_CHECK(WITH_LOCK(cs_main, return node.Active().CoinsDB().GetHeadBlocks()) == heads);
    node.Crash();
    node.Start();
    FLOW_CHECK(node.IsTip(b) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_flush, crash_after_index_write)
{
    // A crash after the block index is written but before the UTXO set is:
    // the node starts again at the block the UTXO set stands at, with the
    // blocks past it as candidates, and connects them.
    MockClock clock;
    TestNode node{"flush_crash_after_index"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 5, 0x01);
    node.ProcessAll({a[0], a[1]});
    node.Active().ForceFlushStateToDisk();
    node.ProcessAll({a[2], a[3], a[4]});
    WITH_LOCK(cs_main, node.Blockman().WriteBlockIndexDB());
    node.Crash();
    node.Load();
    FLOW_CHECK(node.IsTip(a[1]));
    {
        LOCK(cs_main);
        const auto& candidates = node.Active().Candidates();
        const std::set<const BlockIndex*> expected{node.Index(a[1]), node.Index(a[2]), node.Index(a[3]),
                                                   node.Index(a[4])};
        FLOW_CHECK(std::set<const BlockIndex*>(candidates.begin(), candidates.end()) == expected);
    }
    node.Active().ActivateBestChain();
    FLOW_CHECK(node.IsTip(a[4]) && node.UtxoSetIsTheChains());
}

FLOW_TEST(validation_flush, load_fails)
{
    // A UTXO set that stands at a block the block index does not hold, as
    // when the block index was lost, cannot be started from: DBError.
    MockClock clock;
    TestNode node{"flush_load_fails"};
    node.ProcessAll(MineChain(Genesis().header, 1, 2, 0x01));
    node.Stop();
    FLOW_CHECK(std::filesystem::remove_all(node.BlocksDir() / "index") > 0);
    FLOW_CHECK_THROWS(node.Start(), DBError);
}
