// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// ReplayBlocks tests (validation.h), on mined regtest blocks kept in a block
// manager with their undo data: a coins database whose flush was cut short,
// at every point it can be, moving forward, through a reorganization, back,
// from the genesis block and from nothing, brought to exactly the UTXO set
// of the block it moved to, with no FRESH coin sent over one the database
// holds; a replay cut short in turn and run again; a database at a block,
// left alone; and each failure: heads that are not two, a head block the
// block index does not hold, a block that is not on disk, and undo data that
// does not fit its block.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/tempdir.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <flatfile.h>
#include <kernel/chainparams.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <txdb.h>
#include <uint256.h>
#include <undo.h>
#include <validation.h>

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

const ChainParams& RegTest()
{
    static const std::unique_ptr<const ChainParams> params = ChainParams::RegTest();
    return *params;
}

using Coins = std::map<OutPoint, Coin>;

/** A cache whose unspent coins a test can read. */
class TestCache : public CoinsViewCache
{
public:
    explicit TestCache(CoinsView* base) : CoinsViewCache{base, true} {}

    Coins Unspent() const
    {
        Coins coins;
        for (const auto& [outpoint, entry] : m_coins) {
            if (!entry.coin.IsSpent()) coins.emplace(outpoint, entry.coin);
        }
        return coins;
    }
};

OutPoint Out(const TransactionRef& tx) { return OutPoint{tx->GetTxid(), 0}; }

/**
 * Regtest blocks kept in a block manager with their undo data, as a node
 * keeps the blocks it connected, and the UTXO set after each. Every output
 * pays to a v5 program, which any witness spends.
 */
class Blocks
{
public:
    explicit Blocks(const std::string& dir) : m_manager{RegTest(), {.blocks_dir = dir}}
    {
        LOCK(cs_main);
        const Block& genesis = RegTest().GenesisBlock();
        BlockIndex& index = *m_manager.AddToBlockIndex(genesis.header, m_best_header);
        Store(genesis, index);
        m_utxo.emplace(&index, Coins{}); // the genesis block's coinbase is never spent
        m_genesis = &index;
    }

    node::BlockManager& Manager() { return m_manager; }
    const BlockIndex& Genesis() const { return *m_genesis; }
    /** The UTXO set after block. */
    const Coins& Utxo(const BlockIndex& block) const { return m_utxo.at(&block); }
    /** The coinbase's output of block. */
    OutPoint CoinbaseOut(const BlockIndex& block) const { return m_coinbase_out.at(&block); }

    /** A payment of the coins at prevouts to a program of tag, worth 1 FLC
     *  less than they are. */
    TransactionRef Pay(const std::vector<OutPoint>& prevouts, uint8_t tag)
    {
        MutableTransaction tx;
        Amount value{-COIN};
        for (const OutPoint& prevout : prevouts) {
            TxIn& input = tx.inputs.emplace_back();
            input.prevout = prevout;
            input.witness = {Hex("deadbeef")};
            value += m_values.at(prevout);
        }
        tx.outputs = {TxOut{value, Program{5, Run(tag, 32)}}};
        TransactionRef ref = MakeTransactionRef(std::move(tx));
        m_values.emplace(Out(ref), ref->outputs[0].amount);
        return ref;
    }

    /** A block on parent, holding a coinbase that pays the subsidy to a
     *  program of tag, which tells blocks at one height apart, and then txs,
     *  mined. */
    Block Mine(const BlockIndex& parent, uint8_t tag, std::vector<TransactionRef> txs = {}) const
    {
        Block block;
        block.header.version = 1;
        block.header.prev_hash = parent.GetBlockHash();
        block.header.time = parent.time + 600;
        block.header.bits = parent.bits;
        MutableTransaction coinbase;
        coinbase.inputs.resize(1); // the null outpoint
        coinbase.locktime = static_cast<uint64_t>(parent.height + 1);
        coinbase.outputs = {TxOut{50 * COIN, Program{5, Run(tag, 32)}}};
        block.transactions.push_back(MakeTransactionRef(std::move(coinbase)));
        for (TransactionRef& tx : txs) block.transactions.push_back(std::move(tx));
        block.header.merkle_root = BlockMerkleRoot(block);
        while (!CheckProofOfWork(block.header.GetHash(), block.header.bits, RegTest().GetConsensus())) {
            ++block.header.nonce;
        }
        return block;
    }

    /** The block Mine gives, connected to its parent's UTXO set and stored
     *  with its undo data; with wrong_undo, the undo data of one transaction
     *  more. */
    const BlockIndex& Add(const BlockIndex& parent, uint8_t tag, std::vector<TransactionRef> txs = {},
                          bool wrong_undo = false)
    {
        LOCK(cs_main);
        const Block block = Mine(parent, tag, std::move(txs));
        BlockIndex& index = AddHeader(block.header);
        Store(block, index);
        CoinsView nothing;
        TestCache cache{&nothing};
        for (const auto& [outpoint, coin] : Utxo(parent)) cache.AddCoin(outpoint, Coin{coin});
        cache.SetBestBlock(parent.GetBlockHash());
        BlockUndo undo;
        BlockValidationState state;
        FLOW_CHECK(ConnectBlock(block, index, cache, undo, RegTest().GetConsensus(), state));
        if (wrong_undo) undo.txundo.emplace_back();
        m_manager.WriteBlockUndo(undo, index);
        m_utxo[&index] = cache.Unspent();
        m_coinbase_out[&index] = Out(block.transactions[0]);
        m_values.emplace(Out(block.transactions[0]), block.transactions[0]->outputs[0].amount);
        return index;
    }

    /** header in the block index, with nothing on disk. */
    BlockIndex& AddHeader(const BlockHeader& header)
    {
        LOCK(cs_main);
        return *m_manager.AddToBlockIndex(header, m_best_header);
    }

    /** Move cache from block from, or from no block, to block to, as a node
     *  does: take the blocks of from's branch back off down to the last block
     *  the two share, and connect those of to's branch. */
    void Move(CoinsViewCache& cache, const BlockIndex* from, const BlockIndex& to)
    {
        const BlockIndex* fork = from != nullptr ? LastCommonAncestor(*from, to) : nullptr;
        for (const BlockIndex* index = from; index != fork; index = index->pprev) {
            const Block block = m_manager.ReadBlock(*index);
            const BlockUndo undo = m_manager.ReadBlockUndo(*index);
            FLOW_CHECK(DisconnectBlock(block, *index, undo, cache) == DisconnectResult::OK);
        }
        for (int height = fork != nullptr ? fork->height + 1 : 0; height <= to.height; ++height) {
            const BlockIndex& index = *to.GetAncestor(height);
            BlockUndo undo;
            BlockValidationState state;
            FLOW_CHECK(ConnectBlock(m_manager.ReadBlock(index), index, cache, undo, RegTest().GetConsensus(), state));
        }
    }

private:
    void Store(const Block& block, BlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        const FlatFilePos pos = m_manager.WriteBlock(block, index.height);
        index.file = pos.file;
        index.data_pos = pos.pos;
        index.status |= BLOCK_HAVE_DATA;
    }

    node::BlockManager m_manager;
    BlockIndex* m_best_header{nullptr};
    const BlockIndex* m_genesis{nullptr};
    std::map<const BlockIndex*, Coins> m_utxo;
    std::map<const BlockIndex*, OutPoint> m_coinbase_out;
    /** The value of every output made, on any branch. */
    std::map<OutPoint, Amount> m_values;
};

/**
 * The blocks the tests replay: 100 blocks of coinbases alone, whose
 * coinbases can be spent from block 101 on; 101, holding a payment and a
 * payment of that; 102, the fork; and on it branch X, 103 to 106, and branch
 * Y, 103 to 107. Both branches spend some coins, each in its own block, and
 * some coins one branch alone; on each, a block spends a coin an earlier block
 * of the branch made, and another a coin made before the fork. The last
 * block of Y holds a payment of two coins, the second made before the fork.
 */
struct Tree {
    const BlockIndex* at_100{nullptr};
    const BlockIndex* fork{nullptr};
    const BlockIndex* x{nullptr};
    const BlockIndex* y{nullptr};

    explicit Tree(Blocks& blocks)
    {
        const BlockIndex* tip = &blocks.Genesis();
        for (int height = 1; height <= 100; ++height) tip = &blocks.Add(*tip, 0x10);
        at_100 = tip;
        const auto coinbase = [&](int height) { return blocks.CoinbaseOut(*at_100->GetAncestor(height)); };
        const TransactionRef p1 = blocks.Pay({coinbase(1)}, 0x10);
        const TransactionRef q1 = blocks.Pay({Out(p1)}, 0x10);
        const BlockIndex& at_101 = blocks.Add(*at_100, 0x10, {p1, q1});
        const TransactionRef p2 = blocks.Pay({coinbase(2)}, 0x10);
        fork = &blocks.Add(at_101, 0x10, {p2});

        const TransactionRef x3 = blocks.Pay({coinbase(3)}, 0xA0);
        x = &blocks.Add(*fork, 0xA0, {x3, blocks.Pay({Out(q1)}, 0xA0)});
        x = &blocks.Add(*x, 0xA0, {blocks.Pay({coinbase(4)}, 0xA0), blocks.Pay({Out(x3)}, 0xA0)});
        x = &blocks.Add(*x, 0xA0, {blocks.Pay({coinbase(5)}, 0xA0), blocks.Pay({Out(p2)}, 0xA0)});
        x = &blocks.Add(*x, 0xA0, {blocks.Pay({coinbase(6)}, 0xA0)});

        const TransactionRef y3 = blocks.Pay({coinbase(3)}, 0xB0);
        y = &blocks.Add(*fork, 0xB0, {y3, blocks.Pay({Out(p2)}, 0xB0)});
        y = &blocks.Add(*y, 0xB0, {blocks.Pay({coinbase(4)}, 0xB0), blocks.Pay({Out(y3)}, 0xB0)});
        y = &blocks.Add(*y, 0xB0, {blocks.Pay({Out(q1)}, 0xB0)});
        const TransactionRef y6 = blocks.Pay({coinbase(6)}, 0xB0);
        y = &blocks.Add(*y, 0xB0, {y6});
        y = &blocks.Add(*y, 0xB0, {blocks.Pay({Out(y6), coinbase(7)}, 0xB0)});
    }
};

/** Thrown from after_partial_write to cut a flush short. */
struct Crash {};

/** A coins database in a directory of its own, written a coin per batch, so
 *  that a flush can be cut short after any coin. */
class Database
{
public:
    Database()
        : m_db{m_dir.Path(), DBWrapper::Options{},
               CoinsViewDB::Options{.batch_write_bytes = 0, .after_partial_write = [this] {
                                        if (m_cut-- == 0) throw Crash{};
                                    }}}
    {
    }

    CoinsViewDB& View() { return m_db; }

    /** Cut flushes short after `batches` more batches; -1 for never. */
    void CutAfter(int batches) { m_cut = batches; }

    /** Hold exactly coins, at block. */
    void Write(const Coins& coins, const uint256& block)
    {
        CoinsViewCache cache{&m_db};
        for (const auto& [outpoint, coin] : coins) cache.AddCoin(outpoint, Coin{coin});
        cache.SetBestBlock(block);
        cache.Flush();
    }

    /** Every coin the database holds. */
    Coins ReadAll() const
    {
        Coins coins;
        for (CoinsViewDBCursor cursor = m_db.Cursor(); cursor.Valid(); cursor.Next()) {
            coins.emplace(cursor.Key(), cursor.Value());
        }
        return coins;
    }

private:
    TempDir m_dir{"validation_replay"};
    int m_cut{-1};
    CoinsViewDB m_db;
};

/** Whether db's flush from block from, or from no block, to block to, made
 *  in a cache over it, is cut short after `batches` batches; a cut that
 *  comes too late lets the flush finish. */
bool CutShort(Blocks& blocks, Database& db, const BlockIndex* from, const BlockIndex& to, int batches)
{
    if (from != nullptr) db.Write(blocks.Utxo(*from), from->GetBlockHash());
    CoinsViewCache cache{&db.View()};
    blocks.Move(cache, from, to);
    db.CutAfter(batches);
    bool crashed = false;
    try {
        cache.Flush();
    } catch (const Crash&) {
        crashed = true;
    }
    db.CutAfter(-1);
    return crashed;
}

/** The database as ReplayBlocks sees it, counting the coins a flush sends
 *  FRESH where the database holds a coin, which a cache must never do: a
 *  spend of such a coin would be forgotten, and the coin come back. */
class FreshCheck : public CoinsViewBacked
{
public:
    explicit FreshCheck(CoinsViewDB& db) : CoinsViewBacked{&db} {}

    void BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase) override
    {
        for (const auto& [outpoint, entry] : coins) {
            if (entry.IsDirty() && entry.IsFresh() && m_base->HaveCoin(outpoint)) ++violations;
        }
        CoinsViewBacked::BatchWrite(coins, best_block, erase);
    }

    int violations{0};
};

/** Replay db, and whether its flush sent no FRESH coin over one it held. */
bool Replay(Database& db, const node::BlockManager& blockman)
{
    FreshCheck view{db.View()};
    ReplayBlocks(view, blockman);
    return view.violations == 0;
}

/** Whether db holds exactly the UTXO set of block, at it. */
bool AtBlock(Blocks& blocks, Database& db, const BlockIndex& block)
{
    return db.View().GetBestBlock() == block.GetBlockHash() && db.View().GetHeadBlocks().empty() &&
           db.ReadAll() == blocks.Utxo(block);
}

/** Cut a flush from block from, or from no block, to block to short at every
 *  point it can be, and replay: the database ends at to. The number of
 *  points, one per coin the flush writes, each of which but the last leaves
 *  coins of both blocks. */
int ReplayEveryCut(Blocks& blocks, const BlockIndex* from, const BlockIndex& to)
{
    const Coins before = from != nullptr ? blocks.Utxo(*from) : Coins{};
    const std::vector<uint256> heads{to.GetBlockHash(), from != nullptr ? from->GetBlockHash() : uint256{}};
    int cuts = 0;
    int mixed = 0;
    for (;; ++cuts) {
        Database db;
        if (!CutShort(blocks, db, from, to, cuts)) break;
        FLOW_CHECK(db.View().GetBestBlock().IsNull() && db.View().GetHeadBlocks() == heads);
        const Coins coins = db.ReadAll();
        if (coins != before && coins != blocks.Utxo(to)) ++mixed;
        FLOW_CHECK(Replay(db, blocks.Manager()));
        FLOW_CHECK(AtBlock(blocks, db, to));
    }
    FLOW_CHECK_EQUAL(mixed + 1, cuts);
    return cuts;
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

/** A view that names the heads it is given. */
class HeadsView : public CoinsView
{
public:
    explicit HeadsView(std::vector<uint256> heads) : m_heads{std::move(heads)} {}
    std::vector<uint256> GetHeadBlocks() const override { return m_heads; }

private:
    std::vector<uint256> m_heads;
};

} // namespace

FLOW_TEST(validation_replay, forward)
{
    // From the fork to the tip of X, and from block 100 to the tip of Y,
    // through block 101's payment of a payment.
    const TempDir dir{"validation_replay_forward"};
    Blocks blocks{dir.Path()};
    const Tree tree{blocks};
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, tree.fork, *tree.x), 16);
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, tree.at_100, *tree.y), 18);
}

FLOW_TEST(validation_replay, reorganization)
{
    // From the tip of X to the tip of Y and back: the blocks of one branch
    // are taken back off, those of the other rolled forward.
    const TempDir dir{"validation_replay_reorganization"};
    Blocks blocks{dir.Path()};
    const Tree tree{blocks};
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, tree.x, *tree.y), 22);
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, tree.y, *tree.x), 22);
}

FLOW_TEST(validation_replay, back)
{
    // From the tip of X back to the fork, and from the tip of Y back to
    // block 105 of Y: blocks are only taken back off.
    const TempDir dir{"validation_replay_back"};
    Blocks blocks{dir.Path()};
    const Tree tree{blocks};
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, tree.x, *tree.fork), 16);
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, tree.y, *tree.y->GetAncestor(105)), 5);
}

FLOW_TEST(validation_replay, first_flush)
{
    // A new database's first flush names no block it moved from, and one at
    // the genesis block shares no other with the block it moves to: either
    // way the blocks are rolled forward from the one after the genesis block,
    // whose coinbase stays out of the UTXO set.
    const TempDir dir{"validation_replay_first"};
    Blocks blocks{dir.Path()};
    const BlockIndex* tip = &blocks.Genesis();
    for (int height = 1; height <= 20; ++height) tip = &blocks.Add(*tip, 0x10);
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, nullptr, *tip), 20);
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, &blocks.Genesis(), *tip), 20);
    // A flush of one coin is cut short with the coin written and the
    // database not yet marked at the block: the replay adds it over itself.
    FLOW_CHECK_EQUAL(ReplayEveryCut(blocks, nullptr, *tip->GetAncestor(1)), 1);
}

FLOW_TEST(validation_replay, replay_cut_short)
{
    // A replay cut short leaves the database naming the same two blocks, and
    // the next replay finishes the work, however far the first one got. The
    // flush from X to Y is cut after 8 of its 22 coins, so the replay writes
    // at least the other 14.
    const TempDir dir{"validation_replay_again"};
    Blocks blocks{dir.Path()};
    const Tree tree{blocks};
    const std::vector<uint256> heads{tree.y->GetBlockHash(), tree.x->GetBlockHash()};
    int cuts = 0;
    for (;; ++cuts) {
        Database db;
        FLOW_CHECK(CutShort(blocks, db, tree.x, *tree.y, 7));
        db.CutAfter(cuts);
        bool crashed = false;
        try {
            ReplayBlocks(db.View(), blocks.Manager());
        } catch (const Crash&) {
            crashed = true;
        }
        db.CutAfter(-1);
        if (!crashed) {
            FLOW_CHECK(AtBlock(blocks, db, *tree.y));
            break;
        }
        FLOW_CHECK(db.View().GetBestBlock().IsNull() && db.View().GetHeadBlocks() == heads);
        FLOW_CHECK(Replay(db, blocks.Manager()));
        FLOW_CHECK(AtBlock(blocks, db, *tree.y));
    }
    FLOW_CHECK(cuts >= 14);
}

FLOW_TEST(validation_replay, nothing_to_replay)
{
    // A database at a block, and a new one, name no heads: ReplayBlocks
    // leaves them alone and looks at no block, not even in an empty index.
    const TempDir dir{"validation_replay_nothing"};
    Blocks blocks{dir.Path()};
    const Tree tree{blocks};
    const TempDir empty_dir{"validation_replay_empty"};
    const node::BlockManager empty{RegTest(), {.blocks_dir = empty_dir.Path()}};
    Database db;
    db.Write(blocks.Utxo(*tree.x), tree.x->GetBlockHash());
    ReplayBlocks(db.View(), empty);
    FLOW_CHECK(AtBlock(blocks, db, *tree.x));
    Database fresh;
    ReplayBlocks(fresh.View(), empty);
    FLOW_CHECK(fresh.View().GetBestBlock().IsNull() && fresh.ReadAll().empty());
}

FLOW_TEST(validation_replay, failures)
{
    // Each failure throws and leaves the database as it was, to be replayed
    // once the block index or the block files are put right.
    const TempDir dir{"validation_replay_failures"};
    Blocks blocks{dir.Path()};
    const Tree tree{blocks};
    node::BlockManager& manager = blocks.Manager();

    // Heads that are not two.
    for (const size_t count : {1u, 3u}) {
        HeadsView view{std::vector<uint256>(count, tree.x->GetBlockHash())};
        FLOW_CHECK(FailsFor<DBError>([&] { ReplayBlocks(view, manager); }, "not two"));
    }

    // A head block the block index does not hold, either one.
    const Coin coin{TxOut{COIN, Program{5, Run(0x55, 32)}}, 1, false};
    const auto cut_short = [&](Database& db, const uint256& from, const uint256& to) {
        db.Write({}, from);
        CoinsViewCache cache{&db.View()};
        cache.AddCoin(OutPoint{TxidFrom(0x55), 0}, Coin{coin});
        cache.SetBestBlock(to);
        db.CutAfter(0);
        FLOW_CHECK_THROWS(cache.Flush(), Crash);
        db.CutAfter(-1);
    };
    const uint256 unknown = HashFrom(0x77);
    {
        Database db;
        cut_short(db, tree.fork->GetBlockHash(), unknown);
        FLOW_CHECK(FailsFor<DBError>([&] { ReplayBlocks(db.View(), manager); }, "moved to, " + unknown.ToHex()));
        const std::vector<uint256> heads{unknown, tree.fork->GetBlockHash()};
        FLOW_CHECK(db.View().GetHeadBlocks() == heads && db.ReadAll().size() == 1);
    }
    {
        Database db;
        cut_short(db, unknown, tree.fork->GetBlockHash());
        FLOW_CHECK(FailsFor<DBError>([&] { ReplayBlocks(db.View(), manager); }, "moved from, " + unknown.ToHex()));
    }

    // A block that is not on disk, to roll forward or to take back off.
    const BlockIndex& bare = blocks.AddHeader(blocks.Mine(*tree.fork, 0xC0).header);
    {
        Database db;
        cut_short(db, tree.fork->GetBlockHash(), bare.GetBlockHash());
        FLOW_CHECK(FailsFor<node::BlockFileError>([&] { ReplayBlocks(db.View(), manager); }, "no record"));
        const std::vector<uint256> heads{bare.GetBlockHash(), tree.fork->GetBlockHash()};
        FLOW_CHECK(db.View().GetHeadBlocks() == heads && db.ReadAll().size() == 1);
    }
    {
        Database db;
        cut_short(db, bare.GetBlockHash(), tree.fork->GetBlockHash());
        FLOW_CHECK(FailsFor<node::BlockFileError>([&] { ReplayBlocks(db.View(), manager); }, "no record"));
    }

    // Undo data that does not fit its block.
    const BlockIndex& wrong = blocks.Add(*tree.fork, 0xD0, {}, /*wrong_undo=*/true);
    {
        Database db;
        cut_short(db, wrong.GetBlockHash(), tree.fork->GetBlockHash());
        FLOW_CHECK(FailsFor<node::BlockFileError>([&] { ReplayBlocks(db.View(), manager); },
                                                  wrong.GetBlockHash().ToHex() + " does not fit it"));
    }
}
