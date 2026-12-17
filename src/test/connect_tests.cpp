// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// ConnectBlock and DisconnectBlock tests (connect.h): a block applied to a
// UTXO set and put back off it with nothing but the undo data, leaving the set
// exactly as it was; a chain of transactions within one block; the coinbase at
// the subsidy and the fees and one over; a witness that does not verify; the
// genesis block, whose coinbase is never spent; undo data that disagrees in
// size; and each UNCLEAN case.

#include <test/util/framework.h>
#include <test/util/primitives.h>

#include <chain.h>
#include <coins.h>
#include <connect.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <undo.h>

#include <cstdint>
#include <map>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

/** A coinbase at height claiming value_out, its locktime the height. */
TransactionRef MakeCoinbase(Amount value_out, uint64_t height)
{
    MutableTransaction tx;
    tx.inputs.resize(1); // the null outpoint
    tx.locktime = height;
    tx.outputs = {TxOut{value_out, Program{0, Run(0x40, 32)}}};
    return MakeTransactionRef(std::move(tx));
}

/** A payment over a v5 output, whose witness can be anything, paying one v5
 *  output so a later transaction in the same block can spend it without a
 *  signature too. */
TransactionRef MakePayment(const OutPoint& prevout, Amount value_out)
{
    MutableTransaction tx;
    TxIn input;
    input.prevout = prevout;
    input.witness = {Hex("deadbeef")};
    tx.inputs.push_back(input);
    tx.outputs = {TxOut{value_out, Program{5, Run(0x60, 32)}}};
    return MakeTransactionRef(std::move(tx));
}

/** An unspent v5 coin at height 0, the kind a payment above spends. */
Coin FundingCoin(Amount amount) { return Coin{TxOut{amount, Program{5, Run(0x40, 32)}}, 0, false}; }

/** A parent and a child block index at height 1, kept under fixed hashes; the
 *  hashes are members, so the indexes' pointers to them stay valid. */
struct IndexPair {
    uint256 parent_hash = HashFrom(0x11);
    uint256 block_hash = HashFrom(0x22);
    BlockIndex parent;
    BlockIndex child;
    IndexPair()
    {
        parent.phash_block = &parent_hash;
        child.phash_block = &block_hash;
        child.pprev = &parent;
        child.height = 1;
    }
    IndexPair(const IndexPair&) = delete;
    IndexPair& operator=(const IndexPair&) = delete;
};

/** A cache whose entries a test can read, to compare the whole UTXO set. */
class TestCache : public CoinsViewCache
{
public:
    explicit TestCache(CoinsView* base) : CoinsViewCache{base, true} {}
    const CoinsMap& Map() const { return m_coins; }
};

std::map<OutPoint, Coin> UnspentCoins(const TestCache& cache)
{
    std::map<OutPoint, Coin> result;
    for (const auto& [outpoint, entry] : cache.Map()) {
        if (!entry.coin.IsSpent()) result.emplace(outpoint, entry.coin);
    }
    return result;
}

} // namespace

FLOW_TEST(connect, connect_disconnect)
{
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const Amount fee = COIN / 2;
    const OutPoint funding{TxidFrom(0x22), 1};
    const Coin funding_coin = FundingCoin(10 * COIN);

    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, Coin{funding_coin});
    IndexPair pair;
    cache.SetBestBlock(pair.parent_hash);
    const auto before = UnspentCoins(cache);

    Block block;
    block.transactions = {MakeCoinbase(50 * COIN + fee, height), MakePayment(funding, 10 * COIN - fee)};
    const OutPoint coinbase_out{block.transactions[0]->GetTxid(), 0};
    const OutPoint change_out{block.transactions[1]->GetTxid(), 0};

    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, pair.child, cache, undo, params, state));
    FLOW_CHECK(!cache.HaveCoin(funding));
    FLOW_CHECK(cache.AccessCoin(coinbase_out) == (Coin{block.transactions[0]->outputs[0], height, true}));
    FLOW_CHECK(cache.AccessCoin(change_out) == (Coin{block.transactions[1]->outputs[0], height, false}));
    FLOW_CHECK_EQUAL(undo.txundo.size(), 1u);
    FLOW_CHECK(undo.txundo[0].prevouts == std::vector<Coin>{funding_coin});
    FLOW_CHECK(cache.GetBestBlock() == pair.block_hash);

    FLOW_CHECK(DisconnectBlock(block, pair.child, undo, cache) == DisconnectResult::OK);
    FLOW_CHECK(UnspentCoins(cache) == before); // the whole set, exactly as it was
    FLOW_CHECK(cache.GetBestBlock() == pair.parent_hash);
}

FLOW_TEST(connect, intra_block_spend)
{
    // A transaction spending an output an earlier one in the same block created
    // sees it, and the fees add up: the coinbase claims the subsidy and the
    // first transaction's fee.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const OutPoint funding{TxidFrom(0x22), 1};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    IndexPair pair;
    cache.SetBestBlock(pair.parent_hash);

    const TransactionRef first = MakePayment(funding, 9 * COIN); // fee COIN
    const OutPoint first_out{first->GetTxid(), 0};
    const TransactionRef second = MakePayment(first_out, 9 * COIN); // fee 0
    Block block;
    block.transactions = {MakeCoinbase(50 * COIN + COIN, height), first, second};

    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, pair.child, cache, undo, params, state));
    FLOW_CHECK_EQUAL(undo.txundo.size(), 2u);
    FLOW_CHECK(DisconnectBlock(block, pair.child, undo, cache) == DisconnectResult::OK);
    FLOW_CHECK(cache.AccessCoin(funding) == FundingCoin(10 * COIN));
    FLOW_CHECK(!cache.HaveCoin(first_out));
}

FLOW_TEST(connect, coinbase_amount)
{
    // The subsidy at height 1 is 50 FLC and the fee is COIN/2. A coinbase
    // claiming exactly that passes; one unit more is refused.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const Amount fee = COIN / 2;
    const OutPoint funding{TxidFrom(0x22), 1};
    for (const Amount extra : {Amount{0}, Amount{1}}) {
        CoinsView nothing;
        TestCache cache{&nothing};
        cache.AddCoin(funding, FundingCoin(10 * COIN));
        IndexPair pair;
        cache.SetBestBlock(pair.parent_hash);

        Block block;
        block.transactions = {MakeCoinbase(50 * COIN + fee + extra, height), MakePayment(funding, 10 * COIN - fee)};
        BlockUndo undo;
        BlockValidationState state;
        const bool connected = ConnectBlock(block, pair.child, cache, undo, params, state);
        if (extra == 0) {
            FLOW_CHECK(connected);
        } else {
            FLOW_CHECK(!connected);
            FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-cb-amount");
        }
    }
}

FLOW_TEST(connect, wrong_signature)
{
    // A payment over a v0 output whose witness is not a signature of what it
    // spends fails the block with the witness's reason.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const OutPoint funding{TxidFrom(0x22), 1};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, Coin{TxOut{10 * COIN, Program{0, Run(0x40, 32)}}, 0, false});
    IndexPair pair;
    cache.SetBestBlock(pair.parent_hash);

    MutableTransaction payment;
    TxIn input;
    input.prevout = funding;
    input.witness = {Bytes(7856, 0)}; // the 7856 bytes a signature takes, but not one that verifies
    payment.inputs.push_back(input);
    payment.outputs = {TxOut{10 * COIN, Program{5, Run(0x60, 32)}}};
    Block block;
    block.transactions = {MakeCoinbase(50 * COIN, height), MakeTransactionRef(std::move(payment))};

    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(!ConnectBlock(block, pair.child, cache, undo, params, state));
    FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-witness-signature");
}

FLOW_TEST(connect, genesis)
{
    // The genesis block's coinbase is never spent, so connecting it only moves
    // the cache's best block and leaves the UTXO set empty.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const uint256 genesis_hash = HashFrom(0x00);
    BlockIndex genesis_index;
    genesis_index.phash_block = &genesis_hash;
    genesis_index.height = 0;

    CoinsView nothing;
    TestCache cache{&nothing};
    Block block;
    block.transactions = {MakeCoinbase(50 * COIN, 0)};
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, genesis_index, cache, undo, params, state));
    FLOW_CHECK(cache.GetBestBlock() == genesis_hash);
    FLOW_CHECK_EQUAL(cache.GetCacheSize(), 0u);
    FLOW_CHECK(undo.txundo.empty());
}

FLOW_TEST(connect, undo_size_mismatch)
{
    // Undo data that disagrees in size with the block is FAILED, both as a
    // whole and per transaction.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const OutPoint funding{TxidFrom(0x22), 1};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    IndexPair pair;
    cache.SetBestBlock(pair.parent_hash);

    Block block;
    block.transactions = {MakeCoinbase(50 * COIN + COIN / 2, height), MakePayment(funding, 10 * COIN - COIN / 2)};
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, pair.child, cache, undo, params, state));

    BlockUndo empty; // a transaction's undo missing altogether
    FLOW_CHECK(DisconnectBlock(block, pair.child, empty, cache) == DisconnectResult::FAILED);

    BlockUndo wrong_prevouts; // the transaction's undo holding the wrong number
    wrong_prevouts.txundo.resize(1);
    wrong_prevouts.txundo[0].prevouts.resize(2);
    FLOW_CHECK(DisconnectBlock(block, pair.child, wrong_prevouts, cache) == DisconnectResult::FAILED);
}

FLOW_TEST(connect, unclean_missing_and_mismatch)
{
    // A coin the block created is missing, or not the one expected. Each on a
    // fresh cache, so that the one case is the only thing UNCLEAN.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const Amount fee = COIN / 2;
    const OutPoint funding{TxidFrom(0x22), 1};

    // Missing: the change is taken out before the disconnect.
    {
        CoinsView nothing;
        TestCache cache{&nothing};
        cache.AddCoin(funding, FundingCoin(10 * COIN));
        IndexPair pair;
        cache.SetBestBlock(pair.parent_hash);
        Block block;
        block.transactions = {MakeCoinbase(50 * COIN + fee, height), MakePayment(funding, 10 * COIN - fee)};
        const OutPoint change_out{block.transactions[1]->GetTxid(), 0};
        BlockUndo undo;
        BlockValidationState state;
        FLOW_CHECK(ConnectBlock(block, pair.child, cache, undo, params, state));
        FLOW_CHECK(cache.SpendCoin(change_out));
        FLOW_CHECK(DisconnectBlock(block, pair.child, undo, cache) == DisconnectResult::UNCLEAN);
    }
    // Mismatch: a different coin sits where the change was.
    {
        CoinsView nothing;
        TestCache cache{&nothing};
        cache.AddCoin(funding, FundingCoin(10 * COIN));
        IndexPair pair;
        cache.SetBestBlock(pair.parent_hash);
        Block block;
        block.transactions = {MakeCoinbase(50 * COIN + fee, height), MakePayment(funding, 10 * COIN - fee)};
        const OutPoint change_out{block.transactions[1]->GetTxid(), 0};
        BlockUndo undo;
        BlockValidationState state;
        FLOW_CHECK(ConnectBlock(block, pair.child, cache, undo, params, state));
        FLOW_CHECK(cache.SpendCoin(change_out));
        cache.AddCoin(change_out, Coin{TxOut{1, Program{5, Run(0x90, 32)}}, height, false});
        FLOW_CHECK(DisconnectBlock(block, pair.child, undo, cache) == DisconnectResult::UNCLEAN);
    }
}

FLOW_TEST(connect, unclean_occupied)
{
    // The coin being put back is already there: UNCLEAN, and it overwrites.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const Amount fee = COIN / 2;
    const OutPoint funding{TxidFrom(0x22), 1};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    IndexPair pair;
    cache.SetBestBlock(pair.parent_hash);
    Block block;
    block.transactions = {MakeCoinbase(50 * COIN + fee, height), MakePayment(funding, 10 * COIN - fee)};
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, pair.child, cache, undo, params, state));

    // An unspent coin at the funding, where the undo puts the real one back.
    cache.AddCoin(funding, Coin{TxOut{7, Program{5, Run(0x91, 32)}}, height, false});
    FLOW_CHECK(DisconnectBlock(block, pair.child, undo, cache) == DisconnectResult::UNCLEAN);
    FLOW_CHECK(cache.AccessCoin(funding) == FundingCoin(10 * COIN)); // overwritten back
}

FLOW_TEST(connect, wrong_best_block)
{
    // The cache must stand at the block's parent; elsewhere ConnectBlock
    // refuses, as Bitcoin Core's assert does.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const OutPoint funding{TxidFrom(0x22), 1};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    IndexPair pair;
    cache.SetBestBlock(HashFrom(0xEE)); // not the parent
    Block block;
    block.transactions = {MakeCoinbase(50 * COIN, height), MakePayment(funding, 10 * COIN)};
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK_THROWS(ConnectBlock(block, pair.child, cache, undo, params, state), std::logic_error);
}

FLOW_TEST(connect, undo_cleared)
{
    // ConnectBlock clears the undo data it is given, so a reused one holds
    // only this block's.
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    const int height = 1;
    const OutPoint funding{TxidFrom(0x22), 1};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    IndexPair pair;
    cache.SetBestBlock(pair.parent_hash);
    Block block;
    block.transactions = {MakeCoinbase(50 * COIN + COIN / 2, height), MakePayment(funding, 10 * COIN - COIN / 2)};
    BlockUndo undo;
    undo.txundo.push_back(TxUndo{{FundingCoin(999)}}); // a stale entry from an earlier block
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, pair.child, cache, undo, params, state));
    FLOW_CHECK_EQUAL(undo.txundo.size(), 1u);
}
