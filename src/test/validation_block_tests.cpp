// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// ConnectBlock and DisconnectBlock tests (validation.h), on mined regtest blocks:
// a block applied to a UTXO set and taken back off it with nothing but the
// undo data, leaving the set exactly as it was; a chain of transactions within
// one block, and a coin spent twice; the coinbase at the subsidy and the fees
// and one unit over; signatures over the coins spent; a block that fails
// CheckBlock; the genesis block; a caller's mistakes; undo data that disagrees
// in size; each UNCLEAN case; and a block taken back over the coins a flush
// cut short left in the view beneath.

#include <test/util/framework.h>
#include <test/util/primitives.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <crypto/slhdsa/slhdsa.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <script/witness.h>
#include <uint256.h>
#include <undo.h>
#include <util/strencodings.h>
#include <validation.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

namespace slhdsa = crypto::slhdsa;

const ChainParams& RegTest()
{
    static const std::unique_ptr<const ChainParams> params = ChainParams::RegTest();
    return *params;
}

const consensus::Params& Consensus() { return RegTest().GetConsensus(); }

/** A coinbase at height claiming value_out, its locktime the height. */
TransactionRef MakeCoinbase(Amount value_out, int height)
{
    MutableTransaction tx;
    tx.inputs.resize(1); // the null outpoint
    tx.locktime = static_cast<uint64_t>(height);
    tx.outputs = {TxOut{value_out, Program{0, Run(0x40, 32)}}};
    return MakeTransactionRef(std::move(tx));
}

/** A payment of value_out spending prevout, a v5 output, whose witness can be
 *  anything; it pays a v5 output too, so that a later transaction in the same
 *  block can spend it the same way. seed tells payments of one coin apart. */
TransactionRef MakePayment(const OutPoint& prevout, Amount value_out, uint8_t seed = 0x60)
{
    MutableTransaction tx;
    tx.inputs.resize(1);
    tx.inputs[0].prevout = prevout;
    tx.inputs[0].witness = {Hex("deadbeef")};
    tx.outputs = {TxOut{value_out, Program{5, Run(seed, 32)}}};
    return MakeTransactionRef(std::move(tx));
}

/** An unspent v5 coin at height 0, the kind a payment above spends. */
Coin FundingCoin(Amount amount) { return Coin{TxOut{amount, Program{5, Run(0x40, 32)}}, 0, false}; }

/** A regtest block on the genesis block, holding a coinbase that claims claim
 *  and then txs, mined. ConnectBlock takes the height from the index, so a
 *  test can put the block higher than its parent allows. */
Block MineBlock(Amount claim, std::vector<TransactionRef> txs, int height = 1)
{
    const BlockHeader& genesis = RegTest().GenesisBlock().header;
    Block block;
    block.header.version = 1;
    block.header.prev_hash = genesis.GetHash();
    block.header.time = genesis.time + 600 * static_cast<uint64_t>(height);
    block.header.bits = genesis.bits;
    block.transactions.push_back(MakeCoinbase(claim, height));
    for (TransactionRef& tx : txs) block.transactions.push_back(std::move(tx));
    block.header.merkle_root = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.header.GetHash(), block.header.bits, Consensus())) ++block.header.nonce;
    return block;
}

/** The index of a block at height and of the genesis block beneath it, under
 *  their real hashes, kept as members so that the pointers to them hold. */
struct Indexes {
    uint256 genesis_hash;
    uint256 block_hash;
    BlockIndex genesis;
    BlockIndex block;

    explicit Indexes(const Block& child, int height = 1)
        : genesis_hash{RegTest().GenesisBlock().header.GetHash()}, block_hash{child.header.GetHash()}
    {
        genesis.phash_block = &genesis_hash;
        block.phash_block = &block_hash;
        block.pprev = &genesis;
        block.height = height;
    }
    Indexes(const Indexes&) = delete;
    Indexes& operator=(const Indexes&) = delete;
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

/** The view beneath the caches, holding what flushes wrote, as the coins
 *  database does. */
class MapBase : public CoinsView
{
public:
    std::map<OutPoint, Coin> coins;
    uint256 best_block;

    std::optional<Coin> GetCoin(const OutPoint& outpoint) const override
    {
        const auto it = coins.find(outpoint);
        return it == coins.end() ? std::nullopt : std::optional<Coin>{it->second};
    }
    bool HaveCoin(const OutPoint& outpoint) const override { return coins.contains(outpoint); }
    uint256 GetBestBlock() const override { return best_block; }
    void BatchWrite(CoinsMap& map, const uint256& best, bool erase) override
    {
        for (auto it = map.begin(); it != map.end(); it = erase ? map.erase(it) : std::next(it)) {
            if (!it->second.IsDirty()) continue;
            if (it->second.coin.IsSpent()) {
                coins.erase(it->first);
            } else {
                coins.insert_or_assign(it->first, it->second.coin);
            }
        }
        best_block = best;
    }
};

/** An SLH-DSA key pair from fixed seeds. */
struct Key {
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> secret{};
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pub{};

    Key()
    {
        const Bytes seeds = Run(0x07, slhdsa::SEED_SIZE);
        slhdsa::KeyGenFromSeeds(std::span<const uint8_t, slhdsa::SEED_SIZE>{seeds}, secret, pub);
    }

    /** A deterministic signature of message, in the transactions' context. */
    Bytes Sign(const uint256& message) const
    {
        Bytes signature(slhdsa::SIGNATURE_SIZE);
        const bool signed_ok = slhdsa::Sign(std::span<uint8_t, slhdsa::SIGNATURE_SIZE>{signature}, message,
                                            StringBytes(SIGNATURE_CONTEXT), secret, {});
        assert(signed_ok);
        return signature;
    }
};

} // namespace

FLOW_TEST(validation_block, connect_disconnect)
{
    // A payment of two coins to two outputs, and the coinbase.
    const Amount fee = COIN / 2;
    const OutPoint funding_a{TxidFrom(0x22), 1};
    const OutPoint funding_b{TxidFrom(0x23), 0};
    const Coin coin_a = FundingCoin(10 * COIN);
    const Coin coin_b{TxOut{3 * COIN, Program{5, Run(0x50, 32)}}, 7, false};
    MutableTransaction payment;
    payment.inputs.resize(2);
    payment.inputs[0].prevout = funding_a;
    payment.inputs[1].prevout = funding_b;
    payment.outputs = {TxOut{12 * COIN, Program{5, Run(0x60, 32)}}, TxOut{COIN - fee, Program{5, Run(0x61, 32)}}};
    const Block block = MineBlock(50 * COIN + fee, {MakeTransactionRef(std::move(payment))});
    const Indexes indexes{block};

    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding_a, Coin{coin_a});
    cache.AddCoin(funding_b, Coin{coin_b});
    cache.SetBestBlock(indexes.genesis_hash);
    const auto before = UnspentCoins(cache);

    BlockUndo undo;
    undo.txundo.resize(3); // left from an earlier block: ConnectBlock clears it
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state));
    const Transaction& coinbase = *block.transactions[0];
    const Transaction& paid = *block.transactions[1];
    FLOW_CHECK(!cache.HaveCoin(funding_a));
    FLOW_CHECK(!cache.HaveCoin(funding_b));
    FLOW_CHECK(cache.AccessCoin(OutPoint{coinbase.GetTxid(), 0}) == (Coin{coinbase.outputs[0], 1, true}));
    FLOW_CHECK(cache.AccessCoin(OutPoint{paid.GetTxid(), 0}) == (Coin{paid.outputs[0], 1, false}));
    FLOW_CHECK(cache.AccessCoin(OutPoint{paid.GetTxid(), 1}) == (Coin{paid.outputs[1], 1, false}));
    FLOW_CHECK_EQUAL(UnspentCoins(cache).size(), 3u);
    FLOW_CHECK_EQUAL(undo.txundo.size(), 1u);
    FLOW_CHECK(undo.txundo[0].prevouts == (std::vector<Coin>{coin_a, coin_b}));
    FLOW_CHECK(cache.GetBestBlock() == indexes.block_hash);

    FLOW_CHECK(DisconnectBlock(block, indexes.block, undo, cache) == DisconnectResult::OK);
    FLOW_CHECK(UnspentCoins(cache) == before); // the whole set, exactly as it was
    FLOW_CHECK(cache.GetBestBlock() == indexes.genesis_hash);
}

FLOW_TEST(validation_block, spends_within_a_block)
{
    // A transaction spending an output an earlier one in the same block
    // created sees it, and the fees add up: the coinbase claims the subsidy
    // and the first transaction's fee.
    const OutPoint funding{TxidFrom(0x22), 1};
    const TransactionRef first = MakePayment(funding, 9 * COIN); // a fee of COIN
    const OutPoint first_out{first->GetTxid(), 0};
    const TransactionRef second = MakePayment(first_out, 9 * COIN); // no fee
    const Block block = MineBlock(51 * COIN, {first, second});
    const Indexes indexes{block};

    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    cache.SetBestBlock(indexes.genesis_hash);
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state));
    FLOW_CHECK_EQUAL(undo.txundo.size(), 2u);
    FLOW_CHECK(!cache.HaveCoin(first_out));
    FLOW_CHECK(DisconnectBlock(block, indexes.block, undo, cache) == DisconnectResult::OK);
    FLOW_CHECK(cache.AccessCoin(funding) == FundingCoin(10 * COIN));
    FLOW_CHECK(!cache.HaveCoin(first_out));

    // Two transactions spending the same coin: the second finds it spent.
    const Block twice = MineBlock(50 * COIN, {MakePayment(funding, 10 * COIN), MakePayment(funding, 10 * COIN, 0x61)});
    const Indexes twice_indexes{twice};
    cache.SetBestBlock(twice_indexes.genesis_hash);
    FLOW_CHECK(!ConnectBlock(twice, twice_indexes.block, cache, undo, Consensus(), state));
    FLOW_CHECK(state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
    FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-inputs-missingorspent");
}

FLOW_TEST(validation_block, coinbase_amount)
{
    // The fee is COIN/2, and regtest halves the subsidy every 150 blocks: 50
    // FLC at height 149 and 25 FLC at 150. A coinbase claiming exactly the
    // subsidy and the fee passes; one unit more is refused.
    const Amount fee = COIN / 2;
    const OutPoint funding{TxidFrom(0x22), 1};
    const std::pair<int, Amount> subsidies[]{{1, 50 * COIN}, {149, 50 * COIN}, {150, 25 * COIN}};
    for (const auto& [height, subsidy] : subsidies) {
        for (const Amount extra : {Amount{0}, Amount{1}}) {
            const Block block = MineBlock(subsidy + fee + extra, {MakePayment(funding, 10 * COIN - fee)}, height);
            const Indexes indexes{block, height};
            CoinsView nothing;
            TestCache cache{&nothing};
            cache.AddCoin(funding, FundingCoin(10 * COIN));
            cache.SetBestBlock(indexes.genesis_hash);
            BlockUndo undo;
            BlockValidationState state;
            const bool connected = ConnectBlock(block, indexes.block, cache, undo, Consensus(), state);
            FLOW_CHECK_EQUAL(connected, extra == 0);
            if (extra != 0) FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-cb-amount");
        }
    }
}

FLOW_TEST(validation_block, coinbase_maturity)
{
    // A block at height 100 spends a coinbase's output from height 0, 100
    // blocks deep, but not one from height 1.
    const OutPoint coinbase_out{TxidFrom(0x22), 0};
    for (const uint32_t created : {0u, 1u}) {
        const Block block = MineBlock(50 * COIN, {MakePayment(coinbase_out, 50 * COIN)}, 100);
        const Indexes indexes{block, 100};
        CoinsView nothing;
        TestCache cache{&nothing};
        cache.AddCoin(coinbase_out, Coin{TxOut{50 * COIN, Program{5, Run(0x40, 32)}}, created, true});
        cache.SetBestBlock(indexes.genesis_hash);
        BlockUndo undo;
        BlockValidationState state;
        FLOW_CHECK_EQUAL(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state), created == 0);
        if (created != 0) FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-premature-spend-of-coinbase");
    }
}

FLOW_TEST(validation_block, accumulated_fees)
{
    // Fees that add up past MoneyRange fail the block, though each is within
    // it.
    const OutPoint first{TxidFrom(0x22), 1};
    const OutPoint second{TxidFrom(0x23), 1};
    const Block block = MineBlock(50 * COIN, {MakePayment(first, 1), MakePayment(second, 1)});
    const Indexes indexes{block};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(first, FundingCoin(MAX_MONEY));
    cache.AddCoin(second, FundingCoin(MAX_MONEY));
    cache.SetBestBlock(indexes.genesis_hash);
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(!ConnectBlock(block, indexes.block, cache, undo, Consensus(), state));
    FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-accumulated-fee-outofrange");
}

FLOW_TEST(validation_block, signatures)
{
    // A v0 coin is spent with a signature of the transaction and the coins it
    // spends, so a block passes only if the witness check is handed the very
    // coins its inputs spend: a signature over a coin worth one unit more, or
    // bytes of a signature's size that are none, fail the block.
    static const Key key;
    const Program locks{0, key.pub};
    const OutPoint funding{TxidFrom(0x22), 1};
    const Coin funding_coin{TxOut{10 * COIN, locks}, 0, false};

    MutableTransaction payment;
    payment.inputs.resize(1);
    payment.inputs[0].prevout = funding;
    payment.outputs = {TxOut{10 * COIN, Program{5, Run(0x60, 32)}}};
    const Txid txid = Transaction{payment}.GetTxid();
    const Bytes right = key.Sign(SignatureHash(txid, std::vector<TxOut>{funding_coin.out}));
    const Bytes other_coin = key.Sign(SignatureHash(txid, std::vector<TxOut>{TxOut{10 * COIN + 1, locks}}));
    const Bytes none(slhdsa::SIGNATURE_SIZE, 0);

    const std::pair<Bytes, bool> witnesses[]{{right, true}, {other_coin, false}, {none, false}};
    for (const auto& [signature, valid] : witnesses) {
        payment.inputs[0].witness = {signature};
        const Block block = MineBlock(50 * COIN, {MakeTransactionRef(MutableTransaction{payment})});
        const Indexes indexes{block};
        CoinsView nothing;
        TestCache cache{&nothing};
        cache.AddCoin(funding, Coin{funding_coin});
        cache.SetBestBlock(indexes.genesis_hash);
        BlockUndo undo;
        BlockValidationState state;
        FLOW_CHECK_EQUAL(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state), valid);
        if (!valid) {
            FLOW_CHECK(state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
            FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-witness-signature");
        }
    }
}

FLOW_TEST(validation_block, checks_the_block_again)
{
    // A block whose transactions are not the ones its header commits to, as
    // one damaged in the block files would be, is BLOCK_MUTATED, and the cache
    // stays as it was.
    const OutPoint funding{TxidFrom(0x22), 1};
    Block block = MineBlock(50 * COIN, {MakePayment(funding, 10 * COIN)});
    block.transactions[1] = MakePayment(funding, 9 * COIN); // the header, and so the hash, stays
    const Indexes indexes{block};

    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    cache.SetBestBlock(indexes.genesis_hash);
    const auto before = UnspentCoins(cache);
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(!ConnectBlock(block, indexes.block, cache, undo, Consensus(), state));
    FLOW_CHECK(state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
    FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txnmrklroot");
    FLOW_CHECK(UnspentCoins(cache) == before);
    FLOW_CHECK(cache.GetBestBlock() == indexes.genesis_hash);
}

FLOW_TEST(validation_block, genesis)
{
    // The genesis block's coinbase is never spent: connecting the genesis
    // block, from no block, only moves the cache's best block. A cache that
    // stands at a block already is the caller's mistake, and the genesis block
    // is never disconnected.
    const Block& genesis = RegTest().GenesisBlock();
    const uint256 genesis_hash = genesis.header.GetHash();
    BlockIndex index;
    index.phash_block = &genesis_hash;

    CoinsView nothing;
    TestCache cache{&nothing};
    BlockUndo undo;
    undo.txundo.resize(1); // left from an earlier block
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(genesis, index, cache, undo, Consensus(), state));
    FLOW_CHECK(cache.GetBestBlock() == genesis_hash);
    FLOW_CHECK_EQUAL(cache.GetCacheSize(), 0u);
    FLOW_CHECK(undo.txundo.empty());

    FLOW_CHECK_THROWS(ConnectBlock(genesis, index, cache, undo, Consensus(), state), std::logic_error);
    FLOW_CHECK_THROWS(DisconnectBlock(genesis, index, undo, cache), std::logic_error);
}

FLOW_TEST(validation_block, callers_mistakes)
{
    // A block that is not the one its index names, and a cache that does not
    // stand at the block's parent, are the caller's mistakes.
    const OutPoint funding{TxidFrom(0x22), 1};
    const Block block = MineBlock(50 * COIN, {MakePayment(funding, 10 * COIN)});
    const Block other = MineBlock(50 * COIN + 1, {MakePayment(funding, 10 * COIN - 1)});
    const Indexes indexes{block};

    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    cache.SetBestBlock(indexes.genesis_hash);
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK_THROWS(ConnectBlock(other, indexes.block, cache, undo, Consensus(), state), std::logic_error);
    cache.SetBestBlock(HashFrom(0xee));
    FLOW_CHECK_THROWS(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state), std::logic_error);
    cache.SetBestBlock(indexes.genesis_hash);
    FLOW_CHECK(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state));

    FLOW_CHECK_THROWS(DisconnectBlock(other, indexes.block, undo, cache), std::logic_error);
    FLOW_CHECK(DisconnectBlock(block, indexes.block, undo, cache) == DisconnectResult::OK);
}

FLOW_TEST(validation_block, undo_size_mismatch)
{
    // Undo data that disagrees in size with the block is FAILED, as a whole
    // and for a transaction.
    const OutPoint funding{TxidFrom(0x22), 1};
    const Block block = MineBlock(50 * COIN, {MakePayment(funding, 10 * COIN)});
    const Indexes indexes{block};
    CoinsView nothing;
    TestCache cache{&nothing};
    cache.AddCoin(funding, FundingCoin(10 * COIN));
    cache.SetBestBlock(indexes.genesis_hash);
    BlockUndo undo;
    BlockValidationState state;
    FLOW_CHECK(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state));

    const BlockUndo none; // no undo data for the payment
    FLOW_CHECK(DisconnectBlock(block, indexes.block, none, cache) == DisconnectResult::FAILED);
    BlockUndo two_coins; // two coins for the payment's one input
    two_coins.txundo.resize(1);
    two_coins.txundo[0].prevouts = {FundingCoin(10 * COIN), FundingCoin(COIN)};
    FLOW_CHECK(DisconnectBlock(block, indexes.block, two_coins, cache) == DisconnectResult::FAILED);
}

FLOW_TEST(validation_block, unclean)
{
    // A coin the block created is missing, or not the one expected: another
    // output, or the same at another height or with another coinbase flag. Or
    // a coin it spent is back in the cache already, which the one put back
    // replaces. Each on a cache of its own, so that it is the only thing
    // UNCLEAN.
    const Amount fee = COIN / 2;
    const OutPoint funding{TxidFrom(0x22), 1};
    const Block block = MineBlock(50 * COIN + fee, {MakePayment(funding, 10 * COIN - fee)});
    const Indexes indexes{block};
    const OutPoint change_out{block.transactions[1]->GetTxid(), 0};
    const Coin stranger{TxOut{7, Program{5, Run(0x91, 32)}}, 1, false};

    for (int which = 0; which < 5; ++which) {
        CoinsView nothing;
        TestCache cache{&nothing};
        cache.AddCoin(funding, FundingCoin(10 * COIN));
        cache.SetBestBlock(indexes.genesis_hash);
        BlockUndo undo;
        BlockValidationState state;
        FLOW_CHECK(ConnectBlock(block, indexes.block, cache, undo, Consensus(), state));
        if (which == 0) {
            FLOW_CHECK(cache.SpendCoin(change_out));
        } else if (which == 1) {
            FLOW_CHECK(cache.SpendCoin(change_out));
            cache.AddCoin(change_out, Coin{stranger});
        } else if (which == 2) {
            cache.AddCoin(funding, Coin{stranger});
        } else {
            Coin moved;
            FLOW_CHECK(cache.SpendCoin(change_out, &moved));
            if (which == 3) moved.height = 2;
            if (which == 4) moved.coinbase = true;
            cache.AddCoin(change_out, std::move(moved));
        }
        FLOW_CHECK(DisconnectBlock(block, indexes.block, undo, cache) == DisconnectResult::UNCLEAN);
        FLOW_CHECK(cache.AccessCoin(funding) == FundingCoin(10 * COIN));
        FLOW_CHECK(!cache.HaveCoin(change_out));
        FLOW_CHECK(cache.GetBestBlock() == indexes.genesis_hash);
    }
}

FLOW_TEST(validation_block, put_back_over_the_view_beneath)
{
    // A flush cut short wrote the block's new coins to the view beneath but
    // not its spend of the funding, which is still there. Taking the block
    // back finds the funding there, beneath the cache or already read into
    // it: UNCLEAN. The coin put back is not FRESH, so when the block is
    // connected again, as ReplayBlocks does, and flushed, its spend of the
    // funding reaches the view beneath.
    const Amount fee = COIN / 2;
    const OutPoint funding{TxidFrom(0x22), 1};
    const Block block = MineBlock(50 * COIN + fee, {MakePayment(funding, 10 * COIN - fee)});
    const Indexes indexes{block};
    BlockUndo undo;
    undo.txundo.push_back(TxUndo{{FundingCoin(10 * COIN)}});

    for (const bool read_first : {false, true}) {
        MapBase base;
        base.coins.emplace(funding, FundingCoin(10 * COIN));
        for (const TransactionRef& tx : block.transactions) {
            base.coins.emplace(OutPoint{tx->GetTxid(), 0}, Coin{tx->outputs[0], 1, tx->IsCoinbase()});
        }
        TestCache cache{&base};
        if (read_first) FLOW_CHECK(cache.HaveCoin(funding));
        FLOW_CHECK(DisconnectBlock(block, indexes.block, undo, cache) == DisconnectResult::UNCLEAN);
        FLOW_CHECK(cache.AccessCoin(funding) == FundingCoin(10 * COIN));

        BlockUndo again;
        BlockValidationState state;
        FLOW_CHECK(ConnectBlock(block, indexes.block, cache, again, Consensus(), state));
        cache.Flush();
        FLOW_CHECK(!base.coins.contains(funding));
        FLOW_CHECK_EQUAL(base.coins.size(), 2u);
        FLOW_CHECK(base.best_block == indexes.block_hash);
    }
}
