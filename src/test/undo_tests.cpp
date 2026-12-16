// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Undo data tests (undo.h, UpdateCoins in coins.h): the bytes of a
// transaction's and a block's undo data; undo data that does not parse;
// what UpdateCoins spends, records and adds; and blocks applied to a UTXO
// set and taken off again with nothing but their undo data, which gives
// back the set exactly.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>

#include <coins.h>
#include <consensus/amount.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>
#include <undo.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

Coin RandomCoin(TestRng& rng)
{
    return Coin{TxOut{static_cast<Amount>(rng.Below(MAX_MONEY)), Program{0, rng.Next(32)}}, rng.Word() % 1'000'000,
                rng.Word() % 2 == 0};
}

TxOut RandomOutput(TestRng& rng) { return TxOut{static_cast<Amount>(rng.Below(50 * COIN)), Program{0, rng.Next(32)}}; }

Transaction Coinbase(TestRng& rng, uint32_t height)
{
    MutableTransaction tx;
    tx.inputs.resize(1);
    tx.locktime = height;
    tx.outputs = {RandomOutput(rng)};
    return Transaction{tx};
}

Transaction Spend(TestRng& rng, const std::vector<OutPoint>& prevouts, size_t outputs)
{
    MutableTransaction tx;
    for (const OutPoint& prevout : prevouts) {
        TxIn input;
        input.prevout = prevout;
        tx.inputs.push_back(input);
    }
    for (size_t i = 0; i < outputs; ++i) tx.outputs.push_back(RandomOutput(rng));
    return Transaction{tx};
}

} // namespace

FLOW_TEST(undo, bytes)
{
    // A count, then each coin as the coins database holds it, with no version
    // byte; a block's undo data is a count of such records.
    const Coin a{TxOut{50 * COIN, Program{0, Run(0x40, 32)}}, 200'000, true};
    const Coin b{TxOut{1, Program{5, Run(0x50, 2)}}, 7, false};
    const TxUndo tx_undo{{a, b}};
    FLOW_CHECK(Ser(tx_undo) == Concat({Hex("02"), Ser(a), Ser(b)}));
    FLOW_CHECK(Ser(BlockUndo{}) == Hex("00"));
    const BlockUndo block_undo{{tx_undo, TxUndo{{b}}}};
    FLOW_CHECK(Ser(block_undo) == Concat({Hex("02"), Ser(tx_undo), Hex("01"), Ser(b)}));
    FLOW_CHECK(Unser<BlockUndo>(Ser(block_undo)) == block_undo);
    // The undo record of a spent coinbase of 50 FLC: 1 + 38 bytes.
    FLOW_CHECK_EQUAL(Ser(TxUndo{{a}}).size(), 39u);
}

FLOW_TEST(undo, round_trip)
{
    TestRng rng{"undo round trip"};
    for (int i = 0; i < 200; ++i) {
        BlockUndo block_undo;
        block_undo.txundo.resize(rng.Below(20));
        for (TxUndo& tx_undo : block_undo.txundo) {
            tx_undo.prevouts.resize(1 + rng.Below(5));
            for (Coin& coin : tx_undo.prevouts) coin = RandomCoin(rng);
        }
        FLOW_CHECK(Unser<BlockUndo>(Ser(block_undo)) == block_undo);
    }
}

FLOW_TEST(undo, refuses_bad_data)
{
    // Undo data that is cut short, or holds a coin the coins database would
    // refuse, does not parse.
    const Coin coin{TxOut{COIN, Program{0, Run(0x40, 32)}}, 9, false};
    const Bytes good = Ser(BlockUndo{{TxUndo{{coin, coin}}}});
    for (size_t size = 0; size < good.size(); ++size) {
        FLOW_CHECK_THROWS(Unser<BlockUndo>(Bytes(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(size))),
                          DeserializeError);
    }
    // A block's undo data with one coin of amount, written by hand: MAX_MONEY
    // reads, one more does not.
    const auto with_amount = [&](Amount amount) {
        Bytes bytes = Hex("0101");
        VectorWriter writer{bytes};
        CompressAmount(writer, amount);
        const uint32_t code{9 * 2};
        writer << coin.out.program << VARINT(code);
        return bytes;
    };
    FLOW_CHECK(Unser<BlockUndo>(with_amount(MAX_MONEY)).txundo.at(0).prevouts.at(0).out.amount == MAX_MONEY);
    FLOW_CHECK_THROWS(Unser<BlockUndo>(with_amount(MAX_MONEY + 1)), DeserializeError);
}

FLOW_TEST(undo, update_coins)
{
    TestRng rng{"undo update coins"};
    CoinsView nothing;
    CoinsViewCache cache{&nothing, true};
    const Transaction funding = Spend(rng, {OutPoint{TxidFrom(1), 0}}, 3);
    std::vector<Coin> funded;
    for (uint32_t i = 0; i < 3; ++i) {
        funded.push_back(Coin{funding.outputs[i], 10, false});
        cache.AddCoin(OutPoint{funding.GetTxid(), i}, Coin{funded.back()});
    }
    // A coinbase spends nothing and leaves the undo data as it was.
    const Transaction coinbase = Coinbase(rng, 11);
    TxUndo undo;
    UpdateCoins(cache, coinbase, undo, 11);
    FLOW_CHECK(undo.prevouts.empty());
    FLOW_CHECK(cache.AccessCoin(OutPoint{coinbase.GetTxid(), 0}) == (Coin{coinbase.outputs[0], 11, true}));
    // A transaction spends its inputs into the undo data in their order, not
    // the order of the coins, and adds its outputs.
    const Transaction tx = Spend(rng, {OutPoint{funding.GetTxid(), 2}, OutPoint{funding.GetTxid(), 0}}, 2);
    UpdateCoins(cache, tx, undo, 11);
    FLOW_CHECK(undo.prevouts == (std::vector<Coin>{funded[2], funded[0]}));
    FLOW_CHECK(!cache.HaveCoin(OutPoint{funding.GetTxid(), 2}) && !cache.HaveCoin(OutPoint{funding.GetTxid(), 0}));
    FLOW_CHECK(cache.AccessCoin(OutPoint{tx.GetTxid(), 1}) == (Coin{tx.outputs[1], 11, false}));
    // An input that is not an unspent coin throws, with the inputs before it
    // spent and recorded, and nothing added.
    TxUndo partial;
    const Transaction bad = Spend(rng, {OutPoint{funding.GetTxid(), 1}, OutPoint{funding.GetTxid(), 0}}, 1);
    FLOW_CHECK_THROWS(UpdateCoins(cache, bad, partial, 12), std::logic_error);
    FLOW_CHECK(partial.prevouts == std::vector<Coin>{funded[1]});
    FLOW_CHECK(!cache.HaveCoin(OutPoint{funding.GetTxid(), 1}) && !cache.HaveCoin(OutPoint{bad.GetTxid(), 0}));
}

FLOW_TEST(undo, blocks_off_and_on)
{
    // Blocks of random transactions applied to a UTXO set, their undo data
    // written and read back, then taken off in reverse with nothing but that
    // undo data: every coin comes back as it was, heights and coinbase flags
    // included, and nothing the blocks created is left.
    TestRng rng{"undo blocks"};
    CoinsView nothing;
    CoinsViewCache base{&nothing, true};
    std::map<OutPoint, Coin> initial;
    for (int i = 0; i < 60; ++i) {
        const OutPoint outpoint{TxidFrom(static_cast<uint8_t>(i)), rng.Word() % 4};
        initial.emplace(outpoint, RandomCoin(rng));
    }
    for (const auto& [outpoint, coin] : initial) base.AddCoin(outpoint, Coin{coin});
    CoinsViewCache cache{&base, true};
    std::vector<OutPoint> unspent;
    for (const auto& [outpoint, coin] : initial) unspent.push_back(outpoint);
    std::vector<std::vector<Transaction>> blocks;
    std::vector<BlockUndo> undos;
    std::vector<OutPoint> created;
    for (uint32_t height = 100; height < 110; ++height) {
        std::vector<Transaction> block{Coinbase(rng, height)};
        BlockUndo block_undo;
        TxUndo none;
        UpdateCoins(cache, block[0], none, height);
        unspent.push_back(OutPoint{block[0].GetTxid(), 0});
        for (size_t t = 1 + rng.Below(4); t > 0 && unspent.size() > 3; --t) {
            std::vector<OutPoint> prevouts;
            for (size_t k = 1 + rng.Below(3); k > 0; --k) {
                const size_t pick = rng.Below(unspent.size());
                prevouts.push_back(unspent[pick]);
                unspent.erase(unspent.begin() + static_cast<std::ptrdiff_t>(pick));
            }
            const Transaction tx = Spend(rng, prevouts, 1 + rng.Below(3));
            UpdateCoins(cache, tx, block_undo.txundo.emplace_back(), height);
            for (uint32_t i = 0; i < tx.outputs.size(); ++i) unspent.push_back(OutPoint{tx.GetTxid(), i});
            block.push_back(tx);
        }
        for (const Transaction& tx : block) {
            for (uint32_t i = 0; i < tx.outputs.size(); ++i) created.push_back(OutPoint{tx.GetTxid(), i});
        }
        blocks.push_back(block);
        undos.push_back(Unser<BlockUndo>(Ser(block_undo)));
    }
    // Take the blocks off, last first: in each, the transactions last first,
    // their outputs spent and their inputs given back, last first.
    for (size_t b = blocks.size(); b-- > 0;) {
        const std::vector<Transaction>& block = blocks[b];
        FLOW_CHECK_EQUAL(undos[b].txundo.size(), block.size() - 1);
        for (size_t t = block.size(); t-- > 0;) {
            const Transaction& tx = block[t];
            for (uint32_t i = 0; i < tx.outputs.size(); ++i) FLOW_CHECK(cache.SpendCoin(OutPoint{tx.GetTxid(), i}));
            if (t == 0) continue;
            const TxUndo& tx_undo = undos[b].txundo[t - 1];
            FLOW_CHECK_EQUAL(tx_undo.prevouts.size(), tx.inputs.size());
            for (size_t i = tx.inputs.size(); i-- > 0;) {
                cache.AddCoin(tx.inputs[i].prevout, Coin{tx_undo.prevouts[i]});
            }
        }
    }
    for (const auto& [outpoint, coin] : initial) FLOW_CHECK(cache.GetCoin(outpoint) == coin);
    for (const OutPoint& outpoint : created) FLOW_CHECK(!cache.HaveCoin(outpoint));
    FLOW_CHECK_EQUAL(blocks.size(), 10u);
}
