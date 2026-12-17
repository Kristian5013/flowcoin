// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Validation tests (validation.h, consensus/tx_verify.h): the subsidy, after
// Bitcoin Core's subsidy_tests.cpp; finality at the bounds of each kind of
// locktime; and each rule that needs the chain at its bounds, with the
// result that tells an early block from an invalid one.

#include <test/util/chain.h>
#include <test/util/framework.h>
#include <test/util/primitives.h>

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <validation.h>

#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

constexpr uint32_t NOT_FINAL{TxIn::SEQUENCE_FINAL - 1};

/** A payment with one input of the sequence, and the locktime. */
TransactionRef LockedTx(uint64_t locktime, uint32_t sequence)
{
    MutableTransaction tx;
    tx.inputs.resize(1);
    tx.inputs[0].prevout = OutPoint{TxidFrom(0x10), 0};
    tx.inputs[0].sequence = sequence;
    tx.outputs = {TxOut{COIN, Program{0, Run(0x40, 32)}}};
    tx.locktime = locktime;
    return MakeTransactionRef(std::move(tx));
}

struct Outcome {
    BlockValidationResult result;
    std::string reason;
    friend bool operator==(const Outcome&, const Outcome&) = default;
};

const Outcome ACCEPTED{BlockValidationResult::BLOCK_RESULT_UNSET, ""};

Outcome Header(std::string reason) { return {BlockValidationResult::BLOCK_INVALID_HEADER, std::move(reason)}; }
Outcome Consensus(std::string reason) { return {BlockValidationResult::BLOCK_CONSENSUS, std::move(reason)}; }

template <typename Check>
Outcome Judge(Check check)
{
    BlockValidationState state;
    const bool valid = check(state);
    if (valid != state.IsValid()) return {BlockValidationResult::BLOCK_RESULT_UNSET, "result and state disagree"};
    return {state.GetResult(), state.GetRejectReason()};
}

/** The time of the provisional genesis blocks. */
constexpr uint64_t T0{1'797'379'200};

/** Twenty blocks on schedule from a genesis block at T0, at a target that can grow. */
IndexChain TwentyBlocks()
{
    IndexChain chain;
    for (uint64_t height = 0; height < 20; ++height) chain.Append(T0 + 600 * height, 0x1c0fffff);
    return chain;
}

/** A block of a coinbase with the locktime, and the other transactions. */
Block BlockWith(uint64_t coinbase_locktime, std::vector<TransactionRef> others = {})
{
    MutableTransaction coinbase = Coinbase();
    coinbase.locktime = coinbase_locktime;
    Block block;
    block.transactions = {MakeTransactionRef(std::move(coinbase))};
    for (TransactionRef& tx : others) block.transactions.push_back(std::move(tx));
    return block;
}

/** The UTXO set in a std::map, as the base a cache in these tests reads
 *  through. */
class MapCoinsView : public CoinsView
{
public:
    std::map<OutPoint, Coin> coins;
    std::optional<Coin> GetCoin(const OutPoint& outpoint) const override
    {
        const auto it = coins.find(outpoint);
        return it == coins.end() ? std::nullopt : std::optional<Coin>{it->second};
    }
};

Coin MakeCoin(Amount amount, uint32_t height, bool coinbase)
{
    return Coin{TxOut{amount, Program{0, Run(0x40, 32)}}, height, coinbase};
}

} // namespace

FLOW_TEST(validation, block_subsidy)
{
    const consensus::Params main = ChainParams::Main()->GetConsensus();
    FLOW_CHECK_EQUAL(GetBlockSubsidy(0, main), 50 * COIN);
    FLOW_CHECK_EQUAL(GetBlockSubsidy(209'999, main), 50 * COIN);
    FLOW_CHECK_EQUAL(GetBlockSubsidy(210'000, main), 25 * COIN);
    FLOW_CHECK_EQUAL(GetBlockSubsidy(420'000, main), 12 * COIN + COIN / 2);

    // Each halving rounds down to a base unit, and the 33rd leaves nothing.
    Amount expected = 50 * COIN;
    for (int halvings = 0; halvings < 70; ++halvings) {
        FLOW_CHECK_EQUAL(GetBlockSubsidy(halvings * 210'000, main), expected);
        FLOW_CHECK_EQUAL(GetBlockSubsidy(halvings * 210'000 + 209'999, main), expected);
        expected /= 2;
    }
    FLOW_CHECK_EQUAL(GetBlockSubsidy(32 * 210'000, main), Amount{1});
    FLOW_CHECK_EQUAL(GetBlockSubsidy(33 * 210'000 - 1, main), Amount{1});
    FLOW_CHECK_EQUAL(GetBlockSubsidy(33 * 210'000, main), Amount{0});
    FLOW_CHECK_EQUAL(GetBlockSubsidy(std::numeric_limits<int>::max(), main), Amount{0});

    // Regtest halves every 150 blocks.
    const consensus::Params regtest = ChainParams::RegTest()->GetConsensus();
    FLOW_CHECK_EQUAL(GetBlockSubsidy(149, regtest), 50 * COIN);
    FLOW_CHECK_EQUAL(GetBlockSubsidy(150, regtest), 25 * COIN);
    FLOW_CHECK_EQUAL(GetBlockSubsidy(64 * 150, regtest), Amount{0});
}

FLOW_TEST(validation, subsidy_limit)
{
    // Bitcoin Core's subsidy_limit_test: the subsidies add up to
    // 20,999,999.9769 coins, below MAX_MONEY.
    const consensus::Params main = ChainParams::Main()->GetConsensus();
    Amount sum = 0;
    for (int height = 0; height < 14'000'000; height += 1000) {
        const Amount subsidy = GetBlockSubsidy(height, main);
        FLOW_CHECK(subsidy <= 50 * COIN);
        sum += subsidy * 1000;
        FLOW_CHECK(MoneyRange(sum));
    }
    FLOW_CHECK_EQUAL(sum, Amount{2'099'999'997'690'000});
}

FLOW_TEST(validation, final_transactions)
{
    // Locktime 0: final, whatever the inputs.
    FLOW_CHECK(IsFinalTx(*LockedTx(0, NOT_FINAL), 0, 0));

    // A height: final in the blocks above it, not in the block at it; the
    // cutoff does not count.
    FLOW_CHECK(IsFinalTx(*LockedTx(100, NOT_FINAL), 101, 0));
    FLOW_CHECK(!IsFinalTx(*LockedTx(100, NOT_FINAL), 100, UINT64_MAX));
    FLOW_CHECK(IsFinalTx(*LockedTx(499'999'999, NOT_FINAL), 500'000'000, 0));
    FLOW_CHECK(!IsFinalTx(*LockedTx(499'999'999, NOT_FINAL), 499'999'999, UINT64_MAX));

    // From 500,000,000 a time, compared with the cutoff and not the height,
    // up to the end of the 64-bit range.
    FLOW_CHECK(!IsFinalTx(*LockedTx(500'000'000, NOT_FINAL), std::numeric_limits<int>::max(), 500'000'000));
    FLOW_CHECK(IsFinalTx(*LockedTx(500'000'000, NOT_FINAL), 0, 500'000'001));
    FLOW_CHECK(IsFinalTx(*LockedTx(UINT64_MAX - 1, NOT_FINAL), 0, UINT64_MAX));
    FLOW_CHECK(!IsFinalTx(*LockedTx(UINT64_MAX, NOT_FINAL), 0, UINT64_MAX));

    // A locktime still ahead binds only if an input opts in: with every
    // sequence final, the transaction is final.
    FLOW_CHECK(IsFinalTx(*LockedTx(100, TxIn::SEQUENCE_FINAL), 100, 0));
    FLOW_CHECK(IsFinalTx(*LockedTx(UINT64_MAX, TxIn::SEQUENCE_FINAL), 0, 0));

    // One input that opts in is enough, wherever it is.
    for (size_t opting_in = 0; opting_in < 3; ++opting_in) {
        MutableTransaction tx;
        tx.inputs.resize(3);
        for (size_t i = 0; i < 3; ++i) {
            tx.inputs[i].prevout = OutPoint{TxidFrom(static_cast<uint8_t>(i)), 0};
            tx.inputs[i].sequence = i == opting_in ? NOT_FINAL : TxIn::SEQUENCE_FINAL;
        }
        tx.outputs = {TxOut{COIN, Program{0, Run(0x40, 32)}}};
        tx.locktime = 100;
        FLOW_CHECK(!IsFinalTx(Transaction{tx}, 100, 0));
        FLOW_CHECK(IsFinalTx(Transaction{tx}, 101, 0));
    }
}

FLOW_TEST(validation, contextual_header_rules)
{
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    IndexChain chain = TwentyBlocks();
    const BlockIndex& prev = chain.Tip();
    // The median of the last 11 blocks, 9 to 19, is block 14's time.
    const uint64_t median = T0 + 600 * 14;
    FLOW_CHECK_EQUAL(prev.GetMedianTimePast(), median);
    const uint64_t now = T0 + 600 * 20;
    auto check = [&](const BlockHeader& header, uint64_t clock) {
        return Judge([&](BlockValidationState& state) {
            return ContextualCheckBlockHeader(header, state, prev, params, clock);
        });
    };

    BlockHeader header;
    header.bits = 0x1c0fffff;
    header.time = median + 1;
    FLOW_CHECK_EQUAL(GetNextWorkRequired(prev, params), header.bits);
    FLOW_CHECK(check(header, now) == ACCEPTED);

    // Any other bits, harder or easier.
    for (uint32_t bits : {0x1c0ffffeu, 0x1c100000u, 0x1d00ffffu, 0x1b0fffffu}) {
        BlockHeader other = header;
        other.bits = bits;
        FLOW_CHECK(check(other, now) == Header("bad-diffbits"));
    }

    // A time at the median time past, or before it.
    header.time = median;
    FLOW_CHECK(check(header, now) == Header("time-too-old"));
    header.time = 0;
    FLOW_CHECK(check(header, now) == Header("time-too-old"));

    // Up to two hours past the node's clock; after that, early, not invalid.
    const Outcome early{BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new"};
    header.time = now + 7200;
    FLOW_CHECK(check(header, now) == ACCEPTED);
    header.time = now + 7201;
    FLOW_CHECK(check(header, now) == early);
    header.time = UINT64_MAX;
    FLOW_CHECK(check(header, now) == early);
    FLOW_CHECK(check(header, UINT64_MAX - 7200) == ACCEPTED);
    FLOW_CHECK(check(header, UINT64_MAX - 7201) == early);
    FLOW_CHECK(check(header, UINT64_MAX) == ACCEPTED);

    // The rules apply in order: the bits first, then the median time past.
    header.time = median;
    header.bits = 0x1d00ffff;
    FLOW_CHECK(check(header, 0) == Header("bad-diffbits"));
    header.bits = 0x1c0fffff;
    FLOW_CHECK(check(header, 0) == Header("time-too-old"));
}

FLOW_TEST(validation, contextual_block_rules)
{
    IndexChain chain = TwentyBlocks();
    const BlockIndex& prev = chain.Tip();
    const uint64_t median = prev.GetMedianTimePast();
    auto check = [&](const Block& block) {
        return Judge([&](BlockValidationState& state) { return ContextualCheckBlock(block, state, prev); });
    };

    // The block is at height 20: its coinbase's locktime is 20, and the
    // coinbase is final by its sequence although its locktime is no lower.
    FLOW_CHECK(check(BlockWith(20)) == ACCEPTED);
    for (uint64_t locktime : {uint64_t{0}, uint64_t{19}, uint64_t{21}, uint64_t{500'000'020}}) {
        FLOW_CHECK(check(BlockWith(locktime)) == Consensus("bad-cb-height"));
    }
    FLOW_CHECK(check(Block{}) == Consensus("bad-cb-height"));

    // Heights: final below the block's height, or with final sequences.
    FLOW_CHECK(check(BlockWith(20, {LockedTx(19, NOT_FINAL)})) == ACCEPTED);
    FLOW_CHECK(check(BlockWith(20, {LockedTx(20, NOT_FINAL)})) == Consensus("bad-txns-nonfinal"));
    FLOW_CHECK(check(BlockWith(20, {LockedTx(20, TxIn::SEQUENCE_FINAL)})) == ACCEPTED);

    // Times: compared with the parent's median time past, which the block's
    // own time does not change (BIP 113).
    FLOW_CHECK(check(BlockWith(20, {LockedTx(median - 1, NOT_FINAL)})) == ACCEPTED);
    Block block = BlockWith(20, {LockedTx(median, NOT_FINAL)});
    block.header.time = UINT64_MAX;
    FLOW_CHECK(check(block) == Consensus("bad-txns-nonfinal"));

    // Every transaction counts, and finality comes before the coinbase's height.
    FLOW_CHECK(check(BlockWith(20, {LockedTx(0, NOT_FINAL), LockedTx(20, NOT_FINAL)})) ==
               Consensus("bad-txns-nonfinal"));
    FLOW_CHECK(check(BlockWith(21, {LockedTx(20, NOT_FINAL)})) == Consensus("bad-txns-nonfinal"));
}

FLOW_TEST(validation, check_tx_inputs)
{
    MapCoinsView base;
    CoinsViewCache cache{&base};
    const OutPoint coinbase_out{TxidFrom(0x11), 0};
    const OutPoint payment_out{TxidFrom(0x22), 1};
    cache.AddCoin(coinbase_out, MakeCoin(50 * COIN, 0, true));
    cache.AddCoin(payment_out, MakeCoin(10 * COIN, 500, false));

    TxValidationState state;
    Amount fee{0};

    // A coinbase spends no coin, so it passes whatever it claims, on a fee of
    // zero.
    {
        const Transaction cb{Coinbase()};
        fee = 7;
        FLOW_CHECK(CheckTxInputs(cb, state, cache, 500, fee));
        FLOW_CHECK_EQUAL(fee, Amount{0});
    }
    // A non-coinbase output is spent at any height, once, and the fee is what
    // the input is worth over the output: nothing when the output takes it
    // all.
    {
        MutableTransaction mt;
        mt.inputs.resize(1);
        mt.inputs[0].prevout = payment_out;
        for (const Amount paid : {10 * COIN, 9 * COIN}) {
            mt.outputs = {TxOut{paid, Program{0, Run(0x40, 32)}}};
            const Transaction tx{mt};
            FLOW_CHECK(CheckTxInputs(tx, state, cache, 1, fee));
            FLOW_CHECK_EQUAL(fee, 10 * COIN - paid);
        }
    }
    // A coinbase output waits COINBASE_MATURITY blocks: one short is too
    // young, exactly that many is not.
    {
        MutableTransaction mt;
        mt.inputs.resize(1);
        mt.inputs[0].prevout = coinbase_out;
        mt.outputs = {TxOut{50 * COIN, Program{0, Run(0x40, 32)}}};
        const Transaction tx{mt};
        FLOW_CHECK(!CheckTxInputs(tx, state, cache, COINBASE_MATURITY - 1, fee));
        FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-premature-spend-of-coinbase");
        FLOW_CHECK(CheckTxInputs(tx, state, cache, COINBASE_MATURITY, fee));
    }
    // An output that is not there at all reads as missing or spent, which is
    // TX_MISSING_INPUTS, so that the mempool can orphan a transaction by it.
    {
        MutableTransaction mt;
        mt.inputs.resize(1);
        mt.inputs[0].prevout = OutPoint{TxidFrom(0x99), 0};
        mt.outputs = {TxOut{COIN, Program{0, Run(0x40, 32)}}};
        const Transaction tx{mt};
        FLOW_CHECK(!CheckTxInputs(tx, state, cache, 500, fee));
        FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-inputs-missingorspent");
        FLOW_CHECK(state.GetResult() == TxValidationResult::TX_MISSING_INPUTS);
    }
    // So does one already spent.
    {
        FLOW_CHECK(cache.SpendCoin(payment_out));
        MutableTransaction mt;
        mt.inputs.resize(1);
        mt.inputs[0].prevout = payment_out;
        mt.outputs = {TxOut{COIN, Program{0, Run(0x40, 32)}}};
        const Transaction tx{mt};
        FLOW_CHECK(!CheckTxInputs(tx, state, cache, 500, fee));
        FLOW_CHECK(state.GetResult() == TxValidationResult::TX_MISSING_INPUTS);
    }
    // An input worth more than MoneyRange on its own.
    {
        const OutPoint huge_out{TxidFrom(0x44), 0};
        cache.AddCoin(huge_out, MakeCoin(MAX_MONEY + 1, 700, false));
        MutableTransaction mt;
        mt.inputs.resize(1);
        mt.inputs[0].prevout = huge_out;
        mt.outputs = {TxOut{COIN, Program{0, Run(0x40, 32)}}};
        const Transaction tx{mt};
        FLOW_CHECK(!CheckTxInputs(tx, state, cache, 700, fee));
        FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-inputvalues-outofrange");
    }
    // Or the sum of the inputs worth more, which is what keeps the running sum
    // from overflowing.
    {
        const OutPoint first{TxidFrom(0x55), 0};
        const OutPoint second{TxidFrom(0x56), 0};
        cache.AddCoin(first, MakeCoin(MAX_MONEY, 800, false));
        cache.AddCoin(second, MakeCoin(COIN, 800, false));
        MutableTransaction mt;
        mt.inputs.resize(2);
        mt.inputs[0].prevout = first;
        mt.inputs[1].prevout = second;
        mt.outputs = {TxOut{COIN, Program{0, Run(0x40, 32)}}};
        const Transaction tx{mt};
        FLOW_CHECK(!CheckTxInputs(tx, state, cache, 800, fee));
        FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-inputvalues-outofrange");
    }
    // An input of a negative amount, which leaves the sum within MoneyRange.
    {
        const OutPoint ten_out{TxidFrom(0x57), 0};
        const OutPoint negative_out{TxidFrom(0x58), 0};
        cache.AddCoin(ten_out, MakeCoin(10 * COIN, 800, false));
        cache.AddCoin(negative_out, MakeCoin(-1, 800, false));
        MutableTransaction mt;
        mt.inputs.resize(2);
        mt.inputs[0].prevout = ten_out;
        mt.inputs[1].prevout = negative_out;
        mt.outputs = {TxOut{COIN, Program{0, Run(0x40, 32)}}};
        const Transaction tx{mt};
        FLOW_CHECK(!CheckTxInputs(tx, state, cache, 800, fee));
        FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-inputvalues-outofrange");
    }
    // Spending more than the inputs are worth, by one unit.
    {
        const OutPoint big_out{TxidFrom(0x33), 0};
        cache.AddCoin(big_out, MakeCoin(10 * COIN, 600, false));
        MutableTransaction mt;
        mt.inputs.resize(1);
        mt.inputs[0].prevout = big_out;
        mt.outputs = {TxOut{10 * COIN + 1, Program{0, Run(0x40, 32)}}};
        const Transaction tx{mt};
        FLOW_CHECK(!CheckTxInputs(tx, state, cache, 600, fee));
        FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-in-belowout");
        FLOW_CHECK(state.GetResult() == TxValidationResult::TX_CONSENSUS);
    }
}
