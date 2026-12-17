// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Regtest blocks mined for the tests of the chainstate: a block on a parent,
// with a coinbase that tells it apart and the transactions a test gives it,
// chains of them, and the node's clock set so that none is too new for it.

#ifndef FLOWCOIN_TEST_UTIL_MINING_H
#define FLOWCOIN_TEST_UTIL_MINING_H

#include <test/util/primitives.h>

#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <util/time.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace flow::test {

inline const ChainParams& RegTest()
{
    static const std::unique_ptr<const ChainParams> params = ChainParams::RegTest();
    return *params;
}

inline const Block& Genesis() { return RegTest().GenesisBlock(); }

/** The node's clock a year past the genesis block while it lives, so that
 *  no block a test mines is too far ahead of it. */
class MockClock
{
public:
    MockClock()
    {
        using namespace std::chrono_literals;
        SetMockTime(std::chrono::seconds{static_cast<int64_t>(Genesis().header.time)} + 24h * 365);
    }
    ~MockClock() { SetMockTime(std::chrono::seconds{0}); }
    MockClock(const MockClock&) = delete;
    MockClock& operator=(const MockClock&) = delete;

    /** Move the clock on by span. */
    void Advance(std::chrono::seconds span) { SetMockTime(GetMockTime() + span); }
};

/** Grind the nonce until the header meets its target or, with fail, until
 *  it does not. */
inline void Grind(BlockHeader& header, bool fail = false)
{
    while (CheckProofOfWork(header.GetHash(), header.bits, RegTest().GetConsensus()) == fail) ++header.nonce;
}

/** Set the merkle root to the transactions' and mine the block again. */
inline void Remine(Block& block)
{
    block.header.merkle_root = BlockMerkleRoot(block);
    Grind(block.header);
}

/** A coinbase whose locktime is height, paying claim to a program of tag,
 *  which tells blocks at one height apart. The program's version, 5, has no
 *  meaning yet, so that anyone can spend the output (Spend). */
inline TransactionRef Coinbase(int height, uint8_t tag, Amount claim = 50 * COIN)
{
    MutableTransaction coinbase;
    coinbase.inputs.resize(1); // the null outpoint
    coinbase.locktime = static_cast<uint64_t>(height);
    coinbase.outputs = {TxOut{claim, Program{5, Run(tag, 32)}}};
    return MakeTransactionRef(std::move(coinbase));
}

/** A transaction that spends prevout, an output of version 5, whose witness
 *  can be anything, and pays value to a program of tag of version 5 too. */
inline TransactionRef Spend(const OutPoint& prevout, Amount value, uint8_t tag)
{
    MutableTransaction tx;
    tx.inputs.resize(1);
    tx.inputs[0].prevout = prevout;
    tx.inputs[0].witness = {Hex("deadbeef")};
    tx.outputs = {TxOut{value, Program{5, Run(tag, 32)}}};
    return MakeTransactionRef(std::move(tx));
}

/** A payment of a coin that need not exist: nothing before a block is
 *  connected looks at what a transaction spends. */
inline TransactionRef Payment(uint8_t tag) { return Spend(OutPoint{TxidFrom(tag), 0}, COIN, tag); }

/** A block at height on parent, holding a coinbase of tag that claims
 *  claim, and then txs, mined. */
inline Block Mine(const BlockHeader& parent, int height, uint8_t tag, std::vector<TransactionRef> txs = {},
                  Amount claim = 50 * COIN)
{
    Block block;
    block.header.version = 1;
    block.header.prev_hash = parent.GetHash();
    block.header.time = parent.time + 600;
    block.header.bits = parent.bits;
    block.transactions.push_back(Coinbase(height, tag, claim));
    for (TransactionRef& tx : txs) block.transactions.push_back(std::move(tx));
    Remine(block);
    return block;
}

/** count blocks of tag, each on the one before, the first at first_height
 *  on parent. */
inline std::vector<Block> MineChain(const BlockHeader& parent, int first_height, int count, uint8_t tag)
{
    std::vector<Block> blocks;
    for (int i = 0; i < count; ++i) {
        blocks.push_back(Mine(i == 0 ? parent : blocks.back().header, first_height + i, tag));
    }
    return blocks;
}

inline std::vector<BlockHeader> HeadersOf(const std::vector<Block>& blocks)
{
    std::vector<BlockHeader> headers;
    for (const Block& block : blocks) headers.push_back(block.header);
    return headers;
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_MINING_H
