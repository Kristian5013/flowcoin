// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// ChainstateManager tests (validation.h), on mined regtest blocks, with
// every invariant of the block index checked after each change: the order
// of the candidates for the tip; the genesis block, loaded once or taken as
// a block; headers taken in, known ones again, and each refusal, with the
// best header through forks and failures; blocks taken in, in order and
// ahead of their ancestors, waiting until those come, with their
// transactions counted and sequence ids in the order they could first be
// connected; blocks nobody asked for, stored only when they may soon join
// the chain; failed blocks, marked with their descendants, and the best
// header and best failed block after them, a mutated block left unmarked;
// the block index written and loaded back; and CheckBlockIndex itself,
// which must abort on each invariant broken.

#include <test/util/abort.h>
#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/tempdir.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <kernel/chainparams.h>
#include <kernel/cs_main.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;
using namespace std::chrono_literals;

namespace {

const ChainParams& RegTest()
{
    static const std::unique_ptr<const ChainParams> params = ChainParams::RegTest();
    return *params;
}

const Block& Genesis() { return RegTest().GenesisBlock(); }

/** The node's clock a year past the genesis block while it lives, so that
 *  no block a test mines is too far ahead of it. */
class Clock
{
public:
    Clock() { SetMockTime(std::chrono::seconds{static_cast<int64_t>(Genesis().header.time)} + 24h * 365); }
    ~Clock() { SetMockTime(0s); }
    Clock(const Clock&) = delete;
    Clock& operator=(const Clock&) = delete;
};

/** Grind the nonce until the header meets its target or, with fail, until
 *  it does not. */
void Grind(BlockHeader& header, bool fail = false)
{
    while (CheckProofOfWork(header.GetHash(), header.bits, RegTest().GetConsensus()) == fail) ++header.nonce;
}

/** Set the merkle root to the transactions' and mine the block again. */
void Remine(Block& block)
{
    block.header.merkle_root = BlockMerkleRoot(block);
    Grind(block.header);
}

/** A coinbase whose locktime is height, paying the subsidy to a program of
 *  tag, which tells blocks at one height apart. */
TransactionRef Coinbase(int height, uint8_t tag)
{
    MutableTransaction coinbase;
    coinbase.inputs.resize(1); // the null outpoint
    coinbase.locktime = static_cast<uint64_t>(height);
    coinbase.outputs = {TxOut{50 * COIN, Program{5, Run(tag, 32)}}};
    return MakeTransactionRef(std::move(coinbase));
}

/** A block at height on parent, holding a coinbase of tag, mined. */
Block Mine(const BlockHeader& parent, int height, uint8_t tag)
{
    Block block;
    block.header.version = 1;
    block.header.prev_hash = parent.GetHash();
    block.header.time = parent.time + 600;
    block.header.bits = parent.bits;
    block.transactions.push_back(Coinbase(height, tag));
    Remine(block);
    return block;
}

/** count blocks of tag, each on the one before, the first at first_height
 *  on parent. */
std::vector<Block> MineChain(const BlockHeader& parent, int first_height, int count, uint8_t tag)
{
    std::vector<Block> blocks;
    for (int i = 0; i < count; ++i) {
        blocks.push_back(Mine(i == 0 ? parent : blocks.back().header, first_height + i, tag));
    }
    return blocks;
}

/** A payment of a coin that need not exist: nothing before a block is
 *  connected looks at what a transaction spends. */
TransactionRef Payment(uint8_t tag)
{
    MutableTransaction tx;
    tx.inputs.resize(1);
    tx.inputs[0].prevout = OutPoint{TxidFrom(tag), 0};
    tx.inputs[0].witness = {Hex("deadbeef")};
    tx.outputs = {TxOut{COIN, Program{5, Run(tag, 32)}}};
    return MakeTransactionRef(std::move(tx));
}

std::vector<BlockHeader> HeadersOf(const std::vector<Block>& blocks)
{
    std::vector<BlockHeader> headers;
    for (const Block& block : blocks) headers.push_back(block.header);
    return headers;
}

std::vector<uint8_t> Serialized(const Block& block)
{
    std::vector<uint8_t> bytes;
    VectorWriter{bytes} << block;
    return bytes;
}

struct Setup {
    bool load_genesis{true};
    /** Set the tip at the genesis block, as a node's is once it connected it. */
    bool tip_at_genesis{true};
    bool check_block_index{true};
    arith_uint256 minimum_chain_work{};
    uint32_t max_blockfile_size{node::MAX_BLOCKFILE_SIZE};
};

/** A chainstate manager of regtest blocks in a directory of its own. */
class TestChainstate
{
public:
    explicit TestChainstate(std::string_view name, const Setup& setup = {})
        : m_dir{name}, m_chainman{{.chainparams = RegTest(),
                                   .check_block_index = setup.check_block_index,
                                   .minimum_chain_work = setup.minimum_chain_work},
                                  {.blocks_dir = m_dir.Path(), .max_blockfile_size = setup.max_blockfile_size}}
    {
        if (setup.load_genesis) m_chainman.LoadGenesisBlock();
        if (setup.tip_at_genesis) {
            LOCK(cs_main);
            m_chainman.ActiveChain().SetTip(*Index(Genesis()));
        }
    }

    ChainstateManager& Chainman() { return m_chainman; }
    node::BlockManager& Blockman() { return m_chainman.GetBlockManager(); }

    /** The index of the block of header; null if there is none. */
    BlockIndex* Index(const BlockHeader& header)
    {
        LOCK(cs_main);
        return Blockman().LookupBlockIndex(header.GetHash());
    }
    BlockIndex* Index(const Block& block) { return Index(block.header); }

    bool Headers(const std::vector<Block>& blocks, BlockValidationState& state, const BlockIndex** last = nullptr,
                 bool min_pow_checked = true)
    {
        return m_chainman.ProcessNewBlockHeaders(HeadersOf(blocks), min_pow_checked, state, last);
    }

    bool Accept(const Block& block, BlockValidationState& state, bool requested = true, bool* new_block = nullptr,
                BlockIndex** index = nullptr)
    {
        LOCK(cs_main);
        return m_chainman.AcceptBlock(std::make_shared<const Block>(block), state, index, requested, new_block,
                                      /*min_pow_checked=*/true);
    }

    /** Take every block in, asked for, each of which must pass. */
    void AcceptAll(const std::vector<Block>& blocks)
    {
        for (const Block& block : blocks) {
            BlockValidationState state;
            FLOW_CHECK(Accept(block, state));
        }
    }

    /** Move the tip to block and drop the candidates worse than it, as
     *  moving the tip does once the blocks up to it are connected. */
    void SetTip(const Block& block)
    {
        LOCK(cs_main);
        m_chainman.ActiveChain().SetTip(*Index(block));
        m_chainman.ActiveChainstate().PruneBlockIndexCandidates();
    }

    bool IsCandidate(const Block& block)
    {
        LOCK(cs_main);
        return m_chainman.ActiveChainstate().Candidates().contains(Index(block));
    }

    /** Whether block waits under its parent for an ancestor's transactions. */
    bool Waits(const Block& block)
    {
        LOCK(cs_main);
        const BlockIndex* index = Index(block);
        const auto [first, last] = Blockman().BlocksUnlinked().equal_range(index->pprev);
        return std::any_of(first, last, [&](const auto& entry) { return entry.second == index; });
    }

    BlockIndex* BestHeader()
    {
        LOCK(cs_main);
        return m_chainman.BestHeader();
    }

    BlockIndex* BestInvalid()
    {
        LOCK(cs_main);
        return m_chainman.BestInvalid();
    }

    size_t Size()
    {
        LOCK(cs_main);
        return Blockman().GetAllBlockIndices().size();
    }

private:
    TempDir m_dir;
    ChainstateManager m_chainman;
};

bool Failed(const BlockIndex* index) { return (index->status & BLOCK_FAILED_VALID) != 0; }

bool HasData(const BlockIndex* index) { return (index->status & BLOCK_HAVE_DATA) != 0; }

bool Refused(const BlockValidationState& state, BlockValidationResult result, std::string_view reason)
{
    return state.IsInvalid() && state.GetResult() == result && state.GetRejectReason() == reason;
}

} // namespace

FLOW_TEST(validation_chainstatemanager, candidate_order)
{
    // Worst first: by chain work, then by sequence id, the lower the better,
    // then by address, the lower the better. A block is no worse than
    // itself.
    std::array<BlockIndex, 2> blocks{}; // low below high
    BlockIndex& low = blocks[0];
    BlockIndex& high = blocks[1];
    const node::BlockIndexWorkComparator worse;
    FLOW_CHECK(worse(&high, &low) && !worse(&low, &high) && !worse(&low, &low));
    high.sequence_id = SEQ_ID_BEST_CHAIN_FROM_DISK;
    FLOW_CHECK(worse(&low, &high) && !worse(&high, &low));
    low.chain_work = 1;
    FLOW_CHECK(worse(&high, &low) && !worse(&low, &high));
}

FLOW_TEST(validation_chainstatemanager, genesis_block)
{
    Clock clock;
    TestChainstate chain{"chainstatemanager_genesis", {.tip_at_genesis = false}};
    ChainstateManager& chainman = chain.Chainman();
    const BlockIndex* genesis = chain.Index(Genesis());
    {
        LOCK(cs_main);
        FLOW_CHECK(genesis != nullptr && genesis->pprev == nullptr);
        FLOW_CHECK(HasData(genesis) && (genesis->status & BLOCK_VALID_MASK) == BLOCK_VALID_TRANSACTIONS);
        FLOW_CHECK_EQUAL(genesis->tx_count, 1u);
        FLOW_CHECK_EQUAL(genesis->chain_tx_count, 1u);
        FLOW_CHECK_EQUAL(genesis->sequence_id, SEQ_ID_INIT_FROM_DISK + 1);
        FLOW_CHECK(chainman.BestHeader() == genesis && chainman.BestInvalid() == nullptr);
        FLOW_CHECK(chainman.ActiveChainstate().Candidates().size() == 1 && chain.IsCandidate(Genesis()));
        FLOW_CHECK(Serialized(chain.Blockman().ReadBlock(*genesis)) == Serialized(Genesis()));
        FLOW_CHECK(chain.Blockman().GetBlockFileInfo(0)->blocks == 1);
    }
    // Loaded once.
    chainman.LoadGenesisBlock();
    FLOW_CHECK(chain.Size() == 1);
    FLOW_CHECK(WITH_LOCK(cs_main, return chain.Blockman().GetBlockFileInfo(0)->blocks) == 1);
    // With no tip, the genesis block may be the whole block index, and
    // nothing else.
    FLOW_CHECK(!Aborts([&] { chainman.CheckBlockIndex(); }));
    FLOW_CHECK(Aborts([&] {
        BlockValidationState state;
        chain.Headers({Mine(Genesis().header, 1, 0x01)}, state);
    }));
    {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(*chain.Index(Genesis()));
    }

    // The genesis block again, as a header or as a block, is known.
    BlockValidationState state;
    const BlockIndex* last = nullptr;
    FLOW_CHECK(chain.Headers({Genesis()}, state, &last) && last == genesis);
    bool new_block = true;
    BlockIndex* index = nullptr;
    FLOW_CHECK(chain.Accept(Genesis(), state, true, &new_block, &index) && !new_block && index == genesis);
    // Even its header is refused without the anti-DoS check, as in Bitcoin
    // Core: the check comes before anything else for it.
    FLOW_CHECK(!chain.Headers({Genesis()}, state, nullptr, /*min_pow_checked=*/false));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_HEADER_LOW_WORK, "too-little-chainwork"));

    // Without LoadGenesisBlock, the genesis block can come as any block,
    // with nothing to check it against, even unasked for, with no tip to
    // compare its work with.
    TestChainstate bare{"chainstatemanager_genesis_bare", {.load_genesis = false, .tip_at_genesis = false}};
    FLOW_CHECK(bare.Size() == 0 && bare.BestHeader() == nullptr);
    state = {};
    FLOW_CHECK(bare.Accept(Genesis(), state, /*requested=*/false, &new_block) && new_block);
    {
        LOCK(cs_main);
        const BlockIndex* loaded = bare.Index(Genesis());
        FLOW_CHECK(loaded != nullptr && HasData(loaded) && loaded->chain_tx_count == 1);
        FLOW_CHECK(bare.IsCandidate(Genesis()) && bare.BestHeader() == loaded);
    }
}

FLOW_TEST(validation_chainstatemanager, headers)
{
    Clock clock;
    TestChainstate chain{"chainstatemanager_headers"};
    const std::vector<Block> blocks = MineChain(Genesis().header, 1, 10, 0x01);

    // A chain of headers comes in, each block at BLOCK_VALID_TREE with
    // nothing on disk and no sequence id of its own, and the last is the
    // best header.
    BlockValidationState state;
    const BlockIndex* last = nullptr;
    FLOW_CHECK(chain.Headers(blocks, state, &last) && state.IsValid());
    FLOW_CHECK(last == chain.Index(blocks.back()));
    for (size_t i = 0; i < blocks.size(); ++i) {
        LOCK(cs_main);
        const BlockIndex* index = chain.Index(blocks[i]);
        FLOW_CHECK(index != nullptr && index->height == static_cast<int>(i) + 1);
        FLOW_CHECK((index->status & BLOCK_VALID_MASK) == BLOCK_VALID_TREE && (index->status & BLOCK_HAVE_MASK) == 0);
        FLOW_CHECK(index->tx_count == 0 && index->chain_tx_count == 0);
        FLOW_CHECK_EQUAL(index->sequence_id, SEQ_ID_INIT_FROM_DISK);
        FLOW_CHECK(!chain.IsCandidate(blocks[i]));
    }
    FLOW_CHECK(chain.BestHeader() == last);
    FLOW_CHECK(chain.Size() == 11);

    // Known headers are taken as they are.
    const BlockIndex* known = nullptr;
    FLOW_CHECK(chain.Headers({blocks[3], blocks[4]}, state, &known) && known == chain.Index(blocks[4]));
    FLOW_CHECK(chain.Size() == 11);

    // A header whose parent is unknown.
    const std::vector<Block> next = MineChain(blocks.back().header, 11, 2, 0x01);
    FLOW_CHECK(!chain.Headers({next[1]}, state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_MISSING_PREV, "prev-blk-not-found"));
    FLOW_CHECK(chain.Index(next[1]) == nullptr);

    // Headers come in until one fails: the one before it is the last taken.
    Block bad_bits = Mine(next[0].header, 12, 0x02);
    bad_bits.header.bits = 0x2000ffff; // harder than the parent's
    Grind(bad_bits.header);
    state = {};
    last = nullptr;
    FLOW_CHECK(!chain.Headers({next[0], bad_bits, Mine(next[0].header, 12, 0x03)}, state, &last));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_INVALID_HEADER, "bad-diffbits"));
    FLOW_CHECK(last == chain.Index(next[0]) && last != nullptr);
    FLOW_CHECK(chain.Index(bad_bits) == nullptr && chain.Index(Mine(next[0].header, 12, 0x03)) == nullptr);
    FLOW_CHECK(chain.Size() == 12);

    // A header that fails its proof of work.
    Block no_work = Mine(next[0].header, 12, 0x04);
    Grind(no_work.header, /*fail=*/true);
    state = {};
    FLOW_CHECK(!chain.Headers({no_work}, state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_INVALID_HEADER, "high-hash"));

    // A header no later than its parent's median time past.
    Block too_old = Mine(next[0].header, 12, 0x05);
    too_old.header.time = chain.Index(next[0])->GetMedianTimePast();
    Grind(too_old.header);
    state = {};
    FLOW_CHECK(!chain.Headers({too_old}, state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_INVALID_HEADER, "time-too-old"));
    FLOW_CHECK(chain.Index(too_old) == nullptr);

    // A header more than 2 hours past the node's clock is early, not
    // invalid: it is not kept, and comes in once the clock moves on.
    Block early = Mine(next[0].header, 12, 0x06);
    const auto now = static_cast<uint64_t>(TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()));
    early.header.time = now + 2 * 60 * 60 + 1;
    Grind(early.header);
    state = {};
    FLOW_CHECK(!chain.Headers({early}, state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new"));
    FLOW_CHECK(chain.Index(early) == nullptr);
    SetMockTime(GetMockTime() + 1s);
    state = {};
    FLOW_CHECK(chain.Headers({early}, state) && chain.Index(early) != nullptr);

    // Without the anti-DoS check a new header is not added; a known one is
    // taken.
    state = {};
    FLOW_CHECK(!chain.Headers({next[1]}, state, nullptr, /*min_pow_checked=*/false));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_HEADER_LOW_WORK, "too-little-chainwork"));
    FLOW_CHECK(chain.Index(next[1]) == nullptr);
    state = {};
    FLOW_CHECK(chain.Headers({blocks[2]}, state, nullptr, /*min_pow_checked=*/false));
}

FLOW_TEST(validation_chainstatemanager, best_header)
{
    Clock clock;
    TestChainstate chain{"chainstatemanager_best_header"};
    // Every regtest block has the same work, so a chain's work goes with
    // its height.
    const std::vector<Block> a = MineChain(Genesis().header, 1, 5, 0x01);
    const std::vector<Block> b = MineChain(a[1].header, 3, 3, 0x02); // up to height 5, as a's
    const std::vector<Block> c = MineChain(a[1].header, 3, 4, 0x03); // up to height 6
    BlockValidationState state;
    FLOW_CHECK(chain.Headers(a, state));
    FLOW_CHECK(chain.BestHeader() == chain.Index(a.back()));
    // A branch of as much work does not take over: the first stays.
    FLOW_CHECK(chain.Headers(b, state));
    FLOW_CHECK(chain.BestHeader() == chain.Index(a.back()));
    // One of more work does.
    FLOW_CHECK(chain.Headers(c, state));
    FLOW_CHECK(chain.BestHeader() == chain.Index(c.back()));
    // A header taken with a block counts as well.
    const Block d = Mine(c.back().header, 7, 0x04);
    FLOW_CHECK(chain.Accept(d, state));
    FLOW_CHECK(chain.BestHeader() == chain.Index(d));

    // A failure leaves the best header, unless the best header or an
    // ancestor failed: then the best header is found again, the tip unless a
    // block that did not fail has more work. p and q are chains of the same
    // work, p's first.
    TestChainstate other{"chainstatemanager_best_header_failures"};
    const std::vector<Block> p = MineChain(Genesis().header, 1, 3, 0x05);
    const std::vector<Block> q = MineChain(Genesis().header, 1, 3, 0x06);
    other.AcceptAll(p);
    other.AcceptAll(q);
    other.SetTip(q.back());
    FLOW_CHECK(other.BestHeader() == other.Index(p.back()));
    state = {};
    FLOW_CHECK(!other.Accept(Mine(p[0].header, 9, 0x07), state)); // the coinbase's height is wrong
    FLOW_CHECK(other.BestHeader() == other.Index(p.back()));
    // A block on p's last fails, the best header it was: q's last, the tip,
    // has as much work as any block left, and is the best header.
    const Block fails = Mine(p.back().header, 9, 0x08); // the coinbase's height is wrong
    state = {};
    FLOW_CHECK(other.Headers({fails}, state) && other.BestHeader() == other.Index(fails));
    FLOW_CHECK(!other.Accept(fails, state) && other.BestHeader() == other.Index(q.back()));
    // With p's last the tip, p's last is.
    other.SetTip(p.back());
    state = {};
    FLOW_CHECK(!other.Accept(Mine(p.back().header, 9, 0x09), state)); // the coinbase's height is wrong
    FLOW_CHECK(other.BestHeader() == other.Index(p.back()));
}

FLOW_TEST(validation_chainstatemanager, blocks)
{
    Clock clock;
    // Each block in a file of its own, after the genesis block's.
    TestChainstate chain{"chainstatemanager_blocks", {.max_blockfile_size = 1}};
    ChainstateManager& chainman = chain.Chainman();
    std::vector<Block> blocks = MineChain(Genesis().header, 1, 3, 0x01);
    // A block of three transactions.
    blocks.push_back(Mine(blocks.back().header, 4, 0x01));
    blocks.back().transactions.push_back(Payment(0x10));
    blocks.back().transactions.push_back(Payment(0x11));
    Remine(blocks.back());

    // Each block is written and its transactions counted, the chain's too,
    // and it is a candidate for the tip with the next sequence id.
    uint64_t chain_tx_count = 1;
    for (size_t i = 0; i < blocks.size(); ++i) {
        BlockValidationState state;
        bool new_block = false;
        BlockIndex* index = nullptr;
        FLOW_CHECK(chain.Accept(blocks[i], state, true, &new_block, &index) && state.IsValid());
        FLOW_CHECK(new_block && index != nullptr && index == chain.Index(blocks[i]));
        LOCK(cs_main);
        chain_tx_count += blocks[i].transactions.size();
        FLOW_CHECK(HasData(index) && (index->status & BLOCK_VALID_MASK) == BLOCK_VALID_TRANSACTIONS);
        FLOW_CHECK_EQUAL(index->tx_count, blocks[i].transactions.size());
        FLOW_CHECK_EQUAL(index->chain_tx_count, chain_tx_count);
        FLOW_CHECK_EQUAL(index->sequence_id, SEQ_ID_INIT_FROM_DISK + 2 + static_cast<int32_t>(i));
        FLOW_CHECK(chain.IsCandidate(blocks[i]) && chainman.BestHeader() == index);
        FLOW_CHECK_EQUAL(index->file, static_cast<int>(i) + 1);
        FLOW_CHECK(Serialized(chain.Blockman().ReadBlock(*index)) == Serialized(blocks[i]));
    }
    FLOW_CHECK_EQUAL(chain_tx_count, 7u);
    FLOW_CHECK(WITH_LOCK(cs_main, return chain.Blockman().MaxBlockfileNum()) == 4);

    // A block on disk is taken as it is, and not written again.
    BlockValidationState state;
    bool new_block = true;
    BlockIndex* index = nullptr;
    FLOW_CHECK(chain.Accept(blocks[1], state, true, &new_block, &index) && !new_block);
    FLOW_CHECK(index == chain.Index(blocks[1]) && index->sequence_id == SEQ_ID_INIT_FROM_DISK + 3);
    FLOW_CHECK(WITH_LOCK(cs_main, return chain.Blockman().MaxBlockfileNum()) == 4);
}


FLOW_TEST(validation_chainstatemanager, blocks_out_of_order)
{
    Clock clock;
    TestChainstate chain{"chainstatemanager_out_of_order"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 4, 0x01);
    BlockValidationState state;
    FLOW_CHECK(chain.Headers(a, state));

    // Blocks ahead of an ancestor's are written and wait under their
    // parents, with no sequence id of their own and not candidates.
    for (const size_t i : {size_t{2}, size_t{3}, size_t{1}}) {
        bool new_block = false;
        FLOW_CHECK(chain.Accept(a[i], state, true, &new_block) && new_block);
        LOCK(cs_main);
        const BlockIndex* index = chain.Index(a[i]);
        FLOW_CHECK(HasData(index) && index->tx_count == 1 && index->chain_tx_count == 0);
        FLOW_CHECK_EQUAL(index->sequence_id, SEQ_ID_INIT_FROM_DISK);
        FLOW_CHECK(chain.Waits(a[i]) && !chain.IsCandidate(a[i]));
    }
    // The first block lets every block after it be connected, in turn, each
    // with the next sequence id.
    FLOW_CHECK(chain.Accept(a[0], state));
    for (size_t i = 0; i < a.size(); ++i) {
        LOCK(cs_main);
        const BlockIndex* index = chain.Index(a[i]);
        FLOW_CHECK_EQUAL(index->chain_tx_count, i + 2);
        FLOW_CHECK_EQUAL(index->sequence_id, SEQ_ID_INIT_FROM_DISK + 2 + static_cast<int32_t>(i));
        FLOW_CHECK(!chain.Waits(a[i]) && chain.IsCandidate(a[i]));
    }
    FLOW_CHECK(WITH_LOCK(cs_main, return chain.Blockman().BlocksUnlinked().empty()));

    // Siblings that wait for their parent come after it in the order they
    // came, and their children after them.
    const Block parent = Mine(a.back().header, 5, 0x02);
    const Block first = Mine(parent.header, 6, 0x03);
    const Block second = Mine(parent.header, 6, 0x04);
    const Block grandchild = Mine(second.header, 7, 0x05);
    FLOW_CHECK(chain.Headers({parent}, state));
    FLOW_CHECK(chain.Accept(first, state) && chain.Accept(second, state) && chain.Accept(grandchild, state));
    FLOW_CHECK(chain.Waits(first) && chain.Waits(second) && chain.Waits(grandchild));
    FLOW_CHECK(chain.Accept(parent, state));
    LOCK(cs_main);
    const int32_t base = chain.Index(parent)->sequence_id;
    FLOW_CHECK_EQUAL(base, SEQ_ID_INIT_FROM_DISK + 6);
    FLOW_CHECK_EQUAL(chain.Index(first)->sequence_id, base + 1);
    FLOW_CHECK_EQUAL(chain.Index(second)->sequence_id, base + 2);
    FLOW_CHECK_EQUAL(chain.Index(grandchild)->sequence_id, base + 3);
    FLOW_CHECK_EQUAL(chain.Index(grandchild)->chain_tx_count, 8u);
    FLOW_CHECK(chain.IsCandidate(first) && chain.IsCandidate(second) && chain.IsCandidate(grandchild));
    FLOW_CHECK(chain.Blockman().BlocksUnlinked().empty());
}

FLOW_TEST(validation_chainstatemanager, unrequested_blocks)
{
    Clock clock;
    TestChainstate chain{"chainstatemanager_unrequested"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 3, 0x01);
    chain.AcceptAll(a);
    chain.SetTip(a.back());
    BlockValidationState state;
    bool new_block = true;

    // Less work than the tip: the header is taken, and the block is stored
    // only if it was asked for.
    const std::vector<Block> side = MineChain(a[0].header, 2, 2, 0x02);
    FLOW_CHECK(chain.Accept(side[0], state, /*requested=*/false, &new_block) && !new_block);
    FLOW_CHECK(chain.Index(side[0]) != nullptr && !HasData(chain.Index(side[0])));
    FLOW_CHECK(chain.Accept(side[0], state, /*requested=*/true, &new_block) && new_block);
    FLOW_CHECK(HasData(chain.Index(side[0])) && !chain.IsCandidate(side[0]));
    // As much work as the tip is enough; the tip, there first, stays ahead.
    FLOW_CHECK(chain.Accept(side[1], state, /*requested=*/false, &new_block) && new_block);
    FLOW_CHECK(HasData(chain.Index(side[1])) && !chain.IsCandidate(side[1]));

    // More than MIN_BLOCKS_TO_KEEP blocks past the tip.
    const std::vector<Block> ahead = MineChain(a.back().header, 4, MIN_BLOCKS_TO_KEEP + 1, 0x03);
    FLOW_CHECK(chain.Headers(ahead, state));
    const Block& last_kept = ahead[ahead.size() - 2];
    const Block& too_far = ahead.back();
    FLOW_CHECK(chain.Index(last_kept)->height == 3 + MIN_BLOCKS_TO_KEEP);
    FLOW_CHECK(chain.Accept(last_kept, state, /*requested=*/false, &new_block) && new_block);
    FLOW_CHECK(HasData(chain.Index(last_kept)) && chain.Waits(last_kept));
    FLOW_CHECK(chain.Accept(too_far, state, /*requested=*/false, &new_block) && !new_block);
    FLOW_CHECK(!HasData(chain.Index(too_far)));
    FLOW_CHECK(chain.Accept(too_far, state, /*requested=*/true, &new_block) && new_block);
    FLOW_CHECK(HasData(chain.Index(too_far)));

    // Less work than the minimum chain work.
    const std::vector<Block> b = MineChain(Genesis().header, 1, 5, 0x04);
    FLOW_CHECK(chain.Headers(b, state));
    const arith_uint256 minimum = WITH_LOCK(cs_main, return chain.Index(b[3])->chain_work);
    TestChainstate guarded{"chainstatemanager_minimum_work", {.minimum_chain_work = minimum}};
    FLOW_CHECK(guarded.Headers(b, state));
    FLOW_CHECK(guarded.Accept(b[2], state, /*requested=*/false, &new_block) && !new_block);
    FLOW_CHECK(!HasData(guarded.Index(b[2])));
    FLOW_CHECK(guarded.Accept(b[3], state, /*requested=*/false, &new_block) && new_block);
    FLOW_CHECK(HasData(guarded.Index(b[3])));
    FLOW_CHECK(guarded.Accept(b[2], state, /*requested=*/true, &new_block) && new_block);
}

FLOW_TEST(validation_chainstatemanager, invalid_blocks)
{
    Clock clock;
    TestChainstate chain{"chainstatemanager_invalid"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 3, 0x01);
    chain.AcceptAll(a);
    // A branch off a's first block, its first block's coinbase of the wrong
    // height, its headers past a's.
    std::vector<Block> x{Mine(a[0].header, 7, 0x02)};
    for (const Block& block : MineChain(x[0].header, 3, 4, 0x02)) x.push_back(block);
    BlockValidationState state;
    FLOW_CHECK(chain.Headers(x, state));
    FLOW_CHECK(chain.BestHeader() == chain.Index(x.back()));

    // The block fails, and its descendants with it: the best header goes
    // back to a's, and the failed block is the best failed one.
    bool new_block = true;
    BlockIndex* index = nullptr;
    FLOW_CHECK(!chain.Accept(x[0], state, true, &new_block, &index) && !new_block);
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-height"));
    FLOW_CHECK(index == chain.Index(x[0]));
    for (const Block& block : x) FLOW_CHECK(Failed(chain.Index(block)) && !HasData(chain.Index(block)));
    FLOW_CHECK(chain.BestHeader() == chain.Index(a.back()));
    FLOW_CHECK(chain.BestInvalid() == chain.Index(x[0]));
    for (const Block& block : a) FLOW_CHECK(!Failed(chain.Index(block)) && chain.IsCandidate(block));

    // The block and its descendants are refused as known to have failed,
    // and a header on them as on a failed parent.
    state = {};
    index = nullptr;
    FLOW_CHECK(!chain.Accept(x[0], state, true, nullptr, &index) && index == chain.Index(x[0]));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_CACHED_INVALID, "duplicate-invalid"));
    state = {};
    FLOW_CHECK(!chain.Accept(x[2], state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_CACHED_INVALID, "duplicate-invalid"));
    state = {};
    const Block on_failed = Mine(x.back().header, 7, 0x03);
    FLOW_CHECK(!chain.Headers({on_failed}, state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_INVALID_PREV, "bad-prevblk"));
    FLOW_CHECK(chain.Index(on_failed) == nullptr);

    // A block that fails with more work becomes the best failed one, and the
    // best header, which it was, goes back.
    Block two_coinbases = Mine(a.back().header, 4, 0x04);
    two_coinbases.transactions.push_back(Coinbase(4, 0x05));
    Remine(two_coinbases);
    state = {};
    FLOW_CHECK(!chain.Accept(two_coinbases, state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-multiple"));
    FLOW_CHECK(Failed(chain.Index(two_coinbases)));
    FLOW_CHECK(chain.BestInvalid() == chain.Index(two_coinbases));
    FLOW_CHECK(chain.BestHeader() == chain.Index(a.back()));
    // One with as much work does not, nor one with less.
    state = {};
    const Block equal = Mine(a.back().header, 5, 0x06); // the coinbase's height is wrong
    FLOW_CHECK(!chain.Accept(equal, state) && Failed(chain.Index(equal)));
    FLOW_CHECK(chain.BestInvalid() == chain.Index(two_coinbases));
    state = {};
    const Block less = Mine(a[0].header, 3, 0x07); // the coinbase's height is wrong
    FLOW_CHECK(!chain.Accept(less, state) && Failed(chain.Index(less)));
    FLOW_CHECK(chain.BestInvalid() == chain.Index(two_coinbases));
    FLOW_CHECK(chain.BestHeader() == chain.Index(a.back()));

    // A mutated block says nothing about the block its header names, which
    // is not marked, and comes in when it does.
    const Block good = Mine(a.back().header, 4, 0x08);
    Block mutated = good;
    mutated.transactions.push_back(Payment(0x09));
    state = {};
    FLOW_CHECK(!chain.Accept(mutated, state));
    FLOW_CHECK(Refused(state, BlockValidationResult::BLOCK_MUTATED, "bad-txnmrklroot"));
    FLOW_CHECK(chain.Index(good) != nullptr && !Failed(chain.Index(good)) && !HasData(chain.Index(good)));
    FLOW_CHECK(chain.BestInvalid() == chain.Index(two_coinbases));
    state = {};
    FLOW_CHECK(chain.Accept(good, state) && HasData(chain.Index(good)) && chain.IsCandidate(good));
    FLOW_CHECK(chain.BestHeader() == chain.Index(good));
}

FLOW_TEST(validation_chainstatemanager, best_header_without_tip)
{
    // Before the tip is first set, a failure finds the best header among
    // all the blocks that did not fail.
    Clock clock;
    TestChainstate chain{"chainstatemanager_no_tip", {.tip_at_genesis = false, .check_block_index = false}};
    std::vector<Block> x{Mine(Genesis().header, 5, 0x01)}; // the coinbase's height is wrong
    for (const Block& block : MineChain(x[0].header, 2, 2, 0x01)) x.push_back(block);
    BlockValidationState state;
    FLOW_CHECK(chain.Headers(x, state) && chain.BestHeader() == chain.Index(x.back()));
    FLOW_CHECK(!chain.Accept(x[0], state));
    FLOW_CHECK(chain.BestHeader() == chain.Index(Genesis()));
}

FLOW_TEST(validation_chainstatemanager, reload)
{
    Clock clock;
    TempDir dir{"chainstatemanager_reload"};
    const std::vector<Block> a = MineChain(Genesis().header, 1, 5, 0x01);
    // A failed branch of more work than a, and seven more tips of a's work.
    std::vector<Block> x{Mine(a[0].header, 9, 0x02)}; // the coinbase's height is wrong
    for (const Block& block : MineChain(x[0].header, 3, 5, 0x02)) x.push_back(block);
    std::vector<Block> twins;
    for (uint8_t tag = 0x03; tag <= 0x09; ++tag) twins.push_back(Mine(a[3].header, 5, tag));
    std::vector<BlockHeader> headers = HeadersOf(a);
    for (const Block& block : x) headers.push_back(block.header);
    for (const Block& block : twins) headers.push_back(block.header);
    {
        ChainstateManager chainman{{.chainparams = RegTest(), .check_block_index = true}, {.blocks_dir = dir.Path()}};
        node::BlockManager& blockman = chainman.GetBlockManager();
        chainman.LoadGenesisBlock();
        WITH_LOCK(cs_main, chainman.ActiveChain().SetTip(*blockman.LookupBlockIndex(Genesis().header.GetHash())));
        BlockValidationState state;
        FLOW_CHECK(chainman.ProcessNewBlockHeaders(headers, true, state));
        // The headers are written first, so that what changes after is
        // written only if it was marked to be.
        LOCK(cs_main);
        blockman.WriteBlockIndexDB();
        for (size_t i = 0; i < 3; ++i) {
            FLOW_CHECK(chainman.AcceptBlock(std::make_shared<const Block>(a[i]), state, nullptr, true, nullptr, true));
        }
        FLOW_CHECK(!chainman.AcceptBlock(std::make_shared<const Block>(x[0]), state, nullptr, true, nullptr, true));
        blockman.WriteBlockIndexDB();
    }
    // The failed block's descendants were written failed, as the block was,
    // not left for a load to mark.
    {
        node::BlockTreeDB db{(std::filesystem::path{dir.Path()} / "index").string(), {}};
        std::map<uint256, BlockIndex> records;
        db.LoadBlockIndexGuts(RegTest().GetConsensus(), [&](const uint256& hash) -> BlockIndex* {
            if (hash.IsNull()) return nullptr;
            auto [it, inserted] = records.try_emplace(hash);
            if (inserted) it->second.phash_block = &it->first;
            return &it->second;
        });
        for (const Block& block : x) FLOW_CHECK(Failed(&records.at(block.header.GetHash())));
    }

    ChainstateManager chainman{{.chainparams = RegTest()}, {.blocks_dir = dir.Path()}};
    node::BlockManager& blockman = chainman.GetBlockManager();
    LOCK(cs_main);
    chainman.LoadBlockIndex();
    const auto index = [&](const Block& block) { return blockman.LookupBlockIndex(block.header.GetHash()); };
    // The blocks come back with their data and their failures, each with
    // the sequence id of a block loaded.
    for (size_t i = 0; i < a.size(); ++i) {
        FLOW_CHECK(HasData(index(a[i])) == (i < 3));
        FLOW_CHECK(index(a[i])->chain_tx_count == (i < 3 ? i + 2 : 0));
    }
    for (const Block& block : x) FLOW_CHECK(Failed(index(block)));
    for (const BlockIndex* block : blockman.GetAllBlockIndices()) {
        FLOW_CHECK_EQUAL(block->sequence_id, SEQ_ID_INIT_FROM_DISK);
    }
    // The best header is the tip of most work that did not fail, of those
    // of the same work the one at the lowest address; the best failed block
    // is the failed one of most work.
    std::vector<BlockIndex*> tips{index(a.back())};
    for (const Block& block : twins) tips.push_back(index(block));
    FLOW_CHECK(chainman.BestHeader() == *std::ranges::min_element(tips, std::less<const BlockIndex*>{}));
    FLOW_CHECK(chainman.BestInvalid() == index(x.back()));
    // The genesis block is not written again.
    chainman.LoadGenesisBlock();
    FLOW_CHECK(blockman.GetBlockFileInfo(0)->blocks == 4);

    // An empty block index has neither.
    TempDir empty_dir{"chainstatemanager_reload_empty"};
    ChainstateManager empty{{.chainparams = RegTest()}, {.blocks_dir = empty_dir.Path()}};
    empty.LoadBlockIndex();
    FLOW_CHECK(empty.BestHeader() == nullptr && empty.BestInvalid() == nullptr);
}

FLOW_TEST(validation_chainstatemanager, reload_past_failure)
{
    // Headers of more work than a failed block's, loaded back: they make the
    // best header, and the best failed block is still the failed one.
    Clock clock;
    TempDir dir{"chainstatemanager_reload_past"};
    const Block failed = Mine(Genesis().header, 9, 0x01); // the coinbase's height is wrong
    const std::vector<Block> a = MineChain(Genesis().header, 1, 2, 0x02);
    {
        ChainstateManager chainman{{.chainparams = RegTest()}, {.blocks_dir = dir.Path()}};
        chainman.LoadGenesisBlock();
        BlockValidationState state;
        FLOW_CHECK(chainman.ProcessNewBlockHeaders(HeadersOf(a), true, state));
        LOCK(cs_main);
        FLOW_CHECK(!chainman.AcceptBlock(std::make_shared<const Block>(failed), state, nullptr, true, nullptr, true));
        chainman.GetBlockManager().WriteBlockIndexDB();
    }
    ChainstateManager chainman{{.chainparams = RegTest()}, {.blocks_dir = dir.Path()}};
    const node::BlockManager& blockman = chainman.GetBlockManager();
    LOCK(cs_main);
    chainman.LoadBlockIndex();
    FLOW_CHECK(chainman.BestHeader() == blockman.LookupBlockIndex(a.back().header.GetHash()));
    FLOW_CHECK(chainman.BestInvalid() == blockman.LookupBlockIndex(failed.header.GetHash()));
}

FLOW_TEST(validation_chainstatemanager, check_block_index)
{
    // CheckBlockIndex, which every other test runs after each change, must
    // abort on each invariant broken.
    Clock clock;
    TestChainstate chain{"chainstatemanager_check"};
    ChainstateManager& chainman = chain.Chainman();
    // The tip at the genesis block; a1 and a2 with their data, a3 a header,
    // a4 with its data, waiting for a3's; c2 with its data and d3 a header,
    // off a1 and a2; x2 failed off a1, with x3, a header, under it.
    const std::vector<Block> a = MineChain(Genesis().header, 1, 4, 0x01);
    const Block c2 = Mine(a[0].header, 2, 0x02);
    const Block d3 = Mine(a[1].header, 3, 0x03);
    const Block x2 = Mine(a[0].header, 8, 0x04); // the coinbase's height is wrong
    const Block x3 = Mine(x2.header, 3, 0x04);
    BlockValidationState state;
    FLOW_CHECK(chain.Headers(a, state) && chain.Headers({d3, x2, x3}, state));
    FLOW_CHECK(chain.Accept(a[0], state) && chain.Accept(a[1], state) && chain.Accept(a[3], state));
    FLOW_CHECK(chain.Accept(c2, state) && !chain.Accept(x2, state));
    BlockIndex* const genesis = chain.Index(Genesis());
    BlockIndex* const a1 = chain.Index(a[0]);
    BlockIndex* const a2 = chain.Index(a[1]);
    BlockIndex* const a3 = chain.Index(a[2]);
    BlockIndex* const a4 = chain.Index(a[3]);
    BlockIndex* const d3_index = chain.Index(d3);
    BlockIndex* const x3_index = chain.Index(x3);
    FLOW_CHECK(chain.Waits(a[3]) && Failed(x3_index));
    const auto aborts = [&](auto&& corrupt) {
        return Aborts([&] {
            {
                LOCK(cs_main);
                corrupt();
            }
            chainman.CheckBlockIndex();
        });
    };
    const auto set_level = [](BlockIndex* block, BlockStatus level) {
        block->status = (block->status & ~uint32_t{BLOCK_VALID_MASK}) | level;
    };
    FLOW_CHECK(!aborts([] {}));

    // A failure marks every descendant, and nothing else; the best header
    // did not fail.
    FLOW_CHECK(aborts([&] { a2->status |= BLOCK_FAILED_VALID; }));
    FLOW_CHECK(aborts([&] { x3_index->status &= ~uint32_t{BLOCK_FAILED_VALID}; }));
    FLOW_CHECK(aborts([&] { a4->status |= BLOCK_FAILED_VALID; }));
    // Data, undo data and the counts of transactions.
    FLOW_CHECK(aborts([&] { a1->status &= ~uint32_t{BLOCK_HAVE_DATA}; }));
    FLOW_CHECK(aborts([&] {
        a4->tx_count = 0;
        set_level(a4, BLOCK_VALID_TREE);
    }));
    FLOW_CHECK(aborts([&] { a3->status |= BLOCK_HAVE_UNDO; }));
    FLOW_CHECK(aborts([&] { genesis->chain_tx_count = 2; }));
    FLOW_CHECK(aborts([&] { genesis->tx_count = 2; }));
    FLOW_CHECK(aborts([&] { a2->chain_tx_count += 1; }));
    FLOW_CHECK(aborts([&] { a4->chain_tx_count = 6; }));
    // A sequence id of its own for a block that waits.
    FLOW_CHECK(aborts([&] { a4->sequence_id = SEQ_ID_INIT_FROM_DISK + 1; }));
    FLOW_CHECK(!aborts([&] { a4->sequence_id = SEQ_ID_BEST_CHAIN_FROM_DISK; }));
    // Validity levels: BLOCK_VALID_TREE for all, BLOCK_VALID_TRANSACTIONS
    // exactly with the transactions counted, and the higher ones only over
    // ancestors that have them.
    FLOW_CHECK(aborts([&] { set_level(a3, BLOCK_VALID_RESERVED); }));
    FLOW_CHECK(aborts([&] { set_level(a3, BLOCK_VALID_TRANSACTIONS); }));
    FLOW_CHECK(aborts([&] { set_level(x3_index, BLOCK_VALID_TRANSACTIONS); }));
    FLOW_CHECK(aborts([&] { set_level(a2, BLOCK_VALID_CHAIN); }));
    FLOW_CHECK(!aborts([&] {
        set_level(a1, BLOCK_VALID_CHAIN);
        set_level(a2, BLOCK_VALID_CHAIN);
    }));
    FLOW_CHECK(aborts([&] {
        set_level(a1, BLOCK_VALID_CHAIN);
        set_level(a2, BLOCK_VALID_SCRIPTS);
    }));
    FLOW_CHECK(!aborts([&] {
        set_level(a1, BLOCK_VALID_SCRIPTS);
        set_level(a2, BLOCK_VALID_SCRIPTS);
    }));
    // Heights, skip pointers, hashes and work.
    FLOW_CHECK(aborts([&] { a2->height = 3; }));
    FLOW_CHECK(aborts([&] { d3_index->height = 4; }));
    FLOW_CHECK(aborts([&] { a2->pskip = nullptr; }));
    FLOW_CHECK(aborts([&] { genesis->phash_block = a1->phash_block; }));
    FLOW_CHECK(aborts([&] { a3->chain_work = a2->chain_work - 1; }));
    FLOW_CHECK(aborts([&] {
        LOCK(cs_main);
        d3_index->chain_work = chainman.BestHeader()->chain_work + 1;
    }));
    // The candidates: every block as good as the tip with its transactions
    // and its ancestors' counted, the tip itself included, and no other.
    FLOW_CHECK(aborts([&] {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(*a2);
    }));
    FLOW_CHECK(aborts([&] {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(*a1);
        chainman.ActiveChainstate().PruneBlockIndexCandidates();
        chainman.ActiveChain().SetTip(*genesis);
    }));
    // The blocks that wait: exactly those with their data and an ancestor's
    // transactions not counted, each once.
    FLOW_CHECK(aborts([&] { chain.Blockman().BlocksUnlinked().clear(); }));
    FLOW_CHECK(aborts([&] { chain.Blockman().BlocksUnlinked().emplace(a3, a4); }));
    FLOW_CHECK(aborts([&] { chain.Blockman().BlocksUnlinked().emplace(a1, a2); }));
    FLOW_CHECK(aborts([&] { chain.Blockman().BlocksUnlinked().emplace(a2, a3); }));
    // Every block is reached from the genesis block, and the chain starts
    // at it: a block of another block index is neither, whose a1 is worse
    // than this one's.
    TestChainstate other{"chainstatemanager_check_other"};
    other.AcceptAll(MineChain(Genesis().header, 1, 2, 0x05));
    other.AcceptAll({a[0]});
    FLOW_CHECK(aborts([&] { d3_index->pprev = other.Index(a[0]); }));
    FLOW_CHECK(aborts([&] {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(*other.Index(a[0]));
        chainman.ActiveChainstate().PruneBlockIndexCandidates();
    }));

    // PruneBlockIndexCandidates aborts too if it would leave no candidate.
    FLOW_CHECK(Aborts([&] {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(*a4);
        chainman.ActiveChainstate().PruneBlockIndexCandidates();
    }));
}
