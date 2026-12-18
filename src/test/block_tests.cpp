// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Block tests (primitives/block.h, consensus/merkle.h, consensus/block_check.h):
// the encoding, merkle root and hash of a block built by hand, with the
// hashes from an independent cSHAKE256; reading a block from memory, which
// hashes its transactions together, against reading it from a stream; and
// each rule of CheckBlockHeader and CheckBlock, with the result that tells a
// mutated block from an invalid one.

#include <test/util/framework.h>
#include <test/util/keccak_backends.h>
#include <test/util/primitives.h>

#include <consensus/block_check.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

/** Bitcoin's regtest target, which about half of all hashes meet. */
constexpr uint32_t EASY_BITS{0x207fffff};

consensus::Params TestParams()
{
    consensus::Params params;
    params.pow_limit = uint256::FromHex("7fffff" + std::string(58, '0')).value();
    return params;
}

/** The header header_encoding spells out. Its hash does not meet its target. */
BlockHeader KnownHeader()
{
    BlockHeader header;
    header.version = 1;
    header.prev_hash = HashFrom(0x80);
    header.merkle_root = uint256::FromHex("1c88f88a172057b0fcc5c4f6cdf4cd552567ced72afa4e6118ddda44e83c6234").value();
    header.time = 1781913600;
    header.bits = EASY_BITS;
    header.nonce = 0x0102030405060708;
    return header;
}

/** Coinbase() and KnownTransaction() under KnownHeader(), with the next nonce, which meets the target. */
Block KnownBlock()
{
    Block block;
    block.header = KnownHeader();
    block.header.nonce = 0x0102030405060709;
    block.transactions = {MakeTransactionRef(Coinbase()), MakeTransactionRef(KnownTransaction())};
    return block;
}

/**
 * A block of these transactions that commits to them and meets EASY_BITS.
 * About every other nonce does, so a thousand failures mean that proof of
 * work is broken, and the test fails rather than hangs.
 */
Block MakeBlock(std::vector<TransactionRef> transactions)
{
    Block block;
    block.header.version = 1;
    block.header.bits = EASY_BITS;
    block.transactions = std::move(transactions);
    block.header.merkle_root = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.header.GetHash(), block.header.bits, TestParams())) {
        if (++block.header.nonce == 1000) throw std::runtime_error{"no nonce meets the target"};
    }
    return block;
}

struct Outcome {
    BlockValidationResult result;
    std::string reason;
    friend bool operator==(const Outcome&, const Outcome&) = default;
};

const Outcome ACCEPTED{BlockValidationResult::BLOCK_RESULT_UNSET, ""};
const Outcome MUTATED{BlockValidationResult::BLOCK_MUTATED, "bad-txnmrklroot"};
const Outcome HIGH_HASH{BlockValidationResult::BLOCK_INVALID_HEADER, "high-hash"};

Outcome Consensus(std::string reason) { return {BlockValidationResult::BLOCK_CONSENSUS, std::move(reason)}; }

Outcome Check(const Block& block, bool check_pow = true, bool check_merkle_root = true)
{
    BlockValidationState state;
    const bool valid = CheckBlock(block, state, TestParams(), check_pow, check_merkle_root);
    if (valid != state.IsValid()) return {BlockValidationResult::BLOCK_RESULT_UNSET, "result and state disagree"};
    return {state.GetResult(), state.GetRejectReason()};
}

} // namespace

FLOW_TEST(block, header_encoding)
{
    // The 88 bytes of a header built by hand (doc/SPEC.md, section 3.1).
    // The hash comes from an independent cSHAKE256 (Keccak in Python).
    const Bytes bytes = Concat({
        Hex("01000000"),                                                         // version 1
        Run(0x80, 32),                                                           // prev_hash
        Hex("1c88f88a172057b0fcc5c4f6cdf4cd552567ced72afa4e6118ddda44e83c6234"), // merkle_root
        Hex("00d8356a00000000"),                                                 // time 1781913600
        Hex("ffff7f20"),                                                         // bits 0x207fffff
        Hex("0807060504030201"),                                                 // nonce
    });
    const BlockHeader header = KnownHeader();
    FLOW_CHECK(Ser(header) == bytes);
    FLOW_CHECK_EQUAL(bytes.size(), BlockHeader::SIZE);
    FLOW_CHECK(Unser<BlockHeader>(bytes) == header);
    FLOW_CHECK_EQUAL(header.GetHash().ToHex(), "a354c53ce6f22f57f72a3367eca3e8176f10f8da94902d671d952b0e2ac8b99f");
    FLOW_CHECK(header.GetHash() == CShake("FLC/pow", bytes));

    // Every field is in the hash.
    const uint256 hash = header.GetHash();
    BlockHeader h = header;
    h.version ^= 1;
    FLOW_CHECK(h.GetHash() != hash);
    h = header;
    h.prev_hash.data()[31] ^= 1;
    FLOW_CHECK(h.GetHash() != hash);
    h = header;
    h.merkle_root.data()[0] ^= 1;
    FLOW_CHECK(h.GetHash() != hash);
    h = header;
    h.time ^= uint64_t{1} << 63;
    FLOW_CHECK(h.GetHash() != hash);
    h = header;
    h.bits ^= 1;
    FLOW_CHECK(h.GetHash() != hash);
    h = header;
    h.nonce ^= uint64_t{1} << 63;
    FLOW_CHECK(h.GetHash() != hash);
}

FLOW_TEST(block, block_encoding)
{
    // A block is its header, the transaction count and the transactions; the
    // coinbase's 102 bytes are spelled out, those of KnownTransaction() in
    // transaction_tests.cpp.
    const Block block = KnownBlock();
    const Bytes coinbase = Concat({
        Hex("01000000"),                                         // version 1
        Hex("01"), Bytes(32, 0x00), Hex("ffffffff"), Hex("ffffffff"), // the null outpoint, final sequence
        Hex("01"), Hex("00f2052a01000000"), Hex("0020"), Run(0x40, 32), // 50 FLC to a v0 program
        Hex("0100000000000000"),                                 // locktime: height 1
        Hex("01"), Hex("04466c6f77"),                            // one witness item, "Flow"
    });
    FLOW_CHECK(Ser(Coinbase()) == coinbase);
    const Bytes bytes = Concat({Ser(block.header), Hex("02"), coinbase, Ser(KnownTransaction())});
    FLOW_CHECK(Ser(block) == bytes);
    FLOW_CHECK_EQUAL(GetSerializeSize(block), size_t{649});

    SpanReader reader{bytes};
    Block read;
    reader >> read;
    FLOW_CHECK(reader.empty() && read.header == block.header && read.transactions.size() == 2);
    FLOW_CHECK(read.transactions.size() == 2 && *read.transactions[0] == *block.transactions[0] &&
               *read.transactions[1] == *block.transactions[1]);
}

FLOW_TEST(block, read_from_memory)
{
    // From memory a block's transactions are hashed together
    // (UnserializeTransactions), from a DataStream one at a time as they are
    // read. Both give the block that was written and take up the same bytes,
    // on every Keccak back end. Witnesses of up to 20 kB mix long messages
    // with short ones in the Keccak states.
    FastRandomContext rng{std::array<uint8_t, 32>{5}};
    std::vector<TransactionRef> transactions;
    for (int i = 0; i < 100; ++i) {
        MutableTransaction tx = RandomTransaction(rng);
        if (i % 8 == 0 && !tx.inputs.empty()) {
            tx.inputs[0].witness.push_back(rng.RandBytes(rng.RandRange(size_t{20'000})));
        }
        transactions.push_back(MakeTransactionRef(std::move(tx)));
    }
    bool same = true;
    const auto check = [&](const std::vector<TransactionRef>& written) {
        Block block;
        block.header = KnownHeader();
        block.transactions = written;
        const Bytes bytes = Concat({Ser(block), Hex("abcd")});
        SpanReader reader{bytes};
        Block read = KnownBlock(); // what it held before goes
        reader >> read;
        DataStream stream{bytes};
        Block streamed;
        stream >> streamed;
        same = same && reader.size() == 2 && stream.size() == 2 && read.header == block.header &&
               SameTransactions(read.transactions, written) && SameTransactions(streamed.transactions, written);
    };
    ForEachKeccakBackend([&] {
        for (const size_t count : {0uz, 1uz, 2uz, 5uz, transactions.size()}) {
            check({transactions.begin(), transactions.begin() + static_cast<std::ptrdiff_t>(count)});
        }
    });
    // More transactions than the first allocation holds, whose elements are
    // larger than a MutableTransaction.
    check(std::vector(MAX_VECTOR_ALLOCATE / sizeof(MutableTransaction) + 1, MakeTransactionRef(MutableTransaction{})));
    FLOW_CHECK(same);
}

FLOW_TEST(block, read_from_memory_errors)
{
    // A block cut short anywhere fails to read from memory as from a stream,
    // with the same error, and so does a count of transactions that the bytes
    // do not hold.
    const auto error_of = [](const Bytes& bytes, bool from_memory) -> std::string {
        try {
            Block block;
            if (from_memory) {
                SpanReader reader{bytes};
                reader >> block;
            } else {
                DataStream stream{bytes};
                stream >> block;
            }
        } catch (const DeserializeError& e) {
            return e.what();
        }
        return "";
    };
    const Bytes bytes = Ser(KnownBlock());
    bool same = true;
    for (size_t size = 0; size < bytes.size(); ++size) {
        const Bytes cut(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(size));
        const std::string error = error_of(cut, true);
        same = same && !error.empty() && error == error_of(cut, false);
    }
    FLOW_CHECK(same);
    for (const uint64_t count : {uint64_t{3}, MAX_SIZE, MAX_SIZE + 1}) {
        Bytes inflated = Ser(KnownHeader());
        VectorWriter writer{inflated};
        WriteCompactSize(writer, count);
        writer << KnownBlock().transactions;
        const std::string error = error_of(inflated, true);
        FLOW_CHECK(!error.empty() && error == error_of(inflated, false));
    }
}

FLOW_TEST(block, merkle_roots)
{
    // The roots of KnownBlock(), from an independent cSHAKE256: the merkle
    // root combines the txid root and the wtxid root.
    const Block block = KnownBlock();
    const uint256 txid_root = BlockTxidRoot(block);
    const uint256 wtxid_root = BlockWtxidRoot(block);
    FLOW_CHECK_EQUAL(txid_root.ToHex(), "8df89715d8836439923214780a21dae63fa8587ecb0d956a32d8db9de43e0680");
    FLOW_CHECK_EQUAL(wtxid_root.ToHex(), "2cf0697bf16b4648d09171206097de2fc7b8cab6021bb23d40e4556e5cce1c67");
    FLOW_CHECK(BlockMerkleRoot(block) == block.header.merkle_root);
    const Bytes both = Concat({Bytes(txid_root.begin(), txid_root.end()), Bytes(wtxid_root.begin(), wtxid_root.end())});
    FLOW_CHECK(BlockMerkleRoot(block) == CShake("FLC/merkle/root", both));
    FLOW_CHECK(txid_root == ComputeMerkleRoot({block.transactions[0]->GetTxid().ToUint256(),
                                               block.transactions[1]->GetTxid().ToUint256()}));

    // A witness changes the wtxid root, and so the merkle root, but not the txid root.
    MutableTransaction tx = KnownTransaction();
    tx.inputs[0].witness[0][0] ^= 1;
    Block changed = block;
    changed.transactions[1] = MakeTransactionRef(tx);
    FLOW_CHECK(BlockTxidRoot(changed) == txid_root);
    FLOW_CHECK(BlockWtxidRoot(changed) != wtxid_root);
    FLOW_CHECK(BlockMerkleRoot(changed) != block.header.merkle_root);
}

FLOW_TEST(block, check_block_header)
{
    // KnownHeader()'s hash is above its target; the next nonce meets it.
    const consensus::Params params = TestParams();
    BlockHeader header = KnownHeader();
    BlockValidationState state;
    FLOW_CHECK(!CheckBlockHeader(header, state, params));
    FLOW_CHECK(state.GetResult() == BlockValidationResult::BLOCK_INVALID_HEADER);
    FLOW_CHECK_EQUAL(state.GetRejectReason(), "high-hash");
    BlockValidationState unchecked;
    FLOW_CHECK(CheckBlockHeader(header, unchecked, params, /*check_pow=*/false) && unchecked.IsValid());

    header.nonce = 0x0102030405060709;
    FLOW_CHECK_EQUAL(header.GetHash().ToHex(), "190a62c82fbc7c20bf43d4ef5b0fc90893830e3a40591f4363e06baa19310928");
    BlockValidationState passing;
    FLOW_CHECK(CheckBlockHeader(header, passing, params) && passing.IsValid());

    // A target easier than pow_limit fails, whatever the hash.
    header.bits = 0x21008000;
    BlockValidationState too_easy;
    FLOW_CHECK(!CheckBlockHeader(header, too_easy, params));
    FLOW_CHECK_EQUAL(too_easy.GetRejectReason(), "high-hash");
}

FLOW_TEST(block, check_block_accepts)
{
    FLOW_CHECK(Check(KnownBlock()) == ACCEPTED);
    FLOW_CHECK(Check(MakeBlock({MakeTransactionRef(Coinbase())})) == ACCEPTED);
}

FLOW_TEST(block, mutated_blocks)
{
    // Transactions other than the ones the header commits to make the block
    // BLOCK_MUTATED, whatever else is wrong with them: its hash is still the
    // hash of the valid block, which must not be marked invalid.
    const Block valid = KnownBlock();
    Block block = valid;
    MutableTransaction tx = KnownTransaction();
    tx.inputs[0].witness[0][0] ^= 1;
    block.transactions[1] = MakeTransactionRef(tx); // only a witness differs
    FLOW_CHECK(Check(block) == MUTATED);
    block = valid;
    std::swap(block.transactions[0], block.transactions[1]);
    FLOW_CHECK(Check(block) == MUTATED);
    block = valid;
    block.transactions.pop_back();
    FLOW_CHECK(Check(block) == MUTATED);
    block = valid;
    block.transactions.push_back(block.transactions.back()); // CVE-2012-2459 in Bitcoin
    FLOW_CHECK(Check(block) == MUTATED);
    block = valid;
    block.transactions.clear();
    FLOW_CHECK(Check(block) == MUTATED);
    FLOW_CHECK(block.header.GetHash() == valid.header.GetHash());

    // Without the merkle check, the same block reaches the other rules.
    block = valid;
    std::swap(block.transactions[0], block.transactions[1]);
    FLOW_CHECK(Check(block, /*check_pow=*/true, /*check_merkle_root=*/false) == Consensus("bad-cb-missing"));
}

FLOW_TEST(block, check_block_rules)
{
    // Once the merkle root matches, each failure is BLOCK_CONSENSUS.
    FLOW_CHECK(Check(MakeBlock({})) == Consensus("bad-blk-length"));
    FLOW_CHECK(Check(MakeBlock({MakeTransactionRef(KnownTransaction())})) == Consensus("bad-cb-missing"));
    MutableTransaction second = Coinbase();
    second.locktime = 2;
    const TransactionRef coinbase = MakeTransactionRef(Coinbase());
    FLOW_CHECK(Check(MakeBlock({coinbase, MakeTransactionRef(second)})) == Consensus("bad-cb-multiple"));
    FLOW_CHECK(Check(MakeBlock({coinbase, MakeTransactionRef(KnownTransaction()), MakeTransactionRef(second)})) ==
               Consensus("bad-cb-multiple"));

    // A transaction that fails CheckTransaction fails the block with its reason.
    MutableTransaction negative = KnownTransaction();
    negative.outputs[0].amount = -1;
    const TransactionRef bad = MakeTransactionRef(negative);
    const Block block = MakeBlock({coinbase, bad});
    FLOW_CHECK(Check(block) == Consensus("bad-txns-vout-negative"));
    BlockValidationState state;
    CheckBlock(block, state, TestParams());
    FLOW_CHECK(state.GetDebugMessage().find(bad->GetTxid().ToHex()) != std::string::npos);
    MutableTransaction bad_coinbase = Coinbase();
    bad_coinbase.inputs[0].sequence = 0;
    FLOW_CHECK(Check(MakeBlock({MakeTransactionRef(bad_coinbase)})) == Consensus("bad-cb-sequence"));

    // Proof of work comes first, and check_pow = false skips it.
    Block unworked = KnownBlock();
    unworked.header.nonce = 0x0102030405060708;
    FLOW_CHECK(Check(unworked) == HIGH_HASH);
    FLOW_CHECK(Check(unworked, /*check_pow=*/false) == ACCEPTED);
    Block unworked_and_mutated = unworked;
    unworked_and_mutated.transactions.pop_back();
    FLOW_CHECK(Check(unworked_and_mutated) == HIGH_HASH);
}

FLOW_TEST(block, size_limit)
{
    // A block may be MAX_BLOCK_SIZE bytes with everything in it, and not a
    // byte more. Four witness items of about 32 MB fill it.
    auto of_size = [](size_t size) {
        MutableTransaction big = KnownTransaction();
        big.inputs[0].witness.assign(4, Bytes(32'000'000, 0x00));
        const size_t rest = BlockHeader::SIZE + 1 + GetSerializeSize(Coinbase()); // header, count, coinbase
        const size_t excess = rest + GetSerializeSize(big) - size;
        big.inputs[0].witness[3].resize(32'000'000 - excess);
        Block block;
        block.header.bits = EASY_BITS;
        block.transactions = {MakeTransactionRef(Coinbase()), MakeTransactionRef(std::move(big))};
        block.header.merkle_root = BlockMerkleRoot(block);
        return block;
    };
    {
        const Block block = of_size(MAX_BLOCK_SIZE);
        FLOW_CHECK_EQUAL(GetSerializeSize(block), MAX_BLOCK_SIZE);
        FLOW_CHECK(Check(block, /*check_pow=*/false) == ACCEPTED);
    }
    {
        const Block block = of_size(MAX_BLOCK_SIZE + 1);
        FLOW_CHECK_EQUAL(GetSerializeSize(block), MAX_BLOCK_SIZE + 1);
        FLOW_CHECK(Check(block, /*check_pow=*/false) == Consensus("bad-blk-length"));
    }
}
