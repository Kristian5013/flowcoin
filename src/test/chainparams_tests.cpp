// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Chain parameter tests (kernel/chainparams.h): each genesis block rebuilt
// byte for byte from doc/SPEC.md, section 3.9, and hashed with an
// independent cSHAKE256; the rules it follows; and the bounds that ASERT
// and the subsidy need of the parameters.

#include <test/util/chain.h>
#include <test/util/framework.h>
#include <test/util/primitives.h>

#include <arith_uint256.h>
#include <consensus/amount.h>
#include <consensus/block_check.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <uint256.h>
#include <validation.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

using namespace flow;
using namespace flow::test;

namespace {

Bytes LittleEndian(uint64_t value, size_t size)
{
    Bytes out(size);
    for (size_t i = 0; i < size; ++i) out[i] = static_cast<uint8_t>(value >> (8 * i));
    return out;
}

/** The genesis coinbase without its witness, field by field. */
Bytes CoinbaseBody()
{
    return Concat({
        Hex("01000000"),                    // version 1
        Hex("01"),                          // one input:
        Bytes(32, 0x00), Hex("ffffffff"),   //   the null outpoint
        Hex("ffffffff"),                    //   the final sequence
        Hex("01"),                          // one output:
        Hex("00f2052a01000000"),            //   50 FLC
        Hex("00"), Hex("20"), Bytes(32, 0), //   the v0 program of 32 zero bytes
        Hex("0000000000000000"),            // locktime 0
    });
}

/** The witness of the coinbase's input: one item, the miner data. */
Bytes CoinbaseWitness()
{
    constexpr std::string_view message{"FlowCoin genesis block (provisional)"};
    return Concat({Hex("01"), Hex("24"), Bytes(message.begin(), message.end())});
}

struct Expected {
    uint64_t nonce;
    uint32_t bits;
    std::string_view hash;
};

void CheckGenesis(const ChainParams& chain, const Expected& expected)
{
    const Block& genesis = chain.GenesisBlock();
    const consensus::Params& params = chain.GetConsensus();

    // The coinbase, its txid and wtxid, and the roots, which for one
    // transaction are its txid and wtxid.
    FLOW_CHECK(Ser(*genesis.transactions.at(0)) == Concat({CoinbaseBody(), CoinbaseWitness()}));
    const uint256 txid = CShake("FLC/txid", CoinbaseBody());
    const uint256 wtxid = CShake("FLC/wtxid", Concat({CoinbaseBody(), CoinbaseWitness()}));
    FLOW_CHECK(genesis.transactions[0]->GetTxid().ToUint256() == txid);
    FLOW_CHECK(genesis.transactions[0]->GetWtxid().ToUint256() == wtxid);
    const uint256 merkle_root = CShake("FLC/merkle/root", Concat({Bytes(txid.begin(), txid.end()),
                                                                 Bytes(wtxid.begin(), wtxid.end())}));
    FLOW_CHECK(genesis.header.merkle_root == merkle_root);

    // The header and its hash.
    const Bytes header = Concat({Hex("01000000"), Bytes(32, 0x00), Bytes(merkle_root.begin(), merkle_root.end()),
                                 LittleEndian(1'797'379'200, 8), LittleEndian(expected.bits, 4),
                                 LittleEndian(expected.nonce, 8)});
    FLOW_CHECK(Ser(genesis.header) == header);
    const uint256 hash = CShake("FLC/pow", header);
    FLOW_CHECK(hash == uint256::FromHex(expected.hash).value());
    FLOW_CHECK(genesis.header.GetHash() == hash);
    FLOW_CHECK(params.hash_genesis_block == hash);

    // It follows every rule that needs no chain, its proof of work included.
    BlockValidationState state;
    FLOW_CHECK(CheckBlock(genesis, state, params));
    FLOW_CHECK(DeriveTarget(genesis.header.bits, params.pow_limit).has_value());

    // It pays the subsidy of height 0, and anchors the difficulty: the
    // block after it, on schedule, has its bits.
    FLOW_CHECK_EQUAL(genesis.transactions[0]->outputs.at(0).amount, GetBlockSubsidy(0, params));
    IndexChain index;
    index.Append(genesis.header.time, genesis.header.bits);
    FLOW_CHECK_EQUAL(GetNextWorkRequired(index.Tip(), params), genesis.header.bits);
}

} // namespace

FLOW_TEST(chainparams, main_genesis_block)
{
    // Provisional until the launch, like the starting difficulty it sets.
    CheckGenesis(*ChainParams::Main(),
                 {1'081'035'233, 0x1d00ffff, "00000000d556e85349094be0273b25804a7f026a87bc54ebe71c6448a579b2ba"});
}

FLOW_TEST(chainparams, regtest_genesis_block)
{
    CheckGenesis(*ChainParams::RegTest(),
                 {1, 0x207fffff, "223ea2d98b7ffa951535b54b0ae358d791e51b7c100339b4c3417dd2d85234db"});
}

FLOW_TEST(chainparams, main_parameters)
{
    const consensus::Params params = ChainParams::Main()->GetConsensus();
    // pow_limit is exactly what 0x1d00ffff encodes, below the 2^224 ASERT needs.
    arith_uint256 limit;
    limit.SetCompact(0x1d00ffff);
    FLOW_CHECK(params.pow_limit == ArithToUint256(limit));
    FLOW_CHECK(UintToArith256(params.pow_limit) < arith_uint256{1} << 224);
    FLOW_CHECK_EQUAL(params.pow_target_spacing, int64_t{600});
    FLOW_CHECK_EQUAL(params.asert_half_life, int64_t{172'800});
    FLOW_CHECK(!params.pow_no_retargeting);
    FLOW_CHECK_EQUAL(params.subsidy_halving_interval, 210'000);
}

FLOW_TEST(chainparams, regtest_parameters)
{
    const consensus::Params params = ChainParams::RegTest()->GetConsensus();
    arith_uint256 limit;
    limit.SetCompact(0x207fffff);
    FLOW_CHECK(params.pow_limit == ArithToUint256(limit));
    FLOW_CHECK(params.pow_no_retargeting);
    FLOW_CHECK_EQUAL(params.pow_target_spacing, int64_t{600});
    FLOW_CHECK_EQUAL(params.subsidy_halving_interval, 150);
}

FLOW_TEST(chainparams, message_start)
{
    // Provisional until the launch: the first four bytes of cSHAKE256(S =
    // "FLC/magic") of the chain's name, which a Keccak written in Python
    // from SP 800-185 also gives.
    const auto derived = [](std::string_view name) {
        const uint256 hash = CShake("FLC/magic", std::span{reinterpret_cast<const uint8_t*>(name.data()), name.size()});
        return MessageStartChars{hash.data()[0], hash.data()[1], hash.data()[2], hash.data()[3]};
    };
    FLOW_CHECK(ChainParams::Main()->MessageStart() == (MessageStartChars{0x26, 0x62, 0x36, 0x89}));
    FLOW_CHECK(ChainParams::Main()->MessageStart() == derived("main"));
    FLOW_CHECK(ChainParams::RegTest()->MessageStart() == (MessageStartChars{0x83, 0xbd, 0x02, 0xd3}));
    FLOW_CHECK(ChainParams::RegTest()->MessageStart() == derived("regtest"));
}
