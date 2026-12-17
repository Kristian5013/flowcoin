// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <kernel/chainparams.h>

#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <string_view>
#include <utility>
#include <vector>

namespace flow {
namespace {

/** The genesis blocks' time: 2026-12-16 00:00:00 UTC, provisional. */
constexpr uint64_t GENESIS_TIME{1'797'379'200};

uint256 Uint256(std::string_view hex) { return uint256::FromHex(hex).value(); }

/** The Merkle root of both genesis blocks, which have the same coinbase. */
constexpr std::string_view GENESIS_MERKLE_ROOT{"bf3f013626f6c5ded30bbc6af5e669de85613b88f55ebb18da2438f5f596e76b"};

} // namespace

Block CreateGenesisBlock(uint64_t time, uint64_t nonce, uint32_t bits)
{
    constexpr std::string_view message{"FlowCoin genesis block (provisional)"};

    MutableTransaction coinbase;
    coinbase.version = 1;
    // The null outpoint with the final sequence, and locktime 0: the height.
    coinbase.inputs.resize(1);
    coinbase.inputs[0].witness = {std::vector<uint8_t>(message.begin(), message.end())};
    coinbase.outputs = {TxOut{50 * COIN, Program{0, std::array<uint8_t, 32>{}}}};
    coinbase.locktime = 0;

    Block genesis;
    genesis.header.version = 1;
    genesis.header.time = time;
    genesis.header.bits = bits;
    genesis.header.nonce = nonce;
    genesis.transactions = {MakeTransactionRef(std::move(coinbase))};
    genesis.header.merkle_root = BlockMerkleRoot(genesis);
    return genesis;
}

std::unique_ptr<const ChainParams> ChainParams::Main()
{
    std::unique_ptr<ChainParams> chain{new ChainParams};
    consensus::Params& consensus = chain->m_consensus;
    consensus.subsidy_halving_interval = 210'000;
    // 0x1d00ffff, difficulty 1.
    consensus.pow_limit = Uint256("00000000ffff0000000000000000000000000000000000000000000000000000");
    consensus.pow_target_spacing = 10 * 60;
    consensus.asert_half_life = 2 * 24 * 60 * 60;
    consensus.pow_no_retargeting = false;
    // cSHAKE256(S = "FLC/magic") of "main", provisional.
    chain->m_message_start = {0x26, 0x62, 0x36, 0x89};

    // Provisional, like its bits, which set the starting difficulty: both
    // are chosen at the launch.
    chain->m_genesis = CreateGenesisBlock(GENESIS_TIME, 1'081'035'233, 0x1d00ffff);
    consensus.hash_genesis_block = chain->m_genesis.header.GetHash();
    assert(consensus.hash_genesis_block == Uint256("00000000d556e85349094be0273b25804a7f026a87bc54ebe71c6448a579b2ba"));
    assert(chain->m_genesis.header.merkle_root == Uint256(GENESIS_MERKLE_ROOT));
    return chain;
}

std::unique_ptr<const ChainParams> ChainParams::RegTest()
{
    std::unique_ptr<ChainParams> chain{new ChainParams};
    consensus::Params& consensus = chain->m_consensus;
    consensus.subsidy_halving_interval = 150;
    // 0x207fffff: about every second hash meets it.
    consensus.pow_limit = Uint256("7fffff0000000000000000000000000000000000000000000000000000000000");
    consensus.pow_target_spacing = 10 * 60;
    consensus.asert_half_life = 2 * 24 * 60 * 60;
    consensus.pow_no_retargeting = true;
    // cSHAKE256(S = "FLC/magic") of "regtest", provisional.
    chain->m_message_start = {0x83, 0xbd, 0x02, 0xd3};

    chain->m_genesis = CreateGenesisBlock(GENESIS_TIME, 1, 0x207fffff);
    consensus.hash_genesis_block = chain->m_genesis.header.GetHash();
    assert(consensus.hash_genesis_block == Uint256("223ea2d98b7ffa951535b54b0ae358d791e51b7c100339b4c3417dd2d85234db"));
    assert(chain->m_genesis.header.merkle_root == Uint256(GENESIS_MERKLE_ROOT));
    return chain;
}

} // namespace flow
