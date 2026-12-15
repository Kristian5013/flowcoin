// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Chain parameters (doc/SPEC.md, section 3.9), after Bitcoin Core's
// kernel/chainparams.h: the consensus parameters and genesis block of each
// chain. Testnet comes with the public testnet.

#ifndef FLOWCOIN_KERNEL_CHAINPARAMS_H
#define FLOWCOIN_KERNEL_CHAINPARAMS_H

#include <consensus/params.h>
#include <primitives/block.h>

#include <cstdint>
#include <memory>

namespace flow {

/**
 * A genesis block: version 1, no parent, and a coinbase that pays 50 FLC
 * to the v0 program of 32 zero bytes, which no one can spend, with the
 * miner data "FlowCoin genesis block (provisional)".
 */
Block CreateGenesisBlock(uint64_t time, uint64_t nonce, uint32_t bits);

class ChainParams
{
public:
    /** The main chain. Its genesis block, and so its starting difficulty, are provisional until the launch. */
    static std::unique_ptr<const ChainParams> Main();
    /** For regression tests: any second hash meets the target, and the difficulty never changes. */
    static std::unique_ptr<const ChainParams> RegTest();

    const consensus::Params& GetConsensus() const noexcept { return m_consensus; }
    const Block& GenesisBlock() const noexcept { return m_genesis; }

private:
    ChainParams() = default;

    consensus::Params m_consensus;
    Block m_genesis;
};

} // namespace flow

#endif // FLOWCOIN_KERNEL_CHAINPARAMS_H
