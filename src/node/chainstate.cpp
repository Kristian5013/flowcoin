// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <node/chainstate.h>

#include <chain.h>
#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <sync.h>
#include <util/time.h>
#include <validation.h>

#include <chrono>
#include <cstdint>

namespace flow::node {

void LoadChainstate(ChainstateManager& chainman, const kernel::CacheSizes& cache_sizes,
                    const ChainstateLoadOptions& options)
{
    Chainstate& chainstate = chainman.ActiveChainstate();
    LOCK(cs_main);
    chainman.LoadBlockIndex();
    chainman.LoadGenesisBlock();
    chainstate.InitCoinsDB(cache_sizes.coins_db, options.coins_db);
    ReplayBlocks(chainstate.CoinsDB(), chainman.GetBlockManager());
    // The database is whole again: the cache can go in front of it.
    chainstate.InitCoinsCache(cache_sizes.coins);
    if (!chainstate.CoinsTip().GetBestBlock().IsNull() && !chainstate.LoadChainTip()) {
        throw DBError{"the UTXO set stands at a block that the block index does not hold"};
    }
    // After LoadChainTip, which sets the sequence ids that order them.
    chainstate.PopulateBlockIndexCandidates();
}

ChainstateLoadResult VerifyLoadedChainstate(ChainstateManager& chainman, const ChainstateLoadOptions& options)
{
    LOCK(cs_main);
    Chainstate& chainstate = chainman.ActiveChainstate();
    if (chainstate.CoinsTip().GetBestBlock().IsNull()) return {ChainstateLoadStatus::SUCCESS, {}};

    const BlockIndex* tip = chainman.ActiveTip();
    const auto now = static_cast<uint64_t>(TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()));
    if (tip != nullptr && tip->time > now + MAX_FUTURE_BLOCK_TIME) {
        return {ChainstateLoadStatus::FAILURE,
                "The block database contains a block which appears to be from the future. This may be due to your "
                "computer's date and time being set incorrectly. Only rebuild the block database if you are sure "
                "that your computer's date and time are correct"};
    }

    switch (VerifyDB(chainstate, chainman.GetConsensus(), chainstate.CoinsDB(), options.check_level,
                     options.check_blocks)) {
    case VerifyDBResult::SUCCESS:
        break;
    case VerifyDBResult::CORRUPTED_BLOCK_DB:
        return {ChainstateLoadStatus::FAILURE, "Corrupted block database detected"};
    case VerifyDBResult::SKIPPED_L3_CHECKS:
        if (options.require_full_verification) {
            return {ChainstateLoadStatus::FAILURE_INSUFFICIENT_DBCACHE, "Insufficient dbcache for block verification"};
        }
        break;
    } // no default, so that the compiler warns of a result left out
    return {ChainstateLoadStatus::SUCCESS, {}};
}

} // namespace flow::node
