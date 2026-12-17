// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <node/chainstate.h>

#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <sync.h>
#include <validation.h>

#include <utility>

namespace flow::node {

void LoadChainstate(ChainstateManager& chainman, const kernel::CacheSizes& cache_sizes,
                    CoinsViewDB::Options coins_options)
{
    Chainstate& chainstate = chainman.ActiveChainstate();
    LOCK(cs_main);
    chainman.LoadBlockIndex();
    chainman.LoadGenesisBlock();
    chainstate.InitCoinsDB(cache_sizes.coins_db, std::move(coins_options));
    ReplayBlocks(chainstate.CoinsDB(), chainman.GetBlockManager());
    // The database is whole again: the cache can go in front of it.
    chainstate.InitCoinsCache(cache_sizes.coins);
    if (!chainstate.CoinsTip().GetBestBlock().IsNull() && !chainstate.LoadChainTip()) {
        throw DBError{"the UTXO set stands at a block that the block index does not hold"};
    }
    // After LoadChainTip, which sets the sequence ids that order them.
    chainstate.PopulateBlockIndexCandidates();
}

} // namespace flow::node
