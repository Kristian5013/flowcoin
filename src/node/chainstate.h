// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Loading the chainstate when the node starts (doc/SPEC.md, section 4),
// after Bitcoin Core's node/chainstate.cpp.

#ifndef FLOWCOIN_NODE_CHAINSTATE_H
#define FLOWCOIN_NODE_CHAINSTATE_H

#include <kernel/caches.h>
#include <txdb.h>

namespace flow {
class ChainstateManager;
} // namespace flow

namespace flow::node {

/**
 * Load the chainstate of chainman's data directory, after Bitcoin Core's
 * LoadChainstate: the block index; the genesis block, which a first start
 * adds; the UTXO set's database, with cache_sizes.coins_db of memory for
 * LevelDB and coins_options, brought to the block a flush cut short was
 * moving it to (ReplayBlocks); the cache in front of it, with
 * cache_sizes.coins; the tip, at the block the UTXO set stands at
 * (LoadChainTip), unless the set is new; and the candidates.
 * ActivateBestChain then connects the blocks the tip lacks, from the genesis
 * block on a first start. Throws DBError when the UTXO set stands at a block
 * that the block index does not hold, and what each step throws.
 */
void LoadChainstate(ChainstateManager& chainman, const kernel::CacheSizes& cache_sizes,
                    CoinsViewDB::Options coins_options = {});

} // namespace flow::node

#endif // FLOWCOIN_NODE_CHAINSTATE_H
