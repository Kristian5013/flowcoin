// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Loading the chainstate when the node starts, and checking it (doc/SPEC.md,
// section 4), after Bitcoin Core's node/chainstate.cpp.

#ifndef FLOWCOIN_NODE_CHAINSTATE_H
#define FLOWCOIN_NODE_CHAINSTATE_H

#include <kernel/caches.h>
#include <txdb.h>
#include <validation.h>

#include <string>
#include <tuple>

namespace flow::node {

/** What the chainstate is loaded and checked with when the node starts,
 *  after Bitcoin Core's ChainstateLoadOptions. */
struct ChainstateLoadOptions {
    /** What the UTXO set's database is opened with. */
    CoinsViewDB::Options coins_db{};
    /** Whether the start fails when the cache of the UTXO set has no room
     *  for every check of check_level, rather than make those it has room
     *  for; a Bitcoin Core node asks for this only when told -checklevel or
     *  -checkblocks. */
    bool require_full_verification{true};
    /** How many blocks VerifyLoadedChainstate checks, the tip and those
     *  below it, and how thoroughly (VerifyDB). */
    int check_blocks{DEFAULT_CHECKBLOCKS};
    int check_level{DEFAULT_CHECKLEVEL};
};

/** How checking the chainstate went, after Bitcoin Core's
 *  ChainstateLoadStatus. Bitcoin Core has three more, for an interrupt,
 *  which FlowCoin has no way to ask for yet, and for failures of loading,
 *  which FlowCoin's LoadChainstate throws. */
enum class ChainstateLoadStatus {
    SUCCESS,
    FAILURE,                      ///< what rebuilding the databases may put right
    FAILURE_INSUFFICIENT_DBCACHE, ///< too little memory for the checks asked for
};

/** The status, and for a failure what to tell the user, after Bitcoin
 *  Core's ChainstateLoadResult. */
using ChainstateLoadResult = std::tuple<ChainstateLoadStatus, std::string>;

/**
 * Load the chainstate of chainman's data directory, after Bitcoin Core's
 * LoadChainstate: the block index; the genesis block, which a first start
 * adds; the UTXO set's database, with cache_sizes.coins_db of memory for
 * LevelDB and options.coins_db, brought to the block a flush cut short was
 * moving it to (ReplayBlocks); the cache in front of it, with
 * cache_sizes.coins; the tip, at the block the UTXO set stands at
 * (LoadChainTip), unless the set is new; and the candidates.
 * VerifyLoadedChainstate then checks the last blocks, and ActivateBestChain
 * connects the blocks the tip lacks, from the genesis block on a first
 * start. Throws DBError when the UTXO set stands at a block that the block
 * index does not hold, and what each step throws.
 */
void LoadChainstate(ChainstateManager& chainman, const kernel::CacheSizes& cache_sizes,
                    const ChainstateLoadOptions& options = {});

/**
 * Check the chainstate that LoadChainstate loaded, unless its UTXO set is
 * new, after Bitcoin Core's VerifyLoadedChainstate. A tip more than
 * MAX_FUTURE_BLOCK_TIME past the node's clock is a FAILURE, which a clock
 * set wrong may be to blame for rather than the databases, and so is a
 * failure of VerifyDB, on the last options.check_blocks blocks at
 * options.check_level, over the UTXO set's database. Checks that the cache
 * of the UTXO set has no room for are a FAILURE_INSUFFICIENT_DBCACHE when
 * options.require_full_verification asks for them all. A caller tells these
 * apart, to offer to rebuild the databases or not, so they come back as
 * Bitcoin Core's do rather than thrown. Throws DBError when the UTXO set's
 * database cannot be read.
 */
ChainstateLoadResult VerifyLoadedChainstate(ChainstateManager& chainman, const ChainstateLoadOptions& options);

} // namespace flow::node

#endif // FLOWCOIN_NODE_CHAINSTATE_H
