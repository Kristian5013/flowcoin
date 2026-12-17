// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The memory of the chainstate's caches (doc/SPEC.md, section 4), after
// Bitcoin Core's kernel/caches.h.

#ifndef FLOWCOIN_KERNEL_CACHES_H
#define FLOWCOIN_KERNEL_CACHES_H

#include <algorithm>
#include <cstddef>

namespace flow::kernel {

/** The memory the caches take unless the node is told otherwise, after
 *  Bitcoin Core's DEFAULT_KERNEL_CACHE (its -dbcache): 450 MiB. */
inline constexpr size_t DEFAULT_KERNEL_CACHE{size_t{450} << 20};
/** The most of it LevelDB gets for the block index database, after
 *  Bitcoin Core's MAX_BLOCK_DB_CACHE. */
inline constexpr size_t MAX_BLOCK_DB_CACHE{size_t{2} << 20};
/** The most of it LevelDB gets for the UTXO set's database, after Bitcoin
 *  Core's MAX_COINS_DB_CACHE. */
inline constexpr size_t MAX_COINS_DB_CACHE{size_t{8} << 20};

/**
 * The memory of the caches split as Bitcoin Core's CacheSizes splits it:
 * an eighth, at most MAX_BLOCK_DB_CACHE, for the block index database
 * (node::BlockManager::Options), then half of the rest, at most
 * MAX_COINS_DB_CACHE, for the UTXO set's database, and the rest for the
 * cache of the UTXO set, which needs it most.
 */
struct CacheSizes {
    size_t block_tree_db;
    size_t coins_db;
    size_t coins;

    explicit CacheSizes(size_t total_cache) noexcept
    {
        block_tree_db = std::min(total_cache / 8, MAX_BLOCK_DB_CACHE);
        total_cache -= block_tree_db;
        coins_db = std::min(total_cache / 2, MAX_COINS_DB_CACHE);
        total_cache -= coins_db;
        coins = total_cache;
    }
};

} // namespace flow::kernel

#endif // FLOWCOIN_KERNEL_CACHES_H
