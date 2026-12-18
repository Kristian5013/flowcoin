// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The heap memory a container takes, estimated after Bitcoin Core's
// memusage.h, so that the UTXO cache can be held to a budget.

#ifndef FLOWCOIN_MEMUSAGE_H
#define FLOWCOIN_MEMUSAGE_H

#include <algorithm>
#include <cstddef>
#include <unordered_map>
#include <utility>
#include <vector>

namespace flow::memusage {

/** The bytes the allocator takes for a request of size bytes on a 64-bit
 *  glibc: an 8-byte header, rounded up to 16, at least 32. Measured on
 *  glibc 2.44; Bitcoin Core's ((size + 31) >> 4) << 4 counts 16 bytes too
 *  many when size % 16 is 1 to 8. */
constexpr size_t MallocUsage(size_t size) noexcept
{
    return size == 0 ? 0 : std::max<size_t>(32, (size + 8 + 15) & ~size_t{15});
}

/** An unordered_map: a node per element, holding the element and the next
 *  pointer (no cached hash, for a hasher that cannot throw), and the bucket
 *  array. */
template <typename K, typename V, typename H, typename E, typename A>
size_t DynamicUsage(const std::unordered_map<K, V, H, E, A>& map) noexcept
{
    struct Node {
        void* next;
        std::pair<const K, V> value;
    };
    return MallocUsage(sizeof(Node)) * map.size() + MallocUsage(sizeof(void*) * map.bucket_count());
}

/** A vector: the bytes the allocator holds for its capacity, which is what
 *  a buffer keeps between reuses. */
template <typename T, typename A>
size_t DynamicUsage(const std::vector<T, A>& vector) noexcept
{
    return MallocUsage(sizeof(T) * vector.capacity());
}

} // namespace flow::memusage

#endif // FLOWCOIN_MEMUSAGE_H
