// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/slhdsa/merkle.h>

#include <algorithm>
#include <cstring>

namespace flow::crypto::slhdsa::detail {

template <unsigned WAYS>
void ReduceTree(Hasher<WAYS>& hasher, Address node_adrs, unsigned height, uint32_t first, uint32_t leaf,
                uint8_t* auth, uint8_t* nodes) noexcept
{
    for (unsigned z = 0; z < height; ++z) {
        if (auth != nullptr) std::memcpy(auth + z * N, nodes + ((leaf >> z) ^ 1) * N, N);
        node_adrs.SetTreeHeight(z + 1);
        const uint32_t count = uint32_t{1} << (height - 1 - z);
        const uint32_t first_z = first >> (z + 1);
        // Node i reads nodes 2i and 2i + 1 and replaces node i, which no
        // later batch of this level reads.
        for (uint32_t i = 0; i < count; i += WAYS) {
            const unsigned ways = std::min<uint32_t>(WAYS, count - i);
            hasher.BeginH(node_adrs);
            for (unsigned j = 0; j < ways; ++j) {
                hasher.SetLane(INDEX_LANE, j, Address::IndexLane(z + 1, first_z + i + j));
                hasher.SetInput(j, 0, nodes + 2 * (i + j) * N, 2 * N_LANES);
            }
            hasher.Permute();
            for (unsigned j = 0; j < ways; ++j) hasher.Output(j, nodes + (i + j) * N);
        }
    }
}

#define INSTANTIATE_MERKLE(WAYS)                                                                            \
    template void ReduceTree<WAYS>(Hasher<WAYS>&, Address, unsigned, uint32_t, uint32_t, uint8_t*,          \
                                   uint8_t*) noexcept;
FLOWCOIN_SLHDSA_FOR_EACH_WIDTH(INSTANTIATE_MERKLE)
#undef INSTANTIATE_MERKLE

} // namespace flow::crypto::slhdsa::detail
