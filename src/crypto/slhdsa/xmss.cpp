// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/slhdsa/xmss.h>

#include <crypto/slhdsa/merkle.h>
#include <crypto/slhdsa/params.h>
#include <crypto/slhdsa/wots.h>

#include <cstring>

namespace flow::crypto::slhdsa::detail {

template <unsigned WAYS>
void XmssTree(Hasher<WAYS>& hasher, const Address& adrs, uint32_t leaf, uint8_t* auth, uint8_t* root,
              uint8_t* nodes) noexcept
{
    static_assert(XMSS_LEAVES % WAYS == 0);
    for (uint32_t i = 0; i < XMSS_LEAVES; i += WAYS) WotsLeaves(hasher, adrs, i, nodes + i * N);
    Address node_adrs = adrs;
    node_adrs.SetTypeAndClear(AddressType::TREE);
    ReduceTree(hasher, node_adrs, TREE_HEIGHT, 0, leaf, auth, nodes);
    std::memcpy(root, nodes, N);
}

template <unsigned WAYS>
void XmssPkFromSig(Hasher<WAYS>& hasher, const Address& adrs, uint32_t leaf, const uint8_t* sig,
                   const uint8_t* msg, uint8_t* root) noexcept
{
    Address wots_adrs = adrs;
    wots_adrs.SetTypeAndClear(AddressType::WOTS_HASH);
    wots_adrs.SetKeyPair(leaf);
    uint8_t current[N];
    WotsPkFromSig(hasher, wots_adrs, sig, msg, current);

    // The authentication path, one H per level: sequential, single hashes.
    const uint8_t* auth = sig + WOTS_SIG_SIZE;
    Address tree_adrs = adrs;
    tree_adrs.SetTypeAndClear(AddressType::TREE);
    uint8_t pair[2 * N];
    for (uint32_t z = 0; z < TREE_HEIGHT; ++z) {
        if (((leaf >> z) & 1) == 0) {
            std::memcpy(pair, current, N);
            std::memcpy(pair + N, auth + z * N, N);
        } else {
            std::memcpy(pair, auth + z * N, N);
            std::memcpy(pair + N, current, N);
        }
        tree_adrs.SetTreeHeight(z + 1);
        tree_adrs.SetTreeIndex(leaf >> (z + 1));
        hasher.H(tree_adrs, pair, current);
    }
    std::memcpy(root, current, N);
}

template <unsigned WAYS>
void HtSign(Hasher<WAYS>& hasher, const uint8_t* msg, uint64_t tree, uint32_t leaf, uint8_t* sig,
            uint8_t* nodes) noexcept
{
    uint8_t node[N]; // the message signed in the current layer
    std::memcpy(node, msg, N);
    for (uint32_t layer = 0; layer < LAYERS; ++layer) {
        Address adrs;
        adrs.SetLayer(layer);
        adrs.SetTree(tree);
        Address wots_adrs = adrs; // xmss_sign (algorithm 10)
        wots_adrs.SetTypeAndClear(AddressType::WOTS_HASH);
        wots_adrs.SetKeyPair(leaf);
        WotsSign(hasher, wots_adrs, node, sig);
        XmssTree(hasher, adrs, leaf, sig + WOTS_SIG_SIZE, node, nodes);
        leaf = static_cast<uint32_t>(tree & (XMSS_LEAVES - 1));
        tree >>= TREE_HEIGHT;
        sig += XMSS_SIG_SIZE;
    }
}

template <unsigned WAYS>
bool HtVerify(Hasher<WAYS>& hasher, const uint8_t* msg, const uint8_t* sig, uint64_t tree, uint32_t leaf,
              const uint8_t* pk_root) noexcept
{
    uint8_t node[N];
    std::memcpy(node, msg, N);
    for (uint32_t layer = 0; layer < LAYERS; ++layer) {
        Address adrs;
        adrs.SetLayer(layer);
        adrs.SetTree(tree);
        XmssPkFromSig(hasher, adrs, leaf, sig, node, node);
        leaf = static_cast<uint32_t>(tree & (XMSS_LEAVES - 1));
        tree >>= TREE_HEIGHT;
        sig += XMSS_SIG_SIZE;
    }
    return std::memcmp(node, pk_root, N) == 0;
}

#define INSTANTIATE_XMSS(WAYS)                                                                              \
    template void XmssTree<WAYS>(Hasher<WAYS>&, const Address&, uint32_t, uint8_t*, uint8_t*,               \
                                 uint8_t*) noexcept;                                                        \
    template void XmssPkFromSig<WAYS>(Hasher<WAYS>&, const Address&, uint32_t, const uint8_t*,              \
                                      const uint8_t*, uint8_t*) noexcept;                                   \
    template void HtSign<WAYS>(Hasher<WAYS>&, const uint8_t*, uint64_t, uint32_t, uint8_t*,                 \
                               uint8_t*) noexcept;                                                          \
    template bool HtVerify<WAYS>(Hasher<WAYS>&, const uint8_t*, const uint8_t*, uint64_t, uint32_t,         \
                                 const uint8_t*) noexcept;
FLOWCOIN_SLHDSA_FOR_EACH_WIDTH(INSTANTIATE_XMSS)
#undef INSTANTIATE_XMSS

} // namespace flow::crypto::slhdsa::detail
