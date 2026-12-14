// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/slhdsa/fors.h>

#include <crypto/slhdsa/encoding.h>
#include <crypto/slhdsa/merkle.h>
#include <crypto/slhdsa/params.h>

#include <algorithm>
#include <cstring>

namespace flow::crypto::slhdsa::detail {
namespace {

/**
 * Build FORS tree `tree` (0 .. k-1) of the key pair in adrs from all its
 * leaves. Writes the secret value of leaf `leaf` followed by its
 * authentication path, which is this tree's part of the FORS signature
 * (algorithm 16), and the tree root.
 */
template <unsigned WAYS>
void ForsTree(Hasher<WAYS>& hasher, const Address& adrs, uint32_t tree, uint32_t leaf, uint8_t* sig,
              uint8_t* root, uint8_t* nodes) noexcept
{
    static_assert(FORS_LEAVES % WAYS == 0);
    const uint32_t first = tree << FORS_HEIGHT; // tree index of the tree's first leaf
    Address sk_adrs = adrs;                     // fors_skGen (algorithm 14)
    sk_adrs.SetTypeAndClear(AddressType::FORS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    for (uint32_t i = 0; i < FORS_LEAVES; i += WAYS) {
        hasher.BeginF(sk_adrs);
        for (unsigned j = 0; j < WAYS; ++j) hasher.SetLane(INDEX_LANE, j, Address::IndexLane(0, first + i + j));
        hasher.SetSecretSeedInput();
        hasher.Permute();
        if (leaf >= i && leaf < i + WAYS) hasher.Output(leaf - i, sig);
        hasher.BeginNextF(adrs); // the leaf: F of the secret value (fors_node, height 0)
        for (unsigned j = 0; j < WAYS; ++j) hasher.SetLane(INDEX_LANE, j, Address::IndexLane(0, first + i + j));
        hasher.Permute();
        for (unsigned j = 0; j < WAYS; ++j) hasher.Output(j, nodes + (i + j) * N);
    }
    ReduceTree(hasher, adrs, FORS_HEIGHT, first, leaf, sig + N, nodes);
    std::memcpy(root, nodes, N);
}

/** The FORS public key: T_k of the tree roots (the end of algorithm 17). */
template <unsigned WAYS>
void ForsPublicKey(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* roots, uint8_t* pk) noexcept
{
    Address roots_adrs = adrs;
    roots_adrs.SetTypeAndClear(AddressType::FORS_ROOTS);
    roots_adrs.SetKeyPair(adrs.KeyPair());
    hasher.T(roots_adrs, roots, FORS_TREES * N, pk);
}

} // namespace

template <unsigned WAYS>
void ForsSign(Hasher<WAYS>& hasher, const uint8_t* md, const Address& adrs, uint8_t* sig, uint8_t* pk,
              uint8_t* nodes) noexcept
{
    uint32_t indices[FORS_TREES];
    Base2b(md, FORS_HEIGHT, FORS_TREES, indices);
    uint8_t roots[FORS_TREES * N];
    for (uint32_t t = 0; t < FORS_TREES; ++t) {
        ForsTree(hasher, adrs, t, indices[t], sig + t * FORS_TREE_SIG_SIZE, roots + t * N, nodes);
    }
    ForsPublicKey(hasher, adrs, roots, pk);
}

template <unsigned WAYS>
void ForsPkFromSig(Hasher<WAYS>& hasher, const uint8_t* sig, const uint8_t* md, const Address& adrs,
                   uint8_t* pk) noexcept
{
    uint32_t indices[FORS_TREES];
    Base2b(md, FORS_HEIGHT, FORS_TREES, indices);
    uint8_t roots[FORS_TREES * N];
    for (uint32_t t0 = 0; t0 < FORS_TREES; t0 += WAYS) {
        const unsigned ways = std::min<uint32_t>(WAYS, FORS_TREES - t0);
        uint32_t index[WAYS]; // tree index of the current node
        hasher.BeginF(adrs);
        for (unsigned j = 0; j < ways; ++j) {
            const uint32_t t = t0 + j;
            index[j] = (t << FORS_HEIGHT) + indices[t];
            hasher.SetLane(INDEX_LANE, j, Address::IndexLane(0, index[j]));
            hasher.SetInput(j, 0, sig + t * FORS_TREE_SIG_SIZE, N_LANES);
        }
        hasher.Permute();
        for (unsigned j = 0; j < ways; ++j) hasher.Output(j, roots + (t0 + j) * N);
        for (uint32_t z = 0; z < FORS_HEIGHT; ++z) {
            hasher.BeginH(adrs);
            for (unsigned j = 0; j < ways; ++j) {
                const uint32_t t = t0 + j;
                const uint8_t* node = roots + t * N;
                const uint8_t* auth = sig + t * FORS_TREE_SIG_SIZE + (1 + z) * N;
                const bool right_child = ((index[j] >> z) & 1) != 0;
                hasher.SetInput(j, 0, right_child ? auth : node, N_LANES);
                hasher.SetInput(j, N_LANES, right_child ? node : auth, N_LANES);
                hasher.SetLane(INDEX_LANE, j, Address::IndexLane(z + 1, index[j] >> (z + 1)));
            }
            hasher.Permute();
            for (unsigned j = 0; j < ways; ++j) hasher.Output(j, roots + (t0 + j) * N);
        }
    }
    ForsPublicKey(hasher, adrs, roots, pk);
}

#define INSTANTIATE_FORS(WAYS)                                                                              \
    template void ForsSign<WAYS>(Hasher<WAYS>&, const uint8_t*, const Address&, uint8_t*, uint8_t*,         \
                                 uint8_t*) noexcept;                                                        \
    template void ForsPkFromSig<WAYS>(Hasher<WAYS>&, const uint8_t*, const uint8_t*, const Address&,        \
                                      uint8_t*) noexcept;
FLOWCOIN_SLHDSA_FOR_EACH_WIDTH(INSTANTIATE_FORS)
#undef INSTANTIATE_FORS

} // namespace flow::crypto::slhdsa::detail
