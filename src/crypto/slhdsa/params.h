// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the SLH-DSA-SHAKE-128s parameter set (FIPS 205 table 2) and
// the sizes and signature layout that follow from it.

#ifndef FLOWCOIN_CRYPTO_SLHDSA_PARAMS_H
#define FLOWCOIN_CRYPTO_SLHDSA_PARAMS_H

#include <crypto/slhdsa/slhdsa.h>

#include <bit>
#include <cstddef>
#include <cstdint>

namespace flow::crypto::slhdsa::detail {

inline constexpr unsigned FULL_HEIGHT{63}; // h
inline constexpr unsigned LAYERS{7};       // d
inline constexpr unsigned TREE_HEIGHT{9};  // h' = h / d
inline constexpr unsigned FORS_HEIGHT{12}; // a
inline constexpr unsigned FORS_TREES{14};  // k
inline constexpr unsigned LOG_W{4};        // lg_w
inline constexpr unsigned W{1U << LOG_W};  // w
inline constexpr size_t DIGEST_SIZE{30};   // m
static_assert(FULL_HEIGHT == LAYERS * TREE_HEIGHT);
static_assert(N % 8 == 0); // the hash code works on whole 64-bit lanes

// WOTS+ chain counts (FIPS 205 equations 5.1 - 5.4).
inline constexpr unsigned WOTS_LEN1{8 * N / LOG_W};
inline constexpr unsigned WOTS_LEN2{static_cast<unsigned>(std::bit_width(WOTS_LEN1 * (W - 1)) - 1) / LOG_W + 1};
inline constexpr unsigned WOTS_LEN{WOTS_LEN1 + WOTS_LEN2};
static_assert(WOTS_LEN1 == 32 && WOTS_LEN2 == 3);

inline constexpr uint32_t XMSS_LEAVES{1U << TREE_HEIGHT};
inline constexpr uint32_t FORS_LEAVES{1U << FORS_HEIGHT};

// Signature layout (FIPS 205 figures 13, 14, 16 and 17): R || SIG_FORS ||
// SIG_HT. SIG_FORS holds, for each of the k trees, the secret value of the
// selected leaf and its a authentication nodes. SIG_HT holds d XMSS
// signatures, each a WOTS+ signature and h' authentication nodes.
inline constexpr size_t WOTS_SIG_SIZE{WOTS_LEN * N};
inline constexpr size_t XMSS_SIG_SIZE{WOTS_SIG_SIZE + TREE_HEIGHT * N};
inline constexpr size_t HT_SIG_SIZE{LAYERS * XMSS_SIG_SIZE};
inline constexpr size_t FORS_TREE_SIG_SIZE{(FORS_HEIGHT + 1) * N};
inline constexpr size_t FORS_SIG_SIZE{FORS_TREES * FORS_TREE_SIG_SIZE};
inline constexpr size_t FORS_SIG_OFFSET{N};
inline constexpr size_t HT_SIG_OFFSET{FORS_SIG_OFFSET + FORS_SIG_SIZE};
static_assert(SIGNATURE_SIZE == HT_SIG_OFFSET + HT_SIG_SIZE);

// How the message digest is split into md, idx_tree and idx_leaf (FIPS 205
// algorithm 19).
inline constexpr size_t MD_SIZE{(FORS_TREES * FORS_HEIGHT + 7) / 8};
inline constexpr size_t TREE_INDEX_SIZE{(FULL_HEIGHT - TREE_HEIGHT + 7) / 8};
inline constexpr size_t LEAF_INDEX_SIZE{(TREE_HEIGHT + 7) / 8};
static_assert(MD_SIZE + TREE_INDEX_SIZE + LEAF_INDEX_SIZE == DIGEST_SIZE);

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_PARAMS_H
