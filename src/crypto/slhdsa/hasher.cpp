// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/slhdsa/hasher.h>

#include <crypto/keccak.h>

#include <atomic>

namespace flow::crypto::slhdsa::detail {
namespace {

std::atomic<unsigned> g_width_for_testing{0};

} // namespace

unsigned BatchWidth() noexcept
{
    const unsigned forced = g_width_for_testing.load(std::memory_order_relaxed);
    const unsigned width = forced != 0 ? forced : KeccakActiveBackend().simd_states;
    return width >= 8 ? 8 : width >= 4 ? 4 : 1;
}

void SetBatchWidthForTesting(unsigned width) noexcept
{
    g_width_for_testing.store(width, std::memory_order_relaxed);
}

} // namespace flow::crypto::slhdsa::detail
