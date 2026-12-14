// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_KECCAK_H
#define FLOWCOIN_CRYPTO_KECCAK_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flow::crypto {

/** Number of 64-bit lanes in a Keccak-f[1600] state. */
inline constexpr size_t KECCAK_LANES{25};

/**
 * Keccak-p[1600, 24] (FIPS 202) on one state.
 * Lane (x, y) is state[x + 5 * y]; lanes hold little-endian byte order.
 */
void KeccakF1600(uint64_t state[KECCAK_LANES]) noexcept;

/**
 * Keccak-p[1600, 24] on four independent states, lane-interleaved:
 * lane i of instance j is state[4 * i + j].
 */
void KeccakF1600x4(uint64_t state[4 * KECCAK_LANES]) noexcept;

/**
 * Keccak-p[1600, 24] on eight independent states, lane-interleaved:
 * lane i of instance j is state[8 * i + j].
 */
void KeccakF1600x8(uint64_t state[8 * KECCAK_LANES]) noexcept;

using KeccakPermutationFn = void (*)(uint64_t* state) noexcept;

/**
 * Sponge fast path. For as many full blocks of 8 * rate_lanes bytes as data
 * holds: XOR the block into lanes 0 .. rate_lanes - 1 (little-endian) and
 * apply Keccak-p[1600, 24]. Returns the number of bytes consumed, always a
 * multiple of the block size; 0 when len is shorter than one block or the
 * back end has no fast path for this rate (callers then fall back to x1).
 */
using KeccakAbsorbFn = size_t (*)(uint64_t* state, size_t rate_lanes, const uint8_t* data,
                                  size_t len) noexcept;

/**
 * A Keccak implementation. Every back end provides all three widths
 * (falling back to narrower code where needed) and the absorb fast path,
 * and all back ends produce bit-identical results.
 */
struct KeccakBackend {
    std::string_view name;
    KeccakPermutationFn x1{nullptr};
    KeccakPermutationFn x4{nullptr};
    KeccakPermutationFn x8{nullptr};
    KeccakAbsorbFn absorb{nullptr};
    /**
     * Number of states the back end really permutes in parallel: 4 with
     * AVX2, 8 with AVX-512, 1 for the scalar back ends, whose x4 and x8 only
     * loop over x1. Callers with many independent permutations to do group
     * them in batches of this size.
     */
    unsigned simd_states{1};
};

/**
 * Back ends usable on this CPU, ordered from the most portable to the
 * fastest. The last entry is selected by default.
 */
std::span<const KeccakBackend> KeccakAvailableBackends() noexcept;

/** Back end currently used by KeccakF1600, KeccakF1600x4 and KeccakF1600x8. */
const KeccakBackend& KeccakActiveBackend() noexcept;

/**
 * Switch the active back end by name ("generic", "bmi2", "avx2", "avx512").
 * For tests and benchmarks; must not race with hashing in other threads.
 * Returns false if the back end is not available on this CPU.
 */
bool KeccakSelectBackend(std::string_view name) noexcept;

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_KECCAK_H
