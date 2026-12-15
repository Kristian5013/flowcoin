// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Compare FlowCoin's Keccak against one XKCP build (https://github.com/XKCP/XKCP).
// Built and run by run.sh once per XKCP target; XKCP_FLAVOR names the target.
//
// 1. Cross-check: permutation and SHAKE256 outputs must be byte-identical.
// 2. Speed: same measurement code (src/bench/bench.h) for both libraries.

#include <bench/bench.h>

#include <crypto/keccak.h>
#include <crypto/sha3.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <type_traits>
#include <vector>

extern "C" {
#include "KeccakP-1600-SnP.h"
#include "SimpleFIPS202.h"
#ifdef XKCP_HAS_TIMES4
#include "KeccakP-1600-times4-SnP.h"
#endif
#ifdef XKCP_HAS_TIMES8
#include "KeccakP-1600-times8-SnP.h"
#endif
}

#ifndef XKCP_FLAVOR
#define XKCP_FLAVOR "unknown"
#endif

using namespace flow;
using namespace flow::crypto;

namespace {

// Every XKCP target has its own state struct; take it from the signature of
// the permutation function so this file works with all targets.
template <typename F> struct FirstArgument;
template <typename R, typename A, typename... Rest> struct FirstArgument<R (*)(A, Rest...)> {
    using type = std::remove_pointer_t<A>;
};
using XkcpState = FirstArgument<decltype(&KeccakP1600_Permute_24rounds)>::type;
#ifdef XKCP_HAS_TIMES4
using XkcpStates4 = FirstArgument<decltype(&KeccakP1600times4_PermuteAll_24rounds)>::type;
#endif
#ifdef XKCP_HAS_TIMES8
using XkcpStates8 = FirstArgument<decltype(&KeccakP1600times8_PermuteAll_24rounds)>::type;
#endif

bool CrossCheck()
{
    std::mt19937_64 rng{2026};
    for (int t = 0; t < 1000; ++t) {
        uint8_t input[200];
        for (uint8_t& b : input) b = static_cast<uint8_t>(rng());

        alignas(64) XkcpState xkcp_state;
        KeccakP1600_Initialize(&xkcp_state);
        KeccakP1600_AddBytes(&xkcp_state, input, 0, 200);
        KeccakP1600_Permute_24rounds(&xkcp_state);
        uint8_t xkcp_out[200];
        KeccakP1600_ExtractBytes(&xkcp_state, xkcp_out, 0, 200);

        uint64_t st[KECCAK_LANES];
        std::memcpy(st, input, sizeof(st)); // little-endian host
        for (const KeccakBackend& backend : KeccakAvailableBackends()) {
            uint64_t copy[KECCAK_LANES];
            std::memcpy(copy, st, sizeof(st));
            backend.x1(copy);
            if (std::memcmp(copy, xkcp_out, 200) != 0) {
                std::printf("MISMATCH: permutation, back end %.*s\n", static_cast<int>(backend.name.size()),
                            backend.name.data());
                return false;
            }
        }
    }
    for (size_t len = 0; len < 1200; len += 7) {
        std::vector<uint8_t> msg(len);
        for (uint8_t& b : msg) b = static_cast<uint8_t>(rng());
        std::vector<uint8_t> ours(len % 500 + 1), theirs(ours.size());
        Shake256(ours, msg);
        ::SHAKE256(theirs.data(), theirs.size(), msg.data(), msg.size());
        if (ours != theirs) {
            std::printf("MISMATCH: SHAKE256, message length %zu\n", len);
            return false;
        }
    }
    return true;
}

} // namespace

int main()
{
    const int cpu = bench::DefaultBenchmarkCpu();
    bench::PinThreadToCpu(cpu);
    const bench::CycleCounter counter;
    std::printf("XKCP target: %s   (pinned to CPU %d, %s)\n", XKCP_FLAVOR, cpu,
                counter.Available() ? "core cycles via perf_event" : "no cycle counter");

    if (!CrossCheck()) return 1;
    std::printf("Cross-check: permutation (all FlowCoin back ends) and SHAKE256 identical to XKCP\n\n");

    bench::PrintTableHeader();
    {
        alignas(64) XkcpState st;
        KeccakP1600_Initialize(&st);
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) KeccakP1600_Permute_24rounds(&st);
            bench::DoNotOptimize(&st);
        });
        bench::PrintRow(std::string{"XKCP     Keccak-f x1 ["} + XKCP_FLAVOR + "]", r);
    }
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        alignas(64) uint64_t st[KECCAK_LANES] = {};
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) backend.x1(st);
            bench::DoNotOptimize(st);
        });
        bench::PrintRow("FlowCoin Keccak-f x1 [" + std::string{backend.name} + "]", r);
    }
#ifdef XKCP_HAS_TIMES4
    {
        alignas(64) XkcpStates4 states;
        KeccakP1600times4_InitializeAll(&states);
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) KeccakP1600times4_PermuteAll_24rounds(&states);
            bench::DoNotOptimize(&states);
        }, 4.0);
        bench::PrintRow(std::string{"XKCP     Keccak-f x4, per perm ["} + XKCP_FLAVOR + "]", r);
    }
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        if (backend.name == "generic" || backend.name == "bmi2") continue; // scalar loops
        alignas(64) uint64_t st[4 * KECCAK_LANES] = {};
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) backend.x4(st);
            bench::DoNotOptimize(st);
        }, 4.0);
        bench::PrintRow("FlowCoin Keccak-f x4, per perm [" + std::string{backend.name} + "]", r);
    }
#endif
#ifdef XKCP_HAS_TIMES8
    {
        alignas(64) XkcpStates8 states;
        KeccakP1600times8_InitializeAll(&states);
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) KeccakP1600times8_PermuteAll_24rounds(&states);
            bench::DoNotOptimize(&states);
        }, 8.0);
        bench::PrintRow(std::string{"XKCP     Keccak-f x8, per perm ["} + XKCP_FLAVOR + "]", r);
    }
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        if (backend.name != "avx512") continue;
        alignas(64) uint64_t st[8 * KECCAK_LANES] = {};
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) backend.x8(st);
            bench::DoNotOptimize(st);
        }, 8.0);
        bench::PrintRow("FlowCoin Keccak-f x8, per perm [" + std::string{backend.name} + "]", r);
    }
#endif
    const std::vector<uint8_t> msg(1 << 20, 0x5A);
    std::array<uint8_t, 32> out{};
    {
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) ::SHAKE256(out.data(), out.size(), msg.data(), msg.size());
            bench::DoNotOptimize(out.data());
        }, 1.0, 5);
        bench::PrintRow(std::string{"XKCP     SHAKE256 1 MiB ["} + XKCP_FLAVOR + "]", r,
                        static_cast<double>(msg.size()));
    }
    {
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) Shake256(out, msg);
            bench::DoNotOptimize(out.data());
        }, 1.0, 5);
        bench::PrintRow("FlowCoin SHAKE256 1 MiB [" + std::string{KeccakActiveBackend().name} + "]", r,
                        static_cast<double>(msg.size()));
    }
    {
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) ::SHA3_256(out.data(), out.data(), out.size());
            bench::DoNotOptimize(out.data());
        });
        bench::PrintRow(std::string{"XKCP     SHA3-256 32 B ["} + XKCP_FLAVOR + "]", r);
    }
    {
        const auto r = bench::Measure(counter, [&](uint64_t n) {
            for (uint64_t i = 0; i < n; ++i) out = Sha3_256(out);
            bench::DoNotOptimize(out.data());
        });
        bench::PrintRow("FlowCoin SHA3-256 32 B [" + std::string{KeccakActiveBackend().name} + "]", r);
    }
    std::printf("\n");
    return 0;
}
