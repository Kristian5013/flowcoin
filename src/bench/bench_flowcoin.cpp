// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// bench_flowcoin: micro-benchmarks for the cryptographic primitives.
// Usage: bench_flowcoin [--cpu=N] [--filter=TEXT]

#include <bench/bench.h>

#include <crypto/cpu_features.h>
#include <crypto/keccak.h>
#include <crypto/sha3.h>

#include <array>
#include <cstdio>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::crypto;

int main(int argc, char** argv)
{
    int cpu = bench::DefaultBenchmarkCpu();
    std::string filter;
    for (int i = 1; i < argc; ++i) {
        const std::string arg{argv[i]};
        if (arg.starts_with("--cpu=")) {
            cpu = std::stoi(arg.substr(6));
        } else if (arg.starts_with("--filter=")) {
            filter = arg.substr(9);
        } else {
            std::fprintf(stderr, "usage: %s [--cpu=N] [--filter=TEXT]\n", argv[0]);
            return 1;
        }
    }

    const bool pinned = bench::PinThreadToCpu(cpu);
    const bench::CycleCounter counter;
    std::printf("CPU features : %s\n", CpuFeaturesToString(GetCpuFeatures()).c_str());
    std::printf("Pinned to CPU: %d%s\n", cpu, pinned ? "" : " (failed, results may be noisy)");
    std::printf("Cycle counter: %s\n\n", counter.Available() ? "perf_event (core cycles)" : "unavailable (ns only)");

    auto want = [&](const std::string& name) { return filter.empty() || name.find(filter) != std::string::npos; };
    const std::string default_backend{KeccakActiveBackend().name};

    bench::PrintTableHeader();
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        const std::string tag = " [" + std::string{backend.name} + "]";

        if (const std::string name = "Keccak-f[1600] x1" + tag; want(name)) {
            alignas(64) uint64_t st[KECCAK_LANES] = {};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) backend.x1(st);
                bench::DoNotOptimize(st);
            });
            bench::PrintRow(name, r);
        }
        if (const std::string name = "Keccak-f[1600] x4, per permutation" + tag; want(name)) {
            alignas(64) uint64_t st[4 * KECCAK_LANES] = {};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) backend.x4(st);
                bench::DoNotOptimize(st);
            }, 4.0);
            bench::PrintRow(name, r);
        }
        if (const std::string name = "Keccak-f[1600] x8, per permutation" + tag; want(name)) {
            alignas(64) uint64_t st[8 * KECCAK_LANES] = {};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) backend.x8(st);
                bench::DoNotOptimize(st);
            }, 8.0);
            bench::PrintRow(name, r);
        }

        KeccakSelectBackend(backend.name);
        if (const std::string name = "SHAKE256, 1 MiB message" + tag; want(name)) {
            const std::vector<uint8_t> msg(1 << 20, 0x5A);
            std::array<uint8_t, 32> out{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) Shake256(out, msg);
                bench::DoNotOptimize(out.data());
            }, 1.0, 5);
            bench::PrintRow(name, r, static_cast<double>(msg.size()));
        }
        if (const std::string name = "SHA3-256, 32-byte message" + tag; want(name)) {
            std::array<uint8_t, 32> buf{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) buf = Sha3_256(buf);
                bench::DoNotOptimize(buf.data());
            });
            bench::PrintRow(name, r);
        }
        if (const std::string name = "PoW hash: cSHAKE256 midstate + 88-byte header" + tag; want(name)) {
            const CSHAKE256 pow_midstate{"FLC/pow"};
            std::array<uint8_t, 88> header{};
            std::array<uint8_t, 32> hash{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    header[80] = static_cast<uint8_t>(i); // nonce byte
                    CSHAKE256 h = pow_midstate;
                    h.Write(header).Squeeze(hash);
                }
                bench::DoNotOptimize(hash.data());
            });
            bench::PrintRow(name, r);
        }
    }
    KeccakSelectBackend(default_backend);
    return 0;
}
