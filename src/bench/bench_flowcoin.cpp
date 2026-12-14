// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// bench_flowcoin: micro-benchmarks for the cryptographic primitives.
// Usage: bench_flowcoin [--cpu=N] [--filter=TEXT]

#include <bench/bench.h>

#include <crypto/cpu_features.h>
#include <crypto/keccak.h>
#include <crypto/mlkem/backend.h>
#include <crypto/mlkem/mlkem.h>
#include <crypto/sha3.h>
#include <crypto/slhdsa/slhdsa.h>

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
    const std::string default_kernels{mlkem::detail::ActiveBackend().name};

    // SLH-DSA key for the sign / verify benchmarks (seeds 00 01 .. 2f).
    std::array<uint8_t, slhdsa::SEED_SIZE> slh_seeds{};
    for (size_t i = 0; i < slh_seeds.size(); ++i) slh_seeds[i] = static_cast<uint8_t>(i);
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> slh_sk{};
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> slh_pk{};
    slhdsa::KeyGenFromSeeds(slh_seeds, slh_sk, slh_pk);
    const std::array<uint8_t, 32> slh_msg{}; // a transaction sighash
    std::array<uint8_t, slhdsa::SIGNATURE_SIZE> slh_sig{};
    slhdsa::Sign(slh_sig, slh_msg, {}, slh_sk, {});

    // ML-KEM-768 key pair and ciphertext for the encapsulation / decapsulation benchmarks.
    std::array<uint8_t, mlkem::SEED_SIZE> kem_seed{};
    std::array<uint8_t, mlkem::ENCAPSULATION_SEED_SIZE> kem_m{};
    for (size_t i = 0; i < kem_seed.size(); ++i) kem_seed[i] = static_cast<uint8_t>(i);
    std::array<uint8_t, mlkem::ENCAPSULATION_KEY_SIZE> kem_ek{};
    std::array<uint8_t, mlkem::DECAPSULATION_KEY_SIZE> kem_dk{};
    std::array<uint8_t, mlkem::CIPHERTEXT_SIZE> kem_ct{};
    std::array<uint8_t, mlkem::SHARED_SECRET_SIZE> kem_ss{};
    mlkem::KeyGenFromSeed(kem_seed, kem_ek, kem_dk);
    mlkem::Encapsulate(kem_ek, kem_m, kem_ct, kem_ss);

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
        // ML-KEM on each kernel back end (NTT, sampling, encoding) with this Keccak.
        for (const mlkem::detail::Backend& kernels : mlkem::detail::AvailableBackends()) {
            mlkem::detail::SelectBackend(kernels.name);
            const std::string kem_tag = " [" + std::string{backend.name} + ", kernels " + std::string{kernels.name} + "]";
            if (const std::string name = "ML-KEM-768 keygen" + kem_tag; want(name)) {
                std::array<uint8_t, mlkem::SEED_SIZE> seed = kem_seed;
                std::array<uint8_t, mlkem::ENCAPSULATION_KEY_SIZE> ek{};
                std::array<uint8_t, mlkem::DECAPSULATION_KEY_SIZE> dk{};
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        seed[0] = static_cast<uint8_t>(i);
                        mlkem::KeyGenFromSeed(seed, ek, dk);
                    }
                    bench::DoNotOptimize(dk.data());
                });
                bench::PrintRow(name, r);
            }
            if (const std::string name = "ML-KEM-768 encapsulate" + kem_tag; want(name)) {
                std::array<uint8_t, mlkem::ENCAPSULATION_SEED_SIZE> m{};
                std::array<uint8_t, mlkem::CIPHERTEXT_SIZE> ct{};
                std::array<uint8_t, mlkem::SHARED_SECRET_SIZE> ss{};
                bool ok = true;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) {
                        m[0] = static_cast<uint8_t>(i);
                        ok &= mlkem::Encapsulate(kem_ek, m, ct, ss);
                    }
                    bench::DoNotOptimize(ss.data());
                });
                bench::PrintRow(name, r);
                if (!ok) std::printf("ERROR: ML-KEM encapsulation failed\n");
            }
            if (const std::string name = "ML-KEM-768 decapsulate" + kem_tag; want(name)) {
                std::array<uint8_t, mlkem::SHARED_SECRET_SIZE> ss{};
                bool ok = true;
                const auto r = bench::Measure(counter, [&](uint64_t n) {
                    for (uint64_t i = 0; i < n; ++i) ok &= mlkem::Decapsulate(kem_dk, kem_ct, ss);
                    bench::DoNotOptimize(ss.data());
                });
                bench::PrintRow(name, r);
                if (!ok || ss != kem_ss) std::printf("ERROR: ML-KEM decapsulation failed\n");
            }
        }
        mlkem::detail::SelectBackend(default_kernels);
        if (const std::string name = "SLH-DSA-SHAKE-128s keygen" + tag; want(name)) {
            std::array<uint8_t, slhdsa::SEED_SIZE> seeds = slh_seeds;
            std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk{};
            std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    seeds[0] = static_cast<uint8_t>(i);
                    slhdsa::KeyGenFromSeeds(seeds, sk, pk);
                }
                bench::DoNotOptimize(pk.data());
            }, 1.0, 5);
            bench::PrintRow(name, r);
        }
        if (const std::string name = "SLH-DSA-SHAKE-128s sign, 32-byte message" + tag; want(name)) {
            std::array<uint8_t, slhdsa::SIGNATURE_SIZE> sig{};
            std::array<uint8_t, slhdsa::N> addrnd{};
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) {
                    addrnd[0] = static_cast<uint8_t>(i);
                    slhdsa::Sign(sig, slh_msg, {}, slh_sk, addrnd);
                }
                bench::DoNotOptimize(sig.data());
            }, 1.0, 3);
            bench::PrintRow(name, r);
        }
        if (const std::string name = "SLH-DSA-SHAKE-128s verify, 32-byte message" + tag; want(name)) {
            bool ok = true;
            const auto r = bench::Measure(counter, [&](uint64_t n) {
                for (uint64_t i = 0; i < n; ++i) ok &= slhdsa::Verify(slh_sig, slh_msg, {}, slh_pk);
                bench::DoNotOptimize(&ok);
            });
            bench::PrintRow(name, r);
            if (!ok) std::printf("ERROR: SLH-DSA verification failed\n");
        }
    }
    KeccakSelectBackend(default_backend);
    return 0;
}
