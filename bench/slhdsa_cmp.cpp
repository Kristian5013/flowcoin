// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// bench_slhdsa — SLH-DSA-SHAKE-128s sign/verify throughput: ours-scalar vs
// ours-batch (shake256x4 4-way chains) vs the slhdsasa-c reference, on the
// same key. Manual run (not ctest): ./build/bench_slhdsa [iters] [threads].

#include "slh-dsa-shake-128s/slhdsa.h"

extern "C" {
#include "slh_dsa.h"
}

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static double now_ms()
{
    using clock = std::chrono::steady_clock;
    static auto t0 = clock::now();
    return std::chrono::duration<double, std::milli>(clock::now() - t0).count();
}

int main(int argc, char** argv)
{
    const int iters = argc > 1 ? std::atoi(argv[1]) : 15;

    // One deterministic key + messages for every column.
    uint8_t seed[SLHDSA_SEED_SIZE], sk[SLHDSA_SK_SIZE], pk[SLHDSA_PK_SIZE];
    for (int i = 0; i < SLHDSA_SEED_SIZE; i++) seed[i] = uint8_t(i * 37 + 11);
    slhdsa_keygen(sk, pk, seed);
    std::vector<uint8_t> m256(256), m4096(4096);
    for (size_t i = 0; i < m256.size(); i++) m256[i] = uint8_t(i);
    for (size_t i = 0; i < m4096.size(); i++) m4096[i] = uint8_t(i * 7 + 3);
    uint8_t sig[SLHDSA_SIG_SIZE];

    struct col { const char* name; double sign256, sign4096, ver256, ver4096; };
    std::vector<col> rows;

    auto run_ours = [&](const char* name, int batch) {
        slhdsa_use_batch(batch);
        double t;
        t = now_ms();
        for (int i = 0; i < iters; i++) slhdsa_sign(sig, sk, m256.data(), m256.size(), nullptr);
        double s256 = (now_ms() - t) / iters;
        t = now_ms();
        for (int i = 0; i < iters; i++) slhdsa_sign(sig, sk, m4096.data(), m4096.size(), nullptr);
        double s4096 = (now_ms() - t) / iters;
        t = now_ms();
        for (int i = 0; i < iters; i++) slhdsa_verify(pk, m256.data(), m256.size(), sig);
        double v256 = (now_ms() - t) / iters;
        t = now_ms();
        for (int i = 0; i < iters; i++) slhdsa_verify(pk, m4096.data(), m4096.size(), sig);
        double v4096 = (now_ms() - t) / iters;
        rows.push_back({name, s256, s4096, v256, v4096});
    };

    run_ours("ours-scalar", 0);
    run_ours("ours-batch4", 1);

    // Reference on the same key (sk/pk layouts are byte-compatible).
    {
        double t = now_ms();
        for (int i = 0; i < iters; i++)
            slh_sign_internal(sig, m256.data(), m256.size(), sk, nullptr, &slh_dsa_shake_128s);
        double s256 = (now_ms() - t) / iters;
        t = now_ms();
        for (int i = 0; i < iters; i++)
            slh_sign_internal(sig, m4096.data(), m4096.size(), sk, nullptr, &slh_dsa_shake_128s);
        double s4096 = (now_ms() - t) / iters;
        t = now_ms();
        for (int i = 0; i < iters; i++)
            slh_verify_internal(m256.data(), m256.size(), sig, SLHDSA_SIG_SIZE, pk, &slh_dsa_shake_128s);
        double v256 = (now_ms() - t) / iters;
        t = now_ms();
        for (int i = 0; i < iters; i++)
            slh_verify_internal(m4096.data(), m4096.size(), sig, SLHDSA_SIG_SIZE, pk, &slh_dsa_shake_128s);
        double v4096 = (now_ms() - t) / iters;
        rows.push_back({"slhdsasa-c-ref", s256, s4096, v256, v4096});
    }

    std::printf("%-14s %10s %10s %10s %10s   (ms/op, %d iters)\n",
                "column", "sign256", "sign4096", "ver256", "ver4096", iters);
    for (const auto& r : rows)
        std::printf("%-14s %10.2f %10.2f %10.2f %10.2f\n", r.name,
                    r.sign256, r.sign4096, r.ver256, r.ver4096);
    if (rows.size() == 3) {
        const auto& sc = rows[0];
        const auto& bt = rows[1];
        const auto& rf = rows[2];
        std::printf("batch4 vs scalar:  sign %.2fx / verify %.2fx\n",
                    sc.sign256 / bt.sign256, sc.ver256 / bt.ver256);
        std::printf("ours-batch4 vs ref: sign %.2fx / verify %.2fx\n",
                    rf.sign256 / bt.sign256, rf.ver256 / bt.ver256);
    }
    return 0;
}