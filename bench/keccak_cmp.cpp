// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// keccak_cmp — bench: our keccak paths vs the XKCP reference columns.
// Workload: SHAKE256 one-shot 32B -> 32B = 1 Keccak-f[1600] per hash.
// Cross-check: checksums of ours-scalar / xkcp-plain64-lc / xkcp-avx2-asm
// must be equal (same input); ours-batch4 == xkcp-times4 (same 4 inputs).
//
// Usage: ./bench_keccak [threads]   (default: all hardware threads)

#include "keccak.h"

extern "C" {
#include "KeccakP-1600-plain64.h"
#include "KeccakP-1600-AVX2.h"
#include "KeccakP-1600-times4-AVX2.h"
}

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

static void fill32(uint8_t* p, int instance)
{
    for (int k = 0; k < 32; k++)
        p[k] = (uint8_t)((k * 37 + 11 + instance * 101) % 251);
}

/* ---- columns: each returns a checksum accumulated over `iters` hashes ---- */

static uint64_t col_ours_scalar(uint64_t iters)
{
    uint8_t in[32], out[32];
    fill32(in, 0);
    uint64_t ck = 0;
    for (uint64_t i = 0; i < iters; i++) {
        shake256(out, 32, in, 32);
        ck += out[0] | ((uint64_t)out[31] << 8);
    }
    return ck;
}

static uint64_t col_ours_batch4(uint64_t iters)
{
    uint8_t in4[128], out4[128];
    for (int i = 0; i < 4; i++)
        fill32(in4 + 32 * (size_t)i, i);
    uint64_t ck = 0;
    for (uint64_t i = 0; i < iters; i++) {
        shake256x4(out4, 32, in4, 32);
        for (int k = 0; k < 4; k++)
            ck += out4[32 * (size_t)k] | ((uint64_t)out4[32 * (size_t)k + 31] << 8);
    }
    return ck;
}

static uint64_t col_xkcp_plain(uint64_t iters)
{
    uint8_t blk[136] = {}, out[32];
    fill32(blk, 0);
    blk[32] ^= 0x1F;
    blk[135] ^= 0x80;
    KeccakP1600_plain64_state st;
    uint64_t ck = 0;
    for (uint64_t i = 0; i < iters; i++) {
        KeccakP1600_plain64_Initialize(&st);
        KeccakP1600_plain64_AddBytes(&st, blk, 0, 136);
        KeccakP1600_plain64_Permute_24rounds(&st);
        KeccakP1600_plain64_ExtractBytes(&st, out, 0, 32);
        ck += out[0] | ((uint64_t)out[31] << 8);
    }
    return ck;
}

static uint64_t col_xkcp_avx2(uint64_t iters)
{
    uint8_t blk[136] = {}, out[32];
    fill32(blk, 0);
    blk[32] ^= 0x1F;
    blk[135] ^= 0x80;
    KeccakP1600_AVX2_state st;
    uint64_t ck = 0;
    for (uint64_t i = 0; i < iters; i++) {
        KeccakP1600_AVX2_Initialize(&st);
        KeccakP1600_AVX2_AddBytes(&st, blk, 0, 136);
        KeccakP1600_AVX2_Permute_24rounds(&st);
        KeccakP1600_AVX2_ExtractBytes(&st, out, 0, 32);
        ck += out[0] | ((uint64_t)out[31] << 8);
    }
    return ck;
}

static uint64_t col_xkcp_times4(uint64_t iters)
{
    alignas(8) uint8_t blk[4][136] = {};
    for (int i = 0; i < 4; i++) {
        fill32(blk[i], i);
        blk[i][32] ^= 0x1F;
        blk[i][135] ^= 0x80;
    }
    uint8_t out[4][32];
    KeccakP1600times4_SIMD256_states st4;
    uint64_t ck = 0;
    for (uint64_t i = 0; i < iters; i++) {
        KeccakP1600times4_AVX2_InitializeAll(&st4);
        for (int k = 0; k < 4; k++)
            KeccakP1600times4_AVX2_AddBytes(&st4, (unsigned)k, blk[k], 0, 136);
        KeccakP1600times4_AVX2_PermuteAll_24rounds(&st4);
        for (int k = 0; k < 4; k++)
            KeccakP1600times4_AVX2_ExtractBytes(&st4, (unsigned)k, out[k], 0, 32);
        for (int k = 0; k < 4; k++)
            ck += out[k][0] | ((uint64_t)out[k][31] << 8);
    }
    return ck;
}

struct Col {
    const char* name;
    int per_iter;
    uint64_t (*fn)(uint64_t);
    bool needs_avx2;
};

static const Col COLS[] = {
    { "ours-scalar-lc",   1, col_ours_scalar,  false },
    { "ours-batch4-avx2", 4, col_ours_batch4,  false },  // falls back to 4x scalar
    { "xkcp-plain64-lc",  1, col_xkcp_plain,   false },
    { "xkcp-avx2-asm",    1, col_xkcp_avx2,    true },
    { "xkcp-times4-avx2", 4, col_xkcp_times4,  true },
};

using Clock = std::chrono::steady_clock;

static double run_column(const Col& c, int nthreads, double target_s, uint64_t* ck)
{
    const uint64_t probe = 20000;
    auto t0 = Clock::now();
    *ck = c.fn(probe);
    double dtp = std::chrono::duration<double>(Clock::now() - t0).count();
    if (dtp <= 0.0)
        dtp = 1e-9;
    uint64_t iters = (uint64_t)((double)probe * target_s / dtp);
    if (iters < 1)
        iters = 1;
    uint64_t per = iters / (uint64_t)nthreads;
    if (per < 1)
        per = 1;
    std::vector<uint64_t> sums((size_t)nthreads, 0);
    t0 = Clock::now();
    std::vector<std::thread> th;
    th.reserve((size_t)nthreads);
    for (int t = 0; t < nthreads; t++)
        th.emplace_back([&c, &sums, per, t] { sums[(size_t)t] = c.fn(per); });
    for (auto& x : th)
        x.join();
    double dtn = std::chrono::duration<double>(Clock::now() - t0).count();
    uint64_t total = 0;
    for (uint64_t s : sums)
        total += s;
    *ck = total;
    return (double)per * (uint64_t)nthreads * (uint64_t)c.per_iter / dtn / 1e6;
}

int main(int argc, char** argv)
{
    int nthreads = argc > 1 ? std::atoi(argv[1]) : (int)std::thread::hardware_concurrency();
    if (nthreads < 1)
        nthreads = 1;
    bool avx2 = keccak_have_avx2();
    std::printf("keccak bench — SHAKE256 32B->32B, 1 Keccak-f[1600] per hash, ~2s/column\n");
    std::printf("threads=%d avx2=%s\n\n", nthreads, avx2 ? "yes" : "no");
    std::printf("%-17s %14s %14s\n", "column", "single", "all-threads");
    for (const Col& c : COLS) {
        if (c.needs_avx2 && !avx2) {
            std::printf("%-17s %14s %14s\n", c.name, "skipped", "skipped");
            continue;
        }
        uint64_t ck1 = 0, ckN = 0;
        double r1 = run_column(c, 1, 2.0, &ck1);
        double rN = run_column(c, nthreads, 2.0, &ckN);
        std::printf("%-17s %11.2f MH/s %11.2f MH/s\n", c.name, r1, rN);
    }
    if (avx2) {
        uint64_t a = col_ours_scalar(1000), b = col_xkcp_plain(1000), d = col_xkcp_avx2(1000);
        std::printf("\nck(1000): ours=%016llx plain=%016llx avx2=%016llx  %s\n",
                    (unsigned long long)a, (unsigned long long)b, (unsigned long long)d,
                    (a == b && b == d) ? "MATCH" : "MISMATCH");
        uint64_t e = col_ours_batch4(1000), f = col_xkcp_times4(1000);
        std::printf("ck(1000): batch4=%016llx times4=%016llx  %s\n",
                    (unsigned long long)e, (unsigned long long)f,
                    (e == f) ? "MATCH" : "MISMATCH");
    }
    return 0;
}