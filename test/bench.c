// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "bench.h"
#include "cpu.h"

#include <stdio.h>
#include <time.h>

static double seconds(void)
{
    struct timespec now;

#if defined(TIME_MONOTONIC)
    timespec_get(&now, TIME_MONOTONIC);
#else
    timespec_get(&now, TIME_UTC);
#endif
    return (double)now.tv_sec + (double)now.tv_nsec * 1e-9;
}

static double time_calls(void (*run)(void), unsigned long calls)
{
    const double start = seconds();

    for (unsigned long i = 0; i < calls; i++) {
        run();
    }
    return seconds() - start;
}

void bench(const char *name, void (*run)(void), size_t items, size_t bytes)
{
    // Enough calls for a measurement to last about 50 ms.
    unsigned long calls = 1;
    while (time_calls(run, calls) < 0.005) {
        calls *= 2;
    }
    calls *= 10;

    double best = time_calls(run, calls);
    for (int repeat = 0; repeat < 6; repeat++) {
        const double elapsed = time_calls(run, calls);

        if (elapsed < best) {
            best = elapsed;
        }
    }

    const double per_call = best / (double)calls;
    printf("  %-34s %10.1f ns", name, per_call / (double)items * 1e9);
    if (bytes != 0) {
        printf(" %9.1f MB/s", (double)bytes / per_call * 1e-6);
    }
    printf("\n");
}

// Benchmarks run once per level, like the tests. Pin the process to one
// core for steady numbers, for example with taskset.
int main(void)
{
    static const struct {
        const char *name;
        unsigned features;
    } levels[] = {
        {"portable", 0},
        {"avx2", CPU_AVX2},
        {"avx512", CPU_AVX2 | CPU_AVX512},
    };

    cpu_limit(~0u);
    const unsigned supported = cpu_features();

    for (size_t l = 0; l < sizeof levels / sizeof levels[0]; l++) {
        if ((levels[l].features & supported) != levels[l].features) {
            continue;
        }
        cpu_limit(levels[l].features);
        printf("%s\n", levels[l].name);
        bench_keccak();
    }
    return 0;
}
