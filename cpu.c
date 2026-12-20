// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "cpu.h"

#include <stdatomic.h>

// The value of cpu_features_in_use before the first detection.
enum : unsigned { CPU_UNDETECTED = ~0u };

static atomic_uint cpu_features_in_use = CPU_UNDETECTED;

static unsigned cpu_detect(void)
{
    unsigned features = 0;
#if defined(CPU_X86_64)
    // The compiler's run-time check reports a vector instruction set only
    // if the operating system preserves its registers across context
    // switches.
    if (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi") &&
        __builtin_cpu_supports("bmi2")) {
        features |= CPU_AVX2;
        if (__builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl") &&
            __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512dq")) {
            features |= CPU_AVX512;
        }
    }
#endif
    return features;
}

unsigned cpu_features(void)
{
    unsigned features = atomic_load_explicit(&cpu_features_in_use, memory_order_relaxed);
    if (features == CPU_UNDETECTED) {
        // A limit set by another thread in the meantime wins: the exchange
        // fails and leaves that limit in `features`.
        const unsigned detected = cpu_detect();
        if (atomic_compare_exchange_strong_explicit(&cpu_features_in_use, &features, detected,
                                                    memory_order_relaxed, memory_order_relaxed)) {
            features = detected;
        }
    }
    return features;
}

void cpu_limit(unsigned features)
{
    atomic_store_explicit(&cpu_features_in_use, cpu_detect() & features, memory_order_relaxed);
}
