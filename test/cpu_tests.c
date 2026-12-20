// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "cpu.h"

#include "check.h"
#include "suites.h"

void test_cpu(void)
{
    const unsigned in_use = cpu_features();

    // A limit of everything leaves what the processor supports, and that
    // holds no feature this code does not know.
    cpu_limit(~0u);
    const unsigned supported = cpu_features();
    CHECK((supported & ~(unsigned)(CPU_AVX2 | CPU_AVX512)) == 0);
    CHECK((in_use & ~supported) == 0);

#if defined(__x86_64__) && !defined(CPU_GENERIC)
    // A feature stands for several instruction sets and is reported exactly
    // where the compiler's own check finds all of them.
    const bool avx2 = __builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi") &&
                      __builtin_cpu_supports("bmi2");
    const bool avx512 = __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl") &&
                        __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512dq");
    CHECK(((supported & CPU_AVX2) != 0) == avx2);
    CHECK(((supported & CPU_AVX512) != 0) == (avx2 && avx512));
#else
    // Another architecture or a generic build: there is only portable code.
    CHECK(supported == 0);
#endif

    cpu_limit(0);
    CHECK(cpu_features() == 0);

    // A limit removes features and never adds one.
    cpu_limit(supported);
    CHECK(cpu_features() == supported);
    cpu_limit(~supported);
    CHECK(cpu_features() == 0);

    cpu_limit(in_use);
    CHECK(cpu_features() == in_use);
}
