// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef CPU_H
#define CPU_H

// The architecture this build has optimized code for, if any. A build with
// CPU_GENERIC defined has none: it holds only the portable code, as a
// build for any other architecture does.
#if defined(__x86_64__) && !defined(CPU_GENERIC)
#define CPU_X86_64
#endif

// Instruction sets that optimized code paths are compiled for. Each such
// path has a portable equivalent that returns the same results, so the
// features in use change speed and nothing else.
enum cpu_feature : unsigned {
    // x86-64: AVX2 together with BMI1 and BMI2.
    CPU_AVX2 = 1u << 0,
    // x86-64: AVX-512 F, VL, BW and DQ, on a processor that has all of
    // CPU_AVX2 as well.
    CPU_AVX512 = 1u << 1,
};

// Returns the features in use: those that the processor and the operating
// system support, less any that cpu_limit() has removed.
unsigned cpu_features(void);

// Restricts the features in use to those given, as far as they are
// supported; zero selects the portable code everywhere. Safe to call at
// any time: every path computes the same results.
void cpu_limit(unsigned features);

#endif
