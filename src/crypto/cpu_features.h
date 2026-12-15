// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_CPU_FEATURES_H
#define FLOWCOIN_CRYPTO_CPU_FEATURES_H

#include <string>

namespace flow::crypto {

/**
 * Instruction set extensions that are both reported by the CPU and enabled by
 * the operating system (XSAVE state for YMM/ZMM registers is checked), and
 * the hardware random number generator (RDRAND, RDSEED).
 */
struct CpuFeatures {
    bool sse2{false};
    bool ssse3{false};
    bool sse41{false};
    bool avx{false};
    bool avx2{false};
    bool bmi1{false};
    bool bmi2{false};
    bool sha_ni{false};
    bool avx512f{false};
    bool avx512vl{false};
    bool avx512bw{false};
    bool avx512dq{false};
    bool rdrand{false};
    bool rdseed{false};
};

/** Features of the running CPU, detected once on first use. */
const CpuFeatures& GetCpuFeatures() noexcept;

/** Space-separated list of detected features, for logs and benchmarks. */
std::string CpuFeaturesToString(const CpuFeatures& features);

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_CPU_FEATURES_H
