// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/cpu_features.h>

#include <cstdint>

#if defined(__x86_64__) || defined(_M_X64)
#define FLOWCOIN_CPU_X86_64 1
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

namespace flow::crypto {
namespace {

#ifdef FLOWCOIN_CPU_X86_64

void Cpuid(uint32_t leaf, uint32_t subleaf, uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d)
{
#if defined(_MSC_VER)
    int regs[4];
    __cpuidex(regs, static_cast<int>(leaf), static_cast<int>(subleaf));
    a = regs[0]; b = regs[1]; c = regs[2]; d = regs[3];
#else
    __cpuid_count(leaf, subleaf, a, b, c, d);
#endif
}

uint64_t ReadXcr0()
{
#if defined(_MSC_VER)
    return _xgetbv(0);
#else
    uint32_t lo, hi;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    return (static_cast<uint64_t>(hi) << 32) | lo;
#endif
}

CpuFeatures Detect()
{
    CpuFeatures f;
    uint32_t a, b, c, d;
    Cpuid(0, 0, a, b, c, d);
    const uint32_t max_leaf = a;
    if (max_leaf < 1) return f;

    Cpuid(1, 0, a, b, c, d);
    f.sse2 = (d >> 26) & 1;
    f.ssse3 = (c >> 9) & 1;
    f.sse41 = (c >> 19) & 1;
    const bool osxsave = (c >> 27) & 1;
    const bool cpu_avx = (c >> 28) & 1;
    f.rdrand = (c >> 30) & 1;

    // XCR0 bits: 1 = SSE, 2 = AVX (upper YMM), 5..7 = AVX-512 opmask/ZMM state.
    const uint64_t xcr0 = osxsave ? ReadXcr0() : 0;
    const bool os_avx = (xcr0 & 0x6) == 0x6;
    const bool os_avx512 = (xcr0 & 0xE6) == 0xE6;
    f.avx = cpu_avx && os_avx;

    if (max_leaf >= 7) {
        Cpuid(7, 0, a, b, c, d);
        f.bmi1 = (b >> 3) & 1;
        f.bmi2 = (b >> 8) & 1;
        f.sha_ni = (b >> 29) & 1;
        f.rdseed = (b >> 18) & 1;
        f.avx2 = f.avx && ((b >> 5) & 1);
        f.avx512f = os_avx512 && ((b >> 16) & 1);
        f.avx512dq = f.avx512f && ((b >> 17) & 1);
        f.avx512bw = f.avx512f && ((b >> 30) & 1);
        f.avx512vl = f.avx512f && ((b >> 31) & 1);
    }
    return f;
}

#else

CpuFeatures Detect() { return {}; }

#endif

} // namespace

const CpuFeatures& GetCpuFeatures() noexcept
{
    static const CpuFeatures features = Detect();
    return features;
}

std::string CpuFeaturesToString(const CpuFeatures& f)
{
    std::string s;
    auto add = [&s](bool on, const char* name) {
        if (!on) return;
        if (!s.empty()) s += ' ';
        s += name;
    };
    add(f.sse2, "sse2");
    add(f.ssse3, "ssse3");
    add(f.sse41, "sse4.1");
    add(f.avx, "avx");
    add(f.avx2, "avx2");
    add(f.bmi1, "bmi1");
    add(f.bmi2, "bmi2");
    add(f.sha_ni, "sha-ni");
    add(f.avx512f, "avx512f");
    add(f.avx512dq, "avx512dq");
    add(f.avx512bw, "avx512bw");
    add(f.avx512vl, "avx512vl");
    add(f.rdrand, "rdrand");
    add(f.rdseed, "rdseed");
    return s.empty() ? std::string{"none"} : s;
}

} // namespace flow::crypto
