// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Small measurement toolkit shared by bench_flowcoin and the XKCP comparison.

#ifndef FLOWCOIN_BENCH_BENCH_H
#define FLOWCOIN_BENCH_BENCH_H

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace flow::bench {

/** Keep the compiler from optimizing away a computation whose result lives at ptr. */
inline void DoNotOptimize(const void* ptr)
{
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

/** First performance core on hybrid CPUs (sysfs cpu_core), otherwise 0. */
int DefaultBenchmarkCpu();

/** Pin the calling thread to one logical CPU. Returns false on failure. */
bool PinThreadToCpu(int cpu);

/** Core clock cycles of the calling thread, from perf_event_open (Linux). */
class CycleCounter
{
public:
    CycleCounter();
    ~CycleCounter();
    CycleCounter(const CycleCounter&) = delete;
    CycleCounter& operator=(const CycleCounter&) = delete;

    bool Available() const { return m_fd >= 0; }
    uint64_t Read() const;

private:
    int m_fd{-1};
};

struct Result {
    double ns_per_op{0};
    double cycles_per_op{-1}; // negative when no cycle counter is available
};

/**
 * Measure body(iterations), which must perform `iterations` repetitions of
 * the operation, each counting as ops_per_iteration operations. The
 * iteration count is calibrated so one sample takes about sample_ms; the
 * median of `samples` samples is reported.
 */
Result Measure(const CycleCounter& counter, const std::function<void(uint64_t)>& body,
               double ops_per_iteration = 1.0, int samples = 9, double sample_ms = 25.0);

/** Table output. bytes_per_op > 0 adds cycles/byte and MiB/s columns. */
void PrintTableHeader();
void PrintRow(std::string_view name, const Result& result, double bytes_per_op = 0.0);

} // namespace flow::bench

#endif // FLOWCOIN_BENCH_BENCH_H
