// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <bench/bench.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <vector>

#ifdef __linux__
#include <linux/perf_event.h>
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace flow::bench {

int DefaultBenchmarkCpu()
{
    // On hybrid Intel CPUs sysfs lists the performance cores, e.g. "0-7".
    std::ifstream file{"/sys/devices/cpu_core/cpus"};
    int first = 0;
    if (file >> first) return first;
    return 0;
}

bool PinThreadToCpu(int cpu)
{
#ifdef __linux__
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0;
#else
    (void)cpu;
    return false;
#endif
}

CycleCounter::CycleCounter()
{
#ifdef __linux__
    perf_event_attr attr{};
    attr.type = PERF_TYPE_HARDWARE;
    attr.size = sizeof(attr);
    attr.config = PERF_COUNT_HW_CPU_CYCLES;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    m_fd = static_cast<int>(syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0));
    if (m_fd >= 0 && Read() == 0) {
        // Opened but not counting (for example pinned to a core of another PMU type).
        volatile uint64_t spin = 0;
        for (int i = 0; i < 100000; ++i) spin = spin + 1;
        if (Read() == 0) {
            close(m_fd);
            m_fd = -1;
        }
    }
#endif
}

CycleCounter::~CycleCounter()
{
#ifdef __linux__
    if (m_fd >= 0) close(m_fd);
#endif
}

uint64_t CycleCounter::Read() const
{
    uint64_t value = 0;
#ifdef __linux__
    if (m_fd >= 0 && read(m_fd, &value, sizeof(value)) != static_cast<ssize_t>(sizeof(value))) value = 0;
#endif
    return value;
}

Result Measure(const CycleCounter& counter, const std::function<void(uint64_t)>& body,
               double ops_per_iteration, int samples, double sample_ms)
{
    using clock = std::chrono::steady_clock;
    auto elapsed_ns = [](clock::time_point a, clock::time_point b) {
        return static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count());
    };

    // Calibrate: grow the iteration count until one run takes ~sample_ms.
    uint64_t iterations = 1;
    for (;;) {
        const auto start = clock::now();
        body(iterations);
        const double ns = elapsed_ns(start, clock::now());
        if (ns >= sample_ms * 1e6 / 4 || iterations >= (uint64_t{1} << 40)) {
            const double scale = sample_ms * 1e6 / std::max(ns, 1.0);
            iterations = std::max<uint64_t>(1, static_cast<uint64_t>(iterations * scale));
            break;
        }
        iterations *= 4;
    }

    std::vector<double> ns_per_op, cycles_per_op;
    for (int s = 0; s < samples; ++s) {
        const uint64_t c0 = counter.Read();
        const auto start = clock::now();
        body(iterations);
        const auto stop = clock::now();
        const uint64_t c1 = counter.Read();
        const double ops = static_cast<double>(iterations) * ops_per_iteration;
        ns_per_op.push_back(elapsed_ns(start, stop) / ops);
        if (counter.Available()) cycles_per_op.push_back(static_cast<double>(c1 - c0) / ops);
    }
    auto median = [](std::vector<double>& v) {
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    };
    Result result;
    result.ns_per_op = median(ns_per_op);
    if (!cycles_per_op.empty()) result.cycles_per_op = median(cycles_per_op);
    return result;
}

namespace {
/** Width of the benchmark name column; longer names push the row right. */
constexpr int NAME_WIDTH{56};
} // namespace

void PrintTableHeader()
{
    std::printf("%-*s %12s %12s %10s %10s\n", NAME_WIDTH, "benchmark", "ns/op", "cycles/op", "cyc/byte", "MiB/s");
    std::printf("%s\n", std::string(NAME_WIDTH + 48, '-').c_str());
}

void PrintRow(std::string_view name, const Result& r, double bytes_per_op)
{
    char cycles[32] = "n/a", cpb[32] = "", mibs[32] = "";
    if (r.cycles_per_op >= 0) std::snprintf(cycles, sizeof(cycles), "%.1f", r.cycles_per_op);
    if (bytes_per_op > 0) {
        if (r.cycles_per_op >= 0) std::snprintf(cpb, sizeof(cpb), "%.2f", r.cycles_per_op / bytes_per_op);
        std::snprintf(mibs, sizeof(mibs), "%.1f", bytes_per_op / r.ns_per_op * 1e9 / (1024.0 * 1024.0));
    }
    std::printf("%-*.*s %12.2f %12s %10s %10s\n", NAME_WIDTH, static_cast<int>(name.size()), name.data(),
                r.ns_per_op, cycles, cpb, mibs);
}

} // namespace flow::bench
