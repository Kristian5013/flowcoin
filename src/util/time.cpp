// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <util/time.h>

#include <atomic>
#include <cassert>

namespace flow {
namespace {

/** The time SetMockTime set, zero for none. */
std::atomic<std::chrono::seconds> g_mock_time{};

} // namespace

NodeClock::time_point NodeClock::now() noexcept
{
    const std::chrono::seconds mock_time{g_mock_time.load(std::memory_order_relaxed)};
    if (mock_time.count() != 0) return time_point{mock_time};
    return time_point{std::chrono::system_clock::now().time_since_epoch()};
}

void SetMockTime(std::chrono::seconds mock_time)
{
    assert(mock_time.count() >= 0);
    g_mock_time.store(mock_time, std::memory_order_relaxed);
}

std::chrono::seconds GetMockTime()
{
    return g_mock_time.load(std::memory_order_relaxed);
}

} // namespace flow
