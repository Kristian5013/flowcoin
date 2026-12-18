// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Clocks, after Bitcoin Core's util/time.h: the node's clock, which a test
// can set to a time of its choosing, and helpers to count ticks.

#ifndef FLOWCOIN_UTIL_TIME_H
#define FLOWCOIN_UTIL_TIME_H

#include <chrono>
#include <ctime>

namespace flow {

/** A clock for measuring durations, which never goes back. */
using SteadyClock = std::chrono::steady_clock;

/**
 * The node's clock, after Bitcoin Core's NodeClock: the system clock, or,
 * while a test has set one with SetMockTime, the time it set. Whatever
 * judges time, such as whether a block's time is too far ahead, reads it.
 */
struct NodeClock : public std::chrono::system_clock {
    using time_point = std::chrono::time_point<NodeClock>;
    /** The time SetMockTime set, or the system clock's. */
    static time_point now() noexcept;
    // Unused, and system_clock's would mix the two clocks' time points.
    static std::time_t to_time_t(const time_point&) = delete;
    static time_point from_time_t(std::time_t) = delete;
};

/** A time of the node's clock, in whole seconds. */
using NodeSeconds = std::chrono::time_point<NodeClock, std::chrono::seconds>;

/** The current time on the node's clock as a time_point of type T, honouring
 *  the time SetMockTime set, as Bitcoin Core's Now<>() does. */
template <typename T>
T Now()
{
    return T{std::chrono::duration_cast<typename T::duration>(NodeClock::now().time_since_epoch())};
}

/** The ticks of duration d, in Duration's unit. */
template <typename Duration, typename Source>
constexpr auto Ticks(Source d)
{
    return std::chrono::duration_cast<Duration>(d).count();
}

/** The ticks of time t since the epoch, in Duration's unit. */
template <typename Duration, typename TimePoint>
constexpr auto TicksSinceEpoch(TimePoint t)
{
    return std::chrono::time_point_cast<Duration>(t).time_since_epoch().count();
}

/**
 * Set the time NodeClock gives, for tests, as Bitcoin Core's SetMockTime
 * does; zero gives the system clock back. It must not be negative.
 */
void SetMockTime(std::chrono::seconds mock_time);

/** The time SetMockTime set, or zero for none. */
std::chrono::seconds GetMockTime();

} // namespace flow

#endif // FLOWCOIN_UTIL_TIME_H
