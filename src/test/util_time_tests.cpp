// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Clock tests (util/time.h): the node's clock reads the system clock until a
// test sets a time, gives exactly that time while it is set, and the system
// clock's again once it is cleared; and the tick helpers.

#include <test/util/framework.h>

#include <util/time.h>

#include <chrono>

using namespace flow;
using namespace std::chrono_literals;

namespace {

/** Clears the mock time as it goes, so that no other test sees it. */
class MockTimeReset
{
public:
    MockTimeReset() = default;
    ~MockTimeReset() { SetMockTime(0s); }
    MockTimeReset(const MockTimeReset&) = delete;
    MockTimeReset& operator=(const MockTimeReset&) = delete;
};

/** Whether the node's clock reads the system clock. */
bool FollowsSystemClock()
{
    const auto before = std::chrono::system_clock::now().time_since_epoch();
    const auto now = NodeClock::now().time_since_epoch();
    const auto after = std::chrono::system_clock::now().time_since_epoch();
    return before <= now && now <= after;
}

} // namespace

FLOW_TEST(util_time, mock_time)
{
    const MockTimeReset reset;
    FLOW_CHECK(GetMockTime() == 0s);
    FLOW_CHECK(FollowsSystemClock());

    SetMockTime(1'700'000'000s);
    FLOW_CHECK(GetMockTime() == 1'700'000'000s);
    FLOW_CHECK(NodeClock::now().time_since_epoch() == 1'700'000'000s);
    FLOW_CHECK_EQUAL(TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()), 1'700'000'000);
    // Set again, it moves back as well as forward.
    SetMockTime(1s);
    FLOW_CHECK(GetMockTime() == 1s && NodeClock::now().time_since_epoch() == 1s);

    SetMockTime(0s);
    FLOW_CHECK(GetMockTime() == 0s);
    FLOW_CHECK(FollowsSystemClock());
}

FLOW_TEST(util_time, ticks)
{
    FLOW_CHECK_EQUAL(Ticks<std::chrono::seconds>(90'500ms), 90);
    FLOW_CHECK_EQUAL(Ticks<std::chrono::milliseconds>(2min), 120'000);
    const NodeSeconds time{1'700'000'123s};
    FLOW_CHECK_EQUAL(TicksSinceEpoch<std::chrono::seconds>(time), 1'700'000'123);
    FLOW_CHECK_EQUAL(TicksSinceEpoch<std::chrono::minutes>(time), 28'333'335);
}
