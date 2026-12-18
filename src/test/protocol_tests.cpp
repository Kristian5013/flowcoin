// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of the peer-address type (protocol.h): the CAddress serialisation
// round trip, the default and clamped times, and the service flags.

#include <test/util/framework.h>

#include <protocol.h>
#include <streams.h>

#include <chrono>
#include <cstdint>
#include <vector>

using namespace flow;
using namespace flow::net;

namespace {

template <typename T>
T RoundTrip(const T& value)
{
    std::vector<uint8_t> out;
    VectorWriter{out} << value;
    SpanReader reader{out};
    T decoded;
    reader >> decoded;
    FLOW_CHECK(reader.empty());
    return decoded;
}

FLOW_TEST(protocol, caddress_round_trip)
{
    CNetAddr onion;
    FLOW_CHECK(onion.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    const CAddress addr(CService(onion, 8333),
                        static_cast<ServiceFlags>(NODE_NETWORK | NODE_WITNESS));

    const CAddress decoded = RoundTrip(addr);
    FLOW_CHECK(decoded == addr);
    FLOW_CHECK(decoded.IsTor());
    FLOW_CHECK_EQUAL(decoded.GetPort(), uint16_t(8333));
    FLOW_CHECK_EQUAL(static_cast<uint64_t>(decoded.nServices),
                     static_cast<uint64_t>(NODE_NETWORK | NODE_WITNESS));

    // Two addresses differing only in their services are not equal.
    const CAddress no_services{CService(onion, 8333), static_cast<ServiceFlags>(NODE_NONE)};
    const CAddress with_services{CService(onion, 8333), static_cast<ServiceFlags>(NODE_NETWORK)};
    FLOW_CHECK(no_services != with_services);
}

FLOW_TEST(protocol, caddress_defaults)
{
    // A fresh address carries the init time, not the epoch, and no services.
    FLOW_CHECK(TicksSinceEpoch<std::chrono::seconds>(CAddress().nTime) > 0);
    FLOW_CHECK_EQUAL(static_cast<uint64_t>(CAddress().nServices), static_cast<uint64_t>(NODE_NONE));
}

FLOW_TEST(protocol, caddress_time_round_trips_and_clamps)
{
    // The time survives the round trip.
    const CAddress timed{CService{}, NODE_NETWORK, NodeSeconds{std::chrono::seconds{1700000000}}};
    FLOW_CHECK(RoundTrip(timed) == timed);

    // A time beyond 32 bits clamps to the maximum rather than wrapping.
    const CAddress huge{CService{}, NODE_NONE,
                        NodeSeconds{std::chrono::seconds{0x100000000}}};
    const CAddress clamped = RoundTrip(huge);
    FLOW_CHECK_EQUAL(static_cast<uint64_t>(TicksSinceEpoch<std::chrono::seconds>(clamped.nTime)),
                     uint64_t{0xFFFFFFFF});
}

} // namespace
