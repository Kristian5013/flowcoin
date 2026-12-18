// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of the address manager (addrman.h): adding addresses, promoting them
// to the tried table, selection, GetAddr, the /16 grouping, and where an
// address lands in the buckets. After Bitcoin Core's addrman_tests.

#include <test/util/framework.h>

#include <addrman.h>
#include <netaddress.h>
#include <protocol.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <vector>

using namespace flow;
using namespace flow::net;

namespace {

// An IPv4 address from its bytes, wrapped the way the legacy encoding does.
CNetAddr IPv4Addr(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    std::array<uint8_t, ADDR_IPV6_SIZE> wrapped{};
    std::copy(IPV4_IN_IPV6_PREFIX.begin(), IPV4_IN_IPV6_PREFIX.end(), wrapped.begin());
    wrapped[12] = a;
    wrapped[13] = b;
    wrapped[14] = c;
    wrapped[15] = d;
    CNetAddr net;
    net.SetLegacyIPv6(wrapped);
    return net;
}

CService Svc4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port = 8333)
{
    return CService(IPv4Addr(a, b, c, d), port);
}

CAddress Addr4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port = 8333)
{
    return CAddress(Svc4(a, b, c, d, port), static_cast<ServiceFlags>(NODE_NETWORK));
}

FLOW_TEST(addrman, add_and_size)
{
    AddrMan man{true};
    FLOW_CHECK_EQUAL(man.Size(), size_t{0});

    const std::vector<CAddress> addresses{Addr4(1, 1, 1, 1), Addr4(2, 2, 2, 2), Addr4(3, 3, 3, 3)};
    const CNetAddr source = IPv4Addr(9, 9, 9, 9);
    FLOW_CHECK(man.Add(addresses, source));
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, true), size_t{3});  // three in the new table
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, false), size_t{0}); // none tried yet
}

FLOW_TEST(addrman, select_returns_a_known_address)
{
    AddrMan man{true};
    const std::vector<CAddress> addresses{Addr4(1, 1, 1, 1), Addr4(2, 2, 2, 2), Addr4(3, 3, 3, 3)};
    man.Add(addresses, IPv4Addr(9, 9, 9, 9));

    const std::optional<CAddress> selected = man.Select();
    FLOW_CHECK(selected.has_value());
    FLOW_CHECK(std::ranges::any_of(addresses,
                                   [&](const CAddress& a) { return a == *selected; }));
}

FLOW_TEST(addrman, good_moves_to_tried)
{
    AddrMan man{true};
    const CAddress addr = Addr4(4, 4, 4, 4);
    man.Add({addr}, IPv4Addr(9, 9, 9, 9));

    const auto before = man.FindAddressEntry(addr);
    FLOW_CHECK(before.has_value());
    FLOW_CHECK(!before->tried);

    FLOW_CHECK(man.Good(Svc4(4, 4, 4, 4)));
    const auto after = man.FindAddressEntry(addr);
    FLOW_CHECK(after.has_value());
    FLOW_CHECK(after->tried);
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, false), size_t{1});
}

FLOW_TEST(addrman, get_addr_returns_addresses)
{
    AddrMan man{true};
    std::vector<CAddress> addresses;
    for (int i = 0; i < 10; ++i) addresses.push_back(Addr4(static_cast<uint8_t>(50 + i), 0, 0, 0));
    man.Add(addresses, IPv4Addr(9, 9, 9, 9));

    FLOW_CHECK_EQUAL(man.GetAddr(0, 0, std::nullopt, false).size(), size_t{10});
    FLOW_CHECK_EQUAL(man.GetAddr(5, 0, std::nullopt, false).size(), size_t{5});
}

FLOW_TEST(addrman, addr_group_is_the_slash_prefix)
{
    // IPv4 groups by /16: 1.2.3.4 and 1.2.9.9 share a group, 1.2.3.4 and
    // 1.3.4.4 do not.
    FLOW_CHECK(AddrGroup(IPv4Addr(1, 2, 3, 4)) == AddrGroup(IPv4Addr(1, 2, 9, 9)));
    FLOW_CHECK(AddrGroup(IPv4Addr(1, 2, 3, 4)) != AddrGroup(IPv4Addr(1, 3, 4, 4)));
    FLOW_CHECK_EQUAL(AddrGroup(IPv4Addr(1, 2, 3, 4)), (std::vector<uint8_t>{1, 2}));
}

FLOW_TEST(addrman, bucket_placement_is_deterministic)
{
    // Two deterministic addrman instances fed the same addresses place them in
    // the same buckets, so the secret key really is the only randomness.
    const std::vector<CAddress> addresses{Addr4(6, 6, 6, 6), Addr4(7, 7, 7, 7)};
    const CNetAddr source = IPv4Addr(9, 9, 9, 9);

    AddrMan first{true};
    first.Add(addresses, source);
    AddrMan second{true};
    second.Add(addresses, source);

    for (const CAddress& addr : addresses) {
        const auto p1 = first.FindAddressEntry(addr);
        const auto p2 = second.FindAddressEntry(addr);
        FLOW_CHECK(p1.has_value());
        FLOW_CHECK(p2.has_value());
        FLOW_CHECK_EQUAL(p1->bucket, p2->bucket);
        FLOW_CHECK_EQUAL(p1->position, p2->position);
    }
}

FLOW_TEST(addrman, attempt_connected_set_services)
{
    AddrMan man{true};
    const CAddress addr = Addr4(8, 8, 8, 8);
    man.Add({addr}, IPv4Addr(9, 9, 9, 9));

    man.Attempt(Svc4(8, 8, 8, 8), true);
    man.Connected(Svc4(8, 8, 8, 8));
    man.SetServices(Svc4(8, 8, 8, 8), static_cast<ServiceFlags>(NODE_NETWORK | NODE_WITNESS));

    const auto pos = man.FindAddressEntry(addr);
    FLOW_CHECK(pos.has_value());
}

} // namespace
