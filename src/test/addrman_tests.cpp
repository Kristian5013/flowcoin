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
#include <streams.h>
#include <uint256.h>
#include <util/time.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <utility>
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

CService SvcOf(const CAddress& addr)
{
    return static_cast<const CService&>(addr);
}

/** Clears the mock time as it goes, so that no other test sees it. */
class MockTimeReset
{
public:
    MockTimeReset() = default;
    ~MockTimeReset() { SetMockTime(std::chrono::seconds{0}); }
    MockTimeReset(const MockTimeReset&) = delete;
    MockTimeReset& operator=(const MockTimeReset&) = delete;
};

/** Two addresses the deterministic key places in the same tried slot, found
 *  by hashing candidates the way AddrMan does. */
std::pair<CAddress, CAddress> CollidingPair()
{
    uint256 key;
    key.data()[0] = 1; // the deterministic addrman's key
    const CNetAddr source = IPv4Addr(9, 9, 9, 9);
    std::unordered_map<int, CAddress> seen;
    for (int i = 1; i <= 8192; ++i) {
        const CAddress addr = Addr4(11, static_cast<uint8_t>(i / 256), static_cast<uint8_t>(i % 256), 1);
        const AddrInfo info{addr, source};
        const int bucket = info.GetTriedBucket(key);
        const int position = info.GetBucketPosition(key, false, bucket);
        const int slot = bucket * ADDRMAN_BUCKET_SIZE + position;
        const auto [it, inserted] = seen.emplace(slot, addr);
        if (!inserted) return {it->second, addr};
    }
    FLOW_CHECK(false); // 8192 candidates over 16384 slots must collide
    return {};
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

FLOW_TEST(addrman, good_collision_keeps_recently_successful_incumbent)
{
    using namespace std::chrono_literals;
    MockTimeReset reset;
    SetMockTime(1000000s);
    const NodeSeconds t0 = Now<NodeSeconds>();

    const auto [first, second] = CollidingPair();
    AddrMan man{true};
    FLOW_CHECK(man.Add({first, second}, IPv4Addr(9, 9, 9, 9)));

    FLOW_CHECK(man.Good(SvcOf(first), t0));
    // The same tried slot: queued, not evicted.
    FLOW_CHECK(!man.Good(SvcOf(second), t0));
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, false), size_t{1});
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, true), size_t{1});

    const auto collision = man.SelectTriedCollision();
    FLOW_CHECK(collision.has_value());
    FLOW_CHECK(collision->first == first);

    // The incumbent succeeded just now, so resolving drops the queue
    // and keeps it.
    man.ResolveCollisions();
    FLOW_CHECK(!man.SelectTriedCollision().has_value());
    const auto second_pos = man.FindAddressEntry(second);
    FLOW_CHECK(second_pos.has_value());
    FLOW_CHECK(!second_pos->tried);
}

FLOW_TEST(addrman, good_collision_evicts_after_failed_feeler)
{
    using namespace std::chrono_literals;
    MockTimeReset reset;
    SetMockTime(1000000s);
    const NodeSeconds t0 = Now<NodeSeconds>();

    const auto [first, second] = CollidingPair();
    AddrMan man{true};
    FLOW_CHECK(man.Add({first, second}, IPv4Addr(9, 9, 9, 9)));
    FLOW_CHECK(man.Good(SvcOf(first), t0));
    FLOW_CHECK(!man.Good(SvcOf(second), t0));

    // Age the success out, let the feeler attempt fail, and resolve: the
    // challenger takes the slot.
    SetMockTime(1000000s + 5h);
    man.Attempt(SvcOf(first), true);
    SetMockTime(1000000s + 5h + 61s);
    man.ResolveCollisions();
    const auto first_after = man.FindAddressEntry(first);
    const auto second_after = man.FindAddressEntry(second);
    FLOW_CHECK(first_after.has_value());
    FLOW_CHECK(second_after.has_value());
    FLOW_CHECK(!first_after->tried);
    FLOW_CHECK(second_after->tried);
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, false), size_t{1});
}

FLOW_TEST(addrman, serialize_round_trip)
{
    using namespace std::chrono_literals;
    MockTimeReset reset;
    SetMockTime(1000000s);
    const NodeSeconds t0 = Now<NodeSeconds>();

    AddrMan man{true};
    const std::vector<CAddress> addresses{Addr4(21, 0, 0, 1), Addr4(22, 0, 0, 2), Addr4(23, 0, 0, 3)};
    FLOW_CHECK(man.Add(addresses, IPv4Addr(9, 9, 9, 9)));
    FLOW_CHECK(man.Good(SvcOf(addresses[0]), t0));
    FLOW_CHECK_EQUAL(man.Size(), size_t{3});
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, true), size_t{2});
    FLOW_CHECK_EQUAL(man.Size(std::nullopt, false), size_t{1});

    std::vector<uint8_t> bytes;
    VectorWriter writer{bytes};
    man.Serialize(writer);

    AddrMan restored{true};
    DataStream stream{bytes};
    restored.Unserialize(stream);
    FLOW_CHECK_EQUAL(restored.Size(), size_t{3});
    FLOW_CHECK_EQUAL(restored.Size(std::nullopt, true), size_t{2});
    FLOW_CHECK_EQUAL(restored.Size(std::nullopt, false), size_t{1});
    // The tried entry comes back tried, the new ones come back new, in the
    // same buckets the deterministic key placed them in.
    for (const CAddress& addr : addresses) {
        const auto before = man.FindAddressEntry(addr);
        const auto after = restored.FindAddressEntry(addr);
        FLOW_CHECK(before.has_value());
        FLOW_CHECK(after.has_value());
        FLOW_CHECK_EQUAL(after->tried, before->tried);
        FLOW_CHECK_EQUAL(after->bucket, before->bucket);
        FLOW_CHECK_EQUAL(after->position, before->position);
    }
    FLOW_CHECK(restored.Good(SvcOf(addresses[1]), t0) || restored.FindAddressEntry(addresses[1])->tried);

    // A second Unserialize into a non-empty manager is refused.
    DataStream again{bytes};
    FLOW_CHECK_THROWS(restored.Unserialize(again), DeserializeError);
    // An unknown format byte is refused.
    std::vector<uint8_t> corrupt = bytes;
    corrupt[0] = 99;
    AddrMan fresh{true};
    DataStream corrupt_stream{corrupt};
    FLOW_CHECK_THROWS(fresh.Unserialize(corrupt_stream), DeserializeError);
}

FLOW_TEST(addrman, attempt_after_good_is_not_counted)
{
    using namespace std::chrono_literals;
    MockTimeReset reset;
    SetMockTime(1000000s);
    const NodeSeconds t0 = Now<NodeSeconds>();

    AddrMan man{true};
    const CAddress addr{Svc4(31, 0, 0, 1), static_cast<ServiceFlags>(NODE_NETWORK), t0};
    FLOW_CHECK(man.Add({addr}, IPv4Addr(9, 9, 9, 9)));
    FLOW_CHECK(man.Good(SvcOf(addr), t0));
    // Ten failures recorded after the success must not count: with the
    // m_last_good gate, nAttempts stays 0 and the entry is not terrible
    // even a week later; without it, ten failures would drop it.
    for (int i = 1; i <= 10; ++i) {
        SetMockTime(1000000s + std::chrono::hours{i});
        man.Attempt(SvcOf(addr), true);
    }
    SetMockTime(1000000s + 8 * 24h);
    FLOW_CHECK_EQUAL(man.GetAddr(0, 0, std::nullopt, true).size(), size_t{1});
}

FLOW_TEST(addrman, collision_evicts_after_test_window)
{
    using namespace std::chrono_literals;
    MockTimeReset reset;
    SetMockTime(1000000s);
    const NodeSeconds t0 = Now<NodeSeconds>();

    const auto [first, second] = CollidingPair();
    AddrMan man{true};
    FLOW_CHECK(man.Add({first, second}, IPv4Addr(9, 9, 9, 9)));
    FLOW_CHECK(man.Good(SvcOf(first), t0));
    FLOW_CHECK(!man.Good(SvcOf(second), t0));

    // The incumbent is stale and never tested, and the challenger has
    // waited out the test window: evict rather than stall the slot.
    SetMockTime(1000000s + 5h);
    man.ResolveCollisions();
    const auto first_after = man.FindAddressEntry(first);
    const auto second_after = man.FindAddressEntry(second);
    FLOW_CHECK(first_after.has_value());
    FLOW_CHECK(second_after.has_value());
    FLOW_CHECK(!first_after->tried);
    FLOW_CHECK(second_after->tried);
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
