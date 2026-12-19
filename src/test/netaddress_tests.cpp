// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of the address types (netaddress.h): building addresses from their
// bytes, onion and i2p parsing, the BIP155 serialisation round trip, the
// validity and routability rules, subnets, services and their ordering.

#include <test/util/framework.h>

#include <netaddress.h>
#include <streams.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::net;

namespace {

// A torv3 onion and an I2P address, both from Bitcoin Core's test data.
constexpr std::string_view ONION{"pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"};
constexpr std::string_view I2P{"udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p"};

// Build an IPv4 address the way the legacy encoding wraps it: the IPv4-in-IPv6
// prefix followed by the four bytes.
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

CNetAddr IPv6Addr(std::span<const uint8_t, ADDR_IPV6_SIZE> bytes)
{
    CNetAddr net;
    net.SetLegacyIPv6(bytes);
    return net;
}

// Serialise an address, deserialise it, and report whether it came back equal.
bool RoundTrips(const CNetAddr& addr)
{
    std::vector<uint8_t> out;
    VectorWriter{out} << addr;
    SpanReader reader{out};
    CNetAddr decoded;
    reader >> decoded;
    if (!reader.empty()) throw DeserializeError{"bytes left over"};
    return decoded == addr;
}

FLOW_TEST(netaddress, ipv4_to_string)
{
    FLOW_CHECK_EQUAL(IPv4Addr(1, 2, 3, 4).ToStringAddr(), std::string("1.2.3.4"));
    FLOW_CHECK_EQUAL(IPv4Addr(0, 0, 0, 0).ToStringAddr(), std::string("0.0.0.0"));
    FLOW_CHECK_EQUAL(IPv4Addr(255, 255, 255, 255).ToStringAddr(), std::string("255.255.255.255"));
    FLOW_CHECK_EQUAL(IPv4Addr(192, 168, 1, 1).ToStringAddr(), std::string("192.168.1.1"));
}

FLOW_TEST(netaddress, ipv6_to_string)
{
    const std::array<uint8_t, ADDR_IPV6_SIZE> loopback{
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    FLOW_CHECK_EQUAL(IPv6Addr(loopback).ToStringAddr(), std::string("::1"));

    const std::array<uint8_t, ADDR_IPV6_SIZE> unspecified{};
    FLOW_CHECK_EQUAL(IPv6Addr(unspecified).ToStringAddr(), std::string("::"));

    const std::array<uint8_t, ADDR_IPV6_SIZE> full{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                                   0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    FLOW_CHECK_EQUAL(IPv6Addr(full).ToStringAddr(), std::string("1122:3344:5566:7788:9900:aabb:ccdd:eeff"));

    // The longest run of zero groups compresses to "::".
    const std::array<uint8_t, ADDR_IPV6_SIZE> compressed{0x20, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
    FLOW_CHECK_EQUAL(IPv6Addr(compressed).ToStringAddr(), std::string("2001::1"));
}

FLOW_TEST(netaddress, onion_and_i2p)
{
    CNetAddr onion;
    FLOW_CHECK(onion.SetSpecial(ONION));
    FLOW_CHECK(onion.IsTor());
    FLOW_CHECK_EQUAL(onion.ToStringAddr(), std::string(ONION));

    CNetAddr i2p;
    FLOW_CHECK(i2p.SetSpecial(I2P));
    FLOW_CHECK(i2p.IsI2P());
    FLOW_CHECK_EQUAL(i2p.ToStringAddr(), std::string(I2P));

    // A bad checksum, a too-short address and a foreign suffix are refused.
    FLOW_CHECK(!CNetAddr().SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.onion"));
    FLOW_CHECK(!CNetAddr().SetSpecial("mfrggzak.onion"));
    FLOW_CHECK(!CNetAddr().SetSpecial("not-an-address.example"));
}

FLOW_TEST(netaddress, internal_address)
{
    CNetAddr internal;
    FLOW_CHECK(internal.SetInternal("seed.flowprotocol.net"));
    FLOW_CHECK(internal.IsInternal());
    FLOW_CHECK(!internal.IsValid()); // an internal address is not gossiped
    FLOW_CHECK(internal.ToStringAddr().ends_with(".internal"));
    FLOW_CHECK(!internal.SetInternal(""));
}

FLOW_TEST(netaddress, valid_routable_local)
{
    FLOW_CHECK(IPv4Addr(1, 2, 3, 4).IsValid());
    FLOW_CHECK(IPv4Addr(1, 2, 3, 4).IsRoutable());
    FLOW_CHECK(IPv4Addr(8, 8, 8, 8).GetNetwork() == NET_IPV4);

    FLOW_CHECK(!IPv4Addr(0, 0, 0, 0).IsValid());        // INADDR_ANY
    FLOW_CHECK(!IPv4Addr(255, 255, 255, 255).IsValid()); // INADDR_NONE
    FLOW_CHECK(IPv4Addr(10, 0, 0, 0).IsValid());
    FLOW_CHECK(!IPv4Addr(10, 0, 0, 0).IsRoutable()); // RFC1918
    FLOW_CHECK(IPv4Addr(127, 0, 0, 1).IsLocal());
    FLOW_CHECK(!IPv4Addr(127, 0, 0, 1).IsRoutable());

    const std::array<uint8_t, ADDR_IPV6_SIZE> loopback{
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    FLOW_CHECK(IPv6Addr(loopback).IsLocal());
    FLOW_CHECK(!IPv6Addr(loopback).IsRoutable());

    // RFC 4862 is FE80::/64 only: FE80:1:: is not link-local.
    const std::array<uint8_t, ADDR_IPV6_SIZE> link_local{
        0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    FLOW_CHECK(IPv6Addr(link_local).IsRFC4862());
    FLOW_CHECK(!IPv6Addr(link_local).IsRoutable());
    const std::array<uint8_t, ADDR_IPV6_SIZE> fe80_1{
        0xFE, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    FLOW_CHECK(!IPv6Addr(fe80_1).IsRFC4862());
    FLOW_CHECK(IPv6Addr(fe80_1).IsRoutable());

    // RFC 6052 is the well-known prefix 64:ff:9b::/96, all twelve bytes:
    // a non-zero byte past the first four is not the well-known prefix.
    const std::array<uint8_t, ADDR_IPV6_SIZE> well_known{
        0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8};
    FLOW_CHECK(IPv6Addr(well_known).IsRFC6052());
    const std::array<uint8_t, ADDR_IPV6_SIZE> not_well_known{
        0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 1, 0, 0, 0, 0, 8, 8, 8, 8};
    FLOW_CHECK(!IPv6Addr(not_well_known).IsRFC6052());
}

FLOW_TEST(netaddress, bip155_round_trip)
{
    FLOW_CHECK(RoundTrips(IPv4Addr(1, 2, 3, 4)));
    FLOW_CHECK(RoundTrips(IPv4Addr(192, 168, 0, 1)));

    const std::array<uint8_t, ADDR_IPV6_SIZE> full{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                                   0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    FLOW_CHECK(RoundTrips(IPv6Addr(full)));

    CNetAddr onion;
    FLOW_CHECK(onion.SetSpecial(ONION));
    FLOW_CHECK(RoundTrips(onion));
    FLOW_CHECK(onion.IsTor());

    CNetAddr i2p;
    FLOW_CHECK(i2p.SetSpecial(I2P));
    FLOW_CHECK(RoundTrips(i2p));
    FLOW_CHECK(i2p.IsI2P());

    CNetAddr internal;
    FLOW_CHECK(internal.SetInternal("seed.flowprotocol.net"));
    FLOW_CHECK(RoundTrips(internal));
    FLOW_CHECK(internal.IsInternal()); // survives as internal, not as IPv6
}

FLOW_TEST(netaddress, ordering_and_equality)
{
    FLOW_CHECK(IPv4Addr(1, 2, 3, 4) == IPv4Addr(1, 2, 3, 4));
    FLOW_CHECK(IPv4Addr(1, 2, 3, 4) != IPv4Addr(1, 2, 3, 5));
    FLOW_CHECK(IPv4Addr(1, 2, 3, 4) < IPv4Addr(1, 2, 3, 5));
    FLOW_CHECK(!(IPv4Addr(1, 2, 3, 5) < IPv4Addr(1, 2, 3, 4)));
}

FLOW_TEST(netaddress, subnet)
{
    CSubNet subnet(IPv4Addr(10, 1, 2, 0), 24);
    FLOW_CHECK(subnet.IsValid());
    FLOW_CHECK(subnet.Match(IPv4Addr(10, 1, 2, 55)));
    FLOW_CHECK(!subnet.Match(IPv4Addr(10, 1, 3, 55)));
    FLOW_CHECK_EQUAL(subnet.ToString(), std::string("10.1.2.0/24"));

    // A single-host subnet matches only itself.
    CSubNet host(IPv4Addr(1, 2, 3, 4));
    FLOW_CHECK(host.Match(IPv4Addr(1, 2, 3, 4)));
    FLOW_CHECK(!host.Match(IPv4Addr(1, 2, 3, 5)));

    // An onion subnet matches only that onion.
    CNetAddr onion;
    FLOW_CHECK(onion.SetSpecial(ONION));
    CSubNet tor(onion);
    FLOW_CHECK(tor.IsValid());
    FLOW_CHECK(tor.Match(onion));
    FLOW_CHECK(!tor.Match(IPv4Addr(1, 2, 3, 4)));
}

FLOW_TEST(netaddress, service)
{
    CService svc(IPv4Addr(1, 2, 3, 4), 8333);
    FLOW_CHECK_EQUAL(svc.GetPort(), uint16_t(8333));
    FLOW_CHECK_EQUAL(svc.ToStringAddrPort(), std::string("1.2.3.4:8333"));

    FLOW_CHECK(svc == CService(IPv4Addr(1, 2, 3, 4), 8333));
    FLOW_CHECK(svc != CService(IPv4Addr(1, 2, 3, 4), 8332));
    FLOW_CHECK(svc < CService(IPv4Addr(1, 2, 3, 4), 8334));
    FLOW_CHECK(CService(IPv4Addr(1, 2, 3, 4), 8333) < CService(IPv4Addr(1, 2, 3, 5), 1));

    // A service serialises and deserialises back to itself.
    std::vector<uint8_t> out;
    VectorWriter{out} << svc;
    SpanReader reader{out};
    CService decoded;
    reader >> decoded;
    FLOW_CHECK(reader.empty());
    FLOW_CHECK(decoded == svc);
    FLOW_CHECK_EQUAL(decoded.GetPort(), uint16_t(8333));
}

} // namespace
