// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of protocol.h: the CAddress serialisation round trip, the default and
// clamped times, the service flags, the message framing — the header round
// trip, the type validity, and frame/parse with its checksum — and the version
// message: its round trip, its exact wire bytes, the clamping of a negative
// time and the user agent's length limit.

#include <test/util/framework.h>

#include <protocol.h>
#include <streams.h>
#include <util/strencodings.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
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

/** A fixed message-start for the framing tests; the value is arbitrary. */
MessageStartChars TestMagic()
{
    return MessageStartChars{uint8_t{0xaa}, uint8_t{0xbb}, uint8_t{0xcc}, uint8_t{0xdd}};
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

FLOW_TEST(protocol, message_header_round_trip)
{
    const MessageStartChars magic{TestMagic()};
    const CMessageHeader header{magic, "version", 42};
    FLOW_CHECK(header.GetMessageType() == std::string{"version"});
    FLOW_CHECK_EQUAL(header.nMessageSize, uint32_t{42});
    FLOW_CHECK(header.IsMessageTypeValid());

    const CMessageHeader decoded = RoundTrip(header);
    FLOW_CHECK(decoded.pchMessageStart == magic);
    FLOW_CHECK(decoded.GetMessageType() == std::string{"version"});
    FLOW_CHECK_EQUAL(decoded.nMessageSize, uint32_t{42});
}

FLOW_TEST(protocol, message_type_validity)
{
    const MessageStartChars magic{TestMagic()};
    const CMessageHeader version{magic, "version", 0};
    const CMessageHeader getheaders{magic, "getheaders", 0};
    const CMessageHeader filterclear{magic, "filterclear", 0};
    const CMessageHeader bogus{magic, "bogus", 0};
    const CMessageHeader empty{magic, "", 0};
    FLOW_CHECK(version.IsMessageTypeValid());
    FLOW_CHECK(getheaders.IsMessageTypeValid());
    FLOW_CHECK(filterclear.IsMessageTypeValid());
    FLOW_CHECK(!bogus.IsMessageTypeValid());
    FLOW_CHECK(!empty.IsMessageTypeValid());
}

FLOW_TEST(protocol, frame_parse_round_trip)
{
    const MessageStartChars magic{TestMagic()};
    const std::vector<uint8_t> payload{uint8_t{1}, uint8_t{2}, uint8_t{3}, uint8_t{4}, uint8_t{5}};
    const std::vector<uint8_t> framed = FrameMessage(magic, "inv", payload);
    FLOW_CHECK_EQUAL(framed.size(), CMessageHeader::HEADER_SIZE + payload.size());

    const std::optional<ParsedMessage> parsed = ParseMessage(magic, framed);
    FLOW_CHECK(parsed.has_value());
    FLOW_CHECK(parsed->type == std::string{"inv"});
    FLOW_CHECK(parsed->payload == payload);
}

FLOW_TEST(protocol, parse_rejects_corruption)
{
    const MessageStartChars magic{TestMagic()};
    const std::vector<uint8_t> payload{uint8_t{9}, uint8_t{8}, uint8_t{7}};
    const std::vector<uint8_t> framed = FrameMessage(magic, "tx", payload);

    // A corrupted payload byte fails the checksum.
    std::vector<uint8_t> corrupted{framed};
    corrupted.back() ^= uint8_t{0xff};
    FLOW_CHECK(!ParseMessage(magic, corrupted).has_value());

    // The wrong magic fails.
    const MessageStartChars other{uint8_t{1}, uint8_t{2}, uint8_t{3}, uint8_t{4}};
    FLOW_CHECK(!ParseMessage(other, framed).has_value());

    // A buffer too short for a header fails.
    FLOW_CHECK(!ParseMessage(magic, std::span<const uint8_t>{}).has_value());
}

FLOW_TEST(protocol, checksum_known_answer)
{
    const std::vector<uint8_t> payload{uint8_t{1}, uint8_t{2}, uint8_t{3}, uint8_t{4}, uint8_t{5}};
    const std::array<uint8_t, CMessageHeader::CHECKSUM_SIZE> checksum{MessageChecksum(payload)};
    FLOW_CHECK_EQUAL(HexStr(checksum), std::string{"e204a58f"});

    // The same payload hashes the same; a different payload does not.
    FLOW_CHECK(MessageChecksum(payload) == checksum);
    const std::vector<uint8_t> other{uint8_t{1}, uint8_t{2}, uint8_t{3}, uint8_t{4}, uint8_t{6}};
    FLOW_CHECK(MessageChecksum(other) != checksum);
}

FLOW_TEST(protocol, version_message_round_trip)
{
    CNetAddr onion;
    FLOW_CHECK(onion.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    CVersion version;
    version.protover = 1;
    version.services = static_cast<uint64_t>(NODE_NETWORK);
    version.time = NodeSeconds{std::chrono::seconds{1700000000}};
    version.addr_recv = CAddress{CService(onion, 8333), NODE_NETWORK};
    version.addr_from = CAddress{CService{}, NODE_NONE};
    version.nonce = 0xdeadbeefcafebabeULL;
    version.user_agent = "/FlowCoin:0.1/";
    version.start_height = 1000;
    version.relay = true;

    const CVersion decoded = RoundTrip(version);
    FLOW_CHECK_EQUAL(decoded.protover, int32_t{1});
    FLOW_CHECK_EQUAL(decoded.services, static_cast<uint64_t>(NODE_NETWORK));
    FLOW_CHECK(decoded.time == version.time);
    FLOW_CHECK(decoded.addr_recv == version.addr_recv);
    FLOW_CHECK(decoded.addr_from == version.addr_from);
    FLOW_CHECK_EQUAL(decoded.nonce, 0xdeadbeefcafebabeULL);
    FLOW_CHECK(decoded.user_agent == version.user_agent);
    FLOW_CHECK_EQUAL(decoded.start_height, int32_t{1000});
    FLOW_CHECK(decoded.relay == version.relay);

    // The relay flag survives in both directions, not just when it is true.
    version.relay = false;
    FLOW_CHECK(!RoundTrip(version).relay);
}

FLOW_TEST(protocol, version_message_known_bytes)
{
    // Pins the field order and widths against the wire: the protocol version,
    // the services, the time, the two addresses, the nonce, the user agent,
    // the start height and the relay flag — the order Core's version message
    // uses — each integer fixed-width little-endian, the user agent a
    // CompactSize length and its bytes, as section 3.4 describes. A round
    // trip alone cannot tell the two addresses apart when they are swapped on
    // both sides; these bytes can.
    CNetAddr onion;
    FLOW_CHECK(onion.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    CVersion version;
    version.protover = 1;
    version.services = static_cast<uint64_t>(NODE_NETWORK);
    version.time = NodeSeconds{std::chrono::seconds{1700000000}};
    version.addr_recv = CAddress{CService(onion, 8333), NODE_NETWORK};
    version.addr_from = CAddress{CService{}, NODE_NONE};
    version.nonce = 0xdeadbeefcafebabeULL;
    version.user_agent = "/FlowCoin:0.1/";
    version.start_height = 1000;
    version.relay = true;

    std::vector<uint8_t> bytes;
    VectorWriter{bytes} << version;
    FLOW_CHECK_EQUAL(bytes.size(), size_t{128});
    const std::string expected =
        "01000000"           // protover 1
        "0100000000000000"   // services NODE_NETWORK
        "00f1536500000000"   // time 1700000000
        "00e1f5050100000000000000042079bcc625184b05194975c28b66b66b0469f7f655"
        "6fb1ac3189a79b40dda32f1f8d20"  // addr_recv: the init time, the services, the torv3 address and port
        "00e1f505"                      // addr_from: the init time
        "0000000000000000"              // no services
        "0210"                          // the unspecified address: its network and its 16 bytes
        "000000000000000000000000000000000000"  // those 16 bytes and port 0
        "bebafecaefbeadde"   // nonce
        "0e2f466c6f77436f696e3a302e312f"  // the user agent, 14 bytes
        "e8030000"           // start height 1000
        "01";                // relay
    FLOW_CHECK_EQUAL(HexStr(bytes), expected);

    // A negative start height serialises as its two's-complement bytes, which
    // pins the field's signedness: uint32_t would write the same bytes, but
    // only an int32_t can hold the negative the round trip below reads back.
    version.start_height = -1;
    std::vector<uint8_t> negative;
    VectorWriter{negative} << version;
    FLOW_CHECK_EQUAL(HexStr(std::span<const uint8_t>{negative}.subspan(negative.size() - 5)),
                     std::string{"ffffffff01"});
    FLOW_CHECK_EQUAL(RoundTrip(version).start_height, int32_t{-1});
}

FLOW_TEST(protocol, version_message_negative_time_clamps_to_epoch)
{
    CVersion version;
    version.time = NodeSeconds{std::chrono::seconds{-5}};
    // A negative time clamps to the epoch on the reading side, as Core's
    // version handler clamps it; the bytes themselves keep the negative.
    std::vector<uint8_t> bytes;
    VectorWriter{bytes} << version;
    FLOW_CHECK_EQUAL(HexStr(std::span<const uint8_t>{bytes}.subspan(12, 8)),
                     std::string{"fbffffffffffffff"});
    FLOW_CHECK_EQUAL(TicksSinceEpoch<std::chrono::seconds>(RoundTrip(version).time), int64_t{0});
}

FLOW_TEST(protocol, version_message_user_agent_length_limited)
{
    CVersion version;
    // A user agent at the limit round-trips; one above it throws, as Core's
    // LIMITED_STRING does.
    version.user_agent = std::string(MAX_SUBVERSION_LENGTH, '/');
    FLOW_CHECK_EQUAL(RoundTrip(version).user_agent.size(), MAX_SUBVERSION_LENGTH);
    version.user_agent = std::string(MAX_SUBVERSION_LENGTH + 1, '/');
    FLOW_CHECK_THROWS(RoundTrip(version), DeserializeError);
}

} // namespace
