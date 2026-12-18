// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of protocol.h: the CAddress serialisation round trip, the default and
// clamped times, the service flags, and the message framing — the header round
// trip, the type validity, and frame/parse with its checksum.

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

} // namespace
