// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of protocol.h: the CAddress serialisation round trip, the default and
// clamped times, the service flags, the message framing — the header round
// trip, the type validity, and frame/parse with its checksum — the version
// message: its round trip, its exact wire bytes, the clamping of a negative
// time and the user agent's length limit — and the version/verack handshake:
// the exchange, the protocol version boundary, and what it rejects.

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

/** A version message with the fields the handshake judges set. */
CVersion MakeVersion(int32_t protover, uint64_t nonce)
{
    CVersion version;
    version.protover = protover;
    version.services = static_cast<uint64_t>(NODE_NETWORK);
    version.nonce = nonce;
    version.user_agent = "/FlowCoin:0.1/";
    return version;
}

/** One end of an in-memory message channel: a queue that Send fills and
 *  Receive empties. A pair of them stands in for the socket layer. */
struct QueueChannel
{
    std::vector<ParsedMessage> queue;

    void Send(const ParsedMessage& message) { queue.push_back(message); }

    std::optional<ParsedMessage> Receive()
    {
        if (queue.empty()) return std::nullopt;
        ParsedMessage message = std::move(queue.front());
        queue.erase(queue.begin());
        return message;
    }
};

FLOW_TEST(protocol, version_handshake_exchange)
{
    CVersion answerer_version = MakeVersion(PROTOCOL_VERSION, 2);
    answerer_version.services = static_cast<uint64_t>(NODE_NETWORK | NODE_WITNESS);
    Handshake dialer{MakeVersion(PROTOCOL_VERSION, 1)};
    Handshake answerer{answerer_version};
    QueueChannel to_answerer; // the dialer sends, the answerer receives
    QueueChannel to_dialer;   // the answerer sends, the dialer receives

    // The dialer speaks first, as Core's connman does; the answerer answers
    // with its own version and a verack; the dialer answers with a verack.
    dialer.SendVersion(to_answerer);
    answerer.ReceiveVersion(to_answerer);
    answerer.SendVersion(to_dialer);
    answerer.SendVerack(to_dialer);
    dialer.ReceiveVersion(to_dialer);
    dialer.SendVerack(to_answerer);
    answerer.ReceiveVerack(to_answerer);
    dialer.ReceiveVerack(to_dialer);

    FLOW_CHECK(dialer.Connected());
    FLOW_CHECK(answerer.Connected());
    FLOW_CHECK_EQUAL(dialer.TheirVersion().nonce, uint64_t{2});
    FLOW_CHECK_EQUAL(answerer.TheirVersion().nonce, uint64_t{1});
    FLOW_CHECK_EQUAL(dialer.TheirVersion().services,
                     static_cast<uint64_t>(NODE_NETWORK | NODE_WITNESS));
    FLOW_CHECK(dialer.TheirVersion().user_agent == answerer_version.user_agent);
    // The channels ran dry: every message found its reader.
    FLOW_CHECK(to_answerer.queue.empty());
    FLOW_CHECK(to_dialer.queue.empty());
}

FLOW_TEST(protocol, version_handshake_protocol_version_boundary)
{
    // A peer at exactly MIN_PEER_PROTO_VERSION is accepted; one below is not.
    Handshake node{MakeVersion(PROTOCOL_VERSION, 1)};
    Handshake peer{MakeVersion(MIN_PEER_PROTO_VERSION, 2)};
    QueueChannel channel;
    peer.SendVersion(channel);
    FLOW_CHECK_EQUAL(node.ReceiveVersion(channel).protover, MIN_PEER_PROTO_VERSION);

    Handshake other{MakeVersion(PROTOCOL_VERSION, 3)};
    Handshake old_peer{MakeVersion(MIN_PEER_PROTO_VERSION - 1, 4)};
    QueueChannel old_channel;
    old_peer.SendVersion(old_channel);
    FLOW_CHECK_THROWS(other.ReceiveVersion(old_channel), HandshakeError);
}

FLOW_TEST(protocol, version_handshake_rejects_self_connection)
{
    // A nonce that is ours means a connection back to ourselves, as
    // Core's CheckIncomingNonce detects.
    Handshake node{MakeVersion(PROTOCOL_VERSION, 7)};
    Handshake twin{MakeVersion(PROTOCOL_VERSION, 7)};
    QueueChannel channel;
    twin.SendVersion(channel);
    FLOW_CHECK_THROWS(node.ReceiveVersion(channel), HandshakeError);
}

FLOW_TEST(protocol, version_handshake_rejects_out_of_order)
{
    Handshake node{MakeVersion(PROTOCOL_VERSION, 1)};
    QueueChannel channel;

    // A verack before any version, on either side of the exchange.
    FLOW_CHECK_THROWS(node.ReceiveVerack(channel), HandshakeError);
    FLOW_CHECK_THROWS(node.SendVerack(channel), HandshakeError);

    // A verack that arrives before any version is rejected, not taken: the
    // message stays unread for the version that must come first.
    channel.Send(ParsedMessage{NetMsgType::VERACK, {}});
    FLOW_CHECK_THROWS(node.ReceiveVerack(channel), HandshakeError);
    FLOW_CHECK(!node.Connected());

    // A message that is not a version during the exchange — the stranded
    // verack is one — and an empty channel.
    FLOW_CHECK_THROWS(node.ReceiveVersion(channel), HandshakeError);
    FLOW_CHECK_THROWS(node.ReceiveVersion(channel), HandshakeError);
}

FLOW_TEST(protocol, version_handshake_rejects_redundant)
{
    Handshake node{MakeVersion(PROTOCOL_VERSION, 1)};
    Handshake peer{MakeVersion(PROTOCOL_VERSION, 2)};
    QueueChannel channel;

    // The connection is up once: a second verack is rejected. Get the
    // exchange that far first.
    peer.SendVersion(channel);
    node.ReceiveVersion(channel);
    node.SendVerack(channel);
    node.ReceiveVerack(channel);
    FLOW_CHECK(node.Connected());
    node.SendVerack(channel);
    FLOW_CHECK_THROWS(node.ReceiveVerack(channel), HandshakeError);

    // And the exchange takes one version: a second is rejected. A fresh
    // channel, so the stranded verack above does not answer for it.
    QueueChannel fresh;
    peer.SendVersion(fresh);
    FLOW_CHECK_THROWS(node.ReceiveVersion(fresh), HandshakeError);
}

FLOW_TEST(protocol, version_handshake_rejects_malformed)
{
    Handshake node{MakeVersion(PROTOCOL_VERSION, 1)};
    QueueChannel channel;

    // A version payload with a trailing byte does not fit the fields.
    std::vector<uint8_t> payload;
    VectorWriter{payload} << MakeVersion(PROTOCOL_VERSION, 2);
    payload.push_back(uint8_t{0});
    channel.Send(ParsedMessage{NetMsgType::VERSION, std::move(payload)});
    FLOW_CHECK_THROWS(node.ReceiveVersion(channel), HandshakeError);

    // A payload too short for the fields throws DeserializeError.
    channel.Send(ParsedMessage{NetMsgType::VERSION, std::vector<uint8_t>{1, 2, 3}});
    FLOW_CHECK_THROWS(node.ReceiveVersion(channel), DeserializeError);

    // A verack with a payload is not Core's empty verack.
    Handshake peer{MakeVersion(PROTOCOL_VERSION, 2)};
    peer.SendVersion(channel);
    node.ReceiveVersion(channel);
    channel.Send(ParsedMessage{NetMsgType::VERACK, std::vector<uint8_t>{1}});
    FLOW_CHECK_THROWS(node.ReceiveVerack(channel), HandshakeError);

    // A message that is not a verack during the answer is rejected.
    channel.Send(ParsedMessage{NetMsgType::INV, {}});
    FLOW_CHECK_THROWS(node.ReceiveVerack(channel), HandshakeError);
}

} // namespace
