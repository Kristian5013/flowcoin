// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of the BIP 324 transport (src/net.{h,cpp}): the key exchange, the
// garbage and its terminator, the version packet, the application messages
// both ways, and what the transport rejects — after Bitcoin Core's net_tests
// V2Transport cases, over byte queues instead of sockets.

#include <test/util/framework.h>

#include <crypto/mlkem/mlkem.h>
#include <net.h>

#include <sys/socket.h>

#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::net;

namespace {

namespace mlkem = crypto::mlkem;

/** A fixed message-start for the tests; the value is arbitrary. */
MessageStartChars TestMagic()
{
    return MessageStartChars{uint8_t{0xaa}, uint8_t{0xbb}, uint8_t{0xcc}, uint8_t{0xdd}};
}

template <size_t N>
std::span<const uint8_t, N> Fixed(const std::array<uint8_t, N>& a)
{
    return std::span<const uint8_t, N>{a.data(), N};
}

/** One side's ML-KEM-768 key pair and encapsulation randomness, drawn
 *  deterministically so that a failure reproduces. */
struct TestKeys
{
    std::array<uint8_t, mlkem::SEED_SIZE> seed{};
    std::array<uint8_t, mlkem::ENCAPSULATION_KEY_SIZE> ek{};
    std::array<uint8_t, mlkem::DECAPSULATION_KEY_SIZE> dk{};
    std::array<uint8_t, mlkem::ENCAPSULATION_SEED_SIZE> m{};
};

TestKeys MakeKeys(uint8_t fill)
{
    TestKeys keys;
    keys.seed.fill(fill);
    keys.m.fill(static_cast<uint8_t>(fill ^ 0x5a));
    mlkem::KeyGenFromSeed(keys.seed, keys.ek, keys.dk);
    return keys;
}

/** The garbage both test transports send. */
std::vector<uint8_t> TestGarbage()
{
    return std::vector<uint8_t>{uint8_t{0xde}, uint8_t{0xad}, uint8_t{0xbe}, uint8_t{0xef},
                                uint8_t{0x12}, uint8_t{0x34}, uint8_t{0x56}};
}

/** A message to send. The commas of its fields live inside these parens, so
 *  a macro taking the call as one argument is not split by them. */
ParsedMessage MakeMessage(std::string type, std::vector<uint8_t> payload)
{
    return ParsedMessage{std::move(type), std::move(payload)};
}

std::unique_ptr<Transport> MakeInitiator(const TestKeys& keys)
{
    return std::make_unique<Transport>(TestMagic(), true, Fixed(keys.ek), Fixed(keys.dk), Fixed(keys.m),
                                       TestGarbage());
}

std::unique_ptr<Transport> MakeResponder(const TestKeys& keys)
{
    return std::make_unique<Transport>(TestMagic(), false, Fixed(keys.ek), Fixed(keys.dk), Fixed(keys.m),
                                       TestGarbage());
}

/** Pump the bytes one transport has from the other's receive side,
 *  collecting the messages that complete. A receiver that is full stops the
 *  pump for its sake; the messages it holds are collected before it drains. */
void Pump(Transport& from, Transport& to, std::vector<ParsedMessage>& collected)
{
    for (int iterations = 0;; ++iterations) {
        // A stuck transport would hang the test; the cap turns it into a
        // pump that stops.
        if (iterations > 100000) break;
        const Transport::BytesToSend bytes = from.GetBytesToSend(true);
        if (bytes.data.empty()) break;
        std::span<const uint8_t> rest = bytes.data;
        to.ReceivedBytes(rest);
        const size_t consumed = bytes.data.size() - rest.size();
        from.MarkBytesSent(consumed);
        while (to.ReceivedMessageComplete()) {
            const std::optional<ParsedMessage> message = to.GetReceivedMessage();
            // A rejected or empty message leaves nothing more to collect; a
            // transport that does not return to the APP state would otherwise
            // spin here forever.
            if (!message) break;
            collected.push_back(*message);
        }
    }
}

/** Run the handshake: pump both ways until neither side has bytes left. */
void PumpHandshake(Transport& a, Transport& b)
{
    std::vector<ParsedMessage> discarded;
    for (int round = 0; round < 6; ++round) {
        Pump(a, b, discarded);
        Pump(b, a, discarded);
    }
}

FLOW_TEST(net, transport_handshake_agrees_on_session_keys)
{
    auto initiator = MakeInitiator(MakeKeys(0x11));
    auto responder = MakeResponder(MakeKeys(0x22));

    // Before the version packet, neither side reports a session id.
    FLOW_CHECK(!initiator->SessionID().has_value());
    FLOW_CHECK(!responder->SessionID().has_value());

    PumpHandshake(*initiator, *responder);

    // After it, both sides hold the same session id — the version packet was
    // received and verified on both.
    const std::optional<std::array<uint8_t, BIP324Cipher::SESSION_ID_LEN>> initiator_id = initiator->SessionID();
    const std::optional<std::array<uint8_t, BIP324Cipher::SESSION_ID_LEN>> responder_id = responder->SessionID();
    FLOW_CHECK(initiator_id.has_value());
    FLOW_CHECK(responder_id.has_value());
    FLOW_CHECK(*initiator_id == *responder_id);
}

FLOW_TEST(net, transport_real_keys_handshake)
{
    // The real constructor's generated keys and garbage run the same
    // handshake.
    auto initiator = std::make_unique<Transport>(TestMagic(), true);
    auto responder = std::make_unique<Transport>(TestMagic(), false);
    PumpHandshake(*initiator, *responder);
    FLOW_CHECK(initiator->SessionID().has_value());
    FLOW_CHECK(responder->SessionID().has_value());
    FLOW_CHECK(*initiator->SessionID() == *responder->SessionID());
}

FLOW_TEST(net, transport_message_round_trip)
{
    auto initiator = MakeInitiator(MakeKeys(0x11));
    auto responder = MakeResponder(MakeKeys(0x22));
    PumpHandshake(*initiator, *responder);

    // A message from the initiator reaches the responder whole.
    std::vector<ParsedMessage> to_responder;
    FLOW_CHECK(initiator->SetMessageToSend(MakeMessage("inv", {1, 2, 3})));
    Pump(*initiator, *responder, to_responder);
    FLOW_CHECK_EQUAL(to_responder.size(), size_t{1});
    FLOW_CHECK(to_responder[0].type == std::string{"inv"});
    const std::vector<uint8_t> expected{1, 2, 3};
    FLOW_CHECK(to_responder[0].payload == expected);

    // A second message reaches it too: the transport returns to the APP
    // state after each message, so the next one can arrive.
    FLOW_CHECK(initiator->SetMessageToSend(MakeMessage("tx", {4, 5})));
    Pump(*initiator, *responder, to_responder);
    FLOW_CHECK_EQUAL(to_responder.size(), size_t{2});
    FLOW_CHECK(to_responder[1].type == std::string{"tx"});
    const std::vector<uint8_t> expected_second{4, 5};
    FLOW_CHECK(to_responder[1].payload == expected_second);

    // And the other way.
    std::vector<ParsedMessage> to_initiator;
    FLOW_CHECK(responder->SetMessageToSend(MakeMessage("ping", {9})));
    Pump(*responder, *initiator, to_initiator);
    FLOW_CHECK_EQUAL(to_initiator.size(), size_t{1});
    FLOW_CHECK(to_initiator[0].type == std::string{"ping"});
    FLOW_CHECK(to_initiator[0].payload == std::vector<uint8_t>{9});
}

FLOW_TEST(net, transport_rejects_wrong_magic)
{
    // Two transports that disagree on the magic: the message the initiator
    // frames is one the responder cannot parse, and it is rejected.
    const TestKeys responder_keys = MakeKeys(0x22);
    auto initiator = MakeInitiator(MakeKeys(0x11));
    auto responder = std::make_unique<Transport>(
        MessageStartChars{uint8_t{1}, uint8_t{2}, uint8_t{3}, uint8_t{4}}, false, Fixed(responder_keys.ek),
        Fixed(responder_keys.dk), Fixed(responder_keys.m), TestGarbage());
    PumpHandshake(*initiator, *responder);

    std::vector<ParsedMessage> collected;
    FLOW_CHECK(initiator->SetMessageToSend(MakeMessage("inv", {1})));
    Pump(*initiator, *responder, collected);
    FLOW_CHECK(collected.empty());
}

FLOW_TEST(net, transport_rejects_missing_garbage_terminator)
{
    // A responder fed a key message and then the maximum garbage without its
    // terminator aborts.
    auto responder = MakeResponder(MakeKeys(0x22));
    std::vector<uint8_t> bytes(mlkem::ENCAPSULATION_KEY_SIZE, uint8_t{0x01});
    bytes.resize(bytes.size() + Transport::MAX_GARBAGE_LEN + BIP324Cipher::GARBAGE_TERMINATOR_LEN,
                 uint8_t{0x00});
    std::span<const uint8_t> rest = bytes;
    FLOW_CHECK(!responder->ReceivedBytes(rest));
    FLOW_CHECK(rest.empty());
}

FLOW_TEST(net, transport_rejects_corrupt_packet)
{
    auto initiator = MakeInitiator(MakeKeys(0x11));
    auto responder = MakeResponder(MakeKeys(0x22));
    PumpHandshake(*initiator, *responder);

    // A message whose last byte — part of the Poly1305 tag — is corrupted
    // fails to decrypt, and the transport is done for.
    FLOW_CHECK(initiator->SetMessageToSend(MakeMessage("inv", {1, 2, 3})));
    const Transport::BytesToSend bytes = initiator->GetBytesToSend(true);
    std::vector<uint8_t> wire(bytes.data.begin(), bytes.data.end());
    wire.back() ^= uint8_t{0xff};
    std::span<const uint8_t> rest = wire;
    FLOW_CHECK(!responder->ReceivedBytes(rest));
}

FLOW_TEST(net, transport_backpressure_one_message)
{
    auto initiator = MakeInitiator(MakeKeys(0x11));
    auto responder = MakeResponder(MakeKeys(0x22));

    // Before the handshake, no message can be queued: the ciphers are down.
    // The initiator's buffer holds its handshake bytes; the responder's is
    // empty and its ciphers are down — both refuse.
    FLOW_CHECK(!initiator->SetMessageToSend(MakeMessage("inv", {})));
    FLOW_CHECK(!responder->SetMessageToSend(MakeMessage("inv", {})));

    PumpHandshake(*initiator, *responder);

    // One message in the send buffer at a time; a second is refused until
    // the first has been sent.
    FLOW_CHECK(initiator->SetMessageToSend(MakeMessage("inv", {1})));
    FLOW_CHECK(!initiator->SetMessageToSend(MakeMessage("ping", {})));
    const Transport::BytesToSend bytes = initiator->GetBytesToSend(true);
    initiator->MarkBytesSent(bytes.data.size());
    FLOW_CHECK(initiator->SetMessageToSend(MakeMessage("ping", {2})));
}

FLOW_TEST(net, transport_partial_send_marks)
{
    auto initiator = MakeInitiator(MakeKeys(0x11));
    auto responder = MakeResponder(MakeKeys(0x22));
    PumpHandshake(*initiator, *responder);

    FLOW_CHECK(initiator->SetMessageToSend(MakeMessage("inv", {1, 2, 3})));
    FLOW_CHECK(initiator->GetSendMemoryUsage() > 0);
    const Transport::BytesToSend whole = initiator->GetBytesToSend(true);
    FLOW_CHECK(!whole.data.empty());
    FLOW_CHECK(whole.more);
    FLOW_CHECK(whole.type == std::string{"inv"});

    // Send half; the rest is what remains.
    const size_t half = whole.data.size() / 2;
    initiator->MarkBytesSent(half);
    const Transport::BytesToSend rest = initiator->GetBytesToSend(true);
    FLOW_CHECK_EQUAL(rest.data.size(), whole.data.size() - half);
    FLOW_CHECK(std::equal(rest.data.begin(), rest.data.end(), whole.data.begin() + half));

    // Send the rest; the buffer is wiped.
    initiator->MarkBytesSent(rest.data.size());
    FLOW_CHECK(initiator->GetBytesToSend(true).data.empty());
}

FLOW_TEST(net, transport_chunked_handshake)
{
    // The same handshake fed a byte at a time: the state machine locates the
    // key message, the garbage terminator and the packets one byte at a
    // time, as GetMaxBytesToProcess decides.
    auto initiator = MakeInitiator(MakeKeys(0x11));
    auto responder = MakeResponder(MakeKeys(0x22));

    for (int round = 0; round < 6; ++round) {
        for (;;) {
            const Transport::BytesToSend bytes = initiator->GetBytesToSend(true);
            if (bytes.data.empty()) break;
            std::span<const uint8_t> one = bytes.data.first(1);
            responder->ReceivedBytes(one);
            initiator->MarkBytesSent(1);
        }
        for (;;) {
            const Transport::BytesToSend bytes = responder->GetBytesToSend(true);
            if (bytes.data.empty()) break;
            std::span<const uint8_t> one = bytes.data.first(1);
            initiator->ReceivedBytes(one);
            responder->MarkBytesSent(1);
        }
    }

    const std::optional<std::array<uint8_t, BIP324Cipher::SESSION_ID_LEN>> initiator_id = initiator->SessionID();
    const std::optional<std::array<uint8_t, BIP324Cipher::SESSION_ID_LEN>> responder_id = responder->SessionID();
    FLOW_CHECK(initiator_id.has_value());
    FLOW_CHECK(responder_id.has_value());
    FLOW_CHECK(*initiator_id == *responder_id);
}

/** A version message with the fields the connection's handshake judges set. */
CVersion MakeVersion(int32_t protover, uint64_t nonce)
{
    CVersion version;
    version.protover = protover;
    version.services = static_cast<uint64_t>(NODE_NETWORK);
    version.nonce = nonce;
    version.user_agent = "/FlowCoin:0.1/";
    return version;
}

/** Two Connections, one end of a socketpair each — the tests' stand-in for a
 *  connection manager. Handshake drives both until the version/verack
 *  exchange is up, a Pump apiece per round. */
struct ConnectionPair
{
    std::unique_ptr<Connection> dialer;
    std::unique_ptr<Connection> answerer;

    bool Handshake(int rounds = 400)
    {
        for (int round = 0; round < rounds; ++round) {
            if (dialer->Connected() && answerer->Connected()) return true;
            dialer->Pump();
            answerer->Pump();
        }
        return dialer->Connected() && answerer->Connected();
    }
};

ConnectionPair MakeConnectionPair()
{
    int fds[2];
    FLOW_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    const TestKeys dialer_keys = MakeKeys(0x11);
    const TestKeys answerer_keys = MakeKeys(0x22);
    return ConnectionPair{
        std::make_unique<Connection>(fds[0], MakeInitiator(dialer_keys), CAddress{}, true,
                                     MakeVersion(PROTOCOL_VERSION, 1)),
        std::make_unique<Connection>(fds[1], MakeResponder(answerer_keys), CAddress{}, false,
                                     MakeVersion(PROTOCOL_VERSION, 2))};
}

FLOW_TEST(net, connection_handshake_over_socketpair)
{
    auto pair = MakeConnectionPair();
    FLOW_CHECK(pair.Handshake());
    FLOW_CHECK(pair.dialer->Connected());
    FLOW_CHECK(pair.answerer->Connected());
}

FLOW_TEST(net, connection_message_flow)
{
    auto pair = MakeConnectionPair();
    FLOW_CHECK(pair.Handshake());

    // The dialer's message reaches the answerer.
    pair.dialer->Send(MakeMessage("inv", {1, 2, 3}));
    for (int round = 0; round < 50 && pair.answerer->Received().empty(); ++round) {
        pair.dialer->Pump();
        pair.answerer->Pump();
    }
    FLOW_CHECK_EQUAL(pair.answerer->Received().size(), size_t{1});
    FLOW_CHECK(pair.answerer->Received()[0].type == std::string{"inv"});
    const std::vector<uint8_t> expected{1, 2, 3};
    FLOW_CHECK(pair.answerer->Received()[0].payload == expected);

    // And the answerer's message reaches the dialer.
    pair.answerer->Send(MakeMessage("ping", {9}));
    for (int round = 0; round < 50 && pair.dialer->Received().empty(); ++round) {
        pair.dialer->Pump();
        pair.answerer->Pump();
    }
    FLOW_CHECK_EQUAL(pair.dialer->Received().size(), size_t{1});
    FLOW_CHECK(pair.dialer->Received()[0].type == std::string{"ping"});
}

FLOW_TEST(net, connection_pump_ends_when_peer_closes)
{
    auto pair = MakeConnectionPair();
    FLOW_CHECK(pair.Handshake());
    // Drop the answerer; the dialer's next Pump sees the closed socket, and
    // the connection is done.
    pair.answerer.reset();
    FLOW_CHECK(!pair.dialer->Pump());
}

FLOW_TEST(net, connection_multiple_messages_arrive_in_order)
{
    auto pair = MakeConnectionPair();
    FLOW_CHECK(pair.Handshake());

    // Two messages sent before the answerer reads: one read of the socket
    // brings both packets, and the connection must process both, in order —
    // the re-feed of the unread remainder included.
    pair.dialer->Send(MakeMessage("inv", {1}));
    pair.dialer->Send(MakeMessage("tx", {2, 3}));
    for (int round = 0; round < 50 && pair.answerer->Received().size() < 2; ++round) {
        pair.dialer->Pump();
        pair.answerer->Pump();
    }
    FLOW_CHECK_EQUAL(pair.answerer->Received().size(), size_t{2});
    FLOW_CHECK(pair.answerer->Received()[0].type == std::string{"inv"});
    FLOW_CHECK(pair.answerer->Received()[1].type == std::string{"tx"});
    const std::vector<uint8_t> expected{2, 3};
    FLOW_CHECK(pair.answerer->Received()[1].payload == expected);
}

/** A non-blocking listening socket on the loopback; the operating system
 *  assigns the port. Fills in the address to connect to. */
int MakeListenSocket(CService& listener)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address));
    ::listen(fd, 4);
    socklen_t length = sizeof(address);
    ::getsockname(fd, reinterpret_cast<struct sockaddr*>(&address), &length);
    listener = CService{address.sin_addr, ntohs(address.sin_port)};
    return fd;
}

FLOW_TEST(net, connection_manager_opens_accepts_and_pumps)
{
    CService listener;
    const int listen_socket = MakeListenSocket(listener);

    ConnectionManager dialer{TestMagic(), MakeVersion(PROTOCOL_VERSION, 1)};
    ConnectionManager answerer{TestMagic(), MakeVersion(PROTOCOL_VERSION, 2)};

    // The dialer opens outbound; the answerer takes the inbound connection.
    FLOW_CHECK(dialer.OpenOutbound(listener) != nullptr);
    FLOW_CHECK_EQUAL(answerer.AcceptInbound(listen_socket), size_t{1});
    FLOW_CHECK_EQUAL(dialer.Size(), size_t{1});
    FLOW_CHECK_EQUAL(answerer.Size(), size_t{1});

    // Pump both until the version/verack handshakes are up.
    for (int round = 0; round < 400 && !(dialer.At(0)->Connected() && answerer.At(0)->Connected()); ++round) {
        dialer.Pump();
        answerer.Pump();
    }
    FLOW_CHECK(dialer.At(0)->Connected());
    FLOW_CHECK(answerer.At(0)->Connected());

    // A message from the dialer reaches the answerer's queue through the
    // manager's pump.
    dialer.At(0)->Send(MakeMessage("inv", {7}));
    for (int round = 0; round < 50 && answerer.Received().empty(); ++round) {
        dialer.Pump();
        answerer.Pump();
    }
    FLOW_CHECK_EQUAL(answerer.Received().size(), size_t{1});
    FLOW_CHECK(answerer.Received()[0].type == std::string{"inv"});
    const std::vector<uint8_t> expected{7};
    FLOW_CHECK(answerer.Received()[0].payload == expected);

    ::close(listen_socket);
}

FLOW_TEST(net, connection_manager_drops_dead_connections)
{
    CService listener;
    const int listen_socket = MakeListenSocket(listener);

    ConnectionManager dialer{TestMagic(), MakeVersion(PROTOCOL_VERSION, 1)};
    FLOW_CHECK(dialer.OpenOutbound(listener) != nullptr);
    {
        ConnectionManager answerer{TestMagic(), MakeVersion(PROTOCOL_VERSION, 2)};
        FLOW_CHECK_EQUAL(answerer.AcceptInbound(listen_socket), size_t{1});
    }
    // The answerer is gone and its socket closed; the dialer's connection sees
    // the close and the manager drops it.
    for (int round = 0; round < 10 && dialer.Size() > 0; ++round) dialer.Pump();
    FLOW_CHECK_EQUAL(dialer.Size(), size_t{0});

    ::close(listen_socket);
}

} // namespace
