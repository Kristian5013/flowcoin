// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <net.h>

#include <crypto/mlkem/mlkem.h>
#include <memusage.h>
#include <random.h>

#include <sys/socket.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <fcntl.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <iterator>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace flow::net {

namespace {

using crypto::mlkem::CIPHERTEXT_SIZE;
using crypto::mlkem::DECAPSULATION_KEY_SIZE;
using crypto::mlkem::ENCAPSULATION_KEY_SIZE;
using crypto::mlkem::ENCAPSULATION_SEED_SIZE;
using crypto::mlkem::SEED_SIZE;

/** A transport's freshly generated cipher: the key seed from the strong RNG —
 *  keys are long-term secrets — and the encapsulation randomness from the
 *  fast one. */
BIP324Cipher GenerateCipher()
{
    std::array<uint8_t, SEED_SIZE> seed{};
    GetStrongRandBytes(seed);
    std::array<uint8_t, ENCAPSULATION_KEY_SIZE> encapsulation_key{};
    std::array<uint8_t, DECAPSULATION_KEY_SIZE> decapsulation_key{};
    crypto::mlkem::KeyGenFromSeed(seed, encapsulation_key, decapsulation_key);
    std::array<uint8_t, ENCAPSULATION_SEED_SIZE> m{};
    GetRandBytes(m);
    return BIP324Cipher{encapsulation_key, decapsulation_key, m};
}

/** The garbage a transport sends: random in length up to MAX_GARBAGE_LEN,
 *  as Core's GenerateRandomGarbage is. */
std::vector<uint8_t> GenerateGarbage()
{
    FastRandomContext rng;
    std::vector<uint8_t> garbage(rng.RandRange(Transport::MAX_GARBAGE_LEN + 1));
    rng.FillRand(garbage);
    return garbage;
}

} // namespace

Transport::Transport(MessageStartChars magic, bool initiating)
    : m_cipher{GenerateCipher()},
      m_initiating{initiating},
      m_magic{magic},
      m_send_garbage{GenerateGarbage()}
{
    // Both sides wait in the KEY state; the initiator puts its key and
    // garbage in the send buffer at once, as Core's transport does.
    if (m_initiating) {
        LOCK(m_send_mutex);
        StartSendingHandshake();
    }
}

Transport::Transport(MessageStartChars magic, bool initiating,
                     std::span<const uint8_t, ENCAPSULATION_KEY_SIZE> our_encapsulation_key,
                     std::span<const uint8_t, DECAPSULATION_KEY_SIZE> our_decapsulation_key,
                     std::span<const uint8_t, ENCAPSULATION_SEED_SIZE> m,
                     std::vector<uint8_t> garbage)
    : m_cipher{our_encapsulation_key, our_decapsulation_key, m},
      m_initiating{initiating},
      m_magic{magic},
      m_send_garbage{std::move(garbage)}
{
    assert(garbage.size() <= MAX_GARBAGE_LEN);
    if (m_initiating) {
        LOCK(m_send_mutex);
        StartSendingHandshake();
    }
}

void Transport::SetReceiveState(RecvState recv_state) noexcept
{
    AssertLockHeld(m_recv_mutex);
    // Enforce the allowed transitions, as Core's transport does.
    switch (m_recv_state) {
    case RecvState::KEY:
        assert(recv_state == RecvState::GARB_GARBTERM);
        break;
    case RecvState::GARB_GARBTERM:
        assert(recv_state == RecvState::VERSION);
        break;
    case RecvState::VERSION:
        assert(recv_state == RecvState::APP);
        break;
    case RecvState::APP:
        assert(recv_state == RecvState::APP_READY);
        break;
    case RecvState::APP_READY:
        assert(recv_state == RecvState::APP);
        break;
    }
    m_recv_state = recv_state;
}

void Transport::SetSendState(SendState send_state) noexcept
{
    AssertLockHeld(m_send_mutex);
    switch (m_send_state) {
    case SendState::HANDSHAKE:
        assert(send_state == SendState::READY);
        break;
    case SendState::READY:
        assert(false); // A final state.
        break;
    }
    m_send_state = send_state;
}

void Transport::StartSendingHandshake() noexcept
{
    AssertLockHeld(m_send_mutex);
    // The initiator's first bytes: its encapsulation key, then the garbage.
    // The garbage stays — the version packet authenticates it as its
    // associated data once the ciphers are up.
    m_send_buffer.clear();
    const std::span<const uint8_t> key = m_cipher.GetOurEncapsulationKey();
    m_send_buffer.insert(m_send_buffer.end(), key.begin(), key.end());
    m_send_buffer.insert(m_send_buffer.end(), m_send_garbage.begin(), m_send_garbage.end());
}

bool Transport::ProcessReceivedKeyBytes() noexcept
{
    AssertLockHeld(m_recv_mutex);
    AssertLockNotHeld(m_send_mutex);
    // The key message: the ciphertext for an initiator, the encapsulation
    // key for a responder. Once it has arrived in full, the ciphers come up.
    const size_t key_size = m_initiating ? CIPHERTEXT_SIZE : ENCAPSULATION_KEY_SIZE;
    if (m_recv_buffer.size() != key_size) return true; // More bytes to come.

    const std::vector<uint8_t> their_message{m_recv_buffer};
    LOCK(m_send_mutex);
    m_cipher.Initialize(their_message, m_initiating);
    if (!m_initiating) {
        // The responder answers with its ciphertext, then the garbage. Its
        // key message only existed once the ciphers ran.
        const std::span<const uint8_t> ciphertext = m_cipher.GetOurCiphertext();
        m_send_buffer.clear();
        m_send_buffer.insert(m_send_buffer.end(), ciphertext.begin(), ciphertext.end());
        m_send_buffer.insert(m_send_buffer.end(), m_send_garbage.begin(), m_send_garbage.end());
    }

    SetReceiveState(RecvState::GARB_GARBTERM);
    m_recv_buffer.clear();

    SetSendState(SendState::READY);

    // The garbage terminator, then the version packet that authenticates the
    // garbage we sent as its associated data.
    m_send_buffer.resize(m_send_buffer.size() + BIP324Cipher::GARBAGE_TERMINATOR_LEN);
    const std::span<const uint8_t> terminator = m_cipher.GetSendGarbageTerminator();
    std::copy(terminator.begin(), terminator.end(),
              std::next(m_send_buffer.begin(), static_cast<long>(m_send_buffer.size()) - terminator.size()));
    m_send_buffer.resize(m_send_buffer.size() + BIP324Cipher::EXPANSION + VERSION_CONTENTS.size());
    m_cipher.Encrypt(std::span<const uint8_t>(VERSION_CONTENTS), m_send_garbage, false,
                     std::span<uint8_t>(m_send_buffer).last(BIP324Cipher::EXPANSION + VERSION_CONTENTS.size()));
    // The garbage is no longer needed; the version packet carries it.
    m_send_garbage.clear();
    return true;
}

bool Transport::ProcessReceivedGarbageBytes() noexcept
{
    AssertLockHeld(m_recv_mutex);
    // The terminator may appear anywhere in the garbage, so the buffer is
    // scanned a byte at a time (GetMaxBytesToProcess allows one).
    if (m_recv_buffer.size() < BIP324Cipher::GARBAGE_TERMINATOR_LEN) return true;
    const std::span<const uint8_t> tail =
        std::span<const uint8_t>(m_recv_buffer).subspan(m_recv_buffer.size() - BIP324Cipher::GARBAGE_TERMINATOR_LEN);
    // The terminator's span has a static extent, and std::span has no
    // operator==; compare the bytes.
    const std::span<const uint8_t> terminator = m_cipher.GetReceiveGarbageTerminator();
    if (std::equal(tail.begin(), tail.end(), terminator.begin())) {
        // The garbage terminator has arrived. Keep the garbage to
        // authenticate it as the version packet's associated data.
        m_recv_aad = std::move(m_recv_buffer);
        m_recv_aad.resize(m_recv_aad.size() - BIP324Cipher::GARBAGE_TERMINATOR_LEN);
        m_recv_buffer.clear();
        SetReceiveState(RecvState::VERSION);
    } else if (m_recv_buffer.size() == MAX_GARBAGE_LEN + BIP324Cipher::GARBAGE_TERMINATOR_LEN) {
        // The maximum garbage without a matching terminator: abort.
        return false;
    }
    return true;
}

bool Transport::ProcessReceivedPacketBytes() noexcept
{
    AssertLockHeld(m_recv_mutex);
    // The packet length descriptor is 3 bytes, so the contents run to 2^24 -
    // 1; a framed message of that size is the largest one packet carries.
    static constexpr size_t MAX_CONTENTS_LEN{(1u << 24) - 1};

    if (m_recv_buffer.size() == BIP324Cipher::LENGTH_LEN) {
        // The length descriptor has arrived: decrypt it to know where the
        // packet ends, before any of its ciphertext is processed. DecryptLength
        // takes a static-extent span; make one from the buffer's data.
        m_recv_len = m_cipher.DecryptLength(
            std::span<const uint8_t, BIP324Cipher::LENGTH_LEN>{m_recv_buffer.data(), BIP324Cipher::LENGTH_LEN});
        if (m_recv_len > MAX_CONTENTS_LEN) return false;
    } else if (m_recv_buffer.size() > BIP324Cipher::LENGTH_LEN &&
               m_recv_buffer.size() == m_recv_len + BIP324Cipher::EXPANSION) {
        // The whole packet has arrived: decrypt it into the decode buffer.
        m_recv_decode_buffer.resize(m_recv_len);
        bool ignore{false};
        const bool decrypted = m_cipher.Decrypt(
            std::span<const uint8_t>(m_recv_buffer).subspan(BIP324Cipher::LENGTH_LEN), m_recv_aad, ignore,
            m_recv_decode_buffer);
        if (!decrypted) return false;
        // A valid packet: the associated data it authenticated is no longer
        // expected.
        m_recv_aad.clear();
        // Feed the last 4 bytes of the Poly1305 tag into the RNG, as Core's
        // transport does.
        const auto end = m_recv_buffer.end();
        RandAddEvent(static_cast<uint32_t>(static_cast<uint8_t>(end[-4])) |
                     (static_cast<uint32_t>(static_cast<uint8_t>(end[-3])) << 8) |
                     (static_cast<uint32_t>(static_cast<uint8_t>(end[-2])) << 16) |
                     (static_cast<uint32_t>(static_cast<uint8_t>(end[-1])) << 24));
        if (!ignore) {
            switch (m_recv_state) {
            case RecvState::VERSION:
                // The version packet: its contents are ignored, and the
                // connection moves to application packets.
                SetReceiveState(RecvState::APP);
                break;
            case RecvState::APP:
                // An application packet: its contents wait for
                // GetReceivedMessage().
                SetReceiveState(RecvState::APP_READY);
                break;
            default:
                assert(false);
            }
        }
        // Wipe the receive buffer the next packet arrives into.
        m_recv_buffer.clear();
        // In every state but APP_READY the decoded contents are wiped too.
        if (m_recv_state != RecvState::APP_READY) m_recv_decode_buffer.clear();
    }
    return true;
}

size_t Transport::GetMaxBytesToProcess() noexcept
{
    AssertLockHeld(m_recv_mutex);
    switch (m_recv_state) {
    case RecvState::KEY: {
        // Only the other side's key message, so that the garbage that
        // follows can be located once the ciphers are up.
        const size_t key_size = m_initiating ? CIPHERTEXT_SIZE : ENCAPSULATION_KEY_SIZE;
        assert(m_recv_buffer.size() <= key_size);
        return key_size - m_recv_buffer.size();
    }
    case RecvState::GARB_GARBTERM:
        // The terminator may appear anywhere, so one byte at a time.
        return 1;
    case RecvState::VERSION:
    case RecvState::APP:
        // The length descriptor first, so that the packet's end is known
        // before its ciphertext is processed; then the ciphertext itself.
        if (m_recv_buffer.size() < BIP324Cipher::LENGTH_LEN) {
            return BIP324Cipher::LENGTH_LEN - m_recv_buffer.size();
        }
        return BIP324Cipher::EXPANSION + m_recv_len - m_recv_buffer.size();
    case RecvState::APP_READY:
        // Nothing may be processed until GetReceivedMessage() is called.
        return 0;
    }
    assert(false);
    return 0;
}

bool Transport::ReceivedMessageComplete() const
{
    AssertLockNotHeld(m_recv_mutex);
    LOCK(m_recv_mutex);
    return m_recv_state == RecvState::APP_READY;
}

bool Transport::ReceivedBytes(std::span<const uint8_t>& msg_bytes)
{
    AssertLockNotHeld(m_recv_mutex);
    /** How much to reserve in the receive buffer at most above what has
     *  been received so far. */
    static constexpr size_t MAX_RESERVE_AHEAD{256 * 1024};

    LOCK(m_recv_mutex);
    // Process the bytes in a loop: in each round a nonzero number of them,
    // decided by GetMaxBytesToProcess, joins the receive buffer, and the
    // buffer's state machine processes what is in it.
    while (!msg_bytes.empty()) {
        size_t max_read = GetMaxBytesToProcess();
        if (m_recv_buffer.size() + std::min(msg_bytes.size(), max_read) > m_recv_buffer.capacity()) {
            switch (m_recv_state) {
            case RecvState::KEY:
            case RecvState::GARB_GARBTERM:
                // Allocate once for the maximum during the initial states.
                m_recv_buffer.reserve(MAX_GARBAGE_LEN + BIP324Cipher::GARBAGE_TERMINATOR_LEN);
                break;
            case RecvState::VERSION:
            case RecvState::APP: {
                // As much as is expected but never more than MAX_RESERVE_AHEAD
                // bytes beyond what has been received, so an attacker cannot
                // make us waste allocated memory.
                const size_t alloc_add = std::min(max_read, msg_bytes.size() + MAX_RESERVE_AHEAD);
                m_recv_buffer.reserve(m_recv_buffer.size() + alloc_add);
                break;
            }
            case RecvState::APP_READY:
                // The buffer is empty in this state.
                assert(m_recv_buffer.empty());
                break;
            }
        }
        max_read = std::min(msg_bytes.size(), max_read);
        m_recv_buffer.insert(m_recv_buffer.end(), msg_bytes.begin(),
                             msg_bytes.begin() + static_cast<long>(max_read));
        msg_bytes = msg_bytes.subspan(max_read);
        switch (m_recv_state) {
        case RecvState::KEY:
            if (!ProcessReceivedKeyBytes()) return false;
            break;
        case RecvState::GARB_GARBTERM:
            if (!ProcessReceivedGarbageBytes()) return false;
            break;
        case RecvState::VERSION:
        case RecvState::APP:
            if (!ProcessReceivedPacketBytes()) return false;
            break;
        case RecvState::APP_READY:
            // Nothing more may be processed until the message is retrieved.
            return true;
        }
        // Make sure progress was made before continuing.
        assert(max_read > 0);
    }
    return true;
}

std::optional<ParsedMessage> Transport::GetReceivedMessage()
{
    AssertLockNotHeld(m_recv_mutex);
    LOCK(m_recv_mutex);
    assert(m_recv_state == RecvState::APP_READY);
    // The packet's contents are the framed message; ParseMessage judges it
    // as it judges the wire — magic, type, length and checksum.
    const std::optional<ParsedMessage> parsed = ParseMessage(m_magic, m_recv_decode_buffer);
    m_recv_decode_buffer.clear();
    SetReceiveState(RecvState::APP);
    return parsed;
}

bool Transport::SetMessageToSend(const ParsedMessage& msg)
{
    AssertLockNotHeld(m_send_mutex);
    LOCK(m_send_mutex);
    // Only in the READY state with an empty send buffer: one message in the
    // buffer at a time, the queueing left to the caller, as Core's does.
    if (!(m_send_state == SendState::READY && m_send_buffer.empty())) return false;
    // The packet's contents are the framed message whole.
    const std::vector<uint8_t> contents = FrameMessage(m_magic, msg.type, msg.payload);
    m_send_buffer.resize(contents.size() + BIP324Cipher::EXPANSION);
    m_cipher.Encrypt(contents, std::span<const uint8_t>{}, false, m_send_buffer);
    m_send_type = msg.type;
    return true;
}

Transport::BytesToSend Transport::GetBytesToSend(bool have_next_message) const
{
    AssertLockNotHeld(m_send_mutex);
    LOCK(m_send_mutex);
    assert(m_send_pos <= m_send_buffer.size());
    return {
        std::span<const uint8_t>(m_send_buffer).subspan(m_send_pos),
        // More follows only when a next message is to be sent and the
        // ciphers are up.
        have_next_message && m_send_state == SendState::READY,
        m_send_type,
    };
}

void Transport::MarkBytesSent(size_t bytes_sent)
{
    AssertLockNotHeld(m_send_mutex);
    LOCK(m_send_mutex);
    m_send_pos += static_cast<uint32_t>(bytes_sent);
    assert(m_send_pos <= m_send_buffer.size());
    // Wipe the buffer when everything in it has been sent.
    if (m_send_pos == m_send_buffer.size()) {
        m_send_pos = 0;
        m_send_buffer.clear();
    }
}

size_t Transport::GetSendMemoryUsage() const
{
    AssertLockNotHeld(m_send_mutex);
    LOCK(m_send_mutex);
    return sizeof(m_send_buffer) + memusage::DynamicUsage(m_send_buffer);
}

std::optional<std::array<uint8_t, BIP324Cipher::SESSION_ID_LEN>> Transport::SessionID() const
{
    AssertLockNotHeld(m_recv_mutex);
    LOCK(m_recv_mutex);
    // Do not report the session id until the version packet has been
    // received and verified, as Core's transport does.
    if (m_recv_state != RecvState::APP && m_recv_state != RecvState::APP_READY) return std::nullopt;
    std::array<uint8_t, BIP324Cipher::SESSION_ID_LEN> session_id{};
    const std::span<const uint8_t> id = m_cipher.GetSessionID();
    std::copy(id.begin(), id.end(), session_id.begin());
    return session_id;
}

Connection::Connection(int socket, std::unique_ptr<Transport> transport, CAddress peer, bool initiating,
                       CVersion our_version)
    : m_fd{socket},
      m_transport{std::move(transport)},
      m_peer{std::move(peer)},
      m_initiating{initiating},
      m_handshake{std::move(our_version)}
{
    // The socket is non-blocking, as Core's are: a read or a write that would
    // wait returns EAGAIN rather than holding the thread.
    const int flags = fcntl(m_fd, F_GETFL, 0);
    if (flags >= 0) fcntl(m_fd, F_SETFL, flags | O_NONBLOCK);

    // The dialer sends its version first; the answerer answers the dialer's
    // version with its own and a verack. The two orders differ only in the
    // first step.
    if (m_initiating) {
        m_actions = {Action::SEND_VERSION, Action::RECEIVE_VERSION, Action::SEND_VERACK,
                     Action::RECEIVE_VERACK};
    } else {
        m_actions = {Action::RECEIVE_VERSION, Action::SEND_VERSION, Action::SEND_VERACK,
                     Action::RECEIVE_VERACK};
    }
}

Connection::~Connection()
{
    ::close(m_fd);
}

bool Connection::Pump()
{
    if (!RecvFromSocket()) return false;
    AdvanceHandshake();
    SendToSocket();
    return m_alive;
}

bool Connection::RecvFromSocket()
{
    for (;;) {
        uint8_t buffer[0x10000];
        const ssize_t received = ::recv(m_fd, buffer, sizeof(buffer), 0);
        if (received > 0) {
            std::span<const uint8_t> bytes{buffer, static_cast<size_t>(received)};
            // ReceivedBytes stops at APP_READY with the rest of the buffer
            // unconsumed; take the completed message off — which returns the
            // transport to APP — and feed the rest in, so that several packets
            // arriving in one read are all processed.
            while (!bytes.empty()) {
                if (!m_transport->ReceivedBytes(bytes)) {
                    // A serious transport problem: the connection is done.
                    m_alive = false;
                    return false;
                }
                while (m_transport->ReceivedMessageComplete()) {
                    const std::optional<ParsedMessage> message = m_transport->GetReceivedMessage();
                    // A rejected message is dropped; the connection stays up.
                    if (message) m_recv.push_back(std::move(*message));
                }
            }
            continue;
        }
        if (received == 0) {
            // The peer closed the socket gracefully.
            m_alive = false;
            return false;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN) return m_alive; // Nothing to read now; EWOULDBLOCK is the same on Linux.
        m_alive = false;
        return false;
    }
}

void Connection::AdvanceHandshake()
{
    // The handshake runs over messages, once the transport's keys are agreed
    // — its version packet received and verified, the session id present.
    if (!m_transport->SessionID().has_value()) return;

    HandshakeChannel channel{m_send, m_recv};
    // Run actions as long as they make progress: a send always does, a
    // receive only when its message has arrived. The answerer's version and
    // verack therefore go out together, as Core's answerer sends them, and a
    // receiver that reads them in the wrong order — back-first rather than
    // front-first — reads the wrong message.
    while (m_action < m_actions.size()) {
        switch (m_actions[m_action]) {
        case Action::SEND_VERSION:
            m_handshake.SendVersion(channel);
            ++m_action;
            break;
        case Action::RECEIVE_VERSION:
            if (m_recv.empty()) return;
            m_handshake.ReceiveVersion(channel);
            ++m_action;
            break;
        case Action::SEND_VERACK:
            m_handshake.SendVerack(channel);
            ++m_action;
            break;
        case Action::RECEIVE_VERACK:
            if (m_recv.empty()) return;
            m_handshake.ReceiveVerack(channel);
            ++m_action;
            break;
        }
    }
}

void Connection::SendToSocket()
{
    for (;;) {
        // Flush the transport's bytes to the socket first, so that the
        // transport is empty and can take the next queued message.
        const Transport::BytesToSend bytes = m_transport->GetBytesToSend(!m_send.empty());
        if (!bytes.data.empty()) {
            const ssize_t sent = ::send(m_fd, bytes.data.data(), bytes.data.size(), MSG_NOSIGNAL);
            if (sent > 0) {
                m_transport->MarkBytesSent(static_cast<size_t>(sent));
                if (static_cast<size_t>(sent) == bytes.data.size()) continue; // Fully sent.
                break; // Partial; the rest goes on the next Pump.
            }
            if (sent == 0) break; // Nothing written; retry on the next Pump.
            if (sent < 0 && errno == EINTR) continue;
            if (sent < 0 && errno == EAGAIN) break; // Would block; the rest on the next Pump.
            m_alive = false; // A real error; the connection is done.
            break;
        }
        // The transport is empty: queue the next message, if there is one.
        if (m_send.empty()) break;
        if (!m_transport->SetMessageToSend(m_send.front())) break;
        m_send.pop_front();
        // Loop: flush the message just queued.
    }
}

namespace {

/** Disable Nagle's algorithm on a connection socket: a peer handshake sends
 *  small packets back to back, and waiting for the previous one to be
 *  acknowledged would stall the exchange — the classic Nagle and delayed-ack
 *  deadlock. */
void SetTcpNoDelay(int socket) noexcept
{
    const int on = 1;
    ::setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
}

} // namespace

Connection* ConnectionManager::OpenOutbound(const CService& peer)
{
    struct sockaddr address;
    socklen_t length = sizeof(address);
    if (!peer.GetSockAddr(&address, &length)) return nullptr;

    const int socket = ::socket(address.sa_family, SOCK_STREAM, 0);
    if (socket < 0) return nullptr;
    SetTcpNoDelay(socket);
    // A connect to a loopback peer completes at once; a remote one would hold
    // the thread until the threads step makes connecting asynchronous.
    if (::connect(socket, &address, length) != 0) {
        ::close(socket);
        return nullptr;
    }

    auto transport = std::make_unique<Transport>(m_magic, true);
    auto connection = std::make_unique<Connection>(socket, std::move(transport),
                                                   CAddress{peer, NODE_NONE}, true, m_our_version);
    Connection* opened = connection.get();
    m_connections.push_back(std::move(connection));
    return opened;
}

size_t ConnectionManager::AcceptInbound(int listen_socket)
{
    size_t accepted = 0;
    for (;;) {
        struct sockaddr address;
        socklen_t length = sizeof(address);
        const int socket = ::accept(listen_socket, &address, &length);
        if (socket < 0) break; // EAGAIN, or an error: nothing more is pending.
        SetTcpNoDelay(socket);
        CService peer;
        peer.SetSockAddr(&address, length);
        auto transport = std::make_unique<Transport>(m_magic, false);
        m_connections.push_back(std::make_unique<Connection>(
            socket, std::move(transport), CAddress{peer, NODE_NONE}, false, m_our_version));
        ++accepted;
    }
    return accepted;
}

void ConnectionManager::Pump()
{
    for (auto& connection : m_connections) {
        connection->Pump();
        std::deque<ParsedMessage> received = connection->TakeReceived();
        m_recv.insert(m_recv.end(), std::make_move_iterator(received.begin()),
                      std::make_move_iterator(received.end()));
    }
    std::erase_if(m_connections,
                  [](const std::unique_ptr<Connection>& connection) { return !connection->Alive(); });
}

} // namespace flow::net
