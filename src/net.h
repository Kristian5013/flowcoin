// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_NET_H
#define FLOWCOIN_NET_H

#include <bip324.h>
#include <protocol.h>
#include <sync.h>
#include <threadsafety.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace flow::net {

/**
 * The BIP 324 transport of one connection: it turns the messages the
 * connection sends into wire bytes, and received wire bytes back into
 * messages. After Bitcoin Core's V2Transport, with the v1 fallback dropped —
 * FlowCoin speaks BIP 324 only — and Core's EllSwift key agreement in place
 * of the ML-KEM-768 one the cipher already does. The state machine is
 * Core's: the key exchange, the garbage and its terminator, the version
 * packet that authenticates the garbage as its associated data, then
 * application packets, one message per packet.
 *
 * One difference from Core's v2 packets: Core's carry a marker byte, the
 * message type and the payload, and drop the v1 header; FlowCoin's carry the
 * framed message whole — magic, type, length, checksum and payload — so
 * ParseMessage judges each message as it judges the wire, and the framing
 * format stays the message format on the wire. The AEAD tag makes the
 * header's checksum redundant but not wrong.
 *
 * The receive side and the send side each have a mutex of their own, as
 * Core's transport does; the receive mutex is taken before the send one.
 */
class Transport
{
public:
    static constexpr uint32_t MAX_GARBAGE_LEN{4095};

    /** The bytes of the send buffer that have not been sent yet, whether
     *  more follow after them, and the type of the message they carry. */
    struct BytesToSend
    {
        std::span<const uint8_t> data;
        bool more;
        std::string type;
    };

    /** A transport with freshly generated keys and garbage: the key seed
     *  from the strong RNG, the encapsulation randomness from the fast one,
     *  the garbage from a fast random context. */
    Transport(MessageStartChars magic, bool initiating);

    /** A transport with specified keys and garbage, for tests. */
    Transport(MessageStartChars magic, bool initiating,
              std::span<const uint8_t, crypto::mlkem::ENCAPSULATION_KEY_SIZE> our_encapsulation_key,
              std::span<const uint8_t, crypto::mlkem::DECAPSULATION_KEY_SIZE> our_decapsulation_key,
              std::span<const uint8_t, crypto::mlkem::ENCAPSULATION_SEED_SIZE> m,
              std::vector<uint8_t> garbage);

    // The receive side: wire bytes in, messages out.

    /** Whether a received message is complete, so that GetReceivedMessage
     *  can be called. */
    bool ReceivedMessageComplete() const EXCLUSIVE_LOCKS_REQUIRED(!m_recv_mutex);

    /** Feed wire bytes to the transport. Returns false if some bytes were
     *  invalid, in which case the transport cannot be used anymore. Consumed
     *  bytes are chopped off the front of msg_bytes. */
    bool ReceivedBytes(std::span<const uint8_t>& msg_bytes)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recv_mutex, !m_send_mutex);

    /** Retrieve a completed message from the transport, or nullopt when the
     *  message is rejected — a bad magic, a mismatched checksum, a length
     *  that does not fit. Can only be called when
     *  ReceivedMessageComplete() is true. */
    std::optional<ParsedMessage> GetReceivedMessage() EXCLUSIVE_LOCKS_REQUIRED(!m_recv_mutex);

    // The send side: messages in, wire bytes out.

    /** Queue a message to send. Returns false when the handshake has not
     *  run or a message is still being sent, which limits the send buffer to
     *  one message and leaves the queueing to the caller, as Core's does. */
    bool SetMessageToSend(const ParsedMessage& msg) EXCLUSIVE_LOCKS_REQUIRED(!m_send_mutex);

    /** The bytes to send now, whether more follow after them, and the type
     *  of the message they belong to. */
    BytesToSend GetBytesToSend(bool have_next_message) const EXCLUSIVE_LOCKS_REQUIRED(!m_send_mutex);

    /** Mark bytes_sent bytes of the send buffer as sent; the buffer is wiped
     *  when everything in it has been sent. */
    void MarkBytesSent(size_t bytes_sent) EXCLUSIVE_LOCKS_REQUIRED(!m_send_mutex);

    /** The memory the send buffer holds, for the caller's backpressure. */
    size_t GetSendMemoryUsage() const EXCLUSIVE_LOCKS_REQUIRED(!m_send_mutex);

    /** The session id, once the version packet has been received and
     *  verified — the other side very likely has the same keys as ours — and
     *  nullopt before. */
    std::optional<std::array<uint8_t, BIP324Cipher::SESSION_ID_LEN>> SessionID() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_recv_mutex);

private:
    // The receive states, after Core's RecvState without its v1 branches:
    // the other side's key message, then the garbage and its terminator,
    // then the version packet that authenticates the garbage, then
    // application packets.
    enum class RecvState : uint8_t {
        /** Waiting for the other side's key message: the ciphertext for an
         *  initiator, the encapsulation key for a responder. */
        KEY,
        /** Waiting for the garbage and its terminator. */
        GARB_GARBTERM,
        /** Waiting for the version packet, which may be a decoy to ignore. */
        VERSION,
        /** Waiting for an application packet. */
        APP,
        /** An application packet is available for GetReceivedMessage(). */
        APP_READY,
    };

    // The send states: the handshake bytes are being sent, or the ciphers
    // are up and packets can be sent.
    enum class SendState : uint8_t {
        HANDSHAKE,
        READY,
    };

    /** BIP 324 stipulates that the version packet's contents be empty, and
     *  that receivers ignore them. */
    static constexpr std::array<uint8_t, 0> VERSION_CONTENTS{};

    BIP324Cipher m_cipher;
    const bool m_initiating;
    const MessageStartChars m_magic;

    /** Lock for receive state. */
    mutable Mutex m_recv_mutex ACQUIRED_BEFORE(m_send_mutex);
    /** In {VERSION, APP}, the decrypted packet length, if the receive buffer
     *  holds at least the length descriptor. Unspecified otherwise. */
    uint32_t m_recv_len GUARDED_BY(m_recv_mutex){0};
    /** Receive buffer; its meaning is determined by the receive state. */
    std::vector<uint8_t> m_recv_buffer GUARDED_BY(m_recv_mutex);
    /** The associated data the next received packet is expected to
     *  authenticate — the garbage, for the version packet. */
    std::vector<uint8_t> m_recv_aad GUARDED_BY(m_recv_mutex);
    /** The decrypted contents of a packet, for GetReceivedMessage(). */
    std::vector<uint8_t> m_recv_decode_buffer GUARDED_BY(m_recv_mutex);
    RecvState m_recv_state GUARDED_BY(m_recv_mutex){RecvState::KEY};

    /** Lock for send state; the receive mutex is taken before it. */
    mutable Mutex m_send_mutex ACQUIRED_AFTER(m_recv_mutex);
    /** Send buffer; its meaning is determined by the send state. */
    std::vector<uint8_t> m_send_buffer GUARDED_BY(m_send_mutex);
    /** How many bytes of the send buffer have been sent. */
    uint32_t m_send_pos GUARDED_BY(m_send_mutex){0};
    /** The garbage we send, kept as the version packet's associated data
     *  until the version packet is built. */
    std::vector<uint8_t> m_send_garbage GUARDED_BY(m_send_mutex);
    /** The type of the message being sent. */
    std::string m_send_type GUARDED_BY(m_send_mutex);
    SendState m_send_state GUARDED_BY(m_send_mutex){SendState::HANDSHAKE};

    void SetReceiveState(RecvState recv_state) noexcept EXCLUSIVE_LOCKS_REQUIRED(m_recv_mutex);
    void SetSendState(SendState send_state) noexcept EXCLUSIVE_LOCKS_REQUIRED(m_send_mutex);
    /** Put the encapsulation key and the garbage in the send buffer, the
     *  initiator's first bytes. */
    void StartSendingHandshake() noexcept EXCLUSIVE_LOCKS_REQUIRED(m_send_mutex);
    /** Process the bytes in the receive buffer, while in the KEY state. */
    bool ProcessReceivedKeyBytes() noexcept EXCLUSIVE_LOCKS_REQUIRED(m_recv_mutex, !m_send_mutex);
    /** Process the bytes in the receive buffer, while in the GARB_GARBTERM
     *  state. */
    bool ProcessReceivedGarbageBytes() noexcept EXCLUSIVE_LOCKS_REQUIRED(m_recv_mutex);
    /** Process the bytes in the receive buffer, while in the VERSION or APP
     *  state. */
    bool ProcessReceivedPacketBytes() noexcept EXCLUSIVE_LOCKS_REQUIRED(m_recv_mutex);
    /** How many received bytes may be processed in one go. */
    size_t GetMaxBytesToProcess() noexcept EXCLUSIVE_LOCKS_REQUIRED(m_recv_mutex);
};

/**
 * One peer connection: the socket, the BIP 324 transport over it, and the
 * version/verack handshake. After Bitcoin Core's CNode and the send and
 * receive halves of its SocketHandler, minus the threads and the connection
 * manager — the caller drives Pump, and the connection is synchronous: one
 * call moves as much as the socket and the transport allow without blocking.
 *
 * The connection owns the socket and the transport. Pump reads the socket
 * into the transport and takes completed messages off it, runs the
 * version/verack handshake once the transport's keys are agreed, queues
 * outgoing messages through the transport, and writes the transport's bytes
 * to the socket. The handshake consumes the version and verack itself; the
 * messages after it wait in the receive queue for the caller, which reads
 * them once Connected is true.
 */
class Connection
{
public:
    /** A connection over a connected socket — `socket` the descriptor, which
     *  the connection sets non-blocking and closes — with the transport, the
     *  peer's address, and the version message we send. `initiating` says
     *  whether we dialled: the dialer sends its version first, as the
     *  Handshake says. */
    Connection(int socket, std::unique_ptr<Transport> transport, CAddress peer, bool initiating,
               CVersion our_version);
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    /** Move as much as the socket and the transport allow without blocking:
     *  socket bytes into the transport, completed messages off it, the
     *  handshake forward, queued messages through the transport, and the
     *  transport's bytes to the socket. False once the socket is closed or
     *  the transport has failed; the caller then drops the connection. */
    bool Pump();

    /** Queue a message to send. It goes out on a later Pump, through the
     *  transport, once the transport can carry it. */
    void Send(const ParsedMessage& message) { m_send.push_back(message); }

    /** The messages received after the handshake, in order, for the caller.
     *  The handshake consumes the version and verack itself. */
    const std::deque<ParsedMessage>& Received() const { return m_recv; }

    /** Take the messages received so far, leaving the queue empty — the
     *  connection manager drains each connection's queue into its own. */
    std::deque<ParsedMessage> TakeReceived()
    {
        std::deque<ParsedMessage> received;
        received.swap(m_recv);
        return received;
    }

    /** Whether the connection is still alive: false once the socket closed or
     *  the transport failed, and the manager drops it. */
    bool Alive() const noexcept { return m_alive; }

    /** The peer's address, and whether the version/verack handshake is up. */
    const CAddress& Peer() const { return m_peer; }
    bool Connected() const { return m_handshake.Connected(); }

private:
    /** One step of the version/verack exchange. The dialer's order is
     *  SEND_VERSION, RECEIVE_VERSION, SEND_VERACK, RECEIVE_VERACK; the
     *  answerer's is RECEIVE_VERSION, SEND_VERSION, SEND_VERACK,
     *  RECEIVE_VERACK — the answerer answers the dialer's version with its
     *  own and a verack. */
    enum class Action : uint8_t { SEND_VERSION, RECEIVE_VERSION, SEND_VERACK, RECEIVE_VERACK };

    /** The handshake's message channel over the connection's queues: Send
     *  queues a message, Receive takes the next received one. */
    struct HandshakeChannel
    {
        std::deque<ParsedMessage>& send;
        std::deque<ParsedMessage>& recv;

        void Send(const ParsedMessage& message) { send.push_back(message); }
        std::optional<ParsedMessage> Receive()
        {
            if (recv.empty()) return std::nullopt;
            ParsedMessage message = std::move(recv.front());
            recv.pop_front();
            return message;
        }
    };

    /** Run the handshake's next action, once the transport's keys are agreed
     *  and, for a receive, the message has arrived. */
    void AdvanceHandshake();
    /** Socket bytes into the transport, completed messages off it. False on
     *  a closed socket or a failed transport. */
    bool RecvFromSocket();
    /** Queued messages through the transport, and the transport's bytes to
     *  the socket. */
    void SendToSocket();

    int m_fd;
    std::unique_ptr<Transport> m_transport;
    CAddress m_peer;
    const bool m_initiating;
    Handshake m_handshake;
    std::vector<Action> m_actions;
    size_t m_action{0};
    std::deque<ParsedMessage> m_send;
    std::deque<ParsedMessage> m_recv;
    bool m_alive{true};
};

/**
 * The connection manager: it owns the node's peer connections, opens the
 * outbound ones to addresses, takes the inbound ones from a listening socket,
 * and pumps them all. After Bitcoin Core's CConnman, minus the threads, the
 * address manager and the message processor: the caller drives Pump, and the
 * connections the manager owns are the node's. The messages the connections
 * receive wait in the manager's queue, which TakeReceived hands to the caller;
 * the caller sends its own through the connections.
 */
class ConnectionManager
{
public:
    /** A manager over the given magic and the version message its connections
     *  send. */
    ConnectionManager(MessageStartChars magic, CVersion our_version)
        : m_magic{magic}, m_our_version{std::move(our_version)} {}

    /** Open an outbound connection to peer, as a dialer: the socket connects
     *  and the connection sends its version first. Null when the socket could
     *  not be made, the address has no socket form, or the connect failed. */
    Connection* OpenOutbound(const CService& peer);

    /** Accept the pending inbound connections from a listening socket, as an
     *  answerer, and return how many were taken. The socket is the caller's;
     *  it should be non-blocking, so accepting stops at the first empty one. */
    size_t AcceptInbound(int listen_socket);

    /** Pump every connection — socket bytes through the transports and the
     *  handshake forward — gathering the messages they received into the
     *  manager's queue, and dropping the connections whose sockets closed or
     *  transports failed. */
    void Pump();

    /** The messages the connections received, in order, for the caller. */
    const std::deque<ParsedMessage>& Received() const { return m_recv; }

    /** Take the messages received so far, leaving the queue empty. */
    std::deque<ParsedMessage> TakeReceived()
    {
        std::deque<ParsedMessage> received;
        received.swap(m_recv);
        return received;
    }

    /** How many connections the manager owns. */
    size_t Size() const noexcept { return m_connections.size(); }

    /** The connection at index, for the caller to send through and to check
     *  its handshake; null when the index is out of range. */
    Connection* At(size_t index) const
    {
        return index < m_connections.size() ? m_connections[index].get() : nullptr;
    }

private:
    MessageStartChars m_magic;
    CVersion m_our_version;
    std::vector<std::unique_ptr<Connection>> m_connections;
    std::deque<ParsedMessage> m_recv;
};

} // namespace flow::net

#endif // FLOWCOIN_NET_H
