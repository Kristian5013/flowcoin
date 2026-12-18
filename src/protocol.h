// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_PROTOCOL_H
#define FLOWCOIN_PROTOCOL_H

#include <crypto/sha3.h>
#include <kernel/chainparams.h>
#include <netaddress.h>
#include <serialize.h>
#include <util/time.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace flow::net {

/**
 * The service flags a peer advertises in its version message. After Bitcoin
 * Core's ServiceFlags. They are unauthenticated advertisements, so nothing
 * depends on a peer setting a flag it does not really support.
 */
enum ServiceFlags : uint64_t {
    NODE_NONE = 0,
    NODE_NETWORK = (1 << 0),          ///< Serves the complete block chain.
    NODE_BLOOM = (1 << 2),            ///< Handles bloom-filtered connections.
    NODE_WITNESS = (1 << 3),          ///< Sends and asks for witness data.
    NODE_COMPACT_FILTERS = (1 << 6),  ///< Serves BIP 157/158 block filters.
    NODE_NETWORK_LIMITED = (1 << 10), ///< Serves only the last 288 blocks (BIP 159).
    NODE_P2P_V2 = (1 << 11),          ///< Speaks the BIP 324 transport.
};

/**
 * A CService with what is known about it as a peer: when it was last seen and
 * what it advertises. The addrman stores these. After Bitcoin Core's CAddress,
 * with one serialisation format rather than Core's disk and network variants —
 * a new protocol has no pre-BIP155 file to read.
 */
class CAddress : public CService
{
    /** The epoch second a freshly learned address is stamped with, as Core's. */
    static constexpr std::chrono::seconds TIME_INIT{100000000};

public:
    CAddress() : CService{} {}
    CAddress(CService ipIn, ServiceFlags nServicesIn) : CService{ipIn}, nServices{nServicesIn} {}
    CAddress(CService ipIn, ServiceFlags nServicesIn, NodeSeconds time)
        : CService{ipIn}, nTime{time}, nServices{nServicesIn} {}

    /** When this peer was last seen. Always serialised. */
    NodeSeconds nTime{NodeSeconds::duration{TIME_INIT}};
    /** What the peer advertises. */
    ServiceFlags nServices{NODE_NONE};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        // The time as a whole second since the epoch, clamped to 32 bits the
        // way Core's lossy formatter does; then the services and the address.
        const uint64_t seconds = TicksSinceEpoch<std::chrono::seconds>(nTime);
        flow::Serialize(s, static_cast<uint32_t>(std::min(seconds, uint64_t{0xFFFFFFFF})));
        flow::Serialize(s, static_cast<uint64_t>(nServices));
        static_cast<const CService&>(*this).Serialize(s);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        uint32_t seconds;
        flow::Unserialize(s, seconds);
        nTime = NodeSeconds{std::chrono::seconds{seconds}};
        uint64_t services;
        flow::Unserialize(s, services);
        nServices = static_cast<ServiceFlags>(services);
        static_cast<CService&>(*this).Unserialize(s);
    }

    friend bool operator==(const CAddress& a, const CAddress& b)
    {
        return a.nTime == b.nTime && a.nServices == b.nServices
               && static_cast<const CService&>(a) == static_cast<const CService&>(b);
    }
};

/**
 * The header that starts every message on the wire: four magic bytes naming
 * the chain, a twelve-byte message type, the payload length, and a checksum
 * over the payload. After Bitcoin Core's CMessageHeader.
 */
class CMessageHeader
{
public:
    static constexpr size_t MESSAGE_START_SIZE = 4;
    static constexpr size_t MESSAGE_TYPE_SIZE = 12;
    static constexpr size_t MESSAGE_SIZE_SIZE = 4;
    static constexpr size_t CHECKSUM_SIZE = 4;
    static constexpr size_t MESSAGE_SIZE_OFFSET = MESSAGE_START_SIZE + MESSAGE_TYPE_SIZE;
    static constexpr size_t CHECKSUM_OFFSET = MESSAGE_SIZE_OFFSET + MESSAGE_SIZE_SIZE;
    static constexpr size_t HEADER_SIZE =
        MESSAGE_START_SIZE + MESSAGE_TYPE_SIZE + MESSAGE_SIZE_SIZE + CHECKSUM_SIZE;

    CMessageHeader() = default;

    /** A header for the given magic, message type and payload size. A type
     *  longer than MESSAGE_TYPE_SIZE is truncated to it. */
    CMessageHeader(MessageStartChars magic, std::string_view type, uint32_t size);

    /** The message type as a string, up to the first NUL. */
    std::string GetMessageType() const;

    /** Whether the message type is one this node knows. */
    bool IsMessageTypeValid() const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        flow::Serialize(s, pchMessageStart);
        for (const char c : m_msg_type)
            flow::Serialize(s, static_cast<uint8_t>(c));
        flow::Serialize(s, nMessageSize);
        for (const uint8_t b : pchChecksum)
            flow::Serialize(s, b);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        flow::Unserialize(s, pchMessageStart);
        for (char& c : m_msg_type) {
            uint8_t b{};
            flow::Unserialize(s, b);
            c = static_cast<char>(b);
        }
        flow::Unserialize(s, nMessageSize);
        for (uint8_t& b : pchChecksum)
            flow::Unserialize(s, b);
    }

    MessageStartChars pchMessageStart{};
    char m_msg_type[MESSAGE_TYPE_SIZE]{};
    uint32_t nMessageSize{std::numeric_limits<uint32_t>::max()};
    uint8_t pchChecksum[CHECKSUM_SIZE]{};
};

/** The protocol message types, after Bitcoin Core's NetMsgType. */
namespace NetMsgType
{
inline constexpr const char* VERSION{"version"};
inline constexpr const char* VERACK{"verack"};
inline constexpr const char* ADDR{"addr"};
inline constexpr const char* INV{"inv"};
inline constexpr const char* GETDATA{"getdata"};
inline constexpr const char* GETBLOCKS{"getblocks"};
inline constexpr const char* GETHEADERS{"getheaders"};
inline constexpr const char* HEADERS{"headers"};
inline constexpr const char* TX{"tx"};
inline constexpr const char* BLOCK{"block"};
inline constexpr const char* NOTFOUND{"notfound"};
inline constexpr const char* PING{"ping"};
inline constexpr const char* PONG{"pong"};
inline constexpr const char* GETADDR{"getaddr"};
inline constexpr const char* MEMPOOL{"mempool"};
inline constexpr const char* FEEFILTER{"feefilter"};
inline constexpr const char* SENDHEADERS{"sendheaders"};
inline constexpr const char* SENDCMPCT{"sendcmpct"};
inline constexpr const char* CMPCTBLOCK{"cmpctblock"};
inline constexpr const char* GETBLOCKTXN{"getblocktxn"};
inline constexpr const char* BLOCKTXN{"blocktxn"};
inline constexpr const char* MERKLEBLOCK{"merkleblock"};
inline constexpr const char* FILTERLOAD{"filterload"};
inline constexpr const char* FILTERADD{"filteradd"};
inline constexpr const char* FILTERCLEAR{"filterclear"};
} // namespace NetMsgType

/** The longest user agent a version message carries, as Core's MAX_SUBVERSION_LENGTH. */
inline constexpr size_t MAX_SUBVERSION_LENGTH{256};

/**
 * The version message a peer sends at the start of a connection: what it
 * speaks, when, from where, and how to reach it. After Bitcoin Core's version
 * message — the same fields in the same order, as Core's PushNodeVersion and
 * its handler send and read them, and the same fixed-width little-endian
 * integers, CompactSize user agent and one-byte relay flag, Core's bare
 * integers serializing that way. One deviation, FlowCoin's: the two addresses
 * are CAddress — the address step's encoding, carrying the time it was last
 * seen — where Core's version message sends the addresses without theirs.
 * Core's reading-side guards are kept: a negative time clamps to the epoch,
 * as Core's handler clamps it, and a user agent longer than
 * MAX_SUBVERSION_LENGTH throws, as Core's LIMITED_STRING does.
 */
class CVersion
{
public:
    /** The protocol version the sending peer speaks. */
    int32_t protover{0};
    /** The services the sending peer advertises. */
    uint64_t services{0};
    /** When the sending peer built this message. */
    NodeSeconds time{};
    /** The sending peer's view of the receiving peer's address. */
    CAddress addr_recv{};
    /** The sending peer's own address. */
    CAddress addr_from{};
    /** A nonce that detects a connection back to ourselves. */
    uint64_t nonce{0};
    /** The sending peer's user agent. */
    std::string user_agent;
    /** The sending peer's best known block height. */
    int32_t start_height{0};
    /** Whether the sending peer wants transactions relayed (BIP 37, as Core's fRelay). */
    bool relay{false};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        flow::Serialize(s, protover);
        flow::Serialize(s, services);
        flow::Serialize(s, TicksSinceEpoch<std::chrono::seconds>(time));
        addr_recv.Serialize(s);
        addr_from.Serialize(s);
        flow::Serialize(s, nonce);
        flow::Serialize(s, user_agent);
        flow::Serialize(s, start_height);
        flow::Serialize(s, relay);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        flow::Unserialize(s, protover);
        flow::Unserialize(s, services);
        int64_t seconds;
        flow::Unserialize(s, seconds);
        // A negative time clamps to the epoch, as Core's handler clamps it.
        if (seconds < 0) seconds = 0;
        time = NodeSeconds{std::chrono::seconds{seconds}};
        addr_recv.Unserialize(s);
        addr_from.Unserialize(s);
        flow::Unserialize(s, nonce);
        flow::Unserialize(s, user_agent);
        // A user agent longer than the limit throws, as Core's LIMITED_STRING does.
        if (user_agent.size() > MAX_SUBVERSION_LENGTH)
            throw DeserializeError{"user agent above MAX_SUBVERSION_LENGTH"};
        flow::Unserialize(s, start_height);
        flow::Unserialize(s, relay);
    }
};

/**
 * The 4-byte checksum a message header carries: the leading bytes of the
 * payload's cSHAKE256 under the "FLC/msg" domain separator, in place of Core's
 * leading bytes of a double SHA-256.
 */
std::array<uint8_t, CMessageHeader::CHECKSUM_SIZE> MessageChecksum(std::span<const uint8_t> payload);

/** One message read off the wire: its type and payload. */
struct ParsedMessage
{
    std::string type;
    std::vector<uint8_t> payload;
};

/** The wire bytes of one message: the header, the payload's checksum, and the
 *  payload. */
std::vector<uint8_t> FrameMessage(MessageStartChars magic, std::string_view type,
                                  std::span<const uint8_t> payload);

/**
 * Read one message off the wire. Returns nullopt when the buffer holds fewer
 * than a header plus the announced payload, when the magic does not match, or
 * when the checksum does not.
 */
std::optional<ParsedMessage> ParseMessage(MessageStartChars magic, std::span<const uint8_t> buf);

} // namespace flow::net

#endif // FLOWCOIN_PROTOCOL_H
