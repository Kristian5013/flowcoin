// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <protocol.h>

#include <crypto/sha3.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace flow::net {
namespace {

/** Collects the bytes a writer serialises into a vector. */
struct VectorSink
{
    std::vector<uint8_t>& out;
    void write(std::span<const uint8_t> bytes) { out.insert(out.end(), bytes.begin(), bytes.end()); }
};

/** Reads the bytes a reader deserialises back out of a buffer. */
struct SpanSource
{
    std::span<const uint8_t> in;
    size_t pos{0};
    void read(std::span<uint8_t> out)
    {
        for (size_t i = 0; i < out.size(); ++i)
            out[i] = in[pos++];
    }
};

} // namespace

CMessageHeader::CMessageHeader(MessageStartChars magic, std::string_view type, uint32_t size)
    : pchMessageStart{magic}, nMessageSize{size}
{
    const size_t n = std::min(type.size(), MESSAGE_TYPE_SIZE);
    std::copy_n(type.begin(), n, m_msg_type);
}

std::string CMessageHeader::GetMessageType() const
{
    std::string result;
    for (const char c : m_msg_type) {
        if (c == '\0')
            break;
        result.push_back(c);
    }
    return result;
}

bool CMessageHeader::IsMessageTypeValid() const
{
    static constexpr std::array<std::string_view, 25> kAllTypes{
        NetMsgType::VERSION,    NetMsgType::VERACK,   NetMsgType::ADDR,      NetMsgType::INV,
        NetMsgType::GETDATA,    NetMsgType::GETBLOCKS, NetMsgType::GETHEADERS, NetMsgType::HEADERS,
        NetMsgType::TX,         NetMsgType::BLOCK,    NetMsgType::NOTFOUND,  NetMsgType::PING,
        NetMsgType::PONG,       NetMsgType::GETADDR,  NetMsgType::MEMPOOL,   NetMsgType::FEEFILTER,
        NetMsgType::SENDHEADERS, NetMsgType::SENDCMPCT, NetMsgType::CMPCTBLOCK,
        NetMsgType::GETBLOCKTXN, NetMsgType::BLOCKTXN, NetMsgType::MERKLEBLOCK,
        NetMsgType::FILTERLOAD, NetMsgType::FILTERADD, NetMsgType::FILTERCLEAR};
    const std::string type{GetMessageType()};
    return std::any_of(kAllTypes.begin(), kAllTypes.end(),
                       [type](std::string_view known) { return known == type; });
}

std::array<uint8_t, CMessageHeader::CHECKSUM_SIZE> MessageChecksum(std::span<const uint8_t> payload)
{
    crypto::CSHAKE256 hasher{"FLC/msg"};
    hasher.Write(payload);
    std::array<uint8_t, 32> out{};
    hasher.Squeeze(out);
    std::array<uint8_t, CMessageHeader::CHECKSUM_SIZE> checksum{};
    std::copy_n(out.begin(), CMessageHeader::CHECKSUM_SIZE, checksum.begin());
    return checksum;
}

std::vector<uint8_t> FrameMessage(MessageStartChars magic, std::string_view type,
                                  std::span<const uint8_t> payload)
{
    CMessageHeader header{magic, type, static_cast<uint32_t>(payload.size())};
    const std::array<uint8_t, CMessageHeader::CHECKSUM_SIZE> checksum{MessageChecksum(payload)};
    std::copy_n(checksum.begin(), checksum.size(), std::begin(header.pchChecksum));

    std::vector<uint8_t> result;
    VectorSink sink{result};
    header.Serialize(sink);
    result.insert(result.end(), payload.begin(), payload.end());
    return result;
}

std::optional<ParsedMessage> ParseMessage(MessageStartChars magic, std::span<const uint8_t> buf)
{
    if (buf.size() < CMessageHeader::HEADER_SIZE)
        return std::nullopt;

    SpanSource source{buf, 0};
    CMessageHeader header;
    header.Unserialize(source);

    if (header.pchMessageStart != magic)
        return std::nullopt;
    if (buf.size() < CMessageHeader::HEADER_SIZE + header.nMessageSize)
        return std::nullopt;

    const std::span<const uint8_t> payload{
        buf.subspan(CMessageHeader::HEADER_SIZE, header.nMessageSize)};
    const std::array<uint8_t, CMessageHeader::CHECKSUM_SIZE> expected{MessageChecksum(payload)};
    std::array<uint8_t, CMessageHeader::CHECKSUM_SIZE> got{};
    std::copy_n(std::begin(header.pchChecksum), CMessageHeader::CHECKSUM_SIZE, got.begin());
    if (expected != got)
        return std::nullopt;

    ParsedMessage message;
    message.type = header.GetMessageType();
    message.payload.assign(payload.begin(), payload.end());
    return message;
}

} // namespace flow::net
