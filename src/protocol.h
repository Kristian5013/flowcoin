// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_PROTOCOL_H
#define FLOWCOIN_PROTOCOL_H

#include <netaddress.h>
#include <serialize.h>
#include <util/time.h>

#include <algorithm>
#include <cstdint>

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

} // namespace flow::net

#endif // FLOWCOIN_PROTOCOL_H
