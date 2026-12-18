// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_NETADDRESS_H
#define FLOWCOIN_NETADDRESS_H

#include <crypto/siphash.h>
#include <random.h>
#include <serialize.h>

#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ios>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace flow::net {

/**
 * A network type. An address may belong to more than one network — 10.0.0.1 is
 * both NET_UNROUTABLE and NET_IPV4 — so these stay sequential from 0 with
 * NET_MAX last, and the loops over them expect that. After Bitcoin Core's.
 */
enum Network {
    NET_UNROUTABLE = 0, ///< Not publicly routable on the global Internet.
    NET_IPV4,           ///< IPv4.
    NET_IPV6,           ///< IPv6.
    NET_ONION,          ///< A TORv3 address.
    NET_I2P,            ///< An I2P address.
    NET_CJDNS,          ///< A CJDNS address.
    NET_INTERNAL,       ///< The hash of a name or FQDN, which addrman uses for DNS seeds.
    NET_MAX,            ///< The number of NET_* constants.
};

/** The size of the address bytes of each network, in bytes. */
inline constexpr size_t ADDR_IPV4_SIZE = 4;
inline constexpr size_t ADDR_IPV6_SIZE = 16;
inline constexpr size_t ADDR_TORV3_SIZE = 32;
inline constexpr size_t ADDR_I2P_SIZE = 32;
inline constexpr size_t ADDR_CJDNS_SIZE = 16;
inline constexpr size_t ADDR_INTERNAL_SIZE = 10;

/** The prefix an IPv4 address carries when it is wrapped in an IPv6 address. */
inline constexpr std::array<uint8_t, 12> IPV4_IN_IPV6_PREFIX{
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF};

/** The prefix an "internal" address carries when it is wrapped in IPv6. */
inline constexpr std::array<uint8_t, 6> INTERNAL_IN_IPV6_PREFIX{
    0xFD, 0x6B, 0x88, 0xC0, 0x87, 0x24 // 0xFD + sha256("bitcoin")[0:5].
};

/** Every CJDNS address starts with this byte. */
inline constexpr uint8_t CJDNS_PREFIX{0xFC};

/** The base32 of an address, as a torv3 onion address spells it. */
std::string OnionToString(std::span<const uint8_t> addr);

/**
 * A network address. After Bitcoin Core's CNetAddr, with two changes that suit
 * a new protocol: the address bytes are a std::vector rather than a prevector,
 * and serialisation is BIP155 only — there is no pre-BIP155 file to read, so
 * the legacy fixed-width encoding and the stream-parameter machinery that
 * selects between the two are gone.
 */
class CNetAddr
{
protected:
    /** The address bytes, in network byte order for IPv4 and IPv6. The default
     *  constructor fills it with the unspecified IPv6 address ::/128, which is
     *  !IsValid(), as Core's pre-filled prevector does. */
    std::vector<uint8_t> m_addr;
    /** The network this address belongs to. */
    Network m_net{NET_IPV6};
    /** The scope id of a scoped or link-local IPv6 address (RFC 4007). */
    uint32_t m_scope_id{0};

public:
    /** The unspecified IPv6 address ::/128, which is !IsValid(), as Core's
     *  default CNetAddr is. */
    CNetAddr() : m_addr(ADDR_IPV6_SIZE, 0x0) {}

    /** Set from an IPv4 address. */
    explicit CNetAddr(const struct in_addr& ipv4Addr);
    /** Set from an IPv6 address, wrapped through the legacy encoding. */
    CNetAddr(const struct in6_addr& ipv6Addr, uint32_t scope = 0);

    void SetIP(const CNetAddr& ip);

    /**
     * Set from a legacy IPv6 address, which may be a normal IPv6 address or
     * another address (IPv4, internal) disguised as IPv6.
     */
    void SetLegacyIPv6(std::span<const uint8_t> ipv6);

    /** Set to the "internal" address that represents a name or FQDN. */
    bool SetInternal(const std::string& name);

    /** Parse a Tor or I2P address and set this object to it. */
    bool SetSpecial(std::string_view addr);

    [[nodiscard]] bool IsIPv4() const { return m_net == NET_IPV4; }
    [[nodiscard]] bool IsIPv6() const { return m_net == NET_IPV6; }
    [[nodiscard]] bool IsTor() const { return m_net == NET_ONION; }
    [[nodiscard]] bool IsI2P() const { return m_net == NET_I2P; }
    [[nodiscard]] bool IsCJDNS() const { return m_net == NET_CJDNS; }
    [[nodiscard]] bool HasCJDNSPrefix() const { return !m_addr.empty() && m_addr[0] == CJDNS_PREFIX; }
    [[nodiscard]] bool IsRFC1918() const;
    [[nodiscard]] bool IsRFC2544() const;
    [[nodiscard]] bool IsRFC6598() const;
    [[nodiscard]] bool IsRFC5737() const;
    [[nodiscard]] bool IsRFC3849() const;
    [[nodiscard]] bool IsRFC9637() const;
    [[nodiscard]] bool IsRFC3927() const;
    [[nodiscard]] bool IsRFC3964() const;
    [[nodiscard]] bool IsRFC4193() const;
    [[nodiscard]] bool IsRFC4380() const;
    [[nodiscard]] bool IsRFC4843() const;
    [[nodiscard]] bool IsRFC7343() const;
    [[nodiscard]] bool IsRFC4862() const;
    [[nodiscard]] bool IsRFC6052() const;
    [[nodiscard]] bool IsRFC6145() const;
    [[nodiscard]] bool IsHeNet() const;
    [[nodiscard]] bool IsLocal() const;
    [[nodiscard]] bool IsRoutable() const;
    [[nodiscard]] bool IsInternal() const { return m_net == NET_INTERNAL; }
    [[nodiscard]] bool IsValid() const;
    [[nodiscard]] bool IsPrivacyNet() const { return IsTor() || IsI2P(); }
    [[nodiscard]] bool IsRelayable() const
    {
        return IsIPv4() || IsIPv6() || IsTor() || IsI2P() || IsCJDNS();
    }

    [[nodiscard]] Network GetNetwork() const;
    [[nodiscard]] std::string ToStringAddr() const;
    bool GetInAddr(struct in_addr* pipv4Addr) const;
    bool GetIn6Addr(struct in6_addr* pipv6Addr) const;
    [[nodiscard]] Network GetNetClass() const;
    [[nodiscard]] uint32_t GetLinkedIPv4() const;
    [[nodiscard]] bool HasLinkedIPv4() const;
    std::vector<unsigned char> GetAddrBytes() const;
    /** A metric for how reachable this address is from a given partner. */
    int GetReachabilityFrom(const CNetAddr& paddrPartner) const;

    friend bool operator==(const CNetAddr& a, const CNetAddr& b);
    friend bool operator<(const CNetAddr& a, const CNetAddr& b);

    /** The BIP155 network ids this software recognises. */
    enum class BIP155Network : uint8_t {
        IPV4 = 1,
        IPV6 = 2,
        TORV3 = 4,
        I2P = 5,
        CJDNS = 6,
    };

    /** BIP155: the network id as one byte, then the address bytes prefixed
     *  with their count. */
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        if (IsInternal()) {
            // An internal address is not a BIP155 network; store it wrapped in
            // IPv6 with the internal prefix, the way a DNS-seed address goes.
            std::vector<uint8_t> wrapped;
            wrapped.reserve(ADDR_IPV6_SIZE);
            wrapped.insert(wrapped.end(), INTERNAL_IN_IPV6_PREFIX.begin(), INTERNAL_IN_IPV6_PREFIX.end());
            wrapped.insert(wrapped.end(), m_addr.begin(), m_addr.end());
            flow::Serialize(s, static_cast<uint8_t>(BIP155Network::IPV6));
            flow::Serialize(s, wrapped);
            return;
        }
        flow::Serialize(s, static_cast<uint8_t>(GetBIP155Network()));
        flow::Serialize(s, m_addr);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        uint8_t net;
        flow::Unserialize(s, net);
        flow::Unserialize(s, m_addr);
        m_scope_id = 0;
        // An unknown network id, perhaps from the future, leaves the address
        // invalid rather than throwing, so a stream of addresses keeps reading.
        if (!SetNetFromBIP155Network(net, m_addr.size())) {
            m_net = NET_IPV6;
            m_addr.assign(ADDR_IPV6_SIZE, 0x0);
            return;
        }
        if (m_net != NET_IPV6) return;
        // An IPv6 address may carry an internal, IPv4 or torv2 address wrapped
        // in a known prefix; recognise the ones that came from disk.
        if (HasPrefix(m_addr, INTERNAL_IN_IPV6_PREFIX)) {
            m_net = NET_INTERNAL;
            m_addr.erase(m_addr.begin(), m_addr.begin() + static_cast<long>(INTERNAL_IN_IPV6_PREFIX.size()));
            return;
        }
        if (!HasPrefix(m_addr, IPV4_IN_IPV6_PREFIX)) return;
        // IPv4 wrapped in IPv6 is not valid in BIP155; leave it !IsValid().
        m_net = NET_IPV6;
        m_addr.assign(ADDR_IPV6_SIZE, 0x0);
    }

    friend class CSubNet;

private:
    [[nodiscard]] BIP155Network GetBIP155Network() const;
    /** Set m_net from a BIP155 network id and an address size; false if the id
     *  is unknown, and throws if a known id carries the wrong size. */
    bool SetNetFromBIP155Network(uint8_t possible_bip155_net, size_t address_size);
    bool SetTor(std::string_view addr);
    bool SetI2P(std::string_view addr);

    static bool HasPrefix(std::span<const uint8_t> addr, std::span<const uint8_t> prefix)
    {
        return addr.size() >= prefix.size()
               && std::equal(prefix.begin(), prefix.end(), addr.begin());
    }
};

/**
 * An IPv4 or IPv6 subnet: a base address and a netmask. After Bitcoin Core's
 * CSubNet.
 */
class CSubNet
{
protected:
    CNetAddr network;
    uint8_t netmask[16];
    bool valid;

public:
    CSubNet();
    CSubNet(const CNetAddr& addr, uint8_t mask);
    CSubNet(const CNetAddr& addr, const CNetAddr& mask);
    explicit CSubNet(const CNetAddr& addr);

    bool Match(const CNetAddr& addr) const;
    std::string ToString() const;
    bool IsValid() const;

    friend bool operator==(const CSubNet& a, const CSubNet& b);
    friend bool operator<(const CSubNet& a, const CSubNet& b);
};

/** A network address combined with a TCP port. After Bitcoin Core's CService. */
class CService : public CNetAddr
{
protected:
    uint16_t port; // host order

public:
    CService() : port(0) {}
    CService(const CNetAddr& ip, uint16_t portIn) : CNetAddr(ip), port(portIn) {}
    CService(const struct in_addr& ipv4Addr, uint16_t portIn) : CNetAddr(ipv4Addr), port(portIn) {}
    CService(const struct in6_addr& ipv6Addr, uint16_t portIn) : CNetAddr(ipv6Addr), port(portIn) {}

    [[nodiscard]] uint16_t GetPort() const { return port; }
    bool GetSockAddr(struct sockaddr* paddr, socklen_t* addrlen) const;
    bool SetSockAddr(const struct sockaddr* paddr, socklen_t addrlen);
    [[nodiscard]] sa_family_t GetSAFamily() const;
    std::vector<unsigned char> GetKey() const;
    std::string ToStringAddrPort() const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        static_cast<const CNetAddr&>(*this).Serialize(s);
        flow::Serialize(s, port);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        static_cast<CNetAddr&>(*this).Unserialize(s);
        flow::Unserialize(s, port);
    }

    friend bool operator==(const CService& a, const CService& b);
    friend bool operator<(const CService& a, const CService& b);

    friend class CServiceHash;
};

/** Hashes a CService by its network, port and address bytes, salted per
 *  instance so an adversary cannot predict the bucket order. */
class CServiceHash
{
public:
    CServiceHash()
        : m_salt_k0{FastRandomContext().Rand64()},
          m_salt_k1{FastRandomContext().Rand64()}
    {
    }
    CServiceHash(uint64_t salt_k0, uint64_t salt_k1) : m_salt_k0{salt_k0}, m_salt_k1{salt_k1} {}

    size_t operator()(const CService& a) const noexcept
    {
        crypto::SipHasher hasher(m_salt_k0, m_salt_k1);
        hasher.Write(static_cast<uint64_t>(a.m_net));
        hasher.Write(static_cast<uint64_t>(a.port));
        hasher.Write(a.m_addr);
        return static_cast<size_t>(hasher.Finalize());
    }

private:
    const uint64_t m_salt_k0;
    const uint64_t m_salt_k1;
};

} // namespace flow::net

#endif // FLOWCOIN_NETADDRESS_H
