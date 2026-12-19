// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <netaddress.h>

#include <crypto/common.h>
#include <crypto/sha3.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <format>
#include <ios>
#include <iterator>
#include <string>
#include <string_view>
#include <tuple>

namespace flow::net {

namespace {

std::string ToLower(std::string_view s)
{
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string IPv4ToString(std::span<const uint8_t> a)
{
    return std::format("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
}

uint16_t ReadBE16(const uint8_t* ptr)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(ptr[0]) << 8) | ptr[1]);
}

// An IPv6 address in text, with the longest run of zero groups compressed to
// "::" as RFC 5952 recommends.
std::string IPv6ToString(std::span<const uint8_t> a, uint32_t scope_id)
{
    std::array<uint16_t, 8> groups{};
    for (size_t i = 0; i < groups.size(); ++i) groups[i] = ReadBE16(a.data() + 2 * i);

    struct ZeroSpan {
        size_t start_index{0};
        size_t len{0};
    };
    ZeroSpan longest{}, current{};
    for (size_t i = 0; i < groups.size(); ++i) {
        if (groups[i] != 0) {
            current = {i + 1, 0};
            continue;
        }
        current.len += 1;
        if (current.len > longest.len) longest = current;
    }

    std::string r;
    r.reserve(39);
    for (size_t i = 0; i < groups.size(); ++i) {
        if (longest.len >= 2 && i >= longest.start_index && i < longest.start_index + longest.len) {
            if (i == longest.start_index) r += "::";
            continue;
        }
        r += std::format("{}{:x}", (r.empty() || r.back() == ':') ? "" : ":", groups[i]);
    }
    if (scope_id != 0) r += std::format("%{}", scope_id);
    return r;
}

// The number of one bits in a subnet-mask byte, or -1 if it is not a mask byte.
int NetmaskBits(uint8_t x)
{
    switch (x) {
    case 0x00: return 0;
    case 0x80: return 1;
    case 0xC0: return 2;
    case 0xE0: return 3;
    case 0xF0: return 4;
    case 0xF8: return 5;
    case 0xFC: return 6;
    case 0xFE: return 7;
    case 0xFF: return 8;
    default: return -1;
    }
}

} // namespace

namespace torv3 {
// https://gitlab.torproject.org/tpo/core/torspec/-/tree/main/spec/rend-spec
constexpr size_t CHECKSUM_LEN = 2;
const uint8_t VERSION = 3;
constexpr size_t TOTAL_LEN = ADDR_TORV3_SIZE + CHECKSUM_LEN + 1;

// TORv3 CHECKSUM = SHA3_256(".onion checksum" | PUBKEY | VERSION)[:2].
void Checksum(std::span<const uint8_t> addr_pubkey, uint8_t (&checksum)[CHECKSUM_LEN])
{
    static constexpr std::string_view PREFIX = ".onion checksum";
    crypto::SHA3_256 hasher;
    hasher.Write(StringBytes(PREFIX));
    hasher.Write(addr_pubkey);
    uint8_t version = VERSION;
    hasher.Write(std::span<const uint8_t>(&version, 1));
    std::array<uint8_t, crypto::SHA3_256::OUTPUT_SIZE> full{};
    hasher.Finalize(full);
    std::copy(full.begin(), full.begin() + CHECKSUM_LEN, checksum);
}

} // namespace torv3

CNetAddr::BIP155Network CNetAddr::GetBIP155Network() const
{
    switch (m_net) {
    case NET_IPV4: return BIP155Network::IPV4;
    case NET_IPV6: return BIP155Network::IPV6;
    case NET_ONION: return BIP155Network::TORV3;
    case NET_I2P: return BIP155Network::I2P;
    case NET_CJDNS: return BIP155Network::CJDNS;
    case NET_INTERNAL:
    case NET_UNROUTABLE:
    case NET_MAX:
        break; // never set to these
    }
    throw std::ios_base::failure("GetBIP155Network on a non-BIP155 network");
}

bool CNetAddr::SetNetFromBIP155Network(uint8_t possible_bip155_net, size_t address_size)
{
    auto size_of = [&](auto expected) {
        if (address_size == expected) return true;
        throw std::ios_base::failure(std::format("BIP155 address with length {} (should be {})", address_size,
                                                 static_cast<size_t>(expected)));
    };
    switch (static_cast<CNetAddr::BIP155Network>(possible_bip155_net)) {
    case BIP155Network::IPV4:
        m_net = NET_IPV4;
        return size_of(ADDR_IPV4_SIZE);
    case BIP155Network::IPV6:
        m_net = NET_IPV6;
        return size_of(ADDR_IPV6_SIZE);
    case BIP155Network::TORV3:
        m_net = NET_ONION;
        return size_of(ADDR_TORV3_SIZE);
    case BIP155Network::I2P:
        m_net = NET_I2P;
        return size_of(ADDR_I2P_SIZE);
    case BIP155Network::CJDNS:
        m_net = NET_CJDNS;
        return size_of(ADDR_CJDNS_SIZE);
    }
    // An unknown network id, perhaps from the future: dropped, not thrown.
    return false;
}

CNetAddr::CNetAddr(const struct in_addr& ipv4Addr)
{
    m_net = NET_IPV4;
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(&ipv4Addr);
    m_addr.assign(ptr, ptr + ADDR_IPV4_SIZE);
}

CNetAddr::CNetAddr(const struct in6_addr& ipv6Addr, const uint32_t scope)
{
    SetLegacyIPv6({reinterpret_cast<const uint8_t*>(&ipv6Addr), sizeof(ipv6Addr)});
    m_scope_id = scope;
}

void CNetAddr::SetIP(const CNetAddr& ipIn)
{
    m_net = ipIn.m_net;
    m_addr = ipIn.m_addr;
    m_scope_id = ipIn.m_scope_id;
}

void CNetAddr::SetLegacyIPv6(std::span<const uint8_t> ipv6)
{
    size_t skip{0};
    if (HasPrefix(ipv6, IPV4_IN_IPV6_PREFIX)) {
        m_net = NET_IPV4;
        skip = IPV4_IN_IPV6_PREFIX.size();
    } else if (HasPrefix(ipv6, INTERNAL_IN_IPV6_PREFIX)) {
        m_net = NET_INTERNAL;
        skip = INTERNAL_IN_IPV6_PREFIX.size();
    } else {
        m_net = NET_IPV6;
    }
    m_addr.assign(ipv6.begin() + static_cast<long>(skip), ipv6.end());
}

bool CNetAddr::SetInternal(const std::string& name)
{
    if (name.empty()) return false;
    m_net = NET_INTERNAL;
    std::array<uint8_t, crypto::SHA3_256::OUTPUT_SIZE> hash{};
    crypto::SHA3_256 hasher;
    hasher.Write(StringBytes(name));
    hasher.Finalize(hash);
    m_addr.assign(hash.begin(), hash.begin() + static_cast<long>(ADDR_INTERNAL_SIZE));
    return true;
}

bool CNetAddr::SetSpecial(std::string_view addr)
{
    if (addr.find('\0') != std::string_view::npos) return false;
    return SetTor(addr) || SetI2P(addr);
}

bool CNetAddr::SetTor(std::string_view addr)
{
    static constexpr std::string_view SUFFIX{".onion"};
    if (addr.size() < SUFFIX.size() || ToLower(addr.substr(addr.size() - SUFFIX.size())) != SUFFIX) return false;
    addr.remove_suffix(SUFFIX.size());
    auto input = DecodeBase32(addr);
    if (!input || input->size() != torv3::TOTAL_LEN) return false;

    std::span<const uint8_t> pubkey{input->data(), ADDR_TORV3_SIZE};
    std::span<const uint8_t> checksum{input->data() + ADDR_TORV3_SIZE, torv3::CHECKSUM_LEN};
    if (input->at(ADDR_TORV3_SIZE + torv3::CHECKSUM_LEN) != torv3::VERSION) return false;
    uint8_t calculated[torv3::CHECKSUM_LEN];
    torv3::Checksum(pubkey, calculated);
    if (!std::equal(checksum.begin(), checksum.end(), calculated)) return false;

    m_net = NET_ONION;
    m_addr.assign(pubkey.begin(), pubkey.end());
    return true;
}

bool CNetAddr::SetI2P(std::string_view addr)
{
    // An I2P address is 52 base32 characters plus ".b32.i2p".
    static constexpr size_t B32_LEN = 52;
    static constexpr std::string_view SUFFIX{".b32.i2p"};
    if (addr.size() != B32_LEN + SUFFIX.size() || ToLower(addr.substr(B32_LEN)) != SUFFIX) return false;

    const std::string b32_padded{addr.substr(0, B32_LEN)};
    auto address_bytes = DecodeBase32(b32_padded + "====");
    if (!address_bytes || address_bytes->size() != ADDR_I2P_SIZE) return false;

    m_net = NET_I2P;
    m_addr.assign(address_bytes->begin(), address_bytes->end());
    return true;
}

bool CNetAddr::IsRFC1918() const
{
    return IsIPv4() && (m_addr[0] == 10 || (m_addr[0] == 192 && m_addr[1] == 168) ||
                        (m_addr[0] == 172 && m_addr[1] >= 16 && m_addr[1] <= 31));
}
bool CNetAddr::IsRFC2544() const { return IsIPv4() && m_addr[0] == 198 && (m_addr[1] == 18 || m_addr[1] == 19); }
bool CNetAddr::IsRFC6598() const { return IsIPv4() && m_addr[0] == 100 && m_addr[1] >= 64 && m_addr[1] <= 127; }
bool CNetAddr::IsRFC3927() const
{
    return IsIPv4() && m_addr[0] == 169 && m_addr[1] == 254;
}
bool CNetAddr::IsRFC5737() const
{
    return IsIPv4() && ((m_addr[0] == 192 && m_addr[1] == 0 && m_addr[2] == 2) ||
                        (m_addr[0] == 198 && m_addr[1] == 51 && m_addr[2] == 100) ||
                        (m_addr[0] == 203 && m_addr[1] == 0 && m_addr[2] == 113));
}
bool CNetAddr::IsRFC3849() const
{
    return IsIPv6() && m_addr[0] == 0x20 && m_addr[1] == 0x01 && m_addr[2] == 0x0D && m_addr[3] == 0xB8;
}
bool CNetAddr::IsRFC9637() const
{
    return IsIPv6() && m_addr[0] == 0x3F && m_addr[1] == 0xFF && (m_addr[2] & 0xF0) == 0x00;
}
bool CNetAddr::IsRFC3964() const { return IsIPv6() && m_addr[0] == 0x20 && m_addr[1] == 0x02; }
bool CNetAddr::IsRFC6052() const
{
    // Well-known prefix 64:ff:9b::/96, all twelve bytes, as Core's.
    return IsIPv6() && m_addr[0] == 0x00 && m_addr[1] == 0x64 && m_addr[2] == 0xFF && m_addr[3] == 0x9B &&
           m_addr[4] == 0x00 && m_addr[5] == 0x00 && m_addr[6] == 0x00 && m_addr[7] == 0x00 &&
           m_addr[8] == 0x00 && m_addr[9] == 0x00 && m_addr[10] == 0x00 && m_addr[11] == 0x00;
}
bool CNetAddr::IsRFC4380() const
{
    return IsIPv6() && m_addr[0] == 0x20 && m_addr[1] == 0x01 && m_addr[2] == 0x00 && m_addr[3] == 0x00;
}
bool CNetAddr::IsRFC4862() const
{
    // Link-local FE80::/64, all eight bytes, as Core's: FE80:1:: is not
    // link-local and stays routable.
    return IsIPv6() && m_addr[0] == 0xFE && m_addr[1] == 0x80 && m_addr[2] == 0x00 && m_addr[3] == 0x00 &&
           m_addr[4] == 0x00 && m_addr[5] == 0x00 && m_addr[6] == 0x00 && m_addr[7] == 0x00;
}
bool CNetAddr::IsRFC4193() const { return IsIPv6() && (m_addr[0] & 0xFE) == 0xFC; }
bool CNetAddr::IsRFC6145() const
{
    return IsIPv6() && m_addr[0] == 0x00 && m_addr[1] == 0x00 && m_addr[2] == 0x00 && m_addr[3] == 0x00 &&
           m_addr[4] == 0x00 && m_addr[5] == 0x00 && m_addr[6] == 0x00 && m_addr[7] == 0x00 && m_addr[8] == 0xFF &&
           m_addr[9] == 0xFF && m_addr[10] == 0x00 && m_addr[11] == 0x00;
}
bool CNetAddr::IsRFC4843() const
{
    return IsIPv6() && m_addr[0] == 0x20 && m_addr[1] == 0x01 && m_addr[2] == 0x00 && (m_addr[3] & 0xF0) == 0x10;
}
bool CNetAddr::IsRFC7343() const
{
    return IsIPv6() && m_addr[0] == 0x20 && m_addr[1] == 0x01 && m_addr[2] == 0x00 && (m_addr[3] & 0xF0) == 0x20;
}
bool CNetAddr::IsHeNet() const
{
    return IsIPv6() && m_addr[0] == 0x20 && m_addr[1] == 0x01 && m_addr[2] == 0x04 && m_addr[3] == 0x70;
}

bool CNetAddr::IsLocal() const
{
    if (IsIPv4() && (m_addr[0] == 127 || m_addr[0] == 0)) return true;
    if (IsIPv6()) {
        static constexpr uint8_t LOCAL[ADDR_IPV6_SIZE] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        if (std::equal(m_addr.begin(), m_addr.end(), LOCAL)) return true;
    }
    return false;
}

bool CNetAddr::IsValid() const
{
    if (IsIPv6()) {
        static constexpr uint8_t NONE[ADDR_IPV6_SIZE] = {};
        if (std::equal(m_addr.begin(), m_addr.end(), NONE)) return false;
    }
    if (IsCJDNS() && !HasCJDNSPrefix()) return false;
    if (IsRFC3849() || IsRFC9637()) return false;
    if (IsInternal()) return false;
    if (IsIPv4()) {
        const uint32_t addr = crypto::ReadBE32(m_addr.data());
        if (addr == 0 || addr == 0xFFFFFFFF) return false; // INADDR_ANY / INADDR_NONE
    }
    return true;
}

bool CNetAddr::IsRoutable() const
{
    return IsValid() && !(IsRFC1918() || IsRFC2544() || IsRFC3927() || IsRFC4862() || IsRFC6598() || IsRFC5737() ||
                          IsRFC4193() || IsRFC4843() || IsRFC7343() || IsLocal() || IsInternal());
}

Network CNetAddr::GetNetwork() const
{
    if (IsInternal()) return NET_INTERNAL;
    if (!IsRoutable()) return NET_UNROUTABLE;
    return m_net;
}

std::string OnionToString(std::span<const uint8_t> addr)
{
    uint8_t checksum[torv3::CHECKSUM_LEN];
    torv3::Checksum(addr, checksum);
    // TORv3 onion_address = base32(PUBKEY | CHECKSUM | VERSION) + ".onion".
    std::vector<uint8_t> address(addr.begin(), addr.end());
    address.insert(address.end(), checksum, checksum + torv3::CHECKSUM_LEN);
    address.push_back(torv3::VERSION);
    return EncodeBase32(address) + ".onion";
}

std::string CNetAddr::ToStringAddr() const
{
    switch (m_net) {
    case NET_IPV4: return IPv4ToString(m_addr);
    case NET_IPV6: return IPv6ToString(m_addr, m_scope_id);
    case NET_ONION: return OnionToString(m_addr);
    case NET_I2P: return EncodeBase32(m_addr, false) + ".b32.i2p";
    case NET_CJDNS: return IPv6ToString(m_addr, 0);
    case NET_INTERNAL: return EncodeBase32(m_addr) + ".internal";
    case NET_UNROUTABLE:
    case NET_MAX: break;
    }
    throw std::ios_base::failure("ToStringAddr on an unset network");
}

bool operator==(const CNetAddr& a, const CNetAddr& b)
{
    return a.m_net == b.m_net && a.m_addr == b.m_addr;
}

bool operator<(const CNetAddr& a, const CNetAddr& b)
{
    return std::tie(a.m_net, a.m_addr) < std::tie(b.m_net, b.m_addr);
}

bool CNetAddr::GetInAddr(struct in_addr* pipv4Addr) const
{
    if (!IsIPv4()) return false;
    std::memcpy(pipv4Addr, m_addr.data(), m_addr.size());
    return true;
}

bool CNetAddr::GetIn6Addr(struct in6_addr* pipv6Addr) const
{
    if (!IsIPv6() && !IsCJDNS()) return false;
    std::memcpy(pipv6Addr, m_addr.data(), m_addr.size());
    return true;
}

bool CNetAddr::HasLinkedIPv4() const
{
    return IsRoutable() && (IsIPv4() || IsRFC6145() || IsRFC6052() || IsRFC3964() || IsRFC4380());
}

uint32_t CNetAddr::GetLinkedIPv4() const
{
    if (IsIPv4()) return crypto::ReadBE32(m_addr.data());
    if (IsRFC6052() || IsRFC6145())
        return crypto::ReadBE32(m_addr.data() + (m_addr.size() - ADDR_IPV4_SIZE)); // mapped / SIIT translated
    if (IsRFC3964()) return crypto::ReadBE32(m_addr.data() + 2); // 6to4 tunneled
    if (IsRFC4380()) return ~crypto::ReadBE32(m_addr.data() + (m_addr.size() - ADDR_IPV4_SIZE)); // Teredo, bitflipped
    throw std::ios_base::failure("GetLinkedIPv4 on an address without a linked IPv4");
}

Network CNetAddr::GetNetClass() const
{
    if (IsInternal()) return NET_INTERNAL;
    if (!IsRoutable()) return NET_UNROUTABLE;
    if (HasLinkedIPv4()) return NET_IPV4;
    return m_net;
}

std::vector<unsigned char> CNetAddr::GetAddrBytes() const
{
    return {m_addr.begin(), m_addr.end()};
}

// private extensions to enum Network, only returned by GetExtNetwork and only
// used in GetReachabilityFrom.
static const int NET_TEREDO = NET_MAX;

static int GetExtNetwork(const CNetAddr& addr)
{
    if (addr.IsRFC4380()) return NET_TEREDO;
    return addr.GetNetwork();
}

int CNetAddr::GetReachabilityFrom(const CNetAddr& paddrPartner) const
{
    enum Reachability {
        REACH_UNREACHABLE,
        REACH_DEFAULT,
        REACH_TEREDO,
        REACH_IPV6_WEAK,
        REACH_IPV4,
        REACH_IPV6_STRONG,
        REACH_PRIVATE
    };

    if (!IsRoutable() || IsInternal()) return REACH_UNREACHABLE;

    const int ourNet = GetExtNetwork(*this);
    const int theirNet = GetExtNetwork(paddrPartner);
    const bool fTunnel = IsRFC3964() || IsRFC6052() || IsRFC6145();

    switch (theirNet) {
    case NET_IPV4:
        return ourNet == NET_IPV4 ? REACH_IPV4 : REACH_DEFAULT;
    case NET_IPV6:
        if (ourNet == NET_TEREDO) return REACH_TEREDO;
        if (ourNet == NET_IPV4) return REACH_IPV4;
        if (ourNet == NET_IPV6) return fTunnel ? REACH_IPV6_WEAK : REACH_IPV6_STRONG;
        return REACH_DEFAULT;
    case NET_ONION:
        return ourNet == NET_IPV4 ? REACH_IPV4 : (ourNet == NET_ONION ? REACH_PRIVATE : REACH_DEFAULT);
    case NET_I2P:
        return ourNet == NET_I2P ? REACH_PRIVATE : REACH_DEFAULT;
    case NET_CJDNS:
        return ourNet == NET_CJDNS ? REACH_PRIVATE : REACH_DEFAULT;
    case NET_TEREDO:
        if (ourNet == NET_TEREDO) return REACH_TEREDO;
        if (ourNet == NET_IPV6) return REACH_IPV6_WEAK;
        if (ourNet == NET_IPV4) return REACH_IPV4;
        return REACH_DEFAULT;
    default: // NET_UNROUTABLE
        if (ourNet == NET_TEREDO) return REACH_TEREDO;
        if (ourNet == NET_IPV6) return REACH_IPV6_WEAK;
        if (ourNet == NET_IPV4) return REACH_IPV4;
        if (ourNet == NET_ONION) return REACH_PRIVATE;
        return REACH_DEFAULT;
    }
}

CSubNet::CSubNet() : valid(false)
{
    std::memset(netmask, 0, sizeof(netmask));
}

CSubNet::CSubNet(const CNetAddr& addr, uint8_t mask) : CSubNet()
{
    valid = (addr.IsIPv4() && mask <= ADDR_IPV4_SIZE * 8) || (addr.IsIPv6() && mask <= ADDR_IPV6_SIZE * 8);
    if (!valid) return;

    network = addr;
    uint8_t n = mask;
    for (size_t i = 0; i < network.m_addr.size(); ++i) {
        const uint8_t bits = n < 8 ? n : 8;
        netmask[i] = static_cast<uint8_t>(0xFF << (8 - bits));
        network.m_addr[i] &= netmask[i];
        n -= bits;
    }
}

CSubNet::CSubNet(const CNetAddr& addr, const CNetAddr& mask) : CSubNet()
{
    valid = (addr.IsIPv4() || addr.IsIPv6()) && addr.m_net == mask.m_net;
    if (!valid) return;
    bool zeros_found = false;
    for (auto b : mask.m_addr) {
        const int num_bits = NetmaskBits(b);
        if (num_bits == -1 || (zeros_found && num_bits != 0)) {
            valid = false;
            return;
        }
        if (num_bits < 8) zeros_found = true;
    }
    std::memcpy(netmask, mask.m_addr.data(), mask.m_addr.size());
    network = addr;
    for (size_t x = 0; x < network.m_addr.size(); ++x) network.m_addr[x] &= netmask[x];
}

CSubNet::CSubNet(const CNetAddr& addr) : CSubNet()
{
    switch (addr.m_net) {
    case NET_IPV4:
    case NET_IPV6:
        valid = true;
        std::memset(netmask, 0xFF, addr.m_addr.size());
        break;
    case NET_ONION:
    case NET_I2P:
    case NET_CJDNS:
        valid = true;
        break;
    case NET_INTERNAL:
    case NET_UNROUTABLE:
    case NET_MAX:
        return;
    }
    network = addr;
}

bool CSubNet::Match(const CNetAddr& addr) const
{
    if (!valid || !addr.IsValid() || network.m_net != addr.m_net) return false;
    switch (network.m_net) {
    case NET_IPV4:
    case NET_IPV6:
        break;
    case NET_ONION:
    case NET_I2P:
    case NET_CJDNS:
    case NET_INTERNAL:
        return addr == network;
    case NET_UNROUTABLE:
    case NET_MAX:
        return false;
    }
    for (size_t x = 0; x < addr.m_addr.size(); ++x) {
        if ((addr.m_addr[x] & netmask[x]) != network.m_addr[x]) return false;
    }
    return true;
}

std::string CSubNet::ToString() const
{
    std::string suffix;
    switch (network.m_net) {
    case NET_IPV4:
    case NET_IPV6: {
        uint8_t cidr = 0;
        for (size_t i = 0; i < network.m_addr.size(); ++i) {
            if (netmask[i] == 0x00) break;
            cidr += NetmaskBits(netmask[i]);
        }
        suffix = std::format("/{}", cidr);
        break;
    }
    default:
        break;
    }
    return network.ToStringAddr() + suffix;
}

bool CSubNet::IsValid() const { return valid; }

bool operator==(const CSubNet& a, const CSubNet& b)
{
    return a.valid == b.valid && a.network == b.network && std::memcmp(a.netmask, b.netmask, 16) == 0;
}

bool operator<(const CSubNet& a, const CSubNet& b)
{
    return a.network < b.network || (a.network == b.network && std::memcmp(a.netmask, b.netmask, 16) < 0);
}

bool CService::SetSockAddr(const struct sockaddr* paddr, socklen_t addrlen)
{
    switch (paddr->sa_family) {
    case AF_INET:
        if (addrlen != sizeof(struct sockaddr_in)) return false;
        *this = CService(reinterpret_cast<const struct sockaddr_in*>(paddr)->sin_addr,
                         ntohs(reinterpret_cast<const struct sockaddr_in*>(paddr)->sin_port));
        return true;
    case AF_INET6:
        if (addrlen != sizeof(struct sockaddr_in6)) return false;
        *this = CService(reinterpret_cast<const struct sockaddr_in6*>(paddr)->sin6_addr,
                         ntohs(reinterpret_cast<const struct sockaddr_in6*>(paddr)->sin6_port));
        m_scope_id = reinterpret_cast<const struct sockaddr_in6*>(paddr)->sin6_scope_id;
        return true;
    default:
        return false;
    }
}

sa_family_t CService::GetSAFamily() const
{
    switch (m_net) {
    case NET_IPV4: return AF_INET;
    case NET_IPV6:
    case NET_CJDNS: return AF_INET6;
    default: return AF_UNSPEC;
    }
}

bool CService::GetSockAddr(struct sockaddr* paddr, socklen_t* addrlen) const
{
    if (IsIPv4()) {
        if (*addrlen < static_cast<socklen_t>(sizeof(struct sockaddr_in))) return false;
        *addrlen = sizeof(struct sockaddr_in);
        auto* paddrin = reinterpret_cast<struct sockaddr_in*>(paddr);
        std::memset(paddrin, 0, *addrlen);
        if (!GetInAddr(&paddrin->sin_addr)) return false;
        paddrin->sin_family = AF_INET;
        paddrin->sin_port = htons(port);
        return true;
    }
    if (IsIPv6() || IsCJDNS()) {
        if (*addrlen < static_cast<socklen_t>(sizeof(struct sockaddr_in6))) return false;
        *addrlen = sizeof(struct sockaddr_in6);
        auto* paddrin6 = reinterpret_cast<struct sockaddr_in6*>(paddr);
        std::memset(paddrin6, 0, *addrlen);
        if (!GetIn6Addr(&paddrin6->sin6_addr)) return false;
        paddrin6->sin6_scope_id = m_scope_id;
        paddrin6->sin6_family = AF_INET6;
        paddrin6->sin6_port = htons(port);
        return true;
    }
    return false;
}

std::vector<unsigned char> CService::GetKey() const
{
    auto key = GetAddrBytes();
    key.push_back(port / 0x100); // most significant byte of the port
    key.push_back(port & 0x0FF); // least significant byte of the port
    return key;
}

std::string CService::ToStringAddrPort() const
{
    const std::string port_str = std::format("{}", port);
    if (IsIPv4() || IsTor() || IsI2P() || IsInternal()) return ToStringAddr() + ":" + port_str;
    return "[" + ToStringAddr() + "]:" + port_str;
}

bool operator==(const CService& a, const CService& b)
{
    return static_cast<const CNetAddr&>(a) == static_cast<const CNetAddr&>(b) && a.port == b.port;
}

bool operator<(const CService& a, const CService& b)
{
    return static_cast<const CNetAddr&>(a) < static_cast<const CNetAddr&>(b) ||
           (static_cast<const CNetAddr&>(a) == static_cast<const CNetAddr&>(b) && a.port < b.port);
}

} // namespace flow::net
