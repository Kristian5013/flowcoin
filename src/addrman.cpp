// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <addrman.h>

#include <crypto/common.h>
#include <hash.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>

namespace flow::net {

using namespace std::chrono_literals;

namespace {

// CHASH — the bucket-placement hash. Bitcoin Core hashes with a cheap SipHash;
// FlowCoin hashes with cSHAKE256 under its own domain separator and takes the
// leading 64 bits, as Core's GetCheapHash does.
const crypto::CSHAKE256 ADDRMAN_HASHER{"FLC/addrman"};

uint64_t CheapHash(HashWriter& writer)
{
    const uint256 hash = writer.GetHash();
    return crypto::ReadLE64(hash.data());
}

} // namespace

std::vector<uint8_t> AddrGroup(const CNetAddr& addr)
{
    // The /16 for IPv4 and the /32 for IPv6, so addresses from one network land
    // in related buckets; an onion, i2p or internal address is its own group.
    const std::vector<unsigned char> bytes = addr.GetAddrBytes();
    if (addr.IsIPv4() && bytes.size() >= 2) return {bytes[0], bytes[1]};
    if ((addr.IsIPv6() || addr.IsCJDNS()) && bytes.size() >= 4)
        return {bytes[0], bytes[1], bytes[2], bytes[3]};
    return bytes;
}

int AddrInfo::GetTriedBucket(const uint256& nKey) const
{
    HashWriter first{ADDRMAN_HASHER};
    first << nKey << GetKey();
    const uint64_t hash1 = CheapHash(first);
    HashWriter second{ADDRMAN_HASHER};
    second << nKey << AddrGroup(*this) << (hash1 % ADDRMAN_TRIED_BUCKETS_PER_GROUP);
    return CheapHash(second) % ADDRMAN_TRIED_BUCKET_COUNT;
}

int AddrInfo::GetNewBucket(const uint256& nKey, const CNetAddr& src) const
{
    const std::vector<uint8_t> source_group = AddrGroup(src);
    HashWriter first{ADDRMAN_HASHER};
    first << nKey << AddrGroup(*this) << source_group;
    const uint64_t hash1 = CheapHash(first);
    HashWriter second{ADDRMAN_HASHER};
    second << nKey << source_group << (hash1 % ADDRMAN_NEW_BUCKETS_PER_SOURCE_GROUP);
    return CheapHash(second) % ADDRMAN_NEW_BUCKET_COUNT;
}

int AddrInfo::GetBucketPosition(const uint256& nKey, bool fNew, int bucket) const
{
    HashWriter writer{ADDRMAN_HASHER};
    writer << nKey << (fNew ? uint8_t{'N'} : uint8_t{'K'}) << bucket << GetKey();
    return CheapHash(writer) % ADDRMAN_BUCKET_SIZE;
}

bool AddrInfo::IsTerrible(NodeSeconds now) const
{
    if (now - m_last_try <= 1min) return false; // never remove something tried in the last minute
    if (nTime > now + 10min) return true;       // arrived in a flying DeLorean
    if (now - nTime > ADDRMAN_HORIZON) return true; // not seen in recent history
    if (TicksSinceEpoch<std::chrono::seconds>(m_last_success) == 0 && nAttempts >= ADDRMAN_RETRIES)
        return true; // tried N times and never a success
    if (now - m_last_success > ADDRMAN_MIN_FAIL && nAttempts >= ADDRMAN_MAX_FAILURES)
        return true; // N successive failures in the last week
    return false;
}

double AddrInfo::GetChance(NodeSeconds now) const
{
    double chance = 1.0;
    if (now - m_last_try < 10min) chance *= 0.01; // deprioritize very recent attempts
    chance *= std::pow(0.66, std::min(nAttempts, 8)); // 66% worse per failure, to 1/28th
    return chance;
}

AddrMan::AddrMan(bool deterministic) : m_rand{deterministic}
{
    for (auto& bucket : m_vv_tried)
        for (auto& entry : bucket) entry = NO_ID;
    for (auto& bucket : m_vv_new)
        for (auto& entry : bucket) entry = NO_ID;

    std::array<uint8_t, 32> key_bytes{};
    if (deterministic) {
        key_bytes[0] = 1; // a fixed key, so the tests reproduce
    } else {
        m_rand.FillRand(key_bytes);
    }
    for (size_t i = 0; i < key_bytes.size(); ++i) m_key.data()[i] = key_bytes[i];
}

AddrInfo* AddrMan::Find(const CService& addr, nid_type* pnId)
{
    const auto it = m_map_addr.find(addr);
    if (it == m_map_addr.end()) return nullptr;
    if (pnId) *pnId = it->second;
    const auto it2 = m_map_info.find(it->second);
    return it2 != m_map_info.end() ? &it2->second : nullptr;
}

AddrInfo* AddrMan::Create(const CAddress& addr, const CNetAddr& addrSource, nid_type* pnId)
{
    const nid_type nId = m_n_id_count++;
    m_map_info[nId] = AddrInfo(addr, addrSource);
    m_map_addr[addr] = nId;
    m_map_info[nId].nRandomPos = static_cast<int>(m_v_random.size());
    m_v_random.push_back(nId);
    m_n_new++;
    if (pnId) *pnId = nId;
    return &m_map_info[nId];
}

void AddrMan::SwapRandom(size_t a, size_t b) const
{
    if (a == b) return;
    const nid_type id_a = m_v_random[a];
    const nid_type id_b = m_v_random[b];
    m_map_info.at(id_a).nRandomPos = static_cast<int>(b);
    m_map_info.at(id_b).nRandomPos = static_cast<int>(a);
    m_v_random[a] = id_b;
    m_v_random[b] = id_a;
}

void AddrMan::Delete(nid_type nId)
{
    AddrInfo& info = m_map_info.at(nId);
    SwapRandom(static_cast<size_t>(info.nRandomPos), m_v_random.size() - 1);
    m_v_random.pop_back();
    m_map_addr.erase(info);
    m_map_info.erase(nId);
    m_n_new--;
}

void AddrMan::ClearNew(int bucket, int position)
{
    if (m_vv_new[bucket][position] == NO_ID) return;
    const nid_type nIdDelete = m_vv_new[bucket][position];
    AddrInfo& info = m_map_info.at(nIdDelete);
    info.nRefCount--;
    m_vv_new[bucket][position] = NO_ID;
    if (info.nRefCount == 0) Delete(nIdDelete);
}

void AddrMan::MakeTried(AddrInfo& info, nid_type nId)
{
    // Remove the entry from every new bucket that holds it.
    const int start_bucket = info.GetNewBucket(m_key);
    for (int n = 0; n < ADDRMAN_NEW_BUCKET_COUNT; ++n) {
        const int bucket = (start_bucket + n) % ADDRMAN_NEW_BUCKET_COUNT;
        const int pos = info.GetBucketPosition(m_key, true, bucket);
        if (m_vv_new[bucket][pos] == nId) {
            m_vv_new[bucket][pos] = NO_ID;
            info.nRefCount--;
            if (info.nRefCount == 0) break;
        }
    }
    m_n_new--;

    // The tried bucket it moves to; if one is occupied, that entry goes back to
    // the new table to make room.
    const int tried_bucket = info.GetTriedBucket(m_key);
    const int tried_pos = info.GetBucketPosition(m_key, false, tried_bucket);
    if (m_vv_tried[tried_bucket][tried_pos] != NO_ID) {
        const nid_type nIdEvict = m_vv_tried[tried_bucket][tried_pos];
        AddrInfo& old = m_map_info.at(nIdEvict);
        old.fInTried = false;
        m_vv_tried[tried_bucket][tried_pos] = NO_ID;
        m_n_tried--;
        const int new_bucket = old.GetNewBucket(m_key);
        const int new_pos = old.GetBucketPosition(m_key, true, new_bucket);
        ClearNew(new_bucket, new_pos);
        old.nRefCount = 1;
        m_vv_new[new_bucket][new_pos] = nIdEvict;
        m_n_new++;
    }

    m_vv_tried[tried_bucket][tried_pos] = nId;
    m_n_tried++;
    info.fInTried = true;
}

bool AddrMan::AddSingle(const CAddress& addr, const CNetAddr& source, std::chrono::seconds time_penalty)
{
    if (!addr.IsRoutable()) return false;

    nid_type nId;
    AddrInfo* pinfo = Find(addr, &nId);

    if (addr == source) time_penalty = std::chrono::seconds{0}; // a self-announcement

    if (pinfo) {
        // Refresh nTime periodically: hourly while the peer is online, daily
        // once it has gone quiet.
        const bool currently_online{Now<NodeSeconds>() - addr.nTime < 24h};
        const auto update_interval{currently_online ? 1h : 24h};
        if (pinfo->nTime < addr.nTime - update_interval - time_penalty) {
            pinfo->nTime = std::max(NodeSeconds{}, addr.nTime - time_penalty);
        }
        pinfo->nServices = static_cast<ServiceFlags>(static_cast<uint64_t>(pinfo->nServices)
                                                     | static_cast<uint64_t>(addr.nServices));
        if (addr.nTime <= pinfo->nTime) return false;        // no new information
        if (pinfo->fInTried) return false;                   // already tried
        if (pinfo->nRefCount == ADDRMAN_NEW_BUCKETS_PER_ADDRESS) return false;
        // The more buckets it is already in, the harder to put it in another.
        if (pinfo->nRefCount > 0) {
            const int factor{1 << pinfo->nRefCount};
            if (m_rand.RandRange(static_cast<size_t>(factor)) != 0) return false;
        }
    } else {
        pinfo = Create(addr, source, &nId);
        pinfo->nTime = std::max(NodeSeconds{}, addr.nTime - time_penalty);
    }

    const int new_bucket = pinfo->GetNewBucket(m_key, source);
    const int new_pos = pinfo->GetBucketPosition(m_key, true, new_bucket);
    bool fInsert = m_vv_new[new_bucket][new_pos] == NO_ID;
    if (m_vv_new[new_bucket][new_pos] != nId) {
        if (!fInsert) {
            AddrInfo& existing = m_map_info.at(m_vv_new[new_bucket][new_pos]);
            // Overwrite a terrible entry, or one held in many buckets when this
            // one is in none.
            if (existing.IsTerrible() || (existing.nRefCount > 1 && pinfo->nRefCount == 0)) {
                fInsert = true;
            }
        }
        if (fInsert) {
            ClearNew(new_bucket, new_pos);
            pinfo->nRefCount++;
            m_vv_new[new_bucket][new_pos] = nId;
        } else if (pinfo->nRefCount == 0) {
            Delete(nId);
        }
    }
    return fInsert;
}

bool AddrMan::Add(const std::vector<CAddress>& vAddr, const CNetAddr& source, std::chrono::seconds time_penalty)
{
    LOCK(cs);
    int added = 0;
    for (const CAddress& addr : vAddr) {
        added += AddSingle(addr, source, time_penalty) ? 1 : 0;
    }
    return added > 0;
}

bool AddrMan::Good_(const CService& addr, bool test_before_evict, NodeSeconds time)
{
    m_last_good = time;

    nid_type nId;
    AddrInfo* pinfo = Find(addr, &nId);
    if (!pinfo) return false;

    AddrInfo& info = *pinfo;
    info.m_last_success = time;
    info.m_last_try = time;
    info.nAttempts = 0;
    if (info.fInTried) return false;
    if (info.nRefCount <= 0) return false;

    const int tried_bucket = info.GetTriedBucket(m_key);
    const int tried_pos = info.GetBucketPosition(m_key, false, tried_bucket);
    if (test_before_evict && m_vv_tried[tried_bucket][tried_pos] != NO_ID) {
        // The slot is occupied: queue the challenger for a feeler test of
        // the incumbent instead of evicting it on an untested claim.
        if (m_tried_collisions.size() < ADDRMAN_SET_TRIED_COLLISION_SIZE) {
            m_tried_collisions.insert(nId);
        }
        return false;
    }
    MakeTried(info, nId);
    return true;
}

bool AddrMan::Good(const CService& addr, NodeSeconds time)
{
    LOCK(cs);
    return Good_(addr, true, time);
}

void AddrMan::Attempt(const CService& addr, bool fCountFailure, NodeSeconds time)
{
    LOCK(cs);
    AddrInfo* pinfo = Find(addr);
    if (!pinfo) return;
    AddrInfo& info = *pinfo;
    info.m_last_try = time;
    // Only count a failure against an attempt made before the last Good:
    // attempts recorded after a success are not evidence against the entry.
    if (fCountFailure && info.m_last_count_attempt < m_last_good) {
        info.m_last_count_attempt = time;
        info.nAttempts++;
    }
}

void AddrMan::ResolveCollisions()
{
    LOCK(cs);
    for (auto it = m_tried_collisions.begin(); it != m_tried_collisions.end();) {
        const nid_type n_id_new = *it;
        const auto found = m_map_info.find(n_id_new);
        if (found == m_map_info.end() || !found->second.IsValid()) {
            it = m_tried_collisions.erase(it);
            continue;
        }
        AddrInfo& info_new = found->second;
        const int tried_bucket = info_new.GetTriedBucket(m_key);
        const int tried_pos = info_new.GetBucketPosition(m_key, false, tried_bucket);
        const nid_type n_id_old = m_vv_tried[tried_bucket][tried_pos];
        const auto found_old = m_map_info.find(n_id_old);
        if (n_id_old == NO_ID || found_old == m_map_info.end()) {
            it = m_tried_collisions.erase(it);
            continue;
        }
        const AddrInfo& info_old = found_old->second;
        const NodeSeconds now = Now<NodeSeconds>();
        if (now - info_old.m_last_success < ADDRMAN_REPLACEMENT) {
            // The incumbent succeeded recently; keep it and drop the queue entry.
            it = m_tried_collisions.erase(it);
        } else if (now - info_old.m_last_try < ADDRMAN_REPLACEMENT) {
            // The incumbent was attempted recently; evict it only once the
            // feeler attempt has had a minute to succeed.
            if (now - info_old.m_last_try > 1min) {
                Good_(info_new, false, now);
                it = m_tried_collisions.erase(it);
            } else {
                ++it;
            }
        } else if (now - info_new.m_last_success > ADDRMAN_TEST_WINDOW) {
            // Untestable for too long: evict rather than let the slot stall.
            Good_(info_new, false, now);
            it = m_tried_collisions.erase(it);
        } else {
            ++it;
        }
    }
}

std::optional<std::pair<CAddress, NodeSeconds>> AddrMan::SelectTriedCollision()
{
    LOCK(cs);
    if (m_tried_collisions.empty()) return std::nullopt;
    auto it = m_tried_collisions.begin();
    std::advance(it, m_rand.RandRange(m_tried_collisions.size()));
    const nid_type n_id_new = *it;
    if (!m_map_info.contains(n_id_new)) {
        m_tried_collisions.erase(it);
        return std::nullopt;
    }
    const AddrInfo& info_new = m_map_info.at(n_id_new);
    const int tried_bucket = info_new.GetTriedBucket(m_key);
    const int tried_pos = info_new.GetBucketPosition(m_key, false, tried_bucket);
    const nid_type n_id_old = m_vv_tried[tried_bucket][tried_pos];
    if (n_id_old == NO_ID || !m_map_info.contains(n_id_old)) {
        m_tried_collisions.erase(it);
        return std::nullopt;
    }
    const AddrInfo& info_old = m_map_info.at(n_id_old);
    return std::pair{CAddress{info_old}, info_old.m_last_try};
}

std::optional<CAddress> AddrMan::Select(bool new_only) const
{
    LOCK(cs);
    if (m_v_random.empty()) return std::nullopt;

    const size_t new_count = static_cast<size_t>(m_n_new);
    const size_t tried_count = static_cast<size_t>(m_n_tried);
    if (new_only && new_count == 0) return std::nullopt;
    if (new_count + tried_count == 0) return std::nullopt;

    // Search the new or the tried table; with both available, a coin toss.
    bool search_tried;
    if (new_only || tried_count == 0) {
        search_tried = false;
    } else if (new_count == 0) {
        search_tried = true;
    } else {
        search_tried = m_rand.RandBool();
    }
    const int bucket_count = search_tried ? ADDRMAN_TRIED_BUCKET_COUNT : ADDRMAN_NEW_BUCKET_COUNT;

    // Pick buckets at random until one offers an address that passes its chance.
    double chance_factor = 1.0;
    while (true) {
        const int bucket = static_cast<int>(m_rand.RandRange(static_cast<size_t>(bucket_count)));
        nid_type copied[ADDRMAN_BUCKET_SIZE];
        int copied_count = 0;
        for (int i = 0; i < ADDRMAN_BUCKET_SIZE; ++i) {
            const nid_type node_id = search_tried ? m_vv_tried[bucket][i] : m_vv_new[bucket][i];
            if (node_id != NO_ID) copied[copied_count++] = node_id;
        }
        if (copied_count == 0) continue;
        const nid_type node_id = copied[m_rand.RandRange(static_cast<size_t>(copied_count))];
        const AddrInfo& info = m_map_info.at(node_id);
        if (m_rand.RandBits(30) < chance_factor * info.GetChance() * (1 << 30)) {
            return info;
        }
        chance_factor *= 1.2;
    }
}

std::vector<CAddress> AddrMan::GetAddr(size_t max_addresses, size_t max_pct,
                                       std::optional<Network> network, bool filtered) const
{
    LOCK(cs);
    size_t n_nodes = m_v_random.size();
    if (max_pct != 0) {
        n_nodes = std::min(max_pct, size_t{100}) * n_nodes / 100;
    }
    if (max_addresses != 0) {
        n_nodes = std::min(n_nodes, max_addresses);
    }

    const NodeSeconds now = Now<NodeSeconds>();
    std::vector<CAddress> addresses;
    addresses.reserve(n_nodes);
    for (size_t n = 0; n < m_v_random.size(); ++n) {
        if (addresses.size() >= n_nodes) break;
        // Shuffle the tail of the selection order, as Core does, so repeated
        // calls do not return the same addresses.
        const size_t rnd_pos = n + m_rand.RandRange(m_v_random.size() - n);
        SwapRandom(n, rnd_pos);
        const AddrInfo& info = m_map_info.at(m_v_random[n]);
        if (network != std::nullopt && info.GetNetClass() != network) continue;
        if (filtered && info.IsTerrible(now)) continue;
        addresses.push_back(info);
    }
    return addresses;
}

void AddrMan::Connected(const CService& addr, NodeSeconds time)
{
    LOCK(cs);
    AddrInfo* pinfo = Find(addr);
    if (!pinfo) return;
    // Refresh nTime only when it is stale, so the update does not leak when we
    // are connected to the peer.
    if (time - pinfo->nTime > 20min) pinfo->nTime = time;
}

void AddrMan::SetServices(const CService& addr, ServiceFlags nServices)
{
    LOCK(cs);
    AddrInfo* pinfo = Find(addr);
    if (!pinfo) return;
    pinfo->nServices = nServices;
}

size_t AddrMan::Size(std::optional<Network> net, std::optional<bool> in_new) const
{
    LOCK(cs);
    size_t count = 0;
    for (const auto& [id, info] : m_map_info) {
        if (net != std::nullopt && info.GetNetwork() != net) continue;
        if (in_new != std::nullopt && info.fInTried == (*in_new)) continue;
        count++;
    }
    return count;
}

std::optional<AddrMan::Position> AddrMan::FindAddressEntry(const CAddress& addr)
{
    LOCK(cs);
    nid_type nId;
    AddrInfo* info = Find(addr, &nId);
    if (!info) return std::nullopt;
    if (info->fInTried) {
        const int bucket = info->GetTriedBucket(m_key);
        return Position{true, 1, bucket, info->GetBucketPosition(m_key, false, bucket)};
    }
    // The first new bucket that holds it.
    const int start = info->GetNewBucket(m_key);
    for (int n = 0; n < ADDRMAN_NEW_BUCKET_COUNT; ++n) {
        const int bucket = (start + n) % ADDRMAN_NEW_BUCKET_COUNT;
        const int pos = info->GetBucketPosition(m_key, true, bucket);
        if (m_vv_new[bucket][pos] == nId) {
            return Position{false, info->nRefCount, bucket, pos};
        }
    }
    return Position{false, info->nRefCount, -1, -1};
}

} // namespace flow::net
