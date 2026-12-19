// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_ADDRMAN_H
#define FLOWCOIN_ADDRMAN_H

#include <protocol.h>
#include <random.h>
#include <sync.h>
#include <uint256.h>
#include <util/time.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

namespace flow::net {

/** How many buckets the tried and new tables have, and how large a bucket is,
 *  as Bitcoin Core's. A new address is spread over up to
 *  ADDRMAN_NEW_BUCKETS_PER_ADDRESS buckets to give frequently seen addresses a
 *  better chance of selection; a tried one lives in exactly one. */
inline constexpr int ADDRMAN_TRIED_BUCKET_COUNT_LOG2{8};
inline constexpr int ADDRMAN_TRIED_BUCKET_COUNT{1 << ADDRMAN_TRIED_BUCKET_COUNT_LOG2};
inline constexpr int ADDRMAN_NEW_BUCKET_COUNT_LOG2{10};
inline constexpr int ADDRMAN_NEW_BUCKET_COUNT{1 << ADDRMAN_NEW_BUCKET_COUNT_LOG2};
inline constexpr int ADDRMAN_BUCKET_SIZE_LOG2{6};
inline constexpr int ADDRMAN_BUCKET_SIZE{1 << ADDRMAN_BUCKET_SIZE_LOG2};
inline constexpr uint32_t ADDRMAN_TRIED_BUCKETS_PER_GROUP{8};
inline constexpr uint32_t ADDRMAN_NEW_BUCKETS_PER_SOURCE_GROUP{64};
inline constexpr int32_t ADDRMAN_NEW_BUCKETS_PER_ADDRESS{8};
inline constexpr auto ADDRMAN_HORIZON{std::chrono::hours{30 * 24}};
inline constexpr int32_t ADDRMAN_RETRIES{3};
inline constexpr int32_t ADDRMAN_MAX_FAILURES{10};
inline constexpr auto ADDRMAN_MIN_FAIL{std::chrono::hours{7 * 24}};
inline constexpr auto ADDRMAN_REPLACEMENT{std::chrono::hours{4}};
inline constexpr size_t ADDRMAN_SET_TRIED_COLLISION_SIZE{10};
inline constexpr auto ADDRMAN_TEST_WINDOW{std::chrono::minutes{40}};

/** The identifier of one address record. Core widened this from int after an
 *  attacker could overflow it. */
using nid_type = int64_t;

/** The empty bucket entry. */
inline constexpr nid_type NO_ID{-1};

/**
 * The group an address is bucketed by: its /16 for IPv4 and its /32 for IPv6,
 * so that addresses from one network land in related buckets and no single
 * network can fill the table. Bitcoin Core spreads this over a NetGroupManager
 * and an asmap; FlowCoin takes the prefix directly, which is all the bucketing
 * needs.
 */
std::vector<uint8_t> AddrGroup(const CNetAddr& addr);

/**
 * What addrman knows about one address: the CAddress plus when it was last
 * tried, how many attempts have failed since, where it first came from, and
 * where it sits in the tables. After Bitcoin Core's AddrInfo.
 */
class AddrInfo : public CAddress
{
public:
    //! The last time we tried this address, in node time (memory only).
    NodeSeconds m_last_try{NodeSeconds{std::chrono::seconds{0}}};
    //! The last counted attempt (memory only).
    NodeSeconds m_last_count_attempt{NodeSeconds{std::chrono::seconds{0}}};
    //! Where knowledge of this address first came from.
    CNetAddr source;
    //! The last successful connection (memory only).
    NodeSeconds m_last_success{NodeSeconds{std::chrono::seconds{0}}};
    //! Connection attempts since the last success.
    int nAttempts{0};
    //! How many new-table buckets hold this address (memory only).
    int nRefCount{0};
    //! Whether this address is in the tried table (memory only).
    bool fInTried{false};
    //! Its position in the random selection order (memory only).
    mutable int nRandomPos{-1};

    AddrInfo() = default;
    AddrInfo(const CAddress& addrIn, const CNetAddr& addrSource) : CAddress(addrIn), source(addrSource) {}

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        static_cast<const CAddress&>(*this).Serialize(s);
        flow::Serialize(s, source);
        flow::Serialize(s, TicksSinceEpoch<std::chrono::seconds>(m_last_success));
        flow::Serialize(s, nAttempts);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        static_cast<CAddress&>(*this).Unserialize(s);
        flow::Unserialize(s, source);
        uint64_t last_success;
        flow::Unserialize(s, last_success);
        m_last_success = NodeSeconds{std::chrono::seconds{static_cast<int64_t>(last_success)}};
        flow::Unserialize(s, nAttempts);
    }

    //! The tried bucket this address belongs to.
    int GetTriedBucket(const uint256& nKey) const;
    //! The new bucket this address belongs to, given the source that sent it.
    int GetNewBucket(const uint256& nKey, const CNetAddr& src) const;
    //! The new bucket this address belongs to by its own default source.
    int GetNewBucket(const uint256& nKey) const { return GetNewBucket(nKey, source); }
    //! The position within a bucket.
    int GetBucketPosition(const uint256& nKey, bool fNew, int bucket) const;
    //! Whether this address is bad enough to drop from the tables.
    bool IsTerrible(NodeSeconds now = Now<NodeSeconds>()) const;
    //! The relative chance this address should be given when selecting.
    double GetChance(NodeSeconds now = Now<NodeSeconds>()) const;

    friend bool operator==(const AddrInfo& a, const AddrInfo& b)
    {
        return static_cast<const CAddress&>(a) == static_cast<const CAddress&>(b) && a.source == b.source;
    }
};

/**
 * The address manager: who we know, whom we trust, and how a peer is chosen to
 * connect to. Addresses live in two tables of buckets — a large "new" table of
 * addresses we have not connected to, and a smaller "tried" table of addresses
 * we have — and a secret key randomises which bucket each address lands in, so
 * an attacker cannot predict or control the selection. After Bitcoin Core's
 * AddrMan and AddrManImpl, folded into one class: FlowCoin has no pimpl habit
 * and the split bought Core little.
 */
class AddrMan
{
public:
    explicit AddrMan(bool deterministic = false);

    /** The format version written by Serialize: the only one FlowCoin
     *  writes. One CAddress format and no asmap, so nothing older to stay
     *  compatible with — lowest_compatible is the format itself. */
    static constexpr uint8_t FILE_FORMAT{1};
    /** Compat bytes below this base are not FlowCoin's; the value minus the
     *  base is the lowest format a reader can use. */
    static constexpr uint8_t INCOMPATIBILITY_BASE{32};

    /** Write the manager to a stream: format, compat, key, counts, the new
     *  then tried entries, and the new-table bucket indices. The tables,
     *  mapInfo and vRandom are rebuilt on Unserialize, as Core's are. */
    template <typename Stream>
    void Serialize(Stream& s) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** Read a manager written by Serialize into this empty one. */
    template <typename Stream>
    void Unserialize(Stream& s) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! How many addresses are stored, optionally by table and network.
    size_t Size(std::optional<Network> net = std::nullopt, std::optional<bool> in_new = std::nullopt) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** Add addresses, learned from the peer at source. True if at least one
     *  was added or given another bucket. */
    bool Add(const std::vector<CAddress>& vAddr, const CNetAddr& source,
             std::chrono::seconds time_penalty = std::chrono::seconds{0}) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** Mark an address reachable and move it to the tried table. If the
     *  tried slot it belongs to is occupied, the incumbent is not evicted
     *  outright: the address is queued as a collision and false returned,
     *  and the caller feeler-connects to the incumbent (SelectTriedCollision)
     *  and resolves the queue (ResolveCollisions) once the attempt is known. */
    bool Good(const CService& addr, NodeSeconds time = Now<NodeSeconds>()) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Record a connection attempt, and whether it failed.
    void Attempt(const CService& addr, bool fCountFailure,
                 NodeSeconds time = Now<NodeSeconds>()) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** Resolve the queued tried-table collisions: an incumbent that has
     *  recently succeeded keeps its slot; one whose last attempt failed more
     *  than a minute ago, or whose challenger has waited out the test
     *  window, gives way to the challenger. */
    void ResolveCollisions() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** A tried incumbent that a queued address is trying to evict, with
     *  when it was last tried — for a feeler connection to test it. Nullopt
     *  when no collision is queued. */
    std::optional<std::pair<CAddress, NodeSeconds>> SelectTriedCollision()
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** Choose an address to connect to. new_only restricts the choice to the
     *  new table. Returns nullopt when the tables hold nothing to offer. */
    std::optional<CAddress> Select(bool new_only = false) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Randomly select up to max_addresses addresses (0 = all), at most max_pct percent.
    std::vector<CAddress> GetAddr(size_t max_addresses, size_t max_pct,
                                  std::optional<Network> network, bool filtered = true) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! We connected to this peer; refresh when it was last seen.
    void Connected(const CService& addr, NodeSeconds time = Now<NodeSeconds>()) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Update an entry's service bits.
    void SetServices(const CService& addr, ServiceFlags nServices) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Where an address sits, for the tests and the consistency check.
    struct Position {
        bool tried;
        int multiplicity;
        int bucket;
        int position;
    };
    std::optional<Position> FindAddressEntry(const CAddress& addr) EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    mutable Mutex cs;

    //! The secret key that randomises bucket selection.
    uint256 m_key;
    //! Deterministic randomness for the tests, or the system RNG. Mutable:
    //! Select and GetAddr draw from it in const methods.
    mutable FastRandomContext m_rand;

    //! Every address record, by id.
    std::unordered_map<nid_type, AddrInfo> m_map_info;
    //! An address to its id.
    std::unordered_map<CService, nid_type, CServiceHash> m_map_addr;
    //! The ids in random selection order. Mutable: Select and GetAddr reshuffle
    //! it from const methods, as Core's vRandom does.
    mutable std::vector<nid_type> m_v_random;

    nid_type m_n_id_count{0};
    int m_n_tried{0};
    int m_n_new{0};
    nid_type m_vv_tried[ADDRMAN_TRIED_BUCKET_COUNT][ADDRMAN_BUCKET_SIZE];
    nid_type m_vv_new[ADDRMAN_NEW_BUCKET_COUNT][ADDRMAN_BUCKET_SIZE];

    //! Last time Good was called, initially 1 so that "never" is strictly
    //! worse; Attempt only counts a failure against an entry whose last
    //! counted attempt predates it.
    NodeSeconds m_last_good{NodeSeconds{std::chrono::seconds{1}}};
    //! Addresses queued by Good on an occupied tried slot, awaiting a
    //! feeler test of the incumbent; ResolveCollisions settles them.
    std::set<nid_type> m_tried_collisions;

    AddrInfo* Find(const CService& addr, nid_type* pnId = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs);
    AddrInfo* Create(const CAddress& addr, const CNetAddr& addrSource, nid_type* pnId) EXCLUSIVE_LOCKS_REQUIRED(cs);
    void SwapRandom(size_t a, size_t b) const EXCLUSIVE_LOCKS_REQUIRED(cs);
    void Delete(nid_type nId) EXCLUSIVE_LOCKS_REQUIRED(cs);
    void ClearNew(int bucket, int position) EXCLUSIVE_LOCKS_REQUIRED(cs);
    void MakeTried(AddrInfo& info, nid_type nId) EXCLUSIVE_LOCKS_REQUIRED(cs);
    bool AddSingle(const CAddress& addr, const CNetAddr& source,
                   std::chrono::seconds time_penalty) EXCLUSIVE_LOCKS_REQUIRED(cs);
    /** Good with the collision discipline switched off (test_before_evict
     *  false) for ResolveCollisions, which evicts only once the incumbent
     *  has been tested. */
    bool Good_(const CService& addr, bool test_before_evict, NodeSeconds time) EXCLUSIVE_LOCKS_REQUIRED(cs);
};

template <typename Stream>
void AddrMan::Serialize(Stream& s) const
{
    LOCK(cs);

    flow::Serialize(s, FILE_FORMAT);
    // Increment lowest_compatible iff a newly introduced format is
    // incompatible with the previous one; FlowCoin has one format.
    flow::Serialize(s, static_cast<uint8_t>(INCOMPATIBILITY_BASE + FILE_FORMAT));
    flow::Serialize(s, m_key);
    flow::Serialize(s, m_n_new);
    flow::Serialize(s, m_n_tried);

    // XORed with 2^30 so a reader that does not check versions rejects it.
    flow::Serialize(s, ADDRMAN_NEW_BUCKET_COUNT ^ (1 << 30));
    std::unordered_map<nid_type, int> map_unk_ids;
    int n_ids = 0;
    for (const auto& [id, info] : m_map_info) {
        map_unk_ids[id] = n_ids;
        if (info.nRefCount > 0) {
            flow::Serialize(s, info);
            ++n_ids;
        }
    }
    n_ids = 0;
    for (const auto& [id, info] : m_map_info) {
        if (info.fInTried) {
            flow::Serialize(s, info);
            ++n_ids;
        }
    }
    for (int bucket = 0; bucket < ADDRMAN_NEW_BUCKET_COUNT; ++bucket) {
        int n_size = 0;
        for (int i = 0; i < ADDRMAN_BUCKET_SIZE; ++i) {
            if (m_vv_new[bucket][i] != NO_ID) ++n_size;
        }
        flow::Serialize(s, n_size);
        for (int i = 0; i < ADDRMAN_BUCKET_SIZE; ++i) {
            if (m_vv_new[bucket][i] != NO_ID) {
                flow::Serialize(s, map_unk_ids[m_vv_new[bucket][i]]);
            }
        }
    }
}

template <typename Stream>
void AddrMan::Unserialize(Stream& s)
{
    LOCK(cs);

    if (!m_v_random.empty()) throw DeserializeError{"addrman is not empty"};

    uint8_t format;
    flow::Unserialize(s, format);
    if (format != FILE_FORMAT) throw DeserializeError{"unsupported addrman format"};

    uint8_t compat;
    flow::Unserialize(s, compat);
    if (compat < INCOMPATIBILITY_BASE) {
        throw DeserializeError{"corrupt addrman: compat below the minimum"};
    }
    if (compat - INCOMPATIBILITY_BASE > FILE_FORMAT) {
        throw DeserializeError{"addrman format newer than this version supports"};
    }

    flow::Unserialize(s, m_key);
    flow::Unserialize(s, m_n_new);
    flow::Unserialize(s, m_n_tried);
    int n_u_buckets;
    flow::Unserialize(s, n_u_buckets);
    n_u_buckets ^= (1 << 30);

    if (m_n_new < 0 || m_n_new > ADDRMAN_NEW_BUCKET_COUNT * ADDRMAN_BUCKET_SIZE) {
        throw DeserializeError{"corrupt addrman: nNew out of range"};
    }
    if (m_n_tried < 0 || m_n_tried > ADDRMAN_TRIED_BUCKET_COUNT * ADDRMAN_BUCKET_SIZE) {
        throw DeserializeError{"corrupt addrman: nTried out of range"};
    }

    // Deserialize entries from the new table, by serialized index.
    for (int n = 0; n < m_n_new; ++n) {
        AddrInfo info;
        info.Unserialize(s);
        m_map_info[n] = info;
        m_map_addr[info] = n;
        m_map_info[n].nRandomPos = static_cast<int>(m_v_random.size());
        m_v_random.push_back(n);
    }
    m_n_id_count = m_n_new;

    // Deserialize entries from the tried table, dropping the ones whose
    // slot is already taken or whose address is not valid.
    int n_lost = 0;
    for (int n = 0; n < m_n_tried; ++n) {
        AddrInfo info;
        info.Unserialize(s);
        const int bucket = info.GetTriedBucket(m_key);
        const int pos = info.GetBucketPosition(m_key, false, bucket);
        if (info.IsValid() && m_vv_tried[bucket][pos] == NO_ID) {
            const nid_type id = m_n_id_count++;
            info.nRandomPos = static_cast<int>(m_v_random.size());
            info.fInTried = true;
            m_v_random.push_back(id);
            m_map_info[id] = info;
            m_map_addr[info] = id;
            m_vv_tried[bucket][pos] = id;
        } else {
            ++n_lost;
        }
    }
    m_n_tried -= n_lost;

    // Store positions in the new table buckets to apply later (if possible).
    std::vector<std::pair<int, int>> bucket_entries;
    for (int bucket = 0; bucket < n_u_buckets; ++bucket) {
        int num_entries;
        flow::Unserialize(s, num_entries);
        for (int n = 0; n < num_entries; ++n) {
            int entry_index;
            flow::Unserialize(s, entry_index);
            if (entry_index >= 0 && entry_index < m_n_new) {
                bucket_entries.emplace_back(bucket, entry_index);
            }
        }
    }

    // Bucketing depends on the key and the bucket count only, so a file
    // written with the current count restores its positions exactly; any
    // other count re-buckets by the entry's own source.
    const bool restore_bucketing = n_u_buckets == ADDRMAN_NEW_BUCKET_COUNT;
    for (const auto& [bucket_in, entry_index] : bucket_entries) {
        AddrInfo& info = m_map_info[entry_index];
        if (!info.IsValid()) continue;
        if (info.nRefCount >= ADDRMAN_NEW_BUCKETS_PER_ADDRESS) continue;
        if (restore_bucketing && bucket_in >= 0 && bucket_in < ADDRMAN_NEW_BUCKET_COUNT) {
            const int pos = info.GetBucketPosition(m_key, true, bucket_in);
            if (m_vv_new[bucket_in][pos] == NO_ID) {
                m_vv_new[bucket_in][pos] = entry_index;
                ++info.nRefCount;
                continue;
            }
        }
        const int bucket = info.GetNewBucket(m_key);
        const int pos = info.GetBucketPosition(m_key, true, bucket);
        if (m_vv_new[bucket][pos] == NO_ID) {
            m_vv_new[bucket][pos] = entry_index;
            ++info.nRefCount;
        }
    }

    // Prune new entries with refcount 0 (collisions or invalid address).
    std::vector<nid_type> prune;
    for (const auto& [id, info] : m_map_info) {
        if (!info.fInTried && info.nRefCount == 0) prune.push_back(id);
    }
    for (const nid_type id : prune) Delete(id);
}

} // namespace flow::net

#endif // FLOWCOIN_ADDRMAN_H
