// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// SLH-DSA-SHAKE-128s following FIPS 205.
//
// Nearly all of the work is F, H and PRF, which hash at most 80 bytes and so
// are one Keccak permutation each, and most of those calls are independent
// of each other: the 512 leaves of an XMSS tree, the 4096 leaves of a FORS
// tree, the nodes of one tree level, the 35 chains of a WOTS+ signature. The
// code is therefore written for WAYS hashes at a time, WAYS being the number
// of states the active Keccak back end permutes in parallel
// (KeccakBackend::simd_states): 4 with AVX2, 8 with AVX-512 and 1 for the
// scalar back ends, which then run the plain sequential algorithm.
//
// Departures from the order of work in FIPS 205, none of which changes any
// output:
//
//  * XMSS and FORS trees are built level by level over all their leaves,
//    picking up the authentication path on the way, instead of computing
//    each authentication node with its own recursive xmss_node / fors_node
//    call. The number of hashes is the same.
//  * The WOTS+ keys of WAYS neighbouring XMSS leaves are generated in
//    lock-step, chain by chain.
//  * The chains of one WOTS+ signature are spread over the ways; a way that
//    finishes its chain moves on to the next one nobody has started.
//  * When signing, the root of each tree falls out of building it, so
//    xmss_pkFromSig and fors_pkFromSig are only needed for verification.

#include <crypto/slhdsa.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/keccak.h>
#include <crypto/sha3.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstring>
#include <type_traits>
#include <vector>

namespace flow::crypto::slhdsa {
namespace {

// ---------------------------------------------------------------------------
// Parameters (FIPS 205 table 2, SLH-DSA-SHAKE-128s)
// ---------------------------------------------------------------------------

constexpr unsigned FULL_HEIGHT{63}; // h
constexpr unsigned LAYERS{7};       // d
constexpr unsigned TREE_HEIGHT{9};  // h' = h / d
constexpr unsigned FORS_HEIGHT{12}; // a
constexpr unsigned FORS_TREES{14};  // k
constexpr unsigned LOG_W{4};        // lg_w
constexpr unsigned W{1U << LOG_W};  // w
constexpr size_t DIGEST_SIZE{30};   // m
static_assert(FULL_HEIGHT == LAYERS * TREE_HEIGHT);

// WOTS+ chain counts (FIPS 205 equations 5.1 - 5.4).
constexpr unsigned WOTS_LEN1{8 * N / LOG_W};
constexpr unsigned WOTS_LEN2{static_cast<unsigned>(std::bit_width(WOTS_LEN1 * (W - 1)) - 1) / LOG_W + 1};
constexpr unsigned WOTS_LEN{WOTS_LEN1 + WOTS_LEN2};
static_assert(WOTS_LEN1 == 32 && WOTS_LEN2 == 3);

constexpr size_t WOTS_SIG_SIZE{WOTS_LEN * N};
constexpr size_t XMSS_SIG_SIZE{WOTS_SIG_SIZE + TREE_HEIGHT * N};
constexpr size_t FORS_SIG_SIZE{FORS_TREES * (FORS_HEIGHT + 1) * N};
static_assert(SIGNATURE_SIZE == N + FORS_SIG_SIZE + LAYERS * XMSS_SIG_SIZE);

constexpr uint32_t XMSS_LEAVES{1U << TREE_HEIGHT};
constexpr uint32_t FORS_LEAVES{1U << FORS_HEIGHT};

// How the message digest is split (FIPS 205 algorithm 19, lines 7 - 10).
constexpr size_t MD_SIZE{(FORS_TREES * FORS_HEIGHT + 7) / 8};
constexpr size_t TREE_INDEX_SIZE{(FULL_HEIGHT - TREE_HEIGHT + 7) / 8};
constexpr size_t LEAF_INDEX_SIZE{(TREE_HEIGHT + 7) / 8};
static_assert(MD_SIZE + TREE_INDEX_SIZE + LEAF_INDEX_SIZE == DIGEST_SIZE);

// ---------------------------------------------------------------------------
// Hash addresses (FIPS 205 section 4.2)
// ---------------------------------------------------------------------------

enum class AddressType : uint32_t {
    WOTS_HASH = 0,
    WOTS_PK = 1,
    TREE = 2,
    FORS_TREE = 3,
    FORS_ROOTS = 4,
    WOTS_PRF = 5,
    FORS_PRF = 6,
};

/**
 * ADRS: layer (4 bytes), tree (12), type (4), then key pair (4), chain or
 * tree height (4), hash or tree index (4). All fields are big-endian.
 */
class Address
{
public:
    static constexpr size_t SIZE{32};

    void SetLayer(uint32_t layer) noexcept { WriteBE32(&m_bytes[0], layer); }
    void SetTree(uint64_t tree) noexcept
    {
        WriteBE32(&m_bytes[4], 0); // tree indices are below 2^54
        WriteBE64(&m_bytes[8], tree);
    }
    void SetTypeAndClear(AddressType type) noexcept
    {
        WriteBE32(&m_bytes[16], static_cast<uint32_t>(type));
        std::memset(&m_bytes[20], 0, 12);
    }
    void SetKeyPair(uint32_t key_pair) noexcept { WriteBE32(&m_bytes[20], key_pair); }
    void SetChain(uint32_t chain) noexcept { WriteBE32(&m_bytes[24], chain); }
    void SetTreeHeight(uint32_t height) noexcept { WriteBE32(&m_bytes[24], height); }
    void SetHash(uint32_t hash) noexcept { WriteBE32(&m_bytes[28], hash); }
    void SetTreeIndex(uint32_t index) noexcept { WriteBE32(&m_bytes[28], index); }

    uint32_t KeyPair() const noexcept { return ReadBE32(&m_bytes[20]); }
    /** Bytes 8i .. 8i + 7 as a little-endian Keccak lane. */
    uint64_t Lane(size_t i) const noexcept { return ReadLE64(&m_bytes[8 * i]); }
    const uint8_t* data() const noexcept { return m_bytes.data(); }

    /** Lane 2 (bytes 16 .. 23) of an address with this type and key pair. */
    static constexpr uint64_t TypeLane(AddressType type, uint32_t key_pair) noexcept
    {
        return uint64_t{std::byteswap(static_cast<uint32_t>(type))} | uint64_t{std::byteswap(key_pair)} << 32;
    }
    /** Lane 3 (bytes 24 .. 31): chain or tree height, then hash or tree index. */
    static constexpr uint64_t IndexLane(uint32_t chain_or_height, uint32_t hash_or_index) noexcept
    {
        return uint64_t{std::byteswap(chain_or_height)} | uint64_t{std::byteswap(hash_or_index)} << 32;
    }

private:
    std::array<uint8_t, SIZE> m_bytes{};
};

// ---------------------------------------------------------------------------
// Tweakable hash functions (FIPS 205 section 11.1, SHAKE instantiation)
// ---------------------------------------------------------------------------

constexpr size_t RATE_LANES{136 / 8}; // SHAKE256
// pad10*1 with the SHAKE suffix: 0x1F right after the input, 0x80 in the
// last byte of the block (the top of lane RATE_LANES - 1).
constexpr uint64_t PAD_FIRST{0x1F};
constexpr uint64_t PAD_LAST{0x8000000000000000ULL};

// PK.seed || ADRS || M as Keccak lanes.
constexpr size_t N_LANES{N / 8};
constexpr size_t ADRS_LANE{N_LANES};                      // ADRS lanes 0 .. 3
constexpr size_t TYPE_LANE{ADRS_LANE + 2};                // type and key pair
constexpr size_t INDEX_LANE{ADRS_LANE + 3};               // chain or height, hash or index
constexpr size_t MSG_LANE{ADRS_LANE + Address::SIZE / 8}; // M

/** Lane `row` of all WAYS interleaved states in `states`. */
template <unsigned WAYS>
void FillRow(uint64_t* states, size_t row, uint64_t value) noexcept
{
    for (unsigned j = 0; j < WAYS; ++j) states[WAYS * row + j] = value;
}

/**
 * The hash functions on WAYS inputs at once.
 *
 * A batch works on WAYS Keccak states laid out as KeccakF1600x4 and x8
 * expect: lane i of way j at index WAYS * i + j, so that row i (lane i of
 * every way) is contiguous. BeginF / BeginH write PK.seed, an ADRS and the
 * padding into every way; the caller then sets what differs between the
 * ways, permutes and reads each way's N-byte result. Ways a batch does not
 * need are permuted along and ignored.
 *
 * H and T on single inputs (the XMSS authentication path in verification,
 * the FORS and WOTS+ public key compressions) use the one-state
 * permutation. The Hasher wipes its copy of SK.seed and all its states when
 * it goes out of scope.
 */
template <unsigned WAYS>
class Hasher
{
public:
    static_assert(WAYS == 1 || WAYS == 4 || WAYS == 8);

    /** sk_seed may be null when only verifying. */
    Hasher(const uint8_t* pk_seed, const uint8_t* sk_seed) noexcept
    {
        const KeccakBackend& backend = KeccakActiveBackend();
        m_permute_one = backend.x1;
        m_permute = WAYS == 8 ? backend.x8 : WAYS == 4 ? backend.x4 : backend.x1;
        std::memcpy(m_pk_seed, pk_seed, N);
        for (size_t i = 0; i < N_LANES; ++i) {
            m_pk_lanes[i] = ReadLE64(pk_seed + 8 * i);
            if (sk_seed != nullptr) m_sk_lanes[i] = ReadLE64(sk_seed + 8 * i);
        }
    }
    ~Hasher()
    {
        MemoryCleanse(m_sk_lanes, sizeof(m_sk_lanes));
        MemoryCleanse(m_one, sizeof(m_one));
        MemoryCleanse(m_batch, sizeof(m_batch));
    }
    Hasher(const Hasher&) = delete;
    Hasher& operator=(const Hasher&) = delete;

    // --- Single inputs ---

    /** H(PK.seed, ADRS, M2), M2 = 2N bytes. */
    void H(const Address& adrs, const uint8_t* in, uint8_t* out) noexcept
    {
        uint64_t* st = m_one;
        for (size_t i = 0; i < N_LANES; ++i) st[i] = m_pk_lanes[i];
        for (size_t i = 0; i < Address::SIZE / 8; ++i) st[ADRS_LANE + i] = adrs.Lane(i);
        for (size_t i = 0; i < 2 * N_LANES; ++i) st[MSG_LANE + i] = ReadLE64(in + 8 * i);
        constexpr size_t PAD{MSG_LANE + 2 * N_LANES};
        st[PAD] = PAD_FIRST;
        for (size_t i = PAD + 1; i < KECCAK_LANES; ++i) st[i] = 0;
        st[RATE_LANES - 1] = PAD_LAST;
        m_permute_one(st);
        for (size_t i = 0; i < N_LANES; ++i) WriteLE64(out + 8 * i, st[i]);
    }
    /** T_l(PK.seed, ADRS, M), M = len bytes (l * N). */
    void T(const Address& adrs, const uint8_t* in, size_t len, uint8_t* out) const noexcept
    {
        SHAKE256 shake;
        shake.Write({m_pk_seed, N}).Write({adrs.data(), Address::SIZE}).Write({in, len});
        shake.Squeeze({out, N});
    }

    // --- Batches ---

    /** Start a batch of F or PRF calls (M of N bytes), every way at adrs. */
    void BeginF(const Address& adrs) noexcept { Begin<N_LANES>(adrs); }
    /** Start a batch of H calls (M of 2N bytes), every way at adrs. */
    void BeginH(const Address& adrs) noexcept { Begin<2 * N_LANES>(adrs); }
    /** Start a batch of F calls on the results of the previous batch. */
    void BeginNextF(const Address& adrs) noexcept
    {
        std::memcpy(Row(MSG_LANE), Row(0), N_LANES * WAYS * sizeof(uint64_t));
        Begin<N_LANES>(adrs);
    }

    /** Lane `row` of every way. */
    void SetRow(size_t row, uint64_t value) noexcept { FillRow<WAYS>(m_batch, row, value); }
    /** Lane `row` of way j from values[j]. */
    void SetRowFrom(size_t row, const uint64_t* values) noexcept
    {
        std::memcpy(Row(row), values, WAYS * sizeof(uint64_t));
    }
    /** Lane `row` of one way. */
    void SetLane(size_t row, unsigned way, uint64_t value) noexcept { Row(row)[way] = value; }
    /** Lanes first .. first + lanes - 1 of M in one way, from in. */
    void SetInput(unsigned way, size_t first, const uint8_t* in, size_t lanes) noexcept
    {
        for (size_t i = 0; i < lanes; ++i) Row(MSG_LANE + first + i)[way] = ReadLE64(in + 8 * i);
    }
    /** M = SK.seed in every way, for PRF. */
    void SetSecretSeedInput() noexcept
    {
        for (size_t i = 0; i < N_LANES; ++i) SetRow(MSG_LANE + i, m_sk_lanes[i]);
    }

    void Permute() noexcept { m_permute(m_batch); }

    /** The result of one way: N bytes. */
    void Output(unsigned way, uint8_t* out) const noexcept
    {
        for (size_t i = 0; i < N_LANES; ++i) WriteLE64(out + 8 * i, m_batch[WAYS * i + way]);
    }
    /** The results of all ways as rows (lanes 0 .. N_LANES - 1). */
    const uint64_t* OutputRows() const noexcept { return m_batch; }

    /**
     * T_l in every way. `rows` holds ADRS || M of each way as rows of WAYS
     * lanes, starting at row ADRS_LANE; this fills in the PK.seed rows
     * before it. `lanes` counts all lanes, PK.seed included. Writes the
     * result of way j to out + j * N.
     */
    void TRows(uint64_t* rows, size_t lanes, uint8_t* out) noexcept
    {
        for (size_t i = 0; i < N_LANES; ++i) FillRow<WAYS>(rows, i, m_pk_lanes[i]);
        uint64_t* st = m_batch;
        std::memset(st, 0, sizeof(m_batch));
        for (; lanes >= RATE_LANES; lanes -= RATE_LANES, rows += WAYS * RATE_LANES) {
            for (size_t k = 0; k < WAYS * RATE_LANES; ++k) st[k] ^= rows[k];
            m_permute(st);
        }
        for (size_t k = 0; k < WAYS * lanes; ++k) st[k] ^= rows[k];
        for (unsigned j = 0; j < WAYS; ++j) {
            st[WAYS * lanes + j] ^= PAD_FIRST;
            st[WAYS * (RATE_LANES - 1) + j] ^= PAD_LAST;
        }
        m_permute(st);
        for (unsigned j = 0; j < WAYS; ++j) Output(j, out + j * N);
    }

private:
    uint64_t* Row(size_t row) noexcept { return m_batch + WAYS * row; }

    /** PK.seed, adrs and the padding after an M of MSG_LANES lanes, in every way. */
    template <size_t MSG_LANES>
    void Begin(const Address& adrs) noexcept
    {
        constexpr size_t PAD{MSG_LANE + MSG_LANES};
        static_assert(PAD < RATE_LANES - 1); // one block, padding bytes in different lanes
        for (size_t i = 0; i < N_LANES; ++i) SetRow(i, m_pk_lanes[i]);
        for (size_t i = 0; i < Address::SIZE / 8; ++i) SetRow(ADRS_LANE + i, adrs.Lane(i));
        SetRow(PAD, PAD_FIRST);
        std::memset(Row(PAD + 1), 0, (RATE_LANES - 2 - PAD) * WAYS * sizeof(uint64_t));
        SetRow(RATE_LANES - 1, PAD_LAST);
        std::memset(Row(RATE_LANES), 0, (KECCAK_LANES - RATE_LANES) * WAYS * sizeof(uint64_t));
    }

    KeccakPermutationFn m_permute_one;
    KeccakPermutationFn m_permute;
    uint8_t m_pk_seed[N];
    uint64_t m_pk_lanes[N_LANES];
    uint64_t m_sk_lanes[N_LANES]{};
    uint64_t m_one[KECCAK_LANES]{};
    alignas(64) uint64_t m_batch[WAYS * KECCAK_LANES]{};
};

/** base_2b(X, b, out_len) (FIPS 205 algorithm 4): big-endian b-bit digits. */
void Base2b(const uint8_t* in, unsigned b, unsigned out_len, uint32_t* out) noexcept
{
    size_t pos = 0;
    unsigned bits = 0;
    uint32_t total = 0;
    for (unsigned i = 0; i < out_len; ++i) {
        while (bits < b) {
            total = (total << 8) + in[pos++];
            bits += 8;
        }
        bits -= b;
        out[i] = (total >> bits) & ((1U << b) - 1);
    }
}

// ---------------------------------------------------------------------------
// WOTS+ (FIPS 205 section 5)
// ---------------------------------------------------------------------------

/** The message digits followed by the checksum digits (algorithm 7, lines 1 - 9). */
void WotsDigits(const uint8_t* msg, uint32_t digits[WOTS_LEN]) noexcept
{
    Base2b(msg, LOG_W, WOTS_LEN1, digits);
    uint32_t csum = 0;
    for (unsigned i = 0; i < WOTS_LEN1; ++i) csum += W - 1 - digits[i];
    csum <<= (8 - (WOTS_LEN2 * LOG_W) % 8) % 8;
    constexpr size_t CSUM_BYTES{(WOTS_LEN2 * LOG_W + 7) / 8};
    uint8_t csum_bytes[CSUM_BYTES];
    for (size_t i = 0; i < CSUM_BYTES; ++i) {
        csum_bytes[i] = static_cast<uint8_t>(csum >> (8 * (CSUM_BYTES - 1 - i)));
    }
    Base2b(csum_bytes, LOG_W, WOTS_LEN2, digits + WOTS_LEN1);
}

/**
 * The XMSS leaves first .. first + WAYS - 1 of the tree at adrs (layer and
 * tree address set): wots_pkGen (algorithm 6) for WAYS key pairs in
 * lock-step. Each chain starts from its secret value, PRF with a WOTS_PRF
 * address, followed by W - 1 applications of F (chain, algorithm 5).
 */
template <unsigned WAYS>
void WotsLeaves(Hasher<WAYS>& hasher, const Address& adrs, uint32_t first, uint8_t* leaves) noexcept
{
    uint64_t prf_types[WAYS], hash_types[WAYS], pk_types[WAYS];
    for (unsigned j = 0; j < WAYS; ++j) {
        prf_types[j] = Address::TypeLane(AddressType::WOTS_PRF, first + j);
        hash_types[j] = Address::TypeLane(AddressType::WOTS_HASH, first + j);
        pk_types[j] = Address::TypeLane(AddressType::WOTS_PK, first + j);
    }
    // ADRS || chain ends of every key pair as rows: the input of T_len
    // (wots_pkGen lines 9 - 13) without PK.seed.
    constexpr size_t PK_LANES{MSG_LANE + WOTS_LEN * N_LANES};
    alignas(64) uint64_t pk_rows[WAYS * PK_LANES];

    for (uint32_t chain = 0; chain < WOTS_LEN; ++chain) {
        hasher.BeginF(adrs);
        hasher.SetRowFrom(TYPE_LANE, prf_types);
        hasher.SetRow(INDEX_LANE, Address::IndexLane(chain, 0));
        hasher.SetSecretSeedInput();
        hasher.Permute();
        for (uint32_t hash = 0; hash < W - 1; ++hash) {
            hasher.BeginNextF(adrs);
            hasher.SetRowFrom(TYPE_LANE, hash_types);
            hasher.SetRow(INDEX_LANE, Address::IndexLane(chain, hash));
            hasher.Permute();
        }
        std::memcpy(pk_rows + WAYS * (MSG_LANE + chain * N_LANES), hasher.OutputRows(),
                    WAYS * N_LANES * sizeof(uint64_t));
    }
    FillRow<WAYS>(pk_rows, ADRS_LANE, adrs.Lane(0));
    FillRow<WAYS>(pk_rows, ADRS_LANE + 1, adrs.Lane(1));
    std::memcpy(pk_rows + WAYS * TYPE_LANE, pk_types, sizeof(pk_types));
    FillRow<WAYS>(pk_rows, INDEX_LANE, 0);
    hasher.TRows(pk_rows, PK_LANES, leaves);
}

/**
 * Advance the WOTS_LEN chains in x (chain, algorithm 5, in place): chain i
 * is at hash index start[i] and needs steps[i] < W applications of F.
 * adrs: type WOTS_HASH, key pair set. Every way works on one chain at a
 * time and takes the next untouched chain when its own is done; the
 * longest chains go first, so that the ways run out of work together.
 */
template <unsigned WAYS>
void Chains(Hasher<WAYS>& hasher, const Address& adrs, uint8_t* x, const uint32_t* start,
            const uint32_t* steps) noexcept
{
    uint32_t order[WOTS_LEN];
    uint32_t count = 0;
    for (uint32_t s = W - 1; s > 0; --s) {
        for (uint32_t i = 0; i < WOTS_LEN; ++i) {
            if (steps[i] == s) order[count++] = i;
        }
    }
    uint32_t chain[WAYS], pos[WAYS], end[WAYS];
    uint32_t next = 0;
    // Give way j the next chain; false (and j idle) if none is left.
    auto assign = [&](unsigned j) {
        if (next == count) {
            pos[j] = end[j] = 0;
            return false;
        }
        const uint32_t i = order[next++];
        chain[j] = i;
        pos[j] = start[i];
        end[j] = start[i] + steps[i];
        return true;
    };
    unsigned busy = 0;
    for (unsigned j = 0; j < WAYS; ++j) busy += assign(j);
    while (busy > 0) {
        hasher.BeginF(adrs);
        for (unsigned j = 0; j < WAYS; ++j) {
            if (pos[j] == end[j]) continue;
            hasher.SetLane(INDEX_LANE, j, Address::IndexLane(chain[j], pos[j]));
            hasher.SetInput(j, 0, x + chain[j] * N, N_LANES);
        }
        hasher.Permute();
        for (unsigned j = 0; j < WAYS; ++j) {
            if (pos[j] == end[j]) continue;
            hasher.Output(j, x + chain[j] * N);
            if (++pos[j] == end[j] && !assign(j)) --busy;
        }
    }
}

/** wots_sign (algorithm 7). adrs: layer and tree set, type WOTS_HASH, key pair set; msg is N bytes. */
template <unsigned WAYS>
void WotsSign(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* msg, uint8_t* sig) noexcept
{
    uint32_t digits[WOTS_LEN];
    WotsDigits(msg, digits);
    Address sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(AddressType::WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    for (uint32_t first = 0; first < WOTS_LEN; first += WAYS) {
        const unsigned ways = std::min<uint32_t>(WAYS, WOTS_LEN - first);
        hasher.BeginF(sk_adrs);
        for (unsigned j = 0; j < ways; ++j) hasher.SetLane(INDEX_LANE, j, Address::IndexLane(first + j, 0));
        hasher.SetSecretSeedInput();
        hasher.Permute();
        for (unsigned j = 0; j < ways; ++j) hasher.Output(j, sig + (first + j) * N);
    }
    constexpr uint32_t FROM_START[WOTS_LEN]{};
    Chains(hasher, adrs, sig, FROM_START, digits);
}

/** wots_pkFromSig (algorithm 8). adrs as for WotsSign. */
template <unsigned WAYS>
void WotsPkFromSig(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* sig, const uint8_t* msg,
                   uint8_t* pk) noexcept
{
    uint32_t digits[WOTS_LEN], steps[WOTS_LEN];
    WotsDigits(msg, digits);
    for (unsigned i = 0; i < WOTS_LEN; ++i) steps[i] = W - 1 - digits[i];
    uint8_t ends[WOTS_LEN * N];
    std::memcpy(ends, sig, sizeof(ends));
    Chains(hasher, adrs, ends, digits, steps);
    Address pk_adrs = adrs;
    pk_adrs.SetTypeAndClear(AddressType::WOTS_PK);
    pk_adrs.SetKeyPair(adrs.KeyPair());
    hasher.T(pk_adrs, ends, sizeof(ends), pk);
}

// ---------------------------------------------------------------------------
// Merkle trees: XMSS (FIPS 205 section 6) and FORS (section 8)
// ---------------------------------------------------------------------------

/**
 * Hash the 2^height nodes in `nodes` (tree height 0, left to right) up to
 * the root, which ends up in the first N bytes. node_adrs: everything set
 * but tree height and index; first: tree index of the leftmost node. Copies
 * the authentication path of node `leaf` to auth (height * N bytes) unless
 * auth is null.
 */
template <unsigned WAYS>
void ReduceTree(Hasher<WAYS>& hasher, Address node_adrs, unsigned height, uint32_t first, uint32_t leaf,
                uint8_t* auth, uint8_t* nodes) noexcept
{
    for (unsigned z = 0; z < height; ++z) {
        if (auth != nullptr) std::memcpy(auth + z * N, nodes + ((leaf >> z) ^ 1) * N, N);
        node_adrs.SetTreeHeight(z + 1);
        const uint32_t count = uint32_t{1} << (height - 1 - z);
        const uint32_t first_z = first >> (z + 1);
        // Node i reads nodes 2i and 2i + 1 and replaces node i, which no
        // later batch of this level reads.
        for (uint32_t i = 0; i < count; i += WAYS) {
            const unsigned ways = std::min<uint32_t>(WAYS, count - i);
            hasher.BeginH(node_adrs);
            for (unsigned j = 0; j < ways; ++j) {
                hasher.SetLane(INDEX_LANE, j, Address::IndexLane(z + 1, first_z + i + j));
                hasher.SetInput(j, 0, nodes + 2 * (i + j) * N, 2 * N_LANES);
            }
            hasher.Permute();
            for (unsigned j = 0; j < ways; ++j) hasher.Output(j, nodes + (i + j) * N);
        }
    }
}

/**
 * Build the XMSS tree at `adrs` (layer and tree address set) from all its
 * leaves (algorithm 9). Writes the root and, unless auth is null, the
 * authentication path of `leaf` (algorithm 10, lines 1 - 4).
 * nodes: scratch space for XMSS_LEAVES * N bytes.
 */
template <unsigned WAYS>
void XmssTree(Hasher<WAYS>& hasher, const Address& adrs, uint32_t leaf, uint8_t* auth, uint8_t* root,
              uint8_t* nodes) noexcept
{
    static_assert(XMSS_LEAVES % WAYS == 0);
    for (uint32_t i = 0; i < XMSS_LEAVES; i += WAYS) WotsLeaves(hasher, adrs, i, nodes + i * N);
    Address node_adrs = adrs;
    node_adrs.SetTypeAndClear(AddressType::TREE);
    ReduceTree(hasher, node_adrs, TREE_HEIGHT, 0, leaf, auth, nodes);
    std::memcpy(root, nodes, N);
}

/** xmss_pkFromSig (algorithm 11). msg and root may be the same buffer. */
template <unsigned WAYS>
void XmssPkFromSig(Hasher<WAYS>& hasher, const Address& adrs, uint32_t leaf, const uint8_t* sig,
                   const uint8_t* msg, uint8_t* root) noexcept
{
    Address wots_adrs = adrs;
    wots_adrs.SetTypeAndClear(AddressType::WOTS_HASH);
    wots_adrs.SetKeyPair(leaf);
    uint8_t current[N];
    WotsPkFromSig(hasher, wots_adrs, sig, msg, current);

    const uint8_t* auth = sig + WOTS_SIG_SIZE;
    Address tree_adrs = adrs;
    tree_adrs.SetTypeAndClear(AddressType::TREE);
    uint8_t pair[2 * N];
    for (uint32_t z = 0; z < TREE_HEIGHT; ++z) {
        if (((leaf >> z) & 1) == 0) {
            std::memcpy(pair, current, N);
            std::memcpy(pair + N, auth + z * N, N);
        } else {
            std::memcpy(pair, auth + z * N, N);
            std::memcpy(pair + N, current, N);
        }
        tree_adrs.SetTreeHeight(z + 1);
        tree_adrs.SetTreeIndex(leaf >> (z + 1));
        hasher.H(tree_adrs, pair, current);
    }
    std::memcpy(root, current, N);
}

/**
 * Build FORS tree `tree` (0 .. k-1) of the key pair in `adrs` (type
 * FORS_TREE, tree address and key pair set) from all its leaves. Writes the
 * secret value of leaf `leaf` followed by its authentication path, which is
 * this tree's part of the FORS signature (algorithm 16), and the tree root.
 * nodes: scratch space for FORS_LEAVES * N bytes.
 */
template <unsigned WAYS>
void ForsTree(Hasher<WAYS>& hasher, const Address& adrs, uint32_t tree, uint32_t leaf, uint8_t* sig,
              uint8_t* root, uint8_t* nodes) noexcept
{
    static_assert(FORS_LEAVES % WAYS == 0);
    const uint32_t first = tree << FORS_HEIGHT; // tree index of the tree's first leaf
    Address sk_adrs = adrs;                     // fors_skGen (algorithm 14)
    sk_adrs.SetTypeAndClear(AddressType::FORS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    for (uint32_t i = 0; i < FORS_LEAVES; i += WAYS) {
        hasher.BeginF(sk_adrs);
        for (unsigned j = 0; j < WAYS; ++j) hasher.SetLane(INDEX_LANE, j, Address::IndexLane(0, first + i + j));
        hasher.SetSecretSeedInput();
        hasher.Permute();
        if (leaf >= i && leaf < i + WAYS) hasher.Output(leaf - i, sig);
        hasher.BeginNextF(adrs); // leaf = F of the secret value (fors_node, height 0)
        for (unsigned j = 0; j < WAYS; ++j) hasher.SetLane(INDEX_LANE, j, Address::IndexLane(0, first + i + j));
        hasher.Permute();
        for (unsigned j = 0; j < WAYS; ++j) hasher.Output(j, nodes + (i + j) * N);
    }
    ReduceTree(hasher, adrs, FORS_HEIGHT, first, leaf, sig + N, nodes);
    std::memcpy(root, nodes, N);
}

/**
 * fors_pkFromSig (algorithm 17), WAYS trees at a time. adrs as for
 * ForsTree; indices: base_2b(md, a, k).
 */
template <unsigned WAYS>
void ForsPkFromSig(Hasher<WAYS>& hasher, const Address& adrs, const uint8_t* sig, const uint32_t* indices,
                   uint8_t* pk) noexcept
{
    uint8_t roots[FORS_TREES * N];
    for (uint32_t t0 = 0; t0 < FORS_TREES; t0 += WAYS) {
        const unsigned ways = std::min<uint32_t>(WAYS, FORS_TREES - t0);
        uint32_t index[WAYS];
        hasher.BeginF(adrs);
        for (unsigned j = 0; j < ways; ++j) {
            const uint32_t t = t0 + j;
            index[j] = (t << FORS_HEIGHT) + indices[t];
            hasher.SetLane(INDEX_LANE, j, Address::IndexLane(0, index[j]));
            hasher.SetInput(j, 0, sig + t * (FORS_HEIGHT + 1) * N, N_LANES);
        }
        hasher.Permute();
        for (unsigned j = 0; j < ways; ++j) hasher.Output(j, roots + (t0 + j) * N);
        for (uint32_t z = 0; z < FORS_HEIGHT; ++z) {
            hasher.BeginH(adrs);
            for (unsigned j = 0; j < ways; ++j) {
                const uint32_t t = t0 + j;
                const uint8_t* node = roots + t * N;
                const uint8_t* auth = sig + t * (FORS_HEIGHT + 1) * N + (1 + z) * N;
                const bool right_child = ((index[j] >> z) & 1) != 0;
                hasher.SetInput(j, 0, right_child ? auth : node, N_LANES);
                hasher.SetInput(j, N_LANES, right_child ? node : auth, N_LANES);
                hasher.SetLane(INDEX_LANE, j, Address::IndexLane(z + 1, index[j] >> (z + 1)));
            }
            hasher.Permute();
            for (unsigned j = 0; j < ways; ++j) hasher.Output(j, roots + (t0 + j) * N);
        }
    }
    Address roots_adrs = adrs;
    roots_adrs.SetTypeAndClear(AddressType::FORS_ROOTS);
    roots_adrs.SetKeyPair(adrs.KeyPair());
    hasher.T(roots_adrs, roots, sizeof(roots), pk);
}

// ---------------------------------------------------------------------------
// Messages and digests
// ---------------------------------------------------------------------------

/**
 * The message as hashed by H_msg and PRF_msg: M' = 0x00 || len(ctx) || ctx
 * || M for the pure interface, M alone for the internal one. The parts are
 * absorbed one after another; the message is never copied.
 */
class MessageParts
{
public:
    static MessageParts Pure(std::span<const uint8_t> context, std::span<const uint8_t> message) noexcept
    {
        MessageParts parts{message};
        parts.m_prefix[1] = static_cast<uint8_t>(context.size());
        parts.m_prefix_size = 2;
        parts.m_context = context;
        return parts;
    }
    static MessageParts Internal(std::span<const uint8_t> message) noexcept { return MessageParts{message}; }

    void AbsorbInto(SHAKE256& shake) const noexcept
    {
        shake.Write({m_prefix, m_prefix_size}).Write(m_context).Write(m_message);
    }

private:
    explicit MessageParts(std::span<const uint8_t> message) noexcept : m_message{message} {}

    uint8_t m_prefix[2]{0x00, 0x00};
    size_t m_prefix_size{0};
    std::span<const uint8_t> m_context;
    std::span<const uint8_t> m_message;
};

struct Digest {
    uint8_t md[MD_SIZE];
    uint64_t tree; // idx_tree
    uint32_t leaf; // idx_leaf
};

/** H_msg and the split of its output (algorithm 19, lines 6 - 10). */
Digest HashMessage(const uint8_t* r, const uint8_t* pk_seed, const uint8_t* pk_root,
                   const MessageParts& message) noexcept
{
    uint8_t out[DIGEST_SIZE];
    SHAKE256 shake;
    shake.Write({r, N}).Write({pk_seed, N}).Write({pk_root, N});
    message.AbsorbInto(shake);
    shake.Squeeze(out);

    Digest digest;
    std::memcpy(digest.md, out, MD_SIZE);
    uint64_t tree = 0;
    for (size_t i = 0; i < TREE_INDEX_SIZE; ++i) tree = (tree << 8) | out[MD_SIZE + i];
    digest.tree = tree & ((uint64_t{1} << (FULL_HEIGHT - TREE_HEIGHT)) - 1);
    uint32_t leaf = 0;
    for (size_t i = 0; i < LEAF_INDEX_SIZE; ++i) leaf = (leaf << 8) | out[MD_SIZE + TREE_INDEX_SIZE + i];
    digest.leaf = leaf & (XMSS_LEAVES - 1);
    return digest;
}

// ---------------------------------------------------------------------------
// Batch width
// ---------------------------------------------------------------------------

std::atomic<unsigned> g_batch_width_for_testing{0};

/** Call fn with std::integral_constant<unsigned, WAYS> for the batch width to use. */
template <typename Fn>
decltype(auto) WithBatchWidth(Fn&& fn)
{
    const unsigned forced = g_batch_width_for_testing.load(std::memory_order_relaxed);
    const unsigned width = forced != 0 ? forced : KeccakActiveBackend().simd_states;
    if (width >= 8) return fn(std::integral_constant<unsigned, 8>{});
    if (width >= 4) return fn(std::integral_constant<unsigned, 4>{});
    return fn(std::integral_constant<unsigned, 1>{});
}

// ---------------------------------------------------------------------------
// Signing and verification (FIPS 205 algorithms 19 and 20)
// ---------------------------------------------------------------------------

/** FORS and hypertree part of slh_verify_internal (algorithm 20, lines 8 - 13). */
template <unsigned WAYS>
bool VerifyTrees(const uint8_t* sig, const Digest& digest, const uint8_t* pk_seed, const uint8_t* pk_root) noexcept
{
    Hasher<WAYS> hasher(pk_seed, nullptr);

    uint32_t indices[FORS_TREES];
    Base2b(digest.md, FORS_HEIGHT, FORS_TREES, indices);
    Address fors_adrs;
    fors_adrs.SetTree(digest.tree);
    fors_adrs.SetTypeAndClear(AddressType::FORS_TREE);
    fors_adrs.SetKeyPair(digest.leaf);
    uint8_t node[N];
    ForsPkFromSig(hasher, fors_adrs, sig + N, indices, node);

    // ht_verify (algorithm 13)
    uint64_t tree = digest.tree;
    uint32_t leaf = digest.leaf;
    const uint8_t* xmss_sig = sig + N + FORS_SIG_SIZE;
    for (uint32_t layer = 0; layer < LAYERS; ++layer) {
        Address adrs;
        adrs.SetLayer(layer);
        adrs.SetTree(tree);
        XmssPkFromSig(hasher, adrs, leaf, xmss_sig, node, node);
        leaf = static_cast<uint32_t>(tree & (XMSS_LEAVES - 1));
        tree >>= TREE_HEIGHT;
        xmss_sig += XMSS_SIG_SIZE;
    }
    return std::memcmp(node, pk_root, N) == 0;
}

/** FORS and hypertree part of slh_sign_internal (algorithm 19, lines 11 - 16). */
template <unsigned WAYS>
void SignTrees(uint8_t* sig, const Digest& digest, const uint8_t* sk_seed, const uint8_t* pk_seed)
{
    Hasher<WAYS> hasher(pk_seed, sk_seed);
    std::vector<uint8_t> nodes(FORS_LEAVES * N); // tree scratch, XMSS trees need less

    // FORS signature of md, and the FORS public key (algorithms 16 and 17).
    uint32_t indices[FORS_TREES];
    Base2b(digest.md, FORS_HEIGHT, FORS_TREES, indices);
    Address fors_adrs;
    fors_adrs.SetTree(digest.tree);
    fors_adrs.SetTypeAndClear(AddressType::FORS_TREE);
    fors_adrs.SetKeyPair(digest.leaf);
    uint8_t* fors_sig = sig + N;
    uint8_t roots[FORS_TREES * N];
    for (uint32_t t = 0; t < FORS_TREES; ++t) {
        ForsTree(hasher, fors_adrs, t, indices[t], fors_sig + t * (FORS_HEIGHT + 1) * N, roots + t * N,
                 nodes.data());
    }
    Address roots_adrs = fors_adrs;
    roots_adrs.SetTypeAndClear(AddressType::FORS_ROOTS);
    roots_adrs.SetKeyPair(digest.leaf);
    uint8_t node[N];
    hasher.T(roots_adrs, roots, sizeof(roots), node);

    // Hypertree signature of the FORS public key (algorithm 12).
    uint64_t tree = digest.tree;
    uint32_t leaf = digest.leaf;
    uint8_t* xmss_sig = fors_sig + FORS_SIG_SIZE;
    for (uint32_t layer = 0; layer < LAYERS; ++layer) {
        Address adrs;
        adrs.SetLayer(layer);
        adrs.SetTree(tree);
        Address wots_adrs = adrs;
        wots_adrs.SetTypeAndClear(AddressType::WOTS_HASH);
        wots_adrs.SetKeyPair(leaf);
        WotsSign(hasher, wots_adrs, node, xmss_sig);
        XmssTree(hasher, adrs, leaf, xmss_sig + WOTS_SIG_SIZE, node, nodes.data());
        leaf = static_cast<uint32_t>(tree & (XMSS_LEAVES - 1));
        tree >>= TREE_HEIGHT;
        xmss_sig += XMSS_SIG_SIZE;
    }
}

bool VerifyParts(std::span<const uint8_t> sig, const MessageParts& message,
                 std::span<const uint8_t, PUBLIC_KEY_SIZE> pk) noexcept
{
    if (sig.size() != SIGNATURE_SIZE) return false;
    const uint8_t* pk_seed = pk.data();
    const uint8_t* pk_root = pk.data() + N;
    const Digest digest = HashMessage(sig.data(), pk_seed, pk_root, message);
    return WithBatchWidth([&]<unsigned WAYS>(std::integral_constant<unsigned, WAYS>) {
        return VerifyTrees<WAYS>(sig.data(), digest, pk_seed, pk_root);
    });
}

bool SignParts(std::span<uint8_t, SIGNATURE_SIZE> sig, const MessageParts& message,
               std::span<const uint8_t, SECRET_KEY_SIZE> sk, std::span<const uint8_t> addrnd)
{
    if (!addrnd.empty() && addrnd.size() != N) {
        std::memset(sig.data(), 0, SIGNATURE_SIZE);
        return false;
    }
    const uint8_t* sk_seed = sk.data();
    const uint8_t* sk_prf = sk.data() + N;
    const uint8_t* pk_seed = sk.data() + 2 * N;
    const uint8_t* pk_root = sk.data() + 3 * N;
    // Deterministic variant: opt_rand = PK.seed (FIPS 205 algorithm 19, line 2).
    const uint8_t* opt_rand = addrnd.empty() ? pk_seed : addrnd.data();

    // R = PRF_msg(SK.prf, opt_rand, M), the first N bytes of the signature.
    uint8_t* r = sig.data();
    {
        SHAKE256 prf_msg;
        prf_msg.Write({sk_prf, N}).Write({opt_rand, N});
        message.AbsorbInto(prf_msg);
        prf_msg.Squeeze({r, N});
    }
    const Digest digest = HashMessage(r, pk_seed, pk_root, message);
    WithBatchWidth([&]<unsigned WAYS>(std::integral_constant<unsigned, WAYS>) {
        SignTrees<WAYS>(sig.data(), digest, sk_seed, pk_seed);
    });

    // Never release a signature that does not verify: a fault in any tree
    // computation would otherwise expose one-time keys used for two
    // different messages. Verification costs about 0.1% of signing.
    const std::span<const uint8_t, PUBLIC_KEY_SIZE> pk{sk.data() + 2 * N, PUBLIC_KEY_SIZE};
    if (!VerifyParts(sig, message, pk)) {
        std::memset(sig.data(), 0, SIGNATURE_SIZE);
        return false;
    }
    return true;
}

} // namespace

void KeyGenFromSeeds(std::span<const uint8_t, SEED_SIZE> seeds, std::span<uint8_t, SECRET_KEY_SIZE> secret_key,
                     std::span<uint8_t, PUBLIC_KEY_SIZE> public_key)
{
    const uint8_t* sk_seed = seeds.data();
    const uint8_t* pk_seed = seeds.data() + 2 * N;
    uint8_t root[N];
    WithBatchWidth([&]<unsigned WAYS>(std::integral_constant<unsigned, WAYS>) {
        Hasher<WAYS> hasher(pk_seed, sk_seed);
        std::vector<uint8_t> nodes(XMSS_LEAVES * N);
        Address adrs;
        adrs.SetLayer(LAYERS - 1);
        XmssTree(hasher, adrs, 0, nullptr, root, nodes.data());
    });

    std::memcpy(secret_key.data(), seeds.data(), SEED_SIZE);
    std::memcpy(secret_key.data() + SEED_SIZE, root, N);
    std::memcpy(public_key.data(), pk_seed, N);
    std::memcpy(public_key.data() + N, root, N);
}

bool Sign(std::span<uint8_t, SIGNATURE_SIZE> signature, std::span<const uint8_t> message,
          std::span<const uint8_t> context, std::span<const uint8_t, SECRET_KEY_SIZE> secret_key,
          std::span<const uint8_t> addrnd)
{
    if (context.size() > MAX_CONTEXT_SIZE) {
        std::memset(signature.data(), 0, SIGNATURE_SIZE);
        return false;
    }
    return SignParts(signature, MessageParts::Pure(context, message), secret_key, addrnd);
}

bool Verify(std::span<const uint8_t> signature, std::span<const uint8_t> message,
            std::span<const uint8_t> context, std::span<const uint8_t, PUBLIC_KEY_SIZE> public_key) noexcept
{
    if (context.size() > MAX_CONTEXT_SIZE) return false;
    return VerifyParts(signature, MessageParts::Pure(context, message), public_key);
}

bool SignInternal(std::span<uint8_t, SIGNATURE_SIZE> signature, std::span<const uint8_t> message,
                  std::span<const uint8_t, SECRET_KEY_SIZE> secret_key, std::span<const uint8_t> addrnd)
{
    return SignParts(signature, MessageParts::Internal(message), secret_key, addrnd);
}

bool VerifyInternal(std::span<const uint8_t> signature, std::span<const uint8_t> message,
                    std::span<const uint8_t, PUBLIC_KEY_SIZE> public_key) noexcept
{
    return VerifyParts(signature, MessageParts::Internal(message), public_key);
}

void SetBatchWidthForTesting(unsigned width) noexcept
{
    g_batch_width_for_testing.store(width, std::memory_order_relaxed);
}

} // namespace flow::crypto::slhdsa
