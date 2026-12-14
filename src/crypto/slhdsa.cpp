// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// SLH-DSA-SHAKE-128s following FIPS 205. Two differences in the order of
// work, neither of which changes any output:
//
//  * XMSS and FORS trees are built level by level over all their leaves,
//    picking up the authentication path on the way, instead of computing
//    each authentication node with its own recursive xmss_node / fors_node
//    call. The number of hashes is the same, and every level is a run of
//    independent hashes.
//  * When signing, the root of each tree falls out of that computation, so
//    xmss_pkFromSig and fors_pkFromSig are only needed for verification.
//
// F, H and PRF hash at most 80 bytes, which fits one SHAKE256 block: the
// Keccak state is filled directly (input lanes plus padding) and permuted
// once. That state lives in the Hasher, which wipes it together with its
// copy of SK.seed when it goes out of scope.

#include <crypto/slhdsa.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/keccak.h>
#include <crypto/sha3.h>

#include <array>
#include <bit>
#include <cstring>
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

private:
    std::array<uint8_t, SIZE> m_bytes{};
};

// ---------------------------------------------------------------------------
// Tweakable hash functions (FIPS 205 section 11.1, SHAKE instantiation)
// ---------------------------------------------------------------------------

constexpr size_t SHAKE256_RATE{136};
// F and PRF hash PK.seed || ADRS || n bytes, H hashes PK.seed || ADRS || 2n
// bytes; both fit one block with room for the padding.
static_assert(N + Address::SIZE + 2 * N < SHAKE256_RATE);

class Hasher
{
public:
    /** sk_seed may be null when only verifying. */
    Hasher(const uint8_t* pk_seed, const uint8_t* sk_seed) noexcept
        : m_permute{KeccakActiveBackend().x1}
    {
        std::memcpy(m_pk_seed, pk_seed, N);
        if (sk_seed != nullptr) std::memcpy(m_sk_seed, sk_seed, N);
    }
    ~Hasher()
    {
        MemoryCleanse(m_sk_seed, sizeof(m_sk_seed));
        MemoryCleanse(m_state, sizeof(m_state));
    }
    Hasher(const Hasher&) = delete;
    Hasher& operator=(const Hasher&) = delete;

    /** F(PK.seed, ADRS, M1), M1 = N bytes. out may equal in. */
    void F(const Address& adrs, const uint8_t* in, uint8_t* out) noexcept { OneBlock(adrs, in, N, out); }
    /** H(PK.seed, ADRS, M2), M2 = 2N bytes. out may point into in. */
    void H(const Address& adrs, const uint8_t* in, uint8_t* out) noexcept { OneBlock(adrs, in, 2 * N, out); }
    /** PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed). */
    void PRF(const Address& adrs, uint8_t* out) noexcept { OneBlock(adrs, m_sk_seed, N, out); }
    /** T_l(PK.seed, ADRS, M), M = len bytes (l * N). */
    void T(const Address& adrs, const uint8_t* in, size_t len, uint8_t* out) const noexcept
    {
        SHAKE256 shake;
        shake.Write({m_pk_seed, N}).Write({adrs.data(), Address::SIZE}).Write({in, len});
        shake.Squeeze({out, N});
    }

private:
    /** SHAKE256(PK.seed || ADRS || in) to N bytes, for inputs that fit one block. */
    void OneBlock(const Address& adrs, const uint8_t* in, size_t in_len, uint8_t* out) noexcept
    {
        uint64_t* st = m_state;
        st[0] = ReadLE64(m_pk_seed);
        st[1] = ReadLE64(m_pk_seed + 8);
        for (size_t i = 0; i < Address::SIZE / 8; ++i) st[2 + i] = adrs.Lane(i);
        const size_t in_lanes = in_len / 8;
        for (size_t i = 0; i < in_lanes; ++i) st[6 + i] = ReadLE64(in + 8 * i);
        // pad10*1 with the SHAKE suffix bits: 0x1F right after the input and
        // 0x80 in the last byte of the block (byte 135, the top of lane 16).
        st[6 + in_lanes] = 0x1F;
        for (size_t i = 7 + in_lanes; i < KECCAK_LANES; ++i) st[i] = 0;
        st[(SHAKE256_RATE - 1) / 8] = 0x8000000000000000ULL;
        m_permute(st);
        WriteLE64(out, st[0]);
        WriteLE64(out + 8, st[1]);
    }

    KeccakPermutationFn m_permute;
    uint8_t m_pk_seed[N];
    uint8_t m_sk_seed[N]{};
    uint64_t m_state[KECCAK_LANES]{};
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

/** chain(X, i, s) (algorithm 5), in place: `steps` applications of F from hash index start. */
void Chain(Hasher& hasher, Address& adrs, uint8_t* x, uint32_t start, uint32_t steps) noexcept
{
    for (uint32_t j = start; j < start + steps; ++j) {
        adrs.SetHash(j);
        hasher.F(adrs, x, x);
    }
}

/** wots_pkGen (algorithm 6). adrs: layer and tree set, type WOTS_HASH, key pair set. */
void WotsPkGen(Hasher& hasher, Address adrs, uint8_t* pk) noexcept
{
    uint8_t ends[WOTS_LEN * N];
    Address sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(AddressType::WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        sk_adrs.SetChain(i);
        hasher.PRF(sk_adrs, ends + i * N);
        adrs.SetChain(i);
        Chain(hasher, adrs, ends + i * N, 0, W - 1);
    }
    Address pk_adrs = adrs;
    pk_adrs.SetTypeAndClear(AddressType::WOTS_PK);
    pk_adrs.SetKeyPair(adrs.KeyPair());
    hasher.T(pk_adrs, ends, sizeof(ends), pk);
}

/** wots_sign (algorithm 7). adrs as for WotsPkGen; msg is N bytes. */
void WotsSign(Hasher& hasher, Address adrs, const uint8_t* msg, uint8_t* sig) noexcept
{
    uint32_t digits[WOTS_LEN];
    WotsDigits(msg, digits);
    Address sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(AddressType::WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        sk_adrs.SetChain(i);
        hasher.PRF(sk_adrs, sig + i * N);
        adrs.SetChain(i);
        Chain(hasher, adrs, sig + i * N, 0, digits[i]);
    }
}

/** wots_pkFromSig (algorithm 8). */
void WotsPkFromSig(Hasher& hasher, Address adrs, const uint8_t* sig, const uint8_t* msg, uint8_t* pk) noexcept
{
    uint32_t digits[WOTS_LEN];
    WotsDigits(msg, digits);
    uint8_t ends[WOTS_LEN * N];
    std::memcpy(ends, sig, sizeof(ends));
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        adrs.SetChain(i);
        Chain(hasher, adrs, ends + i * N, digits[i], W - 1 - digits[i]);
    }
    Address pk_adrs = adrs;
    pk_adrs.SetTypeAndClear(AddressType::WOTS_PK);
    pk_adrs.SetKeyPair(adrs.KeyPair());
    hasher.T(pk_adrs, ends, sizeof(ends), pk);
}

// ---------------------------------------------------------------------------
// XMSS (FIPS 205 section 6)
// ---------------------------------------------------------------------------

/**
 * Build the XMSS tree at `adrs` (layer and tree address set) from all its
 * leaves (algorithm 9). Writes the root and, unless auth is null, the
 * authentication path of `leaf` (algorithm 10, lines 1 - 4).
 * nodes: scratch space for XMSS_LEAVES * N bytes.
 */
void XmssTree(Hasher& hasher, const Address& adrs, uint32_t leaf, uint8_t* auth, uint8_t* root,
              uint8_t* nodes) noexcept
{
    Address leaf_adrs = adrs;
    leaf_adrs.SetTypeAndClear(AddressType::WOTS_HASH);
    for (uint32_t i = 0; i < XMSS_LEAVES; ++i) {
        leaf_adrs.SetKeyPair(i);
        WotsPkGen(hasher, leaf_adrs, nodes + i * N);
    }
    Address node_adrs = adrs;
    node_adrs.SetTypeAndClear(AddressType::TREE);
    for (uint32_t z = 0; z < TREE_HEIGHT; ++z) {
        if (auth != nullptr) std::memcpy(auth + z * N, nodes + ((leaf >> z) ^ 1) * N, N);
        node_adrs.SetTreeHeight(z + 1);
        for (uint32_t i = 0; i < (XMSS_LEAVES >> (z + 1)); ++i) {
            node_adrs.SetTreeIndex(i);
            hasher.H(node_adrs, nodes + 2 * i * N, nodes + i * N);
        }
    }
    std::memcpy(root, nodes, N);
}

/** xmss_pkFromSig (algorithm 11). msg and root may be the same buffer. */
void XmssPkFromSig(Hasher& hasher, const Address& adrs, uint32_t leaf, const uint8_t* sig,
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

// ---------------------------------------------------------------------------
// FORS (FIPS 205 section 8)
// ---------------------------------------------------------------------------

/**
 * Build FORS tree `tree` (0 .. k-1) of the key pair in `adrs` (type
 * FORS_TREE, tree address and key pair set) from all its leaves. Writes the
 * secret value of leaf `leaf` followed by its authentication path, which is
 * this tree's part of the FORS signature (algorithm 16), and the tree root.
 * nodes: scratch space for FORS_LEAVES * N bytes.
 */
void ForsTree(Hasher& hasher, const Address& adrs, uint32_t tree, uint32_t leaf, uint8_t* sig,
              uint8_t* root, uint8_t* nodes) noexcept
{
    const uint32_t first = tree << FORS_HEIGHT; // global index of the tree's first leaf
    Address sk_adrs = adrs;                     // fors_skGen (algorithm 14)
    sk_adrs.SetTypeAndClear(AddressType::FORS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    Address node_adrs = adrs;
    node_adrs.SetTreeHeight(0);
    for (uint32_t i = 0; i < FORS_LEAVES; ++i) {
        uint8_t* node = nodes + i * N;
        sk_adrs.SetTreeIndex(first + i);
        hasher.PRF(sk_adrs, node);
        if (i == leaf) std::memcpy(sig, node, N);
        node_adrs.SetTreeIndex(first + i);
        hasher.F(node_adrs, node, node);
    }
    for (uint32_t z = 0; z < FORS_HEIGHT; ++z) {
        std::memcpy(sig + (1 + z) * N, nodes + ((leaf >> z) ^ 1) * N, N);
        node_adrs.SetTreeHeight(z + 1);
        const uint32_t first_z = first >> (z + 1);
        for (uint32_t i = 0; i < (FORS_LEAVES >> (z + 1)); ++i) {
            node_adrs.SetTreeIndex(first_z + i);
            hasher.H(node_adrs, nodes + 2 * i * N, nodes + i * N);
        }
    }
    std::memcpy(root, nodes, N);
}

/** fors_pkFromSig (algorithm 17). indices: base_2b(md, a, k). */
void ForsPkFromSig(Hasher& hasher, Address adrs, const uint8_t* sig, const uint32_t* indices,
                   uint8_t* pk) noexcept
{
    uint8_t roots[FORS_TREES * N];
    for (uint32_t t = 0; t < FORS_TREES; ++t) {
        const uint8_t* sk = sig + t * (FORS_HEIGHT + 1) * N;
        const uint8_t* auth = sk + N;
        uint8_t* node = roots + t * N;
        uint32_t index = (t << FORS_HEIGHT) + indices[t];
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(index);
        hasher.F(adrs, sk, node);
        uint8_t pair[2 * N];
        for (uint32_t z = 0; z < FORS_HEIGHT; ++z) {
            if (((indices[t] >> z) & 1) == 0) {
                std::memcpy(pair, node, N);
                std::memcpy(pair + N, auth + z * N, N);
            } else {
                std::memcpy(pair, auth + z * N, N);
                std::memcpy(pair + N, node, N);
            }
            index >>= 1;
            adrs.SetTreeHeight(z + 1);
            adrs.SetTreeIndex(index);
            hasher.H(adrs, pair, node);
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
// Signing and verification (FIPS 205 algorithms 19 and 20)
// ---------------------------------------------------------------------------

bool VerifyParts(std::span<const uint8_t> sig, const MessageParts& message,
                 std::span<const uint8_t, PUBLIC_KEY_SIZE> pk) noexcept
{
    if (sig.size() != SIGNATURE_SIZE) return false;
    const uint8_t* pk_seed = pk.data();
    const uint8_t* pk_root = pk.data() + N;
    const Digest digest = HashMessage(sig.data(), pk_seed, pk_root, message);
    Hasher hasher(pk_seed, nullptr);

    uint32_t indices[FORS_TREES];
    Base2b(digest.md, FORS_HEIGHT, FORS_TREES, indices);
    Address fors_adrs;
    fors_adrs.SetTree(digest.tree);
    fors_adrs.SetTypeAndClear(AddressType::FORS_TREE);
    fors_adrs.SetKeyPair(digest.leaf);
    uint8_t node[N];
    ForsPkFromSig(hasher, fors_adrs, sig.data() + N, indices, node);

    // ht_verify (algorithm 13)
    uint64_t tree = digest.tree;
    uint32_t leaf = digest.leaf;
    const uint8_t* xmss_sig = sig.data() + N + FORS_SIG_SIZE;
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

    Hasher hasher(pk_seed, sk_seed);
    std::vector<uint8_t> nodes(FORS_LEAVES * N); // tree scratch, XMSS trees need less

    // FORS signature of md, and the FORS public key (algorithms 16 and 17).
    uint32_t indices[FORS_TREES];
    Base2b(digest.md, FORS_HEIGHT, FORS_TREES, indices);
    Address fors_adrs;
    fors_adrs.SetTree(digest.tree);
    fors_adrs.SetTypeAndClear(AddressType::FORS_TREE);
    fors_adrs.SetKeyPair(digest.leaf);
    uint8_t* fors_sig = sig.data() + N;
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
    Hasher hasher(pk_seed, sk_seed);
    std::vector<uint8_t> nodes(XMSS_LEAVES * N);
    Address adrs;
    adrs.SetLayer(LAYERS - 1);
    uint8_t root[N];
    XmssTree(hasher, adrs, 0, nullptr, root, nodes.data());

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

} // namespace flow::crypto::slhdsa
