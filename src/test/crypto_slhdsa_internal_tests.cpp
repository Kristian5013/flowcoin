// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of the SLH-DSA building blocks in src/crypto/slhdsa/: the address
// encoding, toInt and base_2b, the batched hash functions, and WOTS+, XMSS
// and FORS. Each block runs at every batch width (1, 4 and 8) and is
// checked against the others and against reference code that follows the
// FIPS 205 pseudocode literally, with plain SHAKE256 calls. The end-to-end
// vectors from OpenSSL are in crypto_slhdsa_tests.cpp.

#include <test/util/framework.h>
#include <test/util/keccak_backends.h>

#include <crypto/common.h>
#include <crypto/keccak.h>
#include <crypto/sha3.h>
#include <crypto/slhdsa/address.h>
#include <crypto/slhdsa/encoding.h>
#include <crypto/slhdsa/fors.h>
#include <crypto/slhdsa/hasher.h>
#include <crypto/slhdsa/params.h>
#include <crypto/slhdsa/wots.h>
#include <crypto/slhdsa/xmss.h>
#include <util/strencodings.h>

#include <array>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::crypto;
using namespace flow::crypto::slhdsa;
using namespace flow::crypto::slhdsa::detail;

namespace {

using Node = std::array<uint8_t, N>;
using Bytes = std::vector<uint8_t>;

/** `len` deterministic test bytes: SHAKE256(label). */
Bytes TestBytes(std::string_view label, size_t len)
{
    Bytes out(len);
    Shake256(out, StringBytes(label));
    return out;
}

bool Equal(const uint8_t* a, const uint8_t* b, size_t len) { return std::memcmp(a, b, len) == 0; }

// ---------------------------------------------------------------------------
// Reference code: FIPS 205 pseudocode, one SHAKE256 call per hash
// ---------------------------------------------------------------------------

struct Seeds {
    Bytes pk = TestBytes("FlowCoin SLH-DSA test PK.seed", N);
    Bytes sk = TestBytes("FlowCoin SLH-DSA test SK.seed", N);
};

const Seeds& TestSeeds()
{
    static const Seeds seeds;
    return seeds;
}

/** F, H, PRF and T_l (section 11.1): SHAKE256(PK.seed || ADRS || M), N bytes. */
Node RefHash(const Address& adrs, std::span<const uint8_t> m)
{
    Node out;
    SHAKE256 shake;
    shake.Write(TestSeeds().pk).Write({adrs.data(), Address::SIZE}).Write(m);
    shake.Squeeze(out);
    return out;
}

/** chain (algorithm 5). */
Node RefChain(Node x, uint32_t start, uint32_t steps, Address adrs)
{
    for (uint32_t j = start; j < start + steps; ++j) {
        adrs.SetHash(j);
        x = RefHash(adrs, x);
    }
    return x;
}

/** The secret value of WOTS+ chain i (wots_pkGen and wots_sign). */
Node RefWotsSecret(const Address& adrs, uint32_t i)
{
    Address sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(AddressType::WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    sk_adrs.SetChain(i);
    return RefHash(sk_adrs, TestSeeds().sk);
}

/** wots_pkGen (algorithm 6). adrs: type WOTS_HASH, key pair set. */
Node RefWotsPkGen(Address adrs)
{
    Bytes tmp;
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        adrs.SetChain(i);
        const Node end = RefChain(RefWotsSecret(adrs, i), 0, W - 1, adrs);
        tmp.insert(tmp.end(), end.begin(), end.end());
    }
    Address pk_adrs = adrs;
    pk_adrs.SetTypeAndClear(AddressType::WOTS_PK);
    pk_adrs.SetKeyPair(adrs.KeyPair());
    return RefHash(pk_adrs, tmp);
}

/** wots_sign (algorithm 7). */
Bytes RefWotsSign(Address adrs, const uint8_t* msg)
{
    uint32_t digits[WOTS_LEN];
    WotsDigits(msg, digits); // checked against hand-computed digits below
    Bytes sig;
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        adrs.SetChain(i);
        const Node value = RefChain(RefWotsSecret(adrs, i), 0, digits[i], adrs);
        sig.insert(sig.end(), value.begin(), value.end());
    }
    return sig;
}

/** fors_skGen (algorithm 14). */
Node RefForsSecret(const Address& adrs, uint32_t index)
{
    Address sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(AddressType::FORS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    sk_adrs.SetTreeIndex(index);
    return RefHash(sk_adrs, TestSeeds().sk);
}

/** fors_node (algorithm 15), recursive. */
Node RefForsNode(uint32_t i, uint32_t z, Address adrs)
{
    if (z == 0) {
        const Node sk = RefForsSecret(adrs, i);
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(i);
        return RefHash(adrs, sk);
    }
    const Node left = RefForsNode(2 * i, z - 1, adrs);
    const Node right = RefForsNode(2 * i + 1, z - 1, adrs);
    uint8_t pair[2 * N];
    std::memcpy(pair, left.data(), N);
    std::memcpy(pair + N, right.data(), N);
    adrs.SetTreeHeight(z);
    adrs.SetTreeIndex(i);
    return RefHash(adrs, pair);
}

/** Tree t's part of fors_sign (algorithm 16): secret value, then authentication path. */
Bytes RefForsTreeSig(const Address& adrs, uint32_t t, uint32_t index)
{
    const Node sk = RefForsSecret(adrs, (t << FORS_HEIGHT) + index);
    Bytes sig(sk.begin(), sk.end());
    for (uint32_t j = 0; j < FORS_HEIGHT; ++j) {
        const uint32_t s = (index >> j) ^ 1;
        const Node auth = RefForsNode((t << (FORS_HEIGHT - j)) + s, j, adrs);
        sig.insert(sig.end(), auth.begin(), auth.end());
    }
    return sig;
}

/** Address of the tree used by the WOTS+ and XMSS tests: layer 2, tree 0x2a5a5a5a5a5a5. */
Address TreeAddress()
{
    Address adrs;
    adrs.SetLayer(2);
    adrs.SetTree(0x2A5A5A5A5A5A5ULL);
    return adrs;
}

/** Address of the FORS key pair used by the FORS tests. */
Address ForsKeyAddress()
{
    Address adrs;
    adrs.SetTree(0x123456789ABCDULL);
    adrs.SetTypeAndClear(AddressType::FORS_TREE);
    adrs.SetKeyPair(0x1A5);
    return adrs;
}

/** Undo a forced batch width when a test ends. */
struct RestoreWidth {
    ~RestoreWidth() { SetBatchWidthForTesting(0); }
};

// ---------------------------------------------------------------------------
// Checks run at each batch width
// ---------------------------------------------------------------------------

/** Every batch operation of the Hasher against RefHash, with different inputs per way. */
template <unsigned WAYS>
void CheckHasher()
{
    const Seeds& seeds = TestSeeds();
    Hasher<WAYS> hasher(seeds.pk.data(), seeds.sk.data());
    Address base = TreeAddress();

    // H, also against the single-input H.
    base.SetTypeAndClear(AddressType::TREE);
    const Bytes h_in = TestBytes("H inputs", WAYS * 2 * N);
    hasher.BeginH(base);
    for (unsigned j = 0; j < WAYS; ++j) {
        hasher.SetLane(INDEX_LANE, j, Address::IndexLane(3, 100 + j));
        hasher.SetInput(j, 0, h_in.data() + j * 2 * N, 2 * N_LANES);
    }
    hasher.Permute();
    for (unsigned j = 0; j < WAYS; ++j) {
        Address adrs = base;
        adrs.SetTreeHeight(3);
        adrs.SetTreeIndex(100 + j);
        const Node expected = RefHash(adrs, {h_in.data() + j * 2 * N, 2 * N});
        Node batch, single;
        hasher.Output(j, batch.data());
        hasher.H(adrs, h_in.data() + j * 2 * N, single.data());
        FLOW_CHECK(batch == expected);
        FLOW_CHECK(single == expected);
    }

    // PRF with a different key pair per way, then F of its results.
    Address prf_adrs = base;
    prf_adrs.SetTypeAndClear(AddressType::WOTS_PRF);
    prf_adrs.SetChain(7);
    uint64_t prf_types[WAYS], hash_types[WAYS];
    for (unsigned j = 0; j < WAYS; ++j) {
        prf_types[j] = Address::TypeLane(AddressType::WOTS_PRF, 40 + j);
        hash_types[j] = Address::TypeLane(AddressType::WOTS_HASH, 40 + j);
    }
    hasher.BeginF(prf_adrs);
    hasher.SetRowFrom(TYPE_LANE, prf_types);
    hasher.SetSecretSeedInput();
    hasher.Permute();
    Node secrets[WAYS];
    for (unsigned j = 0; j < WAYS; ++j) {
        Address adrs = prf_adrs;
        adrs.SetKeyPair(40 + j);
        secrets[j] = RefHash(adrs, seeds.sk);
        Node got;
        hasher.Output(j, got.data());
        FLOW_CHECK(got == secrets[j]);
    }
    Address chain_adrs = base;
    chain_adrs.SetTypeAndClear(AddressType::WOTS_HASH);
    hasher.BeginNextF(chain_adrs);
    hasher.SetRowFrom(TYPE_LANE, hash_types);
    hasher.SetRow(INDEX_LANE, Address::IndexLane(7, 0));
    hasher.Permute();
    for (unsigned j = 0; j < WAYS; ++j) {
        Address adrs = chain_adrs;
        adrs.SetKeyPair(40 + j);
        adrs.SetChain(7);
        Node got;
        hasher.Output(j, got.data());
        FLOW_CHECK(got == RefHash(adrs, secrets[j]));
    }

    // T_l over rows, for inputs that end before, at and after block ends,
    // also against the single-input T.
    for (const size_t msg_lanes : {size_t{N_LANES}, RATE_LANES - MSG_LANE, 2 * RATE_LANES - MSG_LANE,
                                   size_t{WOTS_LEN * N_LANES}}) {
        const size_t lanes = MSG_LANE + msg_lanes;
        const Bytes msgs = TestBytes("T inputs", WAYS * msg_lanes * 8);
        std::vector<uint64_t> rows(WAYS * lanes);
        Address t_adrs = base;
        t_adrs.SetTypeAndClear(AddressType::WOTS_PK);
        for (unsigned j = 0; j < WAYS; ++j) {
            t_adrs.SetKeyPair(j);
            for (size_t i = 0; i < Address::SIZE / 8; ++i) rows[WAYS * (ADRS_LANE + i) + j] = t_adrs.Lane(i);
            for (size_t i = 0; i < msg_lanes; ++i) {
                rows[WAYS * (MSG_LANE + i) + j] = ReadLE64(msgs.data() + (j * msg_lanes + i) * 8);
            }
        }
        Bytes out(WAYS * N);
        hasher.TRows(rows.data(), lanes, out.data());
        for (unsigned j = 0; j < WAYS; ++j) {
            t_adrs.SetKeyPair(j);
            const std::span<const uint8_t> msg{msgs.data() + j * msg_lanes * 8, msg_lanes * 8};
            const Node expected = RefHash(t_adrs, msg);
            Node single;
            hasher.T(t_adrs, msg.data(), msg.size(), single.data());
            FLOW_CHECK(Equal(out.data() + j * N, expected.data(), N));
            FLOW_CHECK(single == expected);
        }
    }
}

/** The leaves of key pairs 0 .. 7 of TreeAddress(). */
template <unsigned WAYS>
Bytes WotsLeavesWith()
{
    Hasher<WAYS> hasher(TestSeeds().pk.data(), TestSeeds().sk.data());
    Bytes leaves(8 * N);
    for (uint32_t i = 0; i < 8; i += WAYS) WotsLeaves(hasher, TreeAddress(), i, leaves.data() + i * N);
    return leaves;
}

/**
 * WOTS+ signatures of key pair 5 of TreeAddress(): equal to the reference,
 * and verifying against its leaf.
 */
template <unsigned WAYS>
void CheckWotsSignatures(const Bytes& leaves)
{
    Hasher<WAYS> hasher(TestSeeds().pk.data(), TestSeeds().sk.data());
    Address adrs = TreeAddress();
    adrs.SetTypeAndClear(AddressType::WOTS_HASH);
    adrs.SetKeyPair(5);
    // All digits 0, all message digits 15, and random digits: chains that
    // need no work, the full W - 1 steps, or anything in between.
    for (const Bytes& msg : {Bytes(N, 0x00), Bytes(N, 0xFF), TestBytes("WOTS+ message", N)}) {
        Bytes sig(WOTS_SIG_SIZE);
        WotsSign(hasher, adrs, msg.data(), sig.data());
        FLOW_CHECK(sig == RefWotsSign(adrs, msg.data()));
        Node pk;
        WotsPkFromSig(hasher, adrs, sig.data(), msg.data(), pk.data());
        FLOW_CHECK(Equal(pk.data(), leaves.data() + 5 * N, N));
        Bytes other = msg;
        other[0] ^= 0x10;
        WotsPkFromSig(hasher, adrs, sig.data(), other.data(), pk.data());
        FLOW_CHECK(!Equal(pk.data(), leaves.data() + 5 * N, N));
    }
}

/**
 * XMSS tree of TreeAddress(): the authentication path of `leaf` and the
 * root, with xmss_pkFromSig leading back to the root. Returns the root.
 */
template <unsigned WAYS>
Node CheckXmss(uint32_t leaf)
{
    Hasher<WAYS> hasher(TestSeeds().pk.data(), TestSeeds().sk.data());
    Bytes nodes(XMSS_LEAVES * N), sig(XMSS_SIG_SIZE);
    const Bytes msg = TestBytes("XMSS message", N);
    Address wots_adrs = TreeAddress();
    wots_adrs.SetTypeAndClear(AddressType::WOTS_HASH);
    wots_adrs.SetKeyPair(leaf);
    WotsSign(hasher, wots_adrs, msg.data(), sig.data());
    Node root;
    XmssTree(hasher, TreeAddress(), leaf, sig.data() + WOTS_SIG_SIZE, root.data(), nodes.data());

    Node from_sig;
    XmssPkFromSig(hasher, TreeAddress(), leaf, sig.data(), msg.data(), from_sig.data());
    FLOW_CHECK(from_sig == root);
    sig[WOTS_SIG_SIZE + 3 * N] ^= 0x01; // an authentication node
    XmssPkFromSig(hasher, TreeAddress(), leaf, sig.data(), msg.data(), from_sig.data());
    FLOW_CHECK(from_sig != root);
    return root;
}

struct ForsResult {
    Bytes sig = Bytes(FORS_SIG_SIZE);
    Node pk{};
};

/** fors_sign of md, checked against fors_pkFromSig. */
template <unsigned WAYS>
ForsResult CheckFors(const Bytes& md)
{
    Hasher<WAYS> hasher(TestSeeds().pk.data(), TestSeeds().sk.data());
    Bytes nodes(FORS_LEAVES * N);
    ForsResult result;
    ForsSign(hasher, md.data(), ForsKeyAddress(), result.sig.data(), result.pk.data(), nodes.data());

    Node from_sig;
    ForsPkFromSig(hasher, result.sig.data(), md.data(), ForsKeyAddress(), from_sig.data());
    FLOW_CHECK(from_sig == result.pk);
    Bytes bad = result.sig;
    bad[FORS_SIG_SIZE - 1] ^= 0x01; // the top authentication node of the last tree
    ForsPkFromSig(hasher, bad.data(), md.data(), ForsKeyAddress(), from_sig.data());
    FLOW_CHECK(from_sig != result.pk);
    return result;
}

} // namespace

FLOW_TEST(slhdsa_internal, address_layout)
{
    Address adrs;
    adrs.SetLayer(0x01020304);
    adrs.SetTree(0x0011223344556677ULL);
    adrs.SetTypeAndClear(AddressType::FORS_PRF);
    adrs.SetKeyPair(0x0A0B0C0D);
    adrs.SetTreeHeight(0x0E0F1011);
    adrs.SetTreeIndex(0x12131415);
    FLOW_CHECK_EQUAL(HexStr(std::span{adrs.data(), Address::SIZE}),
                     std::string{"01020304" "00000000" "0011223344556677" "00000006" "0a0b0c0d" "0e0f1011" "12131415"});
    FLOW_CHECK_EQUAL(adrs.KeyPair(), 0x0A0B0C0DU);
    FLOW_CHECK_EQUAL(adrs.Lane(2), Address::TypeLane(AddressType::FORS_PRF, 0x0A0B0C0D));
    FLOW_CHECK_EQUAL(adrs.Lane(3), Address::IndexLane(0x0E0F1011, 0x12131415));

    // setTypeAndClear clears everything after the type.
    adrs.SetTypeAndClear(AddressType::TREE);
    FLOW_CHECK_EQUAL(HexStr(std::span{adrs.data(), Address::SIZE}),
                     std::string{"01020304" "00000000" "0011223344556677" "00000002" "00000000" "00000000" "00000000"});
    FLOW_CHECK_EQUAL(adrs.Lane(2), Address::TypeLane(AddressType::TREE, 0));
    FLOW_CHECK_EQUAL(adrs.Lane(3), Address::IndexLane(0, 0));

    // Chain and hash share the bytes of tree height and tree index.
    adrs.SetTypeAndClear(AddressType::WOTS_HASH);
    adrs.SetKeyPair(0x89ABCDEF);
    adrs.SetChain(34);
    adrs.SetHash(0x80000001);
    FLOW_CHECK_EQUAL(adrs.Lane(2), Address::TypeLane(AddressType::WOTS_HASH, 0x89ABCDEF));
    FLOW_CHECK_EQUAL(adrs.Lane(3), Address::IndexLane(34, 0x80000001));
}

FLOW_TEST(slhdsa_internal, to_int_base_2b_and_wots_digits)
{
    constexpr uint8_t BYTES[]{0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
    FLOW_CHECK_EQUAL(ToInt(BYTES, 5), uint64_t{0x123456789A});
    FLOW_CHECK_EQUAL(ToInt(BYTES, 0), uint64_t{0});

    uint32_t digits4[12];
    Base2b(BYTES, 4, 12, digits4);
    for (uint32_t i = 0; i < 9; ++i) FLOW_CHECK_EQUAL(digits4[i], i + 1);
    FLOW_CHECK_EQUAL(digits4[9], 0xAU);
    uint32_t digits12[4];
    Base2b(BYTES, 12, 4, digits12);
    FLOW_CHECK_EQUAL(digits12[0], 0x123U);
    FLOW_CHECK_EQUAL(digits12[1], 0x456U);
    FLOW_CHECK_EQUAL(digits12[2], 0x789U);
    FLOW_CHECK_EQUAL(digits12[3], 0xABCU);

    // WOTS+ checksum: a zero message has csum = 32 * 15 = 0x1e0, shifted
    // left by 4 to 0x1e00, whose first three digits are 1, 14, 0.
    uint32_t digits[WOTS_LEN];
    WotsDigits(Bytes(N, 0x00).data(), digits);
    for (uint32_t i = 0; i < WOTS_LEN1; ++i) FLOW_CHECK_EQUAL(digits[i], 0U);
    FLOW_CHECK_EQUAL(digits[32], 1U);
    FLOW_CHECK_EQUAL(digits[33], 14U);
    FLOW_CHECK_EQUAL(digits[34], 0U);
    // All digits 15: the checksum is 0.
    WotsDigits(Bytes(N, 0xFF).data(), digits);
    for (uint32_t i = 0; i < WOTS_LEN1; ++i) FLOW_CHECK_EQUAL(digits[i], 15U);
    for (uint32_t i = WOTS_LEN1; i < WOTS_LEN; ++i) FLOW_CHECK_EQUAL(digits[i], 0U);
}

FLOW_TEST(slhdsa_internal, batch_width_follows_the_keccak_backend)
{
    test::ForEachKeccakBackend([] {
        const unsigned simd_states = KeccakActiveBackend().simd_states;
        FLOW_CHECK_EQUAL(BatchWidth(), simd_states >= 8 ? 8U : simd_states >= 4 ? 4U : 1U);
    });
    const unsigned default_width = BatchWidth();
    {
        RestoreWidth restore;
        constexpr std::pair<unsigned, unsigned> FORCED[]{{1, 1}, {2, 1}, {4, 4}, {7, 4}, {8, 8}, {64, 8}};
        for (const auto& [forced, width] : FORCED) {
            SetBatchWidthForTesting(forced);
            FLOW_CHECK_EQUAL(BatchWidth(), width);
        }
    }
    FLOW_CHECK_EQUAL(BatchWidth(), default_width);
}

FLOW_TEST(slhdsa_internal, hasher_matches_plain_shake256)
{
    CheckHasher<1>();
    CheckHasher<4>();
    CheckHasher<8>();
}

FLOW_TEST(slhdsa_internal, wots_at_every_width)
{
    Bytes expected;
    for (uint32_t i = 0; i < 8; ++i) {
        Address adrs = TreeAddress();
        adrs.SetTypeAndClear(AddressType::WOTS_HASH);
        adrs.SetKeyPair(i);
        const Node leaf = RefWotsPkGen(adrs);
        expected.insert(expected.end(), leaf.begin(), leaf.end());
    }
    FLOW_CHECK(WotsLeavesWith<1>() == expected);
    FLOW_CHECK(WotsLeavesWith<4>() == expected);
    FLOW_CHECK(WotsLeavesWith<8>() == expected);
    CheckWotsSignatures<1>(expected);
    CheckWotsSignatures<4>(expected);
    CheckWotsSignatures<8>(expected);
}

FLOW_TEST(slhdsa_internal, xmss_at_every_width)
{
    // The first, a middle and the last leaf; the roots must agree.
    const Node root = CheckXmss<1>(0);
    FLOW_CHECK(CheckXmss<4>(301) == root);
    FLOW_CHECK(CheckXmss<8>(XMSS_LEAVES - 1) == root);
}

FLOW_TEST(slhdsa_internal, fors_at_every_width)
{
    // Digest bits select leaf 0 in every tree, the last leaf in every tree,
    // or random leaves.
    const Bytes random_md = TestBytes("FORS digest", MD_SIZE);
    const ForsResult result = CheckFors<1>(random_md);
    for (const ForsResult& other : {CheckFors<4>(random_md), CheckFors<8>(random_md)}) {
        FLOW_CHECK(other.sig == result.sig);
        FLOW_CHECK(other.pk == result.pk);
    }
    CheckFors<4>(Bytes(MD_SIZE, 0x00));
    CheckFors<8>(Bytes(MD_SIZE, 0xFF));

    // The first and the last tree's part of the signature, against the
    // recursive fors_node of the standard.
    uint32_t indices[FORS_TREES];
    Base2b(random_md.data(), FORS_HEIGHT, FORS_TREES, indices);
    for (const uint32_t t : {0U, FORS_TREES - 1}) {
        const Bytes expected = RefForsTreeSig(ForsKeyAddress(), t, indices[t]);
        FLOW_CHECK(Equal(result.sig.data() + t * FORS_TREE_SIG_SIZE, expected.data(), FORS_TREE_SIG_SIZE));
    }
}
