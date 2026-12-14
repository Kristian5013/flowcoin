// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// SLH-DSA-SHAKE-128s following FIPS 205. This file holds key generation,
// signing and verification (sections 9 and 10); the rest of the library
// follows the standard's structure:
//
//   params.h          the parameter set (table 2) and the signature layout
//   address.h         ADRS (sections 4.2 and 4.3)
//   encoding.h        toInt and base_2b (section 4.4)
//   hasher.h, .cpp    F, H, PRF and T_l (section 11.1), several at a time
//   wots.h, .cpp      WOTS+ (section 5)
//   merkle.h, .cpp    the tree hashing XMSS and FORS share
//   xmss.h, .cpp      XMSS and the hypertree (sections 6 and 7)
//   fors.h, .cpp      FORS (section 8)
//
// Every output is the one FIPS 205 specifies. The order of the work is
// not: independent hashes are computed in batches as wide as the Keccak
// back end permutes in parallel, see hasher.h. The tree code is templated
// on that width and instantiated for 1, 4 and 8; each entry point below
// picks the width once and runs entirely at it.

#include <crypto/slhdsa/slhdsa.h>

#include <crypto/sha3.h>
#include <crypto/slhdsa/address.h>
#include <crypto/slhdsa/encoding.h>
#include <crypto/slhdsa/fors.h>
#include <crypto/slhdsa/hasher.h>
#include <crypto/slhdsa/params.h>
#include <crypto/slhdsa/xmss.h>

#include <cstring>
#include <type_traits>
#include <vector>

namespace flow::crypto::slhdsa {
namespace {

using namespace detail;

/**
 * The message as hashed by H_msg and PRF_msg: M' = 0x00 || len(ctx) || ctx
 * || M for the pure interface (algorithms 22 and 24), M alone for the
 * internal one. The parts are absorbed one after another; the message is
 * never copied.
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

/** The parts of the message digest (algorithm 19). */
struct Digest {
    uint8_t md[MD_SIZE];
    uint64_t tree; // idx_tree
    uint32_t leaf; // idx_leaf
};

/** H_msg(R, PK.seed, PK.root, M) and the split of its output. */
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
    digest.tree = ToInt(out + MD_SIZE, TREE_INDEX_SIZE) & ((uint64_t{1} << (FULL_HEIGHT - TREE_HEIGHT)) - 1);
    digest.leaf = static_cast<uint32_t>(ToInt(out + MD_SIZE + TREE_INDEX_SIZE, LEAF_INDEX_SIZE) & (XMSS_LEAVES - 1));
    return digest;
}

/** The address of the FORS key pair a digest selects (algorithm 19). */
Address ForsAddress(const Digest& digest) noexcept
{
    Address adrs;
    adrs.SetTree(digest.tree);
    adrs.SetTypeAndClear(AddressType::FORS_TREE);
    adrs.SetKeyPair(digest.leaf);
    return adrs;
}

/** slh_verify_internal (algorithm 20) after H_msg. */
template <unsigned WAYS>
bool VerifyDigest(const uint8_t* sig, const Digest& digest, const uint8_t* pk_seed, const uint8_t* pk_root) noexcept
{
    Hasher<WAYS> hasher(pk_seed);
    uint8_t fors_pk[N];
    ForsPkFromSig(hasher, sig + FORS_SIG_OFFSET, digest.md, ForsAddress(digest), fors_pk);
    return HtVerify(hasher, fors_pk, sig + HT_SIG_OFFSET, digest.tree, digest.leaf, pk_root);
}

/** slh_sign_internal (algorithm 19) after H_msg: the FORS and hypertree signatures. */
template <unsigned WAYS>
void SignDigest(uint8_t* sig, const Digest& digest, const uint8_t* sk_seed, const uint8_t* pk_seed)
{
    Hasher<WAYS> hasher(pk_seed, sk_seed);
    // Tree scratch space; XMSS trees need less. It only ever holds public
    // values: the secret values stay inside the Hasher.
    std::vector<uint8_t> nodes(FORS_LEAVES * N);
    uint8_t fors_pk[N];
    ForsSign(hasher, digest.md, ForsAddress(digest), sig + FORS_SIG_OFFSET, fors_pk, nodes.data());
    HtSign(hasher, fors_pk, digest.tree, digest.leaf, sig + HT_SIG_OFFSET, nodes.data());
}

bool VerifyParts(std::span<const uint8_t> sig, const MessageParts& message,
                 std::span<const uint8_t, PUBLIC_KEY_SIZE> pk) noexcept
{
    if (sig.size() != SIGNATURE_SIZE) return false;
    const uint8_t* pk_seed = pk.data();
    const uint8_t* pk_root = pk.data() + N;
    const Digest digest = HashMessage(sig.data(), pk_seed, pk_root, message);
    return WithBatchWidth([&]<unsigned WAYS>(std::integral_constant<unsigned, WAYS>) {
        return VerifyDigest<WAYS>(sig.data(), digest, pk_seed, pk_root);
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
    // The deterministic variant uses opt_rand = PK.seed (algorithm 19).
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
        SignDigest<WAYS>(sig.data(), digest, sk_seed, pk_seed);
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
    // PK.root: the root of the single XMSS tree in the top layer.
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

} // namespace flow::crypto::slhdsa
