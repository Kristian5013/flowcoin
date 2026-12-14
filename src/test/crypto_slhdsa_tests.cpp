// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// SLH-DSA-SHAKE-128s tests. Expected keys and signatures come from OpenSSL
// 4.0.3, an independent FIPS 205 implementation: keys generated from the
// same seeds (openssl genpkey -pkeyopt hexseed:...) and signatures made with
// the same opt_rand (-pkeyopt deterministic:1 or hextest-entropy:...).
// Signatures are compared through their SHA3-256 digest to keep the vectors
// short. Signing takes 0.15 - 0.3 s, so the tests sign sparingly. Tests of
// the individual building blocks are in crypto_slhdsa_internal_tests.cpp.

#include <test/util/framework.h>
#include <test/util/keccak_backends.h>

#include <crypto/keccak.h>
#include <crypto/sha3.h>
#include <crypto/slhdsa/hasher.h>
#include <crypto/slhdsa/slhdsa.h>
#include <util/strencodings.h>

#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

using namespace flow;
using namespace flow::crypto;

namespace {

using SecretKey = std::array<uint8_t, slhdsa::SECRET_KEY_SIZE>;
using PublicKey = std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE>;
using Signature = std::array<uint8_t, slhdsa::SIGNATURE_SIZE>;

std::vector<uint8_t> Hex(std::string_view hex) { return TryParseHex(hex).value(); }

struct KeyPair {
    SecretKey sk;
    PublicKey pk;
};

KeyPair KeyFromSeeds(std::string_view seeds_hex)
{
    const std::vector<uint8_t> seeds = Hex(seeds_hex);
    KeyPair kp{};
    slhdsa::KeyGenFromSeeds(std::span<const uint8_t, slhdsa::SEED_SIZE>{seeds.data(), slhdsa::SEED_SIZE},
                            kp.sk, kp.pk);
    return kp;
}

// Key 1: SK.seed || SK.prf || PK.seed = bytes 00 01 .. 2f.
constexpr std::string_view SEEDS1{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                                  "202122232425262728292a2b2c2d2e2f"};
constexpr std::string_view PK1{"202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682"};
// Key 2: seeds = SHAKE256("FlowCoin SLH-DSA test key 2"), 48 bytes.
constexpr std::string_view SEEDS2{"3bcc7cc875c14848c45258d34188e6fbb37a846ccf8984ad0eb8b9e6d8cdddee"
                                  "1a20a8a01e66d94738ddc1fef69b9e48"};
constexpr std::string_view PK2{"1a20a8a01e66d94738ddc1fef69b9e48762488aaf7ca091011d62abdfd1b38bf"};

const KeyPair& Key1()
{
    static const KeyPair kp = KeyFromSeeds(SEEDS1);
    return kp;
}

const KeyPair& Key2()
{
    static const KeyPair kp = KeyFromSeeds(SEEDS2);
    return kp;
}

std::span<const uint8_t> Bytes(std::string_view s) { return StringBytes(s); }

/** 200 bytes, byte i = 7i + 3 mod 256. */
std::vector<uint8_t> Message200()
{
    std::vector<uint8_t> msg(200);
    for (size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<uint8_t>(i * 7 + 3);
    return msg;
}

std::string Digest(const Signature& sig) { return HexStr(Sha3_256(sig)); }

// Vector 1: key 1, message "abc", empty context, deterministic.
constexpr std::string_view SIG1_SHA3{"7e5072287086b00b4540a5cf2744331c8553d483782d1ea95c832635c3d948ef"};

/** Vector 1 signed with the default back end, computed once. */
const Signature& Signature1()
{
    static const Signature sig = [] {
        Signature s{};
        FLOW_CHECK(slhdsa::Sign(s, Bytes("abc"), {}, Key1().sk, {}));
        return s;
    }();
    return sig;
}

} // namespace

FLOW_TEST(slhdsa, keygen_matches_openssl)
{
    FLOW_CHECK_EQUAL(HexStr(Key1().pk), std::string{PK1});
    FLOW_CHECK_EQUAL(HexStr(Key2().pk), std::string{PK2});
    // Secret key = seeds || PK.root.
    FLOW_CHECK_EQUAL(HexStr(Key1().sk), std::string{SEEDS1} + std::string{PK1.substr(32)});
    FLOW_CHECK_EQUAL(HexStr(Key2().sk), std::string{SEEDS2} + std::string{PK2.substr(32)});
}

FLOW_TEST(slhdsa, deterministic_signature_matches_openssl_on_every_backend)
{
    test::ForEachKeccakBackend([] {
        Signature sig{};
        FLOW_CHECK(slhdsa::Sign(sig, Bytes("abc"), {}, Key1().sk, {}));
        FLOW_CHECK_EQUAL(Digest(sig), std::string{SIG1_SHA3});
        FLOW_CHECK(slhdsa::Verify(sig, Bytes("abc"), {}, Key1().pk));
    });
}

FLOW_TEST(slhdsa, every_batch_width_matches_openssl)
{
    // The scalar back ends hash one input at a time, AVX2 four and AVX-512
    // eight. Force each width on the default back end (x4 and x8 fall back
    // to narrower code where they must, so all three run on any CPU).
    struct RestoreWidth {
        ~RestoreWidth() { slhdsa::detail::SetBatchWidthForTesting(0); }
    } restore;
    for (const unsigned width : {1U, 4U, 8U}) {
        slhdsa::detail::SetBatchWidthForTesting(width);
        FLOW_CHECK_EQUAL(HexStr(KeyFromSeeds(SEEDS2).pk), std::string{PK2});
        Signature sig{};
        FLOW_CHECK(slhdsa::Sign(sig, Bytes("abc"), {}, Key1().sk, {}));
        FLOW_CHECK_EQUAL(Digest(sig), std::string{SIG1_SHA3});
        FLOW_CHECK(slhdsa::Verify(sig, Bytes("abc"), {}, Key1().pk));
        sig[16 + 2912 + 100] ^= 0x01; // a WOTS+ chain value in hypertree layer 0
        FLOW_CHECK(!slhdsa::Verify(sig, Bytes("abc"), {}, Key1().pk));
    }
}

FLOW_TEST(slhdsa, signatures_match_openssl)
{
    // Vector 2: key 1, Message200(), context "FLC/tx/v1", addrnd f0 f1 .. ff.
    {
        const std::vector<uint8_t> msg = Message200();
        const std::vector<uint8_t> addrnd = Hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        Signature sig{};
        FLOW_CHECK(slhdsa::Sign(sig, msg, Bytes("FLC/tx/v1"), Key1().sk, addrnd));
        FLOW_CHECK_EQUAL(Digest(sig), std::string{"7e5f83026b0c0354b10386011c35c77097ca489e9391ba1e926cd5e3caf32fb5"});
        FLOW_CHECK(slhdsa::Verify(sig, msg, Bytes("FLC/tx/v1"), Key1().pk));
    }
    // Vector 3: key 2, internal interface (no prefix), addrnd 0f 0e .. 00.
    {
        const std::string_view msg{"FlowCoin SLH-DSA internal interface"};
        const std::vector<uint8_t> addrnd = Hex("0f0e0d0c0b0a09080706050403020100");
        Signature sig{};
        FLOW_CHECK(slhdsa::SignInternal(sig, Bytes(msg), Key2().sk, addrnd));
        FLOW_CHECK_EQUAL(Digest(sig), std::string{"918df04b43c06d5d29f2f0f580d17b350a56aba15a2fe0fdc2c633e0d9ac8f70"});
        FLOW_CHECK(slhdsa::VerifyInternal(sig, Bytes(msg), Key2().pk));
        // The pure and internal interfaces hash different messages.
        FLOW_CHECK(!slhdsa::Verify(sig, Bytes(msg), {}, Key2().pk));
    }
    // Vector 4: key 2, empty message, the longest context (bytes 00 .. fe), deterministic.
    {
        std::vector<uint8_t> context(slhdsa::MAX_CONTEXT_SIZE);
        for (size_t i = 0; i < context.size(); ++i) context[i] = static_cast<uint8_t>(i);
        Signature sig{};
        FLOW_CHECK(slhdsa::Sign(sig, {}, context, Key2().sk, {}));
        FLOW_CHECK_EQUAL(Digest(sig), std::string{"5fad1899bc272576f90fcd880afa822d01dad22020081deb20479aec12204057"});
        FLOW_CHECK(slhdsa::Verify(sig, {}, context, Key2().pk));
    }
}

FLOW_TEST(slhdsa, verify_rejects_modified_inputs)
{
    const Signature& good = Signature1();
    const PublicKey& pk = Key1().pk;
    FLOW_CHECK(slhdsa::Verify(good, Bytes("abc"), {}, pk));

    // One flipped bit in each part of the signature: R, the FORS signature,
    // and the WOTS+ signature and authentication path of the first and last
    // hypertree layers.
    constexpr size_t FORS_START{16}, HT_START{16 + 2912}, XMSS_SIZE{704}, WOTS_SIZE{560};
    for (const size_t pos : {size_t{0}, size_t{15}, FORS_START, FORS_START + 100, HT_START - 1, HT_START,
                             HT_START + WOTS_SIZE, HT_START + 6 * XMSS_SIZE, HT_START + 6 * XMSS_SIZE + WOTS_SIZE,
                             slhdsa::SIGNATURE_SIZE - 1}) {
        Signature bad = good;
        bad[pos] ^= 0x01;
        if (slhdsa::Verify(bad, Bytes("abc"), {}, pk)) {
            test::ReportFailure(__FILE__, __LINE__, "modified signature accepted, byte " + std::to_string(pos));
        }
    }

    // Wrong length.
    std::vector<uint8_t> longer(good.begin(), good.end());
    longer.push_back(0);
    FLOW_CHECK(!slhdsa::Verify(longer, Bytes("abc"), {}, pk));
    FLOW_CHECK(!slhdsa::Verify(std::span{good}.first(slhdsa::SIGNATURE_SIZE - 1), Bytes("abc"), {}, pk));
    FLOW_CHECK(!slhdsa::Verify({}, Bytes("abc"), {}, pk));

    // Wrong message, context or key.
    FLOW_CHECK(!slhdsa::Verify(good, Bytes("abd"), {}, pk));
    FLOW_CHECK(!slhdsa::Verify(good, Bytes("abc"), Bytes("x"), pk));
    FLOW_CHECK(!slhdsa::Verify(good, Bytes("abc"), {}, Key2().pk));
    for (const size_t pos : {size_t{0}, size_t{31}}) { // PK.seed, PK.root
        PublicKey bad_pk = pk;
        bad_pk[pos] ^= 0x80;
        FLOW_CHECK(!slhdsa::Verify(good, Bytes("abc"), {}, bad_pk));
    }

    // Contexts longer than 255 bytes are rejected outright.
    const std::vector<uint8_t> long_context(slhdsa::MAX_CONTEXT_SIZE + 1, 0x42);
    FLOW_CHECK(!slhdsa::Verify(good, Bytes("abc"), long_context, pk));
}

FLOW_TEST(slhdsa, sign_rejects_bad_input)
{
    Signature sig;
    sig.fill(0xAA);
    const std::vector<uint8_t> long_context(slhdsa::MAX_CONTEXT_SIZE + 1, 0x42);
    FLOW_CHECK(!slhdsa::Sign(sig, Bytes("abc"), long_context, Key1().sk, {}));
    FLOW_CHECK(sig == Signature{});

    sig.fill(0xAA);
    const std::vector<uint8_t> short_addrnd(slhdsa::N - 1, 0x01);
    FLOW_CHECK(!slhdsa::Sign(sig, Bytes("abc"), {}, Key1().sk, short_addrnd));
    FLOW_CHECK(sig == Signature{});

    // A secret key whose SK.seed does not belong to its PK.root produces a
    // signature that fails the built-in verification, so nothing is released.
    SecretKey corrupt = Key1().sk;
    corrupt[0] ^= 0x01;
    sig.fill(0xAA);
    FLOW_CHECK(!slhdsa::Sign(sig, Bytes("abc"), {}, corrupt, {}));
    FLOW_CHECK(sig == Signature{});
}
