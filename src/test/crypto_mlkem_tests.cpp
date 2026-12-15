// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// End-to-end tests of ML-KEM-768 (src/crypto/mlkem/mlkem.h): the NIST ACVP
// vectors, a long chain of operations checked against OpenSSL, the key
// checks and implicit rejection. The building blocks are tested in
// crypto_mlkem_internal_tests.cpp.

#include <test/data/mlkem768_acvp.h>
#include <test/util/framework.h>
#include <test/util/keccak_backends.h>
#include <test/util/mlkem_backends.h>

#include <crypto/mlkem/mlkem.h>
#include <crypto/mlkem/sampling.h>
#include <crypto/sha3.h>
#include <util/strencodings.h>

#include <array>
#include <charconv>
#include <functional>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace flow;
using namespace flow::crypto;
using namespace flow::crypto::mlkem;

namespace {

using Bytes = std::vector<uint8_t>;

/** Run fn with every combination of Keccak and ML-KEM kernel back ends. */
void ForEachBackend(const std::function<void()>& fn)
{
    test::ForEachMlkemBackend([&] { test::ForEachKeccakBackend(fn); });
}

/** One line of mlkem768_acvp.txt: the kind of case, its ACVP tcId and its hex fields. */
struct AcvpCase {
    std::string kind;
    int id{0};
    std::vector<Bytes> fields;
};

std::vector<AcvpCase> LoadAcvpCases()
{
    const std::string_view text{reinterpret_cast<const char*>(test::data::mlkem768_acvp.data()),
                                test::data::mlkem768_acvp.size()};
    std::vector<AcvpCase> cases;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        const std::string_view line = text.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty() || line.front() == '#') continue;

        std::vector<std::string_view> tokens;
        for (size_t start = 0; start < line.size();) {
            size_t space = line.find(' ', start);
            if (space == std::string_view::npos) space = line.size();
            tokens.push_back(line.substr(start, space - start));
            start = space + 1;
        }
        AcvpCase c;
        c.kind = std::string{tokens.at(0)};
        std::from_chars(tokens.at(1).data(), tokens.at(1).data() + tokens.at(1).size(), c.id);
        for (size_t i = 2; i < tokens.size(); ++i) c.fields.push_back(TryParseHex(tokens[i]).value());
        cases.push_back(std::move(c));
    }
    return cases;
}

const std::vector<AcvpCase>& AcvpCases()
{
    static const std::vector<AcvpCase> cases = LoadAcvpCases();
    return cases;
}

template <size_t N>
std::span<const uint8_t, N> Fixed(const Bytes& bytes)
{
    return std::span<const uint8_t, N>{bytes.data(), N};
}

Bytes Sha3(std::span<const uint8_t> data)
{
    const auto hash = Sha3_256(data);
    return {hash.begin(), hash.end()};
}

} // namespace

FLOW_TEST(mlkem, acvp_vector_file)
{
    size_t keygen = 0, encaps = 0, decaps = 0, ekcheck = 0, dkcheck = 0;
    for (const AcvpCase& c : AcvpCases()) {
        keygen += c.kind == "keygen";
        encaps += c.kind == "encaps";
        decaps += c.kind == "decaps";
        ekcheck += c.kind == "ekcheck";
        dkcheck += c.kind == "dkcheck";
    }
    FLOW_CHECK(keygen == 25 && encaps == 25 && decaps == 10 && ekcheck == 10 && dkcheck == 10);
}

FLOW_TEST(mlkem, acvp_key_generation)
{
    ForEachBackend([] {
        for (const AcvpCase& c : AcvpCases()) {
            if (c.kind != "keygen") continue;
            // d z H(ek) H(dk)
            const Bytes seed = [&] {
                Bytes s = c.fields[0];
                s.insert(s.end(), c.fields[1].begin(), c.fields[1].end());
                return s;
            }();
            std::array<uint8_t, ENCAPSULATION_KEY_SIZE> ek;
            std::array<uint8_t, DECAPSULATION_KEY_SIZE> dk;
            KeyGenFromSeed(Fixed<SEED_SIZE>(seed), ek, dk);
            FLOW_CHECK(Sha3(ek) == c.fields[2]);
            FLOW_CHECK(Sha3(dk) == c.fields[3]);
            FLOW_CHECK(CheckEncapsulationKey(ek) && CheckDecapsulationKey(dk));
        }
    });
}

FLOW_TEST(mlkem, acvp_encapsulation)
{
    ForEachBackend([] {
        for (const AcvpCase& c : AcvpCases()) {
            if (c.kind != "encaps") continue;
            // ek m H(c) K
            std::array<uint8_t, CIPHERTEXT_SIZE> ct;
            std::array<uint8_t, SHARED_SECRET_SIZE> key;
            FLOW_CHECK(Encapsulate(Fixed<ENCAPSULATION_KEY_SIZE>(c.fields[0]),
                                   Fixed<ENCAPSULATION_SEED_SIZE>(c.fields[1]), ct, key));
            FLOW_CHECK(Sha3(ct) == c.fields[2]);
            FLOW_CHECK(Bytes(key.begin(), key.end()) == c.fields[3]);
        }
    });
}

FLOW_TEST(mlkem, acvp_decapsulation)
{
    // Half of the ciphertexts are modified; their expected key is the
    // implicit rejection key.
    ForEachBackend([] {
        for (const AcvpCase& c : AcvpCases()) {
            if (c.kind != "decaps") continue;
            // dk c K
            std::array<uint8_t, SHARED_SECRET_SIZE> key;
            FLOW_CHECK(Decapsulate(Fixed<DECAPSULATION_KEY_SIZE>(c.fields[0]),
                                   Fixed<CIPHERTEXT_SIZE>(c.fields[1]), key));
            FLOW_CHECK(Bytes(key.begin(), key.end()) == c.fields[2]);
        }
    });
}

FLOW_TEST(mlkem, acvp_key_checks)
{
    test::ForEachMlkemBackend([] {
        for (const AcvpCase& c : AcvpCases()) {
            if (c.kind == "ekcheck") {
                // ek valid
                const bool valid = c.fields[1] == Bytes{1};
                FLOW_CHECK_EQUAL(CheckEncapsulationKey(Fixed<ENCAPSULATION_KEY_SIZE>(c.fields[0])), valid);
                std::array<uint8_t, ENCAPSULATION_SEED_SIZE> m{};
                std::array<uint8_t, CIPHERTEXT_SIZE> ct;
                std::array<uint8_t, SHARED_SECRET_SIZE> key;
                FLOW_CHECK_EQUAL(Encapsulate(Fixed<ENCAPSULATION_KEY_SIZE>(c.fields[0]), m, ct, key), valid);
            } else if (c.kind == "dkcheck") {
                // dk valid
                const bool valid = c.fields[1] == Bytes{1};
                FLOW_CHECK_EQUAL(CheckDecapsulationKey(Fixed<DECAPSULATION_KEY_SIZE>(c.fields[0])), valid);
                std::array<uint8_t, CIPHERTEXT_SIZE> ct{};
                std::array<uint8_t, SHARED_SECRET_SIZE> key;
                FLOW_CHECK_EQUAL(Decapsulate(Fixed<DECAPSULATION_KEY_SIZE>(c.fields[0]), ct, key), valid);
            }
        }
    });
}

namespace {

/**
 * 1000 rounds of: draw a seed, m and a forged ciphertext from a SHAKE128
 * stream; generate keys, encapsulate, decapsulate the ciphertext and the
 * forged one; absorb ek || dk || ct || K || K_forged into another SHAKE128.
 * Returns the first 32 bytes of the digest in hex.
 */
std::string ChainedDigest()
{
    SHAKE128 rng, digest;
    rng.Write(StringBytes("FlowCoin ML-KEM-768 chained test"));
    for (int round = 0; round < 1000; ++round) {
        std::array<uint8_t, SEED_SIZE> seed;
        std::array<uint8_t, ENCAPSULATION_SEED_SIZE> m;
        std::array<uint8_t, CIPHERTEXT_SIZE> forged, ct;
        rng.Squeeze(seed);
        rng.Squeeze(m);
        rng.Squeeze(forged);
        std::array<uint8_t, ENCAPSULATION_KEY_SIZE> ek;
        std::array<uint8_t, DECAPSULATION_KEY_SIZE> dk;
        std::array<uint8_t, SHARED_SECRET_SIZE> sent, received, rejected;
        KeyGenFromSeed(seed, ek, dk);
        if (!Encapsulate(ek, m, ct, sent)) return "encapsulation failed";
        if (!Decapsulate(dk, ct, received) || received != sent) return "round trip failed";
        if (!Decapsulate(dk, forged, rejected) || rejected == sent) return "forged ciphertext accepted";
        digest.Write(ek).Write(dk).Write(ct).Write(sent).Write(rejected);
    }
    std::array<uint8_t, 32> result;
    digest.Squeeze(result);
    return HexStr(result);
}

/** ChainedDigest as computed with OpenSSL 4.0.3. */
constexpr std::string_view CHAINED_DIGEST{"ca6dab9b7c1e511af907103430c84629023901d98cbb1bf4a0fa2f7bfd7878d1"};

} // namespace

FLOW_TEST(mlkem, chained_operations_match_openssl)
{
    FLOW_CHECK_EQUAL(ChainedDigest(), std::string{CHAINED_DIGEST});
}

FLOW_TEST(mlkem, every_backend_matches_openssl)
{
    // Every kernel back end with every Keccak back end.
    ForEachBackend([] { FLOW_CHECK_EQUAL(ChainedDigest(), std::string{CHAINED_DIGEST}); });
}

FLOW_TEST(mlkem, every_batch_width_matches_openssl)
{
    // The scalar back ends sample one polynomial at a time, AVX2 four and
    // AVX-512 eight. Force each width on the default back end (x4 and x8
    // fall back to narrower code where they must, so all three run on any
    // CPU).
    struct RestoreWidth {
        ~RestoreWidth() { mlkem::detail::SetBatchWidthForTesting(0); }
    } restore;
    for (const unsigned width : {1U, 4U, 8U}) {
        mlkem::detail::SetBatchWidthForTesting(width);
        FLOW_CHECK_EQUAL(ChainedDigest(), std::string{CHAINED_DIGEST});
    }
}

namespace {

struct TestKeys {
    std::array<uint8_t, ENCAPSULATION_KEY_SIZE> ek;
    std::array<uint8_t, DECAPSULATION_KEY_SIZE> dk;
};

TestKeys MakeTestKeys()
{
    std::array<uint8_t, SEED_SIZE> seed;
    Shake256(seed, StringBytes("FlowCoin ML-KEM test key"));
    TestKeys keys;
    KeyGenFromSeed(seed, keys.ek, keys.dk);
    return keys;
}

/** Overwrite 12-bit value `index` (of 3 * 256) of a ByteEncode_12 string. */
void SetValue12(std::span<uint8_t> encoding, size_t index, uint32_t value)
{
    const size_t bit = 12 * index; // always within two bytes
    uint32_t word = encoding[bit / 8] | uint32_t{encoding[bit / 8 + 1]} << 8;
    word = (word & ~(uint32_t{0xFFF} << (bit % 8))) | value << (bit % 8);
    encoding[bit / 8] = static_cast<uint8_t>(word);
    encoding[bit / 8 + 1] = static_cast<uint8_t>(word >> 8);
}

} // namespace

FLOW_TEST(mlkem, encapsulation_key_check)
{
    test::ForEachMlkemBackend([] {
        // Every value of t must be below q; rho is not constrained.
        const TestKeys keys = MakeTestKeys();
        FLOW_CHECK(CheckEncapsulationKey(keys.ek));
        const std::array<uint8_t, ENCAPSULATION_SEED_SIZE> m{};
        for (const size_t index : {0, 1, 2, 255, 256, 257, 511, 512, 766, 767}) {
            for (const uint32_t value : {3328u, 3329u, 3330u, 4095u}) {
                auto ek = keys.ek;
                SetValue12(ek, index, value);
                const bool valid = value < 3329;
                FLOW_CHECK_EQUAL(CheckEncapsulationKey(ek), valid);
                std::array<uint8_t, CIPHERTEXT_SIZE> ct;
                std::array<uint8_t, SHARED_SECRET_SIZE> key;
                ct.fill(0xAA);
                key.fill(0xAA);
                FLOW_CHECK_EQUAL(Encapsulate(ek, m, ct, key), valid);
                if (!valid) FLOW_CHECK(ct == decltype(ct){} && key == decltype(key){}); // zeroed
            }
        }
        auto ek = keys.ek;
        ek[ENCAPSULATION_KEY_SIZE - 1] ^= 0xFF; // in rho
        FLOW_CHECK(CheckEncapsulationKey(ek));
    });
}

FLOW_TEST(mlkem, decapsulation_key_check)
{
    test::ForEachMlkemBackend([] {
        // The check covers the encapsulation key held in dk and its hash, not s or z.
        const TestKeys keys = MakeTestKeys();
        FLOW_CHECK(CheckDecapsulationKey(keys.dk));
        std::array<uint8_t, CIPHERTEXT_SIZE> ct;
        std::array<uint8_t, SHARED_SECRET_SIZE> key;
        FLOW_CHECK(Encapsulate(keys.ek, std::array<uint8_t, ENCAPSULATION_SEED_SIZE>{}, ct, key));

        constexpr size_t EK_START{1152}, HASH_START{1152 + 1184}, Z_START{1152 + 1184 + 32};
        for (const size_t pos : {EK_START, EK_START + 600, HASH_START - 1, HASH_START, Z_START - 1}) {
            auto dk = keys.dk;
            dk[pos] ^= 0x01;
            FLOW_CHECK(!CheckDecapsulationKey(dk));
            std::array<uint8_t, SHARED_SECRET_SIZE> out;
            out.fill(0xAA);
            FLOW_CHECK(!Decapsulate(dk, ct, out));
            FLOW_CHECK(out == decltype(out){});
        }
        // A changed s no longer decrypts the ciphertext, so decapsulation
        // returns the rejection key; a changed z only changes rejection keys.
        for (const size_t pos : {size_t{0}, EK_START - 1, Z_START, DECAPSULATION_KEY_SIZE - 1}) {
            auto dk = keys.dk;
            dk[pos] ^= 0x01;
            FLOW_CHECK(CheckDecapsulationKey(dk));
            std::array<uint8_t, SHARED_SECRET_SIZE> out;
            FLOW_CHECK(Decapsulate(dk, ct, out));
            FLOW_CHECK_EQUAL(out == key, pos >= Z_START);
        }
    });
}

FLOW_TEST(mlkem, implicit_rejection)
{
    test::ForEachMlkemBackend([] {
        // Any change to a ciphertext gives K-bar = J(z || c) instead of the key.
        const TestKeys keys = MakeTestKeys();
        std::array<uint8_t, CIPHERTEXT_SIZE> ct;
        std::array<uint8_t, SHARED_SECRET_SIZE> sent, received;
        FLOW_CHECK(Encapsulate(keys.ek, std::array<uint8_t, ENCAPSULATION_SEED_SIZE>{1, 2, 3}, ct, sent));
        FLOW_CHECK(Decapsulate(keys.dk, ct, received) && received == sent);

        const std::span<const uint8_t> z = std::span{keys.dk}.last(32);
        for (const size_t pos : {size_t{0}, size_t{1}, size_t{479}, size_t{959}, size_t{960}, CIPHERTEXT_SIZE - 1}) {
            for (const uint8_t flip : {0x01, 0x80}) {
                auto forged = ct;
                forged[pos] ^= flip;
                FLOW_CHECK(Decapsulate(keys.dk, forged, received));
                std::array<uint8_t, SHARED_SECRET_SIZE> expected;
                SHAKE256{}.Write(z).Write(forged).Squeeze(expected);
                FLOW_CHECK(received == expected);
            }
        }
    });
}
