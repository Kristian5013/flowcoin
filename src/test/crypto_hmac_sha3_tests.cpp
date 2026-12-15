// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// HMAC-SHA3 and PBKDF2-HMAC-SHA3 tests: the NIST examples and the NIST ACVP
// vectors for HMAC, fixed PBKDF2 vectors computed with OpenSSL 4.0.3 (ACVP
// has none for SHA-3), and random cases against the reference code of
// test/util/hmac_sha3_reference.h. Every test runs on every Keccak back end.

#include <test/data/hmac_sha3_acvp.h>
#include <test/util/framework.h>
#include <test/util/hmac_sha3_reference.h>
#include <test/util/keccak_backends.h>
#include <test/util/random.h>

#include <crypto/hmac_sha3.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

using namespace flow;
using namespace flow::crypto;
using namespace std::string_view_literals;

namespace {

using Bytes = std::vector<uint8_t>;
using test::TestRng;

Bytes Hex(std::string_view hex) { return TryParseHex(hex).value(); }

/** The bytes 0, 1, 2, ..., n - 1 (mod 256). */
Bytes Iota(size_t n)
{
    Bytes out(n);
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(i);
    return out;
}

/** HMAC-SHA3 with the given digest size, the message written in the given pieces. */
Bytes Mac(size_t digest_size, std::span<const uint8_t> key, std::span<const uint8_t> msg,
          std::span<const size_t> cuts = {})
{
    auto run = [&]<size_t D>() {
        HMAC_SHA3<D> mac{key};
        size_t pos = 0;
        for (const size_t cut : cuts) {
            mac.Write(msg.subspan(pos, cut - pos));
            pos = cut;
        }
        mac.Write(msg.subspan(pos));
        std::array<uint8_t, D> out;
        mac.Finalize(out);
        return Bytes{out.begin(), out.end()};
    };
    return digest_size == 32 ? run.template operator()<32>() : run.template operator()<64>();
}

Bytes Pbkdf2(size_t digest_size, std::span<const uint8_t> password, std::span<const uint8_t> salt,
             uint32_t iterations, size_t dk_len)
{
    Bytes out(dk_len);
    if (digest_size == 32) {
        Pbkdf2HmacSha3_256(password, salt, iterations, out);
    } else {
        Pbkdf2HmacSha3_512(password, salt, iterations, out);
    }
    return out;
}

/**
 * The NIST examples ("Cryptographic Standards and Guidelines: Examples with
 * Intermediate Values", HMAC_SHA3-256.pdf and HMAC_SHA3-512.pdf): a key
 * shorter than, as long as and longer than a block, and a truncated tag.
 * The key is the bytes 00 01 02 ... of the given length.
 */
struct NistExample {
    size_t digest_size;
    size_t key_size;
    std::string_view message;
    std::string_view mac;
};

constexpr NistExample NIST_EXAMPLES[] = {
    {32, 32, "Sample message for keylen<blocklen", "4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205"},
    {32, 136, "Sample message for keylen=blocklen", "68b94e2e538a9be4103bebb5aa016d47961d4d1aa906061313b557f8af2c3faa"},
    {32, 168, "Sample message for keylen>blocklen", "9bcf2c238e235c3ce88404e813bd2f3a97185ac6f238c63d6229a00b07974258"},
    {32, 32, "Sample message for keylen<blocklen, with truncated tag", "c8dc7148d8c1423aa549105dafdf9cad"},
    {64, 64, "Sample message for keylen<blocklen",
     "4efd629d6c71bf86162658f29943b1c308ce27cdfa6db0d9c3ce81763f9cbce5"
     "f7ebe9868031db1a8f8eb7b6b95e5c5e3f657a8996c86a2f6527e307f0213196"},
    {64, 72, "Sample message for keylen=blocklen",
     "544e257ea2a3e5ea19a590e6a24b724ce6327757723fe2751b75bf007d80f6b3"
     "60744bf1b7a88ea585f9765b47911976d3191cf83c039f5ffab0d29cc9d9b6da"},
    {64, 136, "Sample message for keylen>blocklen",
     "5f464f5e5b7848e3885e49b2c385f0694985d0e38966242dc4a5fe3fea4b37d4"
     "6b65ceced5dcf59438dd840bab22269f0ba7febdb9fcf74602a35666b2a32915"},
    {64, 64, "Sample message for keylen<blocklen, with truncated tag",
     "7bb06d859257b25ce73ca700df34c5cbef5c898bac91029e0b27975d4e526a08"},
};

/** One line of hmac_sha3_acvp.txt; see the comment at its top. */
struct AcvpCase {
    size_t digest_size{0};
    std::string id; // revision and tcId, for messages
    Bytes key;
    Bytes message;
    Bytes mac; // the leftmost bytes of the MAC
};

std::vector<AcvpCase> LoadAcvpCases()
{
    const std::string_view text{reinterpret_cast<const char*>(test::data::hmac_sha3_acvp.data()),
                                test::data::hmac_sha3_acvp.size()};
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
        if (tokens.size() != 7 || tokens[0] != "hmac") std::abort();
        size_t bits = 0;
        if (std::from_chars(tokens[1].data(), tokens[1].data() + tokens[1].size(), bits).ec != std::errc{}) {
            std::abort();
        }
        AcvpCase c;
        c.digest_size = bits / 8;
        c.id = "HMAC-SHA3-" + std::string{tokens[1]} + " revision " + std::string{tokens[2]} + " tcId " +
               std::string{tokens[3]};
        c.key = Hex(tokens[4]);
        c.message = tokens[5] == "-" ? Bytes{} : Hex(tokens[5]);
        c.mac = Hex(tokens[6]);
        if ((bits != 256 && bits != 512) || c.mac.empty() || c.mac.size() > c.digest_size) std::abort();
        cases.push_back(std::move(c));
    }
    return cases;
}

/** A PBKDF2 vector, computed with OpenSSL 4.0.3, through openssl kdf and through Python's hashlib. */
struct Pbkdf2Vector {
    size_t digest_size;
    Bytes password;
    Bytes salt;
    uint32_t iterations;
    std::string_view derived_key;
};

std::vector<Pbkdf2Vector> Pbkdf2Vectors()
{
    const auto s = [](std::string_view text) { return Bytes{text.begin(), text.end()}; };
    return {
        {32, s("password"), s("salt"), 1, "94613f3ee2ea730e0b06754f3fc816d4f87c9be9cbd8556b5d59b52330e333a8"},
        {32, s("password"), s("salt"), 2, "4c915baedd1773383e77fcfe38114ca7514010adec24b47290ec170208423f76"},
        {32, s("password"), s("salt"), 4096, "778b6e237a0f49621549ff70d218d2080756b9fb38d71b5d7ef447fa2254af61"},
        {32, s("passwordPASSWORDpassword"), s("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096,
         "7aef8f1ad8c7f12205334f624d4af9e2863121618f7a0b3209bef3934801c39f"
         "eac24ef0ac6a5c252eb5a977f4036f5b04193036c24a6e5d32ba267f2dc5e3f6ae39d0ec7baebec6"},
        {32, s("pass\0word"sv), s("sa\0lt"sv), 4096, "98e5503130ffdd69603da78cbb12e9be"},
        {32, {}, {}, 3, "63410a103f03cb21c55cd3144aea601cf8205365624b44797f02d0cff352c2dd"},
        {32, Iota(200), s("salt"), 10, "a49f4c5aff0f1edb96213adb8f0bb1793c97a0aceab7cb053d571f7788ba5897"},
        {32, Iota(136), s("salt"), 5, "2811afbe851af153f604abd58b22f190d67d05a59eca6602b2b2c3c097772dab"},
        {32, Iota(137), s("salt"), 5, "815dbd64c4e1e77a0bb6ea5b5d1251c56e28d33dbc67aa326582699e5f377d24"},
        {64, s("password"), s("salt"), 1,
         "f7a2684630ec0f81f23abbf606278deeaad1a35053db3c066903d9114ed3fd6e"
         "44c23dd5bddbe4e81626880cef267ef7dcf13b183194a5530f154ec57f646e2d"},
        {64, s("password"), s("salt"), 2,
         "d6824ab17801706ad465f3196eb80dde20378696ab1fd6c68345c35825657a76"
         "954a1b24c7bc6589def0fe3eafae8b657c590bf0f065620b32d4d5450c8d2ee1"},
        {64, s("password"), s("salt"), 4096,
         "2bfaf2d5ceb6d10f5e262cd902488cfd4489614ecd6709e5ee395dc33f2e9ad7"
         "f89d31ad6781e90940e9e534ff44b817159ddcd3bdce3373541186b727340231"},
        {64, s("passwordPASSWORDpassword"), s("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096,
         "d60791a4ed27195d813f35510351b9d1ff9ad426215394460950a4fe03dd9f54"
         "8710e552615ab127aa6b96d923a9e65a64a8332886cb024fa4e7d6ca3456c22e"
         "d912f6c81befcc67152d00ae25f12aee3684edb7621e88d3da50158c799b6659"
         "2023950f9e90e92454d5e791c8e4232c701cbf94c84a74a497b0f2ea40d71f08"
         "bc983b95000890fe"},
        {64, s("pass\0word"sv), s("sa\0lt"sv), 4096, "c0da8018507821037c76801cccf3cc8a"},
        {64, {}, {}, 3,
         "606eb2ceb9388a71119dc1777bb6e85941b01d44876c19e64f4f5b6355d6fcb9"
         "79e429c467ec7f204cef0e8da89a3426ef231b89f48742f9c8c78109921128c1"},
        {64, Iota(200), s("salt"), 10,
         "75618cf9e3c379c4868ced5b917f642d837b6d62aace76d9c93d7bd2107be5d2"
         "3005e96e3b5df05fd44b67c7fb5c5209bd8905580eb7f54fa4fca4482c5c01c6"},
        {64, Iota(72), s("salt"), 5,
         "39dc5955a240fac0e66e80f458a50da5a29f25a26cd566ef9d1ce2d9d629c0f7"
         "8b8d50f80e84c2289880f28bba65b130bc3374895c7e512d1dd46379a8a3745a"},
        {64, Iota(73), s("salt"), 5,
         "b66d1853a027e64075ba68b742116ac72fc540ec1364fe94a24da51a6f8f0759"
         "327927dddbff01899a85941090af9461a1aee3ca276f4bfa514f82898a725b17"},
        // The parameters of the FlowCoin mnemonic seed (docs/SPEC.md, section 2.6):
        // the salt starts with "flowcoin-mnemonic", 2^18 iterations, 64 bytes.
        {64, s("correct horse battery staple"), s("flowcoin-mnemonicpassphrase"), 262144,
         "323caeac86bb4ca7c29821fc093352029ddede62b0c51e74eb350c68a33278dd"
         "d867ad872928f01482cd903db1c3a3a2f5dc5724c69d47f1421541ec1b739d4d"},
    };
}

/** Key and password lengths around the block sizes (72 and 136 bytes) and their multiples. */
constexpr size_t KEY_SIZES[] = {0, 1, 8, 31, 32, 63, 64, 71, 72, 73, 135, 136, 137, 143, 144, 145, 200, 271, 272, 273};

} // namespace

FLOW_TEST(hmac_sha3, reference_matches_nist_examples)
{
    for (const NistExample& e : NIST_EXAMPLES) {
        const Bytes mac = test::ref::HmacSha3(e.digest_size, Iota(e.key_size), StringBytes(e.message));
        FLOW_CHECK_EQUAL(HexStr(mac).substr(0, e.mac.size()), e.mac);
    }
}

FLOW_TEST(hmac_sha3, nist_examples)
{
    test::ForEachKeccakBackend([] {
        for (const NistExample& e : NIST_EXAMPLES) {
            const Bytes key = Iota(e.key_size);
            const std::span<const uint8_t> msg = StringBytes(e.message);
            FLOW_CHECK_EQUAL(HexStr(Mac(e.digest_size, key, msg)).substr(0, e.mac.size()), e.mac);
            // The same, the message written one byte at a time.
            std::vector<size_t> cuts;
            for (size_t i = 1; i < msg.size(); ++i) cuts.push_back(i);
            FLOW_CHECK_EQUAL(HexStr(Mac(e.digest_size, key, msg, cuts)).substr(0, e.mac.size()), e.mac);
        }
    });
}

FLOW_TEST(hmac_sha3, acvp)
{
    const std::vector<AcvpCase> cases = LoadAcvpCases();
    FLOW_CHECK_EQUAL(cases.size(), size_t{430});
    test::ForEachKeccakBackend([&] {
        for (const AcvpCase& c : cases) {
            const Bytes mac = Mac(c.digest_size, c.key, c.message);
            if (!std::equal(c.mac.begin(), c.mac.end(), mac.begin())) {
                test::ReportFailure(__FILE__, __LINE__,
                                    "mismatch in " + c.id + " on " + std::string{KeccakActiveBackend().name});
            }
        }
    });
}

FLOW_TEST(hmac_sha3, matches_reference)
{
    test::ForEachKeccakBackend([] {
        TestRng rng{"hmac_sha3/matches_reference"};
        for (const size_t digest_size : {size_t{32}, size_t{64}}) {
            for (const size_t key_size : KEY_SIZES) {
                for (int round = 0; round < 4; ++round) {
                    const Bytes key = rng.Next(key_size);
                    const Bytes msg = rng.Next(rng.Below(round == 0 ? 3 : 600));
                    std::vector<size_t> cuts{rng.Below(msg.size() + 1), rng.Below(msg.size() + 1)};
                    std::sort(cuts.begin(), cuts.end());
                    const Bytes expected = test::ref::HmacSha3(digest_size, key, msg);
                    FLOW_CHECK(Mac(digest_size, key, msg, cuts) == expected);
                }
            }
        }
    });
}

FLOW_TEST(hmac_sha3, keyed_copies)
{
    // Copies of a keyed object start from the same absorbed key blocks and
    // do not affect each other.
    const Bytes key = Iota(100);
    const HMAC_SHA3_512 keyed{key};
    HMAC_SHA3_512 a{keyed}, b{keyed};
    a.Write(StringBytes("first"));
    b.Write(StringBytes("second"));
    std::array<uint8_t, 64> mac_a, mac_b;
    a.Finalize(mac_a);
    b.Finalize(mac_b);
    FLOW_CHECK(Bytes(mac_a.begin(), mac_a.end()) == test::ref::HmacSha3(64, key, StringBytes("first")));
    FLOW_CHECK(Bytes(mac_b.begin(), mac_b.end()) == test::ref::HmacSha3(64, key, StringBytes("second")));
}

FLOW_TEST(pbkdf2, reference_matches_vectors)
{
    for (const Pbkdf2Vector& v : Pbkdf2Vectors()) {
        if (v.iterations > 4096) continue; // the reference is slow
        const Bytes dk = test::ref::Pbkdf2HmacSha3(v.digest_size, v.password, v.salt, v.iterations,
                                                   v.derived_key.size() / 2);
        FLOW_CHECK_EQUAL(HexStr(dk), v.derived_key);
    }
}

FLOW_TEST(pbkdf2, vectors)
{
    const std::vector<Pbkdf2Vector> vectors = Pbkdf2Vectors();
    test::ForEachKeccakBackend([&] {
        for (const Pbkdf2Vector& v : vectors) {
            const Bytes dk = Pbkdf2(v.digest_size, v.password, v.salt, v.iterations, v.derived_key.size() / 2);
            FLOW_CHECK_EQUAL(HexStr(dk), v.derived_key);
        }
    });
}

FLOW_TEST(pbkdf2, matches_reference)
{
    // Output lengths around whole blocks of both digest sizes.
    constexpr size_t OUT_SIZES[] = {0, 1, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129, 200};
    test::ForEachKeccakBackend([&] {
        TestRng rng{"pbkdf2/matches_reference"};
        for (const size_t digest_size : {size_t{32}, size_t{64}}) {
            for (const size_t password_size : KEY_SIZES) {
                const Bytes password = rng.Next(password_size);
                const Bytes salt = rng.Next(rng.Below(160));
                const uint32_t iterations = 1 + static_cast<uint32_t>(rng.Below(20));
                const size_t out_size = OUT_SIZES[rng.Below(std::size(OUT_SIZES))];
                const Bytes expected = test::ref::Pbkdf2HmacSha3(digest_size, password, salt, iterations, out_size);
                FLOW_CHECK(Pbkdf2(digest_size, password, salt, iterations, out_size) == expected);
            }
        }
    });
}

FLOW_TEST(pbkdf2, shorter_output_is_prefix)
{
    // The blocks T_i do not depend on the output length.
    const Bytes password = Iota(50), salt = Iota(20);
    for (const size_t digest_size : {size_t{32}, size_t{64}}) {
        const Bytes full = Pbkdf2(digest_size, password, salt, 7, 300);
        for (const size_t n : {size_t{1}, digest_size - 1, digest_size, digest_size + 1, size_t{299}}) {
            FLOW_CHECK(Pbkdf2(digest_size, password, salt, 7, n) == Bytes(full.begin(), full.begin() + n));
        }
    }
}
