// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// SHA-3 / SHAKE / cSHAKE tests. Expected values are official NIST examples
// and outputs of independent implementations (Python hashlib for SHA-3/SHAKE,
// OpenSSL KMAC256 for cSHAKE). Every test runs on every available Keccak
// back end.

#include <test/util/abort.h>
#include <test/util/framework.h>
#include <test/util/keccak_backends.h>

#include <crypto/keccak.h>
#include <crypto/sha3.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <random>
#include <span>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::crypto;

namespace {

std::vector<uint8_t> Bytes(std::string_view s) { return {s.begin(), s.end()}; }

std::string Sha3_256Hex(std::span<const uint8_t> msg) { return HexStr(Sha3_256(msg)); }
std::string Sha3_512Hex(std::span<const uint8_t> msg) { return HexStr(Sha3_512(msg)); }

std::string Shake128Hex(std::span<const uint8_t> msg, size_t out_len)
{
    std::vector<uint8_t> out(out_len);
    Shake128(out, msg);
    return HexStr(out);
}

std::string Shake256Hex(std::span<const uint8_t> msg, size_t out_len)
{
    std::vector<uint8_t> out(out_len);
    Shake256(out, msg);
    return HexStr(out);
}

/**
 * Hash 600 messages of lengths 0..599 (byte i of message L is i * 31 + L) and
 * fold all outputs into one SHA3-256 digest. SHAKE output lengths vary too
 * (L % 300 + 1). Covers every padding position and block boundary.
 */
std::string ChainDigest(const std::string& kind)
{
    SHA3_256 acc;
    for (size_t len = 0; len < 600; ++len) {
        std::vector<uint8_t> msg(len);
        for (size_t i = 0; i < len; ++i) msg[i] = static_cast<uint8_t>(i * 31 + len);
        std::vector<uint8_t> out;
        if (kind == "sha3_256") {
            const auto h = Sha3_256(msg);
            out.assign(h.begin(), h.end());
        } else if (kind == "sha3_512") {
            const auto h = Sha3_512(msg);
            out.assign(h.begin(), h.end());
        } else {
            out.resize(len % 300 + 1);
            if (kind == "shake128") Shake128(out, msg);
            else Shake256(out, msg);
        }
        acc.Write(out);
    }
    std::array<uint8_t, 32> digest;
    acc.Finalize(digest);
    return HexStr(digest);
}

} // namespace

FLOW_TEST(sha3, fips202_known_answers)
{
    const std::vector<uint8_t> a3(200, 0xA3); // NIST "1600-bit message" examples
    test::ForEachKeccakBackend([&] {
        FLOW_CHECK_EQUAL(Sha3_256Hex({}), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        FLOW_CHECK_EQUAL(Sha3_256Hex(Bytes("abc")), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        FLOW_CHECK_EQUAL(Sha3_256Hex(a3), "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787");
        FLOW_CHECK_EQUAL(Sha3_512Hex({}),
                         "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                         "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
        FLOW_CHECK_EQUAL(Sha3_512Hex(Bytes("abc")),
                         "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                         "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
        FLOW_CHECK_EQUAL(Shake128Hex({}, 32), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        FLOW_CHECK_EQUAL(Shake128Hex(Bytes("abc"), 32),
                         "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
        FLOW_CHECK_EQUAL(Shake256Hex({}, 64),
                         "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                         "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
        FLOW_CHECK_EQUAL(Shake256Hex(Bytes("abc"), 64),
                         "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
                         "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4");
        // Last 32 bytes of 512-byte outputs: exercises multi-block squeezing.
        FLOW_CHECK_EQUAL(Shake128Hex(a3, 512).substr(960),
                         "44c9fb359fd56ac0a9a75a743cff6862f17d7259ab075216c0699511643b6439");
        FLOW_CHECK_EQUAL(Shake256Hex(a3, 512).substr(960),
                         "6a1a9d7846436e4dca5728b6f760eef0ca92bf0be5615e96959d767197a0beeb");
    });
}

FLOW_TEST(sha3, million_a)
{
    const std::vector<uint8_t> msg(1'000'000, 'a');
    test::ForEachKeccakBackend([&] {
        FLOW_CHECK_EQUAL(Sha3_256Hex(msg), "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1");
    });
}

FLOW_TEST(sha3, all_lengths_chain)
{
    test::ForEachKeccakBackend([] {
        FLOW_CHECK_EQUAL(ChainDigest("sha3_256"), "32432ae23613ec3093a1971beedc739dab276ffb6a63bf417c895f29f6c71f1b");
        FLOW_CHECK_EQUAL(ChainDigest("sha3_512"), "c57fb5c50cdb96094c31c9c04abc8149185f125fd65c48596e78b8290fe90834");
        FLOW_CHECK_EQUAL(ChainDigest("shake128"), "373b4d26343d6366904d2eaad93a7d33a29e10b186d29286d0ee6a93c23b0932");
        FLOW_CHECK_EQUAL(ChainDigest("shake256"), "d94f4f24a9f03926f4af014a9c081f70f759098ffc4977d7048afb40c18a6f84");
    });
}

FLOW_TEST(sha3, incremental_matches_one_shot)
{
    std::mt19937_64 rng{42};
    std::vector<uint8_t> msg(700);
    for (uint8_t& b : msg) b = static_cast<uint8_t>(rng());
    std::vector<uint8_t> expected(1000);
    Shake256(expected, msg);

    for (size_t split = 0; split <= msg.size(); ++split) {
        SHAKE256 h;
        h.Write(std::span{msg}.first(split)).Write(std::span{msg}.subspan(split));
        // Squeeze in uneven pieces that straddle block boundaries.
        std::vector<uint8_t> out(expected.size());
        size_t pos = 0;
        for (size_t piece = 1 + split % 7; pos < out.size(); piece = piece * 3 % 211 + 1) {
            const size_t n = std::min(piece, out.size() - pos);
            h.Squeeze(std::span{out}.subspan(pos, n));
            pos += n;
        }
        if (out != expected) {
            flow::test::ReportFailure(__FILE__, __LINE__, "mismatch at split " + std::to_string(split));
            break;
        }
    }

    SHA3_256 h;
    h.Write(std::span{msg}.first(1)).Write(std::span{msg}.subspan(1));
    std::array<uint8_t, 32> d1;
    h.Finalize(d1);
    FLOW_CHECK(d1 == Sha3_256(msg));
    h.Reset().Write(msg);
    std::array<uint8_t, 32> d2;
    h.Finalize(d2);
    FLOW_CHECK(d2 == d1);
}

FLOW_TEST(sha3, cshake_and_kmac)
{
    test::ForEachKeccakBackend([] {
        // Empty N and S: cSHAKE256 is SHAKE256 (SP 800-185, section 3.3).
        std::vector<uint8_t> a(64), b(64);
        CSHAKE{136, {}, {}}.Write(StringBytes("abc")).Squeeze(a);
        Shake256(b, StringBytes("abc"));
        FLOW_CHECK(a == b);

        // KMAC256 = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S).
        // NIST SP 800-185 KMAC samples #4 and #6 (also cross-checked with OpenSSL).
        auto kmac256 = [](std::span<const uint8_t> data, std::string_view custom) {
            std::vector<uint8_t> prefix{0x01, 136, 0x02, 0x01, 0x00}; // left_encode(136) || left_encode(256)
            for (uint8_t k = 0x40; k <= 0x5F; ++k) prefix.push_back(k);
            prefix.resize(136, 0x00);
            const uint8_t right_encode_512[] = {0x02, 0x00, 0x02};
            std::vector<uint8_t> out(64);
            CSHAKE kmac{136, StringBytes("KMAC"), StringBytes(custom)};
            kmac.Write(prefix).Write(data).Write(right_encode_512).Squeeze(out);
            return HexStr(out);
        };
        const uint8_t data4[] = {0x00, 0x01, 0x02, 0x03};
        FLOW_CHECK_EQUAL(kmac256(data4, "My Tagged Application"),
                         "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
                         "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd");
        std::vector<uint8_t> data6(200);
        for (size_t i = 0; i < data6.size(); ++i) data6[i] = static_cast<uint8_t>(i);
        FLOW_CHECK_EQUAL(kmac256(data6, "My Tagged Application"),
                         "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9"
                         "70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965");
    });
}

FLOW_TEST(sha3, cshake256_midstate_reuse)
{
    // A constructed CSHAKE256 can be copied to skip re-absorbing the prefix.
    const CSHAKE256 tagged{"FLC/test"};
    std::vector<uint8_t> fresh(32), copied(32), other(32);
    CSHAKE256{"FLC/test"}.Write(StringBytes("payload")).Squeeze(fresh);
    CSHAKE256 copy = tagged;
    copy.Write(StringBytes("payload")).Squeeze(copied);
    FLOW_CHECK(fresh == copied);
    // A different customization string gives an unrelated output.
    CSHAKE256{"FLC/other"}.Write(StringBytes("payload")).Squeeze(other);
    FLOW_CHECK(fresh != other);
}

FLOW_TEST(sha3, cshake256_batch)
{
    // Every length up to three blocks and some long messages, under two
    // customization strings and none (plain SHAKE256), shuffled so that long
    // and short messages share the states.
    std::mt19937_64 rng{7};
    std::vector<uint8_t> data(20'000);
    for (uint8_t& b : data) b = static_cast<uint8_t>(rng());
    const CSHAKE256 txid{"FLC/txid"}, wtxid{"FLC/wtxid"}, plain{""};
    const std::array<const CSHAKE256*, 3> prototypes{&txid, &wtxid, &plain};
    struct Message {
        const CSHAKE256* prototype;
        std::span<const uint8_t> bytes;
        std::array<uint8_t, 32> hash;
    };
    std::vector<Message> messages;
    for (size_t len = 0; len <= 3 * 136 + 1; ++len) {
        messages.push_back({prototypes[len % 3], std::span{data}.subspan(len, len), {}});
    }
    for (const size_t len : {7998, 58 * 136, 58 * 136 + 1, 19'999}) {
        messages.push_back({prototypes[len % 3], std::span{data}.first(len), {}});
    }
    std::shuffle(messages.begin(), messages.end(), rng);
    for (Message& message : messages) {
        CSHAKE256 hasher = *message.prototype;
        hasher.Write(message.bytes).Squeeze(message.hash);
    }

    test::ForEachKeccakBackend([&] {
        // The back end's width, and each width whatever the back end.
        for (const unsigned ways : {0u, 1u, 4u, 8u}) {
            // Fewer jobs than states, as many, a few more, and all.
            for (const size_t count : {0uz, 1uz, 3uz, 4uz, 5uz, 8uz, 9uz, messages.size()}) {
                std::vector<std::array<uint8_t, 32>> out(count);
                std::vector<CSHAKE256Job> jobs;
                for (size_t i = 0; i < count; ++i) jobs.push_back({messages[i].prototype, messages[i].bytes, out[i]});
                if (ways == 0) {
                    CSHAKE256Batch(jobs);
                } else {
                    CSHAKE256Batch(jobs, ways);
                }
                size_t wrong = 0;
                for (size_t i = 0; i < count; ++i) wrong += out[i] != messages[i].hash;
                if (wrong != 0) {
                    test::ReportFailure(__FILE__, __LINE__,
                                        std::to_string(wrong) + " of " + std::to_string(count) + " hashes differ on " +
                                            std::string{KeccakActiveBackend().name} + " with ways " +
                                            std::to_string(ways));
                }
            }
        }
    });
}

FLOW_TEST(sha3, cshake256_batch_takes_unused_prototypes)
{
    // A prototype that was written to, or squeezed, is a mistake, whatever the width.
    // Squeezing nothing pads all the same, and leaves the sponge at the start of a block.
    std::array<uint8_t, 32> out{};
    for (const unsigned ways : {1u, 4u, 8u}) {
        FLOW_CHECK(test::Aborts([&] {
            CSHAKE256 written{"FLC/txid"};
            written.Write(StringBytes("a"));
            const CSHAKE256Job job{&written, {}, out};
            CSHAKE256Batch({&job, 1}, ways);
        }));
        FLOW_CHECK(test::Aborts([&] {
            CSHAKE256 squeezed{"FLC/txid"};
            squeezed.Squeeze({});
            const CSHAKE256Job job{&squeezed, {}, out};
            CSHAKE256Batch({&job, 1}, ways);
        }));
        FLOW_CHECK(!test::Aborts([&] {
            const CSHAKE256 unused{"FLC/txid"};
            const CSHAKE256Job job{&unused, {}, out};
            CSHAKE256Batch({&job, 1}, ways);
        }));
    }
}
