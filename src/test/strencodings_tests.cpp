// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of the base32 codec in util/strencodings: the RFC 4648 lower-case
// alphabet, the '=' padding, the round trip over every short length, a torv3
// onion address, and the rejects.

#include <test/util/framework.h>
#include <test/util/random.h>

#include <util/strencodings.h>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

using namespace flow;

namespace {

FLOW_TEST(strencodings, base32_known_encodings)
{
    FLOW_CHECK_EQUAL(EncodeBase32(std::vector<uint8_t>{}), std::string(""));
    FLOW_CHECK_EQUAL(EncodeBase32(std::vector<uint8_t>{0x00}), std::string("aa======"));
    FLOW_CHECK_EQUAL(EncodeBase32(std::vector<uint8_t>{0xff, 0xff, 0xff, 0xff, 0xff}),
                     std::string("77777777"));
    // Asked not to pad, the short group is emitted without the '=' fill.
    FLOW_CHECK_EQUAL(EncodeBase32(std::vector<uint8_t>{0x00}, false), std::string("aa"));
}

FLOW_TEST(strencodings, base32_onion_round_trip)
{
    // A torv3 onion address is 35 bytes in 56 lower-case characters, which is
    // already a multiple of 8, so it carries no '=' padding.
    const std::string onion{"pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"};
    const std::optional<std::vector<uint8_t>> decoded = DecodeBase32(onion);
    FLOW_CHECK(decoded.has_value());
    FLOW_CHECK_EQUAL(decoded->size(), size_t{35});
    FLOW_CHECK_EQUAL(EncodeBase32(*decoded), onion);
}

FLOW_TEST(strencodings, base32_round_trip)
{
    // Every length up to 40 bytes survives encode-then-decode, padding and all.
    test::TestRng rng{"base32-round-trip"};
    for (size_t n = 0; n <= 40; ++n) {
        const std::vector<uint8_t> bytes = rng.Next(n);
        const std::string encoded = EncodeBase32(bytes);
        const std::optional<std::vector<uint8_t>> back = DecodeBase32(encoded);
        FLOW_CHECK(back.has_value());
        FLOW_CHECK(*back == bytes);
    }
}

FLOW_TEST(strencodings, base32_decode_rejects)
{
    // A length that is not a multiple of 8, and a character outside the alphabet.
    FLOW_CHECK(!DecodeBase32("abc").has_value());
    FLOW_CHECK(!DecodeBase32("aa!aaaaa").has_value());
    // The alphabet is case-insensitive on decode.
    FLOW_CHECK(DecodeBase32("AA======").has_value());
}

} // namespace
