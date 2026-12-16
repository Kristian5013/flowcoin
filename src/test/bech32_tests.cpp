// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// bech32 and bech32m tests: the convertbits of BIP 173, the checksum against
// the BIP's own valid and invalid vectors, the case rules, the two
// encodings, and the 115-character limit FlowCoin sets (doc/SPEC.md,
// section 3.10).

#include <test/util/framework.h>

#include <bech32.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;

FLOW_TEST(bech32, convertbits_roundtrip)
{
    // Eight to five bits and back: every length up to the largest program
    // survives, the last group padded with zero bits and read back.
    for (size_t n = 0; n <= 64; ++n) {
        std::vector<uint8_t> bytes(n);
        for (size_t i = 0; i < n; ++i) bytes[i] = static_cast<uint8_t>((i * 37 + 11) & 0xff);
        const auto five = bech32::ConvertBits(bytes, 8, 5, true);
        FLOW_CHECK(five.has_value());
        const auto eight = bech32::ConvertBits(*five, 5, 8, false);
        FLOW_CHECK(eight.has_value());
        FLOW_CHECK_EQUAL(eight->size(), n);
        for (size_t i = 0; i < n; ++i) FLOW_CHECK((*eight)[i] == bytes[i]);
    }
}

FLOW_TEST(bech32, convertbits_padding)
{
    // Without padding, a leftover that is a whole group, or whose bits are not
    // zero, fails, and an input wider than the source fails. With padding the
    // same inputs succeed, and zero padding is accepted without it.
    FLOW_CHECK(!bech32::ConvertBits(std::vector<uint8_t>{31}, 5, 8, false).has_value());
    FLOW_CHECK(!bech32::ConvertBits(std::vector<uint8_t>{31, 31}, 5, 8, false).has_value());
    FLOW_CHECK(!bech32::ConvertBits(std::vector<uint8_t>{32}, 5, 8, false).has_value());
    FLOW_CHECK(bech32::ConvertBits(std::vector<uint8_t>{31}, 5, 8, true).has_value());
    const auto zero = bech32::ConvertBits(std::vector<uint8_t>{0, 0}, 5, 8, false);
    FLOW_CHECK(zero.has_value());
    FLOW_CHECK_EQUAL(zero->size(), 1u);
    FLOW_CHECK((*zero)[0] == 0);
}

FLOW_TEST(bech32, encode_decode_roundtrip)
{
    // Every valid pair of a human-readable part and data encodes and decodes
    // back to itself, the empty data part and a one-character HRP included.
    const std::vector<std::pair<std::string_view, std::vector<uint8_t>>> cases = {
        {"flc", {0, 1, 2, 3, 4, 5}}, {"tflc", {31, 31, 31, 31, 31, 31}}, {"rflc", {}},
        {"a", {17}},                 {"?", {0, 31, 16}},
    };
    for (const auto& [hrp, data] : cases) {
        const std::string encoded = bech32::Encode(bech32::Encoding::BECH32M, hrp, data);
        FLOW_CHECK(!encoded.empty());
        std::string decoded_hrp;
        std::vector<uint8_t> decoded_data;
        bech32::Encoding encoding;
        FLOW_CHECK(bech32::Decode(encoded, decoded_hrp, decoded_data, encoding) == bech32::DecodeError::OK);
        FLOW_CHECK(encoding == bech32::Encoding::BECH32M);
        FLOW_CHECK(decoded_hrp == hrp);
        FLOW_CHECK(decoded_data == data);
    }
}

FLOW_TEST(bech32, bip350_valid)
{
    // The BIP 350 vectors: each valid string decodes as Bech32m and encodes
    // back to itself. They are the generator's own check, independently
    // reproduced here against the C++ codec.
    for (const char* text : {"a1lqfn3a", "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
                             "split1checkupstagehandshakeupstreamerranterredcaperredlc445v", "?1v759aa",
                             "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                             "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
                             "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs"}) {
        const std::string_view address{text};
        std::string hrp;
        std::vector<uint8_t> data;
        bech32::Encoding encoding;
        FLOW_CHECK(bech32::Decode(address, hrp, data, encoding) == bech32::DecodeError::OK);
        FLOW_CHECK(encoding == bech32::Encoding::BECH32M);
        FLOW_CHECK(bech32::Encode(encoding, hrp, data) == std::string(address));
    }
}

FLOW_TEST(bech32, bip350_invalid)
{
    // The BIP 350 invalid vectors, each for the reason the BIP gives.
    struct Case {
        std::string_view address;
        bech32::DecodeError error;
    };
    const std::vector<Case> cases = {
        {"qyrz8wqd2c9m", bech32::DecodeError::NO_SEPARATOR},  // no separator
        {"1qyrz8wqd2c9m", bech32::DecodeError::EMPTY_HRP},    // empty HRP
        {"y1b0jsk6g", bech32::DecodeError::BAD_CHARACTER},    // 'b' is outside the charset
        {"in1muywd", bech32::DecodeError::BAD_CHECKSUM},      // too short a checksum
        {" 1xj0phk", bech32::DecodeError::BAD_HRP},           // HRP character 0x20
        {"\x7f" "1g6xzxy", bech32::DecodeError::BAD_HRP},     // HRP character 0x7F
        {"\x80" "1vctc34", bech32::DecodeError::BAD_HRP},     // HRP character 0x80
        {"M1VUXWEZ", bech32::DecodeError::BAD_CHECKSUM},      // checksum of the lower-case form
    };
    for (const Case& c : cases) {
        std::string hrp;
        std::vector<uint8_t> data;
        bech32::Encoding encoding;
        FLOW_CHECK(bech32::Decode(c.address, hrp, data, encoding) == c.error);
    }
}

FLOW_TEST(bech32, case_rules)
{
    // An upper-case address is the address of its lower-case form: the BIP 173
    // reference lowercases a string of one case. A mixed case is not one.
    std::string hrp;
    std::vector<uint8_t> data;
    bech32::Encoding encoding;
    FLOW_CHECK(bech32::Decode("A1LQFN3A", hrp, data, encoding) == bech32::DecodeError::OK);
    FLOW_CHECK(encoding == bech32::Encoding::BECH32M);
    FLOW_CHECK(hrp == "a");
    FLOW_CHECK(bech32::Encode(encoding, hrp, data) == "a1lqfn3a");
    FLOW_CHECK(bech32::Decode("a1LQFN3a", hrp, data, encoding) == bech32::DecodeError::MIXED_CASE);
    FLOW_CHECK(bech32::Decode("A1lqfn3A", hrp, data, encoding) == bech32::DecodeError::MIXED_CASE);
}

FLOW_TEST(bech32, bech32_checksum)
{
    // A Bech32 string, the constant 1 of BIP 173, decodes as Bech32 and not as
    // Bech32m: the classic pay-to-public-key-hash address of Bitcoin.
    const std::string_view address{"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"};
    std::string hrp;
    std::vector<uint8_t> data;
    bech32::Encoding encoding;
    FLOW_CHECK(bech32::Decode(address, hrp, data, encoding) == bech32::DecodeError::OK);
    FLOW_CHECK(encoding == bech32::Encoding::BECH32);
    FLOW_CHECK(hrp == "bc");
    FLOW_CHECK(bech32::Encode(encoding, hrp, data) == std::string(address));
}

FLOW_TEST(bech32, length_limit)
{
    // FlowCoin's limit is 115 characters: the longest address is a
    // four-character human-readable part, a version and a 64-byte program.
    const std::string hrp(83, 'a');
    std::vector<uint8_t> data(25, 7);
    const std::string at_limit = bech32::Encode(bech32::Encoding::BECH32M, hrp, data);
    FLOW_CHECK_EQUAL(at_limit.size(), 115u);
    std::string decoded_hrp;
    std::vector<uint8_t> decoded_data;
    bech32::Encoding encoding;
    FLOW_CHECK(bech32::Decode(at_limit, decoded_hrp, decoded_data, encoding) == bech32::DecodeError::OK);
    FLOW_CHECK(decoded_hrp == hrp);
    FLOW_CHECK(decoded_data == data);
    // One value more is one character over the limit, and the encoder refuses
    // it; the decoder reports a string that long.
    data.push_back(7);
    FLOW_CHECK(bech32::Encode(bech32::Encoding::BECH32M, hrp, data).empty());
    FLOW_CHECK(bech32::Decode(std::string(116, 'q'), decoded_hrp, decoded_data, encoding) ==
               bech32::DecodeError::TOO_LONG);
}
