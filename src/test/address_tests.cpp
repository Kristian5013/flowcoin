// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Address tests: the round-trip of every program at the bounds of the version
// and of the program on all three chains, the vectors of
// src/test/data/bech32m_vectors.txt, the length of the longest address, and
// every way an address fails (doc/SPEC.md, section 3.10).

#include <test/util/framework.h>

#include <bech32.h>
#include <script/address.h>
#include <util/strencodings.h>

#include <test/data/bech32m_vectors.h>

#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace flow;

namespace {

unsigned ParseUnsigned(std::string_view text)
{
    unsigned value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size()) std::abort();
    return value;
}

/** The cases of the vector file, each split at its spaces. */
std::vector<std::vector<std::string_view>> LoadVectors()
{
    const std::string_view text{reinterpret_cast<const char*>(test::data::bech32m_vectors.data()),
                                test::data::bech32m_vectors.size()};
    std::vector<std::vector<std::string_view>> cases;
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
        cases.push_back(std::move(tokens));
    }
    return cases;
}

/** The Bech32m data of a version and a program, as EncodeAddress builds it. */
std::vector<uint8_t> VersionedData(uint8_t version, std::span<const uint8_t> program)
{
    std::vector<uint8_t> data;
    data.push_back(version);
    const auto bits = bech32::ConvertBits(program, 8, 5, true);
    FLOW_CHECK(bits.has_value());
    data.insert(data.end(), bits->begin(), bits->end());
    return data;
}

} // namespace

FLOW_TEST(address, roundtrip)
{
    // Every program at the bounds of the version and of the program encodes
    // and decodes back to itself, on all three chains. The address layer does
    // not judge the program: a version 0 of 2 bytes round-trips even though no
    // witness can spend it.
    const std::vector<std::pair<uint8_t, size_t>> bounds = {{0, 2},  {0, 32},  {0, 64}, {1, 2},
                                                            {1, 32}, {1, 64},  {16, 2}, {16, 32},
                                                            {16, 64}};
    for (const auto& [version, length] : bounds) {
        std::vector<uint8_t> program(length);
        for (size_t i = 0; i < length; ++i) program[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
        const Program original{version, program};
        for (const std::string_view hrp : {MAINNET_HRP, TESTNET_HRP, REGTEST_HRP}) {
            const std::string address = EncodeAddress(hrp, original);
            FLOW_CHECK(!address.empty());
            Program decoded;
            FLOW_CHECK(DecodeAddress(hrp, address, decoded) == AddressError::OK);
            FLOW_CHECK(decoded == original);
            FLOW_CHECK(decoded.version() == version);
            FLOW_CHECK(decoded.size() == length);
        }
    }
}

FLOW_TEST(address, vectors)
{
    // Every vector of the generated file decodes to its program, has the
    // length the file states, and encodes back to the same address.
    const auto vectors = LoadVectors();
    FLOW_CHECK(!vectors.empty());
    for (const auto& fields : vectors) {
        FLOW_CHECK_EQUAL(fields.size(), 5u);
        const std::string_view hrp = fields[0];
        const uint8_t version = static_cast<uint8_t>(ParseUnsigned(fields[1]));
        const auto program = TryParseHex(fields[2]);
        FLOW_CHECK(program.has_value());
        const Program expected{version, *program};
        const size_t length = ParseUnsigned(fields[3]);
        const std::string_view address = fields[4];
        Program decoded;
        FLOW_CHECK(DecodeAddress(hrp, address, decoded) == AddressError::OK);
        FLOW_CHECK(decoded == expected);
        FLOW_CHECK_EQUAL(address.size(), length);
        FLOW_CHECK(EncodeAddress(hrp, decoded) == std::string(address));
    }
}

FLOW_TEST(address, longest_address)
{
    // The longest address is a four-character human-readable part, version 16
    // and a 64-byte program: 115 characters, the codec's limit. On mainnet it
    // is one less, the human-readable part being one shorter.
    const std::vector<uint8_t> program(64, 0x5a);
    const Program highest{16, program};
    FLOW_CHECK_EQUAL(EncodeAddress(MAINNET_HRP, highest).size(), 114u);
    FLOW_CHECK_EQUAL(EncodeAddress(TESTNET_HRP, highest).size(), 115u);
    FLOW_CHECK_EQUAL(EncodeAddress(REGTEST_HRP, highest).size(), 115u);
    // The smallest: version 1 and a 2-byte program.
    FLOW_CHECK_EQUAL(EncodeAddress(MAINNET_HRP, Program{1, std::vector<uint8_t>{0xab, 0xcd}}).size(), 15u);
}

FLOW_TEST(address, errors)
{
    Program decoded;
    const std::vector<uint8_t> key(32, 5);

    // The human-readable part: an address of one chain is not another's.
    const std::string mainnet = EncodeAddress(MAINNET_HRP, Program{1, key});
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, mainnet, decoded) == AddressError::OK);
    FLOW_CHECK(DecodeAddress(TESTNET_HRP, mainnet, decoded) == AddressError::HRP);
    FLOW_CHECK(DecodeAddress(REGTEST_HRP, mainnet, decoded) == AddressError::HRP);

    // A version above the range: the encoder refuses it, and a hand-built
    // address of version 17 decodes to the version error.
    FLOW_CHECK(EncodeAddress(MAINNET_HRP, Program{17, key}).empty());
    const std::string version17 =
        bech32::Encode(bech32::Encoding::BECH32M, MAINNET_HRP, VersionedData(17, key));
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, version17, decoded) == AddressError::VERSION);

    // A program outside 2 to 64 bytes, built by hand because a Program of that
    // size cannot exist.
    const std::string one_byte =
        bech32::Encode(bech32::Encoding::BECH32M, MAINNET_HRP, VersionedData(1, std::vector<uint8_t>{0xab}));
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, one_byte, decoded) == AddressError::PROGRAM);
    const std::string sixty_five = bech32::Encode(bech32::Encoding::BECH32M, MAINNET_HRP,
                                                  VersionedData(1, std::vector<uint8_t>(65, 3)));
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, sixty_five, decoded) == AddressError::PROGRAM);

    // A Bech32 string, valid as BIP 173, is not a FlowCoin address.
    const std::string bech32_string =
        bech32::Encode(bech32::Encoding::BECH32, MAINNET_HRP, VersionedData(1, key));
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, bech32_string, decoded) == AddressError::MALFORMED);

    // A corrupted character fails the checksum; so does a truncated address.
    std::string corrupted = mainnet;
    corrupted[10] = corrupted[10] == 'q' ? 'p' : 'q';
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, corrupted, decoded) == AddressError::MALFORMED);
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, mainnet.substr(0, mainnet.size() - 1), decoded) ==
               AddressError::MALFORMED);
    FLOW_CHECK(DecodeAddress(MAINNET_HRP, "", decoded) == AddressError::MALFORMED);
}
