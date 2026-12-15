// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <test/util/framework.h>

#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

using namespace flow;

FLOW_TEST(uint256, hex)
{
    // The hex form lists the bytes in order, not reversed.
    const std::string hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const auto value = uint256::FromHex(hex);
    FLOW_CHECK(value.has_value());
    FLOW_CHECK(value->data()[0] == 0x00 && value->data()[31] == 0x1f);
    FLOW_CHECK_EQUAL(value->ToHex(), hex);
    std::string upper = hex;
    for (char& c : upper) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    FLOW_CHECK(uint256::FromHex(upper) == value);

    // Anything but exactly 64 hex digits is refused.
    for (const std::string& bad : {std::string{}, hex.substr(1), hex + "0", "0x" + hex.substr(2),
                                   hex.substr(0, 63) + "g", " " + hex.substr(1), hex.substr(0, 63) + '\0'}) {
        FLOW_CHECK(!uint256::FromHex(bad).has_value());
    }

    uint256 zero;
    FLOW_CHECK(zero.IsNull() && zero.ToHex() == std::string(64, '0'));
    uint256 v = *value;
    FLOW_CHECK(!v.IsNull());
    v.SetNull();
    FLOW_CHECK(v.IsNull() && v == zero);
}

FLOW_TEST(uint256, order_is_big_endian)
{
    // ...01 < ...0100 < 01... : the first byte is the most significant.
    const auto one = uint256::FromHex(std::string(63, '0') + "1").value();
    const auto two_five_six = uint256::FromHex(std::string(61, '0') + "100").value();
    const auto top = uint256::FromHex("01" + std::string(62, '0')).value();
    FLOW_CHECK(uint256{} < one && one < two_five_six && two_five_six < top);
    FLOW_CHECK(!(top < two_five_six) && top > one && one != top && one == uint256::FromHex(one.ToHex()));

    // Equality looks at every byte.
    bool all_bytes = true;
    for (size_t i = 0; i < uint256::SIZE; ++i) {
        uint256 changed = one;
        changed.data()[i] ^= 0x80;
        all_bytes = all_bytes && changed != one && !(changed == one);
    }
    FLOW_CHECK(all_bytes);

    // Sorting random values sorts their hex forms, which have a fixed width.
    FastRandomContext rng{std::array<uint8_t, 32>{4}};
    std::vector<uint256> values(1000);
    for (uint256& x : values) {
        rng.FillRand(x);
        x.data()[0] &= 0x0f; // shared leading digits make the later bytes decide
    }
    std::ranges::sort(values);
    const auto by_hex = [](const uint256& a, const uint256& b) { return a.ToHex() < b.ToHex(); };
    FLOW_CHECK(std::ranges::is_sorted(values, by_hex));
    FLOW_CHECK_EQUAL(std::set<uint256>(values.begin(), values.end()).size(), values.size());
}

FLOW_TEST(uint256, serialization)
{
    // The 32 bytes as they are, with no length.
    const auto value = uint256::FromHex("ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e00").value();
    std::vector<uint8_t> out;
    VectorWriter{out} << value;
    FLOW_CHECK(out == std::vector<uint8_t>(value.begin(), value.end()));
    SpanReader reader{out};
    uint256 read;
    reader >> read;
    FLOW_CHECK(read == value && reader.empty());
    SpanReader short_reader{std::span{out}.first(31)};
    FLOW_CHECK_THROWS(short_reader >> read, DeserializeError);
}
