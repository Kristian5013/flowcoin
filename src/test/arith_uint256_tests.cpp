// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// arith_uint256 tests: every operation against Python's integers
// (src/test/data/arith_uint256_vectors.txt), the compact encoding against
// the cases of Bitcoin Core's arith_uint256_tests.cpp, and the byte order
// that ties it to uint256.

#include <test/util/framework.h>

#include <arith_uint256.h>
#include <random.h>
#include <uint256.h>

#include <test/data/arith_uint256_vectors.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

using namespace flow;

namespace {

arith_uint256 Num(std::string_view hex) { return UintToArith256(uint256::FromHex(hex).value()); }

template <typename T>
T Parse(std::string_view text, int base)
{
    T value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (error != std::errc{} || end != text.data() + text.size()) std::abort();
    return value;
}

/** The cases of the vector file, each split at its spaces. */
std::vector<std::vector<std::string_view>> LoadVectors()
{
    const std::string_view text{reinterpret_cast<const char*>(test::data::arith_uint256_vectors.data()),
                                test::data::arith_uint256_vectors.size()};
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

/** Whether the operation of one case gives the expected result. */
bool Passes(const std::vector<std::string_view>& c)
{
    const std::string_view op = c.at(0);
    if (op == "add") return Num(c.at(1)) + Num(c.at(2)) == Num(c.at(3));
    if (op == "sub") return Num(c.at(1)) - Num(c.at(2)) == Num(c.at(3));
    if (op == "mul") return Num(c.at(1)) * Num(c.at(2)) == Num(c.at(3));
    if (op == "div") return Num(c.at(1)) / Num(c.at(2)) == Num(c.at(3));
    if (op == "shl") return (Num(c.at(1)) << Parse<unsigned int>(c.at(2), 10)) == Num(c.at(3));
    if (op == "shr") return (Num(c.at(1)) >> Parse<unsigned int>(c.at(2), 10)) == Num(c.at(3));
    if (op == "bits") return Num(c.at(1)).bits() == Parse<unsigned int>(c.at(2), 10);
    if (op == "getcompact") return Num(c.at(1)).GetCompact() == Parse<uint32_t>(c.at(2), 16);
    if (op == "setcompact") {
        // Start each flag at the value it must not keep, so that both are written.
        bool negative = c.at(3) != "1";
        bool overflow = c.at(4) != "1";
        arith_uint256 value;
        value.SetCompact(Parse<uint32_t>(c.at(1), 16), &negative, &overflow);
        return negative == (c.at(3) == "1") && overflow == (c.at(4) == "1") &&
               (c.at(2) == "-" || value == Num(c.at(2)));
    }
    return false;
}

} // namespace

FLOW_TEST(arith_uint256, python_vectors)
{
    // Every operation, on edge cases and on random values of every length.
    // The count of each kind keeps a parsing slip from skipping cases.
    std::map<std::string, int> count;
    bool ok = true;
    for (const auto& c : LoadVectors()) {
        ++count[std::string{c.at(0)}];
        ok = ok && Passes(c);
    }
    FLOW_CHECK(ok);
    const std::map<std::string, int> expected{{"add", 60}, {"sub", 60}, {"mul", 60}, {"div", 89},
                                              {"shl", 57}, {"shr", 57}, {"bits", 70}, {"getcompact", 110},
                                              {"setcompact", 80}};
    FLOW_CHECK(count == expected);
}

FLOW_TEST(arith_uint256, compact_bitcoin_core_cases)
{
    // The cases of bignum_SetCompact in Bitcoin Core's
    // src/test/arith_uint256_tests.cpp: what each compact value decodes to,
    // how the result encodes again, and the two flags.
    struct Case {
        uint32_t compact;
        const char* value; // the low bytes of the decoded value, in hex
        uint32_t recompact;
        bool negative;
    };
    const Case cases[] = {
        {0x00000000, "", 0, false},
        {0x00123456, "", 0, false},
        {0x01003456, "", 0, false},
        {0x02000056, "", 0, false},
        {0x03000000, "", 0, false},
        {0x04000000, "", 0, false},
        {0x00923456, "", 0, false},
        {0x01803456, "", 0, false},
        {0x02800056, "", 0, false},
        {0x03800000, "", 0, false},
        {0x04800000, "", 0, false},
        {0x01123456, "12", 0x01120000, false},
        {0x01fedcba, "7e", 0x01fe0000, true},
        {0x02123456, "1234", 0x02123400, false},
        {0x03123456, "123456", 0x03123456, false},
        {0x04123456, "12345600", 0x04123456, false},
        {0x04923456, "12345600", 0x04923456, true},
        {0x05009234, "92340000", 0x05009234, false},
        {0x20123456, "1234560000000000000000000000000000000000000000000000000000000000", 0x20123456, false},
    };
    bool ok = true;
    for (const Case& c : cases) {
        bool negative = !c.negative, overflow = true;
        arith_uint256 value;
        value.SetCompact(c.compact, &negative, &overflow);
        const std::string hex = std::string(64 - std::string_view{c.value}.size(), '0') + c.value;
        ok = ok && value.ToHex() == hex && value.GetCompact(c.negative) == c.recompact && negative == c.negative &&
             !overflow;
    }
    FLOW_CHECK(ok);

    // The sign bit is never set by a positive value: 0x80 moves to the next byte.
    FLOW_CHECK_EQUAL(arith_uint256{0x80}.GetCompact(), uint32_t{0x02008000});
    // An exponent of 255 overflows; the mantissa's sign bit is clear, so it is not negative.
    bool negative = true, overflow = false;
    arith_uint256{}.SetCompact(0xff123456, &negative, &overflow);
    FLOW_CHECK(!negative && overflow);
}

FLOW_TEST(arith_uint256, compact_bounds)
{
    // A mantissa stops fitting in 256 bits once its top byte would land above
    // bit 255; each limit from both sides. A zero mantissa is zero, neither
    // negative nor too large, whatever its exponent and sign bit.
    struct Case {
        uint32_t compact;
        arith_uint256 value; // meaningless when it overflows
        bool negative;
        bool overflow;
    };
    const Case cases[] = {
        {0x22000001, arith_uint256{1} << 248, false, false},
        {0x220000ff, arith_uint256{0xff} << 248, false, false},
        {0x22000100, {}, false, true}, // 0x100 << 248 = 2^256
        {0x2100ffff, arith_uint256{0xffff} << 240, false, false},
        {0x21010000, {}, false, true}, // 0x10000 << 240 = 2^256
        {0x207fffff, arith_uint256{0x7fffff} << 232, false, false},
        {0x23000001, {}, false, true}, // 1 << 256
        {0x23000000, 0, false, false},
        {0xff000000, 0, false, false},
        {0xff800000, 0, false, false},
        {0x01800000, 0, false, false},
    };
    bool ok = true;
    for (const Case& c : cases) {
        bool negative = !c.negative;
        bool overflow = !c.overflow;
        arith_uint256 value;
        value.SetCompact(c.compact, &negative, &overflow);
        ok = ok && negative == c.negative && overflow == c.overflow && (c.overflow || value == c.value);
    }
    FLOW_CHECK(ok);

    // GetCompact puts the sign only on a nonzero mantissa.
    FLOW_CHECK_EQUAL(arith_uint256{0x1234}.GetCompact(true), uint32_t{0x02923400});
    FLOW_CHECK_EQUAL(arith_uint256{0}.GetCompact(true), uint32_t{0});
}

FLOW_TEST(arith_uint256, complement)
{
    // ~a is 2^256 - 1 - a, in every limb.
    const arith_uint256 max = ~arith_uint256{0};
    FLOW_CHECK_EQUAL(max.ToHex(), std::string(64, 'f'));
    FLOW_CHECK(max + 1 == 0);
    const arith_uint256 a = Num("0123456789abcdef00112233445566778899aabbccddeeff0f1e2d3c4b5a6978");
    FLOW_CHECK_EQUAL((~a).ToHex(), "fedcba9876543210ffeeddccbbaa99887766554433221100f0e1d2c3b4a59687");
    FLOW_CHECK(~a == max - a);
    FLOW_CHECK(~~a == a);
}

FLOW_TEST(arith_uint256, byte_order)
{
    // A uint256 is read as a big-endian number: its first byte is the most significant.
    uint256 bytes;
    bytes.data()[31] = 0x01;
    FLOW_CHECK(UintToArith256(bytes) == arith_uint256{1});
    bytes.data()[0] = 0x80;
    FLOW_CHECK(UintToArith256(bytes) == (arith_uint256{1} << 255) + arith_uint256{1});
    FLOW_CHECK_EQUAL(arith_uint256{0x1234}.ToHex(), std::string(60, '0') + "1234");
    FLOW_CHECK_EQUAL((arith_uint256{1} << 255).ToHex(), "8" + std::string(63, '0'));

    // The two types order values alike, down to the last byte, and the
    // conversions undo each other.
    FastRandomContext rng{std::array<uint8_t, 32>{5}};
    bool ok = true;
    for (int i = 0; i < 2000; ++i) {
        uint256 a, b;
        rng.FillRand(std::span<uint8_t>{a.begin(), a.end()});
        b = a;
        const size_t from = rng.RandRange(uint256::SIZE);
        rng.FillRand(std::span<uint8_t>{b.begin() + from, b.end()});
        ok = ok && (UintToArith256(a) < UintToArith256(b)) == (a < b) &&
             (UintToArith256(a) == UintToArith256(b)) == (a == b) && ArithToUint256(UintToArith256(a)) == a;
    }
    FLOW_CHECK(ok);
}

FLOW_TEST(arith_uint256, division)
{
    FLOW_CHECK_THROWS(arith_uint256{1} / arith_uint256{0}, uint_error);
    FLOW_CHECK_THROWS(arith_uint256{0} / arith_uint256{0}, uint_error);

    // For random values of every length, q = a / b leaves a remainder below b.
    FastRandomContext rng{std::array<uint8_t, 32>{6}};
    auto random_value = [&] {
        uint256 bytes;
        rng.FillRand(std::span<uint8_t>{bytes.begin(), bytes.end()});
        return UintToArith256(bytes) >> static_cast<unsigned int>(rng.RandRange(256));
    };
    bool ok = true;
    for (int i = 0; i < 2000; ++i) {
        const arith_uint256 a = random_value();
        arith_uint256 b = random_value();
        if (b == 0) b = 1;
        const arith_uint256 q = a / b;
        const arith_uint256 product = q * b;
        ok = ok && product <= a && a - product < b && (q == 0 || product / q == b);
    }
    FLOW_CHECK(ok);
}
