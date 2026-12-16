// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Coin tests (primitives/coin.h, serialize.h): Bitcoin Core's varint and
// compact amount encode to Core's exact bytes and read back, a compact amount
// has one code and an overflowing code is refused, a coin round-trips at the
// edges of its ranges, a v0 coinbase is 38 bytes, and a record out of range is
// refused rather than read as a different coin.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>

#include <consensus/amount.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>

#include <cstdint>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

Bytes VarIntBytes(uint64_t value)
{
    Bytes bytes;
    VectorWriter writer{bytes};
    WriteVarInt(writer, value);
    return bytes;
}

/** A coin record by hand: an amount code, a program and a height code, any of
 *  them out of range, which Coin::Serialize would not write. */
Bytes CoinRecord(uint64_t amount_code, const Program& program, uint64_t height_code)
{
    Bytes bytes = VarIntBytes(amount_code);
    VectorWriter writer{bytes};
    program.Serialize(writer);
    WriteVarInt(writer, height_code);
    return bytes;
}

} // namespace

FLOW_TEST(coin, varint)
{
    // Bitcoin Core's varint: most significant byte first, seven bits to a
    // byte, the high bit set on every byte but the last. These are the bytes of
    // Core's serialize_tests, and each value reads back with the stream drained.
    struct Vector { uint64_t value; Bytes encoding; };
    const std::vector<Vector> vectors = {
        {0, {0x00}},
        {0x7f, {0x7f}},
        {0x80, {0x80, 0x00}},
        {0x1234, {0xa3, 0x34}},
        {0xffff, {0x82, 0xfe, 0x7f}},
        {0x123456, {0xc7, 0xe7, 0x56}},
        {0x80123456, {0x86, 0xff, 0xc7, 0xe7, 0x56}},
        {0xffffffff, {0x8e, 0xfe, 0xfe, 0xfe, 0x7f}},
        {0x7fffffffffffffff, {0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x7f}},
        {UINT64_MAX, {0x80, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x7f}},
    };
    for (const Vector& v : vectors) {
        const Bytes bytes = VarIntBytes(v.value);
        FLOW_CHECK(bytes == v.encoding);
        SpanReader reader{bytes};
        FLOW_CHECK(ReadVarInt(reader) == v.value && reader.empty());
    }
    // A value past UINT64_MAX is refused, not wrapped: 2^64 as the encoder
    // would write it, and a longer run of continuation bytes.
    for (const Bytes& wide : {Hex("80fefefefefefefeff00"), Hex("ffffffffffffffffffffff7f")}) {
        SpanReader reader{wide};
        FLOW_CHECK_THROWS(ReadVarInt(reader), DeserializeError);
    }
}

namespace {

/** A struct whose only field is a VARINT, to test the wrapper itself. */
struct PackedHeight {
    uint32_t packed{0};
    SERIALIZE_METHODS(PackedHeight, obj) { READWRITE(VARINT(obj.packed)); }
    friend bool operator==(const PackedHeight&, const PackedHeight&) = default;
};

} // namespace

FLOW_TEST(coin, varint_field)
{
    // The VARINT wrapper inside a struct round-trips a field at any width a
    // uint32_t holds, and refuses a value too wide for it.
    for (const uint32_t packed : {0u, 1u, 0x7Fu, 0xFFFEu, 0xFFFFu, 0x10000u, 0x7FFFFFFFu, 0xFFFFFFFFu}) {
        const PackedHeight p{packed};
        FLOW_CHECK(Unser<PackedHeight>(Ser(p)) == p);
    }
    FLOW_CHECK_THROWS(Unser<PackedHeight>(VarIntBytes(0x1'0000'0000)), DeserializeError);
}

FLOW_TEST(coin, compress_amount)
{
    // Core's compact amount moves an amount's decimal zeros into an exponent,
    // so 50 FLC is a single byte. The codes are those of Core's compress_tests,
    // MAX_MONEY's 0x1406f40 a four-byte varint.
    struct Case { Amount amount; uint64_t code; };
    const std::vector<Case> cases = {
        {0, 0x0},
        {1, 0x1},
        {COIN / 100, 0x7},
        {COIN, 0x9},
        {50 * COIN, 0x32},
        {MAX_MONEY, 0x1406f40},
    };
    for (const Case& c : cases) {
        Bytes bytes;
        VectorWriter writer{bytes};
        CompressAmount(writer, c.amount);
        FLOW_CHECK(bytes == VarIntBytes(c.code));
        SpanReader reader{bytes};
        FLOW_CHECK(DecompressAmount<Amount>(reader) == c.amount && reader.empty());
    }
    FLOW_CHECK(VarIntBytes(0x1406f40) == Hex("8980dd40"));
}

FLOW_TEST(coin, compress_amount_is_canonical)
{
    // A code whose amount needs more than 64 bits is refused. Bitcoin Core's
    // decoder lets it wrap: this code, ten times the inverse of 5^9 modulo
    // 2^55, would come out as 512 units, a second code for an amount whose own
    // code is 0x11f9.
    {
        const Bytes bytes = VarIntBytes(202'115'071'857'531'970);
        SpanReader reader{bytes};
        FLOW_CHECK_THROWS(DecompressAmount<uint64_t>(reader), DeserializeError);
    }
    // The boundary in the exponent-9 codes, 10 * mantissa: the largest
    // mantissa whose amount fits reads back, the next one is refused.
    const uint64_t largest = UINT64_MAX / 1'000'000'000;
    {
        const Bytes bytes = VarIntBytes(10 * largest);
        SpanReader reader{bytes};
        FLOW_CHECK(DecompressAmount<uint64_t>(reader) == largest * 1'000'000'000);
    }
    {
        const Bytes bytes = VarIntBytes(10 * (largest + 1));
        SpanReader reader{bytes};
        FLOW_CHECK_THROWS(DecompressAmount<uint64_t>(reader), DeserializeError);
    }
    // Every code the decoder accepts is the one the encoder writes for its
    // amount: codes of every width, and the small ones exhaustively.
    TestRng rng{"compact amount codes"};
    size_t accepted = 0;
    bool canonical = true;
    for (uint64_t i = 0; i < 200'000; ++i) {
        const uint64_t code = i < 100'000 ? i : rng.Word64() >> rng.Below(64);
        const Bytes bytes = VarIntBytes(code);
        SpanReader reader{bytes};
        uint64_t amount = 0;
        try {
            amount = DecompressAmount<uint64_t>(reader);
        } catch (const DeserializeError&) {
            continue;
        }
        ++accepted;
        Bytes again;
        VectorWriter writer{again};
        CompressAmount(writer, amount);
        canonical = canonical && again == bytes;
    }
    FLOW_CHECK(canonical);
    FLOW_CHECK(accepted > 100'000);
}

FLOW_TEST(coin, round_trip)
{
    // Coins by hand at the edges: no money and all of it, coinbase and not,
    // heights from nothing to MAX_HEIGHT, v0 programs of 32 bytes and short v5
    // ones. Each reads back equal and re-serializes identically.
    const std::vector<Coin> coins = {
        Coin{TxOut{0, Program{0, Run(0x40, 32)}}, 0, true},
        Coin{TxOut{1, Program{5, Hex("abcd")}}, 1, false},
        Coin{TxOut{50 * COIN, Program{0, Run(0xa0, 32)}}, 800'000, true},
        Coin{TxOut{MAX_MONEY, Program{0, Run(0x10, 2)}}, Coin::MAX_HEIGHT, false},
        Coin{TxOut{MAX_MONEY, Program{0, Run(0x10, 2)}}, Coin::MAX_HEIGHT, true},
    };
    bool ok = true;
    for (const Coin& coin : coins) {
        const Bytes bytes = Ser(coin);
        const Coin back = Unser<Coin>(bytes);
        ok = ok && back == coin && Ser(back) == bytes;
    }
    FLOW_CHECK(ok);
}

FLOW_TEST(coin, size)
{
    // A coinbase of 50 FLC at height 100000 is 38 bytes: one for the
    // compressed amount, 34 for a v0 program (version, length, 32 bytes) and
    // three for the height and flag. An int64 amount and a uint32_t height
    // would take 46.
    const Coin coin{TxOut{50 * COIN, Program{0, Run(0x40, 32)}}, 100'000, true};
    FLOW_CHECK_EQUAL(GetSerializeSize(coin), 38u);
    FLOW_CHECK(Ser(coin) == CoinRecord(0x32, coin.out.program, 200'001));
}

FLOW_TEST(coin, refuses_out_of_range)
{
    // A record that is not a coin is refused on read rather than carried as
    // one: an amount one past MAX_MONEY, a code wider than a uint32_t, and an
    // amount code whose decoding overflows.
    const Program program{0, Run(0x40, 32)};
    Bytes past_max;
    {
        VectorWriter writer{past_max};
        CompressAmount(writer, MAX_MONEY + 1);
    }
    SpanReader past_max_reader{past_max};
    const uint64_t past_max_code = ReadVarInt(past_max_reader);
    FLOW_CHECK(Unser<Coin>(CoinRecord(0x32, program, 0xFFFF'FFFF)).height == Coin::MAX_HEIGHT);
    FLOW_CHECK_THROWS(Unser<Coin>(CoinRecord(past_max_code, program, 2)), DeserializeError);
    FLOW_CHECK_THROWS(Unser<Coin>(CoinRecord(0x32, program, 0x1'0000'0000)), DeserializeError);
    FLOW_CHECK_THROWS(Unser<Coin>(CoinRecord(202'115'071'857'531'970, program, 2)), DeserializeError);
}
