// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Serialization tests (serialize.h, streams.h, hash.h): exact encodings,
// canonical CompactSize and bool, bounded allocation for false lengths, and
// a property every accepted encoding must have: writing what was read gives
// back the bytes it was read from, so no value has two encodings.

#include <test/util/framework.h>

#include <crypto/sha3.h>
#include <hash.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;

namespace {

using Bytes = std::vector<uint8_t>;

template <typename T>
Bytes Ser(const T& obj)
{
    Bytes out;
    VectorWriter{out} << obj;
    return out;
}

/** Read a T that takes up all of bytes. */
template <typename T>
T Unser(const Bytes& bytes)
{
    SpanReader reader{bytes};
    T obj{};
    reader >> obj;
    if (!reader.empty()) throw DeserializeError{"bytes left over"};
    return obj;
}

template <typename T>
bool RoundTrips(const T& value)
{
    return Unser<T>(Ser(value)) == value;
}

Bytes Hex(std::string_view hex) { return TryParseHex(hex).value(); }

Bytes WriteCS(uint64_t n)
{
    Bytes out;
    VectorWriter writer{out};
    WriteCompactSize(writer, n);
    return out;
}

uint64_t ReadCS(const Bytes& bytes, bool range_check)
{
    SpanReader reader{bytes};
    const uint64_t n = ReadCompactSize(reader, range_check);
    if (!reader.empty()) throw DeserializeError{"bytes left over"};
    return n;
}

/** A structure with every kind of field. */
struct Sample {
    uint32_t version{0};
    int64_t amount{0};
    bool flag{false};
    uint256 hash;
    std::vector<uint8_t> blob;
    std::vector<std::vector<uint8_t>> stack;
    std::vector<uint16_t> numbers;
    std::array<uint8_t, 3> tag{};
    std::string text;

    SERIALIZE_METHODS(Sample, obj)
    {
        READWRITE(obj.version, obj.amount, obj.flag, obj.hash, obj.blob, obj.stack, obj.numbers, obj.tag, obj.text);
    }

    friend bool operator==(const Sample&, const Sample&) = default;
};

Sample RandomSample(FastRandomContext& rng)
{
    Sample s;
    s.version = rng.Rand32();
    s.amount = static_cast<int64_t>(rng.Rand64());
    s.flag = rng.RandBool();
    rng.FillRand(s.hash);
    s.blob = rng.RandBytes(rng.RandRange(size_t{300})); // lengths on both sides of 253
    s.stack.resize(rng.RandRange(size_t{4}));
    for (auto& item : s.stack) item = rng.RandBytes(rng.RandRange(size_t{40}));
    s.numbers.resize(rng.RandRange(size_t{5}));
    for (auto& n : s.numbers) n = static_cast<uint16_t>(rng.Rand32());
    rng.FillRand(s.tag);
    s.text.resize(rng.RandRange(size_t{20}));
    for (char& c : s.text) c = static_cast<char>('a' + rng.RandRange(26));
    return s;
}

/** Flip a byte, cut the end off, append bytes, or turn a byte into a CompactSize marker. */
void Damage(Bytes& bytes, FastRandomContext& rng)
{
    switch (rng.RandRange(4)) {
    case 0:
        if (!bytes.empty()) bytes[rng.RandRange(bytes.size())] ^= static_cast<uint8_t>(1 + rng.RandRange(255));
        break;
    case 1:
        bytes.resize(rng.RandRange(bytes.size() + 1));
        break;
    case 2: {
        const Bytes extra = rng.RandBytes(1 + rng.RandRange(size_t{8}));
        bytes.insert(bytes.end(), extra.begin(), extra.end());
        break;
    }
    default:
        if (!bytes.empty()) bytes[rng.RandRange(bytes.size())] = static_cast<uint8_t>(253 + rng.RandRange(3));
    }
}

} // namespace

FLOW_TEST(serialize, integers)
{
    // Little-endian, two's complement, the width of the type.
    FLOW_CHECK(Ser(uint8_t{0xab}) == Hex("ab"));
    FLOW_CHECK(Ser(int8_t{-1}) == Hex("ff"));
    FLOW_CHECK(Ser(uint16_t{0x1234}) == Hex("3412"));
    FLOW_CHECK(Ser(int16_t{-2}) == Hex("feff"));
    FLOW_CHECK(Ser(uint32_t{0x12345678}) == Hex("78563412"));
    FLOW_CHECK(Ser(int32_t{-2}) == Hex("feffffff"));
    FLOW_CHECK(Ser(uint64_t{0x0123456789abcdef}) == Hex("efcdab8967452301"));
    FLOW_CHECK(Ser(std::numeric_limits<int64_t>::min()) == Hex("0000000000000080"));

    const auto edges = []<typename T>(T) {
        return RoundTrips(std::numeric_limits<T>::min()) && RoundTrips(std::numeric_limits<T>::max()) &&
               RoundTrips(T{0}) && RoundTrips(T{1}) && RoundTrips(static_cast<T>(~T{0}));
    };
    FLOW_CHECK(edges(int8_t{}) && edges(uint8_t{}) && edges(int16_t{}) && edges(uint16_t{}));
    FLOW_CHECK(edges(int32_t{}) && edges(uint32_t{}) && edges(int64_t{}) && edges(uint64_t{}));

    FLOW_CHECK_THROWS(Unser<uint32_t>(Hex("010203")), DeserializeError);
    FLOW_CHECK_THROWS(Unser<uint64_t>(Bytes{}), DeserializeError);
}

FLOW_TEST(serialize, bool_is_strict)
{
    FLOW_CHECK(Ser(true) == Hex("01"));
    FLOW_CHECK(Ser(false) == Hex("00"));
    FLOW_CHECK(Unser<bool>(Hex("01")));
    FLOW_CHECK(!Unser<bool>(Hex("00")));
    int rejected = 0;
    for (int byte = 2; byte < 256; ++byte) {
        try {
            (void)Unser<bool>(Bytes{static_cast<uint8_t>(byte)});
        } catch (const DeserializeError&) {
            ++rejected;
        }
    }
    FLOW_CHECK_EQUAL(rejected, 254);
}

FLOW_TEST(serialize, compact_size)
{
    const std::pair<uint64_t, std::string_view> cases[] = {
        {0, "00"},
        {1, "01"},
        {252, "fc"},
        {253, "fdfd00"},
        {254, "fdfe00"},
        {0xffff, "fdffff"},
        {0x10000, "fe00000100"},
        {0xffffffff, "feffffffff"},
        {0x100000000, "ff0000000001000000"},
        {std::numeric_limits<uint64_t>::max(), "ffffffffffffffffff"},
    };
    for (const auto& [n, hex] : cases) {
        const Bytes encoded = WriteCS(n);
        FLOW_CHECK(encoded == Hex(hex));
        FLOW_CHECK_EQUAL(GetSizeOfCompactSize(n), encoded.size());
        FLOW_CHECK_EQUAL(ReadCS(encoded, false), n);
    }

    // Every value up to 2^17, and the values around each power of two.
    bool ok = true;
    for (uint64_t n = 0; n <= (1 << 17); ++n) ok = ok && ReadCS(WriteCS(n), false) == n;
    for (int bit = 1; bit < 64; ++bit) {
        for (const uint64_t n : {(uint64_t{1} << bit) - 1, uint64_t{1} << bit, (uint64_t{1} << bit) + 1}) {
            ok = ok && ReadCS(WriteCS(n), false) == n && WriteCS(n).size() == GetSizeOfCompactSize(n);
        }
    }
    FLOW_CHECK(ok);

    // Encodings longer than needed are refused, at every width.
    for (const std::string_view hex : {"fd0000", "fdfc00", "fe00000000", "feffff0000", "ff0000000000000000",
                                       "ffffffffff00000000"}) {
        FLOW_CHECK_THROWS(ReadCS(Hex(hex), false), DeserializeError);
    }

    // MAX_SIZE, 2^25, is the largest value a range-checked read gives.
    FLOW_CHECK_EQUAL(ReadCS(WriteCS(MAX_SIZE), true), MAX_SIZE);
    FLOW_CHECK_THROWS(ReadCS(WriteCS(MAX_SIZE + 1), true), DeserializeError);
    FLOW_CHECK_EQUAL(ReadCS(WriteCS(MAX_SIZE + 1), false), MAX_SIZE + 1);

    // Too few bytes.
    for (const std::string_view hex : {"", "fd", "fd01", "fe010203", "ff01020304050607"}) {
        FLOW_CHECK_THROWS(ReadCS(Hex(hex), false), DeserializeError);
    }
}

FLOW_TEST(serialize, containers)
{
    FLOW_CHECK(Ser(Bytes{}) == Hex("00"));
    FLOW_CHECK(Ser(Bytes{1, 2, 3}) == Hex("03010203"));
    FLOW_CHECK(Ser(std::vector<uint32_t>{1, 0x01020304}) == Hex("02"
                                                               "01000000"
                                                               "04030201"));
    FLOW_CHECK(Ser(std::vector<Bytes>{{}, {0xaa}}) == Hex("02"
                                                          "00"
                                                          "01aa"));
    FLOW_CHECK(Ser(std::string{"abc"}) == Hex("03616263"));
    FLOW_CHECK(Ser(std::array<uint8_t, 3>{1, 2, 3}) == Hex("010203")); // no length
    FLOW_CHECK(Ser(std::array<uint16_t, 2>{1, 2}) == Hex("01000200"));
    const Bytes long_vector = Ser(Bytes(253, 7));
    FLOW_CHECK(long_vector.size() == 3 + 253 && Bytes(long_vector.begin(), long_vector.begin() + 3) == Hex("fdfd00"));

    FLOW_CHECK(RoundTrips(Bytes{}) && RoundTrips(Bytes{0, 255}) && RoundTrips(std::string{}));
    FLOW_CHECK(RoundTrips(std::vector<Bytes>{{1}, {}, {2, 3}}) && RoundTrips(std::array<int32_t, 2>{-1, 7}));

    // Longer than MAX_VECTOR_ALLOCATE, so read in pieces.
    FastRandomContext rng{std::array<uint8_t, 32>{1}};
    const Bytes big = rng.RandBytes(MAX_VECTOR_ALLOCATE + 12345);
    FLOW_CHECK(RoundTrips(big));
    std::vector<uint64_t> big_numbers(MAX_VECTOR_ALLOCATE / 8 + 1000);
    for (uint64_t& n : big_numbers) n = rng.Rand64();
    FLOW_CHECK(RoundTrips(big_numbers));
    FLOW_CHECK(RoundTrips(std::string(MAX_VECTOR_ALLOCATE + 7, 'x')));

    // Elements that end too soon.
    FLOW_CHECK_THROWS(Unser<Bytes>(Hex("03aabb")), DeserializeError);
    FLOW_CHECK_THROWS(Unser<std::vector<uint32_t>>(Hex("0201000000")), DeserializeError);

    // Reading into a container replaces what it held.
    Bytes bytes{1, 2, 3, 4};
    std::vector<uint32_t> numbers{5, 6};
    std::string text{"old text"};
    DataStream stream;
    stream << Bytes{9} << std::vector<uint32_t>{7} << std::string{"new"};
    stream >> bytes >> numbers >> text;
    FLOW_CHECK(bytes == Bytes{9});
    FLOW_CHECK(numbers == std::vector<uint32_t>{7});
    FLOW_CHECK_EQUAL(text, std::string{"new"});
}

FLOW_TEST(serialize, false_lengths_allocate_little)
{
    // A length of MAX_SIZE and then ten bytes: the read fails at the end of
    // the data, having allocated at most MAX_VECTOR_ALLOCATE bytes.
    Bytes data = WriteCS(MAX_SIZE);
    data.resize(data.size() + 10, 0x01);
    {
        SpanReader reader{data};
        Bytes bytes;
        FLOW_CHECK_THROWS(reader >> bytes, DeserializeError);
        FLOW_CHECK(bytes.capacity() <= MAX_VECTOR_ALLOCATE);
    }
    {
        SpanReader reader{data};
        std::string string;
        FLOW_CHECK_THROWS(reader >> string, DeserializeError);
        FLOW_CHECK(string.capacity() <= MAX_VECTOR_ALLOCATE);
    }
    {
        SpanReader reader{data};
        std::vector<uint64_t> numbers;
        FLOW_CHECK_THROWS(reader >> numbers, DeserializeError);
        FLOW_CHECK(numbers.capacity() * sizeof(uint64_t) <= MAX_VECTOR_ALLOCATE);
    }
    {
        SpanReader reader{data}; // the elements are five vectors of one byte, 01 01
        std::vector<Bytes> stack;
        FLOW_CHECK_THROWS(reader >> stack, DeserializeError);
        FLOW_CHECK_EQUAL(stack.size(), size_t{6}); // five whole elements and the one that failed
        FLOW_CHECK(stack.capacity() * sizeof(Bytes) <= MAX_VECTOR_ALLOCATE);
    }
}

FLOW_TEST(serialize, class_methods)
{
    Sample s;
    s.version = 2;
    s.amount = -5;
    s.flag = true;
    s.hash = uint256::FromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").value();
    s.blob = {0xde, 0xad};
    s.stack = {{}, {0x01}};
    s.numbers = {0x0102};
    s.tag = {7, 8, 9};
    s.text = "fl";
    const Bytes bytes = Ser(s);
    FLOW_CHECK(bytes == Hex("02000000"                                                         // version
                            "fbffffffffffffff"                                                 // amount
                            "01"                                                               // flag
                            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" // hash
                            "02dead"                                                           // blob
                            "02"
                            "00"
                            "0101" // stack
                            "010201"
                            "070809"
                            "02666c")); // numbers, tag, text
    FLOW_CHECK(Unser<Sample>(bytes) == s);
    FLOW_CHECK_EQUAL(GetSerializeSize(s), bytes.size());
}

FLOW_TEST(serialize, accepted_encodings_are_canonical)
{
    // Damaged encodings of random samples: whatever the reader accepts,
    // writing it again gives back exactly the bytes it read.
    FastRandomContext rng{std::array<uint8_t, 32>{2}};
    int accepted = 0, rejected = 0;
    bool canonical = true;
    for (int i = 0; i < 20000; ++i) {
        Bytes bytes = Ser(RandomSample(rng));
        Damage(bytes, rng);
        SpanReader reader{bytes};
        Sample s;
        try {
            reader >> s;
        } catch (const DeserializeError&) {
            ++rejected;
            continue;
        }
        ++accepted;
        const size_t used = bytes.size() - reader.size();
        canonical = canonical && Ser(s) == Bytes(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(used));
    }
    FLOW_CHECK(canonical);
    FLOW_CHECK(accepted > 2000 && rejected > 2000); // both paths ran often
}

FLOW_TEST(streams, readers_and_writers)
{
    // SpanReader reads in order, skips, and refuses to read past the end,
    // which leaves it where it was.
    const Bytes data = Hex("0102030405");
    SpanReader reader{data};
    uint16_t a = 0, b = 0;
    uint32_t too_long = 0;
    reader >> a;
    FLOW_CHECK_EQUAL(a, uint16_t{0x0201});
    reader.ignore(1);
    FLOW_CHECK_THROWS(reader >> too_long, DeserializeError);
    FLOW_CHECK_THROWS(reader.ignore(3), DeserializeError);
    FLOW_CHECK_EQUAL(reader.size(), size_t{2});
    reader >> b;
    FLOW_CHECK_EQUAL(b, uint16_t{0x0504});
    FLOW_CHECK(reader.empty());
    SpanReader whole{data};
    whole.ignore(data.size());
    FLOW_CHECK(whole.empty());

    // DataStream gives back what was written, in order, also when writes
    // and reads alternate; once all is read it is empty.
    DataStream stream;
    stream << uint32_t{7} << std::string{"flow"} << Bytes{9, 9};
    uint32_t x = 0;
    std::string text;
    Bytes v;
    uint8_t y = 0;
    stream >> x >> text;
    FLOW_CHECK(x == 7 && text == "flow" && stream.size() == 3);
    stream << uint8_t{5};
    stream >> v >> y;
    FLOW_CHECK(v == (Bytes{9, 9}) && y == 5 && stream.empty());
    FLOW_CHECK_THROWS(stream >> y, DeserializeError);
    stream << uint16_t{0x0a0b};
    stream.ignore(1);
    FLOW_CHECK(stream.remaining().size() == 1 && stream.remaining()[0] == 0x0a);
    stream.ignore(1);
    FLOW_CHECK(stream.empty());

    // VectorWriter appends; SizeComputer counts what would be written.
    Bytes out{0xee};
    VectorWriter{out} << uint16_t{0x0102} << Bytes{3};
    FLOW_CHECK(out == Hex("ee020101"
                          "03"));
    FLOW_CHECK_EQUAL(GetSerializeSize(Bytes(300)), size_t{303});
}

FLOW_TEST(hash, hash_writer)
{
    // HashWriter is cSHAKE256 over the serialized bytes, with the
    // prototype's customization string.
    FastRandomContext rng{std::array<uint8_t, 32>{3}};
    const Sample s = RandomSample(rng);
    const crypto::CSHAKE256 prototype{"FLC/test"};
    crypto::CSHAKE256 direct{"FLC/test"};
    direct.Write(Ser(s));
    uint256 expected;
    direct.Squeeze(expected);
    FLOW_CHECK((HashWriter{prototype} << s).GetHash() == expected);
    // The prototype is left as it was; another customization gives another hash.
    FLOW_CHECK((HashWriter{prototype} << s).GetHash() == expected);
    const crypto::CSHAKE256 other{"FLC/other"};
    FLOW_CHECK((HashWriter{other} << s).GetHash() != expected);
}
