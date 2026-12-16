// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Serialization, after Bitcoin Core's serialize.h (doc/SPEC.md, section
// 3.4): integers little-endian, lengths and counts as CompactSize, and only
// the shortest encoding of each.
//
// Serializable are the fixed-width integers, bool, std::array, std::vector
// and std::string of serializable elements, std::shared_ptr<const T> as the
// object it points to, and classes with Serialize and Unserialize member
// templates, which SERIALIZE_METHODS writes from one list of fields. A
// stream is a class with write(std::span<const uint8_t>) or
// read(std::span<uint8_t>) (streams.h). Reading data that is malformed or
// ends too soon throws DeserializeError.

#ifndef FLOWCOIN_SERIALIZE_H
#define FLOWCOIN_SERIALIZE_H

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace flow {

/** Serialized data that is malformed or ends too soon. */
class DeserializeError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/** Passed to constructors that build an object by reading it from a stream. */
struct deserialize_type {
};
inline constexpr deserialize_type deserialize{};

/** The largest length or count a CompactSize may give, as in Bitcoin Core: 2^25. */
constexpr uint64_t MAX_SIZE{0x02000000};

/**
 * Unserializing a vector allocates at most this many bytes ahead of the
 * data that fills them, so a false length cannot make it allocate much.
 */
constexpr size_t MAX_VECTOR_ALLOCATE{5'000'000};

template <typename S>
concept WriteStream = requires(S& s, std::span<const uint8_t> bytes) { s.write(bytes); };

template <typename S>
concept ReadStream = requires(S& s, std::span<uint8_t> bytes) { s.read(bytes); };

/**
 * The integers with a fixed serialized width. Other integer types, such as
 * long long and char, do not match, so that no width depends on the
 * platform. size_t is uint64_t on 64-bit platforms but not on all others:
 * never serialize it.
 */
template <typename T>
concept FixedWidthInteger = std::same_as<T, int8_t> || std::same_as<T, uint8_t> || std::same_as<T, int16_t> ||
                            std::same_as<T, uint16_t> || std::same_as<T, int32_t> || std::same_as<T, uint32_t> ||
                            std::same_as<T, int64_t> || std::same_as<T, uint64_t>;

/** Classes that serialize themselves. */
template <typename T, typename S>
concept SerializeMember = requires(const T& obj, S& s) { obj.Serialize(s); };
template <typename T, typename S>
concept UnserializeMember = requires(T& obj, S& s) { obj.Unserialize(s); };

// Every overload is declared before any is defined, so that each can call
// the others for its elements whatever the order of the definitions.

template <WriteStream S, FixedWidthInteger T>
void Serialize(S& s, T value);
template <ReadStream S, FixedWidthInteger T>
void Unserialize(S& s, T& value);
template <WriteStream S, std::same_as<bool> B>
void Serialize(S& s, B value);
template <ReadStream S, std::same_as<bool> B>
void Unserialize(S& s, B& value);
template <WriteStream S, typename T, size_t N>
void Serialize(S& s, const std::array<T, N>& array);
template <ReadStream S, typename T, size_t N>
void Unserialize(S& s, std::array<T, N>& array);
template <WriteStream S, typename T, typename A>
void Serialize(S& s, const std::vector<T, A>& vector);
template <ReadStream S, typename T, typename A>
void Unserialize(S& s, std::vector<T, A>& vector);
template <WriteStream S>
void Serialize(S& s, const std::string& string);
template <ReadStream S>
void Unserialize(S& s, std::string& string);
template <WriteStream S, typename T>
void Serialize(S& s, const std::shared_ptr<const T>& pointer);
template <ReadStream S, typename T>
void Unserialize(S& s, std::shared_ptr<const T>& pointer);
template <WriteStream S, SerializeMember<S> T>
void Serialize(S& s, const T& obj);
template <ReadStream S, UnserializeMember<S> T>
void Unserialize(S& s, T& obj);

/** The size of the CompactSize encoding of n: 1, 3, 5 or 9 bytes. */
constexpr size_t GetSizeOfCompactSize(uint64_t n) noexcept
{
    if (n < 253) return 1;
    if (n <= 0xFFFF) return 3;
    if (n <= 0xFFFFFFFF) return 5;
    return 9;
}

/** n in one byte if below 253, else a marker byte (253, 254, 255) and n in 2, 4 or 8 bytes. */
template <WriteStream S>
void WriteCompactSize(S& s, uint64_t n)
{
    uint8_t buffer[9];
    const size_t size = GetSizeOfCompactSize(n);
    if (size == 1) {
        buffer[0] = static_cast<uint8_t>(n);
    } else {
        buffer[0] = size == 3 ? 253 : size == 5 ? 254 : 255;
        for (size_t i = 1; i < size; ++i) buffer[i] = static_cast<uint8_t>(n >> (8 * (i - 1)));
    }
    s.write(std::span<const uint8_t>{buffer, size});
}

/**
 * Read a CompactSize. Throws on an encoding longer than needed and, with
 * range_check, on a value above MAX_SIZE.
 */
template <ReadStream S>
uint64_t ReadCompactSize(S& s, bool range_check = true)
{
    uint8_t first;
    Unserialize(s, first);
    uint64_t n = first;
    if (first == 253) {
        uint16_t value;
        Unserialize(s, value);
        if (value < 253) throw DeserializeError{"non-canonical CompactSize"};
        n = value;
    } else if (first == 254) {
        uint32_t value;
        Unserialize(s, value);
        if (value <= 0xFFFF) throw DeserializeError{"non-canonical CompactSize"};
        n = value;
    } else if (first == 255) {
        Unserialize(s, n);
        if (n <= 0xFFFFFFFF) throw DeserializeError{"non-canonical CompactSize"};
    }
    if (range_check && n > MAX_SIZE) throw DeserializeError{"CompactSize above MAX_SIZE"};
    return n;
}

/** Write an integer as Bitcoin Core's varint: most significant byte first,
 *  seven bits to a byte, the high bit set on every byte but the last. The
 *  groups come off the bottom by the recurrence Core's varint uses, which is
 *  why a height like 100000 takes three bytes here and five as a CompactSize. */
template <WriteStream S>
void WriteVarInt(S& s, uint64_t n)
{
    uint64_t groups[10];
    size_t count = 0;
    while (n > 0x7F) {
        groups[count++] = n & 0x7F;
        n = (n >> 7) - 1;
    }
    groups[count++] = n;
    for (size_t i = count; i-- > 0;) {
        uint8_t byte = static_cast<uint8_t>(groups[i]);
        if (i != 0) byte |= 0x80;
        s.write(std::span<const uint8_t>{&byte, 1});
    }
}

/** Read Bitcoin Core's varint back, most significant first. The reconstruction
 *  inverts the encoding's recurrence; a value too wide for uint64_t is an
 *  error rather than a silent truncation. */
template <ReadStream S>
uint64_t ReadVarInt(S& s)
{
    uint64_t m = 0;
    uint8_t byte = 0;
    bool first = true;
    do {
        s.read(std::span<uint8_t>{&byte, 1});
        const uint64_t group = byte & 0x7F;
        if (first) {
            m = group;
            first = false;
        } else {
            if (m >= (UINT64_MAX >> 7)) throw DeserializeError{"varint overflow"};
            m = ((m + 1) << 7) | group;
        }
    } while (byte & 0x80);
    return m;
}

/** Bitcoin Core's compact amount: an amount's decimal zeros move into an
 *  exponent, so 50 FLC is a single byte and the round amounts a chain is full
 *  of stay short. The code is written as a varint. */
template <WriteStream S, FixedWidthInteger T>
void CompressAmount(S& s, T amount)
{
    if constexpr (std::is_signed_v<T>) assert(amount >= 0);
    uint64_t n = static_cast<uint64_t>(amount);
    uint64_t code = 0;
    if (n != 0) {
        int e = 0;
        while (n % 10 == 0 && e < 9) { n /= 10; ++e; }
        if (e < 9) {
            const uint64_t d = n % 10;
            n /= 10;
            code = 1 + (n * 9 + d - 1) * 10 + e;
        } else {
            code = 1 + (n - 1) * 10 + 9;
        }
    }
    WriteVarInt(s, code);
}

/** Read a compact amount back. A code whose amount does not fit in 64 bits
 *  is an error: Bitcoin Core lets the multiplication wrap, which would give
 *  that amount a second code. With the overflow refused, every code read is
 *  the one CompressAmount writes, as the last digit before the zeros is never
 *  0 and the exponent never passes 9. The caller judges the amount's range. */
template <FixedWidthInteger T, ReadStream S>
T DecompressAmount(S& s)
{
    constexpr uint64_t POWERS_OF_TEN[10] = {1, 10, 100, 1'000, 10'000, 100'000, 1'000'000, 10'000'000,
                                            100'000'000, 1'000'000'000};
    const uint64_t code = ReadVarInt(s);
    if (code == 0) return static_cast<T>(0);
    const uint64_t e = (code - 1) % 10;
    const uint64_t rest = (code - 1) / 10;
    const uint64_t mantissa = e < 9 ? (rest / 9) * 10 + (rest % 9) + 1 : rest + 1;
    if (mantissa > UINT64_MAX / POWERS_OF_TEN[e]) throw DeserializeError{"compact amount overflow"};
    return static_cast<T>(mantissa * POWERS_OF_TEN[e]);
}

/** An integer serialized as Bitcoin Core's VARINT, for a field inside
 *  READWRITE(VARINT(field)): the wrapper holds a reference, const when
 *  serializing a const object and not when unserializing, so one name serves
 *  both. Reading checks the value fits the field's type. */
template <typename T>
struct VarInt {
    T& value;
};
template <typename T>
VarInt(T&) -> VarInt<T>;

#define VARINT(value) ::flow::VarInt{value}

template <WriteStream S, typename T>
void Serialize(S& s, const VarInt<T>& varint)
{
    if constexpr (std::is_signed_v<T>) assert(varint.value >= 0);
    WriteVarInt(s, static_cast<uint64_t>(varint.value));
}

template <ReadStream S, typename T>
void Unserialize(S& s, VarInt<T>& varint)
{
    const uint64_t value = ReadVarInt(s);
    if (value > static_cast<uint64_t>(std::numeric_limits<T>::max())) throw DeserializeError{"VARINT overflow"};
    varint.value = static_cast<T>(value);
}

template <WriteStream S, FixedWidthInteger T>
void Serialize(S& s, T value)
{
    auto u = static_cast<std::make_unsigned_t<T>>(value);
    if constexpr (std::endian::native == std::endian::big) u = std::byteswap(u);
    uint8_t bytes[sizeof(u)];
    std::memcpy(bytes, &u, sizeof(u));
    s.write(bytes);
}

template <ReadStream S, FixedWidthInteger T>
void Unserialize(S& s, T& value)
{
    uint8_t bytes[sizeof(T)];
    s.read(bytes);
    std::make_unsigned_t<T> u;
    std::memcpy(&u, bytes, sizeof(u));
    if constexpr (std::endian::native == std::endian::big) u = std::byteswap(u);
    value = static_cast<T>(u);
}

/** One byte, 0 or 1; any other value is rejected. */
template <WriteStream S, std::same_as<bool> B>
void Serialize(S& s, B value)
{
    Serialize(s, static_cast<uint8_t>(value ? 1 : 0));
}

template <ReadStream S, std::same_as<bool> B>
void Unserialize(S& s, B& value)
{
    uint8_t byte;
    Unserialize(s, byte);
    if (byte > 1) throw DeserializeError{"non-canonical bool"};
    value = byte == 1;
}

/** The elements in order, with no length: the length is part of the type. */
template <WriteStream S, typename T, size_t N>
void Serialize(S& s, const std::array<T, N>& array)
{
    if constexpr (std::same_as<T, uint8_t>) {
        s.write(array);
    } else {
        for (const T& element : array) Serialize(s, element);
    }
}

template <ReadStream S, typename T, size_t N>
void Unserialize(S& s, std::array<T, N>& array)
{
    if constexpr (std::same_as<T, uint8_t>) {
        s.read(array);
    } else {
        for (T& element : array) Unserialize(s, element);
    }
}

/** A CompactSize count, then the elements. */
template <WriteStream S, typename T, typename A>
void Serialize(S& s, const std::vector<T, A>& vector)
{
    static_assert(!std::same_as<T, bool>, "std::vector<bool> is not serializable");
    WriteCompactSize(s, vector.size());
    if constexpr (std::same_as<T, uint8_t>) {
        s.write(std::span<const uint8_t>{vector});
    } else {
        for (const T& element : vector) Serialize(s, element);
    }
}

template <ReadStream S, typename T, typename A>
void Unserialize(S& s, std::vector<T, A>& vector)
{
    static_assert(!std::same_as<T, bool>, "std::vector<bool> is not serializable");
    static_assert(sizeof(T) <= MAX_VECTOR_ALLOCATE);
    const uint64_t size = ReadCompactSize(s);
    vector.clear();
    if constexpr (std::same_as<T, uint8_t>) {
        // Grow with the data, MAX_VECTOR_ALLOCATE bytes at a time.
        while (vector.size() < size) {
            const size_t done = vector.size();
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(size - done, MAX_VECTOR_ALLOCATE));
            vector.resize(done + chunk);
            s.read(std::span<uint8_t>{vector}.subspan(done, chunk));
        }
    } else {
        size_t allocated = 0;
        while (allocated < size) {
            allocated = static_cast<size_t>(std::min<uint64_t>(size, allocated + MAX_VECTOR_ALLOCATE / sizeof(T)));
            vector.reserve(allocated);
            while (vector.size() < allocated) {
                vector.emplace_back();
                Unserialize(s, vector.back());
            }
        }
    }
}

/** A CompactSize length, then the characters. */
template <WriteStream S>
void Serialize(S& s, const std::string& string)
{
    WriteCompactSize(s, string.size());
    s.write(std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(string.data()), string.size()});
}

template <ReadStream S>
void Unserialize(S& s, std::string& string)
{
    const uint64_t size = ReadCompactSize(s);
    string.clear();
    while (string.size() < size) {
        const size_t done = string.size();
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(size - done, MAX_VECTOR_ALLOCATE));
        string.resize(done + chunk);
        s.read(std::span<uint8_t>{reinterpret_cast<uint8_t*>(string.data()) + done, chunk});
    }
}

/** The object pointed to, which must exist; nothing marks the pointer. */
template <WriteStream S, typename T>
void Serialize(S& s, const std::shared_ptr<const T>& pointer)
{
    Serialize(s, *pointer);
}

/** A new object, made by its constructor T(deserialize_type, S&), so that T can be immutable. */
template <ReadStream S, typename T>
void Unserialize(S& s, std::shared_ptr<const T>& pointer)
{
    pointer = std::make_shared<const T>(deserialize, s);
}

template <WriteStream S, SerializeMember<S> T>
void Serialize(S& s, const T& obj)
{
    obj.Serialize(s);
}

template <ReadStream S, UnserializeMember<S> T>
void Unserialize(S& s, T& obj)
{
    obj.Unserialize(s);
}

namespace ser {
struct WriteAction {
    template <typename S, typename... T>
    static void Apply(S& s, const T&... fields)
    {
        (::flow::Serialize(s, fields), ...);
    }
};
struct ReadAction {
    // Forwarding references, so that a field may be a wrapper object.
    template <typename S, typename... T>
    static void Apply(S& s, T&&... fields)
    {
        (::flow::Unserialize(s, fields), ...);
    }
};
} // namespace ser

/**
 * Serialize and Unserialize for a class from one list of fields:
 *
 *     SERIALIZE_METHODS(OutPoint, obj) { READWRITE(obj.txid, obj.index); }
 *
 * obj is the object, const when serializing.
 */
#define SERIALIZE_METHODS(cls, obj)                                                         \
    template <::flow::WriteStream Stream>                                                   \
    void Serialize(Stream& s) const                                                         \
    {                                                                                       \
        SerializationOps(*this, s, ::flow::ser::WriteAction{});                             \
    }                                                                                       \
    template <::flow::ReadStream Stream>                                                    \
    void Unserialize(Stream& s)                                                             \
    {                                                                                       \
        SerializationOps(*this, s, ::flow::ser::ReadAction{});                              \
    }                                                                                       \
    template <typename Stream, typename Type, typename Action>                              \
        requires std::same_as<std::remove_const_t<Type>, cls>                              \
    static void SerializationOps(Type& obj, Stream& s, Action action)

/** The fields to read or write, in order, inside SERIALIZE_METHODS. */
#define READWRITE(...) action.Apply(s, __VA_ARGS__)

/** Counts the bytes written to it, for GetSerializeSize. */
class SizeComputer
{
public:
    void write(std::span<const uint8_t> bytes) noexcept { m_size += bytes.size(); }
    size_t size() const noexcept { return m_size; }

private:
    size_t m_size{0};
};

/** The number of bytes obj serializes to. */
template <typename T>
size_t GetSerializeSize(const T& obj)
{
    SizeComputer s;
    Serialize(s, obj);
    return s.size();
}

} // namespace flow

#endif // FLOWCOIN_SERIALIZE_H
