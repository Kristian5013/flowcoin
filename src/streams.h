// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Streams for serialize.h, after Bitcoin Core's streams.h.

#ifndef FLOWCOIN_STREAMS_H
#define FLOWCOIN_STREAMS_H

#include <serialize.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace flow {

/** Reads serialized data from memory it does not own. */
class SpanReader
{
public:
    explicit SpanReader(std::span<const uint8_t> data) noexcept : m_data{data} {}

    void read(std::span<uint8_t> out)
    {
        if (out.size() > m_data.size()) throw DeserializeError{"read past the end of the data"};
        if (!out.empty()) std::memcpy(out.data(), m_data.data(), out.size());
        m_data = m_data.subspan(out.size());
    }

    /** Skip n bytes. */
    void ignore(size_t n)
    {
        if (n > m_data.size()) throw DeserializeError{"read past the end of the data"};
        m_data = m_data.subspan(n);
    }

    /** The number of bytes not read yet. */
    size_t size() const noexcept { return m_data.size(); }
    bool empty() const noexcept { return m_data.empty(); }
    std::span<const uint8_t> remaining() const noexcept { return m_data; }

    template <typename T>
    SpanReader& operator>>(T&& obj)
    {
        Unserialize(*this, obj);
        return *this;
    }

private:
    std::span<const uint8_t> m_data;
};

/** Appends serialized data to a vector it does not own. */
class VectorWriter
{
public:
    explicit VectorWriter(std::vector<uint8_t>& out) noexcept : m_out{out} {}

    void write(std::span<const uint8_t> bytes) { m_out.insert(m_out.end(), bytes.begin(), bytes.end()); }

    template <typename T>
    VectorWriter& operator<<(const T& obj)
    {
        Serialize(*this, obj);
        return *this;
    }

private:
    std::vector<uint8_t>& m_out;
};

/** A buffer that serialized data is written to and then read from, in order. */
class DataStream
{
public:
    DataStream() = default;
    explicit DataStream(std::span<const uint8_t> data) : m_data(data.begin(), data.end()) {}

    void write(std::span<const uint8_t> bytes) { m_data.insert(m_data.end(), bytes.begin(), bytes.end()); }

    void read(std::span<uint8_t> out)
    {
        if (out.size() > size()) throw DeserializeError{"read past the end of the data"};
        if (!out.empty()) std::memcpy(out.data(), m_data.data() + m_read_pos, out.size());
        Consume(out.size());
    }

    /** Skip n bytes. */
    void ignore(size_t n)
    {
        if (n > size()) throw DeserializeError{"read past the end of the data"};
        Consume(n);
    }

    /** The number of bytes not read yet. */
    size_t size() const noexcept { return m_data.size() - m_read_pos; }
    bool empty() const noexcept { return size() == 0; }
    std::span<const uint8_t> remaining() const noexcept { return std::span{m_data}.subspan(m_read_pos); }
    void clear() noexcept
    {
        m_data.clear();
        m_read_pos = 0;
    }

    template <typename T>
    DataStream& operator<<(const T& obj)
    {
        Serialize(*this, obj);
        return *this;
    }

    template <typename T>
    DataStream& operator>>(T&& obj)
    {
        Unserialize(*this, obj);
        return *this;
    }

private:
    void Consume(size_t n) noexcept
    {
        m_read_pos += n;
        // Once everything is read, start over, keeping the capacity.
        if (m_read_pos == m_data.size()) clear();
    }

    std::vector<uint8_t> m_data;
    size_t m_read_pos{0};
};

} // namespace flow

#endif // FLOWCOIN_STREAMS_H
