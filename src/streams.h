// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Streams for serialize.h, after Bitcoin Core's streams.h.

#ifndef FLOWCOIN_STREAMS_H
#define FLOWCOIN_STREAMS_H

#include <serialize.h>
#include <util/obfuscation.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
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

/**
 * An open file that serialized data is written to and read from, after
 * Bitcoin Core's AutoFile, closed when it goes. With a key that masks
 * anything, each byte is XORed with the key by its position in the file, as
 * Bitcoin Core masks its block files, so that a file is masked the same
 * whatever pieces it is written and read in. The position is the file's when
 * it is handed over, followed through reads, writes and seeks. A read that
 * falls short, and a write or seek that fails, throws std::ios_base::failure,
 * as does anything but fclose on a null file.
 */
class AutoFile
{
public:
    explicit AutoFile(std::FILE* file, const Obfuscation& obfuscation = {});
    /** Closes the file, ignoring a failure: a file that was written to should
     *  be closed with fclose, whose result tells whether the data reached
     *  the operating system. */
    ~AutoFile();
    AutoFile(const AutoFile&) = delete;
    AutoFile& operator=(const AutoFile&) = delete;

    bool IsNull() const noexcept { return m_file == nullptr; }
    /** Close the file: 0, or EOF when the close failed and buffered writes
     *  may be lost, as std::fclose. The file is null after; a null file
     *  closes as 0. */
    int fclose() noexcept;

    void read(std::span<uint8_t> out);
    /** Skip n bytes, reading them. */
    void ignore(size_t n);
    void write(std::span<const uint8_t> bytes);
    /** As fseek, from SEEK_SET, SEEK_CUR or SEEK_END. */
    void seek(int64_t offset, int origin);
    /** The position in the file. Throws if it is not known. */
    int64_t tell() const;
    /** Write the file through to stable storage (FileCommit). */
    bool Commit();
    /** Cut the file to size bytes (TruncateFile). */
    bool Truncate(uint64_t size);

    template <typename T>
    AutoFile& operator<<(const T& obj)
    {
        Serialize(*this, obj);
        return *this;
    }

    template <typename T>
    AutoFile& operator>>(T&& obj)
    {
        Unserialize(*this, obj);
        return *this;
    }

private:
    /** Throw unless the file is open and, with a key, its position known. */
    void CheckMasking(const char* what) const;

    std::FILE* m_file;
    Obfuscation m_obfuscation;
    // Unknown for a stream that cannot tell, such as a pipe: masking then
    // fails rather than guessing.
    std::optional<int64_t> m_position;
    // Masked writes go through it, the caller's bytes left as they are.
    std::vector<uint8_t> m_buffer;
};

} // namespace flow

#endif // FLOWCOIN_STREAMS_H
