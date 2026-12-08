// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// serialize.h — serialization primitives. Role in Bitcoin 0.1.0:
// serialize.h. C++23 flavor: a byte Writer (accumulates into a std::vector)
// and a cursor Reader over std::span, plus the CompactSize varint. No
// macros, no streams, no iostreams.

#ifndef FLOWCOIN_SERIALIZE_H
#define FLOWCOIN_SERIALIZE_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

// ---- varint (Bitcoin CompactSize) ----
// <0xFD      = 1 byte  (the value)
// <=0xFFFF   = 0xFD + u16le
// <=0xFFFFFFFF = 0xFE + u32le
// else       = 0xFF + u64le

inline size_t varint_len(uint64_t v)
{
    if (v < 0xFD) return 1;
    if (v <= 0xFFFF) return 3;
    if (v <= 0xFFFFFFFF) return 5;
    return 9;
}

inline void varint_write(std::vector<uint8_t>& out, uint64_t v)
{
    if (v < 0xFD) {
        out.push_back(uint8_t(v));
    } else if (v <= 0xFFFF) {
        out.push_back(0xFD);
        out.push_back(uint8_t(v & 0xFF));
        out.push_back(uint8_t(v >> 8));
    } else if (v <= 0xFFFFFFFF) {
        out.push_back(0xFE);
        for (int i = 0; i < 4; i++) out.push_back(uint8_t(v >> (8 * i)));
    } else {
        out.push_back(0xFF);
        for (int i = 0; i < 8; i++) out.push_back(uint8_t(v >> (8 * i)));
    }
}

// Reads a varint, advancing the cursor. (No bounds checks — Satoshi-style
// trust in the serialized buffer; the reader is fed well-formed data.)
inline uint64_t varint_read(const uint8_t*& p, const uint8_t* /*end*/)
{
    const uint8_t tag = uint8_t(*p++);
    if (tag < 0xFD) return tag;
    if (tag == 0xFD) {
        const uint64_t v = uint64_t(p[0]) | (uint64_t(p[1]) << 8);
        p += 2;
        return v;
    }
    if (tag == 0xFE) {
        uint64_t v = 0;
        for (int i = 0; i < 4; i++) v |= uint64_t(p[i]) << (8 * i);
        p += 4;
        return v;
    }
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= uint64_t(p[i]) << (8 * i);
    p += 8;
    return v;
}

// ---- Writer: accumulates little-endian bytes ----

struct Writer {
    std::vector<uint8_t> buf;

    void u8(uint8_t v) { buf.push_back(v); }

    void u16le(uint16_t v)
    {
        buf.push_back(uint8_t(v & 0xFF));
        buf.push_back(uint8_t(v >> 8));
    }

    void u32le(uint32_t v)
    {
        for (int i = 0; i < 4; i++) buf.push_back(uint8_t(v >> (8 * i)));
    }

    void u64le(uint64_t v)
    {
        for (int i = 0; i < 8; i++) buf.push_back(uint8_t(v >> (8 * i)));
    }

    void varuint(uint64_t v) { varint_write(buf, v); }

    void bytes(const uint8_t* p, size_t n) { buf.insert(buf.end(), p, p + n); }
    void bytes(std::span<const uint8_t> s) { buf.insert(buf.end(), s.begin(), s.end()); }

    const std::vector<uint8_t>& data() const { return buf; }
    size_t size() const { return buf.size(); }
};

// ---- Reader: cursor over a byte span ----

struct Reader {
    const uint8_t* p;
    const uint8_t* end;

    Reader(const uint8_t* p_, const uint8_t* end_) : p(p_), end(end_) {}
    Reader(std::span<const uint8_t> s) : p(s.data()), end(s.data() + s.size()) {}

    uint8_t u8() { return uint8_t(*p++); }

    uint16_t u16le()
    {
        const uint16_t v = uint16_t(p[0]) | (uint16_t(p[1]) << 8);
        p += 2;
        return v;
    }

    uint32_t u32le()
    {
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) v |= uint32_t(p[i]) << (8 * i);
        p += 4;
        return v;
    }

    uint64_t u64le()
    {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= uint64_t(p[i]) << (8 * i);
        p += 8;
        return v;
    }

    uint64_t varuint() { return varint_read(p, end); }

    std::span<const uint8_t> bytes(size_t n)
    {
        const std::span<const uint8_t> s(p, n);
        p += n;
        return s;
    }

    bool empty() const { return p >= end; }
    size_t remaining() const { return size_t(end - p); }
};

#endif // FLOWCOIN_SERIALIZE_H