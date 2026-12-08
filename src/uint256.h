// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// uint256.h — Uint256: the 32-byte little-endian integer behind txid /
// merkle / block hash / target / PoW. Role in Bitcoin 0.1.0: uint256.h
// (Satoshi's base_uint<BITS> template; ours is a byte-representation
// Uint256 — same role, simpler representation).

#ifndef FLOWCOIN_UINT256_H
#define FLOWCOIN_UINT256_H

#include <cstdint>
#include <cstring>

// 32-byte little-endian integer (Bitcoin uint256 semantics): b[0] is the
// least significant byte, b[31] the most significant. Comparison is an
// unsigned LE integer compare (walk from the most significant byte down).
struct Uint256 {
    uint8_t b[32];

    Uint256() { std::memset(b, 0, sizeof(b)); }

    bool is_zero() const
    {
        for (int i = 0; i < 32; i++)
            if (b[i]) return false;
        return true;
    }

    bool equal(const Uint256& o) const { return std::memcmp(b, o.b, 32) == 0; }

    // Unsigned LE compare: most significant byte first.
    bool less_than(const Uint256& o) const
    {
        for (int i = 31; i >= 0; i--) {
            if (b[i] != o.b[i]) return b[i] < o.b[i];
        }
        return false;
    }

    bool operator==(const Uint256& o) const { return equal(o); }
    bool operator!=(const Uint256& o) const { return !equal(o); }
    bool operator<(const Uint256& o) const { return less_than(o); }
    bool operator<=(const Uint256& o) const { return less_than(o) || equal(o); }
    bool operator>(const Uint256& o) const { return less_than(o) ? false : !equal(o); }
    bool operator>=(const Uint256& o) const { return !less_than(o); }

    // Multiply by a small (< 2^64) integer; carries propagate LE.
    Uint256 mul_small(uint64_t m) const
    {
        Uint256 r;
        unsigned __int128 carry = 0;
        for (int i = 0; i < 32; i++) {
            const unsigned __int128 bi = b[i];
            const unsigned __int128 v = carry + bi * m;
            r.b[i] = uint8_t(v & 0xFF);
            carry = v >> 8;
        }
        return r;
    }

    // Divide by a small (< 2^64) integer; long division from the MSB down.
    Uint256 div_small(uint64_t d) const
    {
        Uint256 r;
        unsigned __int128 rem = 0;
        for (int i = 31; i >= 0; i--) {
            rem = (rem << 8) | b[i];
            r.b[i] = uint8_t(rem / d);
            rem %= d;
        }
        return r;
    }
};

#endif // FLOWCOIN_UINT256_H