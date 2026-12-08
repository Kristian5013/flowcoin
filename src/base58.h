// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// base58.h — base58 / base58check / address. Role in Bitcoin 0.1.0: base58.h
// (header-only inline, like Satoshi's EncodeBase58 / DecodeBase58 /
// EncodeBase58Check / DecodeBase58Check). The checksum is SHAKE256(payload)
// [0:4] — our keccak, like everywhere. Address = Base58Check(pk) (~44..50
// chars); leading zero bytes encode as '1'.

#ifndef FLOWCOIN_BASE58_H
#define FLOWCOIN_BASE58_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "keccak.h" // shake256 for the checksum

inline std::string base58_encode(const uint8_t* data, size_t len)
{
    static const char A[] =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    size_t zeros = 0;
    while (zeros < len && data[zeros] == 0) zeros++;

    // num = data[zeros..len) as a base-256 big-endian integer; repeatedly
    // divmod by 58, collecting base-58 digits (LSB-first).
    std::vector<uint8_t> num(data + zeros, data + len);
    std::string digits;
    while (true) {
        bool was_nonzero = false;
        for (uint8_t d : num)
            if (d) { was_nonzero = true; break; }
        if (!was_nonzero) break;
        uint32_t rem = 0;
        for (uint8_t& d : num) {
            const uint32_t cur = (rem << 8) | d;
            d = uint8_t(cur / 58);
            rem = cur % 58;
        }
        digits += A[rem];
    }
    std::string out(zeros, '1');
    out.append(digits.rbegin(), digits.rend());
    return out;
}

inline bool base58_decode(const std::string& s, std::vector<uint8_t>& out)
{
    static const char A[] =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    int idx[256];
    for (int i = 0; i < 256; i++) idx[i] = -1;
    for (int i = 0; i < 58; i++) idx[(unsigned char)A[i]] = i;

    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1') zeros++;

    // num = base-256 big-endian; num = num*58 + digit per input char.
    std::vector<uint8_t> num;
    for (char c : s) {
        const int d = idx[(unsigned char)c];
        if (d < 0) return false;
        if (c == '1' && num.empty()) continue; // leading ones = zero prefix
        uint32_t carry = uint32_t(d);
        for (auto it = num.rbegin(); it != num.rend(); ++it) {
            const uint32_t cur = uint32_t(*it) * 58 + carry;
            *it = uint8_t(cur & 0xFF);
            carry = cur >> 8;
        }
        while (carry) {
            num.insert(num.begin(), uint8_t(carry & 0xFF));
            carry >>= 8;
        }
    }
    out.assign(zeros, 0);
    out.insert(out.end(), num.begin(), num.end());
    return true;
}

inline std::string base58check_encode(const uint8_t* payload, size_t len)
{
    uint8_t ck[4];
    shake256(ck, 4, payload, len);
    std::vector<uint8_t> buf;
    buf.reserve(len + 4);
    buf.insert(buf.end(), payload, payload + len);
    buf.insert(buf.end(), ck, ck + 4);
    return base58_encode(buf.data(), buf.size());
}

inline bool base58check_decode(const std::string& s, std::vector<uint8_t>& payload)
{
    std::vector<uint8_t> dec;
    if (!base58_decode(s, dec)) return false;
    if (dec.size() < 4) return false;
    const size_t plen = dec.size() - 4;
    uint8_t ck[4];
    shake256(ck, 4, dec.data(), plen);
    if (std::memcmp(ck, dec.data() + plen, 4) != 0) return false;
    payload.assign(dec.begin(), dec.begin() + plen);
    return true;
}

// Address = Base58Check(pk) — the P2PK-SLH-DSA-128s address.
inline std::string address_from_pk(const uint8_t pk[32])
{
    return base58check_encode(pk, 32);
}

#endif // FLOWCOIN_BASE58_H