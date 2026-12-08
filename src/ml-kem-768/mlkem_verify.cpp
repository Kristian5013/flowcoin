// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_verify.cpp — constant-time verify / cmov (verify.c).
#include "mlkem_verify.h"

int verify(const uint8_t* a, const uint8_t* b, size_t len)
{
    uint8_t r = 0;
    for (size_t i = 0; i < len; i++)
        r |= uint8_t(a[i] ^ b[i]);
    return int((-(uint64_t(r))) >> 63);
}

void cmov(uint8_t* r, const uint8_t* x, size_t len, uint8_t b)
{
    b = uint8_t(-b);
    for (size_t i = 0; i < len; i++)
        r[i] = uint8_t(r[i] ^ (b & (r[i] ^ x[i])));
}