// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_cbd.cpp — centered binomial distribution (cbd.c), eta1 = eta2 = 2.
#include "mlkem_cbd.h"

#include "mlkem_params.h"

void cbd2(poly* r, const uint8_t buf[2 * MLK_N / 4])
{
    for (unsigned i = 0; i < MLK_N / 8; i++) {
        const uint32_t t = uint32_t(buf[4 * i]) | (uint32_t(buf[4 * i + 1]) << 8) |
                          (uint32_t(buf[4 * i + 2]) << 16) | (uint32_t(buf[4 * i + 3]) << 24);
        uint32_t d = t & 0x55555555u;
        d += (t >> 1) & 0x55555555u;
        for (unsigned j = 0; j < 8; j++) {
            const int a = int((d >> (4 * j)) & 0x3);
            const int b = int((d >> (4 * j + 2)) & 0x3);
            r->coeffs[8 * i + j] = int16_t(a - b);
        }
    }
}