// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_reduce.cpp — modular reduction (reduce.c).
#include "mlkem_reduce.h"

#include "mlkem_params.h"

int16_t montgomery_reduce(int32_t a)
{
    int16_t t = int16_t(int16_t(a) * QINV);
    t = int16_t((a - int32_t(t) * MLK_Q) >> 16);
    return t;
}

int16_t barrett_reduce(int16_t a)
{
    const int16_t v = int16_t(((1 << 26) + MLK_Q / 2) / MLK_Q);
    int16_t t = int16_t(((int32_t)v * a + (1 << 25)) >> 26);
    t = int16_t(t * MLK_Q);
    return int16_t(a - t);
}