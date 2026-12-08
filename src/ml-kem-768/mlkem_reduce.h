// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_reduce.h — modular reduction (reduce.c): montgomery / barrett / fqmul.
#ifndef FLOWCOIN_MLKEM_REDUCE_H
#define FLOWCOIN_MLKEM_REDUCE_H

#include <cstdint>

int16_t montgomery_reduce(int32_t a);
int16_t barrett_reduce(int16_t a);

// fqmul(a, b) = montgomery_reduce(a * b) — inline over montgomery_reduce.
inline int16_t fqmul(int16_t a, int16_t b)
{
    return montgomery_reduce(int32_t(a) * b);
}

#endif // FLOWCOIN_MLKEM_REDUCE_H