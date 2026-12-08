// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_verify.h — constant-time verify / cmov (verify.c).
#ifndef FLOWCOIN_MLKEM_VERIFY_H
#define FLOWCOIN_MLKEM_VERIFY_H

#include <cstddef>
#include <cstdint>

// verify(a, b, len) == 1 when the buffers are equal, else 0 (constant time).
int verify(const uint8_t* a, const uint8_t* b, size_t len);
// cmov(r, x, len, b): r = b ? x : r (constant time).
void cmov(uint8_t* r, const uint8_t* x, size_t len, uint8_t b);

#endif // FLOWCOIN_MLKEM_VERIFY_H