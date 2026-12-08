// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// mlkem_cbd.h — centered binomial distribution (cbd.c): cbd2 (eta1 = eta2 = 2).
#ifndef FLOWCOIN_MLKEM_CBD_H
#define FLOWCOIN_MLKEM_CBD_H

#include <cstdint>

#include "mlkem_params.h"
#include "mlkem_poly.h"

void cbd2(poly* r, const uint8_t buf[2 * MLK_N / 4]);

#endif // FLOWCOIN_MLKEM_CBD_H