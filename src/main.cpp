// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "main.h"

int64_t subsidy(uint64_t height)
{
    return INITIAL_REWARD >> (height / HALVING_INTERVAL);
}