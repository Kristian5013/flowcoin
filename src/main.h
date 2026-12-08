// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef FLOWCOIN_MAIN_H
#define FLOWCOIN_MAIN_H

#include <cstdint>

/* ---- money ---- */

// 8 decimals: 1 FLC = 100,000,000 base units.
static constexpr int64_t COIN = 100000000;

// Total supply: 21,000,000 FLC. Zero premine, zero dev fee.
static constexpr int64_t MAX_MONEY = 21000000 * COIN;

// Initial block reward: 50 FLC, halving every 210,000 blocks.
static constexpr int64_t INITIAL_REWARD = 50 * COIN;
static constexpr int64_t HALVING_INTERVAL = 210000;

/* ---- blocks ---- */

// 10-minute blocks; retarget every 2,016 blocks toward 600 s spacing.
static constexpr int64_t TARGET_SPACING = 600;
static constexpr int64_t RETARGET_INTERVAL = 2016;

// Block size: 128 MB, fixed.
static constexpr int64_t MAX_BLOCK_SIZE = 128 * 1024 * 1024;

/* ---- crypto (frozen parameters, FIPS 203/205) ---- */

// Sizes live with their modules: key.h (SLH-DSA) and net.h (ML-KEM
// transport). main.h keeps the ledger-facing protocol constants only.

// Output type: P2PK-SLH-DSA-128s (the only type).
static constexpr uint8_t OUT_TYPE_P2PK = 0x00;

/* ---- ledger ---- */

// Block subsidy at a height: INITIAL_REWARD, halved every HALVING_INTERVAL.
int64_t subsidy(uint64_t height);

#endif // FLOWCOIN_MAIN_H