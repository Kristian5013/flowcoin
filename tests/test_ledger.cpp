// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "main.h"

#include <cstdio>

static int failures = 0;

static void check(bool ok, const char* what)
{
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        failures++;
    }
}

int main()
{
    // Frozen emission identities.
    check(COIN == 100000000, "COIN = 8 decimals");
    check(MAX_MONEY == 21000000 * COIN, "MAX_MONEY = 21M FLC");
    check(2 * HALVING_INTERVAL * INITIAL_REWARD == MAX_MONEY,
          "emission identity: first epoch x2 = supply");

    // Subsidy schedule.
    check(subsidy(0) == INITIAL_REWARD, "subsidy(0) = 50 FLC");
    check(subsidy(HALVING_INTERVAL - 1) == INITIAL_REWARD, "subsidy before halving");
    check(subsidy(HALVING_INTERVAL) == INITIAL_REWARD / 2, "halving at 210,000");
    check(subsidy(2 * HALVING_INTERVAL) == INITIAL_REWARD / 4, "halving at 420,000");
    check(subsidy(33 * HALVING_INTERVAL) == 0, "subsidy reaches zero");

    // Total emission over all epochs: 20,999,999.9769 FLC — the same
    // constant Bitcoin's schedule converges to on the 50/210k/8dp grid.
    int64_t total = 0;
    for (uint64_t e = 0; e <= 40; e++)
        total += subsidy(e * (uint64_t)HALVING_INTERVAL) * HALVING_INTERVAL;
    check(total == 2099999997690000LL, "total emission = 2099999997690000");

    // Monotone non-increasing across epochs.
    int64_t prev = subsidy(0);
    bool mono = true;
    for (uint64_t e = 1; e <= 40; e++) {
        int64_t s = subsidy(e * (uint64_t)HALVING_INTERVAL);
        if (s > prev)
            mono = false;
        prev = s;
    }
    check(mono, "subsidy monotone");

    if (failures == 0)
        std::printf("test_ledger: ok\n");
    return failures != 0;
}