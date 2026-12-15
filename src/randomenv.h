// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Environment data for the RNG (random.h), after Bitcoin Core's randomenv.
// None of it is a source of entropy to rely on; it is one more input that
// an attacker would have to know or guess as well.

#ifndef FLOWCOIN_RANDOMENV_H
#define FLOWCOIN_RANDOMENV_H

#include <crypto/sha3.h>

namespace flow {

/** Feed data that changes over time into hasher: clocks, resource usage, kernel statistics, addresses. */
void RandAddDynamicEnv(crypto::CSHAKE& hasher) noexcept;

/**
 * Feed data that rarely changes into hasher: the compiler, the CPU, the
 * operating system, network interfaces, environment variables, system
 * files, process and user IDs, and addresses that vary with address space
 * layout randomization.
 */
void RandAddStaticEnv(crypto::CSHAKE& hasher) noexcept;

} // namespace flow

#endif // FLOWCOIN_RANDOMENV_H
