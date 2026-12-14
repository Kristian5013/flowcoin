// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_TEST_UTIL_KECCAK_BACKENDS_H
#define FLOWCOIN_TEST_UTIL_KECCAK_BACKENDS_H

#include <crypto/keccak.h>

#include <functional>
#include <string>

namespace flow::test {

/**
 * Run fn once with each Keccak back end available on this CPU selected,
 * then restore the back end that was active before.
 */
inline void ForEachKeccakBackend(const std::function<void()>& fn)
{
    const std::string previous{crypto::KeccakActiveBackend().name};
    for (const crypto::KeccakBackend& backend : crypto::KeccakAvailableBackends()) {
        crypto::KeccakSelectBackend(backend.name);
        fn();
    }
    crypto::KeccakSelectBackend(previous);
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_KECCAK_BACKENDS_H
