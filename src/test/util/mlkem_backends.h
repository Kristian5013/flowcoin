// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_TEST_UTIL_MLKEM_BACKENDS_H
#define FLOWCOIN_TEST_UTIL_MLKEM_BACKENDS_H

#include <crypto/mlkem/backend.h>

#include <functional>
#include <string>

namespace flow::test {

/**
 * Run fn once with each ML-KEM kernel back end available on this CPU
 * selected, then restore the back end that was active before.
 */
inline void ForEachMlkemBackend(const std::function<void()>& fn)
{
    using namespace crypto::mlkem::detail;
    const std::string previous{ActiveBackend().name};
    for (const Backend& backend : AvailableBackends()) {
        SelectBackend(backend.name);
        fn();
    }
    SelectBackend(previous);
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_MLKEM_BACKENDS_H
