// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_TEST_UTIL_CHACHA20POLY1305_BACKENDS_H
#define FLOWCOIN_TEST_UTIL_CHACHA20POLY1305_BACKENDS_H

#include <crypto/chacha20.h>
#include <crypto/poly1305.h>

#include <functional>
#include <string>

namespace flow::test {

/**
 * Run fn once with each ChaCha20 back end available on this CPU selected,
 * then restore the back end that was active before.
 */
inline void ForEachChaCha20Backend(const std::function<void()>& fn)
{
    const std::string previous{crypto::ChaCha20ActiveBackend().name};
    for (const crypto::ChaCha20Backend& backend : crypto::ChaCha20AvailableBackends()) {
        crypto::ChaCha20SelectBackend(backend.name);
        fn();
    }
    crypto::ChaCha20SelectBackend(previous);
}

/** The same for the Poly1305 back ends. */
inline void ForEachPoly1305Backend(const std::function<void()>& fn)
{
    const std::string previous{crypto::Poly1305ActiveBackend().name};
    for (const crypto::Poly1305Backend& backend : crypto::Poly1305AvailableBackends()) {
        crypto::Poly1305SelectBackend(backend.name);
        fn();
    }
    crypto::Poly1305SelectBackend(previous);
}

/** Run fn with every combination of ChaCha20 and Poly1305 back ends. */
inline void ForEachChaCha20Poly1305Backend(const std::function<void()>& fn)
{
    ForEachChaCha20Backend([&] { ForEachPoly1305Backend(fn); });
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_CHACHA20POLY1305_BACKENDS_H
