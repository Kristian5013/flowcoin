// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The client's version, after Bitcoin Core's clientversion.h.

#ifndef FLOWCOIN_CLIENTVERSION_H
#define FLOWCOIN_CLIENTVERSION_H

#include <flowcoin-build-config.h>

namespace flow {

/** The client's version as one number, as in Bitcoin Core: 10000 times the
 *  major version, plus 100 times the minor, plus the patch; 0.1.0 is 100. */
inline constexpr int CLIENT_VERSION{10000 * CLIENT_VERSION_MAJOR + 100 * CLIENT_VERSION_MINOR + CLIENT_VERSION_BUILD};

} // namespace flow

#endif // FLOWCOIN_CLIENTVERSION_H
