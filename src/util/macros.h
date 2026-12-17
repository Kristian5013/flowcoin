// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Preprocessor helpers, after Bitcoin Core's util/macros.h.

#ifndef FLOWCOIN_UTIL_MACROS_H
#define FLOWCOIN_UTIL_MACROS_H

#define PASTE(x, y) x##y
#define PASTE2(x, y) PASTE(x, y)

/** A name of its own for each use, such as for the lock a LOCK makes, so
 *  that two in one scope do not clash. */
#define UNIQUE_NAME(name) PASTE2(name, __COUNTER__)

#endif // FLOWCOIN_UTIL_MACROS_H
