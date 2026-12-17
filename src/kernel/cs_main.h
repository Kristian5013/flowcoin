// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_KERNEL_CS_MAIN_H
#define FLOWCOIN_KERNEL_CS_MAIN_H

#include <sync.h>

namespace flow {

/**
 * The mutex that guards the chainstate and the block index, after Bitcoin
 * Core's cs_main: whatever reads or changes them holds it.
 */
extern RecursiveMutex cs_main;

} // namespace flow

#endif // FLOWCOIN_KERNEL_CS_MAIN_H
