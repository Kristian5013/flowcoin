// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_CLEANSE_H
#define FLOWCOIN_CRYPTO_CLEANSE_H

#include <cstddef>

namespace flow::crypto {

/** Overwrite memory with zeros in a way the compiler cannot optimize away. */
void MemoryCleanse(void* ptr, size_t len) noexcept;

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_CLEANSE_H
