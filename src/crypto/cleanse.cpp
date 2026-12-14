// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/cleanse.h>

#include <cstring>

namespace flow::crypto {

void MemoryCleanse(void* ptr, size_t len) noexcept
{
    if (len == 0) return;
    std::memset(ptr, 0, len);
#if defined(__GNUC__) || defined(__clang__)
    // The memory clobber forces the compiler to assume the zeroed bytes are
    // read, so the memset above cannot be removed as a dead store.
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    while (len--) *p++ = 0;
#endif
}

} // namespace flow::crypto
