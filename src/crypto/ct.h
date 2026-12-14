// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Constant-time building blocks, and the hooks of the constant-time check.
//
// Code that handles secrets must not branch on them or use them to index
// memory. Compilers know this pattern only as an optimization opportunity:
// when they can prove that a value is 0 or 1 (or a mask of all zeros or all
// ones) they may turn arithmetic on it back into a branch, as Clang did to
// the message decoding of several ML-KEM implementations ("clangover",
// 2024). ValueBarrier hides a value's range from the optimizer and is used
// wherever a secret becomes a mask.
//
// The check: in builds configured with -DFLOWCOIN_CT_VALGRIND=ON, Classify
// marks memory as uninitialized for valgrind's memcheck and Declassify marks
// it as initialized again. A test that classifies the secret inputs of an
// operation and runs it under valgrind then gets an error report for every
// branch and every memory address that depends on them. Values that are
// derived from secrets but public by design (a public key, a ciphertext)
// are declassified where they are produced. In other builds the hooks are
// empty.

#ifndef FLOWCOIN_CRYPTO_CT_H
#define FLOWCOIN_CRYPTO_CT_H

#include <concepts>
#include <cstddef>
#include <cstdint>

#ifdef FLOWCOIN_CT_VALGRIND
#include <valgrind/memcheck.h>
#endif

namespace flow::crypto {

/** Returns x, which the optimizer can no longer reason about. */
template <std::unsigned_integral T>
[[nodiscard]] inline T ValueBarrier(T x) noexcept
{
    __asm__("" : "+r"(x));
    return x;
}

/** 0xFF if the len bytes at a and b are equal, 0x00 otherwise, in time independent of their contents. */
[[nodiscard]] inline uint8_t ConstantTimeEqualMask(const uint8_t* a, const uint8_t* b, size_t len) noexcept
{
    // diff collects the differing bits. With diff alone, a compiler would be
    // allowed to stop the loop once diff is 0xFF, as no later byte can
    // change it; the redundant parity, which goes into the barrier too,
    // makes every byte count.
    uint8_t diff = 0;
    uint8_t parity = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= a[i] ^ b[i];
        parity ^= a[i] ^ b[i];
    }
    const uint32_t both = ValueBarrier(static_cast<uint32_t>(diff) | static_cast<uint32_t>(parity) << 8);
    return static_cast<uint8_t>(((both & 0xFF) - 1) >> 8); // diff 0 -> 0xFF, 1..255 -> 0x00
}

/** dst = src where mask is 0xFF, dst unchanged where it is 0x00, without branching on mask. */
inline void ConstantTimeSelect(uint8_t* dst, const uint8_t* src, size_t len, uint8_t mask) noexcept
{
    const uint8_t m = ValueBarrier(mask);
    for (size_t i = 0; i < len; ++i) dst[i] ^= m & (dst[i] ^ src[i]);
}

/** Constant-time check: treat the len bytes at ptr as secret. */
inline void Classify([[maybe_unused]] const void* ptr, [[maybe_unused]] size_t len) noexcept
{
#ifdef FLOWCOIN_CT_VALGRIND
    VALGRIND_MAKE_MEM_UNDEFINED(ptr, len);
#endif
}

/** Constant-time check: the len bytes at ptr are public from here on. */
inline void Declassify([[maybe_unused]] const void* ptr, [[maybe_unused]] size_t len) noexcept
{
#ifdef FLOWCOIN_CT_VALGRIND
    VALGRIND_MAKE_MEM_DEFINED(ptr, len);
#endif
}

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_CT_H
