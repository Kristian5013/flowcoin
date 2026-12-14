// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal header: entry points of the individual ChaCha20 back ends.
// Code outside src/crypto must use chacha20.h instead.
//
// As in keccak_impl.h, this header contains declarations only, so that no
// inline function or template gets compiled with AVX2 code in one
// translation unit and shared with portable ones by the linker.

#ifndef FLOWCOIN_CRYPTO_CHACHA20_IMPL_H
#define FLOWCOIN_CRYPTO_CHACHA20_IMPL_H

#include <cstddef>
#include <cstdint>

namespace flow::crypto::chacha20_detail {

// Kernels follow ChaCha20BlocksFn (chacha20.h).

/** One block at a time, the state in sixteen scalar registers. */
void BlocksPortable(const uint32_t* input, const uint8_t* in, uint8_t* out, size_t count) noexcept;

#ifdef FLOWCOIN_CHACHA20_HAVE_AVX2
/** Eight blocks at a time, one state word of all eight per YMM register. */
void BlocksAvx2(const uint32_t* input, const uint8_t* in, uint8_t* out, size_t count) noexcept;
#endif

} // namespace flow::crypto::chacha20_detail

#endif // FLOWCOIN_CRYPTO_CHACHA20_IMPL_H
