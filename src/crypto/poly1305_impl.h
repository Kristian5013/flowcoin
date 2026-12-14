// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal header: entry points of the individual Poly1305 back ends.
// Code outside src/crypto must use poly1305.h instead. Declarations only,
// as in keccak_impl.h.

#ifndef FLOWCOIN_CRYPTO_POLY1305_IMPL_H
#define FLOWCOIN_CRYPTO_POLY1305_IMPL_H

#include <crypto/poly1305.h>

#include <cstddef>
#include <cstdint>

namespace flow::crypto::poly1305_detail {

/**
 * Absorb count 16-byte blocks into st.h, each with hibit * 2^128 added: 1
 * for whole blocks, 0 for the padded last block of a message.
 */
void BlocksPortable(Poly1305State& st, const uint8_t* in, size_t count, uint64_t hibit) noexcept;

/** Fill st.powers with r, r^2, r^3, r^4 mod p, fully reduced, in 26-bit limbs. */
void ComputePowers(Poly1305State& st) noexcept;

#ifdef FLOWCOIN_POLY1305_HAVE_AVX2
/** Four interleaved blocks at a time, in 26-bit limbs. Follows Poly1305BlocksFn. */
void BlocksAvx2(Poly1305State& st, const uint8_t* in, size_t count) noexcept;
#endif

} // namespace flow::crypto::poly1305_detail

#endif // FLOWCOIN_CRYPTO_POLY1305_IMPL_H
