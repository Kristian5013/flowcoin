// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#ifndef FLOWCOIN_CRYPTO_POLY1305_H
#define FLOWCOIN_CRYPTO_POLY1305_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flow::crypto {

inline constexpr size_t POLY1305_KEY_SIZE{32};
inline constexpr size_t POLY1305_TAG_SIZE{16};
inline constexpr size_t POLY1305_BLOCK_SIZE{16};

/**
 * The state the Poly1305 back ends share. Between blocks, h < 2^130 + 2^128
 * (h[2] <= 4): the accumulator modulo p = 2^130 - 5, not fully reduced.
 */
struct Poly1305State {
    /** r, clamped as RFC 8439 section 2.5 requires. */
    uint64_t r[2]{};
    /** s, the second half of the key. */
    uint64_t s[2]{};
    /** The accumulator, little-endian 64-bit limbs. */
    uint64_t h[3]{};
    /** For the AVX2 back end: r, r^2, r^3, r^4 mod p in 26-bit limbs, once powers_ready. */
    uint32_t powers[4][5]{};
    bool powers_ready{false};
};

/** Kernel: absorb count whole 16-byte blocks, each with the 2^128 bit set, into st.h. */
using Poly1305BlocksFn = void (*)(Poly1305State& st, const uint8_t* in, size_t count) noexcept;

/** A Poly1305 implementation. All back ends produce bit-identical tags. */
struct Poly1305Backend {
    std::string_view name;
    Poly1305BlocksFn blocks{nullptr};
};

/** Back ends usable on this CPU, from the most portable to the fastest; the last is the default. */
std::span<const Poly1305Backend> Poly1305AvailableBackends() noexcept;

/** Back end currently used by Poly1305. */
const Poly1305Backend& Poly1305ActiveBackend() noexcept;

/**
 * Switch the active back end by name ("portable", "avx2"). For tests and
 * benchmarks; must not race with authentication in other threads. Returns
 * false if the back end is not available on this CPU.
 */
bool Poly1305SelectBackend(std::string_view name) noexcept;

/**
 * The Poly1305 one-time authenticator of RFC 8439 section 2.5. A key must
 * authenticate a single message: two tags under one key reveal it.
 */
class Poly1305
{
public:
    explicit Poly1305(std::span<const uint8_t, POLY1305_KEY_SIZE> key) noexcept;
    Poly1305(const Poly1305&) = delete;
    Poly1305& operator=(const Poly1305&) = delete;
    ~Poly1305();

    /** Append data to the message. */
    Poly1305& Update(std::span<const uint8_t> data) noexcept;

    /** Write the tag of the message. The object must not be used afterwards. */
    void Finalize(std::span<uint8_t, POLY1305_TAG_SIZE> tag) noexcept;

private:
    Poly1305State m_state;
    uint8_t m_buffer[POLY1305_BLOCK_SIZE]{};
    size_t m_buffer_len{0};
};

} // namespace flow::crypto

#endif // FLOWCOIN_CRYPTO_POLY1305_H
