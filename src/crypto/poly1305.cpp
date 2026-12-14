// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/poly1305.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/cpu_features.h>
#include <crypto/ct.h>
#include <crypto/poly1305_impl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>

namespace flow::crypto {

namespace {
__extension__ typedef unsigned __int128 u128; // GCC and Clang; -Wpedantic needs __extension__
} // namespace

namespace poly1305_detail {
namespace {

constexpr uint64_t MASK26{(uint64_t{1} << 26) - 1};

/**
 * h = h * r mod p, partially reduced: h[2] <= 4 on return, for h[2] <= 7 on
 * entry. Radix 2^64. Clamping makes r0, r1 < 2^60 and r1 a multiple of 4,
 * so with s1 = r1 + r1 / 4 = 5 r1 / 4 exactly, r1 * 2^128 = s1 * 2^130 / 5
 * becomes s1 (mod p, as 2^130 = 5):
 *   d0 = h0 r0 + h1 s1,  d1 = h0 r1 + h1 r0 + h2 s1,  d2 = h2 r0
 * are the coefficients of 2^0, 2^64 and 2^128, below 2^126, 2^126 and 2^63.
 */
inline void MultiplyR(uint64_t& h0, uint64_t& h1, uint64_t& h2, uint64_t r0, uint64_t r1, uint64_t s1) noexcept
{
    const u128 d0 = u128{h0} * r0 + u128{h1} * s1;
    u128 d1 = u128{h0} * r1 + u128{h1} * r0 + u128{h2 * s1};
    const uint64_t d2 = h2 * r0;
    // h = d0 + d1 2^64 + d2 2^128, then the bits from 2^130 up folded back times 5.
    h0 = static_cast<uint64_t>(d0);
    d1 += d0 >> 64;
    h1 = static_cast<uint64_t>(d1);
    h2 = d2 + static_cast<uint64_t>(d1 >> 64);
    const uint64_t c = (h2 >> 2) * 5;
    h2 &= 3;
    u128 t = u128{h0} + c;
    h0 = static_cast<uint64_t>(t);
    t = u128{h1} + static_cast<uint64_t>(t >> 64);
    h1 = static_cast<uint64_t>(t);
    h2 += static_cast<uint64_t>(t >> 64);
}

/**
 * h mod p, fully reduced, for h < 2p (h[2] <= 4): h - p = h + 5 - 2^130 is
 * chosen by mask when it is not negative, that is when h + 5 reaches 2^130.
 */
inline void ReduceFully(uint64_t& h0, uint64_t& h1, uint64_t& h2) noexcept
{
    u128 t = u128{h0} + 5;
    const uint64_t g0 = static_cast<uint64_t>(t);
    t = u128{h1} + static_cast<uint64_t>(t >> 64);
    const uint64_t g1 = static_cast<uint64_t>(t);
    const uint64_t g2 = h2 + static_cast<uint64_t>(t >> 64);
    const uint64_t use_g = ValueBarrier(0 - (g2 >> 2)); // all ones when h + 5 >= 2^130
    h0 = (g0 & use_g) | (h0 & ~use_g);
    h1 = (g1 & use_g) | (h1 & ~use_g);
    h2 = ((g2 & 3) & use_g) | (h2 & ~use_g);
}

} // namespace

void BlocksPortable(Poly1305State& st, const uint8_t* in, size_t count, uint64_t hibit) noexcept
{
    const uint64_t r0 = st.r[0], r1 = st.r[1];
    const uint64_t s1 = r1 + (r1 >> 2);
    uint64_t h0 = st.h[0], h1 = st.h[1], h2 = st.h[2];
    for (; count > 0; --count, in += POLY1305_BLOCK_SIZE) {
        // h += block + hibit 2^128; h[2] stays <= 4 + 1 + 1.
        u128 t = u128{h0} + ReadLE64(in);
        h0 = static_cast<uint64_t>(t);
        t = u128{h1} + ReadLE64(in + 8) + static_cast<uint64_t>(t >> 64);
        h1 = static_cast<uint64_t>(t);
        h2 += static_cast<uint64_t>(t >> 64) + hibit;
        MultiplyR(h0, h1, h2, r0, r1, s1);
    }
    st.h[0] = h0;
    st.h[1] = h1;
    st.h[2] = h2;
}

void ComputePowers(Poly1305State& st) noexcept
{
    const uint64_t r0 = st.r[0], r1 = st.r[1];
    const uint64_t s1 = r1 + (r1 >> 2);
    uint64_t h0 = r0, h1 = r1, h2 = 0; // r < 2^124: already reduced
    for (size_t k = 0; k < 4; ++k) {
        if (k > 0) {
            MultiplyR(h0, h1, h2, r0, r1, s1);
            ReduceFully(h0, h1, h2);
        }
        // Below p < 2^130, so every limb is below 2^26.
        st.powers[k][0] = static_cast<uint32_t>(h0 & MASK26);
        st.powers[k][1] = static_cast<uint32_t>((h0 >> 26) & MASK26);
        st.powers[k][2] = static_cast<uint32_t>(((h0 >> 52) | (h1 << 12)) & MASK26);
        st.powers[k][3] = static_cast<uint32_t>((h1 >> 14) & MASK26);
        st.powers[k][4] = static_cast<uint32_t>((h1 >> 40) | (h2 << 24));
    }
    st.powers_ready = true;
}

} // namespace poly1305_detail

namespace {

void BlocksPortableWhole(Poly1305State& st, const uint8_t* in, size_t count) noexcept
{
    poly1305_detail::BlocksPortable(st, in, count, 1);
}

struct BackendTable {
    std::array<Poly1305Backend, 2> items{};
    size_t count{0};

    void Add(const Poly1305Backend& backend) noexcept { items[count++] = backend; }
};

BackendTable BuildBackendTable() noexcept
{
    BackendTable table;
    table.Add({"portable", BlocksPortableWhole});
#ifdef FLOWCOIN_POLY1305_HAVE_AVX2
    if (GetCpuFeatures().avx2) table.Add({"avx2", poly1305_detail::BlocksAvx2});
#endif
    return table;
}

const BackendTable& Backends() noexcept
{
    static const BackendTable table = BuildBackendTable();
    return table;
}

std::atomic<const Poly1305Backend*> g_active_backend{nullptr};

} // namespace

std::span<const Poly1305Backend> Poly1305AvailableBackends() noexcept
{
    const BackendTable& table = Backends();
    return {table.items.data(), table.count};
}

const Poly1305Backend& Poly1305ActiveBackend() noexcept
{
    const Poly1305Backend* backend = g_active_backend.load(std::memory_order_acquire);
    if (backend == nullptr) [[unlikely]] {
        const BackendTable& table = Backends();
        backend = &table.items[table.count - 1];
        g_active_backend.store(backend, std::memory_order_release);
    }
    return *backend;
}

bool Poly1305SelectBackend(std::string_view name) noexcept
{
    for (const Poly1305Backend& backend : Poly1305AvailableBackends()) {
        if (backend.name == name) {
            g_active_backend.store(&backend, std::memory_order_release);
            return true;
        }
    }
    return false;
}

Poly1305::Poly1305(std::span<const uint8_t, POLY1305_KEY_SIZE> key) noexcept
{
    // r is clamped: the top four bits of bytes 3, 7, 11, 15 and the bottom
    // two bits of bytes 4, 8, 12 are cleared.
    m_state.r[0] = ReadLE64(key.data()) & 0x0ffffffc0fffffffULL;
    m_state.r[1] = ReadLE64(key.data() + 8) & 0x0ffffffc0ffffffcULL;
    m_state.s[0] = ReadLE64(key.data() + 16);
    m_state.s[1] = ReadLE64(key.data() + 24);
}

Poly1305::~Poly1305()
{
    MemoryCleanse(&m_state, sizeof(m_state));
    MemoryCleanse(m_buffer, sizeof(m_buffer));
}

Poly1305& Poly1305::Update(std::span<const uint8_t> data) noexcept
{
    const uint8_t* in = data.data();
    size_t len = data.size();
    if (len == 0) return *this;
    const Poly1305BlocksFn kernel = Poly1305ActiveBackend().blocks;
    if (m_buffer_len > 0) {
        const size_t n = std::min(len, POLY1305_BLOCK_SIZE - m_buffer_len);
        std::memcpy(m_buffer + m_buffer_len, in, n);
        m_buffer_len += n;
        in += n;
        len -= n;
        if (m_buffer_len < POLY1305_BLOCK_SIZE) return *this;
        kernel(m_state, m_buffer, 1);
        m_buffer_len = 0;
    }
    if (const size_t blocks = len / POLY1305_BLOCK_SIZE; blocks > 0) {
        kernel(m_state, in, blocks);
        in += blocks * POLY1305_BLOCK_SIZE;
        len -= blocks * POLY1305_BLOCK_SIZE;
    }
    if (len > 0) {
        std::memcpy(m_buffer, in, len);
        m_buffer_len = len;
    }
    return *this;
}

void Poly1305::Finalize(std::span<uint8_t, POLY1305_TAG_SIZE> tag) noexcept
{
    if (m_buffer_len > 0) {
        // The last, partial block: a 1 byte after the message, zeros after
        // that, and no 2^128 bit.
        m_buffer[m_buffer_len] = 1;
        std::memset(m_buffer + m_buffer_len + 1, 0, POLY1305_BLOCK_SIZE - m_buffer_len - 1);
        poly1305_detail::BlocksPortable(m_state, m_buffer, 1, 0);
        m_buffer_len = 0;
    }
    uint64_t h0 = m_state.h[0], h1 = m_state.h[1], h2 = m_state.h[2];
    poly1305_detail::ReduceFully(h0, h1, h2);
    // tag = (h + s) mod 2^128
    u128 t = u128{h0} + m_state.s[0];
    WriteLE64(tag.data(), static_cast<uint64_t>(t));
    t = u128{h1} + m_state.s[1] + static_cast<uint64_t>(t >> 64);
    WriteLE64(tag.data() + 8, static_cast<uint64_t>(t));
}

} // namespace flow::crypto
