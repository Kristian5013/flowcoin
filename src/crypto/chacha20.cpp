// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/chacha20.h>

#include <crypto/chacha20_impl.h>
#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/cpu_features.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cassert>
#include <cstdlib>
#include <cstring>

namespace flow::crypto {

namespace chacha20_detail {
namespace {

/** "expand 32-byte k", the first row of the state (RFC 8439 section 2.3). */
constexpr uint32_t SIGMA[4]{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

inline void QuarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept
{
    a += b;
    d = std::rotl(d ^ a, 16);
    c += d;
    b = std::rotl(b ^ c, 12);
    a += b;
    d = std::rotl(d ^ a, 8);
    c += d;
    b = std::rotl(b ^ c, 7);
}

} // namespace

void BlocksPortable(const uint32_t* input, const uint8_t* in, uint8_t* out, size_t count) noexcept
{
    uint32_t counter = input[12];
    for (; count > 0; --count, ++counter) {
        uint32_t x[16];
        for (size_t i = 0; i < 16; ++i) x[i] = input[i];
        x[12] = counter;
        for (int round = 0; round < 10; ++round) {
            QuarterRound(x[0], x[4], x[8], x[12]);
            QuarterRound(x[1], x[5], x[9], x[13]);
            QuarterRound(x[2], x[6], x[10], x[14]);
            QuarterRound(x[3], x[7], x[11], x[15]);
            QuarterRound(x[0], x[5], x[10], x[15]);
            QuarterRound(x[1], x[6], x[11], x[12]);
            QuarterRound(x[2], x[7], x[8], x[13]);
            QuarterRound(x[3], x[4], x[9], x[14]);
        }
        for (size_t i = 0; i < 16; ++i) x[i] += i == 12 ? counter : input[i];
        if (in != nullptr) {
            for (size_t i = 0; i < 16; ++i) WriteLE32(out + 4 * i, x[i] ^ ReadLE32(in + 4 * i));
            in += CHACHA20_BLOCK_SIZE;
        } else {
            for (size_t i = 0; i < 16; ++i) WriteLE32(out + 4 * i, x[i]);
        }
        out += CHACHA20_BLOCK_SIZE;
    }
}

} // namespace chacha20_detail

namespace {

struct BackendTable {
    std::array<ChaCha20Backend, 2> items{};
    size_t count{0};

    void Add(const ChaCha20Backend& backend) noexcept { items[count++] = backend; }
};

BackendTable BuildBackendTable() noexcept
{
    BackendTable table;
    table.Add({"portable", chacha20_detail::BlocksPortable});
#ifdef FLOWCOIN_CHACHA20_HAVE_AVX2
    if (GetCpuFeatures().avx2) table.Add({"avx2", chacha20_detail::BlocksAvx2});
#endif
    return table;
}

const BackendTable& Backends() noexcept
{
    static const BackendTable table = BuildBackendTable();
    return table;
}

std::atomic<const ChaCha20Backend*> g_active_backend{nullptr};

} // namespace

std::span<const ChaCha20Backend> ChaCha20AvailableBackends() noexcept
{
    const BackendTable& table = Backends();
    return {table.items.data(), table.count};
}

const ChaCha20Backend& ChaCha20ActiveBackend() noexcept
{
    const ChaCha20Backend* backend = g_active_backend.load(std::memory_order_acquire);
    if (backend == nullptr) [[unlikely]] {
        const BackendTable& table = Backends();
        backend = &table.items[table.count - 1];
        g_active_backend.store(backend, std::memory_order_release);
    }
    return *backend;
}

bool ChaCha20SelectBackend(std::string_view name) noexcept
{
    for (const ChaCha20Backend& backend : ChaCha20AvailableBackends()) {
        if (backend.name == name) {
            g_active_backend.store(&backend, std::memory_order_release);
            return true;
        }
    }
    return false;
}

ChaCha20Nonce MakeChaCha20Nonce(uint32_t first, uint64_t second) noexcept
{
    ChaCha20Nonce nonce;
    WriteLE32(nonce.data(), first);
    WriteLE64(nonce.data() + 4, second);
    return nonce;
}

ChaCha20::ChaCha20(std::span<const uint8_t, CHACHA20_KEY_SIZE> key) noexcept { SetKey(key); }

ChaCha20::~ChaCha20()
{
    MemoryCleanse(m_input, sizeof(m_input));
    MemoryCleanse(m_buffer, sizeof(m_buffer));
}

void ChaCha20::SetKey(std::span<const uint8_t, CHACHA20_KEY_SIZE> key) noexcept
{
    for (size_t i = 0; i < 4; ++i) m_input[i] = chacha20_detail::SIGMA[i];
    for (size_t i = 0; i < 8; ++i) m_input[4 + i] = ReadLE32(key.data() + 4 * i);
    for (size_t i = 12; i < 16; ++i) m_input[i] = 0;
    DiscardBuffer();
}

void ChaCha20::Seek(std::span<const uint8_t, CHACHA20_NONCE_SIZE> nonce, uint32_t block_counter) noexcept
{
    m_input[12] = block_counter;
    for (size_t i = 0; i < 3; ++i) m_input[13 + i] = ReadLE32(nonce.data() + 4 * i);
    DiscardBuffer();
}

void ChaCha20::DiscardBuffer() noexcept
{
    // Wiped, not only dropped: after a rekeying, the old block must not
    // stay around to decrypt what was sent with it.
    MemoryCleanse(m_buffer, sizeof(m_buffer));
    m_buffer_left = 0;
}

void ChaCha20::Blocks(const uint8_t* in, uint8_t* out, size_t count) noexcept
{
    const ChaCha20BlocksFn kernel = ChaCha20ActiveBackend().blocks;
    while (count > 0) {
        // No kernel call passes block 2^32 - 1: there the counter wraps and
        // carries into the first nonce word.
        const uint64_t until_wrap = (uint64_t{1} << 32) - m_input[12];
        const size_t n = static_cast<size_t>(std::min<uint64_t>(count, until_wrap));
        kernel(m_input, in, out, n);
        m_input[12] += static_cast<uint32_t>(n);
        if (m_input[12] == 0) ++m_input[13];
        if (in != nullptr) in += n * CHACHA20_BLOCK_SIZE;
        out += n * CHACHA20_BLOCK_SIZE;
        count -= n;
    }
}

void ChaCha20::Run(const uint8_t* in, uint8_t* out, size_t len) noexcept
{
    // The rest of the last block first, then whole blocks, then the start
    // of a new block, whose rest is kept for the next call.
    if (m_buffer_left > 0 && len > 0) {
        const size_t n = std::min(len, m_buffer_left);
        const uint8_t* keystream = m_buffer + CHACHA20_BLOCK_SIZE - m_buffer_left;
        if (in != nullptr) {
            for (size_t i = 0; i < n; ++i) out[i] = in[i] ^ keystream[i];
            in += n;
        } else {
            std::memcpy(out, keystream, n);
        }
        out += n;
        len -= n;
        m_buffer_left -= n;
    }
    if (const size_t full = len / CHACHA20_BLOCK_SIZE; full > 0) {
        Blocks(in, out, full);
        if (in != nullptr) in += full * CHACHA20_BLOCK_SIZE;
        out += full * CHACHA20_BLOCK_SIZE;
        len -= full * CHACHA20_BLOCK_SIZE;
    }
    if (len > 0) {
        Blocks(nullptr, m_buffer, 1);
        if (in != nullptr) {
            for (size_t i = 0; i < len; ++i) out[i] = in[i] ^ m_buffer[i];
        } else {
            std::memcpy(out, m_buffer, len);
        }
        m_buffer_left = CHACHA20_BLOCK_SIZE - len;
    }
}

void ChaCha20::Crypt(std::span<const uint8_t> in, std::span<uint8_t> out) noexcept
{
    // Different sizes are a bug in the caller; going on would leave part of
    // a buffer unencrypted or write past it, so the process stops instead.
    if (in.size() != out.size()) [[unlikely]] std::abort();
    Run(in.data(), out.data(), in.size());
}

void ChaCha20::Keystream(std::span<uint8_t> out) noexcept { Run(nullptr, out.data(), out.size()); }

FSChaCha20::FSChaCha20(std::span<const uint8_t, CHACHA20_KEY_SIZE> key, uint32_t rekey_interval) noexcept
    : m_chacha20{key}, m_rekey_interval{rekey_interval}
{
    assert(rekey_interval > 0);
}

void FSChaCha20::Crypt(std::span<const uint8_t> in, std::span<uint8_t> out) noexcept
{
    m_chacha20.Crypt(in, out);
    if (++m_chunk_counter == m_rekey_interval) {
        uint8_t new_key[CHACHA20_KEY_SIZE];
        m_chacha20.Keystream(new_key);
        m_chacha20.SetKey(new_key);
        MemoryCleanse(new_key, sizeof(new_key));
        m_chacha20.Seek(MakeChaCha20Nonce(0, ++m_rekey_counter), 0);
        m_chunk_counter = 0;
    }
}

} // namespace flow::crypto
