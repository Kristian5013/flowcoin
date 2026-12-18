// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/sha3.h>

#include <crypto/cleanse.h>
#include <crypto/common.h>

#include <algorithm>
#include <cassert>
#include <cstring>

namespace flow::crypto {
namespace {

/** XOR n bytes into the state at byte offset pos (lanes are little-endian). */
void XorIntoState(uint64_t* st, size_t pos, const uint8_t* in, size_t n) noexcept
{
    for (; n > 0 && (pos & 7) != 0; ++pos, ++in, --n) {
        st[pos >> 3] ^= static_cast<uint64_t>(*in) << (8 * (pos & 7));
    }
    for (; n >= 8; pos += 8, in += 8, n -= 8) {
        st[pos >> 3] ^= ReadLE64(in);
    }
    for (; n > 0; ++pos, ++in, --n) {
        st[pos >> 3] ^= static_cast<uint64_t>(*in) << (8 * (pos & 7));
    }
}

/** Copy n bytes out of the state starting at byte offset pos. */
void ExtractFromState(const uint64_t* st, size_t pos, uint8_t* out, size_t n) noexcept
{
    for (; n > 0 && (pos & 7) != 0; ++pos, ++out, --n) {
        *out = static_cast<uint8_t>(st[pos >> 3] >> (8 * (pos & 7)));
    }
    for (; n >= 8; pos += 8, out += 8, n -= 8) {
        WriteLE64(out, st[pos >> 3]);
    }
    for (; n > 0; ++pos, ++out, --n) {
        *out = static_cast<uint8_t>(st[pos >> 3] >> (8 * (pos & 7)));
    }
}

/** left_encode(x) from SP 800-185: byte count, then x big-endian. Returns the length. */
size_t LeftEncode(uint8_t out[9], uint64_t x) noexcept
{
    size_t n = 1;
    while (n < 8 && (x >> (8 * n)) != 0) ++n;
    out[0] = static_cast<uint8_t>(n);
    for (size_t i = 0; i < n; ++i) out[1 + i] = static_cast<uint8_t>(x >> (8 * (n - 1 - i)));
    return n + 1;
}

std::span<const uint8_t> AsBytes(std::string_view s) noexcept
{
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

/** XOR bytes into state j of WAYS lane-interleaved states, from its lane 0 on. */
template <unsigned WAYS>
void XorIntoWay(uint64_t* st, unsigned j, std::span<const uint8_t> bytes) noexcept
{
    size_t i = 0;
    for (; i + 8 <= bytes.size(); i += 8) st[WAYS * (i / 8) + j] ^= ReadLE64(bytes.data() + i);
    for (; i < bytes.size(); ++i) st[WAYS * (i / 8) + j] ^= static_cast<uint64_t>(bytes[i]) << (8 * (i % 8));
}

/** Where a job of CSHAKE256Batch starts: its prototype's state and domain byte. */
struct BatchStart {
    const uint64_t* state;
    uint8_t domain;
};

/**
 * CSHAKE256Batch on WAYS lane-interleaved states, laid out as permute
 * expects. Each step absorbs one block into every state that has a job and
 * permutes them all; a state whose job absorbed its last, padded block gives
 * its output and starts the next job. States without a job are permuted
 * along and ignored. start_of(job) is the job's BatchStart.
 */
template <unsigned WAYS, typename StartOf>
void BatchWays(std::span<const CSHAKE256Job> jobs, KeccakPermutationFn permute, StartOf start_of) noexcept
{
    constexpr size_t RATE{136};
    uint64_t st[WAYS * KECCAK_LANES]{};
    std::array<const CSHAKE256Job*, WAYS> job{};
    std::array<std::span<const uint8_t>, WAYS> left{};
    std::array<uint8_t, WAYS> domain{};
    size_t next = 0;
    unsigned busy = 0;
    const auto start_next = [&](unsigned j) {
        if (next == jobs.size()) {
            job[j] = nullptr;
            return;
        }
        job[j] = &jobs[next++];
        const BatchStart start = start_of(*job[j]);
        for (size_t i = 0; i < KECCAK_LANES; ++i) st[WAYS * i + j] = start.state[i];
        left[j] = job[j]->message;
        domain[j] = start.domain;
        ++busy;
    };
    for (unsigned j = 0; j < WAYS; ++j) start_next(j);
    while (busy != 0) {
        std::array<bool, WAYS> done{};
        for (unsigned j = 0; j < WAYS; ++j) {
            if (job[j] == nullptr) continue;
            if (left[j].size() >= RATE) {
                XorIntoWay<WAYS>(st, j, left[j].first(RATE));
                left[j] = left[j].subspan(RATE);
                continue;
            }
            // The last block: the rest of the message, then pad10*1 as KeccakSponge::Pad has it.
            const size_t n = left[j].size();
            XorIntoWay<WAYS>(st, j, left[j]);
            st[WAYS * (n / 8) + j] ^= static_cast<uint64_t>(domain[j]) << (8 * (n % 8));
            st[WAYS * (RATE / 8 - 1) + j] ^= 0x80ULL << 56;
            done[j] = true;
        }
        permute(st);
        for (unsigned j = 0; j < WAYS; ++j) {
            if (!done[j]) continue;
            for (size_t i = 0; i < 4; ++i) WriteLE64(job[j]->out.data() + 8 * i, st[WAYS * i + j]);
            --busy;
            start_next(j);
        }
    }
    MemoryCleanse(st, sizeof(st));
}

} // namespace

KeccakSponge::KeccakSponge(size_t rate_bytes, uint8_t domain_byte) noexcept
    : m_rate{rate_bytes}, m_domain{domain_byte}
{
    assert(rate_bytes > 0 && rate_bytes < 200 && rate_bytes % 8 == 0);
    std::memset(m_state, 0, sizeof(m_state));
}

KeccakSponge::~KeccakSponge() { MemoryCleanse(m_state, sizeof(m_state)); }

void KeccakSponge::Reset() noexcept
{
    std::memset(m_state, 0, sizeof(m_state));
    m_pos = 0;
    m_squeezing = false;
}

void KeccakSponge::Absorb(std::span<const uint8_t> data) noexcept
{
    assert(!m_squeezing);
    const uint8_t* in = data.data();
    size_t len = data.size();
    if (len == 0) return;
    const KeccakBackend& backend = KeccakActiveBackend();
    const KeccakPermutationFn permute = backend.x1;

    if (m_pos != 0) {
        const size_t take = std::min(len, m_rate - m_pos);
        XorIntoState(m_state, m_pos, in, take);
        m_pos += take;
        in += take;
        len -= take;
        if (m_pos < m_rate) return;
        permute(m_state);
        m_pos = 0;
    }
    const size_t lanes = m_rate / 8;
    if (len >= m_rate) {
        // Whole blocks: state kept in registers across blocks where supported.
        const size_t done = backend.absorb(m_state, lanes, in, len);
        in += done;
        len -= done;
    }
    for (; len >= m_rate; in += m_rate, len -= m_rate) {
        for (size_t i = 0; i < lanes; ++i) m_state[i] ^= ReadLE64(in + 8 * i);
        permute(m_state);
    }
    if (len != 0) {
        XorIntoState(m_state, 0, in, len);
        m_pos = len;
    }
}

void KeccakSponge::Pad() noexcept
{
    // pad10*1: the domain byte carries the suffix bits and the first '1',
    // the last byte of the block gets the final '1'.
    m_state[m_pos >> 3] ^= static_cast<uint64_t>(m_domain) << (8 * (m_pos & 7));
    m_state[(m_rate - 1) >> 3] ^= 0x80ULL << (8 * ((m_rate - 1) & 7));
    KeccakActiveBackend().x1(m_state);
    m_pos = 0;
    m_squeezing = true;
}

void KeccakSponge::Squeeze(std::span<uint8_t> out) noexcept
{
    if (!m_squeezing) Pad();
    uint8_t* ptr = out.data();
    size_t len = out.size();
    while (len != 0) {
        if (m_pos == m_rate) {
            KeccakActiveBackend().x1(m_state);
            m_pos = 0;
        }
        const size_t take = std::min(len, m_rate - m_pos);
        ExtractFromState(m_state, m_pos, ptr, take);
        m_pos += take;
        ptr += take;
        len -= take;
    }
}

CSHAKE::CSHAKE(size_t rate_bytes, std::span<const uint8_t> function_name,
               std::span<const uint8_t> customization) noexcept
    : m_sponge{rate_bytes, static_cast<uint8_t>(function_name.empty() && customization.empty() ? 0x1F : 0x04)}
{
    if (function_name.empty() && customization.empty()) return;

    // bytepad(encode_string(N) || encode_string(S), rate)
    size_t absorbed = 0;
    auto absorb = [&](std::span<const uint8_t> part) {
        m_sponge.Absorb(part);
        absorbed += part.size();
    };
    uint8_t enc[9];
    absorb({enc, LeftEncode(enc, rate_bytes)});
    absorb({enc, LeftEncode(enc, static_cast<uint64_t>(function_name.size()) * 8)});
    absorb(function_name);
    absorb({enc, LeftEncode(enc, static_cast<uint64_t>(customization.size()) * 8)});
    absorb(customization);
    static constexpr uint8_t ZEROS[200]{};
    absorb({ZEROS, (rate_bytes - absorbed % rate_bytes) % rate_bytes});
}

CSHAKE256::CSHAKE256(std::string_view customization) noexcept
    : CSHAKE{136, {}, AsBytes(customization)}
{
}

std::array<uint8_t, 32> Sha3_256(std::span<const uint8_t> data) noexcept
{
    std::array<uint8_t, 32> out;
    SHA3_256{}.Write(data).Finalize(out);
    return out;
}

std::array<uint8_t, 64> Sha3_512(std::span<const uint8_t> data) noexcept
{
    std::array<uint8_t, 64> out;
    SHA3_512{}.Write(data).Finalize(out);
    return out;
}

void Shake128(std::span<uint8_t> out, std::span<const uint8_t> data) noexcept
{
    SHAKE128{}.Write(data).Squeeze(out);
}

void Shake256(std::span<uint8_t> out, std::span<const uint8_t> data) noexcept
{
    SHAKE256{}.Write(data).Squeeze(out);
}

void CSHAKE256Batch(std::span<const CSHAKE256Job> jobs) noexcept
{
    CSHAKE256Batch(jobs, KeccakActiveBackend().simd_states);
}

void CSHAKE256Batch(std::span<const CSHAKE256Job> jobs, unsigned ways) noexcept
{
    // A prototype that something was written to may hold part of a block.
    const auto start_of = [](const CSHAKE256Job& job) {
        const KeccakSponge& sponge = job.prototype->m_sponge;
        assert(sponge.m_pos == 0 && !sponge.m_squeezing);
        return BatchStart{sponge.m_state, sponge.m_domain};
    };
    const KeccakBackend& backend = KeccakActiveBackend();
    if (ways >= 8) return BatchWays<8>(jobs, backend.x8, start_of);
    if (ways >= 4) return BatchWays<4>(jobs, backend.x4, start_of);
    // One state: the sponge, which keeps the state in registers across blocks where the back end can.
    for (const CSHAKE256Job& job : jobs) {
        assert(job.prototype->m_sponge.m_pos == 0 && !job.prototype->m_sponge.m_squeezing);
        CSHAKE256 hasher = *job.prototype;
        hasher.Write(job.message).Squeeze(job.out);
    }
}

} // namespace flow::crypto
