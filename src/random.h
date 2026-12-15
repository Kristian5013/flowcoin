// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Random numbers, after the design of Bitcoin Core's random.h.
//
// One global 256-bit RNG state serves all randomness that matters. The
// functions below mix new entropy into it, and most of them take output
// from it:
//
// - GetRandBytes, and with it the seeding of FastRandomContext, does fast
//   seeding. It mixes in the stack pointer (which commits to the calling
//   thread and call stack), a timestamp from the cycle counter, and 64 bits
//   from RDRAND where the CPU has it. These sources cost little. They guard
//   against a virtual machine whose memory was restored or copied, so that
//   several systems go on from the same RNG state.
// - GetStrongRandBytes does slow seeding: all of the above, 32 bytes from
//   the operating system (the process aborts if they cannot be read), the
//   events collected by RandAddEvent, and another timestamp, which also
//   times the other sources.
// - RandAddPeriodic, which the node calls once a minute: fast seeding, a
//   timestamp, the events, environment data that changes over time
//   (clocks, resource usage, kernel statistics), then 10 ms of
//   strengthening.
// - The first use in a process, and the first use in the child after a
//   fork(), seed from everything: 256 bits from RDSEED (or RDRAND), slow
//   seeding, changing and static environment data (operating system, CPU,
//   network interfaces, environment variables, system files), then 100 ms
//   of strengthening.
//
// Mixing: cSHAKE256 with the customization string "FLC/rng" absorbs the
// new entropy, the state and a counter. Its output is the requested bytes
// followed by the next state. The old state cannot be computed from the
// new one, so a state that leaks reveals no earlier output. Strengthening
// hashes a value drawn from the state with SHA3-512 over and over for the
// given time, mixing in the cycle counter after every thousand hashes:
// whoever tries to guess a weakly seeded state must redo that work for
// every guess.
//
// The state lives in a memory page of its own, locked into RAM and, on
// Linux, left out of core dumps.
//
// For tests, MakeRandDeterministicDANGEROUS makes every function except
// GetStrongRandBytes return ChaCha20 keystream under a fixed seed.

#ifndef FLOWCOIN_RANDOM_H
#define FLOWCOIN_RANDOM_H

#include <crypto/common.h>

#include <array>
#include <atomic>
#include <bit>
#include <cassert>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace flow {

/**
 * Random bytes after fast seeding: well under a microsecond for 32 bytes.
 * For long-term secrets such as keys, use GetStrongRandBytes.
 */
void GetRandBytes(std::span<uint8_t> bytes) noexcept;

/**
 * Random bytes after slow seeding, with fresh entropy from the operating
 * system: for keys and other long-term secrets. About a microsecond.
 */
void GetStrongRandBytes(std::span<uint8_t> bytes) noexcept;

/** Mix in environment data and strengthen the state; about 10 ms. For the node's scheduler, once a minute. */
void RandAddPeriodic() noexcept;

/**
 * Mix an event into the RNG, with a timestamp: a hash of a network message,
 * for example. Cheap; the events enter the state at the next slow seeding.
 */
void RandAddEvent(uint32_t event_info) noexcept;

/** Seed the RNG now (about 100 ms) instead of at its first use. */
void RandomInit() noexcept;

/**
 * Check that the operating system's RNG overwrites all of its output
 * buffer and that the cycle counter advances. Says nothing about the
 * quality of either.
 */
bool RandomSanityCheck() noexcept;

/**
 * 32 bytes from the operating system's RNG (getentropy, which is getrandom
 * on Linux). Aborts the process if they cannot be read. Not for use
 * outside the RNG and its tests: use GetStrongRandBytes.
 */
void GetOSRand(std::span<uint8_t, 32> out) noexcept;

/** The entropy sources in use on this machine, for logs: "getentropy rdrand rdseed rdtsc". */
std::string RandomSourcesToString();

/**
 * Tests only: from now on, GetRandBytes, RandAddPeriodic and the seeding
 * of FastRandomContext produce the ChaCha20 keystream under seed (nonce
 * and counter zero) instead of real randomness; GetStrongRandBytes is not
 * affected. std::nullopt switches back to real randomness.
 */
void MakeRandDeterministicDANGEROUS(const std::optional<std::array<uint8_t, 32>>& seed) noexcept;

namespace detail {
/** Incremented in the child process after every fork(). */
extern std::atomic<uint64_t> g_fork_generation;
} // namespace detail

/**
 * A fast random number generator for values that must be unpredictable but
 * need not stay secret for long: salts, nonces, shuffles, timers. Not
 * thread-safe; give each thread or object its own.
 *
 * It is ChaCha20 with fast key erasure. The keystream under the current key
 * (nonce and counter zero) is produced 512 bytes at a time; the first 32
 * bytes become the next key, the other 480 are handed out in order and
 * wiped as they go. Whoever reads the object's memory learns nothing about
 * what it returned before.
 *
 * A default-constructed context seeds itself from GetRandBytes on first
 * use and again when it finds itself in the child of a fork(). One with a
 * given seed, or with deterministic set (a seed of zeros), is
 * deterministic: its output is a function of the seed alone.
 */
class FastRandomContext
{
public:
    using result_type = uint64_t;
    static constexpr size_t SEED_SIZE{32};

    explicit FastRandomContext(bool deterministic = false) noexcept;
    explicit FastRandomContext(std::span<const uint8_t, SEED_SIZE> seed) noexcept;
    ~FastRandomContext();
    FastRandomContext(const FastRandomContext&) = delete;
    FastRandomContext& operator=(const FastRandomContext&) = delete;

    /** Start over, deterministically, from seed. */
    void Reseed(std::span<const uint8_t, SEED_SIZE> seed) noexcept;

    /** The next out.size() bytes of the output stream. */
    void FillRand(std::span<uint8_t> out) noexcept
    {
        if (out.empty()) return; // out.data() may be null, which memcpy must not get
        // The first comparison is redundant, but it lets the compiler drop
        // this path for sizes known to exceed the buffer.
        if (out.size() <= BUFFER_SIZE && out.size() <= BUFFER_SIZE - m_pos && !NeedsSeed()) [[likely]] {
            std::memcpy(out.data(), m_buffer + m_pos, out.size());
            std::memset(m_buffer + m_pos, 0, out.size());
            m_pos += out.size();
            return;
        }
        FillRandSlow(out);
    }

    std::vector<uint8_t> RandBytes(size_t len)
    {
        std::vector<uint8_t> out(len);
        FillRand(out);
        return out;
    }

    /** The next 8 bytes of the output stream, as a little-endian number. */
    uint64_t Rand64() noexcept
    {
        uint8_t bytes[8];
        FillRand(bytes);
        return crypto::ReadLE64(bytes);
    }

    /**
     * A uniformly random number of the given number of bits (0 to 64). Up
     * to 32 bits are taken from a buffered Rand64 value, lowest bits first;
     * more are the top bits of a fresh one.
     */
    uint64_t RandBits(int bits) noexcept
    {
        assert(bits >= 0 && bits <= 64);
        if (bits == 0) return 0;
        if (bits > 32) return Rand64() >> (64 - bits);
        if (m_bitbuf_size < bits || NeedsSeed()) [[unlikely]] {
            m_bitbuf = Rand64();
            m_bitbuf_size = 64;
        }
        const uint64_t ret = m_bitbuf & (~uint64_t{0} >> (64 - bits));
        m_bitbuf >>= bits;
        m_bitbuf_size -= bits;
        return ret;
    }

    uint32_t Rand32() noexcept { return static_cast<uint32_t>(RandBits(32)); }
    bool RandBool() noexcept { return RandBits(1) != 0; }

    /** A uniformly random integer in [0, range), range > 0, by rejection: fewer than two draws on average. */
    template <std::integral I>
    I RandRange(I range) noexcept
    {
        assert(range > 0);
        const uint64_t max = static_cast<uint64_t>(range) - 1;
        if (max == 0) return 0;
        const int bits = std::bit_width(max);
        while (true) {
            const uint64_t r = RandBits(bits);
            if (r <= max) return static_cast<I>(r);
        }
    }

    // UniformRandomBitGenerator, for std::shuffle and the distributions of <random>.
    static constexpr uint64_t min() noexcept { return 0; }
    static constexpr uint64_t max() noexcept { return ~uint64_t{0}; }
    uint64_t operator()() noexcept { return Rand64(); }

private:
    static constexpr size_t BUFFER_SIZE{512};
    static constexpr size_t KEY_SIZE{32};

    bool NeedsSeed() const noexcept
    {
        return m_requires_seed ||
               (m_follows_rng && m_fork_generation != detail::g_fork_generation.load(std::memory_order_relaxed));
    }
    void FillRandSlow(std::span<uint8_t> out) noexcept;
    void RandomSeed() noexcept;
    void Refill() noexcept;

    uint8_t m_key[KEY_SIZE]{};
    uint8_t m_buffer[BUFFER_SIZE]{};
    size_t m_pos{BUFFER_SIZE}; // m_buffer[m_pos ..] is not handed out yet
    uint64_t m_bitbuf{0};
    int m_bitbuf_size{0};
    bool m_requires_seed;
    bool m_follows_rng; // seeded from GetRandBytes, so reseeded after a fork()
    uint64_t m_fork_generation{0};
};

} // namespace flow

#endif // FLOWCOIN_RANDOM_H
