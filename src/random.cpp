// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <random.h>

#include <crypto/chacha20.h>
#include <crypto/cleanse.h>
#include <crypto/cpu_features.h>
#include <crypto/sha3.h>
#include <randomenv.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <new>
#include <thread>
#include <type_traits>

#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#if defined(__linux__) || defined(__APPLE__)
#include <sys/random.h>
#endif

namespace flow {

std::atomic<uint64_t> detail::g_fork_generation{0};

namespace {

using namespace std::chrono_literals;

/** The hash that mixes entropy into the state: cSHAKE256 with the customization "FLC/rng". */
using Hasher = crypto::CSHAKE256;

Hasher NewHasher() noexcept
{
    // Copying a constructed object reuses its absorbed customization block.
    static const Hasher prototype{"FLC/rng"};
    return prototype;
}

/** The process cannot go on without randomness. */
[[noreturn]] void RandFailure() noexcept
{
    std::fputs("FlowCoin: failed to read randomness, aborting\n", stderr);
    std::abort();
}

template <typename T>
void WriteValue(crypto::CSHAKE& hasher, const T& value) noexcept
{
    static_assert(std::is_trivially_copyable_v<T>);
    hasher.Write({reinterpret_cast<const uint8_t*>(&value), sizeof(value)});
}

/** The cycle counter where there is one, otherwise the finest standard clock. */
int64_t GetPerformanceCounter() noexcept
{
#if defined(__x86_64__)
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return static_cast<int64_t>((uint64_t{hi} << 32) | lo);
#else
    return std::chrono::high_resolution_clock::now().time_since_epoch().count();
#endif
}

void SeedTimestamp(Hasher& hasher) noexcept { WriteValue(hasher, GetPerformanceCounter()); }

#if defined(__x86_64__)

bool g_rdrand_supported{false};
bool g_rdseed_supported{false};

void InitHardwareRand() noexcept
{
    g_rdrand_supported = crypto::GetCpuFeatures().rdrand;
    g_rdseed_supported = crypto::GetCpuFeatures().rdseed;
}

/** RDRAND, tried up to ten times: it fails very rarely, and ten failures in a row mean a broken unit. */
uint64_t GetRdRand() noexcept
{
    uint64_t r = 0;
    for (int i = 0; i < 10; ++i) {
        uint8_t ok;
        __asm__ __volatile__("rdrand %0; setc %1" : "=r"(r), "=qm"(ok) : : "cc");
        if (ok) break;
    }
    return r;
}

/**
 * RDSEED, which fails while its entropy source refills: pause and try
 * again. A unit that never succeeds contributes nothing in the end, rather
 * than hanging the process.
 */
uint64_t GetRdSeed() noexcept
{
    uint64_t r = 0;
    for (int i = 0; i < 100'000; ++i) {
        uint8_t ok;
        __asm__ __volatile__("rdseed %0; setc %1" : "=r"(r), "=qm"(ok) : : "cc");
        if (ok) break;
        __asm__ __volatile__("pause");
    }
    return r;
}

#else

void InitHardwareRand() noexcept {}

#endif

/** 64 bits from RDRAND, where the CPU has it. */
void SeedHardwareFast([[maybe_unused]] Hasher& hasher) noexcept
{
#if defined(__x86_64__)
    if (g_rdrand_supported) WriteValue(hasher, GetRdRand());
#endif
}

/**
 * 256 bits from RDSEED, or else from RDRAND. RDRAND words are each the XOR
 * of 1,024 results, so that its generator reseeds in between.
 */
void SeedHardwareSlow([[maybe_unused]] Hasher& hasher) noexcept
{
#if defined(__x86_64__)
    if (g_rdseed_supported) {
        for (int i = 0; i < 4; ++i) WriteValue(hasher, GetRdSeed());
        return;
    }
    if (g_rdrand_supported) {
        for (int i = 0; i < 4; ++i) {
            uint64_t out = 0;
            for (int j = 0; j < 1024; ++j) out ^= GetRdRand();
            WriteValue(hasher, out);
        }
    }
#endif
}

class RNGState
{
public:
    RNGState() noexcept : m_events_hasher{NewEventsHasher()} {}

    /** Add an event and the low 32 bits of the cycle counter (roughly the sub-second part) to the event pool. */
    void AddEvent(uint32_t event_info) noexcept
    {
        std::lock_guard lock{m_events_mutex};
        WriteValue(m_events_hasher, event_info);
        WriteValue(m_events_hasher, static_cast<uint32_t>(GetPerformanceCounter()));
    }

    /** Feed the hash of the event pool into hasher, and start a new pool from that hash. */
    void SeedEvents(Hasher& hasher) noexcept
    {
        std::lock_guard lock{m_events_mutex};
        uint8_t events_hash[32];
        m_events_hasher.Squeeze(events_hash);
        hasher.Write(events_hash);
        m_events_hasher = NewEventsHasher();
        m_events_hasher.Write(events_hash);
        crypto::MemoryCleanse(events_hash, sizeof(events_hash));
    }

    void MakeDeterministic(const std::optional<std::array<uint8_t, 32>>& seed) noexcept
    {
        std::lock_guard lock{m_mutex};
        if (seed) {
            m_deterministic_prng.emplace(*seed);
        } else {
            m_deterministic_prng.reset();
        }
    }

    /**
     * Mix the new entropy in hasher with the state and a counter, write
     * out.size() bytes of output and replace the state. Returns false if
     * the state has not been strongly seeded in this process (its first use,
     * or the first after a fork), unless this call strongly seeds it. In
     * deterministic mode, and with always_use_real_rng false, the output
     * comes from the deterministic generator instead.
     */
    bool MixExtract(std::span<uint8_t> out, Hasher&& hasher, bool strong_seed, bool always_use_real_rng) noexcept
    {
        uint8_t next_state[sizeof(m_state)];
        bool ret;
        {
            std::lock_guard lock{m_mutex};
            const uint64_t generation = detail::g_fork_generation.load(std::memory_order_relaxed);
            if (strong_seed) {
                m_strongly_seeded = true;
                m_seeded_generation = generation;
            }
            ret = m_strongly_seeded && m_seeded_generation == generation;
            hasher.Write(m_state);
            WriteValue(hasher, m_counter);
            ++m_counter;
            hasher.Squeeze(out);
            hasher.Squeeze(next_state);
            std::memcpy(m_state, next_state, sizeof(m_state));
            if (!always_use_real_rng && m_deterministic_prng) [[unlikely]] {
                m_deterministic_prng->Keystream(out);
                ret = true;
            }
        }
        crypto::MemoryCleanse(next_state, sizeof(next_state));
        return ret;
    }

    // Around fork(), so that the child does not inherit a mutex held by another thread.
    void LockForFork() noexcept
    {
        m_events_mutex.lock();
        m_mutex.lock();
    }
    void UnlockAfterFork() noexcept
    {
        m_mutex.unlock();
        m_events_mutex.unlock();
    }

private:
    static Hasher NewEventsHasher() noexcept
    {
        static const Hasher prototype{"FLC/rng/events"};
        return prototype;
    }

    std::mutex m_mutex;
    uint8_t m_state[32]{};
    uint64_t m_counter{0};
    bool m_strongly_seeded{false};
    uint64_t m_seeded_generation{0};
    std::optional<crypto::ChaCha20> m_deterministic_prng;
    std::mutex m_events_mutex;
    Hasher m_events_hasher;
};

RNGState* g_rng_state{nullptr};
void* g_rng_page{nullptr};
size_t g_rng_page_size{0};

void AtForkPrepare() noexcept { g_rng_state->LockForFork(); }
void AtForkParent() noexcept { g_rng_state->UnlockAfterFork(); }
void AtForkChild() noexcept
{
    detail::g_fork_generation.fetch_add(1, std::memory_order_relaxed);
    // Memory locks are not inherited.
    if (g_rng_page != nullptr) mlock(g_rng_page, g_rng_page_size);
    g_rng_state->UnlockAfterFork();
}

/** Memory for the state: pages of its own, locked into RAM and left out of core dumps where the system allows. */
void* AllocateStateMemory(size_t size) noexcept
{
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t len = (size + page - 1) / page * page;
    void* mem = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        alignas(std::max_align_t) static unsigned char fallback[sizeof(RNGState)];
        return fallback;
    }
    // Both are best effort: mlock can exceed RLIMIT_MEMLOCK.
    mlock(mem, len);
#ifdef MADV_DONTDUMP
    madvise(mem, len, MADV_DONTDUMP);
#endif
    g_rng_page = mem;
    g_rng_page_size = len;
    return mem;
}

RNGState& GetRNGState() noexcept
{
    static RNGState* const state = [] {
        InitHardwareRand();
        RNGState* s = new (AllocateStateMemory(sizeof(RNGState))) RNGState();
        g_rng_state = s;
        pthread_atfork(AtForkPrepare, AtForkParent, AtForkChild);
        return s;
    }();
    return *state;
}

/** Fast seeding: the stack pointer, RDRAND and a timestamp. */
void SeedFast(Hasher& hasher) noexcept
{
    // The address of a local commits to the calling thread and call stack.
    uint8_t local;
    const uint8_t* ptr = &local;
    WriteValue(hasher, ptr);
    SeedHardwareFast(hasher);
    SeedTimestamp(hasher);
}

/** Slow seeding: fast seeding, the operating system's RNG, the events, and a timestamp after all of them. */
void SeedSlow(Hasher& hasher, RNGState& rng) noexcept
{
    uint8_t buffer[32];
    SeedFast(hasher);
    GetOSRand(buffer);
    hasher.Write(buffer);
    crypto::MemoryCleanse(buffer, sizeof(buffer));
    rng.SeedEvents(hasher);
    SeedTimestamp(hasher);
}

/** Hash seed with SHA3-512 over and over for dur, mixing timestamps into hasher, then feed the result into hasher. */
void Strengthen(std::span<const uint8_t, 32> seed, std::chrono::steady_clock::duration dur, Hasher& hasher) noexcept
{
    crypto::SHA3_512 inner;
    inner.Write(seed);
    uint8_t buffer[crypto::SHA3_512::OUTPUT_SIZE];
    const auto stop = std::chrono::steady_clock::now() + dur;
    do {
        for (int i = 0; i < 1000; ++i) {
            inner.Finalize(buffer);
            inner.Reset().Write(buffer);
        }
        // The time the hashing took goes into the outer hash.
        SeedTimestamp(hasher);
    } while (std::chrono::steady_clock::now() < stop);
    inner.Finalize(buffer);
    hasher.Write(buffer);
    crypto::MemoryCleanse(buffer, sizeof(buffer));
}

/** Strengthen a value drawn from the state and what hasher holds so far, and feed it into hasher. */
void SeedStrengthen(Hasher& hasher, RNGState& rng, std::chrono::steady_clock::duration dur) noexcept
{
    // Never the deterministic generator: the result stays inside the RNG.
    uint8_t seed[32];
    rng.MixExtract(seed, Hasher{hasher}, false, /*always_use_real_rng=*/true);
    Strengthen(seed, dur, hasher);
    crypto::MemoryCleanse(seed, sizeof(seed));
}

void SeedPeriodic(Hasher& hasher, RNGState& rng) noexcept
{
    SeedFast(hasher);
    SeedTimestamp(hasher);
    rng.SeedEvents(hasher);
    RandAddDynamicEnv(hasher);
    SeedStrengthen(hasher, rng, 10ms);
}

void SeedStartup(Hasher& hasher, RNGState& rng) noexcept
{
    SeedHardwareSlow(hasher);
    SeedSlow(hasher, rng);
    RandAddDynamicEnv(hasher);
    RandAddStaticEnv(hasher);
    SeedStrengthen(hasher, rng, 100ms);
}

enum class RNGLevel {
    FAST,     // GetRandBytes
    SLOW,     // GetStrongRandBytes
    PERIODIC, // RandAddPeriodic
};

void ProcRand(std::span<uint8_t> out, RNGLevel level, bool always_use_real_rng) noexcept
{
    RNGState& rng = GetRNGState();
    Hasher hasher = NewHasher();
    switch (level) {
    case RNGLevel::FAST:
        SeedFast(hasher);
        break;
    case RNGLevel::SLOW:
        SeedSlow(hasher, rng);
        break;
    case RNGLevel::PERIODIC:
        SeedPeriodic(hasher, rng);
        break;
    }
    if (!rng.MixExtract(out, std::move(hasher), false, always_use_real_rng)) {
        // The first use in this process, or the first after a fork(): seed
        // from everything, and replace the output.
        Hasher startup_hasher = NewHasher();
        SeedStartup(startup_hasher, rng);
        rng.MixExtract(out, std::move(startup_hasher), true, always_use_real_rng);
    }
}

} // namespace

void GetOSRand(std::span<uint8_t, 32> out) noexcept
{
    // getentropy fills up to 256 bytes or fails. On Linux it is
    // getrandom(2), which blocks until the kernel's pool has been seeded at
    // boot, and never after that.
    if (getentropy(out.data(), out.size()) != 0) RandFailure();
}

void GetRandBytes(std::span<uint8_t> bytes) noexcept { ProcRand(bytes, RNGLevel::FAST, false); }

void GetStrongRandBytes(std::span<uint8_t> bytes) noexcept { ProcRand(bytes, RNGLevel::SLOW, true); }

void RandAddPeriodic() noexcept { ProcRand({}, RNGLevel::PERIODIC, false); }

void RandAddEvent(uint32_t event_info) noexcept { GetRNGState().AddEvent(event_info); }

void RandomInit() noexcept { ProcRand({}, RNGLevel::FAST, true); }

void MakeRandDeterministicDANGEROUS(const std::optional<std::array<uint8_t, 32>>& seed) noexcept
{
    GetRNGState().MakeDeterministic(seed);
}

bool RandomSanityCheck() noexcept
{
    const int64_t start = GetPerformanceCounter();

    // Every byte of the operating system's output must be nonzero at least
    // once within a bounded number of tries.
    constexpr int MAX_TRIES{1024};
    uint8_t data[32];
    bool overwritten[32]{};
    size_t num_overwritten = 0;
    for (int tries = 0; num_overwritten < sizeof(data) && tries < MAX_TRIES; ++tries) {
        std::memset(data, 0, sizeof(data));
        GetOSRand(data);
        num_overwritten = 0;
        for (size_t i = 0; i < sizeof(data); ++i) {
            overwritten[i] |= data[i] != 0;
            num_overwritten += overwritten[i];
        }
    }
    crypto::MemoryCleanse(data, sizeof(data));
    if (num_overwritten != sizeof(data)) return false;

    // The cycle counter must advance across those calls and a 1 ms sleep.
    std::this_thread::sleep_for(1ms);
    const int64_t stop = GetPerformanceCounter();
    if (stop == start) return false;

    // Both timestamps are entropy too.
    Hasher to_add = NewHasher();
    WriteValue(to_add, start);
    WriteValue(to_add, stop);
    GetRNGState().MixExtract({}, std::move(to_add), false, true);
    return true;
}

std::string RandomSourcesToString()
{
    GetRNGState(); // detects the hardware RNG
    std::string s{"getentropy"};
#if defined(__x86_64__)
    if (g_rdrand_supported) s += " rdrand";
    if (g_rdseed_supported) s += " rdseed";
    s += " rdtsc";
#else
    s += " high_resolution_clock";
#endif
    return s;
}

FastRandomContext::FastRandomContext(bool deterministic) noexcept
    : m_requires_seed{!deterministic}, m_follows_rng{!deterministic}
{
}

FastRandomContext::FastRandomContext(std::span<const uint8_t, SEED_SIZE> seed) noexcept
    : m_requires_seed{false}, m_follows_rng{false}
{
    std::memcpy(m_key, seed.data(), KEY_SIZE);
}

FastRandomContext::~FastRandomContext()
{
    crypto::MemoryCleanse(m_key, sizeof(m_key));
    crypto::MemoryCleanse(m_buffer, sizeof(m_buffer));
    crypto::MemoryCleanse(&m_bitbuf, sizeof(m_bitbuf));
}

void FastRandomContext::Reseed(std::span<const uint8_t, SEED_SIZE> seed) noexcept
{
    std::memcpy(m_key, seed.data(), KEY_SIZE);
    crypto::MemoryCleanse(m_buffer, sizeof(m_buffer));
    m_pos = BUFFER_SIZE;
    m_bitbuf = 0;
    m_bitbuf_size = 0;
    m_requires_seed = false;
    m_follows_rng = false;
}

void FastRandomContext::RandomSeed() noexcept
{
    m_fork_generation = detail::g_fork_generation.load(std::memory_order_relaxed);
    GetRandBytes(m_key);
    crypto::MemoryCleanse(m_buffer, sizeof(m_buffer));
    m_pos = BUFFER_SIZE;
    m_bitbuf = 0;
    m_bitbuf_size = 0;
    m_requires_seed = false;
}

void FastRandomContext::Refill() noexcept
{
    crypto::ChaCha20 chacha20{m_key};
    chacha20.Keystream(m_buffer);
    std::memcpy(m_key, m_buffer, KEY_SIZE);
    std::memset(m_buffer, 0, KEY_SIZE);
    m_pos = KEY_SIZE;
}

void FastRandomContext::FillRandSlow(std::span<uint8_t> out) noexcept
{
    if (NeedsSeed()) RandomSeed();
    while (!out.empty()) {
        if (m_pos == BUFFER_SIZE) Refill();
        const size_t n = std::min(out.size(), BUFFER_SIZE - m_pos);
        std::memcpy(out.data(), m_buffer + m_pos, n);
        std::memset(m_buffer + m_pos, 0, n);
        m_pos += n;
        out = out.subspan(n);
    }
}

} // namespace flow
