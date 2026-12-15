// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// RNG tests (random.h). The output of the global RNG cannot be predicted,
// so its tests check what can be checked: that outputs differ, also across
// threads and fork(), that deterministic mode gives exactly the ChaCha20
// keystream, and that seeding does its work. FastRandomContext with a seed
// is deterministic and is checked against a reference built on the RFC 8439
// block function of test/util/chacha20poly1305_reference.h.

#include <test/util/chacha20poly1305_reference.h>
#include <test/util/framework.h>

#include <crypto/common.h>
#include <crypto/cpu_features.h>
#include <crypto/sha3.h>
#include <random.h>
#include <randomenv.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <new>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace flow;

namespace {

using Bytes = std::vector<uint8_t>;
using Seed = std::array<uint8_t, 32>;

Seed MakeSeed(uint8_t first)
{
    Seed seed;
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(first + i);
    return seed;
}

bool AllZero(std::span<const uint8_t> bytes)
{
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; });
}

/**
 * The output stream of FastRandomContext with this seed, built from the RFC
 * 8439 block function: 512 bytes of keystream under the key (nonce and
 * counter zero), of which the first 32 are the next key and the other 480
 * are output.
 */
Bytes ReferenceStream(const Seed& seed, size_t len)
{
    constexpr std::array<uint8_t, 12> NONCE{};
    Seed key = seed;
    Bytes out;
    while (out.size() < len) {
        const Bytes block = test::ref::ChaCha20Stream(key, NONCE, 0, 512);
        std::copy(block.begin(), block.begin() + 32, key.begin());
        out.insert(out.end(), block.begin() + 32, block.end());
    }
    out.resize(len);
    return out;
}

/** The key of FastRandomContext with this seed after the given number of refills: the seed after none. */
Seed ReferenceKey(const Seed& seed, size_t refills)
{
    constexpr std::array<uint8_t, 12> NONCE{};
    Seed key = seed;
    for (size_t i = 0; i < refills; ++i) {
        const Bytes block = test::ref::ChaCha20Stream(key, NONCE, 0, 32);
        std::copy(block.begin(), block.end(), key.begin());
    }
    return key;
}

/** RandBits on top of a byte stream, as random.h specifies it. */
class ReferenceBits
{
public:
    explicit ReferenceBits(Bytes stream) : m_stream{std::move(stream)} {}

    uint64_t Rand64()
    {
        if (m_pos + 8 > m_stream.size()) std::abort();
        const uint64_t v = crypto::ReadLE64(m_stream.data() + m_pos);
        m_pos += 8;
        return v;
    }

    uint64_t RandBits(int bits)
    {
        if (bits == 0) return 0;
        if (bits > 32) return Rand64() >> (64 - bits);
        if (m_bitbuf_size < bits) {
            m_bitbuf = Rand64();
            m_bitbuf_size = 64;
        }
        const uint64_t ret = m_bitbuf & (~uint64_t{0} >> (64 - bits));
        m_bitbuf >>= bits;
        m_bitbuf_size -= bits;
        return ret;
    }

private:
    Bytes m_stream;
    size_t m_pos{0};
    uint64_t m_bitbuf{0};
    int m_bitbuf_size{0};
};

/** Chi-squared statistic of counts against a uniform distribution. */
double ChiSquared(const std::vector<uint64_t>& counts)
{
    uint64_t total = 0;
    for (const uint64_t c : counts) total += c;
    const double expected = static_cast<double>(total) / static_cast<double>(counts.size());
    double chi2 = 0;
    for (const uint64_t c : counts) {
        const double d = static_cast<double>(c) - expected;
        chi2 += d * d / expected;
    }
    return chi2;
}

/** Write all of data to a file descriptor. */
bool WriteAll(int fd, std::span<const uint8_t> data)
{
    while (!data.empty()) {
        const ssize_t n = write(fd, data.data(), data.size());
        if (n <= 0) return false;
        data = data.subspan(static_cast<size_t>(n));
    }
    return true;
}

bool ReadAll(int fd, std::span<uint8_t> data)
{
    while (!data.empty()) {
        const ssize_t n = read(fd, data.data(), data.size());
        if (n <= 0) return false;
        data = data.subspan(static_cast<size_t>(n));
    }
    return true;
}

/** How many kB this process has locked into RAM (VmLck in /proc/self/status), or -1. */
long LockedKiB()
{
    std::ifstream status{"/proc/self/status"};
    for (std::string line; std::getline(status, line);) {
        if (line.starts_with("VmLck:")) return std::stol(line.substr(6));
    }
    return -1;
}

/** Whether mlock locks memory here: RLIMIT_MEMLOCK may not allow it, and AddressSanitizer ignores it. */
bool MlockWorks()
{
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* mem = mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;
    const long before = LockedKiB();
    const bool works = mlock(mem, page) == 0 && LockedKiB() > before;
    munmap(mem, page);
    return works;
}

/**
 * Whether a writable mapping of this process is left out of core dumps and,
 * where mlock works, locked into RAM: the page of the RNG state. It reads
 * the VmFlags of /proc/self/smaps (proc(5)), so it is true without checking
 * anything where there is none.
 */
bool StateMemoryProtected()
{
    std::ifstream smaps{"/proc/self/smaps"};
    if (!smaps) return true;
    const bool can_lock = MlockWorks();
    for (std::string line; std::getline(smaps, line);) {
        if (!line.starts_with("VmFlags:")) continue;
        std::istringstream words{line.substr(8)};
        std::set<std::string> flags;
        for (std::string flag; words >> flag;) flags.insert(flag);
        if (flags.contains("wr") && flags.contains("dd") && (!can_lock || flags.contains("lo"))) return true;
    }
    return false;
}

} // namespace

FLOW_TEST(random, os_rand_and_sanity_check)
{
    FLOW_CHECK(RandomSanityCheck());
    std::array<uint8_t, 32> a, b;
    GetOSRand(a);
    GetOSRand(b);
    FLOW_CHECK(a != b);
    FLOW_CHECK(!AllZero(a) && !AllZero(b));
}

FLOW_TEST(random, outputs_differ)
{
    std::set<Bytes> seen;
    for (int i = 0; i < 2000; ++i) {
        Bytes fast(32), strong(32);
        GetRandBytes(fast);
        GetStrongRandBytes(strong);
        seen.insert(fast);
        seen.insert(strong);
    }
    FLOW_CHECK_EQUAL(seen.size(), size_t{4000});

    // Any length, the whole output written.
    for (const size_t len : {size_t{0}, size_t{1}, size_t{31}, size_t{33}, size_t{64}, size_t{136}, size_t{137},
                             size_t{300}, size_t{10000}}) {
        Bytes a(len), b(len);
        GetRandBytes(a);
        GetStrongRandBytes(b);
        if (len >= 16) {
            FLOW_CHECK(!AllZero(a) && !AllZero(b));
            FLOW_CHECK(a != b);
            // Neither half is left untouched.
            FLOW_CHECK(!AllZero(std::span{a}.subspan(len / 2)) && !AllZero(std::span{b}.subspan(len / 2)));
        }
    }
}

FLOW_TEST(random, deterministic_mode)
{
    const Seed seed = MakeSeed(0x10);
    const Bytes keystream = test::ref::ChaCha20Stream(seed, std::array<uint8_t, 12>{}, 0, 200);

    MakeRandDeterministicDANGEROUS(seed);
    Bytes a(40), b(24);
    GetRandBytes(a);
    GetRandBytes(b);
    FLOW_CHECK(a == Bytes(keystream.begin(), keystream.begin() + 40));
    FLOW_CHECK(b == Bytes(keystream.begin() + 40, keystream.begin() + 64));

    // Mixing in entropy takes no output, and strong randomness stays real.
    RandAddPeriodic();
    RandAddEvent(7);
    Bytes strong(32);
    GetStrongRandBytes(strong);
    FLOW_CHECK(strong != Bytes(keystream.begin() + 64, keystream.begin() + 96));

    // A FastRandomContext seeds itself with the next 32 bytes.
    FastRandomContext seeded;
    const uint64_t first = seeded.Rand64();
    const Seed next_seed = [&] {
        Seed s;
        std::copy(keystream.begin() + 64, keystream.begin() + 96, s.begin());
        return s;
    }();
    FastRandomContext expected{next_seed};
    FLOW_CHECK_EQUAL(first, expected.Rand64());

    // The same seed starts the same stream again; std::nullopt ends the mode.
    MakeRandDeterministicDANGEROUS(seed);
    Bytes again(64);
    GetRandBytes(again);
    FLOW_CHECK(again == Bytes(keystream.begin(), keystream.begin() + 64));
    MakeRandDeterministicDANGEROUS(std::nullopt);
    Bytes real(64);
    GetRandBytes(real);
    FLOW_CHECK(real != Bytes(keystream.begin() + 64, keystream.begin() + 128));
}

FLOW_TEST(random, fast_context_matches_reference)
{
    const Seed seed = MakeSeed(0x80);
    const Bytes stream = ReferenceStream(seed, 250000);

    // Pieces of every size from 0 to 700 bytes, across many refills.
    FastRandomContext ctx{seed};
    Bytes out;
    for (size_t piece = 0; out.size() + piece <= stream.size() && piece <= 700; ++piece) {
        const Bytes part = ctx.RandBytes(piece);
        out.insert(out.end(), part.begin(), part.end());
    }
    FLOW_CHECK(out == Bytes(stream.begin(), stream.begin() + out.size()));

    // Rand64 reads the stream eight bytes at a time, across refills too.
    FastRandomContext words{seed};
    bool words_match = true;
    for (size_t i = 0; i + 8 <= 4000; i += 8) {
        words_match = words_match && words.Rand64() == crypto::ReadLE64(stream.data() + i);
    }
    FLOW_CHECK(words_match);

    // FillRand and Rand64 interleaved, at odd offsets.
    FastRandomContext mixed{seed};
    size_t pos = 0;
    bool mixed_match = true;
    for (int round = 0; round < 300; ++round) {
        const size_t skip = static_cast<size_t>(round % 13);
        const Bytes part = mixed.RandBytes(skip);
        mixed_match = mixed_match && std::equal(part.begin(), part.end(), stream.begin() + pos);
        pos += skip;
        mixed_match = mixed_match && mixed.Rand64() == crypto::ReadLE64(stream.data() + pos);
        pos += 8;
    }
    FLOW_CHECK(mixed_match);

    // RandBits, Rand32 and RandBool take bits from a buffered Rand64 value.
    FastRandomContext bits{seed};
    ReferenceBits reference{stream};
    bool bits_match = true;
    for (int i = 0; i < 3000; ++i) {
        const int n = (i * 7) % 65;
        bits_match = bits_match && bits.RandBits(n) == reference.RandBits(n);
        bits_match = bits_match && bits.Rand32() == reference.RandBits(32);
        bits_match = bits_match && bits.RandBool() == (reference.RandBits(1) != 0);
    }
    FLOW_CHECK(bits_match);

    // The deterministic default is a seed of zeros; Reseed starts over.
    FastRandomContext zeros{true};
    FLOW_CHECK(zeros.RandBytes(1000) == ReferenceStream(Seed{}, 1000));
    zeros.Reseed(seed);
    FLOW_CHECK(zeros.RandBytes(1000) == Bytes(stream.begin(), stream.begin() + 1000));
    // That includes the bit buffer.
    FastRandomContext reseeded{seed}, fresh{seed};
    (void)reseeded.RandBits(3);
    reseeded.Reseed(seed);
    FLOW_CHECK_EQUAL(reseeded.RandBits(20), fresh.RandBits(20));

    // Without a seed, two contexts give different streams.
    FastRandomContext x, y;
    FLOW_CHECK(x.RandBytes(64) != y.RandBytes(64));
}

FLOW_TEST(random, fast_context_erases_output)
{
    // Fast key erasure: the object's memory holds no output it has handed
    // out and no earlier key, only the current key and the output still to
    // come. Finding the latter shows that the search looks in the right place.
    const Seed seed = MakeSeed(0x66);
    const Bytes stream = ReferenceStream(seed, 3000);
    alignas(FastRandomContext) std::array<uint8_t, sizeof(FastRandomContext)> memory{};
    auto* ctx = new (memory.data()) FastRandomContext{seed};
    const auto occurrences = [&](std::span<const uint8_t> needle) {
        size_t n = 0;
        for (auto it = memory.begin();
             (it = std::search(it, memory.end(), needle.begin(), needle.end())) != memory.end(); ++it) {
            ++n;
        }
        return n;
    };
    bool ok = true;
    size_t drawn = 0, refills = 0;
    // 480 bytes of output per refill; the fourth piece ends one exactly.
    for (const size_t n : {1, 7, 100, 372, 8, 500, 3, 900}) {
        (void)ctx->RandBytes(n);
        drawn += n;
        refills = (drawn + 479) / 480;
        for (size_t i = 0; i + 8 <= drawn; ++i) ok = ok && occurrences(std::span{stream}.subspan(i, 8)) == 0;
        for (size_t k = 0; k < refills; ++k) ok = ok && occurrences(ReferenceKey(seed, k)) == 0;
        ok = ok && occurrences(ReferenceKey(seed, refills)) == 1;
        const size_t ahead = refills * 480 - drawn;
        if (ahead >= 8) ok = ok && occurrences(std::span{stream}.subspan(drawn, ahead)) == 1;
    }
    // Reseed drops the key and the output still to come (29 bytes here).
    const size_t ahead = refills * 480 - drawn;
    FLOW_CHECK_EQUAL(ahead, size_t{29});
    ctx->Reseed(MakeSeed(0x77));
    ok = ok && occurrences(ReferenceKey(seed, refills)) == 0;
    ok = ok && occurrences(std::span{stream}.subspan(drawn, ahead)) == 0;
    ctx->~FastRandomContext();
    FLOW_CHECK(ok);
}

FLOW_TEST(random, range_and_bits)
{
    FastRandomContext ctx{MakeSeed(0x33)};
    bool ok = true;
    for (int i = 0; i < 1000; ++i) {
        ok = ok && ctx.RandRange(1) == 0 && ctx.RandRange(uint64_t{1}) == 0;
        ok = ok && ctx.RandBits(0) == 0;
        for (int bits = 1; bits < 64; ++bits) ok = ok && ctx.RandBits(bits) < (uint64_t{1} << bits);
        for (const uint64_t range : {uint64_t{2}, uint64_t{3}, uint64_t{1000}, (uint64_t{1} << 32) + 1,
                                     (uint64_t{1} << 63) + 1, ~uint64_t{0}}) {
            ok = ok && ctx.RandRange(range) < range;
        }
        const int r = ctx.RandRange(17);
        ok = ok && r >= 0 && r < 17;
        const uint8_t small = ctx.RandRange(uint8_t{200});
        ok = ok && small < 200;
    }
    FLOW_CHECK(ok);

    // Uniformity, with a fixed seed so the result is the same every run.
    // For 5 and 9 degrees of freedom, chi-squared exceeds 30 with
    // probability below 2e-5 and 4e-4.
    for (const uint64_t range : {uint64_t{6}, uint64_t{10}}) {
        std::vector<uint64_t> counts(range);
        for (int i = 0; i < 60000; ++i) ++counts[ctx.RandRange(range)];
        FLOW_CHECK(ChiSquared(counts) < 30.0);
    }
    std::vector<uint64_t> coin(2);
    for (int i = 0; i < 60000; ++i) ++coin[ctx.RandBool()];
    FLOW_CHECK(ChiSquared(coin) < 30.0);
    // The top and bottom bits of 64-bit draws.
    std::vector<uint64_t> top(4), bottom(4);
    for (int i = 0; i < 60000; ++i) {
        const uint64_t v = ctx.Rand64();
        ++top[v >> 62];
        ++bottom[v & 3];
    }
    FLOW_CHECK(ChiSquared(top) < 30.0 && ChiSquared(bottom) < 30.0);
}

FLOW_TEST(random, shuffle)
{
    // All six orders of three elements, equally often.
    FastRandomContext ctx{MakeSeed(0x44)};
    std::vector<uint64_t> counts(6);
    for (int i = 0; i < 60000; ++i) {
        std::array<int, 3> v{0, 1, 2};
        std::shuffle(v.begin(), v.end(), ctx);
        ++counts[static_cast<size_t>(v[0] * 2 + (v[1] > v[2] ? 1 : 0))];
    }
    FLOW_CHECK(ChiSquared(counts) < 30.0);
}

FLOW_TEST(random, fork)
{
    // State the parent and child share at the fork: the seeded global RNG,
    // a seeded FastRandomContext with buffered output, and a deterministic one.
    Bytes warm(32);
    GetRandBytes(warm);
    FastRandomContext ctx;
    (void)ctx.Rand64();
    FastRandomContext fixed{MakeSeed(0x55)};
    (void)fixed.Rand64();

    auto draw = [&](std::chrono::milliseconds& first_call) {
        Bytes out(32);
        const auto start = std::chrono::steady_clock::now();
        GetRandBytes(out);
        first_call = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
        Bytes strong(32);
        GetStrongRandBytes(strong);
        out.insert(out.end(), strong.begin(), strong.end());
        for (int i = 0; i < 4; ++i) {
            const uint64_t v = ctx.Rand64();
            out.insert(out.end(), reinterpret_cast<const uint8_t*>(&v), reinterpret_cast<const uint8_t*>(&v) + 8);
        }
        for (int i = 0; i < 4; ++i) {
            const uint64_t v = fixed.Rand64();
            out.insert(out.end(), reinterpret_cast<const uint8_t*>(&v), reinterpret_cast<const uint8_t*>(&v) + 8);
        }
        const int64_t ms = first_call.count();
        out.insert(out.end(), reinterpret_cast<const uint8_t*>(&ms), reinterpret_cast<const uint8_t*>(&ms) + 8);
        return out; // 32 global + 32 strong + 32 context + 32 deterministic + 8 time
    };

    int fds[2];
    FLOW_CHECK(pipe(fds) == 0);
    const pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        // Memory locks are not inherited: the child must lock the page again.
        const uint8_t memory_protected = StateMemoryProtected() ? 1 : 0;
        std::chrono::milliseconds first_call{};
        Bytes out = draw(first_call);
        out.push_back(memory_protected);
        _exit(WriteAll(fds[1], out) ? 0 : 1);
    }
    close(fds[1]);
    FLOW_CHECK(pid > 0);
    std::chrono::milliseconds parent_first_call{};
    const Bytes parent = draw(parent_first_call);
    Bytes child(parent.size() + 1);
    FLOW_CHECK(ReadAll(fds[0], child));
    close(fds[0]);
    int status = 0;
    FLOW_CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    const auto part = [](const Bytes& b, size_t i) { return Bytes(b.begin() + 32 * i, b.begin() + 32 * (i + 1)); };
    FLOW_CHECK(part(parent, 0) != part(child, 0));  // the global RNG
    FLOW_CHECK(part(parent, 1) != part(child, 1));  // strong randomness
    FLOW_CHECK(part(parent, 2) != part(child, 2));  // the seeded context reseeded in the child
    FLOW_CHECK(part(parent, 3) == part(child, 3));  // the deterministic context did not
    // The child's first draw seeded the RNG from everything, with 100 ms of strengthening.
    const int64_t child_ms = static_cast<int64_t>(crypto::ReadLE64(child.data() + 128));
    FLOW_CHECK(child_ms >= 100);
    FLOW_CHECK_EQUAL(child.back(), uint8_t{1}); // the state's page is locked in the child too
}

FLOW_TEST(random, state_memory)
{
    // The state's page is locked into RAM and left out of core dumps.
    RandomInit();
    FLOW_CHECK(StateMemoryProtected());
}

FLOW_TEST(random, threads)
{
    constexpr int THREADS{8};
    constexpr int DRAWS{1000};
    std::vector<std::vector<Bytes>> results(THREADS);
    std::vector<std::thread> threads;
    for (int t = 0; t < THREADS; ++t) {
        threads.emplace_back([&results, t] {
            FastRandomContext own;
            for (int i = 0; i < DRAWS; ++i) {
                Bytes a(16), b(16);
                GetRandBytes(a);
                if (i % 10 == 0) GetStrongRandBytes(b);
                else own.FillRand(b);
                results[static_cast<size_t>(t)].push_back(a);
                results[static_cast<size_t>(t)].push_back(b);
                if (i % 100 == 0) RandAddEvent(static_cast<uint32_t>(t * DRAWS + i));
            }
        });
    }
    for (std::thread& thread : threads) thread.join();
    std::set<Bytes> seen;
    for (const auto& r : results) seen.insert(r.begin(), r.end());
    FLOW_CHECK_EQUAL(seen.size(), size_t{2 * THREADS * DRAWS});
}

FLOW_TEST(random, periodic_and_events)
{
    for (uint32_t i = 0; i < 10000; ++i) RandAddEvent(i);
    const auto start = std::chrono::steady_clock::now();
    RandAddPeriodic();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    FLOW_CHECK(elapsed >= std::chrono::milliseconds{10}); // the strengthening
    Bytes a(32), b(32);
    GetStrongRandBytes(a);
    GetRandBytes(b);
    FLOW_CHECK(a != b && !AllZero(a) && !AllZero(b));
}

FLOW_TEST(random, environment)
{
    const crypto::CSHAKE256 empty{"FLC/test"};
    auto digest = [](crypto::CSHAKE256 h) {
        Bytes out(32);
        h.Squeeze(out);
        return out;
    };
    crypto::CSHAKE256 with_static = empty;
    RandAddStaticEnv(with_static);
    FLOW_CHECK(digest(with_static) != digest(empty));

    // Clocks advance, so two snapshots of the changing data differ.
    crypto::CSHAKE256 first = empty, second = empty;
    RandAddDynamicEnv(first);
    std::this_thread::sleep_for(std::chrono::milliseconds{1});
    RandAddDynamicEnv(second);
    FLOW_CHECK(digest(first) != digest(second));
}

FLOW_TEST(random, sources)
{
    const std::string sources = RandomSourcesToString();
    FLOW_CHECK(sources.starts_with("getentropy"));
    FLOW_CHECK_EQUAL(sources.find("rdrand") != std::string::npos, crypto::GetCpuFeatures().rdrand);
    FLOW_CHECK_EQUAL(sources.find("rdseed") != std::string::npos, crypto::GetCpuFeatures().rdseed);
}
