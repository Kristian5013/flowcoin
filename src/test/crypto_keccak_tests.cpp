// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <test/util/framework.h>

#include <crypto/keccak.h>
#include <crypto/keccak_impl.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#ifdef FLOWCOIN_TEST_AVX512_EMULATION
// keccak_avx512.cpp built with portable stand-ins for the AVX-512 intrinsics.
namespace flow::crypto::keccak_detail::avx512_emulated {
void F1600Avx512(uint64_t* st) noexcept;
void F1600x4Avx512(uint64_t* st) noexcept;
void F1600x8Avx512(uint64_t* st) noexcept;
size_t AbsorbAvx512(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept;
} // namespace flow::crypto::keccak_detail::avx512_emulated
#endif

using namespace flow::crypto;

namespace {

/** Straightforward Keccak-p[1600, 24] written directly from FIPS 202, section 3. */
void ReferenceF1600(uint64_t* a)
{
    static constexpr int RHO[25] = {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
                                    25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};
    auto rol = [](uint64_t v, int n) { return n == 0 ? v : (v << n) | (v >> (64 - n)); };

    // Round constants derived from the LFSR of FIPS 202 algorithm 5, rc(t),
    // instead of a copied table. Bit i of r is R[i]; "R = 0 || R" is a left
    // shift, and R[8] feeds back into R[0], R[4], R[5], R[6] (mask 0x71).
    auto rc_bit = [](int t) {
        unsigned r = 0x01;
        for (int i = 0; i < t % 255; ++i) r = ((r << 1) ^ ((r & 0x80) ? 0x71 : 0x00)) & 0xFF;
        return static_cast<int>(r & 1);
    };

    for (int round = 0; round < 24; ++round) {
        uint64_t c[5], b[25];
        for (int x = 0; x < 5; ++x) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; ++x) {
            const uint64_t d = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
            for (int y = 0; y < 5; ++y) a[x + 5 * y] ^= d;
        }
        for (int x = 0; x < 5; ++x) {
            for (int y = 0; y < 5; ++y) b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], RHO[x + 5 * y]);
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        uint64_t rc = 0;
        for (int j = 0; j <= 6; ++j) rc |= static_cast<uint64_t>(rc_bit(j + 7 * round)) << ((1 << j) - 1);
        a[0] ^= rc;
    }
}

/** Check fn (operating on `ways` interleaved states) against the reference on random input. */
bool MatchesReference(KeccakPermutationFn fn, unsigned ways, int iterations, uint64_t seed)
{
    std::mt19937_64 rng{seed};
    std::vector<uint64_t> state(ways * KECCAK_LANES), expected(ways * KECCAK_LANES);
    for (int it = 0; it < iterations; ++it) {
        for (uint64_t& lane : state) lane = rng();
        // Reference: de-interleave, permute each instance, re-interleave.
        for (unsigned j = 0; j < ways; ++j) {
            uint64_t single[KECCAK_LANES];
            for (size_t i = 0; i < KECCAK_LANES; ++i) single[i] = state[ways * i + j];
            ReferenceF1600(single);
            for (size_t i = 0; i < KECCAK_LANES; ++i) expected[ways * i + j] = single[i];
        }
        fn(state.data());
        if (state != expected) return false;
    }
    return true;
}

/**
 * Check an absorb fast path against XOR-then-ReferenceF1600, block by block.
 * Rates 17 and 21 must be handled (every back end has a fast path for them);
 * for other rates the function may decline by returning 0 without touching
 * the state. The input buffer ends exactly at the data, so a masked or
 * vector load past the last block would show up under ASan.
 */
bool AbsorbMatchesReference(KeccakAbsorbFn absorb, uint64_t seed)
{
    std::mt19937_64 rng{seed};
    for (size_t rate_lanes : {17, 21, 9, 18}) {
        const size_t block = 8 * rate_lanes;
        const bool must_handle = rate_lanes == 17 || rate_lanes == 21;
        for (size_t blocks : {0, 1, 2, 3, 7}) {
            for (size_t extra : {size_t{0}, size_t{1}, size_t{8}, block - 1}) {
                const size_t len = blocks * block + extra;
                std::vector<uint8_t> data(len);
                for (uint8_t& byte : data) byte = static_cast<uint8_t>(rng());
                uint64_t state[KECCAK_LANES], expected[KECCAK_LANES];
                for (uint64_t& lane : state) lane = rng();
                std::memcpy(expected, state, sizeof(state));

                const size_t consumed = absorb(state, rate_lanes, data.data(), len);
                if (consumed != 0 || must_handle) {
                    if (consumed != blocks * block) return false;
                    for (size_t b = 0; b < blocks; ++b) {
                        for (size_t i = 0; i < rate_lanes; ++i) {
                            uint64_t word = 0;
                            for (size_t k = 0; k < 8; ++k) {
                                word |= static_cast<uint64_t>(data[b * block + 8 * i + k]) << (8 * k);
                            }
                            expected[i] ^= word;
                        }
                        ReferenceF1600(expected);
                    }
                }
                if (std::memcmp(state, expected, sizeof(state)) != 0) return false;
            }
        }
    }
    return true;
}

} // namespace

FLOW_TEST(keccak, zero_state_known_answer)
{
    // Keccak-f[1600] applied to the all-zero state (Keccak team reference values).
    uint64_t st[KECCAK_LANES] = {};
    ReferenceF1600(st);
    FLOW_CHECK_EQUAL(st[0], 0xF1258F7940E1DDE7ULL);
    FLOW_CHECK_EQUAL(st[1], 0x84D5CCF933C0478AULL);
    FLOW_CHECK_EQUAL(st[2], 0xD598261EA65AA9EEULL);
    FLOW_CHECK_EQUAL(st[3], 0xBD1547306F80494DULL);

    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        uint64_t zero[KECCAK_LANES] = {};
        backend.x1(zero);
        FLOW_CHECK(std::memcmp(zero, st, sizeof(st)) == 0);
    }
}

FLOW_TEST(keccak, all_backends_match_reference)
{
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        const std::string name{backend.name};
        if (!MatchesReference(backend.x1, 1, 2000, 1)) {
            flow::test::ReportFailure(__FILE__, __LINE__, "x1 mismatch in back end " + name);
        }
        if (!MatchesReference(backend.x4, 4, 500, 2)) {
            flow::test::ReportFailure(__FILE__, __LINE__, "x4 mismatch in back end " + name);
        }
        if (!MatchesReference(backend.x8, 8, 250, 3)) {
            flow::test::ReportFailure(__FILE__, __LINE__, "x8 mismatch in back end " + name);
        }
    }
}

FLOW_TEST(keccak, absorb_fast_path_matches_reference)
{
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        if (!AbsorbMatchesReference(backend.absorb, 10)) {
            flow::test::ReportFailure(__FILE__, __LINE__,
                                      "absorb mismatch in back end " + std::string{backend.name});
        }
    }
}

FLOW_TEST(keccak, dispatch_entry_points)
{
    const KeccakBackend& default_backend = KeccakActiveBackend();
    FLOW_CHECK(!KeccakSelectBackend("no-such-backend"));
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        FLOW_CHECK(KeccakSelectBackend(backend.name));
        FLOW_CHECK(KeccakActiveBackend().name == backend.name);
        FLOW_CHECK(MatchesReference(KeccakF1600, 1, 50, 4));
        FLOW_CHECK(MatchesReference(KeccakF1600x4, 4, 20, 5));
        FLOW_CHECK(MatchesReference(KeccakF1600x8, 8, 10, 6));
        // States really permuted in parallel, which callers batch by.
        const unsigned simd_states = backend.name == "avx512" ? 8 : backend.name == "avx2" ? 4 : 1;
        FLOW_CHECK_EQUAL(backend.simd_states, simd_states);
    }
    FLOW_CHECK(KeccakSelectBackend(default_backend.name));
}

#ifdef FLOWCOIN_TEST_AVX512_EMULATION
FLOW_TEST(keccak, avx512_logic_emulated)
{
    namespace emu = keccak_detail::avx512_emulated;
    FLOW_CHECK(MatchesReference(emu::F1600Avx512, 1, 300, 7));
    FLOW_CHECK(MatchesReference(emu::F1600x4Avx512, 4, 100, 8));
    FLOW_CHECK(MatchesReference(emu::F1600x8Avx512, 8, 50, 9));
    FLOW_CHECK(AbsorbMatchesReference(emu::AbsorbAvx512, 11));
}
#endif
