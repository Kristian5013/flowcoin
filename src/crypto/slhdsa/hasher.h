// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal: the tweakable hash functions F, H, PRF and T_l (FIPS 205
// section 11.1, SHAKE instantiation), several inputs at a time.
//
// Nearly all of the work in SLH-DSA is F, H and PRF, which hash at most 80
// bytes and so are one Keccak permutation each, and most of those calls are
// independent of each other: the 512 leaves of an XMSS tree, the 4096
// leaves of a FORS tree, the nodes of one tree level, the 35 chains of a
// WOTS+ signature. The library is therefore written for WAYS hashes at a
// time, WAYS being the number of states the active Keccak back end permutes
// in parallel (KeccakBackend::simd_states): 4 with AVX2, 8 with AVX-512 and
// 1 for the scalar back ends, which then run the plain sequential
// algorithm. Every width gives the same results.

#ifndef FLOWCOIN_CRYPTO_SLHDSA_HASHER_H
#define FLOWCOIN_CRYPTO_SLHDSA_HASHER_H

#include <crypto/cleanse.h>
#include <crypto/common.h>
#include <crypto/keccak.h>
#include <crypto/sha3.h>
#include <crypto/slhdsa/address.h>
#include <crypto/slhdsa/params.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

/** Expands m(WAYS) for every batch width; the sources instantiate their templates with it. */
#define FLOWCOIN_SLHDSA_FOR_EACH_WIDTH(m) m(1) m(4) m(8)

namespace flow::crypto::slhdsa::detail {

// ---------------------------------------------------------------------------
// Batch width
// ---------------------------------------------------------------------------

/**
 * How many hashes to compute at a time: as many as the active Keccak back
 * end permutes in parallel, rounded down to 1, 4 or 8, unless a test forced
 * a width.
 */
unsigned BatchWidth() noexcept;

/**
 * Tests and benchmarks only: use `width` instead of the back end's width
 * (rounded down to 1, 4 or 8), or the back end's width again for 0.
 * Results never depend on the width, so it may change at any time.
 */
void SetBatchWidthForTesting(unsigned width) noexcept;

/** Call fn(std::integral_constant<unsigned, WAYS>{}) with WAYS = BatchWidth(). */
template <typename Fn>
decltype(auto) WithBatchWidth(Fn&& fn)
{
    switch (BatchWidth()) {
    case 8: return fn(std::integral_constant<unsigned, 8>{});
    case 4: return fn(std::integral_constant<unsigned, 4>{});
    default: return fn(std::integral_constant<unsigned, 1>{});
    }
}

// ---------------------------------------------------------------------------
// The hashed strings as Keccak lanes
// ---------------------------------------------------------------------------

inline constexpr size_t RATE_LANES{136 / 8}; // SHAKE256
// pad10*1 with the SHAKE suffix: 0x1F right after the input, 0x80 in the
// last byte of the block (the top of lane RATE_LANES - 1).
inline constexpr uint64_t PAD_FIRST{0x1F};
inline constexpr uint64_t PAD_LAST{0x8000000000000000ULL};

// F, H and PRF hash PK.seed || ADRS || M with M of N (F, PRF) or 2N (H)
// bytes, which fits one block. In lanes:
inline constexpr size_t N_LANES{N / 8};
inline constexpr size_t ADRS_LANE{N_LANES};                      // ADRS, 4 lanes
inline constexpr size_t TYPE_LANE{ADRS_LANE + 2};                // type, key pair
inline constexpr size_t INDEX_LANE{ADRS_LANE + 3};               // chain / height, hash / index
inline constexpr size_t MSG_LANE{ADRS_LANE + Address::SIZE / 8}; // M

/** Set lane `row` of all WAYS interleaved states in `states` to value. */
template <unsigned WAYS>
inline void FillRow(uint64_t* states, size_t row, uint64_t value) noexcept
{
    for (unsigned j = 0; j < WAYS; ++j) states[WAYS * row + j] = value;
}

/**
 * F, H, PRF and T_l with one PK.seed (and SK.seed, when signing).
 *
 * A batch works on WAYS Keccak states laid out as KeccakF1600x4 and x8
 * expect: lane i of way j at index WAYS * i + j, so that row i (lane i of
 * every way) is contiguous. BeginF / BeginH write PK.seed, an ADRS and the
 * padding into every way; the caller then sets what differs between the
 * ways, permutes and reads each way's N-byte result. Ways a batch does not
 * need are permuted along and ignored.
 *
 * H and T on single inputs (the XMSS authentication path in verification,
 * the FORS and WOTS+ public key compressions) use the one-state
 * permutation. The Hasher wipes its copy of SK.seed and all its states when
 * it goes out of scope.
 */
template <unsigned WAYS>
class Hasher
{
public:
    static_assert(WAYS == 1 || WAYS == 4 || WAYS == 8);

    /** For verification, which never uses PRF and so needs no SK.seed. */
    explicit Hasher(const uint8_t* pk_seed) noexcept
    {
        const KeccakBackend& backend = KeccakActiveBackend();
        m_permute_one = backend.x1;
        m_permute = WAYS == 8 ? backend.x8 : WAYS == 4 ? backend.x4 : backend.x1;
        std::memcpy(m_pk_seed, pk_seed, N);
        for (size_t i = 0; i < N_LANES; ++i) m_pk_lanes[i] = ReadLE64(pk_seed + 8 * i);
    }
    /** For key generation and signing. */
    Hasher(const uint8_t* pk_seed, const uint8_t* sk_seed) noexcept : Hasher(pk_seed)
    {
        for (size_t i = 0; i < N_LANES; ++i) m_sk_lanes[i] = ReadLE64(sk_seed + 8 * i);
    }
    ~Hasher()
    {
        MemoryCleanse(m_sk_lanes, sizeof(m_sk_lanes));
        MemoryCleanse(m_one, sizeof(m_one));
        MemoryCleanse(m_batch, sizeof(m_batch));
    }
    Hasher(const Hasher&) = delete;
    Hasher& operator=(const Hasher&) = delete;

    // --- Single inputs ---

    /** H(PK.seed, ADRS, M2), M2 = 2N bytes. out may overlap in. */
    void H(const Address& adrs, const uint8_t* in, uint8_t* out) noexcept
    {
        uint64_t* st = m_one;
        for (size_t i = 0; i < N_LANES; ++i) st[i] = m_pk_lanes[i];
        for (size_t i = 0; i < Address::SIZE / 8; ++i) st[ADRS_LANE + i] = adrs.Lane(i);
        for (size_t i = 0; i < 2 * N_LANES; ++i) st[MSG_LANE + i] = ReadLE64(in + 8 * i);
        constexpr size_t PAD{MSG_LANE + 2 * N_LANES};
        st[PAD] = PAD_FIRST;
        for (size_t i = PAD + 1; i < KECCAK_LANES; ++i) st[i] = 0;
        st[RATE_LANES - 1] = PAD_LAST;
        m_permute_one(st);
        for (size_t i = 0; i < N_LANES; ++i) WriteLE64(out + 8 * i, st[i]);
    }
    /** T_l(PK.seed, ADRS, M), M = len bytes (l * N). */
    void T(const Address& adrs, const uint8_t* in, size_t len, uint8_t* out) const noexcept
    {
        SHAKE256 shake;
        shake.Write({m_pk_seed, N}).Write({adrs.data(), Address::SIZE}).Write({in, len});
        shake.Squeeze({out, N});
    }

    // --- Batches ---

    /** Start a batch of F or PRF calls (M of N bytes), every way at adrs. */
    void BeginF(const Address& adrs) noexcept { Begin<N_LANES>(adrs); }
    /** Start a batch of H calls (M of 2N bytes), every way at adrs. */
    void BeginH(const Address& adrs) noexcept { Begin<2 * N_LANES>(adrs); }
    /** Start a batch of F calls on the results of the previous batch, every way at adrs. */
    void BeginNextF(const Address& adrs) noexcept
    {
        std::memcpy(Row(MSG_LANE), Row(0), N_LANES * WAYS * sizeof(uint64_t));
        Begin<N_LANES>(adrs);
    }

    /** Lane `row` of every way. */
    void SetRow(size_t row, uint64_t value) noexcept { FillRow<WAYS>(m_batch, row, value); }
    /** Lane `row` of way j from values[j]. */
    void SetRowFrom(size_t row, const uint64_t* values) noexcept
    {
        std::memcpy(Row(row), values, WAYS * sizeof(uint64_t));
    }
    /** Lane `row` of one way. */
    void SetLane(size_t row, unsigned way, uint64_t value) noexcept { Row(row)[way] = value; }
    /** Lanes first .. first + lanes - 1 of M in one way, from in. */
    void SetInput(unsigned way, size_t first, const uint8_t* in, size_t lanes) noexcept
    {
        for (size_t i = 0; i < lanes; ++i) Row(MSG_LANE + first + i)[way] = ReadLE64(in + 8 * i);
    }
    /** M = SK.seed in every way, for PRF. */
    void SetSecretSeedInput() noexcept
    {
        for (size_t i = 0; i < N_LANES; ++i) SetRow(MSG_LANE + i, m_sk_lanes[i]);
    }

    void Permute() noexcept { m_permute(m_batch); }

    /** The result of one way: N bytes. */
    void Output(unsigned way, uint8_t* out) const noexcept
    {
        for (size_t i = 0; i < N_LANES; ++i) WriteLE64(out + 8 * i, m_batch[WAYS * i + way]);
    }
    /** The results of all ways as rows (lanes 0 .. N_LANES - 1). */
    const uint64_t* OutputRows() const noexcept { return m_batch; }

    /**
     * T_l in every way. `rows` holds ADRS || M of each way as rows of WAYS
     * lanes, starting at row ADRS_LANE; this fills in the PK.seed rows
     * before it. `lanes` counts all lanes, PK.seed included. Writes the
     * result of way j to out + j * N.
     */
    void TRows(uint64_t* rows, size_t lanes, uint8_t* out) noexcept
    {
        for (size_t i = 0; i < N_LANES; ++i) FillRow<WAYS>(rows, i, m_pk_lanes[i]);
        uint64_t* st = m_batch;
        std::memset(st, 0, sizeof(m_batch));
        for (; lanes >= RATE_LANES; lanes -= RATE_LANES, rows += WAYS * RATE_LANES) {
            for (size_t k = 0; k < WAYS * RATE_LANES; ++k) st[k] ^= rows[k];
            m_permute(st);
        }
        for (size_t k = 0; k < WAYS * lanes; ++k) st[k] ^= rows[k];
        for (unsigned j = 0; j < WAYS; ++j) {
            st[WAYS * lanes + j] ^= PAD_FIRST;
            st[WAYS * (RATE_LANES - 1) + j] ^= PAD_LAST;
        }
        m_permute(st);
        for (unsigned j = 0; j < WAYS; ++j) Output(j, out + j * N);
    }

private:
    uint64_t* Row(size_t row) noexcept { return m_batch + WAYS * row; }

    /** PK.seed, adrs and the padding after an M of MSG_LANES lanes, in every way. */
    template <size_t MSG_LANES>
    void Begin(const Address& adrs) noexcept
    {
        constexpr size_t PAD{MSG_LANE + MSG_LANES};
        static_assert(PAD < RATE_LANES - 1); // one block, padding bytes in different lanes
        for (size_t i = 0; i < N_LANES; ++i) SetRow(i, m_pk_lanes[i]);
        for (size_t i = 0; i < Address::SIZE / 8; ++i) SetRow(ADRS_LANE + i, adrs.Lane(i));
        SetRow(PAD, PAD_FIRST);
        std::memset(Row(PAD + 1), 0, (RATE_LANES - 2 - PAD) * WAYS * sizeof(uint64_t));
        SetRow(RATE_LANES - 1, PAD_LAST);
        std::memset(Row(RATE_LANES), 0, (KECCAK_LANES - RATE_LANES) * WAYS * sizeof(uint64_t));
    }

    KeccakPermutationFn m_permute_one;
    KeccakPermutationFn m_permute;
    uint8_t m_pk_seed[N];
    uint64_t m_pk_lanes[N_LANES];
    uint64_t m_sk_lanes[N_LANES]{};
    uint64_t m_one[KECCAK_LANES]{};
    alignas(64) uint64_t m_batch[WAYS * KECCAK_LANES]{};
};

} // namespace flow::crypto::slhdsa::detail

#endif // FLOWCOIN_CRYPTO_SLHDSA_HASHER_H
