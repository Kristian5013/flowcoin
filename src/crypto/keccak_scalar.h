// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Internal header: scalar Keccak-p[1600, 24] in the style of XKCP's "opt64".
//
// State lanes live in named variables (A = even rounds' input, E = odd
// rounds' input) so the compiler can keep them in registers, every round is
// written out lane by lane, and column parities for the next theta are
// accumulated while each row is produced. Two template parameters select
// the variant:
//
// LANE_COMPLEMENTING
//   true   Lanes be, bi, go, ki, mi, sa are kept inverted for the whole
//          permutation, which turns every chi step into one AND/OR plus one
//          XOR without a NOT. Best for targets without an and-not
//          instruction (the generic build).
//   false  Plain chi, a ^ (~b & c). Built with BMI1 this is ANDN + XOR, which
//          is just as short and needs no complementing at the ends.
//
// LAYOUT (RoundLayout)
//   FULL   All 24 rounds expanded inline.
//   LOOP4  A four-round body run six times.
//   Which one is faster depends on code size more than on instruction count:
//   on x86-64 with BMI2 (RORX, ANDN) FULL is fastest, while the generic build
//   needs extra register copies for every rotation, its fully expanded code
//   no longer fits the decoded-instruction cache, and LOOP4 is about 30%
//   faster. See docs/SPEC.md for the measurements.
//
// The sponge fast path KeccakAbsorb keeps the lanes in registers from one
// input block to the next instead of storing and reloading the state.
//
// Everything below has internal linkage, and rotations are macros rather
// than inline functions. Copies built with different instruction sets (the
// generic and the BMI2 translation units) therefore never get merged by the
// linker.

#ifndef FLOWCOIN_CRYPTO_KECCAK_SCALAR_H
#define FLOWCOIN_CRYPTO_KECCAK_SCALAR_H

#include <cstddef>
#include <cstdint>

namespace {

constexpr uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

// Rotate left by a constant 1..63 (compiles to ROL, or RORX with BMI2).
#define FLC_ROL(a, n) (((a) << (n)) | ((a) >> (64 - (n))))

// theta: D[x] = C[x-1] ^ rot(C[x+1], 1). C is reset afterwards and rebuilt
// from the rows this round produces.
#define FLC_THETA()               \
    Da = Cu ^ FLC_ROL(Ce, 1);     \
    De = Ca ^ FLC_ROL(Ci, 1);     \
    Di = Ce ^ FLC_ROL(Co, 1);     \
    Do = Ci ^ FLC_ROL(Cu, 1);     \
    Du = Co ^ FLC_ROL(Ca, 1);     \
    Ca = Ce = Ci = Co = Cu = 0;

// theta-add, rho and pi for the five lanes that land in one output row.
// Output row y, column x takes input lane (x + 3y mod 5, x).
#define FLC_ROW_B(A)                          \
    A##ba ^= Da; B0 = A##ba;                  \
    A##ge ^= De; B1 = FLC_ROL(A##ge, 44);     \
    A##ki ^= Di; B2 = FLC_ROL(A##ki, 43);     \
    A##mo ^= Do; B3 = FLC_ROL(A##mo, 21);     \
    A##su ^= Du; B4 = FLC_ROL(A##su, 14);
#define FLC_ROW_G(A)                          \
    A##bo ^= Do; B0 = FLC_ROL(A##bo, 28);     \
    A##gu ^= Du; B1 = FLC_ROL(A##gu, 20);     \
    A##ka ^= Da; B2 = FLC_ROL(A##ka, 3);      \
    A##me ^= De; B3 = FLC_ROL(A##me, 45);     \
    A##si ^= Di; B4 = FLC_ROL(A##si, 61);
#define FLC_ROW_K(A)                          \
    A##be ^= De; B0 = FLC_ROL(A##be, 1);      \
    A##gi ^= Di; B1 = FLC_ROL(A##gi, 6);      \
    A##ko ^= Do; B2 = FLC_ROL(A##ko, 25);     \
    A##mu ^= Du; B3 = FLC_ROL(A##mu, 8);      \
    A##sa ^= Da; B4 = FLC_ROL(A##sa, 18);
#define FLC_ROW_M(A)                          \
    A##bu ^= Du; B0 = FLC_ROL(A##bu, 27);     \
    A##ga ^= Da; B1 = FLC_ROL(A##ga, 36);     \
    A##ke ^= De; B2 = FLC_ROL(A##ke, 10);     \
    A##mi ^= Di; B3 = FLC_ROL(A##mi, 15);     \
    A##so ^= Do; B4 = FLC_ROL(A##so, 56);
#define FLC_ROW_S(A)                          \
    A##bi ^= Di; B0 = FLC_ROL(A##bi, 62);     \
    A##go ^= Do; B1 = FLC_ROL(A##go, 55);     \
    A##ku ^= Du; B2 = FLC_ROL(A##ku, 39);     \
    A##ma ^= Da; B3 = FLC_ROL(A##ma, 41);     \
    A##se ^= De; B4 = FLC_ROL(A##se, 2);

// Store output row R and fold it into the column parities.
#define FLC_OUT(E, R, v0, v1, v2, v3, v4)     \
    E##R##a = (v0); Ca ^= E##R##a;            \
    E##R##e = (v1); Ce ^= E##R##e;            \
    E##R##i = (v2); Ci ^= E##R##i;            \
    E##R##o = (v3); Co ^= E##R##o;            \
    E##R##u = (v4); Cu ^= E##R##u;

// Lane-complementing round: chi with lanes {be, bi, go, ki, mi, sa} stored
// complemented on input and output. Each formula below is a ^ (~b & c)
// rewritten for the complement pattern of its five inputs and its output lane.
#define FLC_ROUND_LC(i, A, E)                                                               \
    FLC_THETA()                                                                             \
    FLC_ROW_B(A)                                                                            \
    FLC_OUT(E, b, B0 ^ (B1 | B2) ^ KECCAK_RC[i], B1 ^ (~B2 | B3), B2 ^ (B3 & B4),           \
            B3 ^ (B4 | B0), B4 ^ (B0 & B1))                                                 \
    FLC_ROW_G(A)                                                                            \
    FLC_OUT(E, g, B0 ^ (B1 | B2), B1 ^ (B2 & B3), B2 ^ (B3 | ~B4), B3 ^ (B4 | B0),          \
            B4 ^ (B0 & B1))                                                                 \
    FLC_ROW_K(A)                                                                            \
    FLC_OUT(E, k, B0 ^ (B1 | B2), B1 ^ (B2 & B3), B2 ^ (~B3 & B4), ~B3 ^ (B4 | B0),         \
            B4 ^ (B0 & B1))                                                                 \
    FLC_ROW_M(A)                                                                            \
    FLC_OUT(E, m, B0 ^ (B1 & B2), B1 ^ (B2 | B3), B2 ^ (~B3 | B4), ~B3 ^ (B4 & B0),         \
            B4 ^ (B0 | B1))                                                                 \
    FLC_ROW_S(A)                                                                            \
    FLC_OUT(E, s, B0 ^ (~B1 & B2), ~B1 ^ (B2 | B3), B2 ^ (B3 & B4), B3 ^ (B4 | B0),         \
            B4 ^ (B0 & B1))

// Plain round: chi is a ^ (~b & c), one ANDN + XOR per lane with BMI1.
#define FLC_CHI(E, R, rc)                                                                   \
    FLC_OUT(E, R, B0 ^ (~B1 & B2) ^ (rc), B1 ^ (~B2 & B3), B2 ^ (~B3 & B4),                 \
            B3 ^ (~B4 & B0), B4 ^ (~B0 & B1))
#define FLC_ROUND_ANDN(i, A, E)                                                             \
    FLC_THETA()                                                                             \
    FLC_ROW_B(A) FLC_CHI(E, b, KECCAK_RC[i])                                                \
    FLC_ROW_G(A) FLC_CHI(E, g, 0)                                                           \
    FLC_ROW_K(A) FLC_CHI(E, k, 0)                                                           \
    FLC_ROW_M(A) FLC_CHI(E, m, 0)                                                           \
    FLC_ROW_S(A) FLC_CHI(E, s, 0)

// All 24 rounds, alternating the A and E lane sets; the result ends in A.
#define FLC_24_ROUNDS_FULL(ROUND)                                                           \
    ROUND(0, A, E)  ROUND(1, E, A)  ROUND(2, A, E)  ROUND(3, E, A)                          \
    ROUND(4, A, E)  ROUND(5, E, A)  ROUND(6, A, E)  ROUND(7, E, A)                          \
    ROUND(8, A, E)  ROUND(9, E, A)  ROUND(10, A, E) ROUND(11, E, A)                         \
    ROUND(12, A, E) ROUND(13, E, A) ROUND(14, A, E) ROUND(15, E, A)                         \
    ROUND(16, A, E) ROUND(17, E, A) ROUND(18, A, E) ROUND(19, E, A)                         \
    ROUND(20, A, E) ROUND(21, E, A) ROUND(22, A, E) ROUND(23, E, A)

// The same rounds as six passes over a four-round body (kept as a loop).
#define FLC_24_ROUNDS_LOOP4(ROUND)                                                          \
    _Pragma("GCC unroll 1")                                                                 \
    for (size_t ri = 0; ri < 24; ri += 4) {                                                 \
        ROUND(ri, A, E) ROUND(ri + 1, E, A) ROUND(ri + 2, A, E) ROUND(ri + 3, E, A)         \
    }

#define FLC_24_ROUNDS(ROUND)                                                                \
    if constexpr (LAYOUT == RoundLayout::FULL) {                                            \
        FLC_24_ROUNDS_FULL(ROUND)                                                           \
    } else {                                                                                \
        FLC_24_ROUNDS_LOOP4(ROUND)                                                          \
    }

#define FLC_LOAD_STATE(st)                                                                  \
    uint64_t Aba = st[0], Abe = st[1], Abi = st[2], Abo = st[3], Abu = st[4];               \
    uint64_t Aga = st[5], Age = st[6], Agi = st[7], Ago = st[8], Agu = st[9];               \
    uint64_t Aka = st[10], Ake = st[11], Aki = st[12], Ako = st[13], Aku = st[14];          \
    uint64_t Ama = st[15], Ame = st[16], Ami = st[17], Amo = st[18], Amu = st[19];          \
    uint64_t Asa = st[20], Ase = st[21], Asi = st[22], Aso = st[23], Asu = st[24];          \
    uint64_t Eba, Ebe, Ebi, Ebo, Ebu, Ega, Ege, Egi, Ego, Egu, Eka, Eke, Eki, Eko, Eku;     \
    uint64_t Ema, Eme, Emi, Emo, Emu, Esa, Ese, Esi, Eso, Esu;                              \
    uint64_t B0, B1, B2, B3, B4, Ca, Ce, Ci, Co, Cu, Da, De, Di, Do, Du;

#define FLC_STORE_STATE(st)                                                                 \
    st[0] = Aba;  st[1] = Abe;  st[2] = Abi;  st[3] = Abo;  st[4] = Abu;                    \
    st[5] = Aga;  st[6] = Age;  st[7] = Agi;  st[8] = Ago;  st[9] = Agu;                    \
    st[10] = Aka; st[11] = Ake; st[12] = Aki; st[13] = Ako; st[14] = Aku;                   \
    st[15] = Ama; st[16] = Ame; st[17] = Ami; st[18] = Amo; st[19] = Amu;                   \
    st[20] = Asa; st[21] = Ase; st[22] = Asi; st[23] = Aso; st[24] = Asu;

// Toggle the lane-complementing representation (an involution).
#define FLC_COMPLEMENT_LANES()                                                              \
    Abe = ~Abe; Abi = ~Abi; Ago = ~Ago; Aki = ~Aki; Ami = ~Ami; Asa = ~Asa;

// Column parities of the A lanes, the input of the first theta.
#define FLC_PARITIES()                                                                      \
    Ca = Aba ^ Aga ^ Aka ^ Ama ^ Asa;                                                       \
    Ce = Abe ^ Age ^ Ake ^ Ame ^ Ase;                                                       \
    Ci = Abi ^ Agi ^ Aki ^ Ami ^ Asi;                                                       \
    Co = Abo ^ Ago ^ Ako ^ Amo ^ Aso;                                                       \
    Cu = Abu ^ Agu ^ Aku ^ Amu ^ Asu;

/** Little-endian 64-bit load (internal linkage, see the note at the top). */
inline uint64_t FlcLoadLE64(const uint8_t* p) noexcept
{
    uint64_t v;
    __builtin_memcpy(&v, p, sizeof(v));
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    return v;
}

// XOR one input block of RATE lanes into the A lanes. XOR commutes with the
// complement, so this is correct in both lane representations.
#define FLC_XOR_LANE(k, lane) if constexpr (RATE_LANES > k) lane ^= FlcLoadLE64(in + 8 * (k));
#define FLC_XOR_BLOCK()                                                                     \
    FLC_XOR_LANE(0, Aba)  FLC_XOR_LANE(1, Abe)  FLC_XOR_LANE(2, Abi)  FLC_XOR_LANE(3, Abo)  \
    FLC_XOR_LANE(4, Abu)  FLC_XOR_LANE(5, Aga)  FLC_XOR_LANE(6, Age)  FLC_XOR_LANE(7, Agi)  \
    FLC_XOR_LANE(8, Ago)  FLC_XOR_LANE(9, Agu)  FLC_XOR_LANE(10, Aka) FLC_XOR_LANE(11, Ake) \
    FLC_XOR_LANE(12, Aki) FLC_XOR_LANE(13, Ako) FLC_XOR_LANE(14, Aku) FLC_XOR_LANE(15, Ama) \
    FLC_XOR_LANE(16, Ame) FLC_XOR_LANE(17, Ami) FLC_XOR_LANE(18, Amo) FLC_XOR_LANE(19, Amu) \
    FLC_XOR_LANE(20, Asa) FLC_XOR_LANE(21, Ase) FLC_XOR_LANE(22, Asi) FLC_XOR_LANE(23, Aso)

/** Code layout of the 24 rounds (see the top of this file). */
enum class RoundLayout { FULL, LOOP4 };

template <bool LANE_COMPLEMENTING, RoundLayout LAYOUT>
void KeccakF1600Scalar(uint64_t* st) noexcept
{
    FLC_LOAD_STATE(st)
    if constexpr (LANE_COMPLEMENTING) {
        FLC_COMPLEMENT_LANES()
        FLC_PARITIES()
        FLC_24_ROUNDS(FLC_ROUND_LC)
        FLC_COMPLEMENT_LANES()
    } else {
        FLC_PARITIES()
        FLC_24_ROUNDS(FLC_ROUND_ANDN)
    }
    FLC_STORE_STATE(st)
}

/**
 * Sponge fast path: for every full block of RATE_LANES * 8 bytes in data,
 * XOR the block into the state and apply the permutation. The lanes stay in
 * registers from block to block instead of being stored and reloaded.
 * Returns the number of bytes consumed (a multiple of the block size).
 */
template <bool LANE_COMPLEMENTING, RoundLayout LAYOUT, size_t RATE_LANES>
size_t KeccakAbsorbScalar(uint64_t* st, const uint8_t* data, size_t len) noexcept
{
    static_assert(RATE_LANES >= 1 && RATE_LANES < 25);
    constexpr size_t BLOCK = 8 * RATE_LANES;
    if (len < BLOCK) return 0;
    const size_t blocks = len / BLOCK;

    FLC_LOAD_STATE(st)
    if constexpr (LANE_COMPLEMENTING) {
        FLC_COMPLEMENT_LANES()
    }
    for (size_t block = 0; block < blocks; ++block) {
        const uint8_t* in = data + block * BLOCK;
        FLC_XOR_BLOCK()
        FLC_PARITIES()
        if constexpr (LANE_COMPLEMENTING) {
            FLC_24_ROUNDS(FLC_ROUND_LC)
        } else {
            FLC_24_ROUNDS(FLC_ROUND_ANDN)
        }
    }
    if constexpr (LANE_COMPLEMENTING) {
        FLC_COMPLEMENT_LANES()
    }
    FLC_STORE_STATE(st)
    return blocks * BLOCK;
}

/** Fast-path absorb for the rates FlowCoin uses; returns 0 for other rates. */
template <bool LANE_COMPLEMENTING, RoundLayout LAYOUT>
size_t KeccakAbsorb(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept
{
    switch (rate_lanes) {
    case 17: return KeccakAbsorbScalar<LANE_COMPLEMENTING, LAYOUT, 17>(st, data, len); // SHA3-256, SHAKE256
    case 21: return KeccakAbsorbScalar<LANE_COMPLEMENTING, LAYOUT, 21>(st, data, len); // SHAKE128
    default: return 0;
    }
}

#undef FLC_XOR_BLOCK
#undef FLC_XOR_LANE
#undef FLC_PARITIES
#undef FLC_COMPLEMENT_LANES
#undef FLC_STORE_STATE
#undef FLC_LOAD_STATE
#undef FLC_24_ROUNDS
#undef FLC_24_ROUNDS_LOOP4
#undef FLC_24_ROUNDS_FULL
#undef FLC_ROUND_ANDN
#undef FLC_ROUND_LC
#undef FLC_CHI
#undef FLC_OUT
#undef FLC_ROW_B
#undef FLC_ROW_G
#undef FLC_ROW_K
#undef FLC_ROW_M
#undef FLC_ROW_S
#undef FLC_THETA
#undef FLC_ROL

} // namespace

#endif // FLOWCOIN_CRYPTO_KECCAK_SCALAR_H
