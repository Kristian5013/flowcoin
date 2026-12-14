// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Four-way Keccak-p[1600, 24] with AVX2. Compiled with -mavx2.
//
// Each YMM register holds the same lane of four independent states, so the
// round function is the scalar one with every operation applied to four
// states at once. Rotations by 8 and 56 bits are byte shuffles (VPSHUFB),
// the rest are shift/shift/or. Chi uses VPANDN, so no lane complementing is
// needed. Column parities are accumulated while the rows are produced to
// keep the 25-lane working set as short-lived as possible.

#include <crypto/keccak_impl.h>

#include <cstddef>
#include <cstdint>
#include <immintrin.h>

namespace flow::crypto::keccak_detail {
namespace {

alignas(64) constexpr uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

#define V_XOR(a, b) _mm256_xor_si256((a), (b))
#define V_ANDN(a, b) _mm256_andnot_si256((a), (b)) /* ~a & b */
#define V_ROL(a, n) _mm256_or_si256(_mm256_slli_epi64((a), (n)), _mm256_srli_epi64((a), 64 - (n)))
#define V_ROL8(a) _mm256_shuffle_epi8((a), rol8)
#define V_ROL56(a) _mm256_shuffle_epi8((a), rol56)

#define X4_THETA()                    \
    Da = V_XOR(Cu, V_ROL(Ce, 1));     \
    De = V_XOR(Ca, V_ROL(Ci, 1));     \
    Di = V_XOR(Ce, V_ROL(Co, 1));     \
    Do = V_XOR(Ci, V_ROL(Cu, 1));     \
    Du = V_XOR(Co, V_ROL(Ca, 1));

#define X4_ROW_B(A)                                          \
    A##ba = V_XOR(A##ba, Da); B0 = A##ba;                    \
    A##ge = V_XOR(A##ge, De); B1 = V_ROL(A##ge, 44);         \
    A##ki = V_XOR(A##ki, Di); B2 = V_ROL(A##ki, 43);         \
    A##mo = V_XOR(A##mo, Do); B3 = V_ROL(A##mo, 21);         \
    A##su = V_XOR(A##su, Du); B4 = V_ROL(A##su, 14);
#define X4_ROW_G(A)                                          \
    A##bo = V_XOR(A##bo, Do); B0 = V_ROL(A##bo, 28);         \
    A##gu = V_XOR(A##gu, Du); B1 = V_ROL(A##gu, 20);         \
    A##ka = V_XOR(A##ka, Da); B2 = V_ROL(A##ka, 3);          \
    A##me = V_XOR(A##me, De); B3 = V_ROL(A##me, 45);         \
    A##si = V_XOR(A##si, Di); B4 = V_ROL(A##si, 61);
#define X4_ROW_K(A)                                          \
    A##be = V_XOR(A##be, De); B0 = V_ROL(A##be, 1);          \
    A##gi = V_XOR(A##gi, Di); B1 = V_ROL(A##gi, 6);          \
    A##ko = V_XOR(A##ko, Do); B2 = V_ROL(A##ko, 25);         \
    A##mu = V_XOR(A##mu, Du); B3 = V_ROL8(A##mu);            \
    A##sa = V_XOR(A##sa, Da); B4 = V_ROL(A##sa, 18);
#define X4_ROW_M(A)                                          \
    A##bu = V_XOR(A##bu, Du); B0 = V_ROL(A##bu, 27);         \
    A##ga = V_XOR(A##ga, Da); B1 = V_ROL(A##ga, 36);         \
    A##ke = V_XOR(A##ke, De); B2 = V_ROL(A##ke, 10);         \
    A##mi = V_XOR(A##mi, Di); B3 = V_ROL(A##mi, 15);         \
    A##so = V_XOR(A##so, Do); B4 = V_ROL56(A##so);
#define X4_ROW_S(A)                                          \
    A##bi = V_XOR(A##bi, Di); B0 = V_ROL(A##bi, 62);         \
    A##go = V_XOR(A##go, Do); B1 = V_ROL(A##go, 55);         \
    A##ku = V_XOR(A##ku, Du); B2 = V_ROL(A##ku, 39);         \
    A##ma = V_XOR(A##ma, Da); B3 = V_ROL(A##ma, 41);         \
    A##se = V_XOR(A##se, De); B4 = V_ROL(A##se, 2);

// chi for the first output row (with iota) starts the new column parities.
#define X4_CHI_FIRST(E, R, rc)                                              \
    E##R##a = V_XOR(V_XOR(B0, V_ANDN(B1, B2)), rc); Ca = E##R##a;          \
    E##R##e = V_XOR(B1, V_ANDN(B2, B3)); Ce = E##R##e;                      \
    E##R##i = V_XOR(B2, V_ANDN(B3, B4)); Ci = E##R##i;                      \
    E##R##o = V_XOR(B3, V_ANDN(B4, B0)); Co = E##R##o;                      \
    E##R##u = V_XOR(B4, V_ANDN(B0, B1)); Cu = E##R##u;
#define X4_CHI(E, R)                                                        \
    E##R##a = V_XOR(B0, V_ANDN(B1, B2)); Ca = V_XOR(Ca, E##R##a);           \
    E##R##e = V_XOR(B1, V_ANDN(B2, B3)); Ce = V_XOR(Ce, E##R##e);           \
    E##R##i = V_XOR(B2, V_ANDN(B3, B4)); Ci = V_XOR(Ci, E##R##i);           \
    E##R##o = V_XOR(B3, V_ANDN(B4, B0)); Co = V_XOR(Co, E##R##o);           \
    E##R##u = V_XOR(B4, V_ANDN(B0, B1)); Cu = V_XOR(Cu, E##R##u);

#define X4_ROUND(i, A, E)                                                   \
    X4_THETA()                                                              \
    X4_ROW_B(A) X4_CHI_FIRST(E, b, _mm256_set1_epi64x(static_cast<long long>(RC[i]))) \
    X4_ROW_G(A) X4_CHI(E, g)                                                \
    X4_ROW_K(A) X4_CHI(E, k)                                                \
    X4_ROW_M(A) X4_CHI(E, m)                                                \
    X4_ROW_S(A) X4_CHI(E, s)

#define X4_LOAD(i) _mm256_loadu_si256(reinterpret_cast<const __m256i*>(st + stride * (i)))
#define X4_STORE(i, v) _mm256_storeu_si256(reinterpret_cast<__m256i*>(st + stride * (i)), (v))

/** Permute four states; lane i of the four states is at st[stride * i .. + 3]. */
inline void PermuteX4(uint64_t* st, size_t stride) noexcept
{
    const __m256i rol8 = _mm256_setr_epi8(7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14,
                                          7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14);
    const __m256i rol56 = _mm256_setr_epi8(1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8,
                                           1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8);

    __m256i Aba = X4_LOAD(0), Abe = X4_LOAD(1), Abi = X4_LOAD(2), Abo = X4_LOAD(3), Abu = X4_LOAD(4);
    __m256i Aga = X4_LOAD(5), Age = X4_LOAD(6), Agi = X4_LOAD(7), Ago = X4_LOAD(8), Agu = X4_LOAD(9);
    __m256i Aka = X4_LOAD(10), Ake = X4_LOAD(11), Aki = X4_LOAD(12), Ako = X4_LOAD(13), Aku = X4_LOAD(14);
    __m256i Ama = X4_LOAD(15), Ame = X4_LOAD(16), Ami = X4_LOAD(17), Amo = X4_LOAD(18), Amu = X4_LOAD(19);
    __m256i Asa = X4_LOAD(20), Ase = X4_LOAD(21), Asi = X4_LOAD(22), Aso = X4_LOAD(23), Asu = X4_LOAD(24);
    __m256i Eba, Ebe, Ebi, Ebo, Ebu, Ega, Ege, Egi, Ego, Egu, Eka, Eke, Eki, Eko, Eku;
    __m256i Ema, Eme, Emi, Emo, Emu, Esa, Ese, Esi, Eso, Esu;
    __m256i B0, B1, B2, B3, B4, Da, De, Di, Do, Du;

    __m256i Ca = V_XOR(V_XOR(V_XOR(Aba, Aga), V_XOR(Aka, Ama)), Asa);
    __m256i Ce = V_XOR(V_XOR(V_XOR(Abe, Age), V_XOR(Ake, Ame)), Ase);
    __m256i Ci = V_XOR(V_XOR(V_XOR(Abi, Agi), V_XOR(Aki, Ami)), Asi);
    __m256i Co = V_XOR(V_XOR(V_XOR(Abo, Ago), V_XOR(Ako, Amo)), Aso);
    __m256i Cu = V_XOR(V_XOR(V_XOR(Abu, Agu), V_XOR(Aku, Amu)), Asu);

    // Four rounds per loop pass. Expanding all 24 rounds is about 1.5% slower
    // (the code no longer fits the decoded-instruction cache).
#pragma GCC unroll 2
    for (size_t i = 0; i < 24; i += 2) {
        X4_ROUND(i, A, E)
        X4_ROUND(i + 1, E, A)
    }

    X4_STORE(0, Aba); X4_STORE(1, Abe); X4_STORE(2, Abi); X4_STORE(3, Abo); X4_STORE(4, Abu);
    X4_STORE(5, Aga); X4_STORE(6, Age); X4_STORE(7, Agi); X4_STORE(8, Ago); X4_STORE(9, Agu);
    X4_STORE(10, Aka); X4_STORE(11, Ake); X4_STORE(12, Aki); X4_STORE(13, Ako); X4_STORE(14, Aku);
    X4_STORE(15, Ama); X4_STORE(16, Ame); X4_STORE(17, Ami); X4_STORE(18, Amo); X4_STORE(19, Amu);
    X4_STORE(20, Asa); X4_STORE(21, Ase); X4_STORE(22, Asi); X4_STORE(23, Aso); X4_STORE(24, Asu);
}

} // namespace

void F1600x4Avx2(uint64_t* st) noexcept { PermuteX4(st, 4); }

void F1600x8Avx2(uint64_t* st) noexcept
{
    PermuteX4(st, 8);     // instances 0..3
    PermuteX4(st + 4, 8); // instances 4..7
}

} // namespace flow::crypto::keccak_detail
