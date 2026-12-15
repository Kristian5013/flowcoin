// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Keccak-p[1600, 24] with AVX-512F/VL. Compiled with -mavx512f -mavx512vl.
//
//  * F1600x8Avx512: eight states, one per 64-bit element of a ZMM register.
//    theta parities are two VPTERNLOGQ (3-way XOR), chi is one VPTERNLOGQ
//    (a ^ (~b & c)), rho is VPROLQ.
//  * F1600x4Avx512: the same code on YMM registers (AVX-512VL).
//  * F1600Avx512: one state in five ZMM registers, one row (5 lanes) per
//    register. theta and chi are in-register lane permutations, rho is one
//    VPROLVQ per row, and pi is a 5x5 transpose done with VPERMT2Q.
//  * AbsorbAvx512: the sponge fast path on the same code. The rows stay in
//    registers across blocks; input is XORed in with masked loads.
//
// All vector operations go through the small wrapper layer below. When
// FLOWCOIN_KECCAK_AVX512_EMULATION is defined, the wrappers are portable C++
// and the functions are placed in namespace keccak_detail::avx512_emulated
// (selected through FLOWCOIN_KECCAK_AVX512_NAMESPACE).
// The test suite links that build to check the shuffle indices and the round
// logic on machines without AVX-512. The intrinsic build is checked on real
// hardware or under Intel SDE.

#include <crypto/keccak_impl.h>

#include <cstddef>
#include <cstdint>

#ifdef FLOWCOIN_KECCAK_AVX512_EMULATION
#define FLOWCOIN_KECCAK_AVX512_NAMESPACE keccak_detail::avx512_emulated
#else
#include <immintrin.h>
#define FLOWCOIN_KECCAK_AVX512_NAMESPACE keccak_detail
#endif

namespace flow::crypto::FLOWCOIN_KECCAK_AVX512_NAMESPACE {
namespace {

alignas(64) constexpr uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

// ---------------------------------------------------------------------------
// Vector wrapper layer
// ---------------------------------------------------------------------------

#ifndef FLOWCOIN_KECCAK_AVX512_EMULATION

using V8 = __m512i;
using V4 = __m256i;

inline V8 Xor(V8 a, V8 b) { return _mm512_xor_si512(a, b); }
inline V4 Xor(V4 a, V4 b) { return _mm256_xor_si256(a, b); }
template <int IMM> inline V8 Tern(V8 a, V8 b, V8 c) { return _mm512_ternarylogic_epi64(a, b, c, IMM); }
template <int IMM> inline V4 Tern(V4 a, V4 b, V4 c) { return _mm256_ternarylogic_epi64(a, b, c, IMM); }
template <int N> inline V8 Rol(V8 a) { return _mm512_rol_epi64(a, N); }
template <int N> inline V4 Rol(V4 a) { return _mm256_rol_epi64(a, N); }
inline V8 Rolv(V8 a, V8 counts) { return _mm512_rolv_epi64(a, counts); }
/** r[i] = a[idx[i]] */
inline V8 Perm(V8 a, V8 idx) { return _mm512_permutexvar_epi64(idx, a); }
/** r[i] = (idx[i] & 8 ? b : a)[idx[i] & 7] */
inline V8 Perm2(V8 a, V8 idx, V8 b) { return _mm512_permutex2var_epi64(a, idx, b); }
/** r[i] = (k >> i) & 1 ? a[idx[i]] : src[i] */
inline V8 MaskPerm(V8 src, uint8_t k, V8 idx, V8 a) { return _mm512_mask_permutexvar_epi64(src, k, idx, a); }
inline V8 Load8(const uint64_t* p) { return _mm512_loadu_si512(p); }
inline V4 Load4(const uint64_t* p) { return _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p)); }
inline void Store(uint64_t* p, V8 v) { _mm512_storeu_si512(p, v); }
inline void Store(uint64_t* p, V4 v) { _mm256_storeu_si256(reinterpret_cast<__m256i*>(p), v); }
/** Load five lanes into elements 0..4, zero elements 5..7. */
inline V8 LoadRow(const uint64_t* p) { return _mm512_maskz_loadu_epi64(0x1F, p); }
inline void StoreRow(uint64_t* p, V8 v) { _mm512_mask_storeu_epi64(p, 0x1F, v); }
/** Element i = little-endian word i at p if bit i of k is set, else zero (no access). */
inline V8 LoadBytes(uint8_t k, const uint8_t* p) { return _mm512_maskz_loadu_epi64(k, p); }
inline V8 Set1x8(uint64_t x) { return _mm512_set1_epi64(static_cast<long long>(x)); }
inline V4 Set1x4(uint64_t x) { return _mm256_set1_epi64x(static_cast<long long>(x)); }
/** Element 0 = x, others zero. */
inline V8 Lane0(uint64_t x) { return _mm512_maskz_set1_epi64(0x01, static_cast<long long>(x)); }

#else // FLOWCOIN_KECCAK_AVX512_EMULATION

struct V8 { uint64_t v[8]; };
struct V4 { uint64_t v[4]; };

template <typename V, typename F>
inline V Map(F f)
{
    V r;
    for (size_t i = 0; i < sizeof(r.v) / sizeof(r.v[0]); ++i) r.v[i] = f(i);
    return r;
}
inline uint64_t RolScalar(uint64_t x, unsigned n) { n &= 63; return n ? (x << n) | (x >> (64 - n)) : x; }
template <int IMM> inline uint64_t TernScalar(uint64_t a, uint64_t b, uint64_t c)
{
    uint64_t r = 0;
    for (int idx = 0; idx < 8; ++idx) {
        if ((IMM >> idx) & 1) r |= ((idx & 4) ? a : ~a) & ((idx & 2) ? b : ~b) & ((idx & 1) ? c : ~c);
    }
    return r;
}

inline V8 Xor(V8 a, V8 b) { return Map<V8>([&](size_t i) { return a.v[i] ^ b.v[i]; }); }
inline V4 Xor(V4 a, V4 b) { return Map<V4>([&](size_t i) { return a.v[i] ^ b.v[i]; }); }
template <int IMM> inline V8 Tern(V8 a, V8 b, V8 c)
{
    return Map<V8>([&](size_t i) { return TernScalar<IMM>(a.v[i], b.v[i], c.v[i]); });
}
template <int IMM> inline V4 Tern(V4 a, V4 b, V4 c)
{
    return Map<V4>([&](size_t i) { return TernScalar<IMM>(a.v[i], b.v[i], c.v[i]); });
}
template <int N> inline V8 Rol(V8 a) { return Map<V8>([&](size_t i) { return RolScalar(a.v[i], N); }); }
template <int N> inline V4 Rol(V4 a) { return Map<V4>([&](size_t i) { return RolScalar(a.v[i], N); }); }
inline V8 Rolv(V8 a, V8 n)
{
    return Map<V8>([&](size_t i) { return RolScalar(a.v[i], static_cast<unsigned>(n.v[i])); });
}
inline V8 Perm(V8 a, V8 idx) { return Map<V8>([&](size_t i) { return a.v[idx.v[i] & 7]; }); }
inline V8 Perm2(V8 a, V8 idx, V8 b)
{
    return Map<V8>([&](size_t i) { return (idx.v[i] & 8 ? b : a).v[idx.v[i] & 7]; });
}
inline V8 MaskPerm(V8 src, uint8_t k, V8 idx, V8 a)
{
    return Map<V8>([&](size_t i) { return ((k >> i) & 1) ? a.v[idx.v[i] & 7] : src.v[i]; });
}
inline V8 Load8(const uint64_t* p) { return Map<V8>([&](size_t i) { return p[i]; }); }
inline V4 Load4(const uint64_t* p) { return Map<V4>([&](size_t i) { return p[i]; }); }
inline void Store(uint64_t* p, V8 v) { for (size_t i = 0; i < 8; ++i) p[i] = v.v[i]; }
inline void Store(uint64_t* p, V4 v) { for (size_t i = 0; i < 4; ++i) p[i] = v.v[i]; }
inline V8 LoadRow(const uint64_t* p) { return Map<V8>([&](size_t i) { return i < 5 ? p[i] : 0; }); }
inline void StoreRow(uint64_t* p, V8 v) { for (size_t i = 0; i < 5; ++i) p[i] = v.v[i]; }
inline V8 LoadBytes(uint8_t k, const uint8_t* p)
{
    return Map<V8>([&](size_t i) {
        uint64_t w = 0;
        if ((k >> i) & 1) {
            for (size_t b = 0; b < 8; ++b) w |= static_cast<uint64_t>(p[8 * i + b]) << (8 * b);
        }
        return w;
    });
}
inline V8 Set1x8(uint64_t x) { return Map<V8>([&](size_t) { return x; }); }
inline V4 Set1x4(uint64_t x) { return Map<V4>([&](size_t) { return x; }); }
inline V8 Lane0(uint64_t x) { return Map<V8>([&](size_t i) { return i == 0 ? x : 0; }); }

#endif // FLOWCOIN_KECCAK_AVX512_EMULATION

template <typename V> V LoadLanes(const uint64_t* p);
template <> inline V8 LoadLanes<V8>(const uint64_t* p) { return Load8(p); }
template <> inline V4 LoadLanes<V4>(const uint64_t* p) { return Load4(p); }
template <typename V> V Broadcast(uint64_t x);
template <> inline V8 Broadcast<V8>(uint64_t x) { return Set1x8(x); }
template <> inline V4 Broadcast<V4>(uint64_t x) { return Set1x4(x); }

// ---------------------------------------------------------------------------
// Multi-state permutation (x4 on YMM, x8 on ZMM)
// ---------------------------------------------------------------------------

#define M_XOR5(a, b, c, d, e) Tern<0x96>(Tern<0x96>((a), (b), (c)), (d), (e))
#define M_CHI(a, b, c) Tern<0xD2>((a), (b), (c)) /* a ^ (~b & c) */
#define M_CHI_ROW(E, R)                                                       \
    E##R##a = M_CHI(B0, B1, B2); E##R##e = M_CHI(B1, B2, B3);                 \
    E##R##i = M_CHI(B2, B3, B4); E##R##o = M_CHI(B3, B4, B0);                 \
    E##R##u = M_CHI(B4, B0, B1);

#define M_ROUND(i, A, E)                                                      \
    Ca = M_XOR5(A##ba, A##ga, A##ka, A##ma, A##sa);                           \
    Ce = M_XOR5(A##be, A##ge, A##ke, A##me, A##se);                           \
    Ci = M_XOR5(A##bi, A##gi, A##ki, A##mi, A##si);                           \
    Co = M_XOR5(A##bo, A##go, A##ko, A##mo, A##so);                           \
    Cu = M_XOR5(A##bu, A##gu, A##ku, A##mu, A##su);                           \
    Da = Xor(Cu, Rol<1>(Ce)); De = Xor(Ca, Rol<1>(Ci));                       \
    Di = Xor(Ce, Rol<1>(Co)); Do = Xor(Ci, Rol<1>(Cu));                       \
    Du = Xor(Co, Rol<1>(Ca));                                                 \
    B0 = Xor(A##ba, Da);            B1 = Rol<44>(Xor(A##ge, De));             \
    B2 = Rol<43>(Xor(A##ki, Di));   B3 = Rol<21>(Xor(A##mo, Do));             \
    B4 = Rol<14>(Xor(A##su, Du));                                             \
    M_CHI_ROW(E, b) E##ba = Xor(E##ba, Broadcast<V>(RC[i]));                  \
    B0 = Rol<28>(Xor(A##bo, Do));   B1 = Rol<20>(Xor(A##gu, Du));             \
    B2 = Rol<3>(Xor(A##ka, Da));    B3 = Rol<45>(Xor(A##me, De));             \
    B4 = Rol<61>(Xor(A##si, Di));                                             \
    M_CHI_ROW(E, g)                                                           \
    B0 = Rol<1>(Xor(A##be, De));    B1 = Rol<6>(Xor(A##gi, Di));              \
    B2 = Rol<25>(Xor(A##ko, Do));   B3 = Rol<8>(Xor(A##mu, Du));              \
    B4 = Rol<18>(Xor(A##sa, Da));                                             \
    M_CHI_ROW(E, k)                                                           \
    B0 = Rol<27>(Xor(A##bu, Du));   B1 = Rol<36>(Xor(A##ga, Da));             \
    B2 = Rol<10>(Xor(A##ke, De));   B3 = Rol<15>(Xor(A##mi, Di));             \
    B4 = Rol<56>(Xor(A##so, Do));                                             \
    M_CHI_ROW(E, m)                                                           \
    B0 = Rol<62>(Xor(A##bi, Di));   B1 = Rol<55>(Xor(A##go, Do));             \
    B2 = Rol<39>(Xor(A##ku, Du));   B3 = Rol<41>(Xor(A##ma, Da));             \
    B4 = Rol<2>(Xor(A##se, De));                                              \
    M_CHI_ROW(E, s)

#define M_LOAD(i) LoadLanes<V>(st + W * (i))
#define M_STORE(i, v) Store(st + W * (i), (v))

/** Permute W states; lane i of all W states is at st[W * i .. W * i + W - 1]. */
template <typename V, size_t W>
inline void PermuteMulti(uint64_t* st) noexcept
{
    V Aba = M_LOAD(0), Abe = M_LOAD(1), Abi = M_LOAD(2), Abo = M_LOAD(3), Abu = M_LOAD(4);
    V Aga = M_LOAD(5), Age = M_LOAD(6), Agi = M_LOAD(7), Ago = M_LOAD(8), Agu = M_LOAD(9);
    V Aka = M_LOAD(10), Ake = M_LOAD(11), Aki = M_LOAD(12), Ako = M_LOAD(13), Aku = M_LOAD(14);
    V Ama = M_LOAD(15), Ame = M_LOAD(16), Ami = M_LOAD(17), Amo = M_LOAD(18), Amu = M_LOAD(19);
    V Asa = M_LOAD(20), Ase = M_LOAD(21), Asi = M_LOAD(22), Aso = M_LOAD(23), Asu = M_LOAD(24);
    V Eba, Ebe, Ebi, Ebo, Ebu, Ega, Ege, Egi, Ego, Egu, Eka, Eke, Eki, Eko, Eku;
    V Ema, Eme, Emi, Emo, Emu, Esa, Ese, Esi, Eso, Esu;
    V B0, B1, B2, B3, B4, Ca, Ce, Ci, Co, Cu, Da, De, Di, Do, Du;

#pragma GCC unroll 12
    for (size_t i = 0; i < 24; i += 2) {
        M_ROUND(i, A, E)
        M_ROUND(i + 1, E, A)
    }

    M_STORE(0, Aba); M_STORE(1, Abe); M_STORE(2, Abi); M_STORE(3, Abo); M_STORE(4, Abu);
    M_STORE(5, Aga); M_STORE(6, Age); M_STORE(7, Agi); M_STORE(8, Ago); M_STORE(9, Agu);
    M_STORE(10, Aka); M_STORE(11, Ake); M_STORE(12, Aki); M_STORE(13, Ako); M_STORE(14, Aku);
    M_STORE(15, Ama); M_STORE(16, Ame); M_STORE(17, Ami); M_STORE(18, Amo); M_STORE(19, Amu);
    M_STORE(20, Asa); M_STORE(21, Ase); M_STORE(22, Asi); M_STORE(23, Aso); M_STORE(24, Asu);
}

// ---------------------------------------------------------------------------
// Single-state permutation, one row per ZMM register (elements 0..4 used)
// ---------------------------------------------------------------------------

// theta / chi lane moves within a row (elements 5..7 map to themselves).
alignas(64) constexpr uint64_t IDX_XM1[8] = {4, 0, 1, 2, 3, 5, 6, 7}; // r[x] = a[x-1]
alignas(64) constexpr uint64_t IDX_XP1[8] = {1, 2, 3, 4, 0, 5, 6, 7}; // r[x] = a[x+1]
alignas(64) constexpr uint64_t IDX_XP2[8] = {2, 3, 4, 0, 1, 5, 6, 7}; // r[x] = a[x+2]

// rho offsets per row y: r[x + 5y].
alignas(64) constexpr uint64_t RHO[5][8] = {
    {0, 1, 62, 28, 27, 0, 0, 0},
    {36, 44, 6, 55, 20, 0, 0, 0},
    {3, 10, 43, 25, 39, 0, 0, 0},
    {41, 45, 15, 21, 8, 0, 0, 0},
    {18, 2, 61, 56, 14, 0, 0, 0},
};

// pi: output row y, column x = input row x, column (x + 3y) mod 5.
// Step 1 pairs up rows 0/1 and 2/3: element 2y is the lane row 0 (row 2)
// gives to output row y, element 2y+1 the lane row 1 (row 3) gives.
// Output rows 0..3 fit in one register per pair; row 4 needs a second one.
alignas(64) constexpr uint64_t IDX_PI_01A[8] = {0, 9, 3, 12, 1, 10, 4, 8};
alignas(64) constexpr uint64_t IDX_PI_01B[8] = {2, 11, 2, 11, 2, 11, 2, 11};
alignas(64) constexpr uint64_t IDX_PI_23A[8] = {2, 11, 0, 9, 3, 12, 1, 10};
alignas(64) constexpr uint64_t IDX_PI_23B[8] = {4, 8, 4, 8, 4, 8, 4, 8};
// Step 2: output row y = (pair01[2y], pair01[2y+1], pair23[2y], pair23[2y+1], row4[...]).
alignas(64) constexpr uint64_t IDX_PI_ROW[4][8] = {
    {0, 1, 8, 9, 0, 0, 0, 0},
    {2, 3, 10, 11, 0, 0, 0, 0},
    {4, 5, 12, 13, 0, 0, 0, 0},
    {6, 7, 14, 15, 0, 0, 0, 0},
};
// Column (4 + 3y) mod 5 of row 4 goes to element 4 of output row y.
constexpr uint64_t PI_ROW4_SRC[5] = {4, 2, 0, 3, 1};

inline V8 PiRow(V8 pair01, V8 pair23, V8 idx, V8 row4, uint64_t row4_src)
{
    return MaskPerm(Perm2(pair01, idx, pair23), 0x10, Set1x8(row4_src), row4);
}

/** Index and rotation vectors of the single-state code, loaded once per call. */
struct SingleConstants {
    V8 xm1, xp1, xp2;
    V8 rho0, rho1, rho2, rho3, rho4;
    V8 pi01a, pi01b, pi23a, pi23b;
    V8 pirow0, pirow1, pirow2, pirow3;
};

inline SingleConstants LoadSingleConstants()
{
    return {
        Load8(IDX_XM1), Load8(IDX_XP1), Load8(IDX_XP2),
        Load8(RHO[0]), Load8(RHO[1]), Load8(RHO[2]), Load8(RHO[3]), Load8(RHO[4]),
        Load8(IDX_PI_01A), Load8(IDX_PI_01B), Load8(IDX_PI_23A), Load8(IDX_PI_23B),
        Load8(IDX_PI_ROW[0]), Load8(IDX_PI_ROW[1]), Load8(IDX_PI_ROW[2]), Load8(IDX_PI_ROW[3]),
    };
}

/** Keccak-p[1600, 24] on the five rows r0..r4. */
inline void RoundsSingle(V8& r0, V8& r1, V8& r2, V8& r3, V8& r4, const SingleConstants& k)
{
#pragma GCC unroll 24
    for (size_t round = 0; round < 24; ++round) {
        // theta: a[x][y] ^= C[x-1] ^ rot(C[x+1], 1)
        const V8 c = Tern<0x96>(Tern<0x96>(r0, r1, r2), r3, r4);
        const V8 cm1 = Perm(c, k.xm1);
        const V8 cp1 = Rol<1>(Perm(c, k.xp1));
        r0 = Tern<0x96>(r0, cm1, cp1);
        r1 = Tern<0x96>(r1, cm1, cp1);
        r2 = Tern<0x96>(r2, cm1, cp1);
        r3 = Tern<0x96>(r3, cm1, cp1);
        r4 = Tern<0x96>(r4, cm1, cp1);
        // rho
        r0 = Rolv(r0, k.rho0);
        r1 = Rolv(r1, k.rho1);
        r2 = Rolv(r2, k.rho2);
        r3 = Rolv(r3, k.rho3);
        r4 = Rolv(r4, k.rho4);
        // pi
        const V8 p01a = Perm2(r0, k.pi01a, r1), p01b = Perm2(r0, k.pi01b, r1);
        const V8 p23a = Perm2(r2, k.pi23a, r3), p23b = Perm2(r2, k.pi23b, r3);
        const V8 b0 = PiRow(p01a, p23a, k.pirow0, r4, PI_ROW4_SRC[0]);
        const V8 b1 = PiRow(p01a, p23a, k.pirow1, r4, PI_ROW4_SRC[1]);
        const V8 b2 = PiRow(p01a, p23a, k.pirow2, r4, PI_ROW4_SRC[2]);
        const V8 b3 = PiRow(p01a, p23a, k.pirow3, r4, PI_ROW4_SRC[3]);
        const V8 b4 = PiRow(p01b, p23b, k.pirow0, r4, PI_ROW4_SRC[4]);
        // chi: a[x] = b[x] ^ (~b[x+1] & b[x+2]); iota on lane (0, 0)
        r0 = Xor(Tern<0xD2>(b0, Perm(b0, k.xp1), Perm(b0, k.xp2)), Lane0(RC[round]));
        r1 = Tern<0xD2>(b1, Perm(b1, k.xp1), Perm(b1, k.xp2));
        r2 = Tern<0xD2>(b2, Perm(b2, k.xp1), Perm(b2, k.xp2));
        r3 = Tern<0xD2>(b3, Perm(b3, k.xp1), Perm(b3, k.xp2));
        r4 = Tern<0xD2>(b4, Perm(b4, k.xp1), Perm(b4, k.xp2));
    }
}

inline void PermuteSingle(uint64_t* st) noexcept
{
    const SingleConstants k = LoadSingleConstants();
    V8 r0 = LoadRow(st), r1 = LoadRow(st + 5), r2 = LoadRow(st + 10);
    V8 r3 = LoadRow(st + 15), r4 = LoadRow(st + 20);
    RoundsSingle(r0, r1, r2, r3, r4, k);
    StoreRow(st, r0);
    StoreRow(st + 5, r1);
    StoreRow(st + 10, r2);
    StoreRow(st + 15, r3);
    StoreRow(st + 20, r4);
}

/** Lanes of row y inside the rate: bit x is set when lane x + 5y < rate_lanes. */
constexpr uint8_t RateRowMask(size_t rate_lanes, size_t y)
{
    if (rate_lanes <= 5 * y) return 0;
    if (rate_lanes >= 5 * y + 5) return 0x1F;
    return static_cast<uint8_t>((1U << (rate_lanes - 5 * y)) - 1);
}

/** XOR the part of an input block that falls in row Y into that row. */
template <size_t RATE_LANES, size_t Y>
inline void AbsorbRow(V8& row, const uint8_t* block)
{
    constexpr uint8_t MASK = RateRowMask(RATE_LANES, Y);
    if constexpr (MASK != 0) row = Xor(row, LoadBytes(MASK, block + 40 * Y));
}

/** Sponge fast path: the five rows stay in registers from block to block. */
template <size_t RATE_LANES>
size_t AbsorbSingle(uint64_t* st, const uint8_t* data, size_t len) noexcept
{
    static_assert(RATE_LANES >= 1 && RATE_LANES < 25);
    constexpr size_t BLOCK = 8 * RATE_LANES;
    if (len < BLOCK) return 0;
    const size_t blocks = len / BLOCK;

    const SingleConstants k = LoadSingleConstants();
    V8 r0 = LoadRow(st), r1 = LoadRow(st + 5), r2 = LoadRow(st + 10);
    V8 r3 = LoadRow(st + 15), r4 = LoadRow(st + 20);
    for (size_t block = 0; block < blocks; ++block) {
        const uint8_t* in = data + block * BLOCK;
        AbsorbRow<RATE_LANES, 0>(r0, in);
        AbsorbRow<RATE_LANES, 1>(r1, in);
        AbsorbRow<RATE_LANES, 2>(r2, in);
        AbsorbRow<RATE_LANES, 3>(r3, in);
        AbsorbRow<RATE_LANES, 4>(r4, in);
        RoundsSingle(r0, r1, r2, r3, r4, k);
    }
    StoreRow(st, r0);
    StoreRow(st + 5, r1);
    StoreRow(st + 10, r2);
    StoreRow(st + 15, r3);
    StoreRow(st + 20, r4);
    return blocks * BLOCK;
}

} // namespace

void F1600Avx512(uint64_t* st) noexcept { PermuteSingle(st); }
void F1600x4Avx512(uint64_t* st) noexcept { PermuteMulti<V4, 4>(st); }
void F1600x8Avx512(uint64_t* st) noexcept { PermuteMulti<V8, 8>(st); }

size_t AbsorbAvx512(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept
{
    switch (rate_lanes) {
    case 17: return AbsorbSingle<17>(st, data, len); // SHA3-256, SHAKE256
    case 21: return AbsorbSingle<21>(st, data, len); // SHAKE128
    default: return 0;
    }
}

} // namespace flow::crypto::FLOWCOIN_KECCAK_AVX512_NAMESPACE
