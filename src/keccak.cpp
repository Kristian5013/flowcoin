// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// keccak.cpp — own Keccak-f[1600] + SHAKE/SHA3 sponges.
//
// Round structure and the lane-complementing pattern ('bebigokimisa') follow
// the XKCP reference (refs/xkcp lib/low/KeccakP-1600/common/KeccakP-1600-64.macros);
// constants verified token-by-token against refs/xkcp ref-64bits tables.
// Nothing vendored: refs/ is KAT/bench-only.
//
// Variable naming: [A|E] buffer + row letter (b,g,k,m,s = y 0..4) + lane
// letter (a,e,i,o,u = x 0..4); lane index = x + 5*y. A/E double-buffer per
// the reference's full unrolling; the final round leaves the state in A.

#include "keccak.h"

#include <cstring>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define FC_KECCAK_X86 1
#endif

/* ---- constants ---- */

// Round constants RC[0..23] (FIPS 202; verified against XKCP master).
static constexpr uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

// Lane-complementing pattern 'bebigokimisa': lanes 1,2,8,12,17,20 are stored
// complemented (~actual).
static constexpr bool LANE_COMPL[25] = {
    false, true,  true,  false, false,  // 0..4   (be, bi)
    false, false, false, true,  false,  // 5..9   (go = 8)
    false, false, true,  false, false,  // 10..14 (ki)
    false, false, true,  false, false,  // 15..19 (mi)
    true,  false, false, false, false,  // 20..24 (sa)
};

/* ---- branchless rotate (constant n in 0..64; folds at compile time) ---- */

#define ROL64(x, n) \
    ((((uint64_t)(x)) << ((n) & 63)) | (((uint64_t)(x)) >> ((64 - (n)) & 63)))

/* ---- round macros ----
 * Shared by the scalar and the AVX2 batch paths: ROL64 and RCI are
 * redefined per scope (vector overloads below), the round text is identical.
 * RCI(i) = round constant i in the scope's lane type.
 */

#define RCI(i) RC[i]

#define FC_PREPARE_THETA \
    Ca = Aba ^ Aga ^ Aka ^ Ama ^ Asa; \
    Ce = Abe ^ Age ^ Ake ^ Ame ^ Ase; \
    Ci = Abi ^ Agi ^ Aki ^ Ami ^ Asi; \
    Co = Abo ^ Ago ^ Ako ^ Amo ^ Aso; \
    Cu = Abu ^ Agu ^ Aku ^ Amu ^ Asu;

// One round with next-round theta parity prepared from chi outputs.
#define FC_RPT(i, A, E) \
    Da = Cu ^ ROL64(Ce, 1); \
    De = Ca ^ ROL64(Ci, 1); \
    Di = Ce ^ ROL64(Co, 1); \
    Do = Ci ^ ROL64(Cu, 1); \
    Du = Co ^ ROL64(Ca, 1); \
    \
    A##ba ^= Da; \
    Bba = A##ba; \
    A##ge ^= De; \
    Bbe = ROL64(A##ge, 44); \
    A##ki ^= Di; \
    Bbi = ROL64(A##ki, 43); \
    A##mo ^= Do; \
    Bbo = ROL64(A##mo, 21); \
    A##su ^= Du; \
    Bbu = ROL64(A##su, 14); \
    E##ba = Bba ^ (Bbe | Bbi); \
    E##ba ^= RCI(i); \
    Ca = E##ba; \
    E##be = Bbe ^ ((~Bbi) | Bbo); \
    Ce = E##be; \
    E##bi = Bbi ^ (Bbo & Bbu); \
    Ci = E##bi; \
    E##bo = Bbo ^ (Bbu | Bba); \
    Co = E##bo; \
    E##bu = Bbu ^ (Bba & Bbe); \
    Cu = E##bu; \
    \
    A##bo ^= Do; \
    Bga = ROL64(A##bo, 28); \
    A##gu ^= Du; \
    Bge = ROL64(A##gu, 20); \
    A##ka ^= Da; \
    Bgi = ROL64(A##ka, 3); \
    A##me ^= De; \
    Bgo = ROL64(A##me, 45); \
    A##si ^= Di; \
    Bgu = ROL64(A##si, 61); \
    E##ga = Bga ^ (Bge | Bgi); \
    Ca ^= E##ga; \
    E##ge = Bge ^ (Bgi & Bgo); \
    Ce ^= E##ge; \
    E##gi = Bgi ^ (Bgo | (~Bgu)); \
    Ci ^= E##gi; \
    E##go = Bgo ^ (Bgu | Bga); \
    Co ^= E##go; \
    E##gu = Bgu ^ (Bga & Bge); \
    Cu ^= E##gu; \
    \
    A##be ^= De; \
    Bka = ROL64(A##be, 1); \
    A##gi ^= Di; \
    Bke = ROL64(A##gi, 6); \
    A##ko ^= Do; \
    Bki = ROL64(A##ko, 25); \
    A##mu ^= Du; \
    Bko = ROL64(A##mu, 8); \
    A##sa ^= Da; \
    Bku = ROL64(A##sa, 18); \
    E##ka = Bka ^ (Bke | Bki); \
    Ca ^= E##ka; \
    E##ke = Bke ^ (Bki & Bko); \
    Ce ^= E##ke; \
    E##ki = Bki ^ ((~Bko) & Bku); \
    Ci ^= E##ki; \
    E##ko = (~Bko) ^ (Bku | Bka); \
    Co ^= E##ko; \
    E##ku = Bku ^ (Bka & Bke); \
    Cu ^= E##ku; \
    \
    A##bu ^= Du; \
    Bma = ROL64(A##bu, 27); \
    A##ga ^= Da; \
    Bme = ROL64(A##ga, 36); \
    A##ke ^= De; \
    Bmi = ROL64(A##ke, 10); \
    A##mi ^= Di; \
    Bmo = ROL64(A##mi, 15); \
    A##so ^= Do; \
    Bmu = ROL64(A##so, 56); \
    E##ma = Bma ^ (Bme & Bmi); \
    Ca ^= E##ma; \
    E##me = Bme ^ (Bmi | Bmo); \
    Ce ^= E##me; \
    E##mi = Bmi ^ ((~Bmo) | Bmu); \
    Ci ^= E##mi; \
    E##mo = (~Bmo) ^ (Bmu & Bma); \
    Co ^= E##mo; \
    E##mu = Bmu ^ (Bma | Bme); \
    Cu ^= E##mu; \
    \
    A##bi ^= Di; \
    Bsa = ROL64(A##bi, 62); \
    A##go ^= Do; \
    Bse = ROL64(A##go, 55); \
    A##ku ^= Du; \
    Bsi = ROL64(A##ku, 39); \
    A##ma ^= Da; \
    Bso = ROL64(A##ma, 41); \
    A##se ^= De; \
    Bsu = ROL64(A##se, 2); \
    E##sa = Bsa ^ ((~Bse) & Bsi); \
    Ca ^= E##sa; \
    E##se = (~Bse) ^ (Bsi | Bso); \
    Ce ^= E##se; \
    E##si = Bsi ^ (Bso & Bsu); \
    Ci ^= E##si; \
    E##so = Bso ^ (Bsu | Bsa); \
    Co ^= E##so; \
    E##su = Bsu ^ (Bsa & Bse); \
    Cu ^= E##su;

// Final round: chi without theta-parity preparation.
#define FC_R(i, A, E) \
    Da = Cu ^ ROL64(Ce, 1); \
    De = Ca ^ ROL64(Ci, 1); \
    Di = Ce ^ ROL64(Co, 1); \
    Do = Ci ^ ROL64(Cu, 1); \
    Du = Co ^ ROL64(Ca, 1); \
    \
    A##ba ^= Da; \
    Bba = A##ba; \
    A##ge ^= De; \
    Bbe = ROL64(A##ge, 44); \
    A##ki ^= Di; \
    Bbi = ROL64(A##ki, 43); \
    A##mo ^= Do; \
    Bbo = ROL64(A##mo, 21); \
    A##su ^= Du; \
    Bbu = ROL64(A##su, 14); \
    E##ba = Bba ^ (Bbe | Bbi); \
    E##ba ^= RCI(i); \
    \
    E##be = Bbe ^ ((~Bbi) | Bbo); \
    E##bi = Bbi ^ (Bbo & Bbu); \
    E##bo = Bbo ^ (Bbu | Bba); \
    E##bu = Bbu ^ (Bba & Bbe); \
    \
    A##bo ^= Do; \
    Bga = ROL64(A##bo, 28); \
    A##gu ^= Du; \
    Bge = ROL64(A##gu, 20); \
    A##ka ^= Da; \
    Bgi = ROL64(A##ka, 3); \
    A##me ^= De; \
    Bgo = ROL64(A##me, 45); \
    A##si ^= Di; \
    Bgu = ROL64(A##si, 61); \
    E##ga = Bga ^ (Bge | Bgi); \
    E##ge = Bge ^ (Bgi & Bgo); \
    E##gi = Bgi ^ (Bgo | (~Bgu)); \
    E##go = Bgo ^ (Bgu | Bga); \
    E##gu = Bgu ^ (Bga & Bge); \
    \
    A##be ^= De; \
    Bka = ROL64(A##be, 1); \
    A##gi ^= Di; \
    Bke = ROL64(A##gi, 6); \
    A##ko ^= Do; \
    Bki = ROL64(A##ko, 25); \
    A##mu ^= Du; \
    Bko = ROL64(A##mu, 8); \
    A##sa ^= Da; \
    Bku = ROL64(A##sa, 18); \
    E##ka = Bka ^ (Bke | Bki); \
    E##ke = Bke ^ (Bki & Bko); \
    E##ki = Bki ^ ((~Bko) & Bku); \
    E##ko = (~Bko) ^ (Bku | Bka); \
    E##ku = Bku ^ (Bka & Bke); \
    \
    A##bu ^= Du; \
    Bma = ROL64(A##bu, 27); \
    A##ga ^= Da; \
    Bme = ROL64(A##ga, 36); \
    A##ke ^= De; \
    Bmi = ROL64(A##ke, 10); \
    A##mi ^= Di; \
    Bmo = ROL64(A##mi, 15); \
    A##so ^= Do; \
    Bmu = ROL64(A##so, 56); \
    E##ma = Bma ^ (Bme & Bmi); \
    E##me = Bme ^ (Bmi | Bmo); \
    E##mi = Bmi ^ ((~Bmo) | Bmu); \
    E##mo = (~Bmo) ^ (Bmu & Bma); \
    E##mu = Bmu ^ (Bma | Bme); \
    \
    A##bi ^= Di; \
    Bsa = ROL64(A##bi, 62); \
    A##go ^= Do; \
    Bse = ROL64(A##go, 55); \
    A##ku ^= Du; \
    Bsi = ROL64(A##ku, 39); \
    A##ma ^= Da; \
    Bso = ROL64(A##ma, 41); \
    A##se ^= De; \
    Bsu = ROL64(A##se, 2); \
    E##sa = Bsa ^ ((~Bse) & Bsi); \
    E##se = (~Bse) ^ (Bsi | Bso); \
    E##si = Bsi ^ (Bso & Bsu); \
    E##so = Bso ^ (Bsu | Bsa); \
    E##su = Bsu ^ (Bsa & Bse);

#define FC_DECL_VARS \
    uint64_t Bba, Bbe, Bbi, Bbo, Bbu; \
    uint64_t Bga, Bge, Bgi, Bgo, Bgu; \
    uint64_t Bka, Bke, Bki, Bko, Bku; \
    uint64_t Bma, Bme, Bmi, Bmo, Bmu; \
    uint64_t Bsa, Bse, Bsi, Bso, Bsu; \
    uint64_t Ca, Ce, Ci, Co, Cu; \
    uint64_t Da, De, Di, Do, Du; \
    uint64_t Eba, Ebe, Ebi, Ebo, Ebu; \
    uint64_t Ega, Ege, Egi, Ego, Egu; \
    uint64_t Eka, Eke, Eki, Eko, Eku; \
    uint64_t Ema, Eme, Emi, Emo, Emu; \
    uint64_t Esa, Ese, Esi, Eso, Esu;

#define FC_ROUNDS24 \
    FC_PREPARE_THETA \
    FC_RPT(0, A, E) \
    FC_RPT(1, E, A) \
    FC_RPT(2, A, E) \
    FC_RPT(3, E, A) \
    FC_RPT(4, A, E) \
    FC_RPT(5, E, A) \
    FC_RPT(6, A, E) \
    FC_RPT(7, E, A) \
    FC_RPT(8, A, E) \
    FC_RPT(9, E, A) \
    FC_RPT(10, A, E) \
    FC_RPT(11, E, A) \
    FC_RPT(12, A, E) \
    FC_RPT(13, E, A) \
    FC_RPT(14, A, E) \
    FC_RPT(15, E, A) \
    FC_RPT(16, A, E) \
    FC_RPT(17, E, A) \
    FC_RPT(18, A, E) \
    FC_RPT(19, E, A) \
    FC_RPT(20, A, E) \
    FC_RPT(21, E, A) \
    FC_RPT(22, A, E) \
    FC_R(23, E, A)

/* ---- scalar lane-complementing permutation ---- */

static void permute_lc(uint64_t st[25])
{
    uint64_t Aba = st[0],  Abe = st[1],  Abi = st[2],  Abo = st[3],  Abu = st[4];
    uint64_t Aga = st[5],  Age = st[6],  Agi = st[7],  Ago = st[8],  Agu = st[9];
    uint64_t Aka = st[10], Ake = st[11], Aki = st[12], Ako = st[13], Aku = st[14];
    uint64_t Ama = st[15], Ame = st[16], Ami = st[17], Amo = st[18], Amu = st[19];
    uint64_t Asa = st[20], Ase = st[21], Asi = st[22], Aso = st[23], Asu = st[24];

    FC_DECL_VARS
    FC_ROUNDS24

    st[0]  = Aba; st[1]  = Abe; st[2]  = Abi; st[3]  = Abo; st[4]  = Abu;
    st[5]  = Aga; st[6]  = Age; st[7]  = Agi; st[8]  = Ago; st[9]  = Agu;
    st[10] = Aka; st[11] = Ake; st[12] = Aki; st[13] = Ako; st[14] = Aku;
    st[15] = Ama; st[16] = Ame; st[17] = Ami; st[18] = Amo; st[19] = Amu;
    st[20] = Asa; st[21] = Ase; st[22] = Asi; st[23] = Aso; st[24] = Asu;
}

void keccak_permute24(uint64_t st[25])
{
    permute_lc(st);
}

/* ---- sponge ---- */

// XOR a full rate block from buf into the state lanes (little-endian).
// Complemented lanes need no special case: ~x ^ b = ~(x ^ b).
static void absorb_block(shake_ctx* c)
{
    for (size_t j = 0; j < c->rate / 8; j++) {
        uint64_t lane;
        memcpy(&lane, c->buf + j * 8, 8);
        c->st[j] ^= lane;
    }
    permute_lc(c->st);
}

// Extract one rate block of ACTUAL bytes from the state (un-complements).
static void extract_block(const shake_ctx* c, uint8_t* out)
{
    for (size_t j = 0; j < c->rate / 8; j++) {
        uint64_t lane = c->st[j];
        if (LANE_COMPL[j])
            lane = ~lane;
        memcpy(out + j * 8, &lane, 8);
    }
}

void shake_init(shake_ctx* c, size_t rate, uint8_t domain)
{
    memset(c->st, 0, sizeof c->st);
    memset(c->buf, 0, sizeof c->buf);
    for (size_t j = 0; j < 25; j++)
        if (LANE_COMPL[j])
            c->st[j] = ~(uint64_t)0;
    c->buf_len = 0;
    c->rate = rate;
    c->domain = domain;
    c->padded = false;
    c->squeezing = false;
    c->sq_off = 0;
}

int shake_update(shake_ctx* c, const uint8_t* data, size_t len)
{
    if (c->padded || c->squeezing)
        return 1;    // one-way sponge: no updates after padding
    while (len > 0) {
        size_t take = c->rate - c->buf_len;
        if (take > len)
            take = len;
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        data += take;
        len -= take;
        if (c->buf_len == c->rate) {
            absorb_block(c);
            memset(c->buf, 0, c->rate);
            c->buf_len = 0;
        }
    }
    return 0;
}

void shake_squeeze(shake_ctx* c, uint8_t* out, size_t len)
{
    if (!c->padded) {
        c->buf[c->buf_len] ^= c->domain;
        c->buf[c->rate - 1] ^= 0x80;
        absorb_block(c);
        c->padded = true;
        c->squeezing = true;
    }
    while (len > 0) {
        size_t take = c->rate - c->sq_off;
        if (take > len)
            take = len;
        if (c->sq_off == 0 && take == c->rate) {
            extract_block(c, out);              // full block: straight to output
        } else {
            for (size_t k = 0; k < take; k++) { // partial slice: byte-wise
                size_t j = (c->sq_off + k) >> 3;
                uint64_t lane = c->st[j];
                if (LANE_COMPL[j])
                    lane = ~lane;
                out[k] = (uint8_t)(lane >> (((c->sq_off + k) & 7) << 3));
            }
        }
        out += take;
        len -= take;
        c->sq_off += take;
        if (c->sq_off == c->rate) {
            permute_lc(c->st);
            c->sq_off = 0;
        }
    }
}

void shake128(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len)
{
    shake_ctx c;
    shake_init(&c, 168, 0x1F);
    shake_update(&c, in, in_len);
    shake_squeeze(&c, out, out_len);
}

void shake256(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x1F);
    shake_update(&c, in, in_len);
    shake_squeeze(&c, out, out_len);
}

void sha3_256(uint8_t out[32], const uint8_t* in, size_t in_len)
{
    shake_ctx c;
    shake_init(&c, 136, 0x06);
    shake_update(&c, in, in_len);
    shake_squeeze(&c, out, 32);
}

void sha3_512(uint8_t out[64], const uint8_t* in, size_t in_len)
{
    shake_ctx c;
    shake_init(&c, 72, 0x06);
    shake_update(&c, in, in_len);
    shake_squeeze(&c, out, 64);
}

/* ---- 4-way batch (AVX2) ---- */

#if defined(FC_KECCAK_X86)

bool keccak_have_avx2(void)
{
    return __builtin_cpu_supports("avx2") != 0;
}

// Vector overloads of the round primitives: same macro text, vector ROL64
// (per-64-bit-lane rotate) and broadcast round constants.
#undef ROL64
#define ROL64(v, n) \
    _mm256_or_si256(_mm256_slli_epi64(v, (n) & 63), \
                    _mm256_srli_epi64(v, (64 - (n)) & 63))
#undef RCI
#define RCI(i) _mm256_set1_epi64x((int64_t)RC[i])

#define FC_DECL_VARS_V \
    __m256i Bba, Bbe, Bbi, Bbo, Bbu; \
    __m256i Bga, Bge, Bgi, Bgo, Bgu; \
    __m256i Bka, Bke, Bki, Bko, Bku; \
    __m256i Bma, Bme, Bmi, Bmo, Bmu; \
    __m256i Bsa, Bse, Bsi, Bso, Bsu; \
    __m256i Ca, Ce, Ci, Co, Cu; \
    __m256i Da, De, Di, Do, Du; \
    __m256i Eba, Ebe, Ebi, Ebo, Ebu; \
    __m256i Ega, Ege, Egi, Ego, Egu; \
    __m256i Eka, Eke, Eki, Eko, Eku; \
    __m256i Ema, Eme, Emi, Emo, Emu; \
    __m256i Esa, Ese, Esi, Eso, Esu;

__attribute__((target("avx2")))
static void permute4_avx2(__m256i v[25])
{
    __m256i Aba = v[0],  Abe = v[1],  Abi = v[2],  Abo = v[3],  Abu = v[4];
    __m256i Aga = v[5],  Age = v[6],  Agi = v[7],  Ago = v[8],  Agu = v[9];
    __m256i Aka = v[10], Ake = v[11], Aki = v[12], Ako = v[13], Aku = v[14];
    __m256i Ama = v[15], Ame = v[16], Ami = v[17], Amo = v[18], Amu = v[19];
    __m256i Asa = v[20], Ase = v[21], Asi = v[22], Aso = v[23], Asu = v[24];

    FC_DECL_VARS_V
    FC_ROUNDS24

    v[0]  = Aba; v[1]  = Abe; v[2]  = Abi; v[3]  = Abo; v[4]  = Abu;
    v[5]  = Aga; v[6]  = Age; v[7]  = Agi; v[8]  = Ago; v[9]  = Agu;
    v[10] = Aka; v[11] = Ake; v[12] = Aki; v[13] = Ako; v[14] = Aku;
    v[15] = Ama; v[16] = Ame; v[17] = Ami; v[18] = Amo; v[19] = Amu;
    v[20] = Asa; v[21] = Ase; v[22] = Asi; v[23] = Aso; v[24] = Asu;
}

// element0 = instance 0
__attribute__((target("avx2")))
static inline __m256i vec4(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    return _mm256_setr_epi64x((int64_t)a, (int64_t)b, (int64_t)c, (int64_t)d);
}

__attribute__((target("avx2")))
static void shake_nx4(uint8_t* out, size_t out_len, const uint8_t* in,
                      size_t in_len, size_t rate, uint8_t domain)
{
    __m256i v[25];
    for (size_t j = 0; j < 25; j++)
        v[j] = LANE_COMPL[j] ? _mm256_set1_epi64x(-1) : _mm256_setzero_si256();

    // Absorb full rate blocks straight from the inputs.
    size_t off = 0;
    while (off + rate <= in_len) {
        for (size_t j = 0; j < rate / 8; j++) {
            uint64_t l[4];
            for (int i = 0; i < 4; i++)
                memcpy(&l[i], in + (size_t)i * in_len + off + j * 8, 8);
            v[j] = _mm256_xor_si256(v[j], vec4(l[0], l[1], l[2], l[3]));
        }
        permute4_avx2(v);
        off += rate;
    }

    // Tail stays in the state (buf4 holds the four partial blocks).
    alignas(8) uint8_t buf4[4][168];
    memset(buf4, 0, sizeof buf4);
    size_t tail = in_len - off;
    if (tail > 0) {
        // Remainder stays in buf4 only; the padding absorb XORs it into the
        // state exactly once (same sponge semantics as the scalar path).
        for (int i = 0; i < 4; i++)
            memcpy(buf4[i], in + (size_t)i * in_len + off, tail);
    }

    // Padding deferred to the first squeeze: domain byte + 0x80, absorb.
    for (int i = 0; i < 4; i++) {
        buf4[i][tail] ^= domain;
        buf4[i][rate - 1] ^= 0x80;
    }
    for (size_t j = 0; j < rate / 8; j++)
        v[j] = _mm256_xor_si256(v[j],
                vec4(*(const uint64_t*)(buf4[0] + j * 8),
                     *(const uint64_t*)(buf4[1] + j * 8),
                     *(const uint64_t*)(buf4[2] + j * 8),
                     *(const uint64_t*)(buf4[3] + j * 8)));
    permute4_avx2(v);

    // Squeeze: rate-byte blocks, permute between blocks.
    size_t pos = 0;
    bool first = true;
    while (pos < out_len) {
        if (!first)
            permute4_avx2(v);
        first = false;
        size_t blk_off = pos % rate;
        size_t take = rate - blk_off;
        if (take > out_len - pos)
            take = out_len - pos;
        for (size_t k = 0; k < take; k++) {
            uint8_t blk[4];
            for (int i = 0; i < 4; i++) {
                uint64_t lane = (uint64_t)_mm256_extract_epi64(v[(blk_off + k) / 8], i);
                if (LANE_COMPL[(blk_off + k) / 8])
                    lane = ~lane;
                blk[i] = (uint8_t)(lane >> (8 * ((blk_off + k) % 8)));
            }
            for (int i = 0; i < 4; i++)
                out[(size_t)i * out_len + pos + k] = blk[i];
        }
        pos += take;
    }
}

void shake256x4(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len)
{
    if (!keccak_have_avx2()) {
        for (int i = 0; i < 4; i++)
            shake256(out + (size_t)i * out_len, out_len, in + (size_t)i * in_len, in_len);
        return;
    }
    shake_nx4(out, out_len, in, in_len, 136, 0x1F);
}

void shake128x4(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len)
{
    if (!keccak_have_avx2()) {
        for (int i = 0; i < 4; i++)
            shake128(out + (size_t)i * out_len, out_len, in + (size_t)i * in_len, in_len);
        return;
    }
    shake_nx4(out, out_len, in, in_len, 168, 0x1F);
}

#else  /* !FC_KECCAK_X86 */

bool keccak_have_avx2(void)
{
    return false;
}

void shake256x4(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len)
{
    for (int i = 0; i < 4; i++)
        shake256(out + (size_t)i * out_len, out_len, in + (size_t)i * in_len, in_len);
}

void shake128x4(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len)
{
    for (int i = 0; i < 4; i++)
        shake128(out + (size_t)i * out_len, out_len, in + (size_t)i * in_len, in_len);
}

#endif

#undef ROL64
#undef RCI
#undef FC_PREPARE_THETA
#undef FC_RPT
#undef FC_R
#undef FC_DECL_VARS
#undef FC_DECL_VARS_V
#undef FC_ROUNDS24